#!/usr/bin/env python3
"""Static scanner for risky patterns in GitHub Actions workflows.

Reads local files only, unless --check-openvsx is given. See README.md for
the rules and their limits.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

SEVERITIES = ["low", "medium", "high"]

# Triggers that run with the base repository's secrets or a writable token
# while an outsider controls part of the event.
PRIVILEGED = {
    "pull_request_target", "workflow_run", "issue_comment", "issues",
    "discussion", "discussion_comment",
}
CHECKOUT_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment"}

_EVENT = r"github\.event\."
MULTILINE = re.compile(
    _EVENT + r"(?:(?:issue|pull_request|discussion|comment|review)\.body"
    r"|(?:head_commit|commits\S*?|workflow_run\.head_commit)\.message)\b"
)
UNTRUSTED = re.compile(
    MULTILINE.pattern
    + r"|github\.head_ref\b"
    + r"|" + _EVENT + r"(?:issue|pull_request|discussion)\.title\b"
    + r"|" + _EVENT + r"pull_request\.head\.(?:ref|label)\b"
    + r"|" + _EVENT + r"pull_request\.head\.repo\."
      r"(?:default_branch|description|homepage)\b"
    + r"|" + _EVENT + r"workflow_run\.(?:head_branch|display_title)\b"
    + r"|" + _EVENT + r"(?:head_commit|commits\S*?|workflow_run\.head_commit)"
      r"\.(?:author|committer)\.(?:name|email)\b"
    + r"|" + _EVENT + r"pages\S*?\.page_name\b"
)
INPUT = re.compile(r"(?:github\.event\.)?\binputs\.([\w-]+)")
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.S)
BOOLEAN_CALL = re.compile(
    r"\b(?:contains|startsWith|endsWith|hashFiles)\s*\([^()]*\)", re.I
)
OPERAND = r"(?:'[^']*'|[\w.*\[\]-]+)"
COMPARISON = re.compile(OPERAND + r"\s*[!=]=\s*" + OPERAND)
PR_HEAD = re.compile(
    r"github\.head_ref|pull_request\.head\.(?:sha|ref)"
    r"|workflow_run\.head_(?:sha|branch)|refs/pull/"
)
PR_CHECKOUT_COMMAND = re.compile(r"\bgh\s+pr\s+checkout\b")
FULL_SHA = re.compile(r"[0-9a-f]{40}")
EXTENSION_ID = re.compile(r"([A-Za-z0-9][\w-]*)\.([A-Za-z0-9][\w.-]*)")


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str


class Text(str):
    """A YAML scalar that remembers the line its content starts on."""
    line = 0


class LineLoader(yaml.BaseLoader):
    """BaseLoader keeps every scalar a string, so `on:` is not read as True."""

    def construct_scalar(self, node):
        value = Text(super().construct_scalar(node))
        value.line = node.start_mark.line + (2 if node.style in ("|", ">") else 1)
        return value


def mapping(value):
    return value if isinstance(value, dict) else {}


def sequence(value):
    return value if isinstance(value, list) else []


def line_of(value, offset=0):
    return getattr(value, "line", 0) + str(value).count("\n", 0, offset)


def triggers_of(workflow):
    on = workflow.get("on", {})
    if isinstance(on, str):
        return {str(on)}
    return {str(name) for name in on}


def string_expressions(text):
    """Yield (offset, expression) with parts that only yield booleans removed."""
    for match in EXPRESSION.finditer(text):
        body = BOOLEAN_CALL.sub("true", match.group(1))
        yield match.start(), COMPARISON.sub("true", body)


class Scanner:
    def __init__(self):
        self.findings: list[Finding] = []
        self.errors: list[str] = []

    def add(self, rule, severity, path, line, message):
        self.findings.append(Finding(rule, severity, str(path), line, message))

    # ---- entry points -------------------------------------------------

    def scan_file(self, path):
        try:
            data = yaml.load(path.read_text(encoding="utf-8"), Loader=LineLoader)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
            self.errors.append(f"{path}: {str(error).splitlines()[0]}")
            return
        data = mapping(data)
        if "jobs" in data:
            self.scan_workflow(path, data)
        elif mapping(data.get("runs")).get("using") == "composite":
            steps = sequence(mapping(data["runs"]).get("steps"))
            self.scan_steps(path, steps, set(), {}, {})

    def scan_workflow(self, path, workflow):
        triggers = triggers_of(workflow)
        inputs = {}
        for trigger in ("workflow_dispatch", "workflow_call"):
            config = mapping(mapping(workflow.get("on")).get(trigger))
            inputs.update(mapping(config.get("inputs")))
        jobs = mapping(workflow.get("jobs"))
        top = workflow.get("permissions")
        self.check_write_all(path, top)

        for name, job in jobs.items():
            job = mapping(job)
            own = job.get("permissions")
            self.check_write_all(path, own)
            effective = own if own is not None else top
            oidc = effective == "write-all" or (
                mapping(effective).get("id-token") == "write"
            )
            exposed = sorted(triggers & PRIVILEGED)
            if oidc and exposed:
                self.add(
                    "GHA004", "medium", path, line_of(name),
                    f"job '{name}' can mint OIDC tokens on {', '.join(exposed)};"
                    " check the cloud role's subject condition",
                )
            if "uses" in job:
                self.check_pin(path, job["uses"])
            env = {**mapping(workflow.get("env")), **mapping(job.get("env"))}
            self.scan_steps(path, sequence(job.get("steps")), triggers, env, inputs)

    # ---- rules --------------------------------------------------------

    def check_write_all(self, path, permissions):
        if permissions == "write-all":
            self.add("GHA006", "medium", path, line_of(permissions),
                     "permissions: write-all; grant only the scopes needed")

    def check_pin(self, path, uses):
        ref = str(uses)
        if ref.startswith("./"):
            return
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                self.add("GHA003", "low", path, line_of(uses),
                         f"{ref} is not pinned to a digest")
            return
        action, _, version = ref.partition("@")
        if not FULL_SHA.fullmatch(version):
            first_party = action.split("/")[0] in ("actions", "github")
            self.add("GHA003", "low" if first_party else "medium", path,
                     line_of(uses), f"{ref} is not pinned to a full commit SHA")

    def scan_steps(self, path, steps, triggers, env, inputs):
        steps = [mapping(step) for step in steps]
        for index, step in enumerate(steps):
            options = mapping(step.get("with"))
            uses = str(step.get("uses", ""))
            if uses:
                self.check_pin(path, step["uses"])
            scripts = [step["run"]] if "run" in step else []
            if uses.startswith("actions/github-script@") and "script" in options:
                scripts.append(options["script"])
            for script in scripts:
                self.check_injection(path, script, triggers, inputs)
            if "run" in step:
                scope = {**env, **mapping(step.get("env"))}
                self.check_env_file(path, step["run"], scope, triggers)
            self.check_checkout(path, step, steps[index + 1:], triggers)

    def check_injection(self, path, script, triggers, inputs):
        for offset, expression in string_expressions(script):
            line = line_of(script, offset)
            match = UNTRUSTED.search(expression)
            if match:
                severity = "high" if triggers & PRIVILEGED else "medium"
                self.add("GHA001", severity, path, line,
                         f"{match.group(0)} is expanded inside a script;"
                         " pass it through env: and quote the variable")
                continue
            match = INPUT.search(expression)
            if match:
                kind = mapping(inputs.get(match.group(1))).get("type", "string")
                if kind not in ("boolean", "number", "choice"):
                    self.add("GHA001", "low", path, line,
                             f"{match.group(0)} is expanded inside a script;"
                             " exploitable only if a caller can control it")

    def check_env_file(self, path, script, env, triggers):
        offset = 0
        for text in str(script).splitlines(keepends=True):
            target = re.search(r"GITHUB_(?:ENV|PATH)\b", text)
            if target:
                for name, value in env.items():
                    if not re.search(rf"\$\{{?{re.escape(name)}\b", text):
                        continue
                    expressions = " ".join(e for _, e in string_expressions(value))
                    if not UNTRUSTED.search(expressions):
                        continue
                    # Only multi-line values can smuggle in extra variables.
                    risky = (MULTILINE.search(expressions)
                             or target.group(0) == "GITHUB_PATH")
                    severity = "low"
                    if risky:
                        severity = "high" if triggers & PRIVILEGED else "medium"
                    self.add("GHA005", severity, path, line_of(script, offset),
                             f"untrusted ${name} is written to {target.group(0)}")
            offset += len(text)

    def check_checkout(self, path, step, later, triggers):
        exposed = sorted(triggers & CHECKOUT_TRIGGERS)
        if not exposed:
            return
        options = mapping(step.get("with"))
        run = step.get("run", "")
        if (str(step.get("uses", "")).startswith("actions/checkout@")
                and PR_HEAD.search(str(options.get("ref", "")))):
            line = line_of(options["ref"])
        elif PR_CHECKOUT_COMMAND.search(run):
            line = line_of(run, PR_CHECKOUT_COMMAND.search(run).start())
            later = [step, *later]
        else:
            return
        executes = any(
            "run" in item or str(item.get("uses", "")).startswith("./")
            for item in later
        )
        self.add("GHA002", "high" if executes else "medium", path, line,
                 f"pull request code is checked out on {', '.join(exposed)}"
                 + (" and later steps may execute it" if executes else ""))

    # ---- editor extensions --------------------------------------------

    def scan_extensions(self, root, exists):
        for path in extension_files(root):
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as error:
                self.errors.append(f"{path}: {error}")
                continue
            for namespace, extension, line in extension_ids(text):
                found = exists(namespace)
                if found is None:
                    self.errors.append(f"{path}: could not look up {namespace}")
                elif not found:
                    self.add("EXT001", "high", path, line,
                             f"{extension}: namespace '{namespace}' is not"
                             " registered on Open VSX and could be claimed")


def extension_files(root):
    names = [".vscode/extensions.json", ".devcontainer.json",
             ".devcontainer/devcontainer.json"]
    found = [root / name for name in names]
    found += sorted(root.glob(".devcontainer/*/devcontainer.json"))
    return [path for path in found if path.is_file()]


def extension_ids(text):
    """Find IDs in the JSON-with-comments lists that editors use."""
    # Blank out whole-line comments but keep line numbers intact.
    text = re.sub(r"(?m)^\s*//.*$", "", text)
    lists = re.finditer(r'"(?:recommendations|extensions)"\s*:\s*\[(.*?)\]', text, re.S)
    for block in lists:
        for item in re.finditer(r'"([^"]+)"', block.group(1)):
            match = EXTENSION_ID.fullmatch(item.group(1).split("@")[0])
            if match:
                line = text.count("\n", 0, block.start(1) + item.start()) + 1
                yield match.group(1), match.group(0), line


def openvsx_namespace_exists():
    cache = {}

    def lookup(namespace):
        if namespace not in cache:
            url = "https://open-vsx.org/api/" + urllib.parse.quote(namespace, safe="")
            request = urllib.request.Request(
                url, headers={"User-Agent": "ci-supply-chain-scanner"})
            try:
                with urllib.request.urlopen(request, timeout=15):
                    cache[namespace] = True
            except urllib.error.HTTPError as error:
                cache[namespace] = False if error.code == 404 else None
            except OSError:
                cache[namespace] = None
        return cache[namespace]

    return lookup


def workflow_files(root):
    if root.is_file():
        return [root]
    files = [p for p in (root / ".github/workflows").glob("*")
             if p.suffix in (".yml", ".yaml")]
    for name in ("action.yml", "action.yaml"):
        files += [p for p in root.rglob(name) if "node_modules" not in p.parts]
    return sorted(set(files))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="repository or workflow file")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="low")
    parser.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit 1 if a finding is at least this severe")
    parser.add_argument("--check-openvsx", action="store_true",
                        help="look up recommended extensions' namespaces online")
    args = parser.parse_args(argv)
    if not args.path.exists():
        parser.error(f"{args.path} does not exist")

    scanner = Scanner()
    for path in workflow_files(args.path):
        scanner.scan_file(path)
    if args.check_openvsx and args.path.is_dir():
        scanner.scan_extensions(args.path, openvsx_namespace_exists())

    rank = SEVERITIES.index
    findings = [f for f in scanner.findings
                if rank(f.severity) >= rank(args.min_severity)]
    findings.sort(key=lambda f: (-rank(f.severity), f.file, f.line))
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.severity.upper():6} {f.rule} {f.file}:{f.line}  {f.message}")
        print(f"{len(findings)} finding(s)")
    for error in scanner.errors:
        print(f"warning: {error}", file=sys.stderr)
    failed = args.fail_on and any(
        rank(f.severity) >= rank(args.fail_on) for f in scanner.findings)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
