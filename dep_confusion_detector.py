#!/usr/bin/env python3
"""Find dependencies whose names do not exist on the public registry.

An unclaimed name can sometimes be registered by an attacker (dependency
confusion). This tool only reads manifests and queries public registries. It
never registers or publishes anything.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    sys.exit("Python 3.11 or newer is required")

SKIP_DIRS = {"node_modules", "vendor", ".git", ".venv", "venv", "target"}
NPM_LOCAL = re.compile(r"^(?:workspace|file|link|portal|patch|git|git\+\w+|https?|github):|^[\w.-]+/[\w.-]+")
PY_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    file: str


def parse_npm(text):
    data = json.loads(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies",
                    "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            if spec.startswith("npm:"):
                yield re.sub(r"(?<=.)@.*$", "", spec[4:])
            elif not NPM_LOCAL.match(spec):
                yield name


def python_name(line):
    match = PY_NAME.match(line.strip())
    if match and not match.group(2).startswith("@"):
        return re.sub(r"[-_.]+", "-", match.group(1)).lower()
    return None


def parse_requirements(text):
    for line in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line or line.startswith(("-", ".", "/")) or "://" in line.split("@")[0]:
            continue
        name = python_name(line)
        if name:
            yield name


def parse_pyproject(text):
    data = tomllib.loads(text)
    project = data.get("project", {})
    lines = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        lines += group
    lines += data.get("build-system", {}).get("requires", [])
    # Names that uv maps to a git, path or private index are not public.
    private = {python_name(n) for n in data.get("tool", {}).get("uv", {}).get("sources", {})}
    for line in lines:
        name = python_name(line)
        if name and name not in private:
            yield name


def parse_gemfile(text):
    for line in text.splitlines():
        match = re.match(r"""\s*gem\s*\(?\s*['"]([\w.-]+)['"](.*)""", line)
        if match and not re.search(r"\b(?:path|git|github|source)\b\s*(?::|=>)", match.group(2)):
            yield match.group(1)


def parse_cargo(text):
    data = tomllib.loads(text)
    tables = [data, data.get("workspace", {}), *data.get("target", {}).values()]
    for table in tables:
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            for name, spec in table.get(section, {}).items():
                spec = spec if isinstance(spec, dict) else {}
                if not {"path", "git", "registry", "workspace"} & spec.keys():
                    yield spec.get("package", name)


def parse_gomod(text):
    text = re.sub(r"//.*", "", text)
    replaced = set(re.findall(r"(?m)^\s*(?:replace\s+)?(\S+)(?:\s+v\S+)?\s+=>", text))
    for block in re.findall(r"(?ms)^require\s*\((.*?)^\)", text):
        for name in re.findall(r"(?m)^\s*(\S+)\s+v\S+", block):
            if name not in replaced:
                yield name
    for name in re.findall(r"(?m)^require\s+([^\s(]+)\s+v\S+", text):
        if name not in replaced:
            yield name


def parser_for(path):
    name = path.name
    if name == "package.json":
        return "npm", parse_npm
    if name == "pyproject.toml":
        return "pypi", parse_pyproject
    if re.fullmatch(r"requirements.*\.txt", name):
        return "pypi", parse_requirements
    if name == "Gemfile":
        return "rubygems", parse_gemfile
    if name == "Cargo.toml":
        return "crates", parse_cargo
    if name == "go.mod":
        return "go", parse_gomod
    return None


def own_npm_names(paths):
    """Packages defined in this repository are resolved locally."""
    names = set()
    for path in paths:
        try:
            names.add(json.loads(path.read_text(encoding="utf-8")).get("name"))
        except (OSError, ValueError, AttributeError):
            pass
    return names


def collect(root):
    dependencies, errors = set(), []
    paths = [root] if root.is_file() else [
        p for p in root.rglob("*")
        if p.is_file() and not SKIP_DIRS & set(p.relative_to(root).parts)
    ]
    local = own_npm_names(p for p in paths if p.name == "package.json")
    for path in paths:
        parser = parser_for(path)
        if not parser:
            continue
        ecosystem, parse = parser
        try:
            for name in parse(path.read_text(encoding="utf-8")):
                if ecosystem != "npm" or name not in local:
                    dependencies.add(Dependency(ecosystem, name, str(path)))
        except (OSError, ValueError, AttributeError, TypeError) as error:
            errors.append(f"{path}: {error}")
    return dependencies, errors


def registry_url(ecosystem, name):
    quoted = urllib.parse.quote(name, safe="@")
    if ecosystem == "go":
        # The module proxy writes capital letters as "!" plus lower case.
        escaped = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), name)
        return f"https://proxy.golang.org/{urllib.parse.quote(escaped, safe='/!')}/@v/list"
    return {
        "npm": f"https://registry.npmjs.org/{quoted}",
        "pypi": f"https://pypi.org/simple/{quoted}/",
        "rubygems": f"https://rubygems.org/api/v1/gems/{quoted}.json",
        "crates": f"https://crates.io/api/v1/crates/{quoted}",
    }[ecosystem]


def exists(ecosystem, name):
    """True or False, or None when the registry gave no clear answer."""
    request = urllib.request.Request(
        registry_url(ecosystem, name),
        headers={"User-Agent": "ci-supply-chain-scanner"})
    try:
        with urllib.request.urlopen(request, timeout=20):
            return True
    except urllib.error.HTTPError as error:
        return False if error.code in (404, 410) else None
    except OSError:
        return None


def assess(ecosystem, name):
    if ecosystem == "go":
        return "low", "not on the public Go proxy; may just be private. Check who owns the host path"
    if ecosystem == "npm" and name.startswith("@"):
        return "medium", "not public; check that your organization owns the npm scope"
    return "high", "name is not on the public registry; check whether it can be claimed"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="repository or manifest file")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--list", action="store_true",
                        help="list dependencies without any network requests")
    parser.add_argument("--fail", action="store_true",
                        help="exit 1 if any name is missing")
    args = parser.parse_args(argv)
    if not args.path.exists():
        parser.error(f"{args.path} does not exist")

    dependencies, errors = collect(args.path)
    if args.list:
        for dep in sorted(dependencies, key=lambda d: (d.ecosystem, d.name, d.file)):
            print(f"{dep.ecosystem:9} {dep.name}  ({dep.file})")
        results = []
    else:
        keys = sorted({(d.ecosystem, d.name) for d in dependencies})
        with ThreadPoolExecutor(max_workers=5) as pool:
            status = dict(zip(keys, pool.map(lambda key: exists(*key), keys)))
        results = []
        for dep in sorted(dependencies, key=lambda d: (d.ecosystem, d.name, d.file)):
            found = status[dep.ecosystem, dep.name]
            if found is False:
                severity, note = assess(dep.ecosystem, dep.name)
                results.append({**asdict(dep), "severity": severity, "note": note})
        errors += [f"no clear answer for {eco}:{name}"
                   for (eco, name), found in status.items() if found is None]
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for r in results:
                print(f"{r['severity'].upper():6} {r['ecosystem']}:{r['name']}"
                      f"  {r['file']}  {r['note']}")
            print(f"{len(keys)} name(s) checked, {len(results)} finding(s)")
    for error in errors:
        print(f"warning: {error}", file=sys.stderr)
    return 1 if args.fail and results else 0


if __name__ == "__main__":
    sys.exit(main())
