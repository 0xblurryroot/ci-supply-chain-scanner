import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dep_confusion_detector as deps
import gh_scanner

SHA = "a" * 40


def scan(text):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "workflow.yml"
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        scanner = gh_scanner.Scanner()
        scanner.scan_file(path)
    assert not scanner.errors, scanner.errors
    return [(f.rule, f.severity, f.line) for f in scanner.findings]


def one_step(trigger, step, extra=""):
    return scan(
        f"on: {trigger}\n{extra}jobs:\n  a:\n    steps:\n"
        + textwrap.indent(textwrap.dedent(step).strip(), "      ") + "\n"
    )


class WorkflowTests(unittest.TestCase):
    def test_injection_reports_exact_line(self):
        found = one_step("issue_comment", """
            - run: |
                echo hello
                echo "${{ github.event.comment.body }}"
        """)
        self.assertEqual(found, [("GHA001", "high", 7)])

    def test_fork_pull_request_is_medium(self):
        found = one_step("pull_request", "- run: echo ${{ github.head_ref }}")
        self.assertEqual(found, [("GHA001", "medium", 5)])

    def test_safe_expressions_are_ignored(self):
        for expression in (
            "contains(github.event.pull_request.title, 'x')",
            "github.head_ref == 'main'",
            "github.event.pull_request.number",
            "github.sha",
        ):
            with self.subTest(expression):
                step = "- run: echo ${{ %s }}" % expression
                self.assertEqual(one_step("pull_request_target", step), [])

    def test_ternary_result_is_still_untrusted(self):
        step = "- run: echo ${{ github.ref == 'x' && github.head_ref || 'y' }}"
        self.assertEqual(one_step("pull_request", step)[0][0], "GHA001")

    def test_env_variable_is_safe(self):
        found = one_step("issues", """
            - env:
                TITLE: ${{ github.event.issue.title }}
              run: echo "$TITLE"
        """)
        self.assertEqual(found, [])

    def test_dispatch_input_types(self):
        for kind, expected in (("string", 1), ("boolean", 0)):
            found = scan(f"""
                on:
                  workflow_dispatch:
                    inputs:
                      path:
                        type: {kind}
                jobs:
                  a:
                    steps:
                      - run: ls ${{{{ inputs.path }}}}
            """)
            self.assertEqual(len(found), expected)

    def test_env_file_write(self):
        step = """
            - env:
                VALUE: ${{ %s }}
              run: echo "X=$VALUE" >> "$GITHUB_ENV"
        """
        body = one_step("issues", step % "github.event.issue.body")
        self.assertEqual(body, [("GHA005", "high", 7)])
        title = one_step("issues", step % "github.event.issue.title")
        self.assertEqual(title, [("GHA005", "low", 7)])

    def test_pr_checkout(self):
        step = f"""
            - uses: actions/checkout@{SHA}
              with:
                ref: ${{{{ github.event.pull_request.head.sha }}}}
            - run: npm install
        """
        self.assertEqual(one_step("pull_request_target", step), [("GHA002", "high", 7)])
        self.assertEqual(one_step("pull_request", step), [])

    def test_pinning(self):
        found = one_step("push", f"""
            - uses: actions/checkout@v4
            - uses: vendor/tool@main
            - uses: vendor/tool@{SHA}
            - uses: ./local
        """)
        self.assertEqual(found, [("GHA003", "low", 5), ("GHA003", "medium", 6)])

    def test_oidc_job_override(self):
        top = "permissions:\n  id-token: write\n"
        self.assertEqual(
            one_step("pull_request_target", "- run: ls", top)[0][0], "GHA004")
        found = scan("""
            on: pull_request_target
            permissions: {id-token: write}
            jobs:
              a:
                permissions: {contents: read}
                steps: []
        """)
        self.assertEqual(found, [])

    def test_extension_namespaces(self):
        text = ('{\n  // "old.one"\n  "recommendations": [\n'
                '    "known.tool",\n    "missing.tool"\n  ]\n}')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / ".vscode/extensions.json"
            path.parent.mkdir()
            path.write_text(text)
            scanner = gh_scanner.Scanner()
            scanner.scan_extensions(Path(folder), lambda name: name == "known")
        self.assertEqual([(f.rule, f.line) for f in scanner.findings], [("EXT001", 5)])


class DependencyTests(unittest.TestCase):
    def test_npm(self):
        text = """{"dependencies": {"a": "^1", "b": "workspace:*", "c": "file:../c",
            "d": "npm:@x/real@2", "e": "user/repo", "@s/f": "1.0"}}"""
        self.assertEqual(list(deps.parse_npm(text)), ["a", "@x/real", "@s/f"])

    def test_requirements(self):
        text = "Foo_Bar[x]>=1  # note\n-r other.txt\n./local\npkg @ https://x/y.whl\ngit+https://x/y\n"
        self.assertEqual(list(deps.parse_requirements(text)), ["foo-bar"])

    def test_pyproject(self):
        text = ('[project]\ndependencies = ["one>=1", "two"]\n'
                '[tool.uv.sources]\ntwo = {path = "../two"}\n')
        self.assertEqual(list(deps.parse_pyproject(text)), ["one"])

    def test_gemfile(self):
        text = "gem 'rails', '~> 7'\ngem \"x\", path: '../x'\ngem 'y', git: 'https://z'\n"
        self.assertEqual(list(deps.parse_gemfile(text)), ["rails"])

    def test_cargo(self):
        text = ('[dependencies]\nserde = "1"\nl = {path = "l"}\n'
                'alias = {package = "real", version = "1"}\n')
        self.assertEqual(list(deps.parse_cargo(text)), ["serde", "real"])

    def test_gomod(self):
        text = ("module m\nrequire (\n\tgithub.com/A/b v1.0.0 // indirect\n"
                "\tx.io/c v1.0.0\n)\nrequire y.io/d v0.1.0\nreplace x.io/c => ../c\n")
        self.assertEqual(list(deps.parse_gomod(text)), ["github.com/A/b", "y.io/d"])
        self.assertIn("/github.com/!a/b/", deps.registry_url("go", "github.com/A/b"))


if __name__ == "__main__":
    unittest.main()
