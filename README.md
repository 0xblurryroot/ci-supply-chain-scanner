# ci-supply-chain-scanner

Two small command-line tools that help maintainers find supply chain risks in
their own repositories:

- `gh_scanner.py` checks GitHub Actions workflows and, optionally, recommended
  editor extensions.
- `dep_confusion_detector.py` finds dependencies whose names are missing from
  the public registry.

Neither tool runs project code, registers names or publishes packages.

## Install

Requires Python 3.11 or newer.

```sh
pip install -r requirements.txt
```

## Usage

```sh
python gh_scanner.py path/to/repo
python gh_scanner.py path/to/repo --min-severity medium --fail-on high
python gh_scanner.py path/to/repo --check-openvsx --json

python dep_confusion_detector.py path/to/repo --list   # no network requests
python dep_confusion_detector.py path/to/repo
```

`--check-openvsx` sends extension namespaces to open-vsx.org. The dependency
detector sends package names to the public registries unless you use `--list`,
so internal names will be visible to them.

## Rules

| Rule | What it finds |
| --- | --- |
| GHA001 | Untrusted event data or inputs expanded inside a script |
| GHA002 | Pull request code checked out in a privileged workflow |
| GHA003 | Actions not pinned to a full commit SHA |
| GHA004 | OIDC token access on triggers that outsiders can reach |
| GHA005 | Untrusted values written to `GITHUB_ENV` or `GITHUB_PATH` |
| GHA006 | `permissions: write-all` |
| EXT001 | Recommended extension with an unregistered Open VSX namespace |

The dependency detector reads `package.json`, `requirements*.txt`,
`pyproject.toml` (PEP 621), `Gemfile`, `Cargo.toml` and `go.mod`.

## Limits

- Findings are leads to review, not confirmed vulnerabilities.
- `if:` conditions, required approvals and environment protection are not
  evaluated, so a flagged job may already be guarded.
- Data passed between steps or jobs through outputs is not tracked.
- A missing name is not always claimable. Registries reserve some names, and
  the project may already use a private registry safely.

## Responsible use

Scan repositories you own or are authorized to test. Don't register a missing
name to prove a finding; report it privately to the maintainers.

## Tests

```sh
python -m unittest discover -s tests
```

## License

MIT
