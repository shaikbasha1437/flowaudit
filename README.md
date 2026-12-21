# flowaudit

flowaudit audits GitHub Actions workflow YAML files for security vulnerabilities, reliability bugs and CI hygiene problems. It is a Python library and command-line tool. Every finding has a stable rule id, a severity, a category, a line and column, an explanation and a suggested fix.

It checks script injection from untrusted expression contexts, untrusted writes to `GITHUB_ENV` and `GITHUB_PATH`, dangerous `pull_request_target` checkouts, unpinned actions and images, broad or missing permissions, secret exposure, self-hosted runners on untrusted triggers, unguarded `workflow_run` workflows, and reliability problems such as missing timeouts.

**Live demo:** https://shaikbasha1437.github.io/flowaudit/

## Install

[![PyPI](https://img.shields.io/pypi/v/flowaudit)](https://pypi.org/project/flowaudit/)
[![CI](https://github.com/shaikbasha1437/flowaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/shaikbasha1437/flowaudit/actions/workflows/ci.yml)

Install from PyPI:

```bash
pip install flowaudit
```

Or install from GitHub:

```bash
pip install "flowaudit @ git+https://github.com/shaikbasha1437/flowaudit.git"
```

Python 3.11 or newer is required. The only runtime dependency is PyYAML.

## Command line

```bash
flowaudit audit .github/workflows/ci.yml     # one file
flowaudit audit .github/workflows           # every *.yml and *.yaml in a directory
flowaudit audit .                           # also looks in ./.github/workflows
cat ci.yml | flowaudit audit -              # stdin
flowaudit audit .github/workflows --markdown --fail-on warning
flowaudit audit ci.yml --json
flowaudit audit ci.yml --sarif -o flowaudit.sarif
flowaudit audit ci.yml --html -o report.html
flowaudit audit ci.yml --ignore missing-timeout --ignore continue-on-error
flowaudit rules                             # list the rule catalog
flowaudit demo                              # audit the bundled vulnerable sample
flowaudit demo --clean                      # audit the bundled hardened sample
```

Output formats: text (default), `--json`, `--markdown` (for pull request comments), `--sarif` (SARIF 2.1.0, for GitHub code scanning) and `--html`.

`--fail-on error|warning|none` sets when the command exits with 1 (default `error`). Exit codes: 0 means no finding reached the threshold, 1 means the threshold was reached, and 2 means bad input (a missing file, invalid YAML, or an unknown rule id).

### Example

`flowaudit demo` on the bundled vulnerable sample (first findings):

```text
samples/vulnerable.yml
       4:1  INFO     missing-concurrency  [reliability]
                     pull_request workflow has no concurrency: group, so superseded runs are not cancelled.
                     Fix: Add concurrency: { group: '${{ github.workflow }}-${{ github.ref }}', cancel-in-progress: true } so superseded runs are cancelled.
     12:20  ERROR    hardcoded-secret  [secrets]
                     'DEPLOY_PASSWORD' has a hardcoded value that looks like a credential.
                     Fix: Store the credential as a GitHub Actions secret and reference it with ${{ secrets.NAME }}.
```

The full report of that sample ends with:

```text
Summary: 8 error, 12 warning, 5 info in 1 file (0 suppressed)
Result: FAIL (fail-on error)
```

`flowaudit demo --clean` reports `No issues found.`

## Library

```python
from flowaudit import audit_text

with open(".github/workflows/ci.yml", encoding="utf-8") as handle:
    result = audit_text(handle.read(), "ci.yml")

for finding in result["findings"]:
    print(finding["line"], finding["severity"], finding["rule"], finding["message"])
```

## GitHub Actions

```yaml
- run: pip install flowaudit
- run: flowaudit audit .github/workflows --fail-on error
- run: flowaudit audit .github/workflows --sarif --fail-on none > flowaudit.sarif
```

See [examples/github-actions.yml](examples/github-actions.yml) for a workflow that also uploads the SARIF file to code scanning.

## Suppressing findings

Add a comment on the same line or on the line before:

```yaml
      - uses: vendor/setup-tool@v2  # flowaudit-ignore: unpinned-action
      # flowaudit-ignore-next-line: missing-timeout
```

A directive without rule ids suppresses every rule on that line. Several ids can be separated by commas or spaces. `--ignore RULE_ID` suppresses a rule for the whole run. Suppressed findings are counted in the summary but do not affect the exit code.

## Rules

25 rules: 9 error, 12 warning, 4 info.

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| template-injection | error | injection | Untrusted ${{ }} expression is interpolated directly into a run: script. |
| github-env-injection | error | injection | Untrusted ${{ }} expression is written to $GITHUB_ENV or $GITHUB_PATH. |
| pull-request-target-checkout | error | triggers | A pull_request_target workflow checks out the untrusted pull request head. |
| unpinned-action | warning | supply-chain | Third-party action or reusable workflow is pinned to a mutable tag or branch. |
| unpinned-first-party-action | info | supply-chain | Action maintained by GitHub (actions/* or github/*) is pinned to a mutable tag or branch. |
| unpinned-docker-action | warning | supply-chain | docker:// action uses a floating tag (:latest), no tag, or no digest. |
| permissions-write-all | error | permissions | permissions: write-all gives the GITHUB_TOKEN write access to every scope. |
| permissions-missing | warning | permissions | Neither the workflow nor every job declares permissions:, so the GITHUB_TOKEN keeps its default (possibly write) scopes. |
| permissions-broad-write | warning | permissions | A sensitive write permission (contents, packages, id-token or security-events) is granted to the whole workflow or to a job in a workflow with pull request triggers. |
| secrets-inherit | warning | secrets | secrets: inherit passes every repository secret to a reusable workflow. |
| secrets-tojson | error | secrets | toJSON(secrets) exposes every secret in one value. |
| secrets-echo | error | secrets | A secret is interpolated directly into a run: script, where it can leak into logs or be altered by shell parsing. |
| hardcoded-secret | error | secrets | A value that looks like a hardcoded credential appears in env: or with:. |
| self-hosted-untrusted-trigger | warning | runners | A self-hosted runner is used in a workflow triggered by pull_request, pull_request_target or issue_comment. |
| workflow-run-unguarded | warning | triggers | A workflow_run workflow has no if: guard on the triggering run's conclusion or branch. |
| workflow-run-artifact | warning | triggers | A workflow_run workflow downloads artifacts, which may come from an untrusted run. |
| missing-timeout | warning | reliability | Job has no timeout-minutes, so a hung job can run for up to 6 hours (360 minutes). |
| checkout-persist-credentials | info | secrets | actions/checkout keeps the GITHUB_TOKEN in .git/config by default. |
| deprecated-workflow-command | warning | reliability | Deprecated workflow command ::set-output or ::save-state is used. |
| deprecated-env-command | error | reliability | Disabled workflow command ::set-env or ::add-path is used; it no longer works. |
| remote-script-pipe | error | supply-chain | A remote script is piped straight into a shell (curl | bash or wget | sh). |
| missing-concurrency | info | reliability | pull_request workflow has no concurrency group with cancel-in-progress: true. |
| continue-on-error | info | reliability | continue-on-error: true hides failures of this step or job. |
| unpinned-image | warning | supply-chain | Container or service image uses :latest or has no tag or digest. |
| if-condition-trap | warning | reliability | if: condition is a non-empty string such as 'false' or a quoted literal, which is always true. |

### Policies worth knowing

- **Pinning.** Third-party actions and reusable workflows that use a tag or branch are warnings. Actions maintained by GitHub (`actions/*` and `github/*`) on a tag or branch are info, because they are first-party but still mutable. Local actions (`./...`) and references built from expressions are not checked. A `docker://` action is flagged when it is untagged, uses `:latest`, or is not pinned; a digest is accepted.
- **Injection.** Untrusted contexts include issue, pull request, comment, review, discussion and commit text, branch names such as `github.head_ref`, and page names. Passing the value through `env:` and using the environment variable in the script is the suggested fix.
- **Permissions.** A sensitive write scope (`contents`, `packages`, `id-token`, `security-events`) at the top level is always a warning. On a job it is a warning only when the workflow has a pull request or `issue_comment` trigger. A missing `permissions:` block is reported once per job that has none when the workflow has no top-level block.
- **YAML.** The loader follows YAML 1.2 core types, so the key `on` stays the string `on` instead of becoming a boolean.

## Limits

- flowaudit reads the workflow YAML only. It does not download actions, resolve composite actions, or follow reusable workflows into other repositories.
- It does not evaluate expressions or run scripts. Injection detection is based on known untrusted contexts, so an unusual context may be missed and a value that is safe in a particular repository may still be flagged.
- Hardcoded secret detection looks for token-shaped values and secret-like key names. It can miss unusual credentials and can flag test values that look real.
- Action metadata files (`action.yml`) and organization policy settings are out of scope.
- Passing flowaudit does not prove a workflow is secure; review workflows that handle untrusted input by hand too.

## Browser demo

The [demo page](https://shaikbasha1437.github.io/flowaudit/) is a JavaScript port of the auditor. It opens with the vulnerable sample, has presets for the vulnerable, hardened, `pull_request_target` and `workflow_run` samples, filters findings by severity, jumps to a line when you select its line number, and copies the Markdown report. It uses [js-yaml](https://github.com/nodeca/js-yaml) (MIT) to read YAML. Parity tests run the same workflows through Python and JavaScript and require identical findings and reports.

## Development

```bash
pip install -e ".[test]"
ruff check src tests scripts && ruff format --check src tests scripts
pytest --cov
python scripts/build_demo_data.py   # regenerate docs/rules.js and docs/samples.js
```

## License

MIT
