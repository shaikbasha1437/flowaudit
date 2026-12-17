"""The rule catalog: stable ids, severities, categories, descriptions and fixes."""

from __future__ import annotations

from typing import Any

SEVERITIES = ("error", "warning", "info")
SEV_ORDER = {"error": 0, "warning": 1, "info": 2}

# id, severity, category, description, fix
_RULES: list[tuple[str, str, str, str, str]] = [
    (
        "template-injection",
        "error",
        "injection",
        "Untrusted ${{ }} expression is interpolated directly into a run: script.",
        "Pass the value through env: and use the environment variable in the script, "
        'for example env: { TITLE: "${{ github.event.issue.title }}" } and run: echo "$TITLE".',
    ),
    (
        "github-env-injection",
        "error",
        "injection",
        "Untrusted ${{ }} expression is written to $GITHUB_ENV or $GITHUB_PATH.",
        "Pass the value through env: and write the environment variable, or avoid storing "
        "untrusted text in GITHUB_ENV/GITHUB_PATH.",
    ),
    (
        "pull-request-target-checkout",
        "error",
        "triggers",
        "A pull_request_target workflow checks out the untrusted pull request head.",
        "Do not check out pull request head code in pull_request_target. Use the pull_request "
        "trigger, or check out the base commit and treat PR data as text only.",
    ),
    (
        "unpinned-action",
        "warning",
        "supply-chain",
        "Third-party action or reusable workflow is pinned to a mutable tag or branch.",
        "Pin to a full 40-character commit SHA, for example uses: owner/action@<sha> # v1.2.3.",
    ),
    (
        "unpinned-first-party-action",
        "info",
        "supply-chain",
        "Action maintained by GitHub (actions/* or github/*) is pinned to a mutable tag or branch.",
        "For the strongest supply-chain guarantee, pin to a full 40-character commit SHA.",
    ),
    (
        "unpinned-docker-action",
        "warning",
        "supply-chain",
        "docker:// action uses a floating tag (:latest), no tag, or no digest.",
        "Pin the image by digest, for example uses: docker://alpine@sha256:<digest>.",
    ),
    (
        "permissions-write-all",
        "error",
        "permissions",
        "permissions: write-all gives the GITHUB_TOKEN write access to every scope.",
        "Set permissions: { contents: read } at the top level and grant writes only to the jobs "
        "that need them.",
    ),
    (
        "permissions-missing",
        "warning",
        "permissions",
        "Neither the workflow nor every job declares permissions:, so the GITHUB_TOKEN keeps its "
        "default (possibly write) scopes.",
        "Add a top-level permissions: { contents: read } block, or permissions: on every job.",
    ),
    (
        "permissions-broad-write",
        "warning",
        "permissions",
        "A sensitive write permission (contents, packages, id-token or security-events) is granted "
        "to the whole workflow or to a job in a workflow with pull request triggers.",
        "Grant write permissions only on the job that needs them, and avoid write permissions in "
        "workflows triggered by pull requests.",
    ),
    (
        "secrets-inherit",
        "warning",
        "secrets",
        "secrets: inherit passes every repository secret to a reusable workflow.",
        "Pass only the secrets the called workflow needs, by name.",
    ),
    (
        "secrets-tojson",
        "error",
        "secrets",
        "toJSON(secrets) exposes every secret in one value.",
        "Reference each secret by name, for example ${{ secrets.DEPLOY_KEY }}, and only where needed.",
    ),
    (
        "secrets-echo",
        "error",
        "secrets",
        "A secret is interpolated directly into a run: script, where it can leak into logs or be "
        "altered by shell parsing.",
        "Pass the secret through env: and read the environment variable inside the script.",
    ),
    (
        "hardcoded-secret",
        "error",
        "secrets",
        "A value that looks like a hardcoded credential appears in env: or with:.",
        "Store the credential as a GitHub Actions secret and reference it with ${{ secrets.NAME }}.",
    ),
    (
        "self-hosted-untrusted-trigger",
        "warning",
        "runners",
        "A self-hosted runner is used in a workflow triggered by pull_request, "
        "pull_request_target or issue_comment.",
        "Use GitHub-hosted runners for workflows that untrusted users can trigger, or restrict "
        "who can trigger the workflow.",
    ),
    (
        "workflow-run-unguarded",
        "warning",
        "triggers",
        "A workflow_run workflow has no if: guard on the triggering run's conclusion or branch.",
        "Guard jobs with if: ${{ github.event.workflow_run.conclusion == 'success' }} and check "
        "github.event.workflow_run.head_branch where it matters.",
    ),
    (
        "workflow-run-artifact",
        "warning",
        "triggers",
        "A workflow_run workflow downloads artifacts, which may come from an untrusted run.",
        "Treat downloaded artifacts as untrusted data: never execute them, and validate their "
        "contents before use.",
    ),
    (
        "missing-timeout",
        "warning",
        "reliability",
        "Job has no timeout-minutes, so a hung job can run for up to 6 hours (360 minutes).",
        "Add timeout-minutes: 15 (or another sensible limit) to the job.",
    ),
    (
        "checkout-persist-credentials",
        "info",
        "secrets",
        "actions/checkout keeps the GITHUB_TOKEN in .git/config by default.",
        "Add with: { persist-credentials: false } unless a later step pushes with git.",
    ),
    (
        "deprecated-workflow-command",
        "warning",
        "reliability",
        "Deprecated workflow command ::set-output or ::save-state is used.",
        'Write to the environment files instead: echo "name=value" >> "$GITHUB_OUTPUT" or '
        '>> "$GITHUB_STATE".',
    ),
    (
        "deprecated-env-command",
        "error",
        "reliability",
        "Disabled workflow command ::set-env or ::add-path is used; it no longer works.",
        'Write to the environment files instead: echo "name=value" >> "$GITHUB_ENV" or '
        'echo "path" >> "$GITHUB_PATH".',
    ),
    (
        "remote-script-pipe",
        "error",
        "supply-chain",
        "A remote script is piped straight into a shell (curl | bash or wget | sh).",
        "Download the script, verify a checksum or signature, then run it; or vendor the script.",
    ),
    (
        "missing-concurrency",
        "info",
        "reliability",
        "pull_request workflow has no concurrency group with cancel-in-progress: true.",
        "Add concurrency: { group: '${{ github.workflow }}-${{ github.ref }}', "
        "cancel-in-progress: true } so superseded runs are cancelled.",
    ),
    (
        "continue-on-error",
        "info",
        "reliability",
        "continue-on-error: true hides failures of this step or job.",
        "Remove continue-on-error unless the failure is intentionally ignored, and say why in a "
        "comment.",
    ),
    (
        "unpinned-image",
        "warning",
        "supply-chain",
        "Container or service image uses :latest or has no tag or digest.",
        "Pin the image to a version tag or, better, a digest (image@sha256:<digest>).",
    ),
    (
        "if-condition-trap",
        "warning",
        "reliability",
        "if: condition is a non-empty string such as 'false' or a quoted literal, which is always "
        "true.",
        "Write the condition as a boolean or expression without extra quotes, for example "
        "if: false or if: ${{ github.ref == 'refs/heads/main' }}.",
    ),
]

RULES: dict[str, dict[str, str]] = {
    r[0]: {"id": r[0], "severity": r[1], "category": r[2], "description": r[3], "fix": r[4]}
    for r in _RULES
}


def rule_list() -> list[dict[str, Any]]:
    """The catalog as a list of dicts, in catalog order."""
    return [dict(RULES[k]) for k in RULES]
