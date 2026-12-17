"""Behaviour of each rule, including cases that must NOT be reported."""

from __future__ import annotations

import pytest

from flowaudit.audit import audit_text
from flowaudit.loader import WorkflowError
from flowaudit.rules import rule_list
from helpers import HEAD, JOB, findings_of, rules_of, wf

E = "$" + "{{"


def expr(body: str) -> str:
    return E + " " + body + " }}"


# ---- catalog ------------------------------------------------------------------------------------


def test_catalog_shape():
    rules = rule_list()
    assert len(rules) == 25
    assert len({r["id"] for r in rules}) == 25
    for r in rules:
        assert r["severity"] in ("error", "warning", "info")
        assert r["category"] and r["description"] and r["fix"]
    counts = {s: sum(1 for r in rules if r["severity"] == s) for s in ("error", "warning", "info")}
    assert counts == {"error": 9, "warning": 12, "info": 4}


# ---- injection ----------------------------------------------------------------------------------

UNTRUSTED = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.commits[0].message",
    "github.event.commits[*].message",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.head_ref",
    "github.event.pages[0].page_name",
    "github.event.pages[*].page_name",
]


@pytest.mark.parametrize("ctx", UNTRUSTED)
def test_untrusted_context_in_run_is_injection(ctx):
    text = wf('      - run: echo "' + expr(ctx) + '"\n')
    assert "template-injection" in rules_of(text)


@pytest.mark.parametrize(
    "ctx",
    [
        "github.sha",
        "github.repository",
        "github.event.pull_request.number",
        "github.event.issue.number",
        "matrix.os",
        "env.TITLE",
        "steps.x.outputs.y",
        "github.run_id",
        "github.event.pull_request.head.sha",
        "inputs.name",
    ],
)
def test_trusted_context_in_run_is_not_injection(ctx):
    text = wf('      - run: echo "' + expr(ctx) + '"\n')
    assert "template-injection" not in rules_of(text)


def test_injection_inside_function_call_and_case_insensitive():
    text = wf("      - run: echo " + expr('format("{0}", GitHub.Event.Issue.Title)') + "\n")
    assert "template-injection" in rules_of(text)


def test_env_indirection_is_safe():
    text = wf(
        "      - env:\n"
        "          TITLE: " + expr("github.event.issue.title") + "\n"
        '        run: echo "$TITLE"\n'
    )
    assert "template-injection" not in rules_of(text)


def test_injection_in_block_scalar_reports_expression_line():
    target = '          echo "' + expr("github.head_ref") + '"'
    text = wf("      - run: |\n          echo start\n" + target + "\n          echo end\n")
    f = [x for x in findings_of(text) if x["rule"] == "template-injection"]
    assert len(f) == 1
    assert f[0]["line"] == text.splitlines().index(target) + 1


def test_injection_in_folded_and_quoted_scalars():
    text = wf(
        "      - run: >-\n"
        '          echo "' + expr("github.head_ref") + '"\n'
        "      - run: 'echo \"" + expr("github.head_ref") + "\"'\n"
    )
    assert rules_of(text).count("template-injection") == 2


def test_two_expressions_on_one_line():
    text = wf(
        '      - run: echo "'
        + expr("github.head_ref")
        + " "
        + expr("github.event.issue.title")
        + '"\n'
    )
    assert rules_of(text).count("template-injection") == 2


@pytest.mark.parametrize(
    "var", ["GITHUB_ENV", "GITHUB_PATH", '"$GITHUB_ENV"', "$" + "{GITHUB_PATH}"]
)
def test_untrusted_write_to_env_files(var):
    text = wf('      - run: echo "X=' + expr("github.head_ref") + '" >> ' + var + "\n")
    got = rules_of(text)
    assert "github-env-injection" in got and "template-injection" in got


def test_env_file_write_with_env_indirection_is_safe():
    text = wf(
        "      - env:\n"
        "          REF: " + expr("github.head_ref") + "\n"
        '        run: echo "X=$REF" >> "$GITHUB_ENV"\n'
    )
    assert "github-env-injection" not in rules_of(text)


def test_env_file_mention_on_other_line_is_not_env_injection():
    text = wf(
        "      - run: |\n"
        '          echo "' + expr("github.head_ref") + '"\n'
        '          echo "A=b" >> "$GITHUB_ENV"\n'
    )
    got = rules_of(text)
    assert "template-injection" in got and "github-env-injection" not in got


def test_similar_names_do_not_match_untrusted():
    text = wf(
        '      - run: echo "' + expr("github.head_refx") + " " + expr("mygithub.head_ref") + '"\n'
    )
    assert "template-injection" not in rules_of(text)


# ---- pull_request_target ------------------------------------------------------------------------

PRT = "on: pull_request_target\npermissions:\n  contents: read\n"


@pytest.mark.parametrize(
    "ref",
    [
        expr("github.event.pull_request.head.sha"),
        expr("github.event.pull_request.head.ref"),
        expr("github.head_ref"),
    ],
)
def test_pr_target_checkout_of_head(ref):
    text = wf(
        "      - uses: actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab\n"
        "        with:\n"
        "          ref: " + ref + "\n"
        "          persist-credentials: false\n",
        head=PRT,
    )
    assert "pull-request-target-checkout" in rules_of(text)


def test_pr_target_checkout_repository_of_head():
    text = wf(
        "      - uses: actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab\n"
        "        with:\n"
        "          repository: " + expr("github.event.pull_request.head.repo.full_name") + "\n"
        "          persist-credentials: false\n",
        head=PRT,
    )
    assert "pull-request-target-checkout" in rules_of(text)


def test_pr_target_checkout_of_base_is_fine():
    text = wf(
        "      - uses: actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab\n"
        "        with:\n"
        "          persist-credentials: false\n",
        head=PRT,
    )
    assert "pull-request-target-checkout" not in rules_of(text)


def test_pull_request_checkout_of_head_is_fine():
    text = wf(
        "      - uses: actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab\n"
        "        with:\n"
        "          ref: " + expr("github.event.pull_request.head.sha") + "\n"
        "          persist-credentials: false\n",
    )
    assert "pull-request-target-checkout" not in rules_of(text)


# ---- pinning ------------------------------------------------------------------------------------

SHA = "8e5e7e5ab8b370d6c329ec480221332ada57f0ab"


@pytest.mark.parametrize("ref", ["v2", "main", "master", "v1.2.3", "8e5e7e5", ""])
def test_third_party_mutable_refs(ref):
    uses = "vendor/tool" + (f"@{ref}" if ref else "")
    assert "unpinned-action" in rules_of(wf(f"      - uses: {uses}\n"))


def test_third_party_sha_is_pinned():
    assert "unpinned-action" not in rules_of(wf(f"      - uses: vendor/tool@{SHA}\n"))


def test_sha_must_be_40_hex():
    assert "unpinned-action" in rules_of(wf(f"      - uses: vendor/tool@{SHA}ab\n"))
    assert "unpinned-action" in rules_of(
        wf("      - uses: vendor/tool@ze5e7e5ab8b370d6c329ec480221332ada57f0ab\n")
    )


@pytest.mark.parametrize(
    "uses", ["actions/checkout@v4", "github/codeql-action/init@v3", "actions/checkout"]
)
def test_first_party_mutable_is_info(uses):
    f = [
        x
        for x in findings_of(wf(f"      - uses: {uses}\n"))
        if x["rule"] == "unpinned-first-party-action"
    ]
    assert len(f) == 1 and f[0]["severity"] == "info"


def test_first_party_sha_ok():
    text = wf(
        f"      - uses: actions/checkout@{SHA}\n        with:\n          persist-credentials: false\n"
    )
    assert rules_of(text) == []


@pytest.mark.parametrize("uses", ["./local-action", "./.github/actions/x", "../shared/action"])
def test_local_actions_ignored(uses):
    assert rules_of(wf(f"      - uses: {uses}\n")) == []


def test_expression_ref_ignored():
    assert rules_of(wf("      - uses: vendor/tool@" + expr("matrix.v") + "\n")) == []


@pytest.mark.parametrize(
    "img", ["alpine", "alpine:latest", "registry.example.com/org/img:latest", "localhost:5000/img"]
)
def test_docker_floating(img):
    assert "unpinned-docker-action" in rules_of(wf(f"      - uses: docker://{img}\n"))


@pytest.mark.parametrize(
    "img", ["alpine:3.19", "alpine@sha256:" + "a" * 64, "registry.example.com/org/img:1.2.3"]
)
def test_docker_pinned(img):
    assert "unpinned-docker-action" not in rules_of(wf(f"      - uses: docker://{img}\n"))


def test_reusable_workflow_pinning():
    text = (
        HEAD
        + "jobs:\n  a:\n    uses: vendor/wf/.github/workflows/x.yml@main\n"
        + "  b:\n    uses: vendor/wf/.github/workflows/x.yml@"
        + SHA
        + "\n"
        + "  c:\n    uses: ./.github/workflows/local.yml\n"
    )
    f = [x for x in findings_of(text) if x["rule"] == "unpinned-action"]
    assert len(f) == 1 and "x.yml@main" in f[0]["message"]


# ---- permissions --------------------------------------------------------------------------------


def test_write_all_top_and_job():
    text = (
        "on: push\npermissions: write-all\njobs:\n  a:\n" + JOB + "    steps:\n      - run: echo\n"
    )
    assert rules_of(text) == ["permissions-write-all"]
    text = (
        HEAD + "jobs:\n  a:\n" + JOB + "    permissions: write-all\n    steps:\n      - run: echo\n"
    )
    assert rules_of(text) == ["permissions-write-all"]


def test_missing_permissions_per_job():
    text = (
        "on: push\njobs:\n  a:\n"
        + JOB
        + "    steps:\n      - run: echo\n  b:\n"
        + JOB
        + "    permissions:\n      contents: read\n    steps:\n      - run: echo\n"
    )
    f = [x for x in findings_of(text) if x["rule"] == "permissions-missing"]
    assert len(f) == 1 and "'a'" in f[0]["message"]


def test_missing_permissions_when_no_jobs():
    text = "on: push\njobs: {}\n"
    assert "permissions-missing" in rules_of(text)


def test_top_level_permissions_cover_jobs():
    text = (
        "on: push\npermissions: read-all\njobs:\n  a:\n" + JOB + "    steps:\n      - run: echo\n"
    )
    assert "permissions-missing" not in rules_of(text)


def test_null_permissions_counts_as_present():
    text = "on: push\npermissions:\njobs:\n  a:\n" + JOB + "    steps:\n      - run: echo\n"
    assert "permissions-missing" not in rules_of(text)


@pytest.mark.parametrize("scope", ["contents", "packages", "id-token", "security-events"])
def test_top_level_broad_write(scope):
    text = (
        f"on: push\npermissions:\n  {scope}: write\njobs:\n  a:\n"
        + JOB
        + "    steps:\n      - run: echo\n"
    )
    assert "permissions-broad-write" in rules_of(text)


def test_other_write_scopes_not_flagged_at_top():
    text = (
        "on: push\npermissions:\n  issues: write\n  contents: read\njobs:\n  a:\n"
        + JOB
        + "    steps:\n      - run: echo\n"
    )
    assert "permissions-broad-write" not in rules_of(text)


def test_job_level_write_ok_on_push_but_not_on_pull_request():
    body = (
        "jobs:\n  a:\n"
        + JOB
        + "    permissions:\n      contents: write\n    steps:\n      - run: echo\n"
    )
    assert "permissions-broad-write" not in rules_of("on: push\n" + body)
    text = "on: pull_request\nconcurrency:\n  group: g\n  cancel-in-progress: true\n" + body
    assert "permissions-broad-write" in rules_of(text)


def test_job_level_write_flagged_on_pr_target():
    text = (
        "on: [pull_request_target]\npermissions:\n  contents: read\njobs:\n  a:\n"
        + JOB
        + "    permissions:\n      id-token: write\n    steps:\n      - run: echo\n"
    )
    assert "permissions-broad-write" in rules_of(text)


# ---- secrets ------------------------------------------------------------------------------------


def test_secrets_inherit():
    text = HEAD + "jobs:\n  a:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n"
    assert "secrets-inherit" in rules_of(text)
    text = HEAD + "jobs:\n  a:\n    uses: ./.github/workflows/x.yml\n    secrets:\n      k: v\n"
    assert "secrets-inherit" not in rules_of(text)


@pytest.mark.parametrize(
    "where",
    [
        "      - run: echo '" + E + " toJSON(secrets) }}'\n",
        "      - env:\n          ALL: " + E + " toJSON(secrets) }}\n        run: ./x.sh\n",
        "      - uses: ./a\n        with:\n          all: " + E + " toJSON( secrets ) }}\n",
    ],
)
def test_tojson_secrets(where):
    assert "secrets-tojson" in rules_of(wf(where))


def test_tojson_secrets_not_double_reported_as_echo():
    text = wf("      - run: echo '" + E + " toJSON(secrets) }}'\n")
    got = rules_of(text)
    assert got.count("secrets-tojson") == 1 and "secrets-echo" not in got


def test_secret_in_run():
    text = wf("      - run: echo '" + E + " secrets.DEPLOY_KEY }}'\n")
    assert "secrets-echo" in rules_of(text)


def test_secret_in_env_is_fine():
    text = wf(
        "      - env:\n          K: " + E + " secrets.DEPLOY_KEY }}\n        run: ./deploy.sh\n"
    )
    assert "secrets-echo" not in rules_of(text)


def test_github_token_secret_in_run():
    text = wf(
        "      - run: curl -H 'token " + E + " secrets.GITHUB_TOKEN }}' https://api.example.com\n"
    )
    assert "secrets-echo" in rules_of(text)


@pytest.mark.parametrize(
    "line",
    [
        "  DEPLOY_PASSWORD: fake-deploy-pass-123",
        "  API_TOKEN: abcdefghijkl",
        "  MY_SECRET: 'quoted-secret-value'",
        '  ACCESS_KEY_ID: "notarealkey12345"',
    ],
)
def test_hardcoded_secret_by_key_name(line):
    text = (
        "on: push\npermissions:\n  contents: read\nenv:\n"
        + line
        + "\njobs:\n  a:\n"
        + JOB
        + "    steps:\n      - run: echo\n"
    )
    assert "hardcoded-secret" in rules_of(text)


@pytest.mark.parametrize(
    "line",
    [
        "  DEPLOY_PASSWORD: " + E + " secrets.DEPLOY_PASSWORD }}",
        "  API_TOKEN: short",
        "  API_TOKEN: changeme",
        "  API_TOKEN: <your token>",
        "  API_TOKEN: " + E + " env.X }}",
        "  NODE_ENV: production-mode-value",
        "  MESSAGE: some words here that are long",
        "  COUNT: 123456789",
        "  FLAG: true",
    ],
)
def test_not_hardcoded_secret(line):
    text = (
        "on: push\npermissions:\n  contents: read\nenv:\n"
        + line
        + "\njobs:\n  a:\n"
        + JOB
        + "    steps:\n      - run: echo\n"
    )
    assert "hardcoded-secret" not in rules_of(text)


@pytest.mark.parametrize(
    "value",
    [
        "gh" + "p_" + "a" * 36,
        "github" + "_pat_" + "b" * 30,
        "AK" + "IA" + "A" * 16,
        "xo" + "xb-" + "1" * 12,
        "s" + "k-" + "c" * 24,
    ],
)
def test_hardcoded_token_shapes_in_with(value):
    text = wf("      - uses: ./a\n        with:\n          key: " + value + "\n")
    assert "hardcoded-secret" in rules_of(text)


def test_hardcoded_in_step_env_and_job_env():
    text = wf("      - env:\n          MY_TOKEN: abcdefghijkl\n        run: echo\n")
    assert "hardcoded-secret" in rules_of(text)
    text = wf("      - run: echo\n", job_extra="    env:\n      DB_PASSWORD: abcdefghijkl\n")
    assert "hardcoded-secret" in rules_of(text)


# ---- runners and triggers -----------------------------------------------------------------------

PR_CONC = "concurrency:\n  group: g\n  cancel-in-progress: true\n"


@pytest.mark.parametrize("trig", ["pull_request", "pull_request_target", "issue_comment"])
@pytest.mark.parametrize(
    "runs",
    [
        "self-hosted",
        "[self-hosted, linux]",
        "[linux, self-hosted]",
        "{ labels: [self-hosted, x64] }",
        "{ labels: self-hosted }",
    ],
)
def test_self_hosted_on_untrusted_triggers(trig, runs):
    text = (
        f"on: {trig}\npermissions:\n  contents: read\n"
        + PR_CONC
        + f"jobs:\n  a:\n    runs-on: {runs}\n    timeout-minutes: 5\n    steps:\n      - run: echo\n"
    )
    assert "self-hosted-untrusted-trigger" in rules_of(text)


def test_runner_group_on_untrusted_trigger():
    text = (
        "on: pull_request\npermissions:\n  contents: read\n"
        + PR_CONC
        + "jobs:\n  a:\n    runs-on:\n      group: my-group\n    timeout-minutes: 5\n    steps:\n      - run: echo\n"
    )
    assert "self-hosted-untrusted-trigger" in rules_of(text)


def test_self_hosted_on_push_ok_and_hosted_on_pr_ok():
    text = "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: self-hosted\n    timeout-minutes: 5\n    steps:\n      - run: echo\n"
    assert "self-hosted-untrusted-trigger" not in rules_of(text)
    text = (
        "on: pull_request\npermissions:\n  contents: read\n"
        + PR_CONC
        + "jobs:\n  a:\n"
        + JOB
        + "    steps:\n      - run: echo\n"
    )
    assert "self-hosted-untrusted-trigger" not in rules_of(text)


WR = "on:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\npermissions:\n  contents: read\n"


def test_workflow_run_unguarded():
    text = WR + "jobs:\n  a:\n" + JOB + "    steps:\n      - run: echo\n"
    assert "workflow-run-unguarded" in rules_of(text)


@pytest.mark.parametrize(
    "cond",
    [
        expr("github.event.workflow_run.conclusion == 'success'"),
        "github.event.workflow_run.head_branch == 'main'",
    ],
)
def test_workflow_run_guarded_on_job_or_step(cond):
    text = WR + "jobs:\n  a:\n" + JOB + f"    if: {cond}\n    steps:\n      - run: echo\n"
    assert "workflow-run-unguarded" not in rules_of(text)
    text = WR + "jobs:\n  a:\n" + JOB + f"    steps:\n      - if: {cond}\n        run: echo\n"
    assert "workflow-run-unguarded" not in rules_of(text)


def test_workflow_run_artifact_download():
    text = WR + "jobs:\n  a:\n" + JOB + "    steps:\n      - uses: actions/download-artifact@v4\n"
    assert "workflow-run-artifact" in rules_of(text)
    text = HEAD + "jobs:\n  a:\n" + JOB + "    steps:\n      - uses: actions/download-artifact@v4\n"
    assert "workflow-run-artifact" not in rules_of(text)


def test_workflow_run_rules_not_applied_elsewhere():
    assert "workflow-run-unguarded" not in rules_of(wf("      - run: echo\n"))


# ---- reliability --------------------------------------------------------------------------------


def test_missing_timeout_and_reusable_jobs_exempt():
    text = (
        HEAD
        + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n  b:\n    uses: ./x.yml\n"
    )
    f = [x for x in findings_of(text) if x["rule"] == "missing-timeout"]
    assert len(f) == 1 and "'a'" in f[0]["message"]


def test_checkout_persist_credentials():
    base = "      - uses: actions/checkout@" + SHA + "\n"
    assert "checkout-persist-credentials" in rules_of(wf(base))
    assert "checkout-persist-credentials" in rules_of(
        wf(base + "        with:\n          persist-credentials: true\n")
    )
    assert "checkout-persist-credentials" not in rules_of(
        wf(base + "        with:\n          persist-credentials: false\n")
    )
    assert "checkout-persist-credentials" not in rules_of(
        wf(base + '        with:\n          persist-credentials: "false"\n')
    )
    assert "checkout-persist-credentials" not in rules_of(wf("      - uses: ./checkout\n"))


@pytest.mark.parametrize(
    "cmd,rule",
    [
        ("set-output", "deprecated-workflow-command"),
        ("save-state", "deprecated-workflow-command"),
        ("set-env", "deprecated-env-command"),
        ("add-path", "deprecated-env-command"),
    ],
)
def test_deprecated_commands(cmd, rule):
    text = wf(f'      - run: echo "::{cmd} name=x::y"\n')
    f = [x for x in findings_of(text) if x["rule"] == rule]
    assert len(f) == 1
    assert f[0]["severity"] == ("error" if rule == "deprecated-env-command" else "warning")


def test_deprecated_command_line_in_block():
    target = "          echo '::set-output name=a::b'"
    text = wf("      - run: |\n          echo one\n" + target + "\n")
    f = [x for x in findings_of(text) if x["rule"] == "deprecated-workflow-command"]
    assert f[0]["line"] == text.splitlines().index(target) + 1


def test_modern_env_files_ok():
    text = wf('      - run: echo "a=b" >> "$GITHUB_OUTPUT"\n')
    assert rules_of(text) == []


@pytest.mark.parametrize(
    "cmd",
    [
        "curl -sSL https://get.example.com/i.sh | bash",
        "wget -qO- https://get.example.com/i.sh | sh",
        "curl https://get.example.com/i.sh | sudo bash",
        "curl -fsSL https://get.example.com/i | /bin/sh",
        "wget -qO- https://get.example.com/i | zsh",
    ],
)
def test_remote_script_pipe(cmd):
    assert "remote-script-pipe" in rules_of(wf(f"      - run: {cmd}\n"))


@pytest.mark.parametrize(
    "cmd",
    [
        "curl -sSL https://get.example.com/i.sh -o i.sh",
        "curl https://example.com | grep bash",
        "cat script.sh | bash",
    ],
)
def test_not_remote_script_pipe(cmd):
    assert "remote-script-pipe" not in rules_of(wf(f"      - run: {cmd}\n"))


PR_HEAD = "on: pull_request\npermissions:\n  contents: read\n"


def test_missing_concurrency():
    body = "jobs:\n  a:\n" + JOB + "    steps:\n      - run: echo\n"
    assert "missing-concurrency" in rules_of(PR_HEAD + body)
    assert "missing-concurrency" in rules_of(PR_HEAD + "concurrency:\n  group: g\n" + body)
    assert "missing-concurrency" in rules_of(PR_HEAD + "concurrency: g\n" + body)
    assert "missing-concurrency" in rules_of(
        PR_HEAD + "concurrency:\n  group: g\n  cancel-in-progress: false\n" + body
    )
    assert "missing-concurrency" not in rules_of(
        PR_HEAD + "concurrency:\n  group: g\n  cancel-in-progress: true\n" + body
    )
    assert "missing-concurrency" not in rules_of(HEAD + body)


def test_continue_on_error():
    text = wf(
        "      - continue-on-error: true\n        run: echo\n      - continue-on-error: false\n        run: echo\n"
    )
    assert rules_of(text).count("continue-on-error") == 1
    text = (
        HEAD
        + "jobs:\n  a:\n"
        + JOB
        + "    continue-on-error: true\n    steps:\n      - run: echo\n"
    )
    assert rules_of(text).count("continue-on-error") == 1


@pytest.mark.parametrize(
    "img", ["node:latest", "node", "registry.example.com/o/i", "localhost:5000/x"]
)
def test_unpinned_container_and_service(img):
    text = HEAD + "jobs:\n  a:\n" + JOB + f"    container: {img}\n    steps:\n      - run: echo\n"
    assert "unpinned-image" in rules_of(text)
    text = (
        HEAD
        + "jobs:\n  a:\n"
        + JOB
        + f"    container:\n      image: {img}\n    steps:\n      - run: echo\n"
    )
    assert "unpinned-image" in rules_of(text)
    text = (
        HEAD
        + "jobs:\n  a:\n"
        + JOB
        + f"    services:\n      db:\n        image: {img}\n    steps:\n      - run: echo\n"
    )
    assert "unpinned-image" in rules_of(text)
    text = (
        HEAD
        + "jobs:\n  a:\n"
        + JOB
        + f"    services:\n      db: {img}\n    steps:\n      - run: echo\n"
    )
    assert "unpinned-image" in rules_of(text)


@pytest.mark.parametrize("img", ["node:22", "node@sha256:" + "b" * 64, expr("matrix.image")])
def test_pinned_container(img):
    text = HEAD + "jobs:\n  a:\n" + JOB + f"    container: {img}\n    steps:\n      - run: echo\n"
    assert "unpinned-image" not in rules_of(text)


@pytest.mark.parametrize(
    "cond",
    [
        '"false"',
        "'true'",
        '"FALSE"',
        expr("'false'"),
        expr('"yes"'),
        "\"'" + expr("github.ref") + "'\"",
    ],
)
def test_if_traps(cond):
    text = wf("      - if: " + cond + "\n        run: echo\n")
    assert "if-condition-trap" in rules_of(text)
    text = HEAD + "jobs:\n  a:\n" + JOB + "    if: " + cond + "\n    steps:\n      - run: echo\n"
    assert "if-condition-trap" in rules_of(text)


@pytest.mark.parametrize(
    "cond",
    [
        "false",
        "true",
        "success()",
        expr("false"),
        expr("github.ref == 'refs/heads/main'"),
        "github.event_name == 'push'",
        expr("!cancelled()"),
        "\"github.ref == 'refs/heads/main'\"",
    ],
)
def test_if_ok(cond):
    text = wf("      - if: " + cond + "\n        run: echo\n")
    assert "if-condition-trap" not in rules_of(text)


# ---- suppression --------------------------------------------------------------------------------


def test_inline_ignore_same_line_and_next_line():
    text = wf(
        "      - uses: vendor/a@v1  # flowaudit-ignore: unpinned-action\n"
        "      # flowaudit-ignore-next-line: unpinned-action\n"
        "      - uses: vendor/b@v1\n"
        "      - uses: vendor/c@v1\n"
    )
    r = audit_text(text, "w.yml")
    assert [f["rule"] for f in r["findings"]] == ["unpinned-action"]
    assert sorted(f["suppressed_by"] for f in r["suppressed"]) == [
        "ignore comment",
        "ignore-next-line comment",
    ]


def test_ignore_without_rule_suppresses_all_on_line():
    text = wf("      - uses: actions/checkout@v4  # flowaudit-ignore\n")
    r = audit_text(text, "w.yml")
    assert r["findings"] == []
    assert len(r["suppressed"]) == 2


def test_ignore_multiple_rules_and_unknown_rule_warning():
    text = wf(
        "      - uses: actions/checkout@v4  # flowaudit-ignore: unpinned-first-party-action, checkout-persist-credentials\n"
        "      - run: echo  # flowaudit-ignore: no-such-rule\n"
    )
    r = audit_text(text, "w.yml")
    assert r["findings"] == []
    assert r["warnings"] == ["line 10: unknown rule 'no-such-rule' in suppression comment"]


def test_ignore_does_not_apply_to_other_lines_or_rules():
    text = wf(
        "      - uses: vendor/a@v1  # flowaudit-ignore: missing-timeout\n"
        "      # flowaudit-ignore-next-line: unpinned-action\n"
        "\n"
        "      - uses: vendor/b@v1\n"
    )
    assert rules_of(text).count("unpinned-action") == 2


def test_comment_markers_inside_strings_and_block_scalars_are_not_directives():
    text = wf(
        "      - run: |\n"
        "          # flowaudit-ignore: remote-script-pipe\n"
        "          curl -s https://x.example.com/i.sh | sh\n"
        "      - run: 'echo \"# flowaudit-ignore: remote-script-pipe\"'\n"
    )
    r = audit_text(text, "w.yml")
    assert [f["rule"] for f in r["findings"]] == ["remote-script-pipe"]
    assert r["suppressed"] == []


def test_hash_inside_quotes_before_comment():
    text = wf(
        '      - name: "a # b"\n        uses: vendor/a@v1  # flowaudit-ignore: unpinned-action\n'
    )
    assert rules_of(text) == []


def test_cli_ignore_marks_suppressed_by_flag():
    text = wf("      - uses: vendor/a@v1\n")
    r = audit_text(text, "w.yml", {"unpinned-action"})
    assert r["findings"] == [] and r["suppressed"][0]["suppressed_by"] == "--ignore"


# ---- structure ----------------------------------------------------------------------------------


def test_trigger_forms():
    body = "jobs:\n  a:\n" + JOB + "    steps:\n      - run: echo\n"
    perms = "permissions:\n  contents: read\n"
    assert "missing-concurrency" in rules_of("on: pull_request\n" + perms + body)
    assert "missing-concurrency" in rules_of("on: [push, pull_request]\n" + perms + body)
    assert "missing-concurrency" in rules_of(
        "on:\n  pull_request:\n    branches: [main]\n" + perms + body
    )
    assert "missing-concurrency" in rules_of("'on': pull_request\n" + perms + body)
    assert "missing-concurrency" not in rules_of("permissions:\n  contents: read\n" + body)


def test_yaml_12_keeps_on_as_string_and_yes_as_string():
    text = (
        "on: push\npermissions:\n  contents: read\njobs:\n  a:\n"
        + JOB
        + "    steps:\n      - run: echo yes\n"
    )
    assert rules_of(text) == []


def test_jobs_not_mapping_is_error():
    with pytest.raises(WorkflowError):
        audit_text("on: push\njobs: [a]\n", "w.yml")


def test_non_mapping_jobs_entries_and_steps_are_skipped():
    text = (
        HEAD
        + "jobs:\n  a: just-a-string\n  b:\n"
        + JOB
        + "    steps:\n      - plain\n      - run: 5\n      - uses: 7\n"
    )
    assert rules_of(text) == []
    text = HEAD + "jobs:\n  b:\n" + JOB + "    steps: not-a-list\n"
    assert rules_of(text) == []


def test_anchors_and_aliases():
    text = (
        HEAD
        + "x-defaults: &d\n  runs-on: ubuntu-latest\n  timeout-minutes: 3\n"
        + "jobs:\n  a:\n    <<: *d\n    steps:\n      - run: echo\n"
    )
    # merge keys are kept literally (not expanded), so the job has no runs-on or timeout
    assert "missing-timeout" in rules_of(text)
    text = HEAD + "jobs:\n  a: &j\n" + JOB + "    steps:\n      - run: echo\n  b: *j\n"
    assert rules_of(text) == []


def test_findings_sorted_by_line_then_severity():
    text = wf("      - uses: actions/checkout@v4\n")
    f = findings_of(text)
    assert [x["rule"] for x in f] == ["checkout-persist-credentials", "unpinned-first-party-action"]


def test_crlf_input():
    text = wf("      - uses: vendor/a@v1\n").replace("\n", "\r\n")
    f = findings_of(text)
    assert [(x["line"], x["rule"]) for x in f] == [(9, "unpinned-action")]


def test_bom_input():
    text = "\ufeff" + wf("      - uses: vendor/a@v1\n")
    assert rules_of(text) == ["unpinned-action"]
