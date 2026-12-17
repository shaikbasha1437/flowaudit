import pytest

from flowaudit.audit import audit_text
from helpers import wf

EXPR = "$" + "{{"


def ids(text, **kw):
    return [f["rule"] for f in audit_text(text, **kw)["findings"]]


def test_on_list_with_numbers():
    text = (
        "on:\n  - pull_request\n  - 5\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
        "    timeout-minutes: 5\n    steps: []\n"
    )
    assert "missing-concurrency" in ids(text)


def test_suppression_comment_with_trailing_separator():
    text = wf(
        "      - run: echo '" + EXPR + " github.event.issue.title }}'"
        "  # flowaudit-ignore: template-injection,\n"
    )
    assert "template-injection" not in ids(text)
    plain = wf("      - run: echo '" + EXPR + " github.event.issue.title }}'\n")
    assert "template-injection" in ids(plain)


def test_odd_job_shapes():
    text = (
        "on: workflow_run\npermissions:\n  contents: read\nconcurrency:\n  group: g\n"
        "  cancel-in-progress: true\njobs:\n  bad: just-a-string\n"
        "  ok:\n    if: github.event.workflow_run.conclusion == 'success'\n"
        "    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - just-a-step-string\n"
    )
    assert "workflow-run-unguarded" not in ids(text)


def test_runs_on_map_without_labels():
    base = (
        "on: pull_request\npermissions:\n  contents: read\nconcurrency:\n  group: g\n"
        "  cancel-in-progress: true\njobs:\n  a:\n    timeout-minutes: 5\n    steps: []\n"
    )
    assert "self-hosted-untrusted-trigger" in ids(base + "    runs-on:\n      group: my-group\n")
    assert "self-hosted-untrusted-trigger" not in ids(base + "    runs-on:\n      other: x\n")
    assert "self-hosted-untrusted-trigger" in ids(
        base + "    runs-on:\n      labels:\n        - self-hosted\n        - 5\n"
    )


def test_services_scalar_form():
    text = wf("", job_extra="    services:\n      db: postgres:latest\n      cache: redis:7.2\n")
    assert ids(text).count("unpinned-image") == 1


def test_quoted_scalars_with_escapes():
    text = wf(
        "      - run: 'echo ''hi'' " + EXPR + " github.event.issue.title }}'\n"
        '      - run: "echo \\"x\\" ' + EXPR + ' github.event.issue.body }}"\n'
        "      - run: echo done\n"
    )
    assert ids(text).count("template-injection") == 2


def test_unterminated_quoted_scalar_is_rejected():
    from flowaudit.loader import WorkflowError

    with pytest.raises(WorkflowError):
        audit_text("on: push\njobs:\n  a:\n    runs-on: 'ubuntu")
