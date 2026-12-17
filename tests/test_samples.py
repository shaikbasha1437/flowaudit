"""The bundled samples: every planted issue is found, nothing extra, and the hardened one is clean."""

from __future__ import annotations

import io
from contextlib import redirect_stdout

from flowaudit.audit import audit_text
from flowaudit.cli import main
from flowaudit.rules import RULES
from flowaudit.samples import sample_text

# (line, rule) for every issue planted in samples/vulnerable.yml
PLANTED_VULNERABLE = [
    (4, "missing-concurrency"),
    (12, "hardcoded-secret"),
    (15, "missing-timeout"),
    (15, "permissions-missing"),
    (16, "self-hosted-untrusted-trigger"),
    (17, "continue-on-error"),
    (18, "unpinned-image"),
    (21, "unpinned-image"),
    (23, "checkout-persist-credentials"),
    (23, "unpinned-first-party-action"),
    (24, "unpinned-action"),
    (25, "unpinned-docker-action"),
    (27, "template-injection"),
    (29, "github-env-injection"),
    (29, "template-injection"),
    (31, "secrets-echo"),
    (34, "secrets-tojson"),
    (37, "deprecated-workflow-command"),
    (39, "deprecated-env-command"),
    (41, "remote-script-pipe"),
    (43, "if-condition-trap"),
    (46, "continue-on-error"),
    (49, "permissions-missing"),
    (50, "unpinned-action"),
    (51, "secrets-inherit"),
]

PLANTED_PR_TARGET = [
    (8, "permissions-write-all"),
    (11, "missing-timeout"),
    (14, "checkout-persist-credentials"),
    (16, "pull-request-target-checkout"),
    (19, "template-injection"),
    (20, "template-injection"),
    (22, "if-condition-trap"),
]

PLANTED_WORKFLOW_RUN = [
    (4, "workflow-run-unguarded"),
    (10, "permissions-broad-write"),
    (19, "unpinned-first-party-action"),
    (19, "workflow-run-artifact"),
]


def found(which: str) -> list[tuple[int, str]]:
    r = audit_text(sample_text(which), which)
    return sorted((f["line"], f["rule"]) for f in r["findings"])


def test_vulnerable_sample_finds_every_planted_issue_and_nothing_else():
    got = found("vulnerable")
    expected = sorted(PLANTED_VULNERABLE)
    print(
        f"vulnerable: planted {len(expected)}, found {len(got)}, extra {len(set(got) - set(expected))}"
    )
    assert got == expected
    assert len(expected) == 25


def test_pr_target_sample():
    assert found("pr-target") == sorted(PLANTED_PR_TARGET)


def test_workflow_run_sample():
    assert found("workflow-run") == sorted(PLANTED_WORKFLOW_RUN)


def test_hardened_sample_has_no_findings():
    r = audit_text(sample_text("hardened"), "hardened")
    print(f"hardened: {len(r['findings'])} findings")
    assert r["findings"] == []
    assert r["suppressed"] == []


def test_samples_together_exercise_every_rule():
    seen = set()
    for which in ("vulnerable", "pr-target", "workflow-run"):
        seen |= {rule for _, rule in found(which)}
    assert set(RULES) - seen == set()


def test_planted_lines_match_the_source():
    lines = sample_text("vulnerable").splitlines()
    assert "DEPLOY_PASSWORD" in lines[11]
    assert "pull_request:" in lines[4]


def test_demo_exit_codes():
    out = io.StringIO()
    with redirect_stdout(out):
        assert main(["demo"]) == 1
    assert "8 error, 12 warning, 5 info" in out.getvalue()
    out = io.StringIO()
    with redirect_stdout(out):
        assert main(["demo", "--clean"]) == 0
    assert "No issues found." in out.getvalue()
