from __future__ import annotations

from flowaudit.audit import audit_text


def rules_of(text: str, **kw) -> list[str]:
    return [f["rule"] for f in audit_text(text, "w.yml", **kw)["findings"]]


def findings_of(text: str, **kw) -> list[dict]:
    return audit_text(text, "w.yml", **kw)["findings"]


HEAD = "on: push\npermissions:\n  contents: read\n"
JOB = "    runs-on: ubuntu-latest\n    timeout-minutes: 10\n"


def wf(steps: str, head: str = HEAD, job_extra: str = "") -> str:
    return head + "jobs:\n  a:\n" + JOB + job_extra + "    steps:\n" + steps
