"""Render audit results as text, JSON, Markdown, SARIF or an HTML report."""

from __future__ import annotations

import html
import json
from typing import Any

from . import __version__
from .rules import SEV_ORDER, rule_list

FORMATS = ("text", "json", "markdown", "sarif", "html")
FAIL_ON = ("error", "warning", "none")
BT = chr(96)
REPO = "https://github.com/shaikbasha1437/flowaudit"


def summarize(files: list[dict]) -> dict[str, int]:
    counts = {s: 0 for s in SEV_ORDER}
    suppressed = 0
    for f in files:
        for x in f["findings"]:
            counts[x["severity"]] += 1
        suppressed += len(f["suppressed"])
    counts["suppressed"] = suppressed
    counts["files"] = len(files)
    return counts


def gate_hit(files: list[dict], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    limit = SEV_ORDER[fail_on]
    return any(SEV_ORDER[x["severity"]] <= limit for f in files for x in f["findings"])


def build_result(files: list[dict], fail_on: str) -> dict[str, Any]:
    return {
        "tool": "flowaudit",
        "version": __version__,
        "fail_on": fail_on,
        "failed": gate_hit(files, fail_on),
        "summary": summarize(files),
        "files": files,
    }


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _summary_line(s: dict[str, int]) -> str:
    return (
        f"{s['error']} error, {s['warning']} warning, {s['info']} info"
        f" in {_plural(s['files'], 'file')} ({s['suppressed']} suppressed)"
    )


def _where(f: dict) -> str:
    return f"{f['line']}:{f['column']}"


def render_text(result: dict) -> str:
    lines: list[str] = []
    for f in result["files"]:
        lines.append(f"{f['path']}")
        active = f["findings"]
        if not active:
            lines.append(
                "  No issues found." if not f["suppressed"] else "  No unsuppressed issues found."
            )
        width = max((len(x["severity"]) for x in active), default=0)
        for x in active:
            lines.append(
                f"  {_where(x):>8}  {x['severity'].upper():<{width}}  {x['rule']}  [{x['category']}]"
            )
            lines.append(f"  {'':>8}  {'':<{width}}  {x['message']}")
            lines.append(f"  {'':>8}  {'':<{width}}  Fix: {x['fix']}")
        if f["suppressed"]:
            lines.append("  Suppressed:")
            for x in f["suppressed"]:
                lines.append(
                    f"    {_where(x)}  {x['severity'].upper()}  {x['rule']}  ({x['suppressed_by']})"
                )
        for w in f["warnings"]:
            lines.append(f"  warning: {w}")
        lines.append("")
    lines.append("Summary: " + _summary_line(result["summary"]))
    verdict = "FAIL" if result["failed"] else "PASS"
    lines.append(f"Result: {verdict} (fail-on {result['fail_on']})")
    return "\n".join(lines) + "\n"


def render_json(result: dict) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False) + "\n"


def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _code(text: Any) -> str:
    return BT + _md(text).replace(BT, "'") + BT


def render_markdown(result: dict) -> str:
    s = result["summary"]
    verdict = "fail" if result["failed"] else "pass"
    lines = [
        f"## flowaudit: workflow audit ({verdict})",
        "",
        f"**{s['error']} error**, {s['warning']} warning, {s['info']} info in "
        + _plural(s["files"], "file")
        + f", {s['suppressed']} suppressed.",
        "",
    ]
    for f in result["files"]:
        lines.append(f"### {_code(f['path'])}")
        lines.append("")
        if f["findings"]:
            lines += [
                "| Severity | Rule | Category | Line | Issue | Fix |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
            for x in f["findings"]:
                lines.append(
                    f"| {x['severity']} | {_code(x['rule'])} | {x['category']} |"
                    f" {_where(x)} | {_md(x['message'])} | {_md(x['fix'])} |"
                )
        else:
            lines.append("No unsuppressed issues found.")
        if f["suppressed"]:
            lines += ["", f"Suppressed: {len(f['suppressed'])}"]
        for w in f["warnings"]:
            lines.append(f"- Warning: {_md(w)}")
        lines.append("")
    lines.append(f"Gate: {verdict} (fail-on {_code(result['fail_on'])}).")
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def render_sarif(result: dict) -> str:
    rules = [
        {
            "id": r["id"],
            "shortDescription": {"text": r["description"]},
            "helpUri": REPO + "#rules",
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"severity": r["severity"], "category": r["category"]},
        }
        for r in rule_list()
    ]
    index = {r["id"]: i for i, r in enumerate(rule_list())}
    results = []
    for f in result["files"]:
        for x in f["findings"]:
            results.append(
                {
                    "ruleId": x["rule"],
                    "ruleIndex": index[x["rule"]],
                    "level": _SARIF_LEVEL[x["severity"]],
                    "message": {"text": f"{x['message']} Fix: {x['fix']}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f["path"]},
                                "region": {"startLine": x["line"], "startColumn": x["column"]},
                            }
                        }
                    ],
                    "properties": {"severity": x["severity"], "category": x["category"]},
                }
            )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "flowaudit",
                        "version": __version__,
                        "informationUri": REPO,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def render_html(result: dict) -> str:
    e = html.escape
    s = result["summary"]
    verdict = "FAIL" if result["failed"] else "PASS"
    out = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>flowaudit workflow audit report</title>",
        "<style>",
        "body{font-family:system-ui,sans-serif;margin:0;color:#1c1f26;background:#fff}",
        "main{max-width:1100px;margin:0 auto;padding:16px}",
        "table{border-collapse:collapse;width:100%;font-size:14px}",
        "th,td{border-bottom:1px solid #d0d4dc;padding:6px 8px;text-align:left;vertical-align:top}",
        "th{background:#f1f3f8}",
        ".error{color:#b00020;font-weight:600}.warning{color:#7a5200;font-weight:600}.info{color:#1a4fa0}",
        ".pass{color:#1a7f37}.fail{color:#b00020}",
        "code{background:#f1f3f8;padding:1px 4px;border-radius:4px}",
        "</style>",
        "</head>",
        "<body>",
        "<main>",
        "<h1>flowaudit workflow audit report</h1>",
        f"<p>{s['error']} error, {s['warning']} warning, {s['info']} info in "
        + _plural(s["files"], "file")
        + f', {s["suppressed"]} suppressed. Result: <strong class="{verdict.lower()}">{verdict}</strong>'
        f" (fail-on {e(result['fail_on'])}).</p>",
    ]
    for f in result["files"]:
        out.append(f"<h2><code>{e(f['path'])}</code></h2>")
        if f["findings"]:
            out.append("<table>")
            out.append(
                '<thead><tr><th scope="col">Severity</th><th scope="col">Rule</th>'
                '<th scope="col">Category</th><th scope="col">Line</th><th scope="col">Issue</th>'
                '<th scope="col">Suggested fix</th></tr></thead>'
            )
            out.append("<tbody>")
            for x in f["findings"]:
                out.append(
                    f'<tr><td class="{x["severity"]}">{x["severity"]}</td><td><code>{e(x["rule"])}</code></td>'
                    f"<td>{e(x['category'])}</td><td>{_where(x)}</td><td>{e(x['message'])}</td>"
                    f"<td>{e(x['fix'])}</td></tr>"
                )
            out += ["</tbody>", "</table>"]
        else:
            out.append("<p>No unsuppressed issues found.</p>")
        if f["suppressed"]:
            out.append(f"<p>Suppressed: {len(f['suppressed'])}</p>")
        for w in f["warnings"]:
            out.append(f"<p>Warning: {e(w)}</p>")
    out += [
        f'<p>Generated by <a href="{REPO}">flowaudit</a> {e(__version__)}.</p>',
        "</main>",
        "</body>",
        "</html>",
    ]
    return "\n".join(out) + "\n"


def render(result: dict, fmt: str) -> str:
    return {
        "text": render_text,
        "json": render_json,
        "markdown": render_markdown,
        "sarif": render_sarif,
        "html": render_html,
    }[fmt](result)
