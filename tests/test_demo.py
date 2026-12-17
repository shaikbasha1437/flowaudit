"""The browser demo must produce exactly what the Python package produces."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from flowaudit import __version__
from flowaudit.audit import audit_text
from flowaudit.loader import WorkflowError
from flowaudit.report import build_result, render
from flowaudit.rules import RULES
from parity_cases import CASES, job

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def run_python(c):
    try:
        file = audit_text(c["text"], c["path"], set(c.get("disabled") or []))
    except WorkflowError as exc:
        return {"error": "WorkflowError", "message": str(exc)}
    result = build_result([file], c.get("failOn", "error"))
    reports = {f: render(result, f) for f in ("text", "json", "markdown", "sarif", "html")}
    return {"file": file, "result": result, "reports": reports}


def _norm(value):
    return json.loads(json.dumps(value))


@pytest.fixture(scope="module")
def js_results(tmp_path_factory):
    if NODE is None:
        pytest.skip("node is not installed")
    j = tmp_path_factory.mktemp("parity") / "job.json"
    j.write_text(json.dumps(job()), encoding="utf-8")
    proc = subprocess.run(
        [NODE, str(ROOT / "tests" / "parity_driver.js"), str(j)],
        capture_output=True,
        text=True,
        check=True,
        encoding="utf-8",
    )
    return json.loads(proc.stdout)


@needs_node
def test_demo_version_matches(js_results):
    assert js_results["version"] == __version__


@needs_node
@pytest.mark.parametrize("n", range(len(CASES)), ids=[c["name"] for c in CASES])
def test_demo_matches_python(js_results, n):
    py = _norm(run_python(CASES[n]))
    js = js_results["cases"][n]
    if "error" in py:
        assert js.get("error") == "WorkflowError", js
        return
    assert js == py


def test_parity_case_count():
    print(f"parity cases: {len(CASES)}")
    assert len(CASES) >= 300


def test_parity_cases_exercise_every_rule():
    seen = set()
    for c in CASES:
        r = run_python(c)
        if "file" in r:
            for x in r["file"]["findings"] + r["file"]["suppressed"]:
                seen.add(x["rule"])
    missing = sorted(set(RULES) - seen)
    print("rules not exercised by parity cases:", missing)
    assert not missing


def test_parity_cases_include_errors():
    assert sum(1 for c in CASES if "error" in run_python(c)) >= 8


@needs_node
def test_demo_data_is_current():
    spec = importlib.util.spec_from_file_location("b", ROOT / "scripts" / "build_demo_data.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for func, target in (("rules_js", "rules.js"), ("samples_js", "samples.js")):
        assert (ROOT / "docs" / target).read_text(encoding="utf-8") == getattr(mod, func)()


SCRIPTS = (
    "vendor/js-yaml.min.js",
    "yaml.js",
    "rules.js",
    "samples.js",
    "flowaudit.js",
    "demo.js",
)
ELEMENTS = ("source", "preset", "severity", "results", "copy", "summary", "highlight", "report")


class _Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts: list[dict] = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.scripts.append(dict(attrs))


def check_page(html: str) -> list[str]:
    """Problems that would stop the demo scripts from loading, including an escaped closing tag."""
    problems = []
    if "<" + chr(92) + "/" in html:
        problems.append("escaped closing tag")
    parser = _Scripts()
    parser.feed(html)
    parser.close()
    srcs = [s.get("src") for s in parser.scripts]
    for name in SCRIPTS:
        if name not in srcs:
            problems.append(f"missing script {name}")
    if len(re.findall(r"</scripts*>", html, re.IGNORECASE)) != len(parser.scripts):
        problems.append("unbalanced script tags")
    ids = set(re.findall(r'id="([^"]+)"', html))
    for need in ELEMENTS:
        if need not in ids:
            problems.append(f"missing element #{need}")
    return problems


def test_demo_page_is_well_formed():
    html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert check_page(html) == []
    for name in ("index.html",) + SCRIPTS:
        assert "<" + chr(92) + "/" not in (ROOT / "docs" / name).read_text(encoding="utf-8"), name


def test_broken_script_close_is_caught():
    html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    for name in SCRIPTS:
        tag = f'<script src="{name}"></script>'
        assert tag in html
        broken = html.replace(tag, f'<script src="{name}"><' + chr(92) + "/script>")
        problems = check_page(broken)
        assert "escaped closing tag" in problems, name
        assert any(
            p == "unbalanced script tags" or p.startswith("missing script") for p in problems
        ), name
    assert any(
        p.startswith("missing script") for p in check_page(html.replace("demo.js", "gone.js"))
    )
    assert "missing element #copy" in check_page(html.replace('id="copy"', 'id="copy2"'))


def test_samples_do_not_contain_script_close():
    html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "<script>" not in html.replace("<script src=", "")
    samples = (ROOT / "docs" / "samples.js").read_text(encoding="utf-8")
    assert "</script" not in samples.lower()


def test_vendor_attribution():
    lic = (ROOT / "docs" / "vendor" / "js-yaml.LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in lic and "Vitaly Puzrin" in lic
