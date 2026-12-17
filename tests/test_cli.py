"""Command line behaviour: inputs, formats, exit codes."""

from __future__ import annotations

import io
import json
import shutil
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from flowaudit.cli import main
from flowaudit.samples import sample_text

SAMPLES = Path(__file__).resolve().parents[1] / "src" / "flowaudit" / "samples"


def run(args, stdin: str | None = None, monkeypatch=None):
    out, err = io.StringIO(), io.StringIO()
    if stdin is not None and monkeypatch is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    with redirect_stdout(out), redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


def test_audit_file_exit_codes():
    code, out, _ = run(["audit", str(SAMPLES / "vulnerable.yml")])
    assert code == 1 and "Result: FAIL" in out
    code, out, _ = run(["audit", str(SAMPLES / "hardened.yml")])
    assert code == 0 and "Result: PASS" in out


def test_fail_on_levels():
    v = str(SAMPLES / "vulnerable.yml")
    assert run(["audit", v, "--fail-on", "none"])[0] == 0
    assert run(["audit", v, "--fail-on", "warning"])[0] == 1
    # workflow-run sample has warnings but no errors
    w = str(SAMPLES / "workflow-run.yml")
    assert run(["audit", w, "--fail-on", "error"])[0] == 0
    assert run(["audit", w, "--fail-on", "warning"])[0] == 1


@pytest.mark.parametrize(
    "flag,start",
    [
        ("--json", "{"),
        ("--markdown", "## flowaudit"),
        ("--sarif", "{"),
        ("--html", "<!doctype html>"),
    ],
)
def test_formats(flag, start):
    code, out, _ = run(["audit", str(SAMPLES / "vulnerable.yml"), flag])
    assert code == 1
    assert out.startswith(start)
    if flag in ("--json", "--sarif"):
        json.loads(out)


def test_json_shape():
    _, out, _ = run(["audit", str(SAMPLES / "vulnerable.yml"), "--json"])
    data = json.loads(out)
    assert data["tool"] == "flowaudit"
    assert data["summary"]["error"] == 8
    f = data["files"][0]["findings"][0]
    assert set(f) == {"rule", "severity", "category", "line", "column", "message", "fix"}


def test_sarif_shape():
    _, out, _ = run(["audit", str(SAMPLES / "vulnerable.yml"), "--sarif"])
    data = json.loads(out)
    assert data["version"] == "2.1.0"
    run0 = data["runs"][0]
    assert run0["tool"]["driver"]["name"] == "flowaudit"
    assert len(run0["tool"]["driver"]["rules"]) == 25
    assert len(run0["results"]) == 25
    assert run0["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_stdin_dash_and_no_path(monkeypatch):
    text = sample_text("vulnerable")
    code, out, _ = run(["audit", "-"], text, monkeypatch)
    assert code == 1 and out.startswith("<stdin>")
    code, out2, _ = run(["audit"], text, monkeypatch)
    assert code == 1 and out2 == out


def test_directory_scanning(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    shutil.copy(SAMPLES / "vulnerable.yml", wf / "a.yml")
    shutil.copy(SAMPLES / "hardened.yml", wf / "b.yaml")
    (wf / "notes.txt").write_text("ignored", encoding="utf-8")
    shutil.copy(SAMPLES / "hardened.yml", tmp_path / "top.yml")
    code, out, _ = run(["audit", str(tmp_path), "--fail-on", "none"])
    assert code == 0
    assert "a.yml" in out and "b.yaml" in out and "top.yml" in out and "notes.txt" not in out
    assert "in 3 files" in out
    code, _, _ = run(["audit", str(wf)])
    assert code == 1


def test_directory_without_yaml(tmp_path):
    code, _, err = run(["audit", str(tmp_path)])
    assert code == 2 and "no .yml or .yaml files" in err


def test_missing_path():
    code, _, err = run(["audit", "does-not-exist.yml"])
    assert code == 2 and "path not found" in err


@pytest.mark.parametrize(
    "text,msg",
    [
        ("", "empty"),
        ("- a\n- b\n", "not a mapping"),
        ("name: x\n", "no 'jobs' key"),
        ("jobs: [\n", "invalid YAML"),
        ("on: push\njobs: [a]\n", "'jobs' must be a mapping"),
        ("a: 1\n---\njobs: {}\n", "single YAML document"),
        ("jobs:\n  a: 1\n  a: 2\n", "duplicated mapping key"),
    ],
)
def test_bad_input(tmp_path, text, msg):
    p = tmp_path / "bad.yml"
    p.write_text(text, encoding="utf-8")
    code, _, err = run(["audit", str(p)])
    assert code == 2
    assert msg in err


def test_non_utf8(tmp_path):
    p = tmp_path / "bad.yml"
    p.write_bytes(b"jobs:" + bytes([92, 110]) + b"  a: " + bytes([255, 254]) + bytes([92, 110]))
    code, _, err = run(["audit", str(p)])
    assert code == 2 and "not UTF-8" in err


def test_too_large(tmp_path, monkeypatch):
    import flowaudit.loader as loader

    monkeypatch.setattr(loader, "MAX_BYTES", 10)
    p = tmp_path / "big.yml"
    p.write_text("jobs:\n  a:\n    runs-on: x\n", encoding="utf-8")
    code, _, err = run(["audit", str(p)])
    assert code == 2 and "larger than" in err


def test_ignore_option():
    v = str(SAMPLES / "vulnerable.yml")
    code, out, _ = run(
        [
            "audit",
            v,
            "--json",
            "--ignore",
            "template-injection",
            "--ignore",
            "secrets-echo,secrets-tojson",
        ]
    )
    data = json.loads(out)
    rules = {f["rule"] for f in data["files"][0]["findings"]}
    assert not rules & {"template-injection", "secrets-echo", "secrets-tojson"}
    assert data["summary"]["suppressed"] == 4
    code, _, err = run(["audit", v, "--ignore", "nope"])
    assert code == 2 and "unknown rule id" in err


def test_output_file(tmp_path):
    target = tmp_path / "report.json"
    code, out, _ = run(["audit", str(SAMPLES / "vulnerable.yml"), "--json", "-o", str(target)])
    assert code == 1 and out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["tool"] == "flowaudit"
    code, _, err = run(
        ["audit", str(SAMPLES / "vulnerable.yml"), "-o", str(tmp_path / "missing" / "x.txt")]
    )
    assert code == 2 and "cannot write" in err


def test_rules_command():
    code, out, _ = run(["rules"])
    assert code == 0
    assert "25 rules: 9 error, 12 warning, 4 info." in out
    assert "template-injection" in out
    code, out, _ = run(["rules", "--json"])
    assert len(json.loads(out)) == 25


def test_demo_options():
    code, out, _ = run(["demo", "--markdown"])
    assert code == 1 and "## flowaudit" in out
    code, out, _ = run(["demo", "--clean", "--json"])
    assert code == 0 and json.loads(out)["summary"]["files"] == 1
    code, out, _ = run(["demo", "--ignore", "template-injection"])
    assert "template-injection" not in out.split("Suppressed")[0]


def test_no_command_and_version():
    code, out, _ = run([])
    assert code == 2 and "usage" in out
    with pytest.raises(SystemExit) as exc:
        run(["--version"])
    assert exc.value.code == 0


def test_module_entrypoint():
    import runpy
    import sys

    argv = sys.argv
    sys.argv = ["flowaudit", "rules"]
    try:
        with redirect_stdout(io.StringIO()):
            with pytest.raises(SystemExit) as exc:
                runpy.run_module("flowaudit", run_name="__main__")
        assert exc.value.code == 0
    finally:
        sys.argv = argv


def test_read_errors(tmp_path, monkeypatch):
    from flowaudit.loader import WorkflowError, read_text

    with pytest.raises(WorkflowError):
        read_text(str(tmp_path / "nope.yml"))
    d = tmp_path / "dir.yml"
    d.mkdir()
    with pytest.raises(WorkflowError):
        read_text(str(d))


def test_bom_file(tmp_path):
    p = tmp_path / "bom.yml"
    p.write_bytes(bytes([239, 187, 191]) + sample_text("hardened").encode("utf-8"))
    code, out, _ = run(["audit", str(p)])
    assert code == 0
