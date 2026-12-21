"""The README stays in step with the package."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

from flowaudit.cli import main
from flowaudit.rules import RULES, rule_list

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def test_readme_basics():
    assert README.startswith("# flowaudit")
    assert "not on PyPI yet" not in README
    assert "pip install flowaudit\n" in README
    assert (
        "[![PyPI](https://img.shields.io/pypi/v/flowaudit)](https://pypi.org/project/flowaudit/)"
        in README
    )
    assert 'pip install "flowaudit @ git+https://github.com/shaikbasha1437/flowaudit.git"' in README
    assert "https://shaikbasha1437.github.io/flowaudit/" in README
    for word in (
        "--json",
        "--markdown",
        "--sarif",
        "--html",
        "--fail-on",
        "flowaudit rules",
        "stdin",
    ):
        assert word in README, word
    assert "does not download actions" in README


def test_readme_rule_table_lists_every_rule():
    for rule in rule_list():
        row = f"| {rule['id']} | {rule['severity']} | {rule['category']} | {rule['description']} |"
        assert row in README, rule["id"]
    assert len(RULES) == 25


def test_readme_sample_output_is_real():
    out = io.StringIO()
    with redirect_stdout(out):
        assert main(["demo"]) == 1
    lines = out.getvalue().splitlines()
    for line in lines[:7]:
        assert line in README, line
    for line in lines[-2:]:
        assert line in README, line


def test_readme_cli_examples_run():
    for args in (["rules"], ["demo", "--fail-on", "none"], ["demo", "--clean"]):
        out = io.StringIO()
        with redirect_stdout(out):
            assert main(args) == 0
        assert out.getvalue().strip()


def test_examples_exist():
    workflow = (ROOT / "examples" / "github-actions.yml").read_text(encoding="utf-8")
    assert "pip install flowaudit\n" in workflow
    assert "git+https" not in workflow
    assert "not on PyPI yet" not in workflow
    assert (ROOT / "LICENSE").read_text().startswith("MIT License")
    assert "0.1.0" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
