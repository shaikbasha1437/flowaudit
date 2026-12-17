"""Command-line interface for flowaudit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .audit import audit_text
from .loader import WorkflowError, read_text
from .report import FAIL_ON, build_result, render
from .rules import RULES, rule_list
from .samples import sample_text

EXIT_OK = 0
EXIT_GATE = 1
EXIT_BAD_INPUT = 2

SUFFIXES = (".yml", ".yaml")


class InputError(Exception):
    """Bad command-line input."""


def _add_output_flags(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--json", action="store_const", const="json", dest="format", help="JSON output")
    g.add_argument(
        "--markdown", action="store_const", const="markdown", dest="format", help="Markdown output"
    )
    g.add_argument(
        "--sarif", action="store_const", const="sarif", dest="format", help="SARIF 2.1.0 output"
    )
    g.add_argument(
        "--html", action="store_const", const="html", dest="format", help="HTML report output"
    )
    p.set_defaults(format="text")
    p.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        default="error",
        help="exit 1 when a finding of this severity or worse exists (default: error)",
    )
    p.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="suppress a rule everywhere (repeatable)",
    )
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flowaudit",
        description="Audit GitHub Actions workflow files for security, reliability and hygiene issues.",
    )
    parser.add_argument("--version", action="version", version=f"flowaudit {__version__}")
    sub = parser.add_subparsers(dest="command")

    audit = sub.add_parser("audit", help="audit a workflow file, a directory, or stdin (-)")
    audit.add_argument(
        "paths",
        nargs="*",
        help="workflow files or directories (a directory is scanned for *.yml/*.yaml, and "
        ".github/workflows is included); use - or no path to read stdin",
    )
    _add_output_flags(audit)

    rules = sub.add_parser("rules", help="list the rule catalog")
    rules.add_argument("--json", action="store_true", help="JSON output")

    demo = sub.add_parser("demo", help="audit the bundled sample workflow")
    demo.add_argument("--clean", action="store_true", help="use the hardened sample instead")
    _add_output_flags(demo)
    return parser


def _disabled(ids: list[str]) -> set[str]:
    out: set[str] = set()
    for item in ids:
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            if part not in RULES:
                raise InputError(f"unknown rule id {part!r} in --ignore")
            out.add(part)
    return out


def _yaml_files(directory: Path) -> list[Path]:
    found = [p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in SUFFIXES]
    nested = directory / ".github" / "workflows"
    if nested.is_dir():
        found += [p for p in nested.iterdir() if p.is_file() and p.suffix.lower() in SUFFIXES]
    return sorted(set(found), key=lambda p: p.as_posix())


def collect_sources(paths: list[str], stdin_text: str | None = None) -> list[tuple[str, str]]:
    """Return (label, text) pairs for the requested inputs."""
    if not paths or paths == ["-"]:
        text = stdin_text if stdin_text is not None else sys.stdin.read()
        return [("<stdin>", text)]
    sources: list[tuple[str, str]] = []
    for raw in paths:
        if raw == "-":
            text = stdin_text if stdin_text is not None else sys.stdin.read()
            sources.append(("<stdin>", text))
            continue
        p = Path(raw)
        if p.is_dir():
            files = _yaml_files(p)
            if not files:
                raise InputError(f"no .yml or .yaml files found in {raw}")
            for f in files:
                sources.append((f.as_posix(), read_text(str(f))))
        elif p.is_file():
            sources.append((p.as_posix(), read_text(str(p))))
        else:
            raise InputError(f"path not found: {raw}")
    return sources


def _emit(text: str, output: str | None) -> None:
    if output:
        try:
            Path(output).write_text(text, encoding="utf-8")
        except OSError as exc:
            raise InputError(f"cannot write {output}: {exc.strerror or exc}") from exc
    else:
        sys.stdout.write(text)


def _rules(as_json: bool) -> int:
    rules = rule_list()
    if as_json:
        sys.stdout.write(json.dumps(rules, indent=2) + "\n")
        return EXIT_OK
    wid = max(len(r["id"]) for r in rules)
    wsev = max(len(r["severity"]) for r in rules)
    wcat = max(len(r["category"]) for r in rules)
    sys.stdout.write(f"{'RULE':<{wid}}  {'SEVERITY':<{wsev}}  {'CATEGORY':<{wcat}}  DESCRIPTION\n")
    for r in rules:
        sys.stdout.write(
            f"{r['id']:<{wid}}  {r['severity']:<{wsev}}  {r['category']:<{wcat}}  {r['description']}\n"
        )
    counts = {s: sum(1 for r in rules if r["severity"] == s) for s in ("error", "warning", "info")}
    sys.stdout.write(
        f"\n{len(rules)} rules: {counts['error']} error, {counts['warning']} warning,"
        f" {counts['info']} info.\n"
    )
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_BAD_INPUT
    try:
        if args.command == "rules":
            return _rules(args.json)
        disabled = _disabled(args.ignore)
        if args.command == "audit":
            sources = collect_sources(args.paths)
        else:
            which = "hardened" if args.clean else "vulnerable"
            sources = [(f"samples/{which}.yml", sample_text(which))]
        files = []
        for label, text in sources:
            try:
                files.append(audit_text(text, label, disabled))
            except WorkflowError as exc:
                raise InputError(
                    str(exc) if str(exc).startswith(label) else f"{label}: {exc}"
                ) from exc
        result = build_result(files, args.fail_on)
        _emit(render(result, args.format), args.output)
        return EXIT_GATE if result["failed"] else EXIT_OK
    except (InputError, WorkflowError) as exc:
        sys.stderr.write(f"flowaudit: error: {exc}\n")
        return EXIT_BAD_INPUT
    except BrokenPipeError:  # pragma: no cover
        return EXIT_OK
