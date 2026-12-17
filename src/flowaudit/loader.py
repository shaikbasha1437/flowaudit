"""Read a workflow YAML document into a line-aware tree.

The loader uses PyYAML's event stream with a JSON-compatible scalar schema (YAML 1.2 core
types): only true/false are booleans, so the key `on` stays the string "on", and dates stay
strings. The browser demo reads the same values with js-yaml's JSON schema.

Every node records the 1-based line and column where it starts, so findings can point at a line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml
from yaml.events import (
    AliasEvent,
    MappingEndEvent,
    MappingStartEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
)

MAX_BYTES = 5 * 1024 * 1024


class WorkflowError(Exception):
    """The input cannot be read or is not a workflow."""


@dataclass
class Node:
    kind: str  # "scalar", "map", "seq" or "null"
    line: int
    column: int
    value: Any = None  # scalar value
    style: str | None = None  # None (plain), "'", '"', "|", ">"
    items: list[Node] = field(default_factory=list)  # seq items
    pairs: list[tuple[Node, Node]] = field(default_factory=list)  # map entries, in order
    alias: bool = False

    def get(self, key: str) -> Node | None:
        found = self.entry(key)
        return None if found is None else found[1]

    def entry(self, key: str) -> tuple[Node, Node] | None:
        if self.kind != "map":
            return None
        for k, v in self.pairs:
            if k.kind == "scalar" and isinstance(k.value, str) and k.value == key:
                return k, v
        return None

    def has(self, key: str) -> bool:
        return self.entry(key) is not None

    def keys(self) -> list[str]:
        if self.kind != "map":
            return []
        return [str(k.value) for k, _ in self.pairs if k.kind == "scalar"]


_INT = re.compile(r"^[-+]?[0-9]+$")
_HEX = re.compile(r"^0x[0-9a-fA-F]+$")
_OCT = re.compile(r"^0o[0-7]+$")
_FLOAT = re.compile(r"^[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][-+]?[0-9]+)?$")


def resolve_plain(text: str) -> Any:
    """Turn a plain scalar's text into a value, following the YAML 1.2 core schema."""
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if _INT.match(text):
        return int(text)
    if _HEX.match(text):
        return int(text[2:], 16)
    if text[:3] == "+0x":
        try:
            return int(text[3:], 16)
        except ValueError:
            return text
    if _OCT.match(text):
        return int(text[2:], 8)
    if len(text) > 2 and text[:2] == "0b" and all(c in "01" for c in text[2:]):
        return int(text[2:], 2)
    if text in (".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF", "-.inf", "-.Inf", "-.INF"):
        return None
    if text in (".nan", ".NaN", ".NAN"):
        return None
    if _FLOAT.match(text) and ("." in text or "e" in text or "E" in text):
        return float(text)
    return text


def _bad(msg: str, ev: ScalarEvent) -> WorkflowError:
    return WorkflowError(f"{msg} (line {ev.start_mark.line + 1})")


def _scalar_value(ev: ScalarEvent) -> Any:
    raw = ev.value
    tag = ev.tag
    if tag is not None:
        short = tag.replace("tag:yaml.org,2002:", "!!")
        if short == "!!str":
            return raw
        if short == "!!int":
            v = resolve_plain(raw.strip())
            if isinstance(v, int) and not isinstance(v, bool):
                return v
            raise _bad(f"cannot read {raw!r} as an integer", ev)
        if short == "!!float":
            try:
                return float(raw.strip())
            except ValueError as exc:
                raise _bad(f"cannot read {raw!r} as a float", ev) from exc
        if short == "!!bool":
            if raw in ("true", "True", "TRUE"):
                return True
            if raw in ("false", "False", "FALSE"):
                return False
            raise _bad(f"cannot read {raw!r} as a boolean", ev)
        if short == "!!null":
            if raw in ("", "~", "null", "Null", "NULL"):
                return None
            raise _bad(f"cannot read {raw!r} as null", ev)
        if False:
            return raw
        raise WorkflowError(f"unsupported tag {tag} (line {ev.start_mark.line + 1})")
    if ev.style in (None, ""):
        return resolve_plain(raw)
    return raw


def _clone(n: Node, depth: int = 0) -> Node:
    if depth > 100:
        raise WorkflowError("circular alias")
    c = Node(n.kind, n.line, n.column, n.value, n.style, alias=True)
    c.items = [_clone(i, depth + 1) for i in n.items]
    c.pairs = [(_clone(k, depth + 1), _clone(v, depth + 1)) for k, v in n.pairs]
    return c


class _Builder:
    def __init__(self, events: list[Any]) -> None:
        self.events = events
        self.i = 0
        self.anchors: dict[str, Node] = {}
        self.depth = 0

    def build(self) -> Node | None:
        docs: list[Node | None] = []
        evs = self.events
        while self.i < len(evs):
            if type(evs[self.i]).__name__ == "DocumentStartEvent":
                self.i += 1
                if type(evs[self.i]).__name__ == "DocumentEndEvent":
                    docs.append(None)
                    self.i += 1
                    continue
                docs.append(self.node())
                continue
            self.i += 1
        if len(docs) > 1:
            raise WorkflowError("expected a single YAML document, but found more")
        return docs[0] if docs else None

    def node(self) -> Node:
        ev = self.events[self.i]
        line = ev.start_mark.line + 1
        col = ev.start_mark.column + 1
        if isinstance(ev, AliasEvent):
            self.i += 1
            target = self.anchors.get(ev.anchor)
            if target is None:
                raise WorkflowError(f"unknown alias *{ev.anchor} (line {line})")
            return _clone(target)
        if isinstance(ev, ScalarEvent):
            self.i += 1
            value = _scalar_value(ev)
            n = Node("null" if value is None else "scalar", line, col, value, ev.style or None)
            if ev.anchor:
                self.anchors[ev.anchor] = n
            return n
        if isinstance(ev, (SequenceStartEvent, MappingStartEvent)):
            self.depth += 1
            if self.depth > 200:
                raise WorkflowError("YAML nesting is too deep")
            self.i += 1
            is_seq = isinstance(ev, SequenceStartEvent)
            n = Node("seq" if is_seq else "map", line, col)
            if ev.anchor:
                self.anchors[ev.anchor] = n
            if is_seq:
                while not isinstance(self.events[self.i], SequenceEndEvent):
                    n.items.append(self.node())
            else:
                seen: set[str] = set()
                while not isinstance(self.events[self.i], MappingEndEvent):
                    k = self.node()
                    v = self.node()
                    if k.kind in ("scalar", "null"):
                        kk = "null" if k.value is None else f"{type(k.value).__name__}:{k.value}"
                        if kk in seen:
                            raise WorkflowError(
                                f"duplicated mapping key {k.value!r} (line {k.line})"
                            )
                        seen.add(kk)
                    n.pairs.append((k, v))
            self.i += 1
            self.depth -= 1
            return n
        raise WorkflowError("unexpected YAML event")  # pragma: no cover


def parse_events(text: str) -> list[Any]:
    loader = yaml.SafeLoader(text)
    events = []
    try:
        while loader.check_event():
            events.append(loader.get_event())
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        problem = getattr(exc, "problem", None) or "invalid YAML"
        raise WorkflowError(f"invalid YAML: {problem}{where}") from exc
    except (ValueError, RecursionError) as exc:
        raise WorkflowError(f"invalid YAML: {exc}") from exc
    finally:
        loader.dispose()
    return events


def parse_workflow(text: str, label: str = "workflow") -> Node:
    """Parse workflow YAML text and return the root node."""
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise WorkflowError(f"{label} is larger than {MAX_BYTES // (1024 * 1024)} MB")
    text = text.lstrip("\ufeff")
    try:
        root = _Builder(parse_events(text)).build()
    except RecursionError as exc:
        raise WorkflowError(f"{label}: YAML nesting is too deep") from exc
    if root is None:
        raise WorkflowError(f"{label} is empty")
    if root.kind != "map":
        raise WorkflowError(f"{label} is not a mapping; a workflow is a YAML mapping")
    if not root.has("jobs"):
        raise WorkflowError(f"{label} has no 'jobs' key; is it a GitHub Actions workflow?")
    return root


def read_text(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        raise WorkflowError(f"could not read {path}: {exc.strerror or exc}") from exc
    if len(data) > MAX_BYTES:
        raise WorkflowError(f"{path} is larger than {MAX_BYTES // (1024 * 1024)} MB")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise WorkflowError(f"{path} is not UTF-8 text") from exc
