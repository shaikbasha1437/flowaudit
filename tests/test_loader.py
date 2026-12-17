import pytest

from flowaudit import loader
from flowaudit.loader import Node, WorkflowError, parse_workflow, read_text, resolve_plain

WF = "jobs:\n  a:\n    runs-on: ubuntu-latest\n"


@pytest.mark.parametrize(
    "text,expected",
    [
        ("", None),
        ("~", None),
        ("null", None),
        ("true", True),
        ("FALSE", False),
        ("on", "on"),
        ("42", 42),
        ("-7", -7),
        ("0x1F", 31),
        ("+0x1", 1),
        ("+0xg", "+0xg"),
        ("0o17", 15),
        ("0b101", 5),
        (".inf", None),
        ("-.INF", None),
        (".nan", None),
        ("1.5", 1.5),
        ("2e3", 2000.0),
        ("hello", "hello"),
    ],
)
def test_resolve_plain(text, expected):
    assert resolve_plain(text) == expected


@pytest.mark.parametrize(
    "text,value",
    [
        ("x: !!str 12\n", "12"),
        ("x: !!int '17'\n", 17),
        ("x: !!float 1.25\n", 1.25),
        ("x: !!bool true\n", True),
        ("x: !!bool False\n", False),
        ("x: !!null ~\n", None),
    ],
)
def test_explicit_tags(text, value):
    root = parse_workflow(text + WF)
    assert root.get("x").value == value or root.get("x").kind == "null"


@pytest.mark.parametrize(
    "text",
    [
        "x: !!int abc\n",
        "x: !!float abc\n",
        "x: !!bool maybe\n",
        "x: !!null something\n",
        "x: !!timestamp 2020-01-01\n",
        "x: !custom 1\n",
    ],
)
def test_bad_tags(text):
    with pytest.raises(WorkflowError):
        parse_workflow(text + WF)


def test_unknown_alias():
    with pytest.raises(WorkflowError, match="unknown alias"):
        parse_workflow("x: *missing\n" + WF)


def test_empty_documents_and_multiple():
    assert parse_workflow("---\n" + WF).has("jobs")
    with pytest.raises(WorkflowError, match="single YAML document"):
        parse_workflow(WF + "---\n" + WF)


def test_deep_nesting():
    deep = "x: " + "[" * 300 + "]" * 300 + "\n"
    with pytest.raises(WorkflowError):
        parse_workflow(deep + WF)


def test_large_input():
    with pytest.raises(WorkflowError, match="larger than"):
        parse_workflow(WF + "#" + "a" * (loader.MAX_BYTES + 1))


def test_non_string_keys_and_duplicates():
    root = parse_workflow("? [1, 2]\n: v\n" + WF)
    assert root.kind == "map"
    with pytest.raises(WorkflowError, match="duplicated"):
        parse_workflow("on: push\non: push\n" + WF)


def test_read_text(tmp_path):
    p = tmp_path / "w.yml"
    p.write_bytes(b"\xef\xbb\xbf" + WF.encode())
    assert read_text(str(p)) == WF
    big = tmp_path / "big.yml"
    big.write_bytes(b"a" * (loader.MAX_BYTES + 2))
    with pytest.raises(WorkflowError, match="larger than"):
        read_text(str(big))
    bad = tmp_path / "bad.yml"
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(WorkflowError, match="not UTF-8"):
        read_text(str(bad))
    with pytest.raises(WorkflowError, match="could not read"):
        read_text(str(tmp_path / "missing.yml"))


def test_node_helpers_on_non_maps():
    n = Node("seq", 1, 1)
    assert n.get("a") is None
    assert n.keys() == []


def test_clone_depth_limit():
    with pytest.raises(WorkflowError, match="circular alias"):
        loader._clone(Node("scalar", 1, 1, "x"), 101)


def test_quoted_and_block_forms():
    root = parse_workflow("x: 'it''s'\ny: \"a\\\"b\"\nz: |\n  text\n" + WF)
    assert root.get("x").value == "it's"
    assert root.get("y").value == 'a"b'
