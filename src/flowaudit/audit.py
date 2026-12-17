"""Audit a GitHub Actions workflow for security, reliability and hygiene issues."""

from __future__ import annotations

import re
from typing import Any

from .loader import Node, WorkflowError, parse_workflow
from .rules import RULES, SEV_ORDER

TOOL = "flowaudit"

# ---- source helpers ------------------------------------------------------------------------------


class Source:
    def __init__(self, text: str) -> None:
        self.text = text.lstrip("\ufeff")
        self.lines = self.text.split("\n")
        starts = [0]
        for i, ch in enumerate(self.text):
            if ch == "\n":
                starts.append(i + 1)
        self.starts = starts

    def line_of(self, index: int) -> int:
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.starts[mid] <= index:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1


EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)

UNTRUSTED = [
    r"github\.event\.issue\.title",
    r"github\.event\.issue\.body",
    r"github\.event\.pull_request\.title",
    r"github\.event\.pull_request\.body",
    r"github\.event\.pull_request\.head\.ref",
    r"github\.event\.pull_request\.head\.label",
    r"github\.event\.comment\.body",
    r"github\.event\.review\.body",
    r"github\.event\.review_comment\.body",
    r"github\.event\.commits(?:\[.*?\]|\.\*)\.message",
    r"github\.event\.head_commit\.message",
    r"github\.event\.head_commit\.author\.(?:email|name)",
    r"github\.event\.discussion\.title",
    r"github\.event\.discussion\.body",
    r"github\.head_ref",
    r"github\.event\.pages(?:\[.*?\]|\.\*)\.page_name",
]
UNTRUSTED_RE = re.compile(r"(?<![\w.])(?:" + "|".join(UNTRUSTED) + r")(?![\w])", re.I)


def untrusted_in(expr: str) -> str | None:
    m = UNTRUSTED_RE.search(expr)
    return m.group(0) if m else None


# ---- comments and suppression --------------------------------------------------------------------

IGNORE_RE = re.compile(r"^flowaudit-ignore(-next-line)?\s*(?::\s*(.*?))?\s*$")


def scan_comments(src: Source) -> list[tuple[int, str]]:
    """Return (line, comment text without '#') for every YAML comment, skipping quoted text and
    block scalars."""
    out: list[tuple[int, str]] = []
    lines = src.lines
    block_indent: int | None = None
    i = 0
    while i < len(lines):
        raw = lines[i].rstrip("\r")
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))
        if block_indent is not None:
            if stripped == "" or indent >= block_indent:
                i += 1
                continue
            block_indent = None
        # scan for comment start outside quotes
        quote: str | None = None
        j = 0
        found = -1
        while j < len(raw):
            ch = raw[j]
            if quote == '"':
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    quote = None
            elif quote == "'":
                if ch == "'" and j + 1 < len(raw) and raw[j + 1] == "'":
                    j += 2
                    continue
                if ch == "'":
                    quote = None
            else:
                if ch in "'\"" and (j == 0 or raw[j - 1] in " \t:,[{-"):
                    quote = ch
                elif ch == "#" and (j == 0 or raw[j - 1] in " \t"):
                    found = j
                    break
            j += 1
        if found >= 0:
            out.append((i + 1, raw[found + 1 :].strip()))
        # block scalar header? look at code part
        code = raw[:found] if found >= 0 else raw
        if re.search(r"(?:^|\s)[|>][+-]?[0-9]?[+-]?\s*$", code) and quote is None:
            # content indent: next non-empty line indent; header indent is indent of this line
            block_indent = indent + 1
            # a block scalar inside a sequence item "- |" has indent of the dash; content must be
            # deeper than the line's indentation, which indent+1 covers.
        i += 1
    return out


def parse_suppressions(src: Source) -> tuple[list[dict[str, Any]], list[str]]:
    directives: list[dict[str, Any]] = []
    warnings: list[str] = []
    for line, comment in scan_comments(src):
        m = IGNORE_RE.match(comment)
        if not m:
            continue
        rules: set[str] | None = None
        if m.group(2) is not None and m.group(2).strip():
            rules = set()
            for part in re.split(r"[,\s]+", m.group(2).strip()):
                if not part:
                    continue
                if part not in RULES:
                    warnings.append(f"line {line}: unknown rule {part!r} in suppression comment")
                rules.add(part)
        directives.append({"line": line, "next": bool(m.group(1)), "rules": rules})
    return directives, warnings


# ---- workflow helpers ----------------------------------------------------------------------------

PR_TRIGGERS = {"pull_request", "pull_request_target", "issue_comment"}
UNTRUSTED_TRIGGERS = {
    "pull_request",
    "pull_request_target",
    "issue_comment",
    "pull_request_review",
    "pull_request_review_comment",
}
WRITE_SCOPES = ("contents", "packages", "id-token", "security-events")
SHA40 = re.compile(r"^[0-9a-fA-F]{40}$")
SECRET_KEY = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"
)
TOKEN_VALUE = [
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[abposr]-[0-9A-Za-z-]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
PLACEHOLDER = re.compile(
    r"(?i)^(?:example|placeholder|changeme|dummy|none|null|redacted|xxx+|\*+|<[^>]*>|\$\{\{.*)$"
)


def triggers(root: Node) -> tuple[list[str], Node | None]:
    on = root.get("on")
    entry = root.entry("on")
    key = entry[0] if entry else None
    if on is None:
        return [], key
    if on.kind == "scalar":
        return [str(on.value)], key
    if on.kind == "seq":
        return [str(i.value) for i in on.items if i.kind == "scalar"], key
    if on.kind == "map":
        return [str(k.value) for k, _ in on.pairs if k.kind == "scalar"], key
    return [], key


def is_true(n: Node | None) -> bool:
    if n is None:
        return False
    if n.kind == "scalar":
        if n.value is True:
            return True
        if isinstance(n.value, str) and n.style in ("'", '"') and n.value.lower() == "true":
            return True
    return False


def is_false(n: Node | None) -> bool:
    if n is None:
        return False
    if n.kind == "scalar":
        if n.value is False:
            return True
        if isinstance(n.value, str) and n.style in ("'", '"') and n.value.lower() == "false":
            return True
    return False


def scalar_str(n: Node | None) -> str | None:
    if n is not None and n.kind == "scalar" and isinstance(n.value, str):
        return n.value
    return None


class Auditor:
    def __init__(self, text: str, path: str, disabled: set[str] | None = None) -> None:
        self.src = Source(text)
        self.path = path
        self.disabled = disabled or set()
        self.findings: list[dict[str, Any]] = []
        self.root = parse_workflow(text, path)

    # -- finding helpers --
    def add(
        self, rule: str, line: int, message: str, column: int = 1, severity: str | None = None
    ) -> None:
        r = RULES[rule]
        self.findings.append(
            {
                "rule": rule,
                "severity": severity or r["severity"],
                "category": r["category"],
                "line": line,
                "column": column,
                "message": message,
                "fix": r["fix"],
            }
        )

    def expr_lines(self, node: Node, pattern: re.Pattern[str] = EXPR) -> list[tuple[int, str]]:
        """(line, expression body) for each ${{ }} inside a scalar, located in the source text."""
        return [(line, body) for line, body, _ in self.expr_spans(node, pattern)]

    def expr_spans(self, node: Node, pattern: re.Pattern[str] = EXPR) -> list[tuple[int, str, int]]:
        text = self.src.text
        start = self._offset(node)
        end = self._end_offset(node)
        out = []
        for m in pattern.finditer(text, start, end):
            out.append((self.src.line_of(m.start()), m.group(1), m.start()))
        return out

    def _offset(self, node: Node) -> int:
        # node.line/column point at the start of the node in the source
        base = self.src.starts[node.line - 1] if node.line - 1 < len(self.src.starts) else 0
        return base + node.column - 1

    def _end_offset(self, node: Node) -> int:
        # Scalars: search forward from the start to the end of the scalar's text region. The end
        # is not stored, so use the next node? Instead search until the value has been consumed.
        # Simpler and exact enough: block scalars and multi-line scalars are bounded below by
        # the next line whose indentation is <= the key's indentation; compute from source.
        return self._scalar_region_end(node)

    def _scalar_region_end(self, node: Node) -> int:
        text = self.src.text
        start = self._offset(node)
        lines = self.src.lines
        li = node.line - 1
        first = lines[li] if li < len(lines) else ""
        rest = text[start:]
        s = rest.lstrip(" ")
        if s[:1] in ("|", ">"):
            # block scalar: continues while lines are blank or indented deeper than the key line
            key_indent = len(first) - len(first.lstrip(" "))
            idx = li + 1
            end_line = li
            while idx < len(lines):
                ln = lines[idx]
                if ln.strip() == "":
                    idx += 1
                    continue
                ind = len(ln) - len(ln.lstrip(" "))
                if ind <= key_indent and not (first.lstrip(" ").startswith("- ") and False):
                    break
                end_line = idx
                idx += 1
            if end_line + 1 < len(self.src.starts):
                return self.src.starts[end_line + 1]
            return len(text)
        if s[:1] in ("'", '"'):
            q = s[0]
            i = len(rest) - len(s) + 1
            while i < len(rest):
                c = rest[i]
                if q == '"' and c == "\\":
                    i += 2
                    continue
                if c == q:
                    if q == "'" and i + 1 < len(rest) and rest[i + 1] == "'":
                        i += 2
                        continue
                    return start + i + 1
                i += 1
            return len(text)
        # plain scalar: ends at end of line, or continues on deeper-indented following lines
        key_indent = len(first) - len(first.lstrip(" "))
        idx = li + 1
        end_line = li
        while idx < len(lines):
            ln = lines[idx]
            if ln.strip() == "":
                idx += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= key_indent or ln.lstrip(" ").startswith("#"):
                break
            # a following line that is a new key or list item ends the scalar
            if re.match(r"^\s*-\s", ln) or re.match(r"^\s*[^\s:]+:(\s|$)", ln):
                break
            end_line = idx
            idx += 1
        nl = text.find("\n", self.src.starts[end_line])
        return len(text) if nl < 0 else nl

    # -- main --
    def run(self) -> dict[str, Any]:
        root = self.root
        self.trig, self.on_key = triggers(root)
        jobs = root.get("jobs")
        if jobs is None or jobs.kind == "null":
            jobs_map: list[tuple[Node, Node]] = []
        elif jobs.kind != "map":
            raise WorkflowError(f"{self.path}: 'jobs' must be a mapping")
        else:
            jobs_map = jobs.pairs

        self.check_permissions_top(root, jobs_map)
        self.check_concurrency(root)
        self.check_workflow_run(root, jobs_map)
        self.check_secrets_everywhere(root)
        self.check_secret_map(root.get("env"))

        for jkey, job in jobs_map:
            if job.kind != "map":
                continue
            self.check_job(jkey, job)

        return self.finish()

    def finish(self) -> dict[str, Any]:
        directives, warnings = parse_suppressions(self.src)
        active: list[dict[str, Any]] = []
        suppressed: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()
        for f in self.findings:
            key = (f["rule"], f["line"], f["message"])
            if key in seen:
                continue
            seen.add(key)
            if f["rule"] in self.disabled:
                g = dict(f)
                g["suppressed_by"] = "--ignore"
                suppressed.append(g)
                continue
            by = self._suppressed_by(f, directives)
            if by:
                g = dict(f)
                g["suppressed_by"] = by
                suppressed.append(g)
            else:
                active.append(f)

        def order(f: dict[str, Any]) -> tuple[Any, ...]:
            return (f["line"], SEV_ORDER[f["severity"]], f["rule"], f["column"], f["message"])

        active.sort(key=order)
        suppressed.sort(key=order)
        return {
            "path": self.path,
            "findings": active,
            "suppressed": suppressed,
            "warnings": warnings,
        }

    @staticmethod
    def _suppressed_by(f: dict[str, Any], directives: list[dict[str, Any]]) -> str | None:
        for d in directives:
            target = d["line"] + 1 if d["next"] else d["line"]
            if target == f["line"] and (d["rules"] is None or f["rule"] in d["rules"]):
                return "ignore-next-line comment" if d["next"] else "ignore comment"
        return None

    # -- permissions --
    def _perm_write_all(self, node: Node, where: str) -> bool:
        if node.kind == "scalar" and node.value == "write-all":
            self.add(
                "permissions-write-all", node.line, f"permissions: write-all {where}.", node.column
            )
            return True
        return False

    def _broad_writes(self, node: Node) -> list[tuple[str, Node]]:
        out = []
        if node.kind == "map":
            for k, v in node.pairs:
                if (
                    k.kind == "scalar"
                    and k.value in WRITE_SCOPES
                    and v.kind == "scalar"
                    and v.value == "write"
                ):
                    out.append((str(k.value), k))
        return out

    def check_permissions_top(self, root: Node, jobs_map: list[tuple[Node, Node]]) -> None:
        top = root.get("permissions")
        if top is not None:
            if not self._perm_write_all(top, "on the workflow"):
                for scope, k in self._broad_writes(top):
                    self.add(
                        "permissions-broad-write",
                        k.line,
                        f"permissions: {scope}: write applies to every job in the workflow.",
                        k.column,
                    )
            return
        missing = []
        for jkey, job in jobs_map:
            if job.kind == "map" and job.has("permissions"):
                continue
            missing.append(jkey)
        if not jobs_map:
            entry = root.entry("jobs")
            line = entry[0].line if entry else 1
            self.add("permissions-missing", line, "The workflow does not declare permissions:.")
            return
        for jkey in missing:
            self.add(
                "permissions-missing",
                jkey.line,
                f"Job '{jkey.value}' has no permissions: and the workflow has no top-level permissions:.",
                jkey.column,
            )

    def check_concurrency(self, root: Node) -> None:
        if "pull_request" not in self.trig:
            return
        conc = root.get("concurrency")
        ok = False
        if conc is not None and conc.kind == "map":
            ok = is_true(conc.get("cancel-in-progress"))
        if ok:
            return
        entry = root.entry("concurrency") or root.entry("on")
        line = entry[0].line if entry else 1
        if conc is None:
            msg = "pull_request workflow has no concurrency: group, so superseded runs are not cancelled."
        else:
            msg = "concurrency: is set but cancel-in-progress: true is not, so superseded runs are not cancelled."
        self.add("missing-concurrency", line, msg)

    def check_workflow_run(self, root: Node, jobs_map: list[tuple[Node, Node]]) -> None:
        if "workflow_run" not in self.trig:
            return
        guarded = False
        downloads: list[Node] = []
        for _, job in jobs_map:
            if job.kind != "map":
                continue
            cond = scalar_str(job.get("if"))
            if cond and re.search(
                r"workflow_run\.(?:conclusion|head_branch|head_repository)", cond
            ):
                guarded = True
            steps = job.get("steps")
            if steps is not None and steps.kind == "seq":
                for st in steps.items:
                    if st.kind != "map":
                        continue
                    sc = scalar_str(st.get("if"))
                    if sc and re.search(
                        r"workflow_run\.(?:conclusion|head_branch|head_repository)", sc
                    ):
                        guarded = True
                    uses = scalar_str(st.get("uses"))
                    if uses and re.match(r"^actions/download-artifact(?:@|$)", uses.strip()):
                        downloads.append(st.entry("uses")[0])  # type: ignore[index]
        entry = root.entry("on")
        line = entry[0].line if entry else 1
        if not guarded:
            self.add(
                "workflow-run-unguarded",
                line,
                "workflow_run trigger has no if: guard on workflow_run.conclusion or head_branch.",
            )
        for k in downloads:
            self.add(
                "workflow-run-artifact",
                k.line,
                "workflow_run workflow downloads artifacts with actions/download-artifact.",
                k.column,
            )

    def check_secrets_everywhere(self, root: Node) -> None:
        # toJSON(secrets) anywhere in the document
        for node in walk(root):
            if node.kind == "scalar" and isinstance(node.value, str) and "${{" in node.value:
                for line, body, _ in self.expr_spans(node):
                    if re.search(r"toJSON\(\s*secrets\s*\)", body, re.I):
                        self.add(
                            "secrets-tojson",
                            line,
                            "toJSON(secrets) exposes every secret in one value.",
                        )

    # -- jobs --
    def check_job(self, jkey: Node, job: Node) -> None:
        jname = str(jkey.value)
        reusable = job.has("uses")
        perms = job.get("permissions")
        if perms is not None:
            if not self._perm_write_all(perms, f"on job '{jname}'"):
                if set(self.trig) & UNTRUSTED_TRIGGERS:
                    for scope, k in self._broad_writes(perms):
                        self.add(
                            "permissions-broad-write",
                            k.line,
                            f"Job '{jname}' has {scope}: write and the workflow runs on "
                            f"{', '.join(sorted(set(self.trig) & UNTRUSTED_TRIGGERS))}.",
                            k.column,
                        )
        if reusable:
            sec = job.get("secrets")
            if sec is not None and sec.kind == "scalar" and sec.value == "inherit":
                k = job.entry("secrets")[0]  # type: ignore[index]
                self.add(
                    "secrets-inherit",
                    k.line,
                    f"Job '{jname}' passes secrets: inherit to a reusable workflow.",
                    k.column,
                )
            self.check_uses(job, job.entry("uses")[1], job.entry("uses")[0])  # type: ignore[index]
        else:
            if not job.has("timeout-minutes"):
                self.add(
                    "missing-timeout",
                    jkey.line,
                    f"Job '{jname}' has no timeout-minutes.",
                    jkey.column,
                )
        if is_true(job.get("continue-on-error")):
            k = job.entry("continue-on-error")[0]  # type: ignore[index]
            self.add(
                "continue-on-error", k.line, f"Job '{jname}' has continue-on-error: true.", k.column
            )
        self.check_if(job)
        self.check_runner(jkey, job)
        self.check_images(job)
        # job-level env
        self.check_secret_map(job.get("env"))

        steps = job.get("steps")
        if steps is None or steps.kind != "seq":
            return
        for idx, st in enumerate(steps.items):
            if st.kind == "map":
                self.check_step(jname, idx, st)

    def check_runner(self, jkey: Node, job: Node) -> None:
        bad = sorted(set(self.trig) & PR_TRIGGERS)
        if not bad:
            return
        ro = job.get("runs-on")
        if ro is None:
            return
        labels: list[str] = []
        target = ro
        if ro.kind == "map":
            labels_node = ro.get("labels")
            if labels_node is not None:
                target = labels_node
            else:
                group = ro.get("group")
                if group is not None:
                    k = ro.entry("group")[0]  # type: ignore[index]
                    self.add(
                        "self-hosted-untrusted-trigger",
                        k.line,
                        f"Job '{jkey.value}' runs on a runner group and the workflow is triggered by {', '.join(bad)}.",
                        k.column,
                    )
                return
        if target.kind == "scalar":
            labels = [str(target.value)]
        elif target.kind == "seq":
            labels = [str(i.value) for i in target.items if i.kind == "scalar"]
        if any(lb.strip().lower() == "self-hosted" for lb in labels):
            k = job.entry("runs-on")[0]  # type: ignore[index]
            self.add(
                "self-hosted-untrusted-trigger",
                k.line,
                f"Job '{jkey.value}' uses a self-hosted runner and the workflow is triggered by {', '.join(bad)}.",
                k.column,
            )

    def _image_floating(self, image: str) -> bool:
        img = image.strip()
        if "${{" in img:
            return False
        if "@sha256:" in img:
            return False
        slash = img.rfind("/")
        colon = img.rfind(":")
        if colon > slash:
            tag = img[colon + 1 :]
            return tag == "latest" or tag == ""
        return True

    def check_images(self, job: Node) -> None:
        cont = job.get("container")
        if cont is not None:
            img_node = cont if cont.kind == "scalar" else cont.get("image")
            img = scalar_str(img_node)
            if img is not None and img_node is not None and self._image_floating(img):
                self.add(
                    "unpinned-image",
                    img_node.line,
                    f"Container image '{img}' is not pinned to a version or digest.",
                    img_node.column,
                )
            if cont.kind == "map":
                self.check_secret_map(cont.get("env"))
        services = job.get("services")
        if services is not None and services.kind == "map":
            for _, svc in services.pairs:
                if svc.kind == "scalar":
                    if self._image_floating(str(svc.value)):
                        self.add(
                            "unpinned-image",
                            svc.line,
                            f"Service image '{svc.value}' is not pinned to a version or digest.",
                            svc.column,
                        )
                elif svc.kind == "map":
                    img_node = svc.get("image")
                    img = scalar_str(img_node)
                    if img is not None and img_node is not None and self._image_floating(img):
                        self.add(
                            "unpinned-image",
                            img_node.line,
                            f"Service image '{img}' is not pinned to a version or digest.",
                            img_node.column,
                        )

    def check_if(self, node: Node) -> None:
        entry = node.entry("if")
        if entry is None:
            return
        k, v = entry
        if v.kind != "scalar" or not isinstance(v.value, str):
            return
        text = v.value.strip()
        reason = None
        if v.style in ("'", '"') and "${{" not in text:
            if text.lower() in ("false", "true"):
                reason = f'if: "{text}" is a string, and any non-empty string is true.'
        if reason is None and text[:1] in ("'", '"') and "${{" in text:
            reason = "if: wraps the ${{ }} expression in extra quotes, so it is a non-empty string and always true."
        if reason is None:
            m = re.fullmatch(r"\$\{\{\s*(['\"])(.*?)\1\s*\}\}", text, re.S)
            if m:
                reason = "if: ${{ }} contains only a quoted string literal, which is always true."
        if reason:
            self.add("if-condition-trap", v.line, reason, v.column)

    # -- steps --
    def check_step(self, jname: str, idx: int, st: Node) -> None:
        label = scalar_str(st.get("name")) or f"step {idx + 1}"
        self.check_if(st)
        if is_true(st.get("continue-on-error")):
            k = st.entry("continue-on-error")[0]  # type: ignore[index]
            self.add(
                "continue-on-error",
                k.line,
                f"'{label}' in job '{jname}' has continue-on-error: true.",
                k.column,
            )
        uses_entry = st.entry("uses")
        if uses_entry is not None:
            self.check_uses(st, uses_entry[1], uses_entry[0])
            uses = scalar_str(uses_entry[1]) or ""
            if re.match(r"^actions/checkout(?:@|$)", uses.strip()):
                self.check_checkout(st)
        self.check_secret_map(st.get("env"))
        self.check_secret_map(st.get("with"))
        run = st.get("run")
        if run is not None and run.kind == "scalar" and isinstance(run.value, str):
            self.check_run(run, label)

    def check_checkout(self, st: Node) -> None:
        with_ = st.get("with")
        pc = with_.get("persist-credentials") if with_ is not None else None
        if not is_false(pc):
            k = st.entry("uses")[0]  # type: ignore[index]
            self.add(
                "checkout-persist-credentials",
                k.line,
                "actions/checkout does not set persist-credentials: false.",
                k.column,
            )
        if "pull_request_target" in self.trig and with_ is not None:
            ref = with_.get("ref")
            repo = with_.get("repository")
            ref_s = scalar_str(ref) or ""
            repo_s = scalar_str(repo) or ""
            pat = r"pull_request\.head\.(?:sha|ref)|github\.head_ref|pull_request\.head\.repo"
            if re.search(pat, ref_s) or re.search(r"pull_request\.head\.repo\.full_name", repo_s):
                node = ref if re.search(pat, ref_s) and ref is not None else repo
                assert node is not None
                self.add(
                    "pull-request-target-checkout",
                    node.line,
                    "pull_request_target workflow checks out the pull request head"
                    + (f" (ref: {ref_s.strip()})." if ref_s else "."),
                    node.column,
                )

    def check_uses(self, owner: Node, val: Node, key: Node) -> None:
        uses = scalar_str(val)
        if uses is None:
            return
        u = uses.strip()
        line = val.line
        if u.startswith("./") or u.startswith("../"):
            return
        if "${{" in u:
            return
        if u.startswith("docker://"):
            img = u[len("docker://") :]
            if self._image_floating(img):
                self.add(
                    "unpinned-docker-action",
                    line,
                    f"docker:// action '{u}' is not pinned to a digest or fixed tag.",
                    val.column,
                )
            return
        if "@" not in u:
            ref = ""
            name = u
        else:
            name, ref = u.rsplit("@", 1)
        if SHA40.match(ref):
            return
        owner_name = name.split("/")[0].lower()
        shown = ref if ref else "(no ref)"
        if owner_name in ("actions", "github") and "/" in name:
            self.add(
                "unpinned-first-party-action",
                line,
                f"'{u}' is pinned to {shown}, a mutable tag or branch.",
                val.column,
            )
        else:
            self.add(
                "unpinned-action",
                line,
                f"'{u}' is pinned to {shown}, a mutable tag or branch.",
                val.column,
            )

    def check_secret_map(self, m: Node | None) -> None:
        if m is None or m.kind != "map":
            return
        for k, v in m.pairs:
            if v.kind != "scalar" or not isinstance(v.value, str):
                continue
            val = v.value
            if "${{" in val:
                continue
            if any(p.search(val) for p in TOKEN_VALUE):
                self.add(
                    "hardcoded-secret",
                    v.line,
                    f"'{k.value}' looks like a hardcoded credential.",
                    v.column,
                )
                continue
            if k.kind == "scalar" and isinstance(k.value, str) and SECRET_KEY.search(k.value):
                v2 = val.strip()
                if len(v2) >= 8 and not PLACEHOLDER.match(v2) and " " not in v2:
                    self.add(
                        "hardcoded-secret",
                        v.line,
                        f"'{k.value}' has a hardcoded value that looks like a credential.",
                        v.column,
                    )

    def check_run(self, run: Node, label: str) -> None:
        script = str(run.value)
        spans = self.expr_spans(run)
        # map each expression to its source line text
        for line, body, off in spans:
            bad = untrusted_in(body)
            if bad:
                self.add(
                    "template-injection",
                    line,
                    f"Untrusted value {bad} is interpolated into the run: script of '{label}'.",
                )
                src_line = self.src.lines[line - 1] if line - 1 < len(self.src.lines) else ""
                if re.search(r"GITHUB_(?:ENV|PATH)\b", src_line):
                    self.add(
                        "github-env-injection",
                        line,
                        f"Untrusted value {bad} is written to GITHUB_ENV or GITHUB_PATH in '{label}'.",
                    )
            if re.search(r"\bsecrets\.", body, re.I) and not re.search(
                r"toJSON\(\s*secrets", body, re.I
            ):
                self.add(
                    "secrets-echo",
                    line,
                    f"A secret is interpolated directly into the run: script of '{label}'.",
                )
        # line-based checks on the script text
        lines = script.split("\n")
        for sline in lines:
            for m in re.finditer(r"::(set-output|save-state|add-path|set-env)\b", sline):
                cmd = m.group(1)
                ln = self._find_script_line(run, sline)
                if cmd in ("set-env", "add-path"):
                    self.add(
                        "deprecated-env-command",
                        ln,
                        f"Disabled workflow command ::{cmd} is used in '{label}'.",
                    )
                else:
                    self.add(
                        "deprecated-workflow-command",
                        ln,
                        f"Deprecated workflow command ::{cmd} is used in '{label}'.",
                    )
            if re.search(
                r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:/\S+/)?(?:ba|z|da)?sh\b", sline
            ):
                ln = self._find_script_line(run, sline)
                self.add(
                    "remote-script-pipe", ln, f"A remote script is piped into a shell in '{label}'."
                )

    def _find_script_line(self, run: Node, sline: str) -> int:
        needle = sline.strip()
        start = self._offset(run)
        end = self._scalar_region_end(run)
        region = self.src.text[start:end]
        pos = region.find(needle) if needle else -1
        if pos < 0:
            return run.line
        return self.src.line_of(start + pos)


def walk(n: Node) -> list[Node]:
    out = [n]
    for i in n.items:
        out.extend(walk(i))
    for k, v in n.pairs:
        out.extend(walk(k))
        out.extend(walk(v))
    return out


def audit_text(
    text: str, path: str = "workflow.yml", disabled: set[str] | None = None
) -> dict[str, Any]:
    """Audit one workflow given as text and return its file result."""
    return Auditor(text, path, disabled).run()
