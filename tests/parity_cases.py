"""Fixture workflows shared by the Python package and the browser demo parity test."""

from __future__ import annotations

from flowaudit.samples import sample_text

E = "$" + "{{"


def ex(body: str) -> str:
    return E + " " + body + " }}"


def _case(name, text, path="workflow.yml", disabled=None, fail_on="error"):
    c = {"name": name, "text": text, "path": path, "failOn": fail_on}
    if disabled:
        c["disabled"] = disabled
    return c


BASE_HEAD = "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 10<NL>    steps:<NL>"


def step_case(name, steps, head=BASE_HEAD):
    return _case(name, head + steps)


UNTRUSTED = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.commits[0].message",
    "github.event.commits[*].message",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.head_ref",
    "github.event.pages[*].page_name",
    "GitHub.Head_Ref",
]
TRUSTED = [
    "github.sha",
    "github.repository",
    "matrix.os",
    "env.X",
    "github.event.pull_request.number",
    "inputs.a",
]

TRIGGERS = [
    "on: push<NL>",
    "on: pull_request<NL>",
    "on: [push, pull_request]<NL>",
    "on:<NL>  pull_request:<NL>    types: [opened]<NL>",
    "on: pull_request_target<NL>",
    "on:<NL>  issue_comment:<NL>    types: [created]<NL>",
    "on:<NL>  workflow_run:<NL>    workflows: [CI]<NL>    types: [completed]<NL>",
    "on: workflow_dispatch<NL>",
    "'on': push<NL>",
    "on:<NL>  schedule:<NL>    - cron: '0 0 * * *'<NL>",
]
PERMS = [
    "",
    "permissions: write-all<NL>",
    "permissions: read-all<NL>",
    "permissions:<NL>  contents: read<NL>",
    "permissions:<NL>  contents: write<NL>",
    "permissions:<NL>  id-token: write<NL>  packages: write<NL>",
    "permissions: {}<NL>",
    "permissions:<NL>",
]
USES = [
    "actions/checkout@v4",
    "actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab",
    "actions/setup-node@v4",
    "github/codeql-action/init@v3",
    "vendor/tool@v1",
    "vendor/tool@main",
    "vendor/tool@master",
    "vendor/tool@8e5e7e5ab8b370d6c329ec480221332ada57f0ab",
    "vendor/tool",
    "./local",
    "../up/local",
    "docker://alpine",
    "docker://alpine:latest",
    "docker://alpine:3.19",
    "docker://alpine@sha256:" + "a" * 64,
    "vendor/wf/.github/workflows/x.yml@v2",
    "actions/checkout",
    "vendor/tool@" + ex("matrix.v"),
]
RUNS = [
    'echo "hi"',
    'echo "' + ex("github.event.issue.title") + '"',
    'echo "' + ex("github.head_ref") + '" >> "$GITHUB_ENV"',
    'echo "X=' + ex("github.event.pull_request.title") + '" >> $GITHUB_PATH',
    'echo "' + ex("secrets.TOKEN") + '"',
    "echo '" + ex("toJSON(secrets)") + "'",
    'echo "::set-output name=a::b"',
    'echo "::save-state name=a::b"',
    'echo "::set-env name=a::b"',
    'echo "::add-path /x"',
    "curl -sSL https://get.example.com/i.sh | bash",
    "wget -qO- https://get.example.com/i.sh | sudo sh",
    "curl -sSL https://get.example.com/i.sh -o i.sh",
    'echo "' + ex("github.sha") + '"',
    "npm test",
]
IFS = [
    "false",
    '"false"',
    "'true'",
    ex("false"),
    ex("'false'"),
    ex('"yes"'),
    ex("github.ref == 'refs/heads/main'"),
    "success()",
    "\"'" + ex("github.ref") + "'\"",
]

PRT_HEAD = "on: pull_request_target<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 10<NL>    steps:<NL>"
SIMPLE = "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 5<NL>"


def build_cases() -> list[dict]:
    cases: list[dict] = []
    for which in ("vulnerable", "hardened", "pr-target", "workflow-run"):
        text = sample_text(which)
        cases.append(_case(f"sample {which}", text, f"samples/{which}.yml"))
        cases.append(
            _case(
                f"sample {which} fail-on warning", text, f"samples/{which}.yml", fail_on="warning"
            )
        )
        cases.append(
            _case(f"sample {which} fail-on none", text, f"samples/{which}.yml", fail_on="none")
        )
        cases.append(
            _case(f"sample {which} crlf", text.replace("<NL>", "<CR><NL>"), f"samples/{which}.yml")
        )
        cases.append(_case(f"sample {which} bom", "<BOM>" + text, f"samples/{which}.yml"))
        cases.append(
            _case(
                f"sample {which} no trailing newline", text.rstrip("<NL>"), f"samples/{which}.yml"
            )
        )

    for ctx in UNTRUSTED + TRUSTED:
        cases.append(step_case(f"run ctx {ctx}", '      - run: echo "' + ex(ctx) + '"<NL>'))
        cases.append(
            step_case(
                f"block ctx {ctx}",
                '      - run: |<NL>          echo start<NL>          echo "'
                + ex(ctx)
                + '"<NL>          echo end<NL>',
            )
        )
        cases.append(
            step_case(
                f"folded ctx {ctx}",
                '      - run: >-<NL>          echo<NL>          "' + ex(ctx) + '"<NL>',
            )
        )
        cases.append(
            step_case(
                f"env ctx {ctx}",
                "      - env:<NL>          V: " + ex(ctx) + '<NL>        run: echo "$V"<NL>',
            )
        )
        cases.append(
            step_case(
                f"envfile ctx {ctx}", '      - run: echo "V=' + ex(ctx) + '" >> "$GITHUB_ENV"<NL>'
            )
        )

    for trig in TRIGGERS:
        for perm in PERMS:
            for conc in (
                "",
                "concurrency:<NL>  group: g<NL>  cancel-in-progress: true<NL>",
                "concurrency: g<NL>",
                "concurrency:<NL>  group: g<NL>  cancel-in-progress: false<NL>",
            ):
                text = (
                    trig
                    + perm
                    + conc
                    + "jobs:<NL>  a:<NL>    runs-on: ubuntu-latest<NL>    steps:<NL>      - run: echo hi<NL>  b:<NL>    runs-on: self-hosted<NL>    timeout-minutes: 5<NL>    permissions:<NL>      contents: write<NL>    steps:<NL>      - run: echo hi<NL>"
                )
                cases.append(_case(f"trig {trig!r} perm {perm!r} conc {conc!r}", text))

    for uses in USES:
        cases.append(step_case(f"uses {uses}", f"      - uses: {uses}<NL>"))
        cases.append(
            step_case(
                f"uses {uses} persist false",
                f"      - uses: {uses}<NL>        with:<NL>          persist-credentials: false<NL>",
            )
        )
        cases.append(
            step_case(
                f"uses {uses} pr target",
                "      - uses: "
                + uses
                + "<NL>        with:<NL>          ref: "
                + ex("github.event.pull_request.head.sha")
                + "<NL>",
                head=PRT_HEAD,
            )
        )
        cases.append(
            step_case(
                f"uses {uses} pr target head ref",
                "      - uses: "
                + uses
                + "<NL>        with:<NL>          ref: refs/heads/"
                + ex("github.head_ref")
                + "<NL>",
                head=PRT_HEAD,
            )
        )
        cases.append(
            step_case(
                f"uses {uses} pr target repo",
                "      - uses: "
                + uses
                + "<NL>        with:<NL>          repository: "
                + ex("github.event.pull_request.head.repo.full_name")
                + "<NL>",
                head=PRT_HEAD,
            )
        )

    for run in RUNS:
        cases.append(step_case(f"run {run}", f"      - run: {run}<NL>"))
        cases.append(
            step_case(
                f"run block {run}",
                "      - name: Named step<NL>        run: |<NL>          "
                + run
                + "<NL>          echo done<NL>",
            )
        )
        cases.append(
            step_case(
                f"run quoted {run}",
                '      - run: "' + run.replace("<BS>", "<BS><BS>").replace('"', '<BS>"') + '"<NL>',
            )
        )

    for cond in IFS:
        cases.append(step_case(f"if step {cond}", f"      - if: {cond}<NL>        run: echo<NL>"))
        cases.append(
            _case(
                f"if job {cond}",
                SIMPLE + "    if: " + cond + "<NL>    steps:<NL>      - run: echo<NL>",
            )
        )

    for img in (
        "node",
        "node:latest",
        "node:22",
        "node@sha256:" + "b" * 64,
        "registry.example.com/o/i:latest",
        "localhost:5000/x",
    ):
        cases.append(
            _case(
                f"container {img}",
                SIMPLE + "    container: " + img + "<NL>    steps:<NL>      - run: echo<NL>",
            )
        )
        cases.append(
            _case(
                f"container map {img}",
                SIMPLE
                + "    container:<NL>      image: "
                + img
                + "<NL>    steps:<NL>      - run: echo<NL>",
            )
        )
        cases.append(
            _case(
                f"service {img}",
                SIMPLE
                + "    services:<NL>      db:<NL>        image: "
                + img
                + "<NL>      cache: "
                + img
                + "<NL>    steps:<NL>      - run: echo<NL>",
            )
        )

    for envline in (
        "  DEPLOY_PASSWORD: fake-deploy-pass-123",
        "  API_TOKEN: short",
        "  API_TOKEN: changeme",
        "  NODE_ENV: production",
        "  MY_SECRET: " + ex("secrets.X"),
        "  COUNT: 123456789",
        "  FLAG: true",
        "  T: " + "gh" + "p_" + "a" * 36,
        "  MSG: some words here",
        "  KEY: <placeholder>",
    ):
        cases.append(
            _case(
                f"env {envline}",
                "on: push<NL>permissions:<NL>  contents: read<NL>env:<NL>"
                + envline
                + "<NL>jobs:<NL>  a:<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 5<NL>    env:<NL>    "
                + envline
                + "<NL>    steps:<NL>      - env:<NL>        "
                + envline
                + "<NL>        run: echo<NL>      - uses: ./x<NL>        with:<NL>        "
                + envline
                + "<NL>",
            )
        )

    for runner in (
        "self-hosted",
        "[self-hosted, linux]",
        "ubuntu-latest",
        "[linux]",
        "{ labels: self-hosted }",
        "{ labels: [self-hosted] }",
        "{ group: team }",
    ):
        for trig in ("pull_request", "push", "issue_comment"):
            cases.append(
                _case(
                    f"runner {runner} {trig}",
                    f"on: {trig}<NL>permissions:<NL>  contents: read<NL>concurrency:<NL>  group: g<NL>  cancel-in-progress: true<NL>jobs:<NL>  a:<NL>    runs-on: {runner}<NL>    timeout-minutes: 5<NL>    steps:<NL>      - run: echo<NL>",
                )
            )

    wr = "on:<NL>  workflow_run:<NL>    workflows: [CI]<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 5<NL>"
    for guard in (
        "",
        "    if: " + ex("github.event.workflow_run.conclusion == 'success'") + "<NL>",
    ):
        for dl in ("      - uses: actions/download-artifact@v4<NL>", "      - run: echo<NL>"):
            cases.append(
                _case(
                    f"workflow_run guard {bool(guard)} dl {('download' in dl)}",
                    wr + guard + "    steps:<NL>" + dl,
                )
            )
    cases.append(
        _case(
            "workflow_run step guard",
            wr
            + "    steps:<NL>      - if: github.event.workflow_run.head_branch == 'main'<NL>        uses: actions/download-artifact@v4<NL>",
        )
    )

    for coe in ("true", "false", '"true"'):
        cases.append(
            step_case(
                f"continue {coe}", f"      - continue-on-error: {coe}<NL>        run: echo<NL>"
            )
        )
        cases.append(
            _case(
                f"job continue {coe}",
                SIMPLE + f"    continue-on-error: {coe}<NL>    steps:<NL>      - run: echo<NL>",
            )
        )

    for sec in ("inherit", "{ k: v }"):
        cases.append(
            _case(
                f"secrets {sec}",
                f"on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    uses: ./.github/workflows/x.yml<NL>    secrets: {sec}<NL>  b:<NL>    uses: vendor/wf/.github/workflows/x.yml@main<NL>    secrets: {sec}<NL>",
            )
        )

    supp = [
        "      - uses: vendor/a@v1  # flowaudit-ignore: unpinned-action<NL>",
        "      # flowaudit-ignore-next-line: unpinned-action<NL>      - uses: vendor/a@v1<NL>",
        "      - uses: actions/checkout@v4  # flowaudit-ignore<NL>",
        "      - uses: actions/checkout@v4  # flowaudit-ignore: unpinned-first-party-action<NL>",
        "      - uses: vendor/a@v1  # flowaudit-ignore: no-such-rule<NL>",
        "      - uses: vendor/a@v1  # flowaudit-ignore: unpinned-action, missing-timeout<NL>",
        "      - run: |<NL>          # flowaudit-ignore: remote-script-pipe<NL>          curl -s https://x.example.com/i.sh | sh<NL>",
        "      - run: 'echo <BS>"  # flowaudit-ignore: x<BS>"'<NL>      - uses: vendor/a@v1<NL>",
        "      # flowaudit-ignore-next-line<NL><NL>      - uses: vendor/a@v1<NL>",
        '      - name: "a # b"<NL>        uses: vendor/a@v1  # flowaudit-ignore: unpinned-action<NL>',
        "      - uses: vendor/a@v1  #flowaudit-ignore: unpinned-action<NL>",
        "      - uses: vendor/a@v1  # flowaudit-ignore unpinned-action<NL>",
        "      - uses: vendor/a@v1  # it's fine # flowaudit-ignore: unpinned-action<NL>",
    ]
    for i, s in enumerate(supp):
        cases.append(step_case(f"suppression {i}", s))
    from flowaudit.rules import RULES

    cases.append(
        _case(
            "ignore flag",
            BASE_HEAD + "      - uses: vendor/a@v1<NL>      - uses: actions/checkout@v4<NL>",
            disabled=["unpinned-action", "checkout-persist-credentials"],
        )
    )
    cases.append(_case("ignore flag all", sample_text("vulnerable"), disabled=sorted(RULES)))

    structure = {
        "flow style": "on: [push]<NL>permissions: {contents: read}<NL>jobs: {a: {runs-on: x, timeout-minutes: 3, steps: [{uses: vendor/a@v1}, {run: 'echo "
        + ex("github.head_ref")
        + "'}]}}<NL>",
        "anchors": "on: push<NL>permissions:<NL>  contents: read<NL>x: &d<NL>  timeout-minutes: 3<NL>jobs:<NL>  a: &j<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo<NL>  b: *j<NL>",
        "anchors seq": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 3<NL>    steps: &s<NL>      - uses: vendor/a@v1<NL>  b:<NL>    runs-on: ubuntu-latest<NL>    timeout-minutes: 3<NL>    steps: *s<NL>",
        "anchors scalar": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: &r self-hosted<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo<NL>  b:<NL>    runs-on: *r<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo<NL>",
        "merge": "on: push<NL>permissions:<NL>  contents: read<NL>x-d: &d<NL>  timeout-minutes: 3<NL>jobs:<NL>  a:<NL>    <<: *d<NL>    runs-on: x<NL>    steps:<NL>      - run: echo<NL>",
        "explicit key": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  ? a<NL>  :<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo<NL>",
        "quoted keys": "'on': push<NL>"
        + '"permissions":<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo<NL>',
        "comments": "# top<NL>on: push # c<NL>permissions: # c<NL>  contents: read # c<NL>jobs: # c<NL>  a: # c<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo # c<NL>",
        "doc markers": "---<NL>on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo<NL>...<NL>",
        "empty jobs": "on: push<NL>jobs: {}<NL>",
        "null jobs": "on: push<NL>jobs:<NL>",
        "string job": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a: hello<NL>",
        "plain multiline run": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo a<NL>          "
        + ex("github.head_ref")
        + "<NL>",
        "double quoted multiline": 'on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: "echo a<BS>n '
        + ex("github.head_ref")
        + '<BS>n"<NL>',
        "single quoted multiline": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: 'echo a<NL>          "
        + ex("github.head_ref")
        + "'<NL>",
        "block keep": 'on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: |+<NL>          echo "'
        + ex("github.head_ref")
        + '"<NL><NL>',
        "block indent indicator": 'on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: |2<NL>          echo "'
        + ex("github.head_ref")
        + '"<NL>',
        "unicode": 'on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  café:<NL>    name: "naïve ✓ 😀"<NL>    runs-on: x<NL>    steps:<NL>      - run: echo "'
        + ex("github.head_ref")
        + '"<NL>',
        "trailing blank lines": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo<NL><NL><NL>",
        "yes values": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>    timeout-minutes: 3<NL>    steps:<NL>      - run: echo yes<NL>        if: yes<NL>",
        "on key yes style": "on: yes<NL>jobs:<NL>  a:<NL>    runs-on: x<NL>",
        "numeric job ids": "on: push<NL>permissions:<NL>  contents: read<NL>jobs:<NL>  1:<NL>    runs-on: x<NL>    steps:<NL>      - run: echo<NL>",
    }
    for name, text in structure.items():
        cases.append(_case(f"structure {name}", text))

    errors = {
        "empty": "",
        "comment only": "# nothing<NL>",
        "list": "- a<NL>- b<NL>",
        "scalar": "hello<NL>",
        "no jobs": "name: x<NL>on: push<NL>",
        "bad syntax": "jobs: [<NL>",
        "jobs list": "on: push<NL>jobs: [a]<NL>",
        "multi doc": "a: 1<NL>---<NL>jobs: {}<NL>",
        "duplicate": "jobs:<NL>  a: 1<NL>  a: 2<NL>",
        "unknown tag": "jobs: !foo bar<NL>",
        "unclosed quote": 'jobs:<NL>  a: "x<NL>',
    }
    for name, text in errors.items():
        cases.append(_case(f"error {name}", text))

    def fix(v):
        if isinstance(v, str):
            return (
                v.replace("<NL>", chr(10))
                .replace("<CR>", chr(13))
                .replace("<BS>", chr(92))
                .replace("<BOM>", chr(0xFEFF))
            )
        if isinstance(v, list):
            return [fix(x) for x in v]
        if isinstance(v, dict):
            return {k: fix(x) for k, x in v.items()}
        return v

    return fix(cases)


CASES = build_cases()


def job() -> dict:
    return {"cases": CASES}
