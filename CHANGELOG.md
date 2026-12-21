# Changelog

## 0.1.0 (2026-12-21)

First version.

- Audits GitHub Actions workflow files, directories of workflow files, or stdin. The only runtime dependency is PyYAML.
- Reads YAML with YAML 1.2 core types, so the `on` key stays a string, and records line numbers for findings.
- 25 rules (9 error, 12 warning, 4 info) across injection, supply chain, permissions, secrets, triggers, runners and reliability. Every finding has a stable rule id, severity, category, line, column, explanation and suggested fix.
- Inline suppression comments (`# flowaudit-ignore` and `# flowaudit-ignore-next-line`) and `--ignore`.
- Text, JSON, Markdown, SARIF and HTML reports, with `--fail-on error|warning|none`.
- Commands: `audit`, `rules` and `demo`.
- Browser demo that is a JavaScript port of the auditor, checked against Python by parity tests.
