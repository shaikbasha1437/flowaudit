"""flowaudit: audit GitHub Actions workflow files for security, reliability and hygiene issues."""

from __future__ import annotations

__version__ = "0.1.0"

from .audit import audit_text
from .loader import WorkflowError
from .rules import RULES, rule_list

__all__ = ["RULES", "WorkflowError", "__version__", "audit_text", "rule_list"]
