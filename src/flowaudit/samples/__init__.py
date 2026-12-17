"""Access the bundled sample workflows."""

from __future__ import annotations

from importlib import resources


def sample_text(which: str) -> str:
    return resources.files(__package__).joinpath(f"{which}.yml").read_text(encoding="utf-8")
