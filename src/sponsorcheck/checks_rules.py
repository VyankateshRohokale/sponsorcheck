"""Checks for SC060. Deterministic, offline."""

from __future__ import annotations

from .model import Finding
from .source import SourcePackage


def check_rules(package: SourcePackage) -> list[Finding]:
    return []
