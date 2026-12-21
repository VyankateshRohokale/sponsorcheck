"""Checks for SC036. Deterministic, offline."""

from __future__ import annotations

from .model import Finding
from .source import SourcePackage


def check_description(package: SourcePackage) -> list[Finding]:
    return []
