"""Checks for SC028. Deterministic, offline."""

from __future__ import annotations

from .model import Finding
from .source import SourcePackage


def check_cve(package: SourcePackage) -> list[Finding]:
    return []
