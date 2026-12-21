"""Checks for SC028. Deterministic, offline."""

from __future__ import annotations

import re

from .model import Finding, make_finding
from .source import SourcePackage

_VALID = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
_SHORT = re.compile(r"\bCVE-\d{4}-\d{1,3}(?!\d)")
_SEPARATOR = re.compile(r"\bCVE(?:\s+|(?=\d))\d{4}-\d+")
_MENTION = re.compile(
    r"\bCVE\b|security\s+(?:fix|issue)|vulnerabilit", re.IGNORECASE
)


def check_cve(package: SourcePackage) -> list[Finding]:
    from .checks import parse_changelog_top

    text = package.get("changelog")
    if text is None:
        return []
    top = parse_changelog_top(text)
    if top is None:
        return []
    entry = top[2]
    path = "debian/changelog"
    message = "write the id as CVE-YYYY-NNNN with at least four digits"
    findings: list[Finding] = []
    for number, line in entry:
        stripped = _VALID.sub("", line)
        if _SHORT.search(stripped) or _SEPARATOR.search(stripped):
            findings.append(make_finding("SC028", path, number, line, message))
    if findings:
        return findings
    if any(_VALID.search(line) for _, line in entry):
        return []
    for number, line in entry:
        if _MENTION.search(line):
            return [make_finding("SC028", path, number, line, message)]
    return []
