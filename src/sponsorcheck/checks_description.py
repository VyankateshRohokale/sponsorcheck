"""Checks for SC036. Deterministic, offline."""

from __future__ import annotations

import re

from .model import Finding, make_finding, parse_deb822
from .source import SourcePackage

_ARTICLE_RE = re.compile(r"(a|an|the)\s", re.IGNORECASE)
_TEMPLATE_RE = re.compile(r"<[^>]*>")


def _line_of(text: str, number: int) -> str:
    lines = text.splitlines()
    return lines[number - 1] if 0 < number <= len(lines) else ""


def check_description(package: SourcePackage) -> list[Finding]:
    text = package.get("control")
    if text is None:
        return []
    path = "debian/control"
    findings: list[Finding] = []
    for para in parse_deb822(text)[1:]:
        name_field = para.get("Package")
        if name_field is None:
            continue
        name = name_field.value
        desc = para.get("Description")
        if desc is None:
            findings.append(make_finding(
                "SC036", path, name_field.line, _line_of(text, name_field.line),
                f"package {name} has no Description"))
            continue
        evidence = _line_of(text, desc.line)
        synopsis = desc.value.split("\n", 1)[0].strip()
        if not synopsis:
            findings.append(make_finding("SC036", path, desc.line, evidence,
                                         f"package {name} has an empty synopsis"))
            continue
        if _TEMPLATE_RE.search(synopsis):
            continue
        if len(synopsis) > 80:
            findings.append(make_finding(
                "SC036", path, desc.line, evidence,
                f"synopsis is {len(synopsis)} characters, more than 80"))
        if _ARTICLE_RE.match(synopsis):
            findings.append(make_finding("SC036", path, desc.line, evidence,
                                         "synopsis starts with an article"))
        elif name and re.match(re.escape(name) + r"(?![\w.+-])", synopsis, re.IGNORECASE):
            findings.append(make_finding("SC036", path, desc.line, evidence,
                                         "synopsis starts with the package name"))
    return findings
