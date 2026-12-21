"""Checks for SC060. Deterministic, offline."""

from __future__ import annotations

import re

from .model import Finding, make_finding
from .source import SourcePackage

_DH = re.compile(r"(?m)^[^#\n]*\bdh(?:[ \t_]|$)")
_INCLUDE = re.compile(r"(?m)^[ \t]*-?include[ \t]+\S*(?:cdbs|dpkg)")
_TARGET = re.compile(r"(?m)^(?:build|build-arch|build-indep|binary|binary-arch|binary-indep|clean)[ \t]*:")


def check_rules(package: SourcePackage) -> list[Finding]:
    text = package.files.get("debian/rules")
    if text is None:
        if "debian/control" in package.files and "debian/changelog" in package.files:
            return [make_finding("SC060", "debian/rules", None, "(file not found)",
                                 "debian/rules is missing.")]
        return []
    lines = text.splitlines()
    first = lines[0] if lines else ""
    findings: list[Finding] = []
    mode = package.modes.get("debian/rules")
    if mode is not None and mode & 0o111 == 0:
        findings.append(make_finding("SC060", "debian/rules", 1, first,
                                     "debian/rules is not executable."))
    if not (_DH.search(text) or _INCLUDE.search(text) or _TARGET.search(text)):
        findings.append(make_finding("SC060", "debian/rules", 1, first,
                                     "debian/rules does not call dh and defines no standard targets."))
    return findings
