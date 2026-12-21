"""Group lintian output that the user already produced. Never runs lintian."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .model import Finding, make_finding

SEVERITY_NAMES = {
    "E": "error", "W": "warning", "I": "info", "P": "pedantic",
    "X": "experimental", "O": "overridden", "M": "masked",
}
ORDER = "EWIPXOM"
# Always reported while a package is only prepared, not a real problem.
EXPECTED_WHILE_UNRELEASED = {
    "bad-distribution-in-changes-file", "unreleased-changes",
}
# Warning tags that another rule (SC022, first upload closes no bug) already reports.
COVERED_BY_OTHER_RULES = {"initial-upload-closes-no-bugs"}
_LINE = re.compile(
    r"^(?P<sev>[EWIPXOM]): (?P<pkg>\S+?)(?: (?P<type>[a-z]+))?: "
    r"(?P<tag>[a-z0-9][a-z0-9.+-]*)(?: (?P<extra>.*))?$"
)


@dataclass
class LintianTag:
    severity: str
    tag: str
    count: int
    expected: bool
    lines: list[str]


@dataclass
class LintianReport:
    path: str
    tags: list[LintianTag]
    unparsed: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "tags": [asdict(item) for item in self.tags],
            "unparsed": self.unparsed,
        }


def parse(text: str, path: str) -> LintianReport:
    groups: dict[tuple[str, str], list[str]] = {}
    unparsed: list[str] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        match = _LINE.match(raw)
        if match is None:
            unparsed.append(raw)
            continue
        groups.setdefault((match.group("sev"), match.group("tag")), []).append(raw)
    tags = [
        LintianTag(
            SEVERITY_NAMES[sev], tag, len(rows),
            tag in EXPECTED_WHILE_UNRELEASED, rows,
        )
        for (sev, tag), rows in groups.items()
    ]
    tags.sort(key=lambda t: (ORDER.index(
        next(k for k, v in SEVERITY_NAMES.items() if v == t.severity)), t.tag))
    return LintianReport(path, tags, unparsed)


def findings(report: LintianReport) -> list[Finding]:
    result = []
    for item in report.tags:
        if item.severity == "error" and not item.expected:
            for row in item.lines:
                result.append(
                    make_finding("SC050", "lintian output", None, row,
                                 f"lintian error {item.tag}")
                )
        elif (item.severity == "warning" and not item.expected
              and item.tag not in COVERED_BY_OTHER_RULES):
            for row in item.lines:
                result.append(
                    make_finding("SC051", "lintian output", None, row,
                                 f"lintian warning {item.tag}")
                )
    return result
