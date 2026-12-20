"""Build the review result and render it as Markdown or JSON."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import lintian as lintian_mod
from .checks import parse_changelog_top, run_all
from .model import SEVERITIES, Finding
from .source import SourcePackage

NOT_CHECKED = [
    "Upstream: no network was used, so uscan was not run and the upstream "
    "version was not looked up.",
    "Build: the package was not built, so build failures are not covered.",
    "Licence: debian/copyright was only checked for existence, format line "
    "and template text, not against the real source files.",
    "Quality: patches, tests and packaging style were not judged.",
]


@dataclass
class Review:
    source: SourcePackage
    package: str | None
    version: str | None
    findings: list[Finding]
    lintian: lintian_mod.LintianReport | None = None
    not_checked: list[str] = field(default_factory=lambda: list(NOT_CHECKED))

    def counts(self) -> dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    @property
    def verdict(self) -> str:
        counts = self.counts()
        if counts["error"]:
            return "not ready: fix the errors first"
        if counts["warning"]:
            return "needs work: review the warnings"
        return "no errors or warnings found by these checks"

    @property
    def exit_code(self) -> int:
        counts = self.counts()
        return 1 if counts["error"] or counts["warning"] else 0

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source.path,
            "kind": self.source.kind,
            "package": self.package,
            "version": self.version,
            "verdict": self.verdict,
            "summary": self.counts(),
            "findings": [item.to_dict() for item in self.findings],
            "lintian": self.lintian.to_dict() if self.lintian else None,
            "not_checked": self.not_checked,
        }


def review(source: SourcePackage, lintian_text: str | None = None,
           lintian_path: str = "") -> Review:
    findings = run_all(source)
    report = None
    if lintian_text is not None:
        report = lintian_mod.parse(lintian_text, lintian_path)
        findings += lintian_mod.findings(report)
    package = version = None
    text = source.get("changelog")
    if text:
        top = parse_changelog_top(text)
        if top and top[1]:
            package, version = top[1].group("pkg"), top[1].group("ver")
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order[f.severity], f.code, f.file, f.line or 0))
    return Review(source, package, version, findings, report)


def to_json(result: Review) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n"


def to_markdown(result: Review) -> str:
    counts = result.counts()
    title = f"{result.package} {result.version}" if result.package else result.source.path
    out = [
        f"# Sponsor review: {title}",
        "",
        f"- Source: `{result.source.path}` ({result.source.kind})",
        f"- Verdict: {result.verdict}",
        f"- Errors: {counts['error']}, warnings: {counts['warning']}, "
        f"info: {counts['info']}",
        "",
        "This report comes from fixed rules. It is the same every time for the "
        "same input and no AI judged the package.",
        "",
        "## Findings",
        "",
    ]
    if not result.findings:
        out += ["No findings.", ""]
    for item in result.findings:
        where = item.file + (f" line {item.line}" if item.line else "")
        out += [
            f"### {item.code} {item.severity}: {item.message}",
            "",
            f"- Where: {where}",
            "- Evidence:",
            "",
            "  ```text",
            f"  {item.evidence}",
            "  ```",
            "",
            f"- Why it matters: {item.why}",
            f"- What to do: {item.fix}",
            "",
        ]
    if result.lintian is not None:
        out += lintian_markdown(result.lintian)
    out += ["## Not checked", ""] + [f"- {line}" for line in result.not_checked] + [""]
    return "\n".join(out)


def lintian_markdown(report: lintian_mod.LintianReport) -> list[str]:
    out = [f"## Lintian output ({report.path})", ""]
    if not report.tags:
        out += ["No tags in the file.", ""]
    else:
        out += ["| Severity | Tag | Count | Note |", "|---|---|---|---|"]
        for item in report.tags:
            note = "normal while the package is not released" if item.expected else ""
            out.append(f"| {item.severity} | {item.tag} | {item.count} | {note} |")
        out.append("")
        for item in report.tags:
            out.append(f"{item.severity} {item.tag}:")
            out.append("")
            out.append("```text")
            out += item.lines
            out += ["```", ""]
    if report.unparsed:
        out += ["Lines that were not lintian tags:", "", "```text", *report.unparsed, "```", ""]
    return out
