"""The deterministic checks. Same input always gives the same findings."""

from __future__ import annotations

import re
from email.utils import parsedate_to_datetime

from .checks_cve import check_cve
from .checks_description import check_description
from .checks_rules import check_rules
from .model import Finding, make_finding, parse_deb822
from .source import SourcePackage

# Update this when Debian Policy publishes a new Standards-Version.
LATEST_STANDARDS_VERSION = (4, 7, 4)

KNOWN_SUITES = {
    "unstable", "UNRELEASED", "experimental", "testing", "stable",
    "oldstable", "oldoldstable", "sid",
}
SUITE_SUFFIXES = ("-backports", "-security", "-proposed-updates", "-updates")
PLACEHOLDERS = re.compile(
    r"<insert[^>]*>|<years>|<put author|<url://example\.com>|\bFIXME\b|\bTODO\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"^[^<>]+ <[^<>@\s]+@[^<>@\s]+>$")


def line_of(text: str, number: int) -> str:
    lines = text.splitlines()
    return lines[number - 1] if 0 < number <= len(lines) else ""


def run_all(package: SourcePackage) -> list[Finding]:
    findings: list[Finding] = []
    findings += check_watch(package)
    findings += check_changelog(package)
    findings += check_control(package)
    findings += check_copyright(package)
    findings += check_description(package)
    findings += check_rules(package)
    findings += check_cve(package)
    return findings


# ---- watch -------------------------------------------------------------

_V4_VERSION = re.compile(r"^\s*version\s*=\s*(\d+)\s*$", re.IGNORECASE)
_V5_VERSION = re.compile(r"^\s*Version\s*:\s*(\d+)\s*$")
_OLD_PYPI = re.compile(r"^https?://(?:pypi\.python\.org|pypi\.debian\.net|pypi\.io)/")
_GITHUB = re.compile(r"^https?://(?:api\.|www\.)?github\.com/")
_GROUP_FIRST = re.compile(r"^\((?!\?)")
_DIGITS = re.compile(r"\\d|\[0-9\]")


def _github_pattern_misses_v(pattern: str) -> bool:
    segment = pattern.rsplit("/", 1)[-1]
    return bool(_GROUP_FIRST.match(segment) and _DIGITS.search(segment))


def check_watch(package: SourcePackage) -> list[Finding]:
    text = package.get("watch")
    if text is None:
        if package.native:
            return []
        return [make_finding("SC010", "debian/watch", None, "(file not found)")]
    lines = text.splitlines()
    version = 1
    version_line: int | None = None
    for number, raw in enumerate(lines, start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        v5 = _V5_VERSION.match(raw)
        v4 = _V4_VERSION.match(raw)
        if v5:
            version, version_line = int(v5.group(1)), number
        elif v4:
            version, version_line = int(v4.group(1)), number
        break
    if version >= 5:
        return _check_watch_v5(text, lines)
    return _check_watch_v4(lines, version, version_line)


def _check_watch_v4(
    lines: list[str], version: int, version_line: int | None
) -> list[Finding]:
    findings: list[Finding] = []
    number = version_line or 1
    findings.append(
        make_finding(
            "SC011", "debian/watch", number, lines[number - 1] if lines else "",
            f"watch file format is version {version}",
        )
    )
    index = 0
    while index < len(lines):
        raw = lines[index]
        start = index + 1
        index += 1
        if not raw.strip() or raw.lstrip().startswith("#") or _V4_VERSION.match(raw):
            continue
        logical = raw.rstrip()
        while logical.endswith("\\") and index < len(lines):
            logical = logical[:-1].rstrip() + " " + lines[index].strip()
            index += 1
        tokens = [t for t in logical.split() if not t.startswith("opts=")]
        url = next((t for t in tokens if re.match(r"^(?:https?|ftp)://", t)), None)
        if url is None:
            continue
        if _OLD_PYPI.match(url):
            findings.append(
                make_finding("SC012", "debian/watch", start, raw, f"old PyPI URL {url}")
            )
        after = tokens[tokens.index(url) + 1 :]
        if after and _GITHUB.match(url) and _github_pattern_misses_v(after[0]):
            findings.append(
                make_finding(
                    "SC013", "debian/watch", start, raw,
                    f"pattern {after[0]} does not match tags that start with v",
                )
            )
    return findings


def _check_watch_v5(text: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for paragraph in parse_deb822(text)[1:]:
        template = paragraph.get("Template")
        source = paragraph.get("Source")
        pattern = paragraph.get("Matching-Pattern")
        kinds = {
            item.value.lower() for item in (template, source) if item is not None
        }
        if "github" in kinds and pattern is not None:
            if _github_pattern_misses_v(pattern.value):
                findings.append(
                    make_finding(
                        "SC013", "debian/watch", pattern.line,
                        line_of(text, pattern.line),
                        f"Matching-Pattern {pattern.value} does not match tags "
                        "that start with v",
                    )
                )
        if source is not None and _OLD_PYPI.match(source.value):
            findings.append(
                make_finding(
                    "SC012", "debian/watch", source.line, line_of(text, source.line),
                    f"old PyPI URL {source.value}",
                )
            )
        dist = paragraph.get("Dist")
        if template is not None and template.value.lower() == "pypi" and dist:
            if "-" in dist.value or "." in dist.value:
                findings.append(
                    make_finding(
                        "SC014", "debian/watch", dist.line, line_of(text, dist.line),
                        f"Dist {dist.value} has a dash or dot",
                    )
                )
    return findings


# ---- changelog ---------------------------------------------------------

_FIRST = re.compile(
    r"^(?P<pkg>\S+) \((?P<ver>[^)\s]+)\) (?P<dist>[^;]+?);\s*(?P<meta>.*)$"
)
_TRAILER = re.compile(r"^ -- (?P<who>.+?)  (?P<date>\S.*)$")
_CLOSES_GOOD = re.compile(r"\bCloses: #\d+")
_CLOSES_ANY = re.compile(r"\bcloses?\b[:\s]*#?\s*\d{4,}|\bLP: #\d+", re.IGNORECASE)


def parse_changelog_top(text: str):
    """Return (first_line_no, match, entry_lines, trailer_no) or None."""
    lines = text.splitlines()
    start = next((i for i, row in enumerate(lines) if row.strip()), None)
    if start is None:
        return None
    match = _FIRST.match(lines[start])
    entry: list[tuple[int, str]] = []
    trailer_no: int | None = None
    for index in range(start + 1, len(lines)):
        if lines[index].startswith(" -- "):
            trailer_no = index + 1
            break
        entry.append((index + 1, lines[index]))
    return start + 1, match, entry, trailer_no


def _suite_known(dist: str) -> bool:
    return dist in KNOWN_SUITES or any(
        dist.endswith(suffix) and dist.split("-")[0] in KNOWN_SUITES | {
            "bookworm", "trixie", "forky", "bullseye", "buster"
        }
        for suffix in SUITE_SUFFIXES
    )


def check_changelog(package: SourcePackage) -> list[Finding]:
    text = package.get("changelog")
    path = "debian/changelog"
    if text is None:
        return [make_finding("SC027", path, None, "(file not found)", "changelog is missing")]
    top = parse_changelog_top(text)
    if top is None:
        return [make_finding("SC027", path, None, "(empty file)", "changelog is empty")]
    first_no, match, entry, trailer_no = top
    first_text = line_of(text, first_no)
    if match is None:
        return [make_finding("SC027", path, first_no, first_text)]
    findings: list[Finding] = []
    version = match.group("ver")
    dist = match.group("dist").strip()

    if dist == "UNRELEASED":
        findings.append(make_finding("SC020", path, first_no, first_text))
    elif not _suite_known(dist):
        findings.append(
            make_finding("SC021", path, first_no, first_text,
                         f"distribution {dist!r} is not a known suite name")
        )

    if trailer_no is None:
        findings.append(
            make_finding("SC024", path, first_no, first_text,
                         "the top entry has no ' -- ' trailer line")
        )
    else:
        trailer = line_of(text, trailer_no)
        found = _TRAILER.match(trailer)
        try:
            if found is None or "<" not in found.group("who"):
                raise ValueError("shape")
            parsedate_to_datetime(found.group("date"))
        except (ValueError, TypeError):
            findings.append(make_finding("SC024", path, trailer_no, trailer))

    body = [(n, row) for n, row in entry if row.strip()]
    if not any(re.match(r"^  [*+-] ", row) for _, row in body):
        findings.append(make_finding("SC025", path, first_no, first_text))

    good = False
    for number, row in body:
        if _CLOSES_GOOD.search(row):
            good = True
        elif _CLOSES_ANY.search(row):
            findings.append(make_finding("SC023", path, number, row))
    if not good and version.endswith("-1") and "native" not in version:
        findings.append(
            make_finding("SC022", path, first_no, first_text,
                         f"version {version} closes no bug")
        )

    control = package.get("control")
    if control is not None:
        paragraphs = parse_deb822(control)
        source = paragraphs[0].get("Source") if paragraphs else None
        if source is not None and source.value != match.group("pkg"):
            findings.append(
                make_finding(
                    "SC026", path, first_no, first_text,
                    f"changelog says {match.group('pkg')}, control says {source.value}",
                )
            )
    return findings


# ---- control -----------------------------------------------------------

def _sv_tuple(value: str) -> tuple[int, ...] | None:
    if not re.match(r"^\d+\.\d+\.\d+(\.\d+)?$", value):
        return None
    return tuple(int(part) for part in value.split("."))


def _split_addresses(value: str) -> list[str]:
    return [part.strip() for part in re.split(r",\s*", value.replace("\n", " ")) if part.strip()]


def check_control(package: SourcePackage) -> list[Finding]:
    text = package.get("control")
    path = "debian/control"
    if text is None:
        return [make_finding("SC035", path, None, "(file not found)")]
    paragraphs = parse_deb822(text)
    if not paragraphs or paragraphs[0].get("Source") is None:
        return [make_finding("SC035", path, 1, line_of(text, 1), "no Source stanza")]
    source = paragraphs[0]
    findings: list[Finding] = []

    sv = source.get("Standards-Version")
    if sv is None:
        findings.append(make_finding("SC030", path, source.fields[0].line,
                                     line_of(text, source.fields[0].line),
                                     "Standards-Version is missing"))
    else:
        parsed = _sv_tuple(sv.value)
        current = ".".join(map(str, LATEST_STANDARDS_VERSION))
        if parsed is None:
            findings.append(make_finding("SC030", path, sv.line, line_of(text, sv.line),
                                         f"Standards-Version {sv.value!r} is not a version"))
        elif parsed[:3] < LATEST_STANDARDS_VERSION:
            findings.append(make_finding("SC030", path, sv.line, line_of(text, sv.line),
                                         f"Standards-Version {sv.value} is older than {current}"))

    priority = source.get("Priority")
    if priority is not None:
        value = priority.value.lower()
        if value in ("optional", "extra"):
            what = "redundant" if value == "optional" else "obsolete"
            findings.append(make_finding("SC031", path, priority.line,
                                         line_of(text, priority.line),
                                         f"Priority: {priority.value} is {what}"))

    maintainer = source.get("Maintainer")
    if maintainer is None:
        findings.append(make_finding("SC032", path, source.fields[0].line,
                                     line_of(text, source.fields[0].line),
                                     "Maintainer is missing"))
    elif not _EMAIL_RE.match(maintainer.value):
        findings.append(make_finding("SC032", path, maintainer.line,
                                     line_of(text, maintainer.line),
                                     f"Maintainer {maintainer.value!r} is not 'Name <email>'"))

    uploaders = source.get("Uploaders")
    if uploaders is not None:
        entries = _split_addresses(uploaders.value)
        line = line_of(text, uploaders.line)
        for entry in entries:
            if maintainer is not None and entry == maintainer.value:
                findings.append(make_finding("SC033", path, uploaders.line, line,
                                             f"{entry} is both Maintainer and Uploader"))
            elif not _EMAIL_RE.match(entry):
                findings.append(make_finding("SC033", path, uploaders.line, line,
                                             f"Uploaders entry {entry!r} is not 'Name <email>'"))

    for number, row in enumerate(text.splitlines(), start=1):
        if PLACEHOLDERS.search(row) and not row.startswith("#"):
            findings.append(make_finding("SC034", path, number, row))
    return findings


# ---- copyright ---------------------------------------------------------

def check_copyright(package: SourcePackage) -> list[Finding]:
    text = package.get("copyright")
    path = "debian/copyright"
    if text is None:
        return [make_finding("SC040", path, None, "(file not found)")]
    findings: list[Finding] = []
    first = next((i for i, row in enumerate(text.splitlines(), 1) if row.strip()), 1)
    if not re.match(r"^Format:\s*\S+", line_of(text, first)):
        findings.append(make_finding("SC041", path, first, line_of(text, first)))
    for number, row in enumerate(text.splitlines(), start=1):
        if PLACEHOLDERS.search(row):
            findings.append(make_finding("SC042", path, number, row))
    return findings
