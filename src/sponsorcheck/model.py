"""Shared data: rules, findings and a small deb822 parser."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("error", "warning", "info")


@dataclass(frozen=True)
class Rule:
    code: str
    severity: str
    title: str
    why: str
    fix: str


def _rules(*items: Rule) -> dict[str, Rule]:
    return {item.code: item for item in items}


RULES = _rules(
    Rule("SC010", "warning", "debian/watch is missing",
         "Without a watch file uscan cannot look for new upstream versions, "
         "so the package will not be noticed when upstream releases.",
         "Add a debian/watch file. Format version 5 with a template needs "
         "only a few lines."),
    Rule("SC011", "warning", "debian/watch is older than format version 5",
         "Version 5 is the current format. Older files need hand written "
         "regular expressions that break when the upstream site changes.",
         "Convert the file to version 5, for example with watchmend fix."),
    Rule("SC012", "warning", "debian/watch uses an old PyPI URL",
         "pypi.python.org, pypi.io and pypi.debian.net are old hosts. "
         "The Pypi template in version 5 does the same job.",
         "Use Template: Pypi and Dist: <project name>."),
    Rule("SC013", "warning", "GitHub pattern may miss tags that start with v",
         "A file pattern that starts straight with the version group does not "
         "match tags such as v1.2.3, so uscan stops at the last tag without a v.",
         "Put v? in front of the version group, or use Template: GitHub."),
    Rule("SC014", "info", "PyPI Dist name has a dash or dot",
         "Recent PyPI source files are named with underscores. A Dist with a "
         "dash can match no file at all. This tool cannot see the real file "
         "name offline.",
         "Run uscan --no-download. If it finds nothing, write the Dist name "
         "with underscores (see the pytest-gitconfig case in the README)."),
    Rule("SC020", "info", "changelog distribution is UNRELEASED",
         "UNRELEASED is normal while the package is prepared, but the "
         "upload needs a real distribution.",
         "The sponsor or you set unstable (dch -r) just before the upload."),
    Rule("SC021", "warning", "changelog distribution is not a known name",
         "A misspelled distribution, such as lowercase unreleased, is not "
         "recognised by the archive or by tools.",
         "Use unstable, UNRELEASED or another real suite name."),
    Rule("SC022", "warning", "first upload does not close a bug",
         "A first upload (revision -1) of a new package normally closes the "
         "ITP or RFP bug. An adoption closes the ITA bug.",
         "Add 'Closes: #NNNNNN' to the changelog entry."),
    Rule("SC023", "warning", "bug closing text is not in the standard form",
         "The archive only closes bugs written as 'Closes: #NNNNNN'. Other "
         "spellings are silently ignored.",
         "Write it exactly as Closes: #NNNNNN."),
    Rule("SC024", "warning", "changelog trailer line is malformed",
         "The line ' -- Name <email>  date' must have two spaces before the "
         "date and a valid RFC 2822 date.",
         "Fix it, or let dch write it."),
    Rule("SC025", "warning", "changelog top entry has no change lines",
         "An entry with no '  * ' lines tells nobody what changed.",
         "Describe the change with at least one bullet."),
    Rule("SC026", "error", "changelog package name differs from control",
         "The source name in the first changelog line must equal Source in "
         "debian/control, or the build fails.",
         "Make both names the same."),
    Rule("SC027", "error", "changelog is missing or its first line cannot be read",
         "The first line must look like 'name (version) distribution; "
         "urgency=level'.",
         "Fix the first line, or let dch write it."),
    Rule("SC030", "warning", "Standards-Version is missing or old",
         "Standards-Version says which Debian Policy the package follows. "
         "Sponsors expect the current one.",
         "Read the Policy upgrading checklist and set the current value."),
    Rule("SC031", "info", "Priority field is redundant or obsolete",
         "Priority: optional is the default and is redundant. "
         "Priority: extra is obsolete and no longer allowed.",
         "Remove the Priority line from the source stanza."),
    Rule("SC032", "error", "Maintainer is missing or malformed",
         "Every source package needs a Maintainer in the form "
         "'Name <email>'.",
         "Add or fix the Maintainer field."),
    Rule("SC033", "info", "Uploaders repeats the Maintainer or is malformed",
         "The Maintainer must not be listed again in Uploaders, and every "
         "entry needs the form 'Name <email>'.",
         "Remove the duplicate or fix the entry."),
    Rule("SC034", "warning", "control still has template text",
         "Text such as <insert up to 60 chars description> comes from dh_make "
         "and must be replaced.",
         "Write the real text."),
    Rule("SC035", "error", "debian/control is missing or has no source stanza",
         "The package cannot be built without it.",
         "Add the missing file or stanza."),
    Rule("SC040", "error", "debian/copyright is missing",
         "Every package must carry its copyright and licence information.",
         "Add debian/copyright, preferably in the machine readable format."),
    Rule("SC041", "info", "debian/copyright is not in machine readable format",
         "A Format: line at the top marks the machine readable (DEP-5) "
         "format that sponsors and tools prefer.",
         "Start the file with the Format: line and use stanzas."),
    Rule("SC042", "warning", "debian/copyright still has template text",
         "Placeholders such as <years> or FIXME come from dh_make and must "
         "be replaced.",
         "Write the real text."),
    Rule("SC050", "warning", "lintian reports an error",
         "Lintian errors usually mean the archive or a sponsor will refuse "
         "the upload.",
         "Fix the tag, or explain in the RFS why it is acceptable."),
    Rule("SC028", "warning", "changelog mentions a CVE without a valid CVE id",
         "A security fix should name the CVE id, written CVE-YYYY-NNNN with "
         "at least four digits, so that trackers and users can find it.",
         "Write the full id, for example CVE-2026-12345, in the changelog line."),
    Rule("SC036", "warning", "binary package description is missing or badly formed",
         "Every binary package needs a Description. The first line is a short "
         "synopsis, not a sentence that starts with an article or the package "
         "name, and it should stay within 80 characters.",
         "Write a short synopsis, then a longer description in the lines below."),
    Rule("SC051", "info", "lintian reports a warning",
         "Lintian warnings are not always wrong, but a sponsor will read "
         "them and ask about each one.",
         "Fix the tag, or explain in the RFS why it is acceptable."),
    Rule("SC060", "warning", "debian/rules is missing, not executable or has no targets",
         "debian/rules is the build script. It must exist, must be "
         "executable, and must call dh or define the standard targets.",
         "Start from a short dh rules file: '%:' then a tab and 'dh $@'."),
)


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    message: str
    file: str
    line: int | None
    evidence: str
    why: str
    fix: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def make_finding(
    code: str,
    file: str,
    line: int | None,
    evidence: str,
    message: str = "",
    severity: str | None = None,
) -> Finding:
    rule = RULES[code]
    return Finding(
        code=code,
        severity=severity or rule.severity,
        title=rule.title,
        message=message or rule.title,
        file=file,
        line=line,
        evidence=evidence,
        why=rule.why,
        fix=rule.fix,
    )


@dataclass
class Field:
    name: str
    value: str
    line: int


@dataclass
class Paragraph:
    fields: list[Field] = field(default_factory=list)

    def get(self, name: str) -> Field | None:
        for item in self.fields:
            if item.name.lower() == name.lower():
                return item
        return None


def parse_deb822(text: str) -> list[Paragraph]:
    """Parse deb822 text into paragraphs. Comment lines are skipped."""
    paragraphs: list[Paragraph] = []
    current: Paragraph | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        if raw.startswith("#"):
            continue
        if not raw.strip():
            current = None
            continue
        if raw[0] in " \t":
            if current is not None and current.fields:
                current.fields[-1].value += "\n" + raw.strip()
            continue
        name, sep, value = raw.partition(":")
        if not sep:
            continue
        if current is None:
            current = Paragraph()
            paragraphs.append(current)
        current.fields.append(Field(name.strip(), value.strip(), number))
    return paragraphs
