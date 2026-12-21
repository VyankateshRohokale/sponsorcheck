# sponsorcheck

A preflight review of a Debian source package, for people who prepare an RFS
(request for sponsorship) and for the sponsors who read it.

- Python standard library only.
- Deterministic: fixed rules, same input gives the same report. No AI judges
  anything.
- No network by default. It never runs uscan, lintian or a build. It only reads
  files, and a lintian output you saved yourself.
- Plain explanations and the exact lines that triggered each finding.

Version 0.1. Python 3.9 or newer.

## Use

```
sponsorcheck PATH [--lintian FILE] [--json]
```

`PATH` is a source directory that has `debian/` in it, or a `.dsc` file. For a
`.dsc` the `debian.tar.*` (or, for a native package, the source tarball) must
be in the same directory. Nothing is unpacked to disk.

`--lintian FILE` groups a lintian output you saved, for example
`lintian -I --pedantic *.changes > lintian.txt`.

Exit codes: `0` no errors or warnings (info is fine), `1` errors or warnings,
`2` the input could not be read.

## What it checks

| Code  | Severity | Check |
|-------|----------|-------|
| SC010 | warning  | `debian/watch` missing (not for native packages) |
| SC011 | warning  | watch file older than format version 5 |
| SC012 | warning  | old PyPI URL in the watch file |
| SC013 | warning  | GitHub pattern that misses tags starting with `v` |
| SC014 | info     | PyPI `Dist` with a dash or dot (sdist may use underscores) |
| SC020 | info     | changelog distribution is UNRELEASED |
| SC021 | warning  | changelog distribution is not a known suite name |
| SC022 | warning  | first upload (`-1`) closes no bug |
| SC023 | warning  | bug closing text not written as `Closes: #NNNNNN` |
| SC024 | warning  | changelog trailer line or date is malformed |
| SC025 | warning  | top changelog entry has no change lines |
| SC026 | error    | changelog package name differs from `Source` |
| SC027 | error    | changelog missing or first line unreadable |
| SC028 | warning  | top changelog entry mentions a CVE or security fix without a valid `CVE-YYYY-NNNN` id, or has a malformed id |
| SC030 | warning  | Standards-Version missing, malformed or older than 4.7.4 |
| SC031 | info     | `Priority` in the source stanza is redundant (optional) or obsolete (extra) |
| SC032 | error    | Maintainer missing or not `Name <email>` |
| SC033 | info     | Maintainer repeated in Uploaders, or a malformed Uploaders entry |
| SC034 | warning  | `debian/control` still has dh_make template text |
| SC035 | error    | `debian/control` missing or without a source stanza |
| SC036 | warning  | binary package Description missing, empty, over 80 characters, or starting with an article or the package name |
| SC040 | error    | `debian/copyright` missing |
| SC041 | info     | `debian/copyright` not in machine readable format |
| SC042 | warning  | `debian/copyright` still has template text |
| SC050 | warning  | an error tag in the lintian output you gave |
| SC051 | info     | a warning tag in the lintian output you gave (tags normal while unreleased, and the one SC022 already reports, are skipped) |
| SC060 | warning  | `debian/rules` missing, not executable, or without `dh` and without standard targets |

The watch rules follow the same ideas as
[watchmend](https://github.com/VyankateshRohokale/watchmend), which can also
fix them. The current Standards-Version is a constant in `checks.py`; update it
when Debian Policy changes.

## Examples

A package with one thing to look at (see the credit below):

```
$ sponsorcheck tests/fixtures/pytest-gitconfig
# Sponsor review: pytest-gitconfig 1.2-1

- Source: `tests/fixtures/pytest-gitconfig` (directory)
- Verdict: no errors or warnings found by these checks
- Errors: 0, warnings: 0, info: 1

This report comes from fixed rules. It is the same every time for the same input and no AI judged the package.

## Findings

### SC014 info: Dist pytest-gitconfig has a dash or dot

- Where: debian/watch line 4
- Evidence:

  ```text
  Dist: pytest-gitconfig
  ```

- Why it matters: Recent PyPI source files are named with underscores. A Dist with a dash can match no file at all. This tool cannot see the real file name offline.
- What to do: Run uscan --no-download. If it finds nothing, write the Dist name with underscores (see the pytest-gitconfig case in the README).

## Not checked

- Upstream: no network was used, so uscan was not run and the upstream version was not looked up.
- Build: the package was not built, so build failures are not covered.
- Licence: debian/copyright was only checked for existence, format line and template text, not against the real source files.
- Quality: patches, tests and packaging style were not judged.
```

JSON output, here the top of the summary and one finding of the `bad`
fixture (shortened by hand, the real output has all findings):

```
$ sponsorcheck tests/fixtures/bad --json
{
  "package": "badpkg",
  "version": "2.0-1",
  "verdict": "not ready: fix the errors first",
  "summary": {"error": 1, "info": 3, "warning": 11},
  "findings": [
    {
      "code": "SC013",
      "evidence": "https://github.com/example/badpkg/tags .*/([\\d\\.]+)\\.tar\\.gz",
      "file": "debian/watch",
      "line": 3,
      "severity": "warning",
      "title": "GitHub pattern may miss tags that start with v",
      ...
    }
  ]
}
```

Lintian output is grouped by tag. `bad-distribution-in-changes-file` and
`unreleased-changes` are marked as expected for a package that is not released
yet and are not counted as findings:

```
$ sponsorcheck tests/fixtures/good --lintian tests/fixtures/lintian-unreleased.txt
## Lintian output (tests/fixtures/lintian-unreleased.txt)

| Severity | Tag | Count | Note |
|---|---|---|---|
| error | bad-distribution-in-changes-file | 1 | normal while the package is not released |
| error | unreleased-changes | 1 | normal while the package is not released |
| warning | initial-upload-closes-no-bugs | 1 |  |
| warning | no-manual-page | 2 |  |
| info | package-contains-documentation-outside-usr-share-doc | 1 |  |
```

## Credit: the pytest-gitconfig case

SC014 exists because of RFS #1157922 (pytest-gitconfig). In that review Nico
Della Torre fixed the watch file by writing `Dist: pytest_gitconfig`, with an
underscore, and that is what made uscan find the upstream releases. The
`tests/fixtures/pytest-gitconfig` package keeps the dashed spelling on purpose,
as the case this rule has to notice. Thanks, Nico.

## Not checked

The report always lists what it did not do: no uscan, no build, no check of
the copyright text against the source files, no judgement of patches or
packaging style. It helps a human review. It does not replace one.

## Tests

```
PYTHONPATH=src python3 -m unittest discover -s tests -t .
```

No test uses the network. The CLI and source tests fail if they open a socket.
The fixtures in `tests/fixtures` are small invented packages: `good`, `bad`,
`missing` (no watch, no copyright), `pytest-gitconfig`, and two saved lintian
outputs. The `.dsc` tests build a `.dsc` and a `debian.tar.xz` in a temporary
directory.

## License

MIT, see `LICENSE`.
