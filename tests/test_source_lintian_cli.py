from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from sponsorcheck import lintian
from sponsorcheck.cli import main
from sponsorcheck.report import review, to_json, to_markdown
from sponsorcheck.source import SourceError, load

from .helpers import FIXTURES, NoNetworkTestCase, make_dsc


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class SourceTests(NoNetworkTestCase):
    def setUp(self) -> None:
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_dsc_gives_the_same_findings_as_the_directory(self) -> None:
        dsc = make_dsc(self.tmp, "bad")
        from_dsc = sorted(f.code for f in review(load(str(dsc))).findings)
        from_dir = sorted(f.code for f in review(load(str(FIXTURES / "bad"))).findings)
        self.assertEqual(from_dsc, from_dir)

    def test_dsc_with_pgp_signature_is_read(self) -> None:
        package = load(str(make_dsc(self.tmp, "good")))
        self.assertEqual(package.kind, "dsc")
        self.assertIn("debian/changelog", package.files)

    def test_missing_tarball(self) -> None:
        dsc = make_dsc(self.tmp, "good")
        (self.tmp / "pkg_1.0-1.debian.tar.xz").unlink()
        with self.assertRaisesRegex(SourceError, "not next to"):
            load(str(dsc))

    def test_old_source_format_is_refused(self) -> None:
        dsc = make_dsc(self.tmp, "good", "1.0")
        text = dsc.read_text().replace(".debian.tar.xz", ".diff.gz")
        dsc.write_text(text)
        with self.assertRaisesRegex(SourceError, "no debian tarball"):
            load(str(dsc))

    def test_directory_without_debian(self) -> None:
        with self.assertRaisesRegex(SourceError, "no debian/"):
            load(str(self.tmp))

    def test_not_a_source(self) -> None:
        with self.assertRaises(SourceError):
            load(str(self.tmp / "nothing.txt"))


class LintianTests(unittest.TestCase):
    def test_grouping_and_expected_tags(self) -> None:
        text = (FIXTURES / "lintian-unreleased.txt").read_text()
        report = lintian.parse(text, "x")
        summary = [(t.severity, t.tag, t.count, t.expected) for t in report.tags]
        self.assertEqual(
            summary,
            [("error", "bad-distribution-in-changes-file", 1, True),
             ("error", "unreleased-changes", 1, True),
             ("warning", "initial-upload-closes-no-bugs", 1, False),
             ("warning", "no-manual-page", 2, False),
             ("info", "package-contains-documentation-outside-usr-share-doc", 1, False)],
        )
        self.assertEqual([f.code for f in lintian.findings(report)], ["SC051", "SC051"])

    def test_unexpected_error_becomes_a_finding_with_the_exact_line(self) -> None:
        text = (FIXTURES / "lintian-with-error.txt").read_text()
        found = lintian.findings(lintian.parse(text, "x"))
        self.assertEqual([f.code for f in found], ["SC050", "SC051"])
        self.assertEqual(
            found[0].evidence, "E: badpkg: description-too-short [usr/share/doc/badpkg]"
        )

    def test_unparsed_lines_are_kept(self) -> None:
        report = lintian.parse("N: some note\nW: p: tag\n", "x")
        self.assertEqual(report.unparsed, ["N: some note"])


class ReportTests(unittest.TestCase):
    def test_markdown_has_evidence_and_plain_explanations(self) -> None:
        result = review(load(str(FIXTURES / "bad")))
        text = to_markdown(result)
        self.assertIn("# Sponsor review: badpkg 2.0-1", text)
        self.assertIn("### SC023 warning: bug closing text is not in the standard form", text)
        self.assertIn("  * Initial release. closes #123456", text)
        self.assertIn("- Where: debian/changelog line 3", text)
        self.assertIn("- Why it matters:", text)
        self.assertIn("## Not checked", text)
        self.assertIn("no AI judged the package", text)

    def test_output_is_deterministic(self) -> None:
        one = to_markdown(review(load(str(FIXTURES / "bad"))))
        two = to_markdown(review(load(str(FIXTURES / "bad"))))
        self.assertEqual(one, two)

    def test_verdicts(self) -> None:
        verdicts = {
            name: review(load(str(FIXTURES / name))).verdict
            for name in ("good", "pytest-gitconfig", "bad")
        }
        self.assertTrue(verdicts["good"].startswith("no errors"))
        self.assertTrue(verdicts["pytest-gitconfig"].startswith("no errors"))
        self.assertTrue(verdicts["bad"].startswith("not ready"))

    def test_findings_sorted_errors_first(self) -> None:
        severities = [f.severity for f in review(load(str(FIXTURES / "bad"))).findings]
        self.assertEqual(severities, sorted(severities, key=("error", "warning", "info").index))


class CliTests(NoNetworkTestCase):
    def test_markdown_default_and_exit_code(self) -> None:
        code, out, _ = run(str(FIXTURES / "bad"))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("# Sponsor review:"))

    def test_clean_package_exits_zero(self) -> None:
        code, out, _ = run(str(FIXTURES / "good"))
        self.assertEqual(code, 0)
        self.assertIn("No findings.", out)

    def test_info_only_exits_zero(self) -> None:
        code, _, _ = run(str(FIXTURES / "pytest-gitconfig"))
        self.assertEqual(code, 0)

    def test_json(self) -> None:
        code, out, _ = run(str(FIXTURES / "bad"), "--json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["package"], "badpkg")
        self.assertEqual(data["summary"], {"error": 1, "warning": 11, "info": 3})
        first = data["findings"][0]
        self.assertEqual(
            sorted(first),
            ["code", "evidence", "file", "fix", "line", "message", "severity", "title", "why"],
        )
        self.assertEqual(out, to_json(review(load(str(FIXTURES / "bad")))))

    def test_lintian_included(self) -> None:
        code, out, _ = run(str(FIXTURES / "good"), "--lintian",
                           str(FIXTURES / "lintian-unreleased.txt"))
        self.assertEqual(code, 0)
        self.assertIn("| warning | no-manual-page | 2 |", out)
        self.assertIn("normal while the package is not released", out)

    def test_lintian_error_changes_the_exit_code(self) -> None:
        code, out, _ = run(str(FIXTURES / "good"), "--lintian",
                           str(FIXTURES / "lintian-with-error.txt"))
        self.assertEqual(code, 1)
        self.assertIn("SC050", out)

    def test_bad_input_exits_two(self) -> None:
        code, _, err = run("/nonexistent")
        self.assertEqual(code, 2)
        self.assertIn("sponsorcheck:", err)
        code, _, err = run(str(FIXTURES / "good"), "--lintian", "/nonexistent")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
