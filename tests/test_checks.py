from __future__ import annotations

import unittest

from sponsorcheck.checks import run_all
from sponsorcheck.source import SourcePackage

from .helpers import codes_for


def package(**files: str) -> SourcePackage:
    result = SourcePackage("memory", "directory")
    for name, text in files.items():
        result.files[f"debian/{name.replace('_', '/')}"] = text
    return result


def codes(**files: str) -> list[str]:
    return sorted(f.code for f in run_all(package(**files)))


GOOD_CHANGELOG = (
    "p (1.0-2) unstable; urgency=medium\n\n  * Change.\n\n"
    " -- A B <a@example.org>  Mon, 14 Dec 2026 10:00:00 +0000\n"
)


class FixtureTests(unittest.TestCase):
    def test_good_package_is_clean(self) -> None:
        self.assertEqual(codes_for("good"), [])

    def test_nico_pytest_gitconfig_case(self) -> None:
        self.assertEqual(codes_for("pytest-gitconfig"), ["SC014"])

    def test_bad_package_findings(self) -> None:
        self.assertEqual(
            codes_for("bad"),
            ["SC011", "SC012", "SC013", "SC021", "SC022", "SC023", "SC024",
             "SC026", "SC030", "SC031", "SC033", "SC034", "SC034", "SC041",
             "SC042"],
        )

    def test_missing_files(self) -> None:
        self.assertEqual(codes_for("missing"), ["SC010", "SC040"])


class WatchTests(unittest.TestCase):
    def test_native_package_needs_no_watch(self) -> None:
        self.assertEqual(
            codes(changelog=GOOD_CHANGELOG, source_format="3.0 (native)\n"),
            ["SC035", "SC040"],
        )

    def test_v4_github_pattern_with_v_is_fine(self) -> None:
        watch = "version=4\nhttps://github.com/o/p/tags .*/v?([\\d\\.]+)\\.tar\\.gz\n"
        self.assertIn("SC011", codes(watch=watch))
        self.assertNotIn("SC013", codes(watch=watch))

    def test_v4_continuation_lines(self) -> None:
        watch = (
            "version=4\nopts=filenamemangle=s/a/b/ \\\n"
            "https://github.com/o/p/tags \\\n"
            "/o/p/archive/refs/tags/([\\d\\.]+)\\.tar\\.gz\n"
        )
        found = [f for f in run_all(package(watch=watch)) if f.code == "SC013"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 2)

    def test_v5_matching_pattern_misses_v(self) -> None:
        watch = (
            "Version: 5\n\nTemplate: GitHub\nOwner: o\nProject: p\n"
            "Matching-Pattern: .*/([\\d\\.]+)\\.tar\\.gz\n"
        )
        found = [f for f in run_all(package(watch=watch)) if f.code == "SC013"]
        self.assertEqual([(f.line, f.evidence) for f in found],
                         [(6, "Matching-Pattern: .*/([\\d\\.]+)\\.tar\\.gz")])

    def test_v5_source_with_an_old_pypi_host(self) -> None:
        watch = (
            "Version: 5\n\nSource: https://pypi.debian.net/kgcss/\n"
            "Matching-Pattern: kgcss-(.+)\\.tar\\.gz\n"
        )
        found = [f for f in run_all(package(watch=watch)) if f.code == "SC012"]
        self.assertEqual([(f.line, f.evidence) for f in found],
                         [(3, "Source: https://pypi.debian.net/kgcss/")])

    def test_v5_pypi_template_is_not_flagged_as_old(self) -> None:
        watch = "Version: 5\n\nTemplate: Pypi\nDist: stomper\n"
        self.assertNotIn("SC012", codes(watch=watch))

    def test_pypi_underscore_dist_is_fine(self) -> None:
        watch = "Version: 5\n\nTemplate: Pypi\nDist: pytest_gitconfig\n"
        self.assertNotIn("SC014", codes(watch=watch))


class ChangelogTests(unittest.TestCase):
    def test_unreleased_is_info(self) -> None:
        text = GOOD_CHANGELOG.replace("unstable", "UNRELEASED")
        found = [f for f in run_all(package(changelog=text)) if f.code == "SC020"]
        self.assertEqual(found[0].severity, "info")

    def test_backports_suite_is_known(self) -> None:
        text = GOOD_CHANGELOG.replace("unstable", "trixie-backports")
        self.assertNotIn("SC021", codes(changelog=text))

    def test_first_upload_needs_closes(self) -> None:
        text = GOOD_CHANGELOG.replace("1.0-2", "1.0-1")
        self.assertIn("SC022", codes(changelog=text))
        closed = text.replace("* Change.", "* Initial release. (Closes: #1234567)")
        self.assertNotIn("SC022", codes(changelog=closed))

    def test_later_revision_needs_no_closes(self) -> None:
        self.assertNotIn("SC022", codes(changelog=GOOD_CHANGELOG))

    def test_closes_without_colon(self) -> None:
        text = GOOD_CHANGELOG.replace("* Change.", "* Fix. closes #1234567")
        found = [f for f in run_all(package(changelog=text)) if f.code == "SC023"]
        self.assertEqual([f.line for f in found], [3])
        self.assertEqual(found[0].evidence, "  * Fix. closes #1234567")

    def test_bad_date_and_empty_entry(self) -> None:
        text = ("p (1.0-2) unstable; urgency=low\n\n"
                " -- A B <a@example.org>  not a date\n")
        found = codes(changelog=text)
        self.assertIn("SC024", found)
        self.assertIn("SC025", found)

    def test_unreadable_first_line(self) -> None:
        self.assertIn("SC027", codes(changelog="nonsense\n"))

    def test_name_mismatch_with_control(self) -> None:
        control = "Source: other\nMaintainer: A B <a@example.org>\nStandards-Version: 4.7.4\n"
        self.assertIn("SC026", codes(changelog=GOOD_CHANGELOG, control=control))


class ControlTests(unittest.TestCase):
    BASE = "Source: p\nMaintainer: A B <a@example.org>\n"

    def test_standards_version(self) -> None:
        self.assertIn("SC030", codes(control=self.BASE))
        self.assertIn("SC030", codes(control=self.BASE + "Standards-Version: 4.7.3\n"))
        self.assertIn("SC030", codes(control=self.BASE + "Standards-Version: latest\n"))
        self.assertNotIn("SC030", codes(control=self.BASE + "Standards-Version: 4.7.4.1\n"))

    def test_priority_optional_is_redundant(self) -> None:
        found = [f for f in run_all(package(control=self.BASE + "Priority: optional\n"))
                 if f.code == "SC031"]
        self.assertIn("redundant", found[0].message)

    def test_missing_maintainer(self) -> None:
        self.assertIn("SC032", codes(control="Source: p\nStandards-Version: 4.7.4\n"))

    def test_malformed_uploader(self) -> None:
        control = self.BASE + "Uploaders: not an address\n"
        self.assertIn("SC033", codes(control=control))

    def test_no_source_stanza(self) -> None:
        self.assertIn("SC035", codes(control="Package: x\n"))


class CopyrightTests(unittest.TestCase):
    def test_dep5_header_accepted(self) -> None:
        text = "Format: https://example.org/1.0/\n"
        self.assertNotIn("SC041", codes(copyright=text))

    def test_template_text(self) -> None:
        text = "Format: x\n\nFiles: *\nCopyright: <years> <name>\nLicense: FIXME\n"
        found = [f for f in run_all(package(copyright=text)) if f.code == "SC042"]
        self.assertEqual([f.line for f in found], [4, 5])


if __name__ == "__main__":
    unittest.main()
