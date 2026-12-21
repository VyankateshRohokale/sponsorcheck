from __future__ import annotations

import unittest

from sponsorcheck.checks import run_all
from sponsorcheck.source import SourcePackage


def sc028(entry: str, older: str = ""):
    text = (
        "p (1.0-2) unstable; urgency=medium\n\n"
        f"{entry}\n\n"
        " -- A B <a@example.org>  Mon, 14 Dec 2026 10:00:00 +0000\n"
    ) + older
    pkg = SourcePackage("memory", "directory")
    pkg.files["debian/changelog"] = text
    return [f for f in run_all(pkg) if f.code == "SC028"]


class CveTests(unittest.TestCase):
    def test_valid_id_is_clean(self) -> None:
        self.assertEqual(sc028("  * Security fix for CVE-2024-1234."), [])

    def test_long_sequence_is_valid(self) -> None:
        self.assertEqual(sc028("  * Fix CVE-2024-123456."), [])

    def test_no_security_words_is_clean(self) -> None:
        self.assertEqual(sc028("  * Update copyright years."), [])

    def test_short_sequence_flagged(self) -> None:
        found = sc028("  * Fix CVE-2024-12.")
        self.assertEqual([f.line for f in found], [3])
        self.assertEqual(found[0].evidence, "  * Fix CVE-2024-12.")

    def test_space_instead_of_dash_flagged(self) -> None:
        self.assertEqual(len(sc028("  * Fix CVE 2024-1234.")), 1)

    def test_missing_dash_flagged(self) -> None:
        self.assertEqual(len(sc028("  * Fix CVE2024-1234.")), 1)

    def test_security_fix_without_id(self) -> None:
        found = sc028("  * Update copyright.\n  * Security fix for overflow.")
        self.assertEqual([f.line for f in found], [4])

    def test_vulnerability_without_id(self) -> None:
        self.assertEqual(len(sc028("  * Patch vulnerability in parser.")), 1)

    def test_word_cve_without_id(self) -> None:
        self.assertEqual(len(sc028("  * Fix a CVE in the parser.")), 1)

    def test_valid_id_elsewhere_suppresses_generic(self) -> None:
        entry = "  * Security fix.\n  * Also CVE-2024-1234."
        self.assertEqual(sc028(entry), [])

    def test_only_top_entry_checked(self) -> None:
        older = (
            "\np (1.0-1) unstable; urgency=low\n\n  * Security fix, CVE-2020-1.\n\n"
            " -- A B <a@example.org>  Mon, 07 Dec 2026 10:00:00 +0000\n"
        )
        self.assertEqual(sc028("  * Update copyright.", older), [])


if __name__ == "__main__":
    unittest.main()
