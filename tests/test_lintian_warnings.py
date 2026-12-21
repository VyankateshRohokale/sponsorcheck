from __future__ import annotations

import contextlib
import io
import unittest

from sponsorcheck import lintian
from sponsorcheck.cli import main

from .helpers import FIXTURES

WARN = FIXTURES / "lintian-with-warning.txt"


def _found(text: str):
    return lintian.findings(lintian.parse(text, "x"))


class LintianWarningTests(unittest.TestCase):
    def test_one_sc051_per_warning_line(self) -> None:
        found = lintian.findings(lintian.parse(WARN.read_text(), "x"))
        self.assertEqual([f.code for f in found], ["SC051", "SC051"])
        self.assertEqual(
            [f.evidence for f in found],
            ["W: goodpkg: no-manual-page [usr/bin/goodpkg]",
             "W: goodpkg: no-manual-page [usr/bin/goodpkg-helper]"],
        )
        self.assertEqual(found[0].severity, "info")
        self.assertIn("no-manual-page", found[0].message)

    def test_expected_and_sc022_tags_are_exempt(self) -> None:
        self.assertEqual(_found("W: p changes: unreleased-changes\n"), [])
        self.assertEqual(_found("W: p: initial-upload-closes-no-bugs [x]\n"), [])

    def test_errors_stay_sc050_and_info_tags_are_ignored(self) -> None:
        found = _found("E: p: bad-tag [x]\nI: p: some-info [y]\n")
        self.assertEqual([f.code for f in found], ["SC050"])

    def test_warnings_do_not_change_exit_code(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([str(FIXTURES / "good"), "--lintian", str(WARN)])
        self.assertEqual(code, 0)
        self.assertIn("SC051", out.getvalue())
