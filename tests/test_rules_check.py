from __future__ import annotations

import unittest

from sponsorcheck.checks_rules import check_rules
from sponsorcheck.source import SourcePackage

DH = "#!/usr/bin/make -f\n\n%:\n\tdh $@\n"


def pkg(rules=None, mode=None, base=True) -> SourcePackage:
    p = SourcePackage("memory", "directory")
    if base:
        p.files["debian/control"] = "Source: p\n"
        p.files["debian/changelog"] = "p (1) unstable; urgency=low\n"
    if rules is not None:
        p.files["debian/rules"] = rules
    if mode is not None:
        p.modes["debian/rules"] = mode
    return p


def codes(p: SourcePackage) -> list[str]:
    return [f.code for f in check_rules(p)]


class RulesCheckTests(unittest.TestCase):
    def test_missing_rules(self) -> None:
        found = check_rules(pkg())
        self.assertEqual([f.code for f in found], ["SC060"])
        self.assertEqual(found[0].evidence, "(file not found)")

    def test_missing_ignored_for_partial_package(self) -> None:
        self.assertEqual(codes(pkg(base=False)), [])

    def test_not_executable(self) -> None:
        self.assertEqual(codes(pkg(DH, 0o100644)), ["SC060"])

    def test_executable_ok(self) -> None:
        self.assertEqual(codes(pkg(DH, 0o100755)), [])

    def test_unknown_mode_ok(self) -> None:
        self.assertEqual(codes(pkg(DH)), [])

    def test_no_dh_no_targets(self) -> None:
        self.assertEqual(codes(pkg("#!/usr/bin/make -f\n# nothing\n", 0o755)), ["SC060"])

    def test_dh_with_tab_ok(self) -> None:
        self.assertEqual(codes(pkg("%:\n\tdh\t$@\n", 0o755)), [])

    def test_dh_underscore_ok(self) -> None:
        self.assertEqual(codes(pkg("binary:\n\tdh_install\n", 0o755)), [])

    def test_standard_targets_ok(self) -> None:
        self.assertEqual(codes(pkg("build:\n\ttrue\nbinary:\n\ttrue\nclean:\n\ttrue\n", 0o755)), [])

    def test_include_ok(self) -> None:
        self.assertEqual(codes(pkg("include /usr/share/cdbs/1/rules/debhelper.mk\n", 0o755)), [])
        self.assertEqual(codes(pkg("include /usr/share/dpkg/default.mk\n", 0o755)), [])


if __name__ == "__main__":
    unittest.main()
