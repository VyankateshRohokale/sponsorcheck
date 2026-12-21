from __future__ import annotations

import unittest

from sponsorcheck.checks_description import check_description
from sponsorcheck.source import SourcePackage

HEAD = "Source: foo\nMaintainer: A B <a@example.org>\n\n"


def run(control: str | None) -> list:
    pkg = SourcePackage("memory", "directory")
    if control is not None:
        pkg.files["debian/control"] = control
    return [f for f in check_description(pkg) if f.code == "SC036"]


def stanza(desc: str | None, name: str = "foo") -> str:
    text = f"{HEAD}Package: {name}\nArchitecture: all\n"
    if desc is not None:
        text += f"Description: {desc}\n"
    return text


class DescriptionTests(unittest.TestCase):
    def test_good(self) -> None:
        self.assertEqual(run(stanza("fast frobnicator\n Long text here.")), [])

    def test_no_control(self) -> None:
        self.assertEqual(run(None), [])

    def test_missing(self) -> None:
        found = run(stanza(None))
        self.assertEqual(len(found), 1)
        self.assertIn("no Description", found[0].message)

    def test_too_long(self) -> None:
        found = run(stanza("x" * 81))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 6)

    def test_exactly_80_ok(self) -> None:
        self.assertEqual(run(stanza("x" * 80)), [])

    def test_article(self) -> None:
        for word in ("A", "an", "The"):
            self.assertEqual(len(run(stanza(f"{word} tool for things"))), 1, word)

    def test_word_starting_with_a_ok(self) -> None:
        self.assertEqual(run(stanza("Another tool\n body")), [])

    def test_package_name(self) -> None:
        self.assertEqual(len(run(stanza("foo is a tool"))), 1)
        self.assertEqual(len(run(stanza("Foo - a tool"))), 1)

    def test_name_prefix_of_word_ok(self) -> None:
        self.assertEqual(run(stanza("foobar tool")), [])

    def test_empty_synopsis(self) -> None:
        self.assertEqual(len(run(stanza("\n body text"))), 1)

    def test_template_not_flagged(self) -> None:
        self.assertEqual(run(stanza("<insert up to 60 chars description>")), [])

    def test_multiple_binaries(self) -> None:
        text = stanza("good tool") + "\n" + stanza(None, "bar")
        self.assertEqual(len(run(text)), 1)

    def test_source_stanza_ignored(self) -> None:
        self.assertEqual(run(HEAD.rstrip("\n") + "\n"), [])


if __name__ == "__main__":
    unittest.main()
