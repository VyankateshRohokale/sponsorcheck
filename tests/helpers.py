"""Shared test helpers. No test here uses the network."""

from __future__ import annotations

import io
import socket
import tarfile
import unittest
from pathlib import Path
from unittest import mock

from sponsorcheck.report import review
from sponsorcheck.source import load

FIXTURES = Path(__file__).parent / "fixtures"


def codes_for(name: str) -> list[str]:
    return sorted(f.code for f in review(load(str(FIXTURES / name))).findings)


def make_dsc(directory: Path, fixture: str, fmt: str = "3.0 (quilt)") -> Path:
    """Build a debian.tar.xz and a .dsc from a fixture directory."""
    tar_path = directory / "pkg_1.0-1.debian.tar.xz"
    with tarfile.open(tar_path, "w:xz") as archive:
        for path in sorted((FIXTURES / fixture / "debian").iterdir()):
            archive.add(path, arcname=f"debian/{path.name}")
        data = b"3.0 (quilt)\n"
        info = tarfile.TarInfo("debian/source/format")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    dsc = directory / "pkg_1.0-1.dsc"
    dsc.write_text(
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA512\n\n"
        f"Format: {fmt}\n"
        "Source: pkg\n"
        "Checksums-Sha256:\n"
        f" {'0' * 64} 1 pkg_1.0.orig.tar.gz\n"
        f" {'0' * 64} 1 {tar_path.name}\n"
        "\n"
        "-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n",
        encoding="utf-8",
    )
    return dsc


class NoNetworkTestCase(unittest.TestCase):
    """Fails a test that tries to open a socket."""

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(
            socket, "socket", side_effect=AssertionError("network used in a test")
        )
        patcher.start()
        self.addCleanup(patcher.stop)
