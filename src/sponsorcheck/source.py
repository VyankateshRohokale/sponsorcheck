"""Load the debian/ files of a source directory or of a .dsc. Offline only."""

from __future__ import annotations

import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from .model import parse_deb822

WANTED = ("changelog", "control", "copyright", "watch", "rules", "source/format")
MAX_MEMBER = 5 * 1024 * 1024
_MEMBER_RE = re.compile(r"^(?:[^/]+/)?debian/(" + "|".join(WANTED) + r")$")
_TAR_RE = re.compile(r"\.tar\.(?:xz|gz|bz2)$|\.tar$")


class SourceError(Exception):
    """The input cannot be read."""


@dataclass
class SourcePackage:
    path: str
    kind: str
    files: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    # Unix file mode of each loaded file, when known.
    modes: dict[str, int] = field(default_factory=dict)

    def get(self, name: str) -> str | None:
        return self.files.get(f"debian/{name}")

    @property
    def native(self) -> bool:
        fmt = (self.get("source/format") or "").strip()
        return "native" in fmt


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def load(path: str) -> SourcePackage:
    target = Path(path)
    if target.is_dir():
        return _load_dir(target)
    if target.is_file() and target.suffix == ".dsc":
        return _load_dsc(target)
    raise SourceError(f"{path} is not a source directory or a .dsc file")


def _load_dir(root: Path) -> SourcePackage:
    debian = root / "debian"
    if not debian.is_dir():
        raise SourceError(f"{root} has no debian/ directory")
    package = SourcePackage(str(root), "directory")
    for name in WANTED:
        candidate = debian / name
        if candidate.is_file():
            package.files[f"debian/{name}"] = _decode(candidate.read_bytes())
            package.modes[f"debian/{name}"] = candidate.stat().st_mode
    return package


def _strip_signature(text: str) -> str:
    lines = text.splitlines()
    if lines and lines[0].startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        lines = lines[lines.index("") + 1 :] if "" in lines else []
    out = []
    for line in lines:
        if line.startswith("-----BEGIN PGP SIGNATURE-----"):
            break
        out.append(line)
    return "\n".join(out) + "\n"


def _load_dsc(dsc: Path) -> SourcePackage:
    paragraphs = parse_deb822(_strip_signature(dsc.read_text(encoding="utf-8")))
    if not paragraphs:
        raise SourceError(f"{dsc} has no fields")
    header = paragraphs[0]
    listed = header.get("Checksums-Sha256") or header.get("Files")
    if listed is None:
        raise SourceError(f"{dsc} lists no files")
    names = [row.split()[-1] for row in listed.value.splitlines() if row.split()]
    fmt = header.get("Format")
    package = SourcePackage(str(dsc), "dsc")
    if fmt is not None:
        package.files["debian/source/format"] = fmt.value + "\n"
    debian_tars = [n for n in names if re.search(r"\.debian\.tar\.", n)]
    if fmt is not None and "native" in fmt.value:
        debian_tars = [n for n in names if _TAR_RE.search(n)]
    if not debian_tars:
        raise SourceError(
            f"{dsc.name}: no debian tarball found (format "
            f"{fmt.value if fmt else 'unknown'} is not supported)"
        )
    tarball = dsc.parent / debian_tars[0]
    if not tarball.is_file():
        raise SourceError(f"{tarball.name} is not next to {dsc.name}")
    try:
        with tarfile.open(tarball) as archive:
            for member in archive:
                match = _MEMBER_RE.match(member.name)
                if match is None or not member.isfile() or member.size > MAX_MEMBER:
                    continue
                handle = archive.extractfile(member)
                if handle is not None:
                    package.files[f"debian/{match.group(1)}"] = _decode(handle.read())
                    package.modes[f"debian/{match.group(1)}"] = member.mode
    except (tarfile.TarError, OSError, EOFError) as error:
        raise SourceError(f"cannot read {tarball.name}: {error}") from error
    return package
