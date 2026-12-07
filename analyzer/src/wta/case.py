"""Opening a WinTriage case (folder or ZIP) read-only, with safe extraction and file lookup helpers."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from wta.util import parse_time, read_csv

DEFAULT_MAX_EXTRACT = 64 * 1024**3  # 64 GiB
MAX_MEMBERS = 2_000_000


class CaseError(Exception):
    """The input is not a usable WinTriage case."""


@dataclass
class ZipCheck:
    status: str  # ok | mismatch | absent | n/a
    expected: str = ""
    actual: str = ""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def safe_extract(zip_path: Path, dest: Path, max_bytes: int = DEFAULT_MAX_EXTRACT) -> None:
    """Extracts a ZIP refusing absolute paths, drive letters, '..' (zip-slip) and oversized content (zip bombs).
    Backslash separators (older .NET ZipFile) are normalised."""
    dest_resolved = dest.resolve()
    written = 0
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise CaseError(f"ZIP has too many members ({len(infos)})")
        declared = sum(i.file_size for i in infos)
        if declared > max_bytes:
            raise CaseError(f"ZIP would extract to {declared} bytes (limit {max_bytes}); use --max-extract-gb")
        for info in infos:
            name = info.filename.replace("\\", "/")
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in parts or not parts:
                raise CaseError(f"unsafe ZIP entry rejected: {info.filename!r}")
            target = dest_resolved.joinpath(*parts)
            if not target.resolve().is_relative_to(dest_resolved):
                raise CaseError(f"unsafe ZIP entry rejected: {info.filename!r}")
            if name.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise CaseError("ZIP content exceeds the extraction limit (possible zip bomb)")
                    dst.write(chunk)


def _find_root(base: Path) -> Path | None:
    markers = ("host_info.json", "manifest.csv")
    if any((base / m).is_file() for m in markers):
        return base
    for child in sorted(p for p in base.iterdir() if p.is_dir()):
        if any((child / m).is_file() for m in markers):
            return child
    return None


@dataclass
class Case:
    root: Path
    input_path: Path
    host_info: dict = field(default_factory=dict)
    manifest: list[dict[str, str]] = field(default_factory=list)
    log: list[dict] = field(default_factory=list)
    zip_check: ZipCheck = field(default_factory=lambda: ZipCheck("n/a"))
    missing: list[str] = field(default_factory=list)
    _tmp: tempfile.TemporaryDirectory | None = field(default=None, repr=False)
    _files: list[tuple[str, Path]] | None = field(default=None, repr=False)

    # ------------------------------------------------------------------ open / close

    @classmethod
    def open(cls, path: Path, max_extract_bytes: int = DEFAULT_MAX_EXTRACT, workdir: Path | None = None) -> Case:
        path = Path(path)
        if not path.exists():
            raise CaseError(f"input not found: {path}")
        tmp = None
        zip_check = ZipCheck("n/a")
        if path.is_file():
            if not zipfile.is_zipfile(path):
                raise CaseError(f"not a directory or ZIP file: {path}")
            sidecar = path.with_name(path.name + ".sha256")
            if sidecar.is_file():
                expected = sidecar.read_text(encoding="ascii", errors="replace").split()[0].upper() if sidecar.stat().st_size else ""
                actual = sha256_file(path)
                zip_check = ZipCheck("ok" if expected == actual else "mismatch", expected, actual)
            else:
                zip_check = ZipCheck("absent")
            tmp = tempfile.TemporaryDirectory(prefix="wta_", dir=workdir)
            try:
                safe_extract(path, Path(tmp.name), max_extract_bytes)
            except Exception:
                tmp.cleanup()
                raise
            base = Path(tmp.name)
        else:
            base = path
        root = _find_root(base)
        if root is None:
            if tmp:
                tmp.cleanup()
            raise CaseError("no host_info.json / manifest.csv found - is this a WinTriage case?")
        case = cls(root=root, input_path=path, zip_check=zip_check, _tmp=tmp)
        case._load_metadata()
        return case

    def close(self) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None

    def __enter__(self) -> Case:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _load_metadata(self) -> None:
        hi = self.root / "host_info.json"
        if hi.is_file():
            try:
                self.host_info = json.loads(hi.read_text(encoding="utf-8-sig", errors="replace"))
            except json.JSONDecodeError:
                self.host_info = {}
        mf = self.root / "manifest.csv"
        if mf.is_file():
            self.manifest = read_csv(mf)
        lg = self.root / "collection_log.jsonl"
        if lg.is_file():
            for line in lg.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    self.log.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    # ------------------------------------------------------------------ properties

    @property
    def hostname(self) -> str:
        return str(self.host_info.get("hostname") or self.root.name.split("_")[0])

    @property
    def collection_time(self) -> datetime | None:
        return parse_time(self.host_info.get("collection_start_utc"))

    # ------------------------------------------------------------------ file access

    def _all_files(self) -> list[tuple[str, Path]]:
        if self._files is None:
            out = []
            for p in self.root.rglob("*"):
                if p.is_file():
                    out.append((p.relative_to(self.root).as_posix().lower(), p))
            self._files = sorted(out)
        return self._files

    def find(self, pattern: str) -> list[Path]:
        """Case-insensitive glob over the case (pattern uses '/' or '\\'; '*' does not cross folders, '**' does)."""
        pat = pattern.replace("\\", "/").lower().strip("/")
        rx = re.compile(_glob_to_regex(pat))
        return [p for rel, p in self._all_files() if rx.match(rel)]

    def file(self, rel: str) -> Path | None:
        hits = self.find(rel)
        return hits[0] if hits else None

    def csv(self, rel: str) -> list[dict[str, str]]:
        p = self.file(rel)
        if p is None:
            self.missing.append(rel)
            return []
        return read_csv(p)

    def json(self, rel: str):
        p = self.file(rel)
        if p is None:
            self.missing.append(rel)
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
        except json.JSONDecodeError:
            return None

    def text(self, rel: str) -> str | None:
        p = self.file(rel)
        if p is None:
            self.missing.append(rel)
            return None
        return p.read_text(encoding="utf-8-sig", errors="replace")

    def rel(self, path: Path) -> str:
        """Windows-style path relative to the case root, for evidence references."""
        try:
            return str(path.relative_to(self.root)).replace("/", "\\")
        except ValueError:
            return str(path)

    def users(self) -> list[str]:
        d = self.root / "Users"
        return sorted(p.name for p in d.iterdir() if p.is_dir()) if d.is_dir() else []

    def copy_to_temp(self, path: Path, tmpdir: Path) -> Path:
        """Copies an evidence file (plus SQLite -wal/-journal siblings) so it can be opened without touching the original."""
        dst = tmpdir / path.name
        shutil.copy2(path, dst)
        for suffix in ("-wal", "-journal", "-shm"):
            sib = path.with_name(path.name + suffix)
            if sib.is_file():
                shutil.copy2(sib, tmpdir / sib.name)
        return dst


def _glob_to_regex(pat: str) -> str:
    out = []
    i = 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return "^" + "".join(out) + "$"


__all__ = ["Case", "CaseError", "ZipCheck", "safe_extract", "sha256_file"]
