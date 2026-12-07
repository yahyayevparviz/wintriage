import shutil
import zipfile
from pathlib import Path

import pytest

from wta.case import Case, CaseError, safe_extract, sha256_file


def _zip_case(case_dir: Path, dest: Path, backslashes: bool = False) -> Path:
    z = dest / (case_dir.name + ".zip")
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in case_dir.rglob("*"):
            if p.is_file():
                arc = f"{case_dir.name}/{p.relative_to(case_dir).as_posix()}"
                zf.write(p, arc.replace("/", "\\") if backslashes else arc)
    return z


def test_open_folder(demo):
    with Case.open(demo["bad"]) as c:
        assert c.hostname == "WS01"
        assert c.manifest and c.host_info["case_id"] == "DEMO-001"
        assert c.file("volatile/PROCESSES.csv") is not None  # case-insensitive lookup


def test_open_parent_folder_finds_case(tmp_path, demo):
    parent = tmp_path / "wrap"
    shutil.copytree(demo["good"], parent / demo["good"].name)
    with Case.open(parent) as c:
        assert c.root.name == demo["good"].name


@pytest.mark.parametrize("backslashes", [False, True])
def test_open_zip_and_verify_sidecar(tmp_path, demo, backslashes):
    z = _zip_case(demo["good"], tmp_path, backslashes)
    z.with_name(z.name + ".sha256").write_text(f"{sha256_file(z)}  {z.name}\n", encoding="ascii")
    c = Case.open(z)
    try:
        assert c.zip_check.status == "ok"
        assert c.file("Volatile/processes.csv") is not None
        extracted = c.root
    finally:
        c.close()
    assert not extracted.exists(), "temporary extraction must be removed"


def test_zip_sidecar_mismatch(tmp_path, demo):
    z = _zip_case(demo["good"], tmp_path)
    z.with_name(z.name + ".sha256").write_text("00" * 32 + "  x.zip\n", encoding="ascii")
    with Case.open(z) as c:
        assert c.zip_check.status == "mismatch"


@pytest.mark.parametrize("name", ["../evil.txt", "/abs/evil.txt", "C:/evil.txt", "case/../../evil.txt", "case\\..\\..\\evil.txt"])
def test_zip_slip_rejected(tmp_path, name):
    z = tmp_path / "bad.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("case/host_info.json", "{}")
        zf.writestr(name, "pwned")
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(CaseError):
        safe_extract(z, out)
    assert not (tmp_path / "evil.txt").exists()


def test_zip_bomb_limit(tmp_path):
    z = tmp_path / "bomb.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("case/big.bin", b"\0" * 5_000_000)
    with pytest.raises(CaseError):
        safe_extract(z, tmp_path / "o", max_bytes=1_000_000)


def test_not_a_case(tmp_path):
    (tmp_path / "x.txt").write_text("hi")
    with pytest.raises(CaseError):
        Case.open(tmp_path)


def test_evidence_not_modified_by_analysis(tmp_path, demo, rules):
    from wta.analyzers import Options
    from wta.engine import analyze

    copy = tmp_path / demo["bad"].name
    shutil.copytree(demo["bad"], copy)
    before = {p: (p.stat().st_size, sha256_file(p)) for p in copy.rglob("*") if p.is_file()}
    with Case.open(copy) as c:
        analyze(c, rules, Options())
    after = {p: (p.stat().st_size, sha256_file(p)) for p in copy.rglob("*") if p.is_file()}
    assert before == after  # no new files (e.g. SQLite -journal/-shm) and no changed bytes
