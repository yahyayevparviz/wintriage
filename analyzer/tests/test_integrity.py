import shutil

from wta.analyzers import Options
from wta.case import Case
from wta.engine import analyze


def _run(path, rules):
    with Case.open(path) as c:
        return analyze(c, rules, Options(evtx=False), only={"integrity"})


def test_clean_case_verifies(demo, rules):
    r = _run(demo["good"], rules)
    assert r.meta["integrity"]["mismatched"] == 0
    assert r.meta["integrity"]["verified"] > 10


def test_tampered_file_detected(tmp_path, demo, rules):
    copy = tmp_path / demo["good"].name
    shutil.copytree(demo["good"], copy)
    (copy / "Volatile" / "processes.csv").write_text("tampered", encoding="utf-8")
    r = _run(copy, rules)
    assert any(f.rule_id == "INT-001" and "processes.csv" in f.evidence for f in r.findings)
    assert r.verdict()[1] == "critical"


def test_missing_file_detected(tmp_path, demo, rules):
    copy = tmp_path / demo["good"].name
    shutil.copytree(demo["good"], copy)
    (copy / "Volatile" / "drivers.csv").unlink()
    r = _run(copy, rules)
    assert any(f.rule_id == "INT-002" and "drivers.csv" in f.evidence for f in r.findings)
