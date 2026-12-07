from wta.cli import main


def test_analyze_writes_outputs(tmp_path, demo, capsys):
    out = tmp_path / "r.html"
    rc = main(["analyze", str(demo["bad"]), "--ez-dir", str(demo["ez"]), "-o", str(out), "--json", str(tmp_path / "f.json"),
               "--csv", str(tmp_path / "f.csv"), "--no-color"])
    assert rc == 0
    assert out.stat().st_size > 20_000 and (tmp_path / "f.json").exists() and (tmp_path / "f.csv").exists()
    assert "Verdict" in capsys.readouterr().out


def test_fail_on(tmp_path, demo):
    assert main(["analyze", str(demo["bad"]), "-o", str(tmp_path / "a.html"), "--fail-on", "high", "--no-color"]) == 3
    assert main(["analyze", str(demo["good"]), "-o", str(tmp_path / "b.html"), "--fail-on", "low", "--no-color"]) == 0


def test_bad_input(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "nope")]) == 1


def test_rules_listing(capsys):
    assert main(["rules", "--format", "md"]) == 0
    out = capsys.readouterr().out
    assert "| CMD-008 |" in out and "| EVT-005 |" in out


def test_demo_command(tmp_path):
    assert main(["demo", str(tmp_path / "d"), "--no-color"]) == 0
    assert (tmp_path / "d" / "demo_report.html").exists()
