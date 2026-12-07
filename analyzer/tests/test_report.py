import base64
import csv
import hashlib
import io
import json
import re
import shutil

from wta.analyzers import Options
from wta.case import Case
from wta.demo import write_csv
from wta.engine import analyze
from wta.report import JS, render_html, to_csv, to_json

XSS = '<script>alert("pwn")</script><img src=x onerror=alert(1)>'


def _xss_case(tmp_path, demo):
    copy = tmp_path / demo["good"].name
    shutil.copytree(demo["good"], copy)
    from wta.demo import PROC_COLS, _proc
    rows = [_proc(9, 1, "WINWORD.EXE", "powershell.exe", "C:\\Users\\Public\\" + XSS, f"powershell -enc AAAA {XSS} DownloadString(")]
    write_csv(copy / "Volatile" / "processes.csv", PROC_COLS, rows)
    return copy


def test_evidence_is_html_escaped(tmp_path, demo, rules):
    copy = _xss_case(tmp_path, demo)
    with Case.open(copy) as c:
        html = render_html(c, analyze(c, rules, Options(evtx=False)))
    assert XSS not in html
    assert "&lt;script&gt;alert(&quot;pwn&quot;)&lt;/script&gt;" in html
    assert "onerror=alert(1)>" not in html
    assert len(re.findall(r"<script", html, re.I)) == 1  # only our own inline script


def test_csp_pins_the_inline_script(bad_result, demo):
    with Case.open(demo["bad"]) as c:
        html = render_html(c, bad_result)
    digest = base64.b64encode(hashlib.sha256(JS.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in html
    assert "default-src 'none'" in html
    assert f"<script>{JS}</script>" in html
    assert "http://" not in html.split("<main>")[0]  # nothing external loaded in <head>


def test_report_contains_key_parts(bad_result, demo):
    with Case.open(demo["bad"]) as c:
        html = render_html(c, bad_result)
    for needle in ("Compromise indicators found", "MITRE ATT&amp;CK techniques observed", "Timeline", "Analyzer coverage",
                   "https://attack.mitre.org/techniques/T1003/001/", "Evidence integrity"):
        assert needle in html


def test_json_export(bad_result, demo):
    with Case.open(demo["bad"]) as c:
        doc = json.loads(to_json(c, bad_result))
    assert doc["counts"]["critical"] >= 1
    assert {"rule_id", "severity", "evidence", "attack"} <= set(doc["findings"][0])


def test_csv_export_neutralises_formulas(bad_result):
    from wta.model import Finding, Severity

    bad_result.findings.append(Finding("X-1", "t", Severity.LOW, "c", "d", "=HYPERLINK(\"http://x\")"))
    try:
        rows = list(csv.reader(io.StringIO(to_csv(bad_result))))
    finally:
        bad_result.findings.pop()
    ev = [r[4] for r in rows if r[1] == "X-1"][0]
    assert ev.startswith("'=")
