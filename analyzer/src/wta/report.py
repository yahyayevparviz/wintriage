"""Self-contained HTML report + JSON/CSV exports.

Security: every value from the evidence is attacker-controlled. All of it goes through html.escape(),
the page loads nothing external, and a Content-Security-Policy only allows the single inline script
(pinned by its SHA-256) that filters the findings table using textContent - never innerHTML.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
from datetime import UTC, datetime
from html import escape

from wta import __version__
from wta.case import Case
from wta.model import AnalysisResult, Finding, Section, Severity
from wta.rules import ATTACK_NAMES
from wta.util import fmt_time

MAX_TIMELINE = 2000

CSS = """
:root{--crit:#8b0000;--high:#cf222e;--med:#bc4c00;--low:#9a6700;--info:#57606a;--ok:#1a7f37;--bg:#f6f8fa;--card:#fff;--line:#d0d7de}
*{box-sizing:border-box}body{font:13px/1.45 'Segoe UI',Arial,sans-serif;margin:0;color:#1f2328;background:var(--bg)}
header{background:#0d1117;color:#e6edf3;padding:20px 28px}header h1{margin:0;font-size:22px}header .sub{color:#8b949e;margin-top:4px}
main{padding:20px 28px;max-width:1700px}h2{font-size:17px;margin:28px 0 10px;border-bottom:1px solid var(--line);padding-bottom:4px}
.verdict{padding:14px 18px;border-radius:8px;color:#fff;font-size:17px;font-weight:600;margin:6px 0 14px}
.verdict.critical{background:var(--crit)}.verdict.high{background:var(--high)}.verdict.medium{background:var(--med)}.verdict.info{background:var(--ok)}
.cards{display:flex;gap:10px;flex-wrap:wrap}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:24px}.kv{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:4px 18px;background:var(--card);
border:1px solid var(--line);border-radius:8px;padding:12px}.kv div span{color:#57606a;display:inline-block;min-width:140px}
table{border-collapse:collapse;width:100%;background:var(--card);font-size:12px}th,td{border:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top}
th{background:#eaeef2;position:sticky;top:0}td{word-break:break-word}td.ev{font-family:Consolas,monospace;font-size:11.5px;white-space:pre-wrap}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-weight:600;font-size:11px;text-transform:uppercase}
.sev.critical{background:var(--crit)}.sev.high{background:var(--high)}.sev.medium{background:var(--med)}.sev.low{background:var(--low)}.sev.info{background:var(--info)}
.filters{margin:8px 0;display:flex;gap:14px;align-items:center;flex-wrap:wrap}.filters input[type=search]{padding:5px 8px;width:320px;border:1px solid var(--line);border-radius:6px}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:10px 0;padding:6px 10px}summary{cursor:pointer;font-weight:600;font-size:14px}
.muted{color:#57606a}.small{font-size:11.5px}.desc{color:#57606a;font-size:11.5px;margin-top:2px}.wrap{max-height:640px;overflow:auto}
footer{padding:18px 28px;color:#57606a;font-size:12px}
"""

JS = """(function(){
var boxes=document.querySelectorAll('input[data-sev]');var q=document.getElementById('q');
function apply(){var on={};boxes.forEach(function(b){on[b.getAttribute('data-sev')]=b.checked;});
var term=(q.value||'').toLowerCase();var shown=0;
document.querySelectorAll('#findings tbody tr').forEach(function(tr){
var ok=on[tr.getAttribute('data-sev')]&&(!term||tr.textContent.toLowerCase().indexOf(term)>=0);
tr.style.display=ok?'':'none';if(ok){shown++;}});
document.getElementById('shown').textContent=String(shown);}
boxes.forEach(function(b){b.addEventListener('change',apply);});q.addEventListener('input',apply);apply();})();"""


def _e(v: object) -> str:
    return escape("" if v is None else str(v), quote=True)


def _attack_link(tid: str) -> str:
    path = tid.replace(".", "/")
    name = ATTACK_NAMES.get(tid, "")
    return (f'<a href="https://attack.mitre.org/techniques/{_e(path)}/" rel="noopener noreferrer" target="_blank" '
            f'title="{_e(name)}">{_e(tid)}</a>')


def _sev(s: Severity) -> str:
    return f'<span class="sev {s.label}">{s.label}</span>'


def _table(columns: list[str], rows: list[list[str]], limit: int) -> str:
    out = ["<div class='wrap'><table><thead><tr>", "".join(f"<th>{_e(c)}</th>" for c in columns), "</tr></thead><tbody>"]
    for r in rows[:limit]:
        out.append("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>")
    out.append("</tbody></table></div>")
    if len(rows) > limit:
        out.append(f"<p class='muted small'>Showing {limit} of {len(rows)} rows (all rows in the JSON export).</p>")
    return "".join(out)


def _section(s: Section) -> str:
    desc = f"<p class='muted small'>{_e(s.description)}</p>" if s.description else ""
    return (f"<details id='sec-{_e(s.key)}'><summary>{_e(s.title)} <span class='muted'>({len(s.rows)})</span></summary>"
            f"{desc}{_table(s.columns, s.rows, s.max_rows)}</details>")


def _finding_row(f: Finding) -> str:
    attack = " ".join(_attack_link(t) for t in f.attack)
    count = f" <span class='muted'>&times;{f.count}</span>" if f.count > 1 else ""
    rec = f"<div class='desc'><b>Next step:</b> {_e(f.recommendation)}</div>" if f.recommendation else ""
    return (f"<tr data-sev='{f.severity.label}'><td>{_sev(f.severity)}</td><td>{_e(f.rule_id)}</td>"
            f"<td><b>{_e(f.title)}</b>{count}<div class='desc'>{_e(f.description)}</div>{rec}</td>"
            f"<td>{_e(f.category)}</td><td class='ev'>{_e(f.evidence)}</td><td class='small'>{_e(f.source)}</td>"
            f"<td class='small'>{_e(fmt_time(f.time))}</td><td class='small'>{attack}</td></tr>")


def render_html(case: Case, result: AnalysisResult) -> str:
    hi = case.host_info
    verdict, vclass = result.verdict()
    counts = result.counts()
    findings = result.sorted_findings()
    now = datetime.now(UTC)
    script_hash = base64.b64encode(hashlib.sha256(JS.encode("utf-8")).digest()).decode()
    csp = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'; img-src data:; base-uri 'none'; form-action 'none'"

    meta = [
        ("Host", hi.get("hostname", case.hostname)), ("Domain", hi.get("domain")), ("OS", f"{hi.get('os_caption', '')} build {hi.get('os_build', '')}"),
        ("Case ID", hi.get("case_id")), ("Examiner", hi.get("examiner")), ("Collection profile", hi.get("profile")),
        ("Collected (UTC)", hi.get("collection_start_utc")), ("Collection ended (UTC)", hi.get("collection_end_utc")),
        ("Time zone", f"{hi.get('timezone_id', '')} {hi.get('timezone_utc_offset', '')}"), ("Last boot (UTC)", hi.get("last_boot_utc")),
        ("WinTriage version", hi.get("tool_version")), ("Analyzed (UTC)", fmt_time(now)), ("Analyzer version", __version__),
        ("Input", case.input_path.name),
    ]
    integ = result.meta.get("integrity", {})

    parts = [f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{escape(csp, quote=False)}">
<meta name="referrer" content="no-referrer">
<title>WinTriage analysis - {_e(hi.get('hostname', case.hostname))} - {_e(hi.get('case_id', ''))}</title>
<style>{CSS}</style></head><body>
<header><h1>WinTriage Analysis Report</h1>
<div class="sub">{_e(hi.get('hostname', case.hostname))} &middot; case {_e(hi.get('case_id', ''))} &middot; generated {_e(fmt_time(now))}
&middot; automated triage - every finding needs analyst validation</div></header><main>"""]

    parts.append(f"<div class='verdict {vclass}'>{_e(verdict)}</div><div class='cards'>")
    for label in ("critical", "high", "medium", "low", "info"):
        parts.append(f"<div class='card'><b>{counts[label]}</b>{_sev(Severity.parse(label))}</div>")
    parts.append(f"<div class='card'><b>{len(result.timeline)}</b>timeline events</div>")
    if integ:
        ok = integ.get("mismatched", 0) == 0 and integ.get("missing", 0) == 0 and integ.get("zip") != "mismatch"
        parts.append(f"<div class='card'><b style='color:{'var(--ok)' if ok else 'var(--high)'}'>{'OK' if ok else 'FAIL'}</b>"
                     f"evidence integrity ({integ.get('verified', 0)} files)</div>")
    parts.append("</div>")

    parts.append("<h2>Host & case</h2><div class='kv'>" + "".join(f"<div><span>{_e(k)}</span> {_e(v)}</div>" for k, v in meta) + "</div>")

    top = [f for f in findings if f.severity >= Severity.HIGH][:12]
    if top:
        parts.append("<h2>Key findings</h2><ol>")
        for f in top:
            parts.append(f"<li>{_sev(f.severity)} <b>{_e(f.title)}</b> - <span class='ev'>{_e(f.evidence[:220])}</span></li>")
        parts.append("</ol>")

    techniques: dict[str, list[Finding]] = {}
    for f in findings:
        for t in f.attack:
            techniques.setdefault(t, []).append(f)
    if techniques:
        parts.append("<h2>MITRE ATT&amp;CK techniques observed</h2>")
        rows = sorted(techniques.items(), key=lambda kv: (-max(int(x.severity) for x in kv[1]), kv[0]))
        parts.append("<table><thead><tr><th>Technique</th><th>Name</th><th>Findings</th><th>Highest severity</th></tr></thead><tbody>")
        for tid, fs in rows:
            parts.append(f"<tr><td>{_attack_link(tid)}</td><td>{_e(ATTACK_NAMES.get(tid, ''))}</td><td>{len(fs)}</td>"
                         f"<td>{_sev(max(x.severity for x in fs))}</td></tr>")
        parts.append("</tbody></table>")

    parts.append(f"<h2>Findings (<span id='shown'>{len(findings)}</span> of {len(findings)})</h2><div class='filters'>")
    for label in ("critical", "high", "medium", "low", "info"):
        checked = "" if label == "info" else " checked"
        parts.append(f"<label><input type='checkbox' data-sev='{label}'{checked}> {_sev(Severity.parse(label))}</label>")
    parts.append("<input type='search' id='q' placeholder='Filter findings (text)...'></div>")
    parts.append("<div class='wrap' style='max-height:900px'><table id='findings'><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th>"
                 "<th>Category</th><th>Evidence</th><th>Source</th><th>Time (UTC)</th><th>ATT&amp;CK</th></tr></thead><tbody>")
    parts.extend(_finding_row(f) for f in findings)
    parts.append("</tbody></table></div>")
    if not findings:
        parts.append("<p class='muted'>No rule matched. This does not prove the host is clean - review the detail tables.</p>")

    parts.append(f"<h2>Timeline <span class='muted small'>(newest first, max {MAX_TIMELINE})</span></h2>")
    tl_rows = []
    for ev in result.timeline[:MAX_TIMELINE]:
        sev = _sev(ev.severity) if ev.severity else ""
        tl_rows.append(f"<tr><td class='small'>{_e(fmt_time(ev.time))}</td><td>{sev}</td><td>{_e(ev.source)}</td><td>{_e(ev.description)}</td></tr>")
    parts.append("<div class='wrap'><table><thead><tr><th>Time (UTC)</th><th></th><th>Source</th><th>Event</th></tr></thead><tbody>"
                 + "".join(tl_rows) + "</tbody></table></div>")

    parts.append("<h2>Details</h2>")
    parts.extend(_section(s) for s in result.sections)

    parts.append("<h2>Analyzer coverage</h2><table><thead><tr><th>Analyzer</th><th>Status</th><th>Findings</th><th>Notes</th></tr></thead><tbody>")
    for st in result.statuses:
        status = "ran" if st.ran else "<b style='color:var(--high)'>error</b>"
        parts.append(f"<tr><td>{_e(st.name)}</td><td>{status}</td><td>{st.findings}</td><td>{_e(st.note)}</td></tr>")
    parts.append("</tbody></table>")
    missing = result.meta.get("missing_inputs", [])
    if missing:
        parts.append(f"<p class='muted small'>Inputs not present in this case (not collected or not applicable): {_e(', '.join(missing))}</p>")
    if result.meta.get("suppressed"):
        parts.append(f"<p class='muted small'>{result.meta['suppressed']} finding(s) suppressed by the allowlist.</p>")

    parts.append(f"""</main><footer>Generated by wintriage-analyzer {_e(__version__)}. Findings are produced by heuristic rules and are
leads for an analyst, not verdicts. Absence of findings does not mean absence of compromise. ATT&amp;CK&reg; &copy; The MITRE Corporation.
</footer><script>{JS}</script></body></html>""")
    return "".join(parts)


def to_json(case: Case, result: AnalysisResult) -> str:
    verdict, _ = result.verdict()
    doc = {
        "analyzer_version": __version__,
        "generated_utc": datetime.now(UTC).isoformat(),
        "host_info": case.host_info,
        "verdict": verdict,
        "counts": result.counts(),
        "integrity": result.meta.get("integrity"),
        "findings": [f.to_dict() for f in result.sorted_findings()],
        "timeline": [{"time": e.time.isoformat(), "source": e.source, "description": e.description,
                      "severity": e.severity.label if e.severity else None} for e in result.timeline],
        "sections": [{"key": s.key, "title": s.title, "columns": s.columns, "rows": s.rows} for s in result.sections],
        "analyzers": [{"name": s.name, "ran": s.ran, "note": s.note, "findings": s.findings} for s in result.statuses],
    }
    return json.dumps(doc, indent=1, default=str)


def to_csv(result: AnalysisResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "rule_id", "title", "category", "evidence", "source", "time_utc", "count", "attack"])
    for f in result.sorted_findings():
        # neutralise spreadsheet formula injection from attacker-controlled evidence
        ev = f.evidence if f.evidence[:1] not in ("=", "+", "-", "@") else "'" + f.evidence
        w.writerow([f.severity.label, f.rule_id, f.title, f.category, ev, f.source, fmt_time(f.time), f.count, " ".join(f.attack)])
    return buf.getvalue()
