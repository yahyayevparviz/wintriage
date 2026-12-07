"""Defensive posture: Microsoft Defender, firewall, hosts file, remote-access software."""

from __future__ import annotations

import re
from datetime import timedelta

from wta.analyzers.base import Context, analyzer
from wta.model import Severity
from wta.util import parse_time, truthy

BROAD_EXCLUSION = re.compile(
    r"^[a-z]:\\?\*?$|^\*$|\\users\\?$|\\users\\[^\\]*$|\\appdata\b|\\temp\b|%temp%|\\programdata\\?$|\\downloads\b|\\public\b"
    r"|^\.?(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|msi)$|(?:^|\\)(powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript)\.exe$",
    re.IGNORECASE,
)


def _bool(d: dict, key: str) -> bool | None:
    if not isinstance(d, dict) or key not in d or d[key] in (None, ""):
        return None
    v = d[key]
    return v if isinstance(v, bool) else truthy(v)


@analyzer("defense", "Defender, firewall, hosts file, remote-access tools")
def run(ctx: Context) -> str | None:
    case = ctx.case
    status = case.json("Volatile/defender/computer_status.json") or {}
    prefs = case.json("Volatile/defender/preferences.json") or {}
    src_status = r"Volatile\defender\computer_status.json"
    if isinstance(status, dict) and status:
        rtp, av = _bool(status, "RealTimeProtectionEnabled"), _bool(status, "AntivirusEnabled")
        if rtp is False or av is False:
            ctx.hit("DEF-001", f"RealTimeProtectionEnabled={rtp} AntivirusEnabled={av}", src_status)
        if _bool(status, "IsTamperProtected") is False:
            ctx.hit("DEF-002", "IsTamperProtected=False", src_status)
        sig = parse_time(status.get("AntivirusSignatureLastUpdated"))
        if sig and case.collection_time and case.collection_time - sig > timedelta(days=7):
            ctx.hit("DEF-008", f"AntivirusSignatureLastUpdated={status.get('AntivirusSignatureLastUpdated')}", src_status)
        keys = ["AMRunningMode", "AntivirusEnabled", "RealTimeProtectionEnabled", "BehaviorMonitorEnabled", "IoavProtectionEnabled",
                "IsTamperProtected", "AntivirusSignatureLastUpdated", "AMProductVersion", "QuickScanEndTime", "FullScanEndTime"]
        ctx.section("defender_status", "Microsoft Defender status", ["Setting", "Value"],
                    [[k, status.get(k)] for k in keys if k in status])
    if isinstance(prefs, dict) and _bool(prefs, "DisableRealtimeMonitoring"):
        ctx.hit("DEF-001", "Get-MpPreference DisableRealtimeMonitoring=True", r"Volatile\defender\preferences.json")

    exc_rows = []
    for e in case.csv("Volatile/defender/exclusions.csv"):
        value = (e.get("value") or "").strip()
        if not value:
            continue
        ev = f"{e.get('type')}: {value} (source {e.get('source')})"
        rule = "DEF-003" if BROAD_EXCLUSION.search(value) else "DEF-004"
        ctx.hit(rule, ev, r"Volatile\defender\exclusions.csv", dedupe=f"{e.get('type')}|{value.lower()}")
        exc_rows.append([e.get("type"), value, e.get("source"), "broad" if rule == "DEF-003" else ""])
    ctx.section("defender_exclusions", "Defender exclusions", ["Type", "Value", "Source", "Assessment"], exc_rows)

    det_rows = []
    for d in case.csv("Volatile/defender/detections.csv"):
        t = parse_time(d.get("detected_utc"))
        ctx.hit("DEF-005", f"threat {d.get('threat_id')} process={d.get('process')} user={d.get('user')} resources={d.get('resources')}",
                r"Volatile\defender\detections.csv", t, dedupe=d.get("detection_id") or d.get("resources"))
        det_rows.append([d.get("detected_utc"), d.get("threat_id"), d.get("process"), d.get("user"), d.get("resources"), d.get("action_success")])
    threats = {t.get("threat_id"): t.get("name") for t in case.csv("Volatile/defender/threats.csv")}
    for r in det_rows:
        r.insert(2, threats.get(r[1], ""))
    ctx.section("defender_detections", "Defender detections",
                ["Detected (UTC)", "Threat ID", "Threat name", "Process", "User", "Resources", "Action success"], det_rows)

    for p in case.csv("Volatile/firewall/profiles.csv"):
        if (p.get("enabled") or "").strip().lower() in ("false", "0"):
            ctx.hit("DEF-006", f"profile {p.get('name')} enabled={p.get('enabled')}", r"Volatile\firewall\profiles.csv")

    hosts_file = case.file("Disk/*/Windows/System32/drivers/etc/hosts")
    if hosts_file:
        vendors = [v.lower() for v in ctx.rules.lists["security_vendor_domains"]]
        rows = []
        for i, line in enumerate(hosts_file.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            parts = s.split()
            if len(parts) < 2:
                continue
            ip, names = parts[0], [n.lower() for n in parts[1:]]
            if all(n in ("localhost", "localhost.localdomain") for n in names):
                continue
            sev = Severity.HIGH if any(v in n for v in vendors for n in names) else None
            ctx.hit("DEF-007", f"line {i}: {s}", case.rel(hosts_file), severity=sev)
            rows.append([i, ip, " ".join(names)])
        ctx.section("hosts", "hosts file entries", ["Line", "Address", "Names"], rows)

    procs = case.csv("Volatile/processes.csv")
    for r in procs:
        tool = ctx.rules.name_in(r.get("path") or r.get("name", ""), "remote_access_tools")
        if tool:
            ctx.hit("SW-001", f"running: {r.get('name')} PID {r.get('pid')} {r.get('path')} (matches '{tool}')",
                    r"Volatile\processes.csv", dedupe=tool.lower())
    sw_rows = []
    collected = case.collection_time
    for s in case.csv("Volatile/software/installed_software.csv"):
        name = s.get("name", "")
        tool = ctx.rules.name_in(name, "remote_access_tools") or _contains(name, ctx.rules.lists["remote_access_tools"])
        if tool:
            ctx.hit("SW-001", f"installed: {name} {s.get('version')} ({s.get('publisher')}) on {s.get('install_date')}",
                    r"Volatile\software\installed_software.csv", dedupe=tool.lower())
        inst = _install_date(s.get("install_date"))
        recent = bool(inst and collected and (collected - inst).days <= ctx.options.recent_days)
        if inst:
            ctx.result.add_event(inst, "software", f"Software installed: {name} {s.get('version')}")
        sw_rows.append([name, s.get("version"), s.get("publisher"), s.get("install_date"), s.get("install_location"),
                        "recent" if recent else ("remote access" if tool else "")])
    sw_rows.sort(key=lambda r: str(r[3] or ""), reverse=True)
    sw_rows.sort(key=lambda r: r[5] == "")
    ctx.section("software", "Installed software", ["Name", "Version", "Publisher", "Install date", "Location", "Note"], sw_rows,
                "Recently installed and remote-access tools first.")
    return None


def _contains(name: str, entries: list[str]) -> str | None:
    n = name.lower()
    return next((e for e in entries if len(e) >= 5 and e.lower() in n), None)


def _install_date(v: str | None):
    s = (v or "").strip()
    if re.fullmatch(r"\d{8}", s):
        return parse_time(f"{s[:4]}-{s[4:6]}-{s[6:]}T00:00:00Z")
    return None
