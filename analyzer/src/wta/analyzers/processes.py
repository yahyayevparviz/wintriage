"""Running processes: masquerading, parentage, unsigned/user-writable images, attacker tools, command lines."""

from __future__ import annotations

from collections import Counter

from wta.analyzers.base import Context, analyzer
from wta.model import Severity
from wta.util import norm_win_path, parse_time

SRC = r"Volatile\processes.csv"
BAD_SIG = {"notsigned", "hashmismatch", "nottrusted", "unknownerror", "incompatible"}


@analyzer("processes", "Running processes")
def run(ctx: Context) -> str | None:
    rows = ctx.case.csv("Volatile/processes.csv")
    if not rows:
        return "processes.csv not present"
    lists = ctx.rules.lists
    sysproc = lists["system_processes"]
    office = set(lists["office_apps"])
    webs = set(lists["web_servers"])
    shells = set(lists["shells_and_lolbins"])
    alive = {(r.get("name") or "").lower() for r in rows} | {"system"}
    counts = Counter((r.get("name") or "").lower() for r in rows)

    table = []
    for r in rows:
        name = (r.get("name") or "").lower()
        path = r.get("path") or ""
        cmd = r.get("command_line") or ""
        parent = (r.get("parent_name") or "").lower()
        sig = (r.get("sig_status") or "").lower()
        t = parse_time(r.get("start_utc"))
        ev = f"PID {r.get('pid')} {r.get('name')} (parent {r.get('parent_name') or '?'} {r.get('ppid')}) {path}"
        before = len(ctx.result.findings)

        spec = sysproc.get(name)
        if spec:
            if path and norm_win_path(path) not in [spec["path"], *spec.get("alt_paths", [])]:
                ctx.hit("PROC-001", ev, SRC, t)
            # a parent that already exited cannot be judged - only compare against live parents
            if parent and spec.get("parents") and parent not in spec["parents"] and parent in alive:
                ctx.hit("PROC-002", f"{ev} - expected parent: {', '.join(spec['parents'])}", SRC, t)
            if spec.get("single") and counts[name] > 1:
                ctx.hit("PROC-009", f"{counts[name]} instances of {name}", SRC, dedupe=name)

        target = ctx.rules.typosquat_of(name)
        if target:
            ctx.hit("PROC-003", f"{ev} - resembles {target}", SRC, t)
        if parent in office and name in shells:
            ctx.hit("PROC-004", f"{ev} cmd: {cmd}", SRC, t)
        if parent in webs and name in shells:
            ctx.hit("PROC-005", f"{ev} cmd: {cmd}", SRC, t)

        if path and ctx.rules.is_user_writable(path) and sig != "valid":
            ctx.hit("PROC-006", f"{ev} signature={r.get('sig_status')}", SRC, t, dedupe=path.lower())
        elif path and sig in BAD_SIG and (sig == "hashmismatch" or not norm_win_path(path).startswith("\\windows\\")):
            sev = Severity.HIGH if sig == "hashmismatch" else None
            ctx.hit("PROC-007", f"{ev} signature={r.get('sig_status')}", SRC, t, severity=sev, dedupe=path.lower())

        tool = ctx.rules.name_in(path or name, "attacker_tools")
        if tool:
            ctx.hit("PROC-008", f"{ev} (matches '{tool}') cmd: {cmd}", SRC, t)
        if cmd:
            ctx.cmd_hits(cmd, SRC, f"PID {r.get('pid')} {r.get('name')}", t)

        flagged = len(ctx.result.findings) > before
        if flagged:
            ctx.result.add_event(t, "process", f"Flagged process started: {r.get('name')} (PID {r.get('pid')})", Severity.MEDIUM)
        table.append([r.get("pid"), r.get("ppid"), r.get("parent_name"), r.get("name"), path, cmd[:300], r.get("user"),
                      r.get("start_utc"), r.get("sig_status"), (r.get("signer") or "")[:80], "yes" if flagged else ""])

    table.sort(key=lambda x: (x[-1] != "yes", str(x[3]).lower()))
    ctx.section("processes", "Running processes",
                ["PID", "PPID", "Parent", "Name", "Path", "Command line", "User", "Start (UTC)", "Signature", "Signer", "Flagged"],
                table, "Flagged rows first. SHA256 of every image is in processes.csv.", max_rows=400)
    return f"{len(rows)} processes"
