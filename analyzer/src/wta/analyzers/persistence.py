"""Scheduled tasks (live + on-disk XML), WMI subscriptions, registry autostarts and Startup folders."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from wta.analyzers.base import Context, analyzer
from wta.model import Severity
from wta.util import parse_time, truthy, win_basename

TASKS = r"Volatile\scheduled_tasks.csv"
AUTORUNS = r"Volatile\autoruns_registry.csv"
STARTUP = r"Volatile\autoruns_startup_folders.csv"
TASK_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
SYSTEM_ACCOUNTS = {"system", "nt authority\\system", "s-1-5-18", "localsystem"}
RISKY_STARTUP_EXT = {".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".ps1", ".hta", ".scr", ".jar", ".wsf", ".dll", ".pif"}


def first_token(cmd: str) -> str:
    c = (cmd or "").strip()
    if c.startswith('"'):
        end = c.find('"', 1)
        return c[1:end] if end > 0 else c.strip('"')
    m = re.match(r"^(.+?\.(?:exe|com|bat|cmd|dll|ps1|vbs|js|hta|scr))\b", c, re.IGNORECASE)
    return m.group(1) if m else c.split(" ", 1)[0]


def expand_env(path: str) -> str:
    repl = {"%windir%": "C:\\Windows", "%systemroot%": "C:\\Windows", "%programfiles%": "C:\\Program Files",
            "%programdata%": "C:\\ProgramData", "%systemdrive%": "C:", "%localappdata%": "C:\\Users\\_\\AppData\\Local",
            "%appdata%": "C:\\Users\\_\\AppData\\Roaming", "%temp%": "C:\\Users\\_\\AppData\\Local\\Temp",
            "%tmp%": "C:\\Users\\_\\AppData\\Local\\Temp", "%userprofile%": "C:\\Users\\_", "%public%": "C:\\Users\\Public"}
    out = path or ""
    for k, v in repl.items():
        out = re.sub(re.escape(k), v.replace("\\", "\\\\"), out, flags=re.IGNORECASE)
    return out


def parse_task_xml(raw: bytes) -> dict | None:
    """Parses a Task Scheduler XML file safely (DTDs/entities rejected). Returns None if unparsable."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        return None
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None

    def find(path: str) -> str:
        el = root.find(_ns(path))
        return (el.text or "").strip() if el is not None and el.text else ""

    actions = []
    for ex in root.iter(TASK_NS + "Exec"):
        cmd = ex.find(TASK_NS + "Command")
        args = ex.find(TASK_NS + "Arguments")
        actions.append(((cmd.text or "").strip() if cmd is not None else "", (args.text or "").strip() if args is not None else ""))
    for ch in root.iter(TASK_NS + "ComHandler"):
        cls = ch.find(TASK_NS + "ClassId")
        actions.append((f"COM:{(cls.text or '').strip() if cls is not None else ''}", ""))
    return {
        "author": find("RegistrationInfo/Author"),
        "date": find("RegistrationInfo/Date"),
        "uri": find("RegistrationInfo/URI"),
        "hidden": find("Settings/Hidden").lower() == "true",
        "user": find("Principals/Principal/UserId"),
        "actions": actions,
    }


def _ns(path: str) -> str:
    return "/".join(TASK_NS + p for p in path.split("/"))


def _check_action(ctx: Context, task: str, command: str, args: str, run_as: str, source: str, time=None) -> None:
    exe = expand_env(first_token(command))
    full = f"{command} {args}".strip()
    if exe and ctx.rules.is_user_writable(exe):
        ctx.hit("TASK-001", f"{task}: {full}", source, time, dedupe=task.lower())
    ctx.cmd_hits(full, source, f"task {task}", time)
    if run_as.lower() in SYSTEM_ACCOUNTS and win_basename(exe) in ctx.rules.lists["script_interpreters"] \
            and not task.lower().startswith("\\microsoft\\"):
        ctx.hit("TASK-004", f"{task}: {full}", source, time, dedupe=f"{task}|{full}")


def _tasks(ctx: Context) -> None:
    live = ctx.case.csv("Volatile/scheduled_tasks.csv")
    live_names = set()
    rows = []
    for t in live:
        full = (t.get("task_path") or "\\") + (t.get("task_name") or "")
        live_names.add(full.lower())
        reg = parse_time(t.get("registered"))
        before = len(ctx.result.findings)
        for action in (t.get("actions") or "").split(" | "):
            if action and not action.startswith("COM:"):
                _check_action(ctx, full, action, "", t.get("run_as") or "", TASKS, reg)
        if truthy(t.get("hidden")) and not full.lower().startswith("\\microsoft\\"):
            ctx.hit("TASK-002", f"{full}: {t.get('actions')}", TASKS, dedupe=full)
        flagged = len(ctx.result.findings) > before
        if flagged or not full.lower().startswith("\\microsoft\\"):
            rows.append([full, t.get("state"), t.get("author"), t.get("run_as"), t.get("actions", "")[:300], t.get("triggers", "")[:200],
                         t.get("registered"), t.get("last_run"), "yes" if flagged else ""])
    rows.sort(key=lambda r: (r[-1] != "yes", r[0].lower()))
    ctx.section("tasks", "Scheduled tasks (non-Microsoft path or flagged)",
                ["Task", "State", "Author", "Run as", "Actions", "Triggers", "Registered", "Last run", "Flagged"], rows)

    xml_files = ctx.case.find("Disk/*/Windows/System32/Tasks/**")
    orphan_rows = []
    for p in xml_files:
        rel_parts = p.relative_to(ctx.case.root).parts
        idx = [x.lower() for x in rel_parts].index("tasks")
        name = "\\" + "\\".join(rel_parts[idx + 1:])
        try:
            info = parse_task_xml(p.read_bytes()[:4 * 1024 * 1024])
        except OSError:
            info = None
        if not info:
            continue
        src = ctx.case.rel(p)
        t = parse_time(info["date"])
        if t:
            ctx.result.add_event(t, "task", f"Task registered: {name} (author {info['author'] or '?'})")
        for cmd, args in info["actions"]:
            if not cmd.startswith("COM:"):
                _check_action(ctx, name, cmd, args, info["user"], src, t)
        if live and name.lower() not in live_names:
            acts = "; ".join(f"{c} {a}".strip() for c, a in info["actions"])
            ctx.hit("TASK-003", f"{name}: {acts}", src, t, dedupe=name.lower())
            orphan_rows.append([name, info["author"], info["date"], acts])
    ctx.section("tasks_orphan", "Task XML files not present in the live Task Scheduler",
                ["Task", "Author", "Registered", "Actions"], orphan_rows)


def _wmi(ctx: Context) -> None:
    rows = []
    for w in ctx.case.csv("Volatile/wmi_persistence.csv"):
        cls = w.get("class", "")
        ev = f"{w.get('namespace')} {cls} '{w.get('name')}' {w.get('details')}"
        if cls in ("CommandLineEventConsumer", "ActiveScriptEventConsumer"):
            ctx.hit("WMI-001", ev, r"Volatile\wmi_persistence.csv")
        else:
            ctx.hit("WMI-002", ev, r"Volatile\wmi_persistence.csv")
        rows.append([w.get("namespace"), w.get("base_class"), cls, w.get("name"), w.get("creator_sid"), (w.get("details") or "")[:400]])
    ctx.section("wmi", "WMI event subscriptions", ["Namespace", "Base class", "Class", "Name", "Creator SID", "Details"], rows)


def _autoruns(ctx: Context) -> None:
    lists = ctx.rules.lists
    lsa_default = {p.lower() for p in lists["default_lsa_packages"]}
    helpers = {h.lower() for h in lists["default_netsh_helpers"]}
    shown = []
    for r in ctx.case.csv("Volatile/autoruns_registry.csv"):
        loc = (r.get("location") or "")
        locl = loc.lower()
        val = (r.get("value") or "")
        vall = val.lower()
        data = r.get("data") or ""
        datal = data.strip().lower()
        ev = f"[{r.get('hive')}] {r.get('key')} : {val} = {data}"
        before = len(ctx.result.findings)
        if "startupapproved" in locl:
            continue
        if locl.endswith(("\\run", "\\runonce", "\\runonceex", "\\runservices", "\\runservicesonce")) or "explorer\\run" in locl:
            exe = expand_env(first_token(data))
            if ctx.rules.is_user_writable(exe):
                ctx.hit("RUN-001", ev, AUTORUNS, dedupe=ev)
            ctx.cmd_hits(data, AUTORUNS, f"Run key {val}")
            if win_basename(exe) in lists["script_interpreters"]:
                ctx.hit("RUN-001", ev, AUTORUNS, dedupe=ev, severity=Severity.MEDIUM)
        elif locl.endswith("windows nt\\currentversion\\windows"):
            if vall == "appinit_dlls" and datal:
                ctx.hit("RUN-003", ev, AUTORUNS)
            if vall in ("load", "run") and datal:
                ctx.hit("RUN-001", ev, AUTORUNS)
        elif locl.endswith("winlogon"):
            if vall == "shell" and datal not in lists["default_winlogon"]["shell"]:
                ctx.hit("RUN-004", ev, AUTORUNS)
            if vall == "userinit" and datal not in lists["default_winlogon"]["userinit"]:
                ctx.hit("RUN-004", ev, AUTORUNS)
            if vall in ("taskman", "appsetup", "vmapplet", "ginadll") and datal:
                ctx.hit("RUN-004", ev, AUTORUNS, severity=Severity.MEDIUM)
        elif locl.endswith("\\lsa") or locl.endswith("\\lsa\\osconfig"):
            for pkg in re.split(r"[;\s]+", datal):
                if pkg.strip('"') not in lsa_default:
                    ctx.hit("RUN-005", ev + f" (package '{pkg}')", AUTORUNS, dedupe=f"{val}|{pkg}")
        elif locl.endswith("session manager"):
            if (vall == "bootexecute" and datal not in lists["default_boot_execute"]) or (vall in ("setupexecute", "execute") and datal):
                ctx.hit("RUN-006", ev, AUTORUNS)
        elif locl.endswith("appcertdlls"):
            ctx.hit("RUN-003", ev, AUTORUNS)
        elif locl.endswith("command processor") or locl == "environment":
            if datal and vall in ("autorun", "userinitmprlogonscript", "cor_profiler", "cor_profiler_path"):
                ctx.hit("RUN-007", ev, AUTORUNS)
        elif "image file execution options" in locl or "silentprocessexit" in locl:
            if vall in ("debugger", "verifierdlls", "monitorprocess") and datal:
                ctx.hit("RUN-002", ev, AUTORUNS)
            if vall == "globalflag" and _int(data) & 0x200:
                ctx.hit("RUN-002", ev, AUTORUNS, severity=Severity.MEDIUM)
        elif "exefile\\shell\\open\\command" in locl:
            if datal not in lists["default_exefile_command"]:
                ctx.hit("RUN-009", ev, AUTORUNS)
        elif locl.endswith("\\netsh"):
            if win_basename(data) not in helpers:
                ctx.hit("RUN-010", ev, AUTORUNS)
        elif datal:
            exe = expand_env(first_token(data))
            if ctx.rules.is_user_writable(exe):
                ctx.hit("RUN-001", ev, AUTORUNS, dedupe=ev)
        if len(ctx.result.findings) > before or "\\run" in locl:
            shown.append([r.get("hive"), r.get("key"), val, data[:300], "yes" if len(ctx.result.findings) > before else ""])
    shown.sort(key=lambda x: (x[-1] != "yes", x[1] or ""))
    ctx.section("autoruns", "Registry autostarts (Run keys + flagged entries)", ["Hive", "Key", "Value", "Data", "Flagged"], shown)

    rows = []
    for f in ctx.case.csv("Volatile/autoruns_startup_folders.csv"):
        path = f.get("path", "")
        if win_basename(path) == "desktop.ini":
            continue
        ext = "." + win_basename(path).rsplit(".", 1)[-1] if "." in win_basename(path) else ""
        sev = Severity.HIGH if ext in RISKY_STARTUP_EXT else None
        ctx.hit("RUN-008", f"{f.get('scope')}: {path} signature={f.get('sig_status')} sha256={f.get('sha256')}", STARTUP,
                parse_time(f.get("created_utc")), severity=sev, dedupe=path.lower())
        rows.append([f.get("scope"), path, f.get("size"), f.get("created_utc"), f.get("modified_utc"), f.get("sig_status"), f.get("sha256")])
    ctx.section("startup_folders", "Startup folder items", ["Scope", "Path", "Size", "Created", "Modified", "Signature", "SHA256"], rows)


def _int(v: str) -> int:
    s = (v or "").strip().lower()
    try:
        return int(s, 16) if s.startswith("0x") else int(s)
    except ValueError:
        return 0


@analyzer("persistence", "Persistence: tasks, WMI, autostarts")
def run(ctx: Context) -> str | None:
    _tasks(ctx)
    _wmi(ctx)
    _autoruns(ctx)
    return None

