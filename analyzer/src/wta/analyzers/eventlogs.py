"""Windows event log analysis.

Input (first available wins):
  1. EvtxECmd CSV output in --ez-dir (fast; EvtxECmd is open source, MIT)
  2. the collected .evtx files parsed with python-evtx (optional dependency, Apache-2.0)
Both are normalised to `Event` so the rules below do not care where the data came from.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from wta.analyzers.base import Context, analyzer
from wta.model import Severity
from wta.util import fmt_time, is_external_ip, parse_time, read_csv, win_basename

EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
RELEVANT_LOGS = {
    "security.evtx", "system.evtx", "microsoft-windows-powershell%4operational.evtx", "windows powershell.evtx",
    "microsoft-windows-sysmon%4operational.evtx", "microsoft-windows-taskscheduler%4operational.evtx",
    "microsoft-windows-wmi-activity%4operational.evtx",
    "microsoft-windows-terminalservices-remoteconnectionmanager%4operational.evtx",
    "microsoft-windows-terminalservices-localsessionmanager%4operational.evtx",
    "microsoft-windows-windows defender%4operational.evtx", "microsoft-windows-bits-client%4operational.evtx",
}
PRIV_GROUP_SIDS = ("S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-551", "S-1-5-32-548", "S-1-5-32-549")
PRIV_GROUP_RIDS = ("-512", "-518", "-519", "-520", "-526", "-527")
BENIGN_BITS_HOSTS = ("microsoft.com", "windowsupdate.com", "windows.com", "msedge.net", "office.com", "office.net", "live.com",
                     "msn.com", "bing.com", "azureedge.net", "gvt1.com", "google.com", "googleapis.com", "dell.com", "hp.com",
                     "lenovo.com", "nvidia.com", "intel.com", "adobe.com", "mozilla.org", "mozilla.net")


@dataclass
class Event:
    channel: str
    event_id: int
    time: datetime | None
    computer: str = ""
    data: dict[str, str] = field(default_factory=dict)
    text: str = ""  # all values joined, for free-text rules
    source: str = ""

    def get(self, *names: str) -> str:
        for n in names:
            v = self.data.get(n)
            if v not in (None, "", "-"):
                return str(v)
        return ""


# --------------------------------------------------------------------------- parsing

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_event_xml(xml: str, source: str = "") -> Event | None:
    """Normalises one <Event> XML record (python-evtx output)."""
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        return None
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    system = root.find(EVT_NS + "System")
    if system is None:
        return None
    eid_el = system.find(EVT_NS + "EventID")
    tc = system.find(EVT_NS + "TimeCreated")
    try:
        eid = int((eid_el.text or "0").strip()) if eid_el is not None else 0
    except ValueError:
        eid = 0
    ev = Event(
        channel=(system.findtext(EVT_NS + "Channel") or "").strip(),
        event_id=eid,
        time=parse_time(tc.get("SystemTime") if tc is not None else None),
        computer=(system.findtext(EVT_NS + "Computer") or "").strip(),
        source=source,
    )
    values = []
    ed = root.find(EVT_NS + "EventData")
    if ed is not None:
        unnamed = 0
        for d in ed:
            if _local(d.tag) != "Data":
                continue
            val = (d.text or "").strip()
            name = d.get("Name")
            if not name:
                name = f"_{unnamed}"
                unnamed += 1
            ev.data[name] = val
            values.append(val)
    ud = root.find(EVT_NS + "UserData")
    if ud is not None:
        for el in ud.iter():
            if len(el) == 0 and el.text and el.text.strip():
                ev.data[_local(el.tag)] = el.text.strip()
                values.append(el.text.strip())
    ev.text = " | ".join(values)
    return ev


def _walk_payload(obj, out: dict[str, str]) -> None:
    if isinstance(obj, dict):
        if "@Name" in obj:
            out[str(obj["@Name"])] = str(obj.get("#text", "") or "")
            return
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                _walk_payload(v, out)
            elif not k.startswith("@") and k != "#text" and v not in (None, ""):
                out.setdefault(k, str(v))
    elif isinstance(obj, list):
        for v in obj:
            _walk_payload(v, out)


def events_from_evtxecmd(path: Path, max_events: int) -> Iterator[Event]:
    """EvtxECmd CSV (columns EventId, TimeCreated, Channel, Computer, Payload, ExecutableInfo...)."""
    for i, row in enumerate(read_csv(path)):
        if i >= max_events:
            break
        low = {k.lower(): v for k, v in row.items()}
        try:
            eid = int(low.get("eventid", "0") or 0)
        except ValueError:
            continue
        data: dict[str, str] = {}
        payload = low.get("payload", "")
        if payload:
            try:
                _walk_payload(json.loads(payload), data)
            except json.JSONDecodeError:
                data["_payload"] = payload
        if low.get("executableinfo"):
            data.setdefault("CommandLine", low["executableinfo"])
        text = " | ".join([*data.values(), low.get("mapdescription", "")])
        yield Event(low.get("channel", ""), eid, parse_time(low.get("timecreated")), low.get("computer", ""), data, text, path.name)


def events_from_evtx(path: Path, max_events: int, source: str) -> Iterator[Event]:
    from Evtx.Evtx import Evtx  # optional dependency: pip install python-evtx

    with Evtx(str(path)) as log:
        for i, rec in enumerate(log.records()):
            if i >= max_events:
                break
            try:
                ev = parse_event_xml(rec.xml(), source)
            except Exception:  # noqa: BLE001 - corrupt records must not stop the run
                continue
            if ev is not None:
                yield ev


# --------------------------------------------------------------------------- rules

class EventRules:
    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.failures: dict[str, list[datetime]] = defaultdict(list)
        self.fail_users: dict[str, set[str]] = defaultdict(set)
        self.successes: list[tuple[str, datetime, str, str]] = []
        self.remote_logons: list[list[str]] = []
        self.rdp_rows: list[list[str]] = []
        self.service_rows: list[list[str]] = []
        self.account_rows: list[list[str]] = []
        self.count = 0

    def feed(self, ev: Event) -> None:
        self.count += 1
        ch = ev.channel.lower()
        handler = {
            "security": self._security, "system": self._system,
            "microsoft-windows-powershell/operational": self._powershell, "windows powershell": self._powershell_classic,
            "microsoft-windows-sysmon/operational": self._sysmon, "microsoft-windows-taskscheduler/operational": self._tasksched,
            "microsoft-windows-wmi-activity/operational": self._wmi,
            "microsoft-windows-terminalservices-remoteconnectionmanager/operational": self._rcm,
            "microsoft-windows-terminalservices-localsessionmanager/operational": self._lsm,
            "microsoft-windows-windows defender/operational": self._defender, "microsoft-windows-bits-client/operational": self._bits,
        }.get(ch)
        if handler:
            handler(ev)

    def _src(self, ev: Event) -> str:
        return f"{ev.source} EventID {ev.event_id}"

    def _security(self, ev: Event) -> None:
        c, eid = self.ctx, ev.event_id
        if eid == 1102:
            c.hit("EVT-001", f"Security log cleared by {ev.get('SubjectDomainName')}\\{ev.get('SubjectUserName')}", self._src(ev), ev.time,
                  dedupe=f"1102|{ev.time}")
        elif eid == 4720:
            c.hit("EVT-002", f"{ev.get('TargetDomainName')}\\{ev.get('TargetUserName')} created by {ev.get('SubjectUserName')}",
                  self._src(ev), ev.time)
            self.account_rows.append([fmt_time(ev.time), "4720 created", ev.get("TargetUserName"), ev.get("SubjectUserName"), ""])
        elif eid in (4728, 4732, 4756):
            gsid = ev.get("TargetSid")
            if gsid.startswith(PRIV_GROUP_SIDS) or gsid.endswith(PRIV_GROUP_RIDS):
                c.hit("EVT-003", f"{ev.get('MemberName') or ev.get('MemberSid')} added to {ev.get('TargetUserName')} by "
                                 f"{ev.get('SubjectUserName')}", self._src(ev), ev.time)
            self.account_rows.append([fmt_time(ev.time), f"{eid} group add", ev.get("MemberName") or ev.get("MemberSid"),
                                      ev.get("SubjectUserName"), ev.get("TargetUserName")])
        elif eid == 4625:
            src = ev.get("IpAddress") or ev.get("WorkstationName") or "unknown"
            if ev.time:
                self.failures[src].append(ev.time)
                self.fail_users[src].add(ev.get("TargetUserName"))
        elif eid == 4624:
            ltype = ev.get("LogonType")
            ip = ev.get("IpAddress")
            user = f"{ev.get('TargetDomainName')}\\{ev.get('TargetUserName')}"
            if ev.time and ip:
                self.successes.append((ip, ev.time, user, ltype))
            if ltype in ("10", "3", "7") and ip and ip not in ("127.0.0.1", "::1"):
                if ltype == "10" or is_external_ip(ip):
                    self.remote_logons.append([fmt_time(ev.time), ltype, user, ip, ev.get("WorkstationName"),
                                               ev.get("AuthenticationPackageName")])
                if is_external_ip(ip) and ltype in ("10", "3"):
                    c.hit("EVT-006", f"{user} from {ip} (logon type {ltype})", self._src(ev), ev.time, dedupe=f"{ip}|{user}|{ltype}")
                if ltype == "10":
                    c.result.add_event(ev.time, "logon", f"RDP logon {user} from {ip}")
        elif eid == 4697:
            self._service(ev, ev.get("ServiceName"), ev.get("ServiceFileName"), ev.get("ServiceAccount"))
        elif eid == 4698:
            content = ev.get("TaskContent")
            c.hit("EVT-008", f"{ev.get('TaskName')} by {ev.get('SubjectUserName')}", self._src(ev), ev.time, dedupe=ev.get("TaskName"))
            m = re.findall(r"<Command>(.*?)</Command>\s*(?:<Arguments>(.*?)</Arguments>)?", content, re.S | re.I)
            for cmd, args in m:
                c.cmd_hits(f"{cmd} {args}".strip(), self._src(ev), f"task {ev.get('TaskName')}", ev.time)
        elif eid == 4688:
            self._process(ev, ev.get("NewProcessName"), ev.get("CommandLine"), ev.get("ParentProcessName"))

    def _service(self, ev: Event, name: str, image: str, account: str) -> None:
        c = self.ctx
        exe = image.strip().strip('"')
        suspicious = c.rules.is_user_writable(exe) or win_basename(exe.split(" ")[0]) in c.rules.lists["script_interpreters"] \
            or "%comspec%" in image.lower() or bool(c.rules.match_cmdline(image))
        c.hit("EVT-007", f"{name}: {image} (account {account})", self._src(ev), ev.time,
              severity=Severity.HIGH if suspicious else None, dedupe=f"{name}|{image}")
        c.cmd_hits(image, self._src(ev), f"service install {name}", ev.time)
        self.service_rows.append([fmt_time(ev.time), str(ev.event_id), name, image, account])

    def _system(self, ev: Event) -> None:
        if ev.event_id == 104:
            self.ctx.hit("EVT-001", f"log '{ev.get('Channel', 'BackupPath') or ev.text[:80]}' cleared by "
                                    f"{ev.get('SubjectDomainName')}\\{ev.get('SubjectUserName')}", self._src(ev), ev.time,
                         dedupe=f"104|{ev.time}")
        elif ev.event_id == 7045:
            self._service(ev, ev.get("ServiceName"), ev.get("ImagePath"), ev.get("AccountName"))

    def _process(self, ev: Event, image: str, cmd: str, parent: str) -> None:
        c = self.ctx
        name, pname = win_basename(image), win_basename(parent)
        if cmd:
            c.cmd_hits(cmd, self._src(ev), f"{name} (event {ev.event_id})", ev.time)
        shells = c.rules.lists["shells_and_lolbins"]
        if pname in c.rules.lists["office_apps"] and name in shells:
            c.hit("PROC-004", f"{parent} -> {image} {cmd}", self._src(ev), ev.time, dedupe=f"{pname}|{cmd}")
        if pname in c.rules.lists["web_servers"] and name in shells:
            c.hit("PROC-005", f"{parent} -> {image} {cmd}", self._src(ev), ev.time, dedupe=f"{pname}|{cmd}")

    def _sysmon(self, ev: Event) -> None:
        if ev.event_id == 1:
            self._process(ev, ev.get("Image"), ev.get("CommandLine"), ev.get("ParentImage"))

    def _powershell(self, ev: Event) -> None:
        if ev.event_id == 4104:
            block = ev.get("ScriptBlockText")
            if block:
                self.ctx.cmd_hits(block[:20000], self._src(ev), f"script block {ev.get('ScriptBlockId')[:36]}", ev.time)

    def _powershell_classic(self, ev: Event) -> None:
        if ev.event_id in (400, 403, 600, 800):
            m = re.search(r"HostApplication=(.*?)(?:\r?\n|$)", ev.text)
            if m:
                self.ctx.cmd_hits(m.group(1), self._src(ev), "PowerShell host start", ev.time)

    def _tasksched(self, ev: Event) -> None:
        if ev.event_id == 106:
            self.ctx.hit("EVT-008", f"{ev.get('TaskName')} registered by {ev.get('UserContext')}", self._src(ev), ev.time,
                         dedupe=ev.get("TaskName"))

    def _wmi(self, ev: Event) -> None:
        if ev.event_id == 5861:
            self.ctx.hit("EVT-011", ev.text[:600], self._src(ev), ev.time, dedupe=ev.text[:300])

    def _rcm(self, ev: Event) -> None:
        if ev.event_id == 1149:
            user, dom, ip = ev.get("Param1"), ev.get("Param2"), ev.get("Param3")
            self.rdp_rows.append([fmt_time(ev.time), "1149 auth ok", f"{dom}\\{user}", ip])
            self.ctx.hit("EVT-013", f"{dom}\\{user} from {ip}", self._src(ev), ev.time, dedupe=f"{user}|{ip}")
            if is_external_ip(ip):
                self.ctx.hit("EVT-006", f"RDP {dom}\\{user} from {ip}", self._src(ev), ev.time, dedupe=f"{ip}|{user}|rdp")

    def _lsm(self, ev: Event) -> None:
        if ev.event_id in (21, 22, 24, 25):
            what = {21: "logon", 22: "shell start", 24: "disconnect", 25: "reconnect"}[ev.event_id]
            self.rdp_rows.append([fmt_time(ev.time), f"{ev.event_id} {what}", ev.get("User"), ev.get("Address")])

    def _defender(self, ev: Event) -> None:
        c, eid = self.ctx, ev.event_id
        if eid in (1116, 1117):
            c.hit("EVT-009", f"{ev.get('Threat Name')} path={ev.get('Path')} process={ev.get('Process Name')} user={ev.get('Detection User')}"
                             f" action={ev.get('Action Name')}", self._src(ev), ev.time, dedupe=f"{ev.get('Threat Name')}|{ev.get('Path')}")
        elif eid in (5001, 5010, 5012):
            c.hit("EVT-010", f"event {eid}: {ev.text[:300]}", self._src(ev), ev.time, dedupe=str(eid))
        elif eid == 5007 and "exclusion" in ev.text.lower():
            c.hit("EVT-010", f"exclusion change: {ev.get('New Value') or ev.text[:300]}", self._src(ev), ev.time,
                  dedupe=ev.get("New Value") or ev.text[:200])

    def _bits(self, ev: Event) -> None:
        if ev.event_id == 59:
            url = ev.get("url")
            host = re.sub(r"^[a-z]+://", "", url.lower()).split("/", 1)[0].split(":", 1)[0]
            if url and not any(host == b or host.endswith("." + b) for b in BENIGN_BITS_HOSTS):
                self.ctx.hit("EVT-012", f"{ev.get('name')}: {url}", self._src(ev), ev.time, dedupe=url)

    def finish(self) -> None:
        c = self.ctx
        win = timedelta(minutes=c.options.brute_force_window_min)
        thr = c.options.brute_force_threshold
        bursts: dict[str, datetime] = {}
        rows = []
        for src, times in self.failures.items():
            times.sort()
            j = 0
            best, best_start = 0, None
            for i, t in enumerate(times):
                while times[j] < t - win:
                    j += 1
                if i - j + 1 > best:
                    best, best_start = i - j + 1, times[j]
            rows.append([src, len(times), best, fmt_time(times[0]), fmt_time(times[-1]), ", ".join(sorted(self.fail_users[src]))[:200]])
            if best >= thr and best_start:
                bursts[src] = best_start
                c.hit("EVT-004", f"{best} failed logons from {src} within {c.options.brute_force_window_min} min "
                                 f"({len(times)} total; users: {', '.join(sorted(self.fail_users[src]))[:200]})",
                      "Security.evtx EventID 4625", best_start, dedupe=src)
        for ip, t, user, ltype in self.successes:
            if ip in bursts and t >= bursts[ip]:
                c.hit("EVT-005", f"{user} logged on from {ip} (type {ltype}) at {fmt_time(t)} after a brute-force burst",
                      "Security.evtx EventID 4624", t, dedupe=f"{ip}|{user}")
        rows.sort(key=lambda r: -int(r[1]))
        c.section("failed_logons", "Failed logons by source", ["Source", "Failures", "Max in window", "First", "Last", "Users"], rows[:200])
        c.section("remote_logons", "Remote logons (RDP, and network logons from public IPs)",
                  ["Time (UTC)", "Type", "User", "Source IP", "Workstation", "Auth"], sorted(self.remote_logons, reverse=True))
        c.section("rdp_events", "RDP session events", ["Time (UTC)", "Event", "User", "Address"], sorted(self.rdp_rows, reverse=True))
        c.section("service_installs", "Service installations", ["Time (UTC)", "Event", "Service", "Image", "Account"],
                  sorted(self.service_rows, reverse=True))
        c.section("account_changes", "Account creation / group changes", ["Time (UTC)", "Event", "Account", "By", "Group"],
                  sorted(self.account_rows, reverse=True))


@analyzer("eventlogs", "Windows event logs")
def run(ctx: Context) -> str | None:
    if not ctx.options.evtx:
        return "disabled (--no-evtx)"
    rules = EventRules(ctx)
    maxn = ctx.options.max_events_per_log
    used = ""
    ez_csvs = []
    if ctx.options.ez_dir:
        ez_csvs = sorted(p for p in Path(ctx.options.ez_dir).rglob("*.csv") if "evtxecmd" in p.name.lower())
    if ez_csvs:
        for p in ez_csvs:
            for ev in events_from_evtxecmd(p, maxn):
                rules.feed(ev)
        used = f"EvtxECmd CSV ({len(ez_csvs)} files)"
    else:
        files = [p for p in ctx.case.find("Disk/*/Windows/System32/winevt/Logs/*.evtx") if p.name.lower() in RELEVANT_LOGS]
        if not files:
            return "no relevant .evtx files collected"
        try:
            import Evtx.Evtx  # noqa: F401
        except ImportError:
            return ("python-evtx not installed - install with 'pip install python-evtx' or pass EvtxECmd CSV output via --ez-dir. "
                    f"{len(files)} relevant logs were not analyzed.")
        for p in files:
            for ev in events_from_evtx(p, maxn, p.name):
                rules.feed(ev)
        used = f"python-evtx ({len(files)} logs)"
    rules.finish()
    return f"{rules.count} events via {used}"
