"""Rule catalog, rule packs (JSON), allowlist and shared classifiers (paths, command lines, names)."""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from wta.model import Finding, Severity
from wta.util import decode_powershell_b64, levenshtein, norm_win_path, shorten, win_basename


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    category: str
    attack: tuple[str, ...]
    description: str
    recommendation: str = ""


def _r(rid: str, title: str, sev: str, cat: str, attack: str, desc: str, rec: str = "") -> Rule:
    return Rule(rid, title, Severity.parse(sev), cat, tuple(a for a in attack.split(",") if a), desc, rec)


REVIEW = "Validate with the analyst; collect the referenced binary/hash and pivot in EDR/SIEM."

STATIC_RULES: tuple[Rule, ...] = (
    # integrity
    _r("INT-001", "Evidence file hash does not match manifest", "critical", "Integrity", "",
       "A collected file's SHA256 differs from manifest.csv: the evidence was modified after collection.",
       "Treat the package as untrusted; re-collect or restore from the original ZIP."),
    _r("INT-002", "Evidence file listed in manifest is missing", "medium", "Integrity", "",
       "manifest.csv lists a collected file that is not present in the package.", "Check for an incomplete copy/extract."),
    _r("INT-003", "Artifact collection failed", "info", "Integrity", "",
       "WinTriage could not collect an artifact (see error). Analysis coverage is reduced.", ""),
    _r("INT-004", "ZIP hash does not match its .sha256", "critical", "Integrity", "",
       "The evidence ZIP hash differs from the hash written at collection time.", "Re-transfer the package."),
    # processes
    _r("PROC-001", "System process running from an unexpected path", "high", "Execution", "T1036.005",
       "A process uses the name of a Windows system process but its image is not in the expected directory.", REVIEW),
    _r("PROC-002", "System process with unexpected parent", "high", "Execution", "T1036,T1055",
       "A Windows system process was started by a parent that never starts it on a clean system.", REVIEW),
    _r("PROC-003", "Process name imitates a system process", "high", "Execution", "T1036.005",
       "The process name is one character away from a Windows system process (e.g. scvhost.exe).", REVIEW),
    _r("PROC-004", "Office / document reader spawned a shell or LOLBin", "high", "Initial Access", "T1566.001,T1204.002",
       "Child process of an Office/PDF application is a command interpreter or proxy-execution binary.", REVIEW),
    _r("PROC-005", "Web server process spawned a shell", "critical", "Persistence", "T1505.003,T1190",
       "A web server / database worker started a command interpreter - classic web shell behaviour.",
       "Isolate the host; review web roots for recently modified files."),
    _r("PROC-006", "Unsigned process running from a user-writable location", "high", "Execution", "T1204.002,T1036",
       "Unsigned image executing from AppData/Temp/Downloads/Public/ProgramData.", REVIEW),
    _r("PROC-007", "Process image signature invalid", "medium", "Defense Evasion", "T1036.001,T1553.002",
       "Authenticode status is not Valid (unsigned outside Windows, hash mismatch or untrusted).", REVIEW),
    _r("PROC-008", "Known attacker / dual-use tool running", "high", "Execution", "T1588.002",
       "Process name matches a well-known offensive or dual-use tool.", REVIEW),
    _r("PROC-009", "Multiple instances of a single-instance system process", "high", "Defense Evasion", "T1036.005",
       "lsass/services/wininit must run exactly once.", REVIEW),
    # network
    _r("NET-001", "LOLBin / script host with an external connection", "high", "Command and Control", "T1071,T1218",
       "A system utility that rarely talks to the internet has an established external connection.", REVIEW),
    _r("NET-002", "Process from user-writable path with an external connection", "high", "Command and Control", "T1071",
       "Externally connected process whose image lives in a user-writable directory.", REVIEW),
    _r("NET-003", "Connection on a port commonly used by C2/tunnels", "medium", "Command and Control", "T1571",
       "Remote or listening port is on the suspicious-port list (e.g. 4444, 50050, 9050).", REVIEW),
    _r("NET-004", "Unsigned or user-writable process listening on all interfaces", "low", "Command and Control", "T1571",
       "A non-system listener bound to 0.0.0.0/::.", REVIEW),
    _r("NET-005", "DNS cache entry for tunnelling / dynamic DNS / paste site", "medium", "Command and Control",
       "T1071.004,T1568,T1102", "Recently resolved domain belongs to a service frequently abused for C2 or exfiltration.", REVIEW),
    _r("NET-006", "netsh port proxy configured", "high", "Command and Control", "T1090",
       "Traffic forwarding through this host (pivoting).", "Review and remove unknown portproxy rules."),
    _r("NET-007", "System proxy configured", "low", "Command and Control", "T1090",
       "WinINet/WinHTTP proxy is set - verify it is the corporate proxy.", ""),
    # services & drivers
    _r("SVC-001", "Service binary in a user-writable location", "high", "Persistence", "T1543.003",
       "Service image path points to AppData/Temp/Public/ProgramData.", REVIEW),
    _r("SVC-002", "Unsigned service binary", "medium", "Persistence", "T1543.003",
       "Service executable/ServiceDll has no valid Authenticode signature.", REVIEW),
    _r("SVC-003", "ServiceDll outside the Windows system directories", "high", "Persistence", "T1543.003,T1574",
       "svchost-hosted service loads a DLL from a non-system path.", REVIEW),
    _r("SVC-004", "Service present in registry but hidden from the SCM", "medium", "Defense Evasion", "T1564,T1543.003",
       "Service key with an ImagePath that the Service Control Manager does not report (possible SDDL hiding).", REVIEW),
    _r("SVC-005", "Unquoted service path containing spaces", "low", "Privilege Escalation", "T1574.009",
       "Unquoted image path with spaces can be hijacked by planting an earlier path component.", "Quote the ImagePath."),
    _r("SVC-006", "Service launches a script interpreter", "high", "Persistence", "T1543.003,T1059",
       "Service command line runs cmd/powershell/mshta/rundll32 etc.", REVIEW),
    _r("DRV-001", "Kernel driver without a valid signature", "high", "Defense Evasion", "T1014,T1553",
       "Loaded driver's signature status is not Valid.", REVIEW),
    _r("DRV-002", "Known vulnerable driver present (BYOVD)", "high", "Privilege Escalation", "T1068,T1562.001",
       "Driver name matches a driver commonly abused to kill EDR or gain kernel access.", REVIEW),
    _r("DRV-003", "Kernel driver loaded from a user-writable location", "critical", "Defense Evasion", "T1014,T1068",
       "Driver image is outside System32\\drivers in a user-writable path.", "Isolate the host."),
    # persistence
    _r("TASK-001", "Scheduled task runs from a user-writable path or suspicious command", "high", "Persistence",
       "T1053.005", "Task action executes a binary/script from a user-writable directory or a suspicious command line.", REVIEW),
    _r("TASK-002", "Hidden scheduled task", "medium", "Persistence", "T1053.005,T1564",
       "Task has Settings/Hidden = true.", REVIEW),
    _r("TASK-003", "Task XML on disk but missing from the live Task Scheduler", "high", "Defense Evasion",
       "T1053.005,T1564", "Task definition exists in System32\\Tasks but is not enumerated live (e.g. SD removed - 'Tarrask').",
       REVIEW),
    _r("TASK-004", "Task runs a script interpreter as SYSTEM", "medium", "Persistence", "T1053.005,T1059",
       "SYSTEM task whose action is cmd/powershell/wscript/mshta/rundll32.", REVIEW),
    _r("WMI-001", "WMI command-line / script event consumer", "critical", "Persistence", "T1546.003",
       "Permanent WMI event subscription that executes commands or scripts.", "Remove the filter, consumer and binding."),
    _r("WMI-002", "WMI event subscription present", "medium", "Persistence", "T1546.003",
       "A permanent WMI filter/consumer/binding outside the built-in set.", REVIEW),
    _r("RUN-001", "Run key / startup entry points to user-writable path or suspicious command", "high", "Persistence",
       "T1547.001", "Autostart entry executes from a user-writable location or contains a suspicious command.", REVIEW),
    _r("RUN-002", "Image File Execution Options debugger / SilentProcessExit monitor", "high", "Persistence",
       "T1546.012", "IFEO Debugger or SilentProcessExit MonitorProcess configured.", REVIEW),
    _r("RUN-003", "AppInit_DLLs / AppCertDlls configured", "high", "Persistence", "T1546.010,T1546.009",
       "DLLs injected into every process that loads user32 / calls CreateProcess.", REVIEW),
    _r("RUN-004", "Winlogon Shell / Userinit modified", "high", "Persistence", "T1547.004",
       "Winlogon starts something other than the default shell/userinit.", REVIEW),
    _r("RUN-005", "Non-default LSA authentication/security/notification package", "high", "Credential Access",
       "T1547.002,T1547.005,T1556.002", "LSA loads an unknown package (password filter / SSP).", REVIEW),
    _r("RUN-006", "Session Manager BootExecute modified", "high", "Persistence", "T1547.001",
       "BootExecute differs from 'autocheck autochk *'.", REVIEW),
    _r("RUN-007", "Command Processor AutoRun / logon script / CLR profiler", "high", "Persistence",
       "T1546,T1037.001,T1574.012", "Code executed whenever cmd.exe starts, at logon or in every .NET process.", REVIEW),
    _r("RUN-008", "Item in a Startup folder", "medium", "Persistence", "T1547.001",
       "File placed in a Startup folder (higher severity for scripts/executables).", REVIEW),
    _r("RUN-009", "Executable file association hijacked", "high", "Persistence", "T1546.001",
       "HKLM\\Software\\Classes\\exefile\\shell\\open\\command is not the default.", REVIEW),
    _r("RUN-010", "Non-default netsh helper DLL", "medium", "Persistence", "T1546.007",
       "netsh loads an unknown helper DLL.", REVIEW),
    # accounts
    _r("ACC-001", "Recently created or changed local account", "medium", "Persistence", "T1136.001,T1098",
       "Local account password set within 30 days before collection.", REVIEW),
    _r("ACC-002", "Built-in account enabled", "medium", "Persistence", "T1078.001",
       "Guest/DefaultAccount/WDAGUtilityAccount is enabled.", "Disable the account."),
    _r("ACC-003", "Non-default member of local Administrators", "medium", "Privilege Escalation", "T1098,T1078.003",
       "Administrators contains an account that is not on the default list - confirm it is expected.", REVIEW),
    _r("ACC-004", "Local account does not require a password", "low", "Credential Access", "T1078.003",
       "PasswordRequired = False.", "Enforce a password."),
    # defense
    _r("DEF-001", "Defender real-time protection disabled", "high", "Defense Evasion", "T1562.001",
       "Microsoft Defender real-time protection or antivirus is off.", "Re-enable and find out who disabled it."),
    _r("DEF-002", "Defender tamper protection off", "medium", "Defense Evasion", "T1562.001",
       "Tamper protection is not enabled.", ""),
    _r("DEF-003", "Broad or dangerous Defender exclusion", "high", "Defense Evasion", "T1562.001",
       "Exclusion covers a drive root, user/temp directories, script hosts or executable extensions.", REVIEW),
    _r("DEF-004", "Defender exclusion present", "medium", "Defense Evasion", "T1562.001",
       "Defender exclusion - confirm it is documented.", REVIEW),
    _r("DEF-005", "Defender detection history", "high", "Execution", "T1204",
       "Defender detected malware on this host.", "Review remediation status and the detected files."),
    _r("DEF-006", "Firewall profile disabled", "medium", "Defense Evasion", "T1562.004",
       "A Windows Firewall profile is turned off.", ""),
    _r("DEF-007", "hosts file contains custom entries", "medium", "Defense Evasion", "T1565.001,T1562",
       "Non-default hosts entries (high when security/update domains are redirected).", REVIEW),
    _r("DEF-008", "Defender signatures outdated", "low", "Defense Evasion", "T1562.001",
       "Signatures older than 7 days at collection time.", ""),
    _r("SW-001", "Remote access software present", "medium", "Command and Control", "T1219",
       "Commercial remote-access/RMM tool installed or running - common attacker persistence.", REVIEW),
    # user activity
    _r("BRW-001", "Risky file type downloaded by a browser", "medium", "Initial Access", "T1105,T1204.002",
       "Executable/script/archive/disk-image downloaded.", REVIEW),
    _r("BRW-002", "Download from IP address or file-sharing site", "high", "Initial Access", "T1105,T1566.002",
       "File downloaded from an IP literal or a paste/file-drop service.", REVIEW),
    _r("BRW-003", "Visit to tunnelling / paste / file-sharing service", "low", "Exfiltration", "T1567,T1102",
       "Browser history contains services commonly used for staging or exfiltration.", REVIEW),
    _r("RB-001", "Executable, script or archive deleted to the Recycle Bin", "low", "Defense Evasion", "T1070.004",
       "File deletion of interest (Recycle Bin $I record).", ""),
    # events
    _r("EVT-001", "Event log cleared", "high", "Defense Evasion", "T1070.001",
       "Security 1102 / System 104 - audit trail removed.", "Determine who cleared it and when."),
    _r("EVT-002", "Local user account created", "medium", "Persistence", "T1136.001", "Security 4720.", REVIEW),
    _r("EVT-003", "Member added to a privileged group", "high", "Privilege Escalation", "T1098",
       "Security 4728/4732/4756 adding a member to Administrators/Domain Admins/etc.", REVIEW),
    _r("EVT-004", "Password brute force", "high", "Credential Access", "T1110",
       "Many failed logons (4625) from one source within a short window.", "Block the source; check for success."),
    _r("EVT-005", "Successful logon after brute force", "critical", "Credential Access", "T1110,T1078",
       "4624 from a source that previously produced a burst of 4625 failures.", "Reset the account; isolate the host."),
    _r("EVT-006", "Remote logon from an external IP address", "medium", "Lateral Movement", "T1021.001,T1133",
       "Network/RDP logon whose source address is public.", REVIEW),
    _r("EVT-007", "Service installed", "medium", "Persistence", "T1543.003,T1569.002",
       "System 7045 / Security 4697. High when the image is suspicious (see CMD/path rules).", REVIEW),
    _r("EVT-008", "Scheduled task created", "medium", "Persistence", "T1053.005",
       "Security 4698 / TaskScheduler 106.", REVIEW),
    _r("EVT-009", "Defender detected malware", "high", "Execution", "T1204", "Defender 1116/1117.", REVIEW),
    _r("EVT-010", "Defender protection disabled or reconfigured", "high", "Defense Evasion", "T1562.001",
       "Defender 5001/5010/5012/5013 or 5007 changing exclusions.", REVIEW),
    _r("EVT-011", "WMI permanent event consumer registered", "high", "Persistence", "T1546.003",
       "WMI-Activity 5861.", REVIEW),
    _r("EVT-012", "BITS job downloading from an external URL", "medium", "Defense Evasion", "T1197",
       "BITS-Client 59 with a non-Microsoft URL.", REVIEW),
    _r("EVT-013", "RDP authentication accepted", "low", "Lateral Movement", "T1021.001",
       "RemoteConnectionManager 1149 (network level authentication succeeded).", ""),
    # EZ Tools ingest
    _r("EZ-001", "Known attacker tool executed (execution artifact)", "high", "Execution", "T1588.002,T1204",
       "Prefetch/Amcache/ShimCache records execution of a known offensive tool.", REVIEW),
    _r("EZ-002", "Executable from a user-writable path ran (execution artifact)", "medium", "Execution", "T1204.002",
       "Prefetch/Amcache/ShimCache shows execution from AppData/Temp/Downloads/Public.", REVIEW),
)

ATTACK_NAMES: dict[str, str] = {
    "T1003": "OS Credential Dumping", "T1003.001": "LSASS Memory", "T1003.002": "Security Account Manager",
    "T1003.003": "NTDS", "T1003.004": "LSA Secrets", "T1014": "Rootkit", "T1021": "Remote Services",
    "T1021.001": "Remote Desktop Protocol", "T1021.002": "SMB/Windows Admin Shares", "T1027": "Obfuscated Files or Information",
    "T1036": "Masquerading", "T1036.001": "Invalid Code Signature", "T1036.005": "Match Legitimate Name or Location",
    "T1037.001": "Logon Script (Windows)", "T1047": "Windows Management Instrumentation", "T1053.005": "Scheduled Task",
    "T1055": "Process Injection", "T1059": "Command and Scripting Interpreter", "T1059.001": "PowerShell",
    "T1068": "Exploitation for Privilege Escalation", "T1069.002": "Domain Groups", "T1070.001": "Clear Windows Event Logs",
    "T1070.004": "File Deletion", "T1071": "Application Layer Protocol", "T1071.004": "DNS", "T1078": "Valid Accounts",
    "T1078.001": "Default Accounts", "T1078.003": "Local Accounts", "T1087.002": "Domain Account", "T1090": "Proxy",
    "T1098": "Account Manipulation", "T1102": "Web Service", "T1105": "Ingress Tool Transfer", "T1110": "Brute Force",
    "T1133": "External Remote Services", "T1136.001": "Local Account", "T1140": "Deobfuscate/Decode Files or Information",
    "T1190": "Exploit Public-Facing Application", "T1197": "BITS Jobs", "T1204": "User Execution",
    "T1204.002": "Malicious File", "T1218": "System Binary Proxy Execution", "T1218.005": "Mshta", "T1218.010": "Regsvr32",
    "T1218.011": "Rundll32", "T1219": "Remote Access Software", "T1482": "Domain Trust Discovery", "T1489": "Service Stop",
    "T1490": "Inhibit System Recovery", "T1505.003": "Web Shell", "T1543.003": "Windows Service",
    "T1546": "Event Triggered Execution", "T1546.001": "Change Default File Association",
    "T1546.003": "WMI Event Subscription", "T1546.007": "Netsh Helper DLL", "T1546.009": "AppCert DLLs",
    "T1546.010": "AppInit DLLs", "T1546.012": "Image File Execution Options Injection",
    "T1547.001": "Registry Run Keys / Startup Folder", "T1547.002": "Authentication Package",
    "T1547.004": "Winlogon Helper DLL", "T1547.005": "Security Support Provider", "T1552.001": "Credentials In Files",
    "T1553": "Subvert Trust Controls", "T1553.002": "Code Signing", "T1555": "Credentials from Password Stores",
    "T1556.002": "Password Filter DLL", "T1560.001": "Archive via Utility", "T1562": "Impair Defenses",
    "T1562.001": "Disable or Modify Tools", "T1562.004": "Disable or Modify System Firewall", "T1564": "Hide Artifacts",
    "T1564.003": "Hidden Window", "T1565.001": "Stored Data Manipulation", "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link", "T1567": "Exfiltration Over Web Service", "T1568": "Dynamic Resolution",
    "T1569.002": "Service Execution", "T1571": "Non-Standard Port", "T1574": "Hijack Execution Flow",
    "T1574.009": "Path Interception by Unquoted Path", "T1574.012": "COR_PROFILER", "T1588.002": "Tool",
}


def _load_json(name: str) -> dict:
    return json.loads(resources.files("wta.data").joinpath(name).read_text(encoding="utf-8"))


@dataclass
class CmdRule:
    rule: Rule
    regex: re.Pattern[str]


@dataclass
class RuleSet:
    rules: dict[str, Rule]
    cmd_rules: list[CmdRule]
    lists: dict
    allow: list[tuple[str, re.Pattern[str]]] = field(default_factory=list)
    _writable: list[re.Pattern[str]] = field(default_factory=list, repr=False)

    @classmethod
    def load(cls, extra_allowlist: Path | None = None) -> RuleSet:
        rules = {r.id: r for r in STATIC_RULES}
        cmd_rules = []
        for item in _load_json("cmdline.json")["rules"]:
            r = Rule(item["id"], item["title"], Severity.parse(item["severity"]), "Execution",
                     tuple(item.get("attack", [])), item.get("description", ""), REVIEW)
            if r.id in rules:
                raise ValueError(f"duplicate rule id {r.id}")
            rules[r.id] = r
            cmd_rules.append(CmdRule(r, re.compile(item["pattern"], re.IGNORECASE)))
        lists = _load_json("lists.json")
        allow_entries = list(_load_json("allowlist.json")["entries"])
        if extra_allowlist:
            allow_entries += json.loads(extra_allowlist.read_text(encoding="utf-8")).get("entries", [])
        allow = [(e["rule"], re.compile(e.get("match", ""), re.IGNORECASE)) for e in allow_entries if not e.get("disabled")]
        rs = cls(rules, cmd_rules, lists, allow)
        rs._writable = [re.compile(p, re.IGNORECASE) for p in lists["user_writable_path_patterns"]]
        return rs

    # ---------------------------------------------------------------- findings

    def finding(self, rule_id: str, evidence: str, source: str = "", time=None, severity: Severity | None = None,
                extra: str = "") -> Finding:
        r = self.rules[rule_id]
        desc = r.description + (f" {extra}" if extra else "")
        return Finding(rule_id=r.id, title=r.title, severity=severity or r.severity, category=r.category,
                       description=desc, evidence=shorten(evidence, 1200), source=source, attack=r.attack,
                       recommendation=r.recommendation, time=time)

    def is_allowed(self, f: Finding) -> bool:
        for pattern, rx in self.allow:
            if fnmatch.fnmatchcase(f.rule_id, pattern) and rx.search(f.evidence or ""):
                return True
        return False

    # ---------------------------------------------------------------- classifiers

    def is_user_writable(self, path: str) -> bool:
        if not path:
            return False
        raw = path.strip().strip('"').replace("/", "\\").lower()
        if raw.startswith("\\\\") and not raw.startswith(("\\\\?\\", "\\\\.\\")):
            return True  # UNC path: executing from a share
        p = norm_win_path(path)
        if not p.startswith("\\"):
            p = "\\" + p
        return any(rx.search(p) for rx in self._writable)

    def match_cmdline(self, text: str) -> list[tuple[CmdRule, str]]:
        """Returns (rule, matched text) pairs; also scans the decoded body of -EncodedCommand payloads."""
        if not text:
            return []
        hits: list[tuple[CmdRule, str]] = []
        candidates = [text]
        for m in re.finditer(r"(?:^|\s)-e[a-z]*\s+([A-Za-z0-9+/=]{20,})", text, re.IGNORECASE):
            decoded = decode_powershell_b64(m.group(1))
            if decoded:
                candidates.append(decoded)
        seen = set()
        for cand in candidates:
            for cr in self.cmd_rules:
                if cr.rule.id in seen:
                    continue
                m = cr.regex.search(cand)
                if m:
                    seen.add(cr.rule.id)
                    hits.append((cr, m.group(0)))
        return hits

    def name_in(self, name_or_path: str, list_key: str) -> str | None:
        """Substring match of a basename against a list (e.g. attacker_tools). Returns the matched entry."""
        base = win_basename(name_or_path)
        stem = base.rsplit(".", 1)[0] if "." in base else base
        for entry in self.lists[list_key]:
            e = entry.lower()
            if e and (e == base or e == stem or (len(e) >= 5 and e in base)):
                return entry
        return None

    def typosquat_of(self, name: str) -> str | None:
        n = (name or "").lower()
        if not n.endswith(".exe") or n in self.lists["typosquat_exceptions"]:
            return None
        stem = n[:-4]
        for sysname in self.lists["system_processes"]:
            s = sysname[:-4]
            if len(s) >= 5 and stem != s and levenshtein(stem, s, 2) <= 1:
                return sysname
        return None

    def decorated_cmd(self, text: str) -> str:
        """Command line plus the decoded -EncodedCommand body (for evidence display)."""
        m = re.search(r"(?:^|\s)-e[a-z]*\s+([A-Za-z0-9+/=]{20,})", text or "", re.IGNORECASE)
        if m:
            decoded = decode_powershell_b64(m.group(1))
            if decoded:
                return f"{text}  [decoded: {shorten(decoded, 600)}]"
        return text
