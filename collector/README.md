# WinTriage

**Single-command live-response triage collector for suspected-compromised Windows hosts. PowerShell 5.1 + EXE.**

Run it as administrator from a USB stick. It collects **60 forensic artifacts** in order of volatility: live system
state, registry hives, event logs, `$MFT`/`$UsnJrnl:$J`/`$LogFile`, execution, persistence and user-activity evidence.
Every file is hashed and the original MACB timestamps are recorded. The result is one evidence ZIP with a manifest,
a JSON-lines action log and an HTML report.

Think *mini KAPE / CyLR*, written from scratch, with no dependencies on the target.

> ⚠️ **Authorized use only.** WinTriage is meant for incident responders and forensic examiners working on systems
> they are authorized to examine. It collects sensitive data, including registry hives that contain password hashes.
> Handle the output as evidence.

![screenshot: console run](docs/img/console.png) <!-- placeholder -->
![screenshot: report.html](docs/img/report.png) <!-- placeholder -->

## Why

During an incident you need the important artifacts *now*, *consistently*, and in a form you can defend later:
- **No installs on the evidence host.** Windows PowerShell 5.1 and built-in binaries only.
- **Locked files are handled:** native export (`reg save`, `wevtutil epl`), then Volume Shadow Copy (always deleted afterwards), then a raw NTFS reader for `$MFT`, `$J`, `$LogFile` and anything still locked.
- **Chain of custody:** SHA256 + MD5 per file, MACB timestamps in UTC, the method used per file, a JSON log of every action, ZIP hash.
- **Robust:** every collector runs isolated with a timeout. One failure never stops the run.
- **Data-driven:** adding an artifact means adding one JSON entry to `config/artifacts.json`.

## Quick start

```powershell
# elevated 64-bit Windows PowerShell 5.1, evidence drive E:
Set-ExecutionPolicy -Scope Process Bypass -Force
E:\wintriage\collector\WinTriage.ps1 -OutputPath E:\Evidence -CaseId IR-2026-001 -Examiner "J. Doe"            # Quick (< 5 min target)
E:\wintriage\collector\WinTriage.ps1 -OutputPath E:\Evidence -CaseId IR-2026-001 -Profile Full                  # everything
E:\wintriage\collector\WinTriage.ps1 -DryRun -Profile Full                                                      # preview, writes nothing
E:\wintriage\collector\WinTriage.ps1 -ListArtifacts                                                             # no admin needed
```
EXE: `E:\WinTriage.exe -OutputPath E:\Evidence -CaseId IR-2026-001` (same parameters).

| Parameter | Meaning |
|---|---|
| `-OutputPath` | where the case folder + ZIP go. **Refused if on the system drive** unless `-Force` |
| `-CaseId`, `-Examiner` | recorded in names, `host_info.json`, log |
| `-Profile Quick\|Full` | Quick = volatile + hives + core event logs + execution + PSReadLine. Full = all |
| `-Include / -Exclude <ids>` | pick artifacts by id (wildcards), see `-ListArtifacts` |
| `-DryRun` | show what would be collected and the sizes, copy nothing |
| `-IncludeSensitive` | also collect browser Login Data/Cookies, DPAPI master keys, credential vaults (off by default, warns) |
| `-MaxFileSizeMB` | global per-file cap (per-artifact caps live in the config) |
| `-NoZip`, `-NoReport` | skip ZIP / report.html |
| `-NoVss`, `-NoRawNtfs` | disable a fallback stage |
| `-RawHives` | also keep the on-disk hive next to the `reg save` copy (preserves deleted cells/slack) |
| `-MemDumpTool <exe>` / `-MemDumpArguments` | run *your* memory tool (e.g. WinPmem) **first**. Never bundled |

Exit codes: `0` finished (check the summary/manifest for per-item failures), `1` fatal/argument error, `2` not elevated, `3` output on the evidence volume refused.

## Analysis

WinTriage only collects. To analyze the ZIP (detections, ATT&CK mapping, timeline, one HTML report) use the analyzer in this repo, **[analyzer/](../analyzer)**: `wta analyze <case>.zip`.

## Requirements

**On the suspect host: nothing to install.** Windows 10/11 or Server 2016-2022 x64, PowerShell 5.1, .NET 4.6.2+, admin rights, and an external NTFS/exFAT output drive.

The full list of tools for building, testing and analysis is in **[docs/REQUIREMENTS.md](docs/REQUIREMENTS.md)**. All are open source and under 10 MB each: ps2exe, Pester, PSScriptAnalyzer, Eric Zimmerman's CLI tools, sqlite3, WinPmem. Sysinternals and other closed-source tools are deliberately not required.

## Output

```
E:\Evidence\
├── WS01_IR-2026-001_20261203T101500Z\
│   ├── manifest.csv               # source, dest, size, SHA256, MD5, MACB (UTC), method, status, error
│   ├── collection_log.jsonl       # one JSON object per action (start/end/duration/error)
│   ├── host_info.json             # hostname, domain, OS build, uptime, TZ, IPs/MACs, users, examiner, case id
│   ├── report.html                # self-contained summary: host, counts, failures, every item + hash
│   ├── Memory\                    # only with -MemDumpTool
│   ├── Volatile\                  # processes.csv, services.csv, autoruns_*.csv, network\, sessions\, defender\, ...
│   ├── Disk\C\
│   │   ├── $MFT  $LogFile  $Extend\$UsnJrnl_$J
│   │   ├── Windows\System32\config\SAM SYSTEM SOFTWARE SECURITY DEFAULT (+ .LOG1/.LOG2)
│   │   ├── Windows\System32\winevt\Logs\*.evtx
│   │   ├── Windows\Prefetch\*.pf   Windows\appcompat\Programs\Amcache.hve
│   │   └── Windows\System32\Tasks\...   wbem\Repository\...   sru\SRUDB.dat
│   └── Users\<user>\
│       ├── NTUSER.DAT  AppData\Local\Microsoft\Windows\UsrClass.dat
│       ├── AppData\Roaming\Microsoft\Windows\Recent\...  (LNK, Jump Lists)
│       └── AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
├── WS01_IR-2026-001_20261203T101500Z.zip
└── WS01_IR-2026-001_20261203T101500Z.zip.sha256
```

## Artifacts

| Category | Artifacts (ids) |
|---|---|
| Volatile (first) | processes + hash/signer, TCP/UDP + PID, DNS cache, ARP, routes/ipconfig/portproxy, sessions/SMB/mapped drives, services (+ registry-only), drivers, scheduled tasks, WMI subscriptions, autoruns, firewall/proxy, hosts, local accounts/admins, software/hotfixes, Defender status/exclusions/detections |
| Registry | SAM, SYSTEM, SOFTWARE, SECURITY, DEFAULT, NTUSER.DAT + UsrClass.dat (every profile), Amcache.hve, all with transaction logs |
| Event logs | Security/System/Application, PowerShell, Sysmon, TaskScheduler, WMI-Activity, RDP/TerminalServices, Defender, BITS, WinRM/SMB/Firewall, all remaining (Full) |
| File system (raw NTFS) | `$MFT`, `$UsnJrnl:$J` (sparse-aware), `$LogFile`, Recycle Bin `$I` |
| Execution | Prefetch, SRUM, PCA (Win11), RecentFileCache.bcf, Jump Lists, LNK |
| Persistence | Task XML files, WMI repository |
| User activity | PSReadLine history, browser history/downloads (Chrome/Edge/Brave/Firefox), Timeline, RDP cache, 🔒 credential stores |
| Logs (Full) | setupapi, WER, Defender MPLog, 🔒/⏸ quarantine, firewall log, IIS/HTTPERR |

Full table with paths, method, forensic value and **MITRE ATT&CK** mapping: **[docs/ARTIFACTS.md](docs/ARTIFACTS.md)**.

## How it works

```
WinTriage.ps1 ── loads modules/*.psm1 + config/artifacts.json, compiles src/NtfsReader.cs (Add-Type)
   │
   ├─ preflight: admin? 64-bit? output not on evidence volume? selection (profile/include/exclude/sensitive)
   ├─ [optional] memory tool  →  host_info.json
   └─ for each artifact (sorted by volatility)  ─► isolated runspace + timeout
          live      → CIM / registry / System32 tools → CSV/JSON/TXT
          hive      → reg save ─┐
          evtx      → wevtutil ─┤ on failure
          file      → copy ─────┴─► VSS (lazy, auto-deleted) ─► raw NTFS (boot sector → $MFT → data runs)
          ntfs_raw  → raw NTFS
      main thread: SHA256+MD5 → manifest.csv, collection_log.jsonl
   finally: delete shadow copies, close volume handles → report.html → ZIP → .sha256
```

## Forensic soundness: what it does and does not change

- Writes only to `-OutputPath`. Compiler temp files are redirected there too.
- Registry is read-only. `Win32_Product` is never queried. Hives of logged-off users are copied, never loaded.
- Source files are opened share-all with last-access updates suppressed (best effort). Original MACB timestamps go to the manifest.
- **Unavoidable footprint** of any live response, recorded in the log: VSS creation (fallback only; `-NoVss`), Prefetch/event-log entries for powershell.exe, reg.exe and wevtutil.exe.
- Raw reads of `$J`/`$LogFile` on a live volume are a point-in-time read of a changing file. The `$J` leading sparse range is omitted (USN offsets are absolute, so parsers are unaffected; `first_data_offset` is in the manifest note).

## Build the EXE

```powershell
Install-Module ps2exe -Scope CurrentUser
.\build\Build-Exe.ps1            # → build\out\WinTriage.exe (+ .sha256) and WinTriage.bundled.ps1
```
ps2exe-wrapped executables are **frequently flagged by antivirus/EDR**, because malware uses the same wrapper.
Code-sign the EXE or allow-list its hash. Where policy allows, use the `.ps1`.

## Development

```
WinTriage.ps1               entry point / orchestration
modules/Common.psm1         config, selection, profiles, path expansion, manifest/log, hashing, runspace isolation
modules/Volatile.psm1       15 live collectors + memory hook + host info
modules/Registry.psm1       reg save + hive fallback          modules/EventLogs.psm1   wevtutil + fallback
modules/Files.psm1          generic file chain (copy→VSS→raw)  modules/Vss.psm1         shadow lifecycle
modules/NtfsRaw.psm1        Add-Type + raw artifacts           modules/Report.psm1      console + report.html
src/NtfsReader.cs           Win32 copy, privileges, raw NTFS reader (C# 5 for PS 5.1)
config/artifacts.json       artifact definitions               build/Build-Exe.ps1      bundler + ps2exe
tests/                      Pester 5 (mocks; runs on Linux pwsh)   docs/                ARTIFACTS, TESTING, REQUIREMENTS, SECURITY_REVIEW
```
Execution/persistence/user-activity artifacts are pure JSON entries handled by `Files.psm1`, so they need no separate modules.

```powershell
pwsh ./tests/Invoke-Tests.ps1     # PSScriptAnalyzer + Pester
```
VM validation plan: **[docs/TESTING.md](docs/TESTING.md)**. Security checklist: **[docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)**.

## Limitations (v1)

- Collection only, no parsing (use EZ Tools, see TESTING §4.2). Windows only, single host, no remote deployment.
- Raw NTFS reader: NTFS only, system drive for `$MFT`/`$J`/`$LogFile`. NTFS-compressed files are not raw-readable (the VSS copy usually succeeds).
- Live autoruns cover HKLM and the **loaded** user hives. Logged-off users' Run keys are in their collected NTUSER.DAT.
- If the console window is closed mid-run, the VSS `finally` cannot run. The shadow ID and the cleanup command are in the log.
- The ZIP is not encrypted.

## License & credits

MIT © 2026 Parviz Yahyayev. ATT&CK® technique IDs © The MITRE Corporation.
Design references (ideas only, no code copied) are listed with license notes in [docs/REFERENCES.md](docs/REFERENCES.md).
