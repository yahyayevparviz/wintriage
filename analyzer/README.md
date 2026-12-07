# WinTriage Analyzer

**Offline analyzer for [WinTriage](../collector) evidence packages. It turns a collected Windows triage ZIP into one self-contained HTML report** with prioritised findings, MITRE ATT&CK mapping, a merged timeline and evidence-integrity verification.

```
WinTriage.exe  ──►  WS01_IR-2026-001_<UTC>.zip (+ .sha256)  ──►  wta analyze  ──►  report.html  (+ findings.json / .csv)
 (suspect host)          evidence package                     (analyst machine)     one file, opens in any browser
```

> Automated triage: every finding is a lead for an analyst, not a verdict. No findings does not mean no compromise.
> For authorized incident-response use.

![screenshot: report header and verdict](docs/img/report-top.png) <!-- placeholder -->
![screenshot: findings table](docs/img/report-findings.png) <!-- placeholder -->

**Try it in 10 seconds**, no Windows needed: `wta demo ./demo` builds a fictitious compromised host and analyzes it.
The committed output is in [`docs/sample/demo_report.html`](docs/sample/demo_report.html).

## What it does

| Area | Input from WinTriage | Examples of what is detected |
|---|---|---|
| **Evidence integrity** | `manifest.csv`, ZIP + `.sha256` | every file re-hashed against the manifest, tampering, missing files, failed collections |
| **Processes** | `Volatile\processes.csv` | system-process masquerading (path, parent, single instance), typosquats (`scvhost.exe`), Office → shell, web server → shell (web shell), unsigned binaries in user-writable paths, attacker tools |
| **Command lines** (everywhere) | processes, services, tasks, Run keys, PSReadLine, 4688/Sysmon 1/4104 | 26 rules: encoded PowerShell (decoded and re-scanned), download cradles, certutil/bitsadmin/mshta/regsvr32/rundll32 proxy execution, LSASS dumping, hive/NTDS theft, shadow-copy deletion, log clearing, Defender tampering, AMSI bypass, account creation, portproxy, AD recon, rclone/7z staging |
| **Network** | TCP/UDP, DNS cache, portproxy, proxy settings | LOLBins or user-writable binaries with external connections, C2 ports, ngrok/dynamic-DNS/paste domains, port forwarding |
| **Services & drivers** | services (+ registry-only), drivers | services in user paths, unsigned binaries, rogue ServiceDll, services hidden from the SCM, interpreters as services, unquoted paths, unsigned / vulnerable (BYOVD) drivers |
| **Persistence** | live tasks + **task XML on disk**, WMI, autoruns, Startup | tasks in user paths, hidden tasks, **task XML missing from the live scheduler** (SD-deleted tasks), WMI command/script consumers, Run keys, IFEO debuggers, Winlogon, LSA packages, AppInit/AppCert, BootExecute, cmd AutoRun, exefile hijack, netsh helpers |
| **Accounts** | local users/groups, sessions | new accounts, enabled Guest, unexpected Administrators members |
| **Defenses** | Defender status/preferences/exclusions/detections, firewall, hosts | real-time protection off, tamper protection off, broad exclusions, detections, firewall off, hosts redirecting security/update domains, remote-access tools (AnyDesk, ScreenConnect, ...) |
| **Event logs** | `.evtx` (python-evtx) **or** EvtxECmd CSV | log clearing (1102/104), brute force (4625 bursts) **and success after it**, external RDP/network logons, service installs (7045/4697), task creation (4698/106), privileged group changes, 4104 script blocks, Defender 1116/5001/5007, WMI 5861, BITS 59 |
| **User activity** | PSReadLine, Chrome/Edge/Brave/Firefox, Recycle Bin `$I` | malicious history lines, downloads from IPs/file-drop sites, risky file types, paste/tunnel site visits, deleted executables/archives |
| **Execution artifacts** (optional) | PECmd / AmcacheParser / AppCompatCacheParser CSV | known attacker tools and executables from user-writable paths |

Every finding has a **severity, rule ID, evidence, source file, timestamp and ATT&CK technique(s)**. Full catalog: [docs/RULES.md](docs/RULES.md).

## The report

One `.html` file: no external resources, no network access, works offline and attaches cleanly to a ticket.
- **Verdict banner** and severity counters, evidence-integrity status
- **Key findings** (high/critical) at the top
- **ATT&CK techniques observed** with links to attack.mitre.org
- **Findings table** with severity checkboxes and a live text filter
- **Timeline**: process starts, logons, service installs, task registrations, downloads, deletions, detections, newest first
- **Detail tables**: processes, external connections, services, tasks, autoruns, WMI, admins, Defender exclusions/detections, downloads, PowerShell history, failed/remote logons, RDP sessions, and more
- **Analyzer coverage**: what ran, what was skipped and why

Plus `--json` (everything, machine-readable) and `--csv` (findings, safe to open in Excel) for SIEM/ticket import.

## Install

Requirements: **Python 3.11+ only.** The core has no third-party dependencies.

```bash
pip install .                 # provides the `wta` command
pip install ".[evtx]"         # optional: parse .evtx directly (python-evtx, Apache-2.0, pure Python, small)
```

| Optional tool | Why | License | Size |
|---|---|---|---|
| `python-evtx` | read the collected `.evtx` files directly | Apache-2.0 | small pure-Python package |
| Eric Zimmerman's **EvtxECmd** | much faster event-log input (CSV) | MIT | a few MB (prefer the .NET 4 build) |
| **PECmd**, **AmcacheParser**, **AppCompatCacheParser** | Prefetch/Amcache/ShimCache execution evidence | MIT | a few MB each |

Everything optional is open source and under 10 MB. Sysinternals and other closed-source tools are not used.

## Usage

```bash
wta analyze WS01_IR-2026-001_20261203T101500Z.zip                      # verifies .zip.sha256 if present
wta analyze ./WS01_IR-2026-001_20261203T101500Z -o ws01.html --json ws01.json --csv ws01.csv
wta analyze case.zip --ez-dir ./ez_out                                 # EvtxECmd / PECmd / Amcache / ShimCache CSVs
wta analyze case.zip --fail-on high                                    # exit code 3 if a high/critical finding exists (automation)
wta analyze case.zip --allowlist ours.json                             # suppress known-good items
wta rules --format md                                                  # list all rules
wta demo ./demo                                                        # synthetic compromised host + report
```

EZ Tools input (on the analyst machine, see [collector/docs/TESTING.md](../collector/docs/TESTING.md) §4.2):
```cmd
EvtxECmd.exe -d "<case>\Disk\C\Windows\System32\winevt\Logs" --csv ez_out
PECmd.exe -d "<case>\Disk\C\Windows\Prefetch" --csv ez_out
AmcacheParser.exe -f "<case>\Disk\C\Windows\appcompat\Programs\Amcache.hve" --csv ez_out
AppCompatCacheParser.exe -f "<case>\Disk\C\Windows\System32\config\SYSTEM" --csv ez_out
```

Allowlist format (rule IDs accept wildcards, `match` is a case-insensitive regex on the evidence):
```json
{"entries": [{"rule": "SW-001", "match": "teamviewer", "reason": "approved support tool"},
             {"rule": "RUN-*",  "match": "C:\\\\Users\\\\[^\\\\]+\\\\AppData\\\\Local\\\\CorpAgent\\\\"}]}
```

## Design notes

- **Evidence is read-only.** ZIPs are extracted to a private temp folder and deleted afterwards. SQLite databases are copied (with `-wal`/`-journal`) before opening. A test asserts that analysis changes no byte and creates no file in the case.
- **Evidence is hostile input.**
  - ZIP extraction rejects `..`, absolute paths and drive letters (zip-slip) and enforces a size limit (zip bombs).
  - XML with DTDs/entities is refused.
  - `$I` and record parsers are bounds-checked.
  - Every value in the report is HTML-escaped, and a Content-Security-Policy allows only the report's own inline script, pinned by SHA-256. A test injects `<script>` through a process command line.
  - The CSV export neutralises spreadsheet formulas.
- **Fault isolation.** Each analyzer runs independently. An error is shown under *Analyzer coverage* and never stops the report.
- **Data-driven rules.** Command-line patterns, LOLBins, RMM tools, vulnerable drivers, suspicious domains and Windows defaults are JSON (`src/wta/data/`), so you can tune detections without touching code.
- **Low noise by design.** A clean synthetic baseline produces **zero** findings (tested), e.g. signed per-user apps (OneDrive) are not flagged as "user-writable".

## Development

```bash
pip install -e ".[dev]"
pytest            # 169 tests: every rule has a positive sample, baseline has no false positives, XSS/zip-slip/DTD tests
ruff check src tests
```
```
src/wta/
  cli.py  engine.py  case.py  model.py  rules.py  report.py  util.py  demo.py
  analyzers/  integrity processes network services persistence accounts defense eventlogs useractivity eztools
  data/       cmdline.json  lists.json  allowlist.json
tests/        end-to-end detections, case/zip safety, integrity, parsers, rules, report security, CLI
```

## Limitations

- Only as good as what WinTriage collected. Live autoruns cover loaded user hives only. Raw registry hives, `$MFT` and `$J` are not parsed (use RECmd/MFTECmd and feed the timeline yourself).
- Heuristics produce leads, and some legitimate admin activity will match (e.g. `ExecutionPolicy Bypass`, RMM tools). Tune with an allowlist.
- python-evtx is slow on very large logs. Use EvtxECmd CSV (`--ez-dir`) or `--max-events`.
- EZ Tools CSV column names are matched tolerantly but were written against current versions. Verify after upgrading the tools.

## License

MIT © 2026 Parviz Yahyayev. ATT&CK® © The MITRE Corporation. Demo data is fictitious (IPs from RFC 5737 documentation ranges).
