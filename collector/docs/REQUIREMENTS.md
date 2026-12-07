# Requirements and tool list

Selection rules for every external tool on this page:
- **open source** (OSI license, source on GitHub), and
- **under 10 MB per download**.

Tools that fail either rule are listed at the bottom with the open-source replacement.

> Sizes are approximate: check the download before you use it and drop anything over 10 MB.
> Licenses were checked from memory, not from the live repos. Confirm each one on its GitHub page before
> you cite it in the README.

---

## 1. On the suspect host (to run WinTriage)

**You install nothing on the suspect host.** That is intentional: every install changes the evidence.

| Requirement | Why | Present by default? |
|---|---|---|
| Windows 10 / 11, Server 2016 / 2019 / 2022 (x64) | target platforms | – |
| Windows PowerShell **5.1**, 64-bit (`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`) | runtime | ✅ yes |
| .NET Framework **4.6.2+** (long-path `\\?\` support, Add-Type) | C# helper, hashing, ZIP | ✅ yes (Server 2016 ships 4.6.2; the others ship 4.8) |
| Built-in modules: CimCmdlets, NetTCPIP, DnsClient, NetSecurity, ScheduledTasks, SmbShare, Defender, Microsoft.PowerShell.LocalAccounts | live collectors | ✅ yes (Defender module is missing where Defender is removed, so that step is reported as *failed* and the run goes on) |
| Built-in binaries: `reg.exe`, `wevtutil.exe`, `vssadmin.exe`, `netstat`, `ipconfig`, `route`, `arp`, `netsh`, `quser`, `qwinsta`, `net`, `tasklist`, `driverquery`, `schtasks` | native export and live capture. Always called by full System32 path, never through PATH | ✅ yes (`quser`/`qwinsta` are missing on Home editions, so those steps fail cleanly) |
| Volume Shadow Copy service can start | VSS fallback for locked files | ✅ (manual-start service; `-NoVss` skips it) |
| **Run as Administrator** | SAM/SECURITY, raw volume, other users' profiles | – |
| **External output drive**: USB/NAS, formatted **NTFS or exFAT** | never write to the evidence volume. FAT32 cannot hold files over 4 GB ($MFT, ZIP) | – |

For the EXE build, copy `WinTriage.exe` to the USB stick. For the script, copy the whole repo folder (`WinTriage.ps1`, `modules\`, `src\`, `config\`).

---

## 2. Build machine (only to produce `WinTriage.exe`)

| Tool | Purpose | License | Size | Install |
|---|---|---|---|---|
| **PS2EXE** (PowerShell Gallery module `ps2exe`) | wraps the bundled script into an x64 EXE | open source (MScholtes/PS2EXE; Ms-PL, verify) | < 1 MB | `Install-Module ps2exe -Scope CurrentUser` |

---

## 3. Developer and CI (tests and linting, Windows or Linux)

| Tool | Purpose | License | Size | Install |
|---|---|---|---|---|
| **Pester 5** | unit tests (`tests/*.Tests.ps1`) | Apache-2.0 | ~ a few MB | `Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck` |
| **PSScriptAnalyzer** | lint (`PSScriptAnalyzerSettings.psd1`) | MIT | ~ a few MB | `Install-Module PSScriptAnalyzer -Scope CurrentUser` |
| PowerShell 7 (`pwsh`), Linux only | runs the tests on Linux | MIT | the Linux tarball is larger than 10 MB, so use it only on the dev box, never on the target | distro package / snap |

Run: `pwsh ./tests/Invoke-Tests.ps1` (Linux) or `powershell -File .\tests\Invoke-Tests.ps1` (Windows).

---

## 4. Analyst VM: verifying and parsing what was collected

WinTriage only **collects** (parsing is out of scope for v1). Use these to open and check the evidence. Everything here runs on the analyst machine, never on the suspect host.

### Eric Zimmerman command-line tools: MIT, source on github.com/EricZimmerman

Download one tool per zip, or use `Get-ZimmermanTools.ps1`. Prefer the **.NET 4** builds (`-NetVersion 4`, verify the switch name). They run on the built-in .NET Framework. The .NET 6/9 builds need a separate .NET runtime, which is more than 10 MB.

| Tool | Opens | WinTriage artifacts |
|---|---|---|
| **MFTECmd** | `$MFT`, `$J`, `$LogFile`, `$Boot` | `ntfs_mft`, `ntfs_usnjrnl`, `ntfs_logfile` |
| **EvtxECmd** | `.evtx` | `evtx_*` |
| **RECmd** (CLI; replaces the closed-source Registry Explorer GUI) | registry hives with LOG1/LOG2 replay | `hive_*` |
| **AppCompatCacheParser** | ShimCache in SYSTEM | `hive_system` |
| **AmcacheParser** | Amcache.hve | `hive_amcache` |
| **PECmd** | Prefetch | `prefetch` |
| **SrumECmd** | SRUDB.dat (+ SOFTWARE) | `srum`, `hive_software` |
| **LECmd** / **JLECmd** | LNK / Jump Lists | `lnk_files`, `jumplists` |
| **SBECmd** | ShellBags | `hive_usrclass`, `hive_ntuser` |
| **RBCmd** | Recycle Bin `$I` | `recyclebin_i` |
| **WxTCmd** | ActivitiesCache.db | `timeline_activities` |

### Other

| Tool | Purpose | License | Size |
|---|---|---|---|
| **sqlite3 CLI** (`sqlite-tools-win-x64` zip from sqlite.org) | open browser `History` / `places.sqlite` | public domain | ~ a few MB |
| **WinPmem** (`winpmem_mini_x64.exe`, Velocidex/WinPmem) | optional memory acquisition through `-MemDumpTool` | Apache-2.0 | ~ a few MB |
| `Get-FileHash`, Event Viewer, `vssadmin` | hash checks, quick look, VSS check | built into Windows | – |

---

## 5. Not used (fail the rules) and what replaces them

| Tool | Problem | Replacement |
|---|---|---|
| **Sysinternals** (Autoruns, Sigcheck, Handle, PsLoggedOn, ...) | free but **not open source** | WinTriage's own live collectors (autoruns, signer, sessions) |
| **Sysmon** (Sysinternals) | not open source | optional. WinTriage collects its log *if it is already installed* and skips it otherwise. Do not install it just for WinTriage |
| Registry Explorer / Timeline Explorer (GUI) | freeware, closed source | RECmd (CLI) + open the CSV output in any spreadsheet |
| KAPE | closed source, restrictive license | WinTriage is the collector |
| Atomic Red Team (full repo) | MIT, but the repo is far over 10 MB | `docs/TESTING.md` §5 uses built-in Windows commands that reproduce the same ATT&CK techniques. No download needed |
| DB Browser for SQLite | installer is over 10 MB | sqlite3 CLI |
