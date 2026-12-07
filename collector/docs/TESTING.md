# Testing WinTriage

**Status: nothing here has been run on Windows yet.** The code was written on Linux, where `pwsh` was not available,
so the Pester suite and PSScriptAnalyzer have **not** been executed either. Run steps 0-4 on the VMs below and record
the results in the table at the end.

Tools needed for this page: [REQUIREMENTS.md](REQUIREMENTS.md) §3-4 (all open source, each < 10 MB).

## 0. Unit tests and lint (any OS)

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser
pwsh ./tests/Invoke-Tests.ps1            # Linux/macOS
powershell -File .\tests\Invoke-Tests.ps1  # Windows PowerShell 5.1
```
Expected: 0 PSScriptAnalyzer findings (Error/Warning), all Pester tests pass. On Linux the test
"C# helper compiles" uses the .NET (Core) compiler, so it checks syntax only. C# 5 compatibility is checked by
the "no C# 6+ syntax" test, and for real by Windows PowerShell 5.1 in step 2.

## 1. VM test matrix

| VM | Build | Notes |
|---|---|---|
| Windows 10 22H2 x64 | 19045.x | baseline client |
| Windows 11 23H2 or 24H2 x64 | 22631.x / 26100.x | PCA artifacts (`C:\Windows\appcompat\pca`) exist only here |
| Windows Server 2019 x64 | 17763.x | Prefetch is **disabled by default on Server** → `prefetch` = expected skip |
| Windows Server 2022 x64 | 20348.x | add the IIS role on one VM to exercise `iis_logs` |

Each VM: 2+ local users who have logged on at least once (one of them logged on during collection, one logged off). This exercises both `reg save HKU\<SID>` and the plain file copy.
Attach a second virtual disk `E:` (NTFS) as the evidence target. Take a **snapshot before every run**.

Optional on one VM: enable process-creation and script-block logging so 4688/4104 are present:
```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
auditpol /set /subcategory:"Other Object Access Events" /success:enable   # 4698 task created
```

## 2. Script runs (elevated 64-bit Windows PowerShell 5.1)

```powershell
cd E:\wintriage
Set-ExecutionPolicy -Scope Process Bypass -Force

# a) no admin -> must exit with code 2 and a clear message (run from a NON-elevated prompt)
.\WinTriage.ps1 -OutputPath E:\Evidence ; $LASTEXITCODE        # expect 2

# b) list + dry run (writes nothing)
.\WinTriage.ps1 -ListArtifacts
.\WinTriage.ps1 -DryRun -Profile Full
Get-ChildItem E:\ -Force                                       # expect no new folders

# c) output on the evidence volume must be refused
.\WinTriage.ps1 -OutputPath C:\Evidence ; $LASTEXITCODE        # expect 3

# d) Quick (target < 5 min)
Measure-Command { .\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-Q -Examiner "Tester" }

# e) Full
.\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-F -Examiner "Tester" -Profile Full

# f) Full + sensitive + raw hives + size cap
.\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-S -Profile Full -IncludeSensitive -RawHives -MaxFileSizeMB 500

# g) selection
.\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-I -Include hive_*,ntfs_mft
.\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-X -Profile Full -Exclude evtx_all,ntfs_*

# h) VSS / raw fallbacks forced
.\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-NV -Include srum,hive_amcache,wmi_repository -NoVss   # must use raw_ntfs
.\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-NR -Include srum,hive_amcache -NoRawNtfs              # must use vss

# i) memory hook (WinPmem, open source)
.\WinTriage.ps1 -OutputPath E:\Evidence -CaseId TEST-M -Include proc_list -MemDumpTool E:\tools\winpmem_mini_x64.exe

# j) Ctrl+C during the 'evtx_all' step of a Full run -> shadow must still be deleted (see §4.4)
```

## 3. EXE build and run

On a build machine (not a suspect host):
```powershell
Install-Module ps2exe -Scope CurrentUser
.\build\Build-Exe.ps1                 # -> build\out\WinTriage.exe + .sha256
.\build\Build-Exe.ps1 -BundleOnly     # only the single-file script (no ps2exe needed)
```
On each VM: copy `WinTriage.exe` to `E:\` and run from an elevated prompt (the manifest requests elevation):
```cmd
E:\WinTriage.exe -OutputPath E:\Evidence -CaseId TEST-EXE -Profile Full
E:\WinTriage.exe -ListArtifacts
E:\WinTriage.exe -OutputPath E:\Evidence -CaseId TEST-EXE2 -Include hive_*,proc_list
```
Check: same output layout as the script, progress shown, coloured summary, exit code 0. Note whether Defender or another AV flags the EXE (expected with ps2exe) and record it.

## 4. Verification

### 4.1 Layout and chain of custody
```powershell
$case = Get-ChildItem E:\Evidence -Directory | Sort-Object LastWriteTime | Select-Object -Last 1
Get-ChildItem $case.FullName                                   # Volatile, Disk, Users, manifest.csv, collection_log.jsonl, host_info.json, report.html
# ZIP hash
(Get-FileHash "$($case.FullName).zip").Hash ; Get-Content "$($case.FullName).zip.sha256"
# every collected file matches its manifest hash
$m = Import-Csv "$($case.FullName)\manifest.csv" | Where-Object status -eq 'collected'
$bad = foreach ($r in $m) { if ((Get-FileHash -LiteralPath (Join-Path $case.FullName $r.dest_path)).Hash -ne $r.sha256) { $r.dest_path } }
"mismatches: $(@($bad).Count)"                                 # expect 0
# methods used
$m | Group-Object method | Select-Object Name, Count
# every log line is valid JSON
Get-Content "$($case.FullName)\collection_log.jsonl" | ForEach-Object { $null = $_ | ConvertFrom-Json }
```
Open `report.html` in a browser: summary cards, host table, failures, item table with hashes.

### 4.2 Parse with the open-source EZ Tools (analyst VM)
```cmd
set C=E:\Evidence\<case>
MFTECmd.exe -f "%C%\Disk\C\$MFT" --csv E:\out\mft
MFTECmd.exe -f "%C%\Disk\C\$Extend\$UsnJrnl_$J" -m "%C%\Disk\C\$MFT" --csv E:\out\usn
MFTECmd.exe -f "%C%\Disk\C\$LogFile" --csv E:\out\logfile
EvtxECmd.exe -d "%C%\Disk\C\Windows\System32\winevt\Logs" --csv E:\out\evtx
RECmd.exe -d "%C%\Disk\C\Windows\System32\config" --bn BatchExamples\Kroll_Batch.reb --csv E:\out\reg
RECmd.exe -d "%C%\Users" --bn BatchExamples\Kroll_Batch.reb --csv E:\out\reg_users
AppCompatCacheParser.exe -f "%C%\Disk\C\Windows\System32\config\SYSTEM" --csv E:\out\shim
AmcacheParser.exe -f "%C%\Disk\C\Windows\appcompat\Programs\Amcache.hve" --csv E:\out\amcache
PECmd.exe -d "%C%\Disk\C\Windows\Prefetch" --csv E:\out\prefetch
SrumECmd.exe -f "%C%\Disk\C\Windows\System32\sru\SRUDB.dat" -r "%C%\Disk\C\Windows\System32\config\SOFTWARE" --csv E:\out\srum
JLECmd.exe -d "%C%\Users" --csv E:\out\jl
LECmd.exe -d "%C%\Users" --csv E:\out\lnk
SBECmd.exe -d "%C%\Users" --csv E:\out\shellbags
RBCmd.exe -d "%C%\Disk\C\$Recycle.Bin" --csv E:\out\recycle
```
(Flags are from the tools' `--help`. If a flag changed, run `<tool> --help`.)
Pass criteria: every tool parses without "invalid file / not a valid hive" errors. `$MFT` record count is in the
same order of magnitude as `fsutil fsinfo ntfsinfo C:` (Mft Valid Data Length / record size). `$J` parses even though
its leading sparse range was omitted (see the `note` column in the manifest for `first_data_offset`).

### 4.3 Forensic soundness spot checks
```powershell
# Before the run, record MACB of a few unlocked targets; after the run, compare
$t = 'C:\Windows\System32\drivers\etc\hosts', "$env:USERPROFILE\NTUSER.DAT"
$before = $t | ForEach-Object { Get-Item -Force $_ | Select-Object FullName, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc }
# ... run WinTriage ...
$after  = $t | ForEach-Object { Get-Item -Force $_ | Select-Object FullName, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc }
Compare-Object $before $after -Property LastAccessTimeUtc, LastWriteTimeUtc   # expect no differences
```
Also compare `created_utc/modified_utc` in manifest.csv with these values for the same files.

### 4.4 VSS cleanup
```cmd
vssadmin list shadows          :: before the run: note existing shadows
:: run any collection that hits a locked file (Quick is enough: SRUDB.dat, Amcache, UsrClass.dat)
vssadmin list shadows          :: after: the list must be identical to the one before
```
Check `collection_log.jsonl` for a `vss_create` and a matching `vss_delete` event with the same `shadow_id`.
Repeat after Ctrl+C (§2 j). If you close the console window instead of pressing Ctrl+C, the `finally` block cannot
run. The ID is in the log (`vss_create`). Delete it with `vssadmin delete shadows /shadow={ID} /quiet`.

## 5. Attack simulation (benign, built-in commands only, no downloads)

Run these on a snapshot **before** collection, then confirm the traces in the output.

| ATT&CK | Command (elevated) | Where it must appear |
|---|---|---|
| T1059.001 | type interactively in PowerShell: `whoami /all`, `Get-Process lsass` | `Users\<you>\...\PSReadLine\ConsoleHost_history.txt` |
| T1059.001 / T1027 | `powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFcAVAAtAFQARQBTAFQAJwA=` (= `Write-Output 'WT-TEST'`) | PowerShell/Operational 4104 (decoded text), Security 4688 with cmdline, Prefetch `POWERSHELL.EXE-*.pf` |
| T1053.005 | `schtasks /create /tn WinTriageTest /tr "cmd.exe /c echo wt" /sc onlogon /ru SYSTEM /f` | `Volatile\scheduled_tasks.csv`, `Disk\C\Windows\System32\Tasks\WinTriageTest`, TaskScheduler/Operational 106, Security 4698, SOFTWARE TaskCache |
| T1547.001 | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v WinTriageTest /d C:\Windows\System32\notepad.exe /f` | `Volatile\autoruns_registry.csv`, user's NTUSER.DAT |
| T1136.001 | `net user wttest Wt-Test-123! /add` | `Volatile\accounts\local_users.csv`, SAM, Security 4720 |
| T1546.003 | create a WMI subscription (below) | `Volatile\wmi_persistence.csv/.json`, `wbem\Repository\OBJECTS.DATA`, WMI-Activity 5861 |
| T1562.001 | `Add-MpPreference -ExclusionPath C:\WTTestExclusion` | `Volatile\defender\exclusions.csv`, Defender/Operational 5007 |
| T1204 | run `C:\Windows\System32\certutil.exe -?` | Prefetch `CERTUTIL.EXE-*.pf` (client OS only), Amcache |
| T1070.004 | create `Desktop\wt-delete-me.txt`, delete it to the Recycle Bin from Explorer | `$Recycle.Bin\<SID>\$I*`, `$J` delete/rename records |

WMI subscription (benign; runs `cmd /c echo` at most hourly):
```powershell
$f = New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property @{ Name='WTTestFilter'; EventNamespace='root\cimv2'; QueryLanguage='WQL'; Query="SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'" }
$c = New-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Property @{ Name='WTTestConsumer'; CommandLineTemplate='cmd.exe /c echo wt' }
New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{ Filter=[ref]$f; Consumer=[ref]$c } | Out-Null
```
Cleanup (or simply revert the snapshot):
```powershell
schtasks /delete /tn WinTriageTest /f
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v WinTriageTest /f
net user wttest /delete
Remove-MpPreference -ExclusionPath C:\WTTestExclusion
Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object { $_.Filter.Name -eq 'WTTestFilter' } | Remove-CimInstance
Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Filter "Name='WTTestConsumer'" | Remove-CimInstance
Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -Filter "Name='WTTestFilter'" | Remove-CimInstance
```

## 6. Per-artifact checklist

Mark ✅ collected / ⏭ expected skip / ❌ unexpected failure, per VM. *Expected skip* = the artifact does not exist on that OS/config.

| Id | Win10 | Win11 | 2019 | 2022 | Expected skip when |
|---|---|---|---|---|---|
| proc_list, net_connections, dns_cache, arp_cache, net_config | | | | | – |
| sessions | | | | | `smb_*` steps fail if the Server service is stopped; `quser` absent on Home |
| services, drivers, sched_tasks_live, wmi_persistence, autoruns | | | | | – |
| firewall_proxy, hosts_file, local_accounts, software_hotfix | | | | | local_accounts uses the fallback on a DC |
| defender_status | | | | | Defender removed/disabled by policy |
| hive_sam … hive_default | | | | | – |
| hive_ntuser, hive_usrclass | | | | | profile never logged on (no UsrClass.dat) |
| hive_amcache | | | | | – |
| evtx_core, evtx_powershell, evtx_tasks_wmi, evtx_rdp, evtx_defender_bits | | | | | PowerShellCore/Operational without PS7; RDPClient never used |
| evtx_sysmon | | | | | Sysmon not installed |
| evtx_remote_mgmt | | | | | SMB/WinRM channels without events |
| evtx_all (Full) | | | | | – |
| ntfs_mft, ntfs_usnjrnl, ntfs_logfile (Full) | | | | | USN journal disabled (rare) |
| recyclebin_i (Full) | | | | | empty recycle bin |
| prefetch | | | | | Server SKUs (prefetch disabled) |
| srum | | | | | Server Core / SRUM disabled |
| pca | | | | | everything except Win11 |
| recentfilecache | | | | | Win8+ (only Win7/2008R2 have it) → expected skip on all 4 |
| jumplists, lnk_files, psreadline | | | | | profiles without activity |
| tasks_xml, wmi_repository (Full) | | | | | – |
| browser_history (Full) | | | | | browser never used |
| browser_sensitive, dpapi_*, credential_vaults* | | | | | always `skipped_sensitive` unless `-IncludeSensitive` |
| timeline_activities, rdp_cache, setupapi_logs, wer_reports*, defender_mplog, firewall_log, iis_logs (Full) | | | | | feature unused / role not installed / logging off |
| memory_dump (`-MemDumpTool`) | | | | | – |

## 7. Results log

| Date | VM | Mode | Duration | Collected / Skipped / Failed | ZIP size | Notes |
|---|---|---|---|---|---|---|
| | | | | | | |
