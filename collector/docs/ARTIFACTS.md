# Artifact reference

Generated from `config/artifacts.json` (60 definitions). *Spec #* refers to the numbered list in the project brief; 0 = extra.
ATT&CK IDs list techniques the artifact helps **investigate** (evidence of), not techniques the tool performs.

Method legend: **live** = query of the running system; **reg save → file chain** = `reg.exe save` of the loaded hive, otherwise copy → VSS → raw NTFS; **wevtutil epl → file chain** = native export, otherwise file chain; **copy → VSS → raw** = share-friendly copy, then Volume Shadow Copy, then raw NTFS read; **raw NTFS** = direct MFT/data-run read of the volume.

Profiles: **Q** = Quick, **F** = Full. Flags: 🔒 sensitive (needs `-IncludeSensitive`), ⏸ off by default (needs `-Include`).

## Volatile

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 1 | `proc_list` | Running processes (cmdline, owner, SHA256, signer)<br>`Get-WTProcessInventory` (live query) | live | QF | Process tree, command lines, owners, start times, image hash and signature: injected/masquerading/unsigned processes, LOLBins. | T1059, T1036, T1055 |
| 2 | `net_connections` | TCP/UDP connections with owning process<br>`Get-WTNetConnection` (live query) | live | QF | Live C2 / lateral movement connections tied to a PID and process. | T1071, T1021, T1572 |
| 3 | `dns_cache` | DNS client cache<br>`Get-WTDnsCache` (live query) | live | QF | Recently resolved domains (C2, DGA, exfil endpoints), even when no connection is open now. | T1071.004, T1568 |
| 4 | `arp_cache` | ARP / neighbor cache<br>`Get-WTArpCache` (live query) | live | QF | Hosts this machine talked to on the local segment; ARP spoofing signs. | T1018, T1557.002 |
| 5 | `net_config` | Routing table, IP configuration, port proxies<br>`Get-WTNetConfig` (live query) | live | QF | Routes, adapters, DNS servers and netsh port proxies (pivoting). | T1016, T1090 |
| 6 | `sessions` | Logon sessions, quser, SMB sessions/shares/open files, mapped drives<br>`Get-WTSessionInfo` (live query) | live | QF | Who is logged on and how (logon type), SMB sessions/open files/shares, mapped drives. | T1021.001, T1021.002, T1078 |
| 7 | `services` | Services (SCM + registry-only), binary hash and signer<br>`Get-WTServiceInventory` (live query) | live | QF | Malicious/unsigned services, ServiceDll hijacks, unquoted paths, services hidden from the SCM. | T1543.003, T1569.002, T1574.009 |
| 8 | `drivers` | Kernel drivers with path, hash and signer<br>`Get-WTDriverInventory` (live query) | live | QF | Unsigned or vulnerable kernel drivers (rootkits, BYOVD). | T1014, T1068 |
| 9 | `sched_tasks_live` | Scheduled tasks (live: actions, triggers, author, last run)<br>`Get-WTScheduledTaskInventory` (live query) | live | QF | Task actions/triggers/author/last run as the Task Scheduler sees them now. | T1053.005 |
| 10 | `wmi_persistence` | WMI event filters / consumers / bindings (all namespaces)<br>`Get-WTWmiPersistence` (live query) | live | QF | WMI event subscriptions in every namespace. | T1546.003, T1047 |
| 11 | `autoruns` | Autostart locations (Run/RunOnce/Winlogon/IFEO/AppInit/LSA/Startup folders)<br>`Get-WTAutorun` (live query) | live | QF | Run/RunOnce, Winlogon, IFEO/SilentProcessExit, AppInit/AppCert, LSA packages, Active Setup, Startup folders. | T1547.001, T1547.004, T1546.012, T1546.010, T1547.002 |
| 12 | `firewall_proxy` | Firewall profiles and rules, WinHTTP/WinINet proxy<br>`Get-WTFirewallProxy` (live query) | live | QF | Firewall state/rules tampering, proxy redirection. | T1562.004, T1090 |
| 12 | `hosts_file` | hosts / lmhosts / networks files<br>`%SystemRoot%\System32\drivers\etc\*` | copy → VSS → raw | QF | Name-resolution tampering (blocking AV updates, redirecting domains). | T1565.001 |
| 13 | `local_accounts` | Local users, groups, Administrators membership<br>`Get-WTLocalAccount` (live query) | live | QF | Rogue local accounts, unexpected Administrators members, password-change times. | T1136.001, T1098 |
| 14 | `software_hotfix` | Installed software (registry) and hotfixes<br>`Get-WTSoftwareInventory` (live query) | live | QF | Remote-access tools, attacker utilities, missing patches. | T1219, T1072, T1068 |
| 15 | `defender_status` | Defender status, preferences, exclusions, detections<br>`Get-WTDefenderState` (live query) | live | QF | Disabled protection, attacker-added exclusions, detection history. | T1562.001 |

## Registry

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 16 | `hive_sam` | SAM hive + transaction logs<br>`%SystemRoot%\System32\config\SAM` (`reg save HKLM\SAM`)<br>`%SystemRoot%\System32\config\SAM.LOG*` | reg save → file chain | QF | Local accounts, RIDs, logon counts, last logon/password change. | T1136.001, T1003.002 |
| 17 | `hive_system` | SYSTEM hive + transaction logs<br>`%SystemRoot%\System32\config\SYSTEM` (`reg save HKLM\SYSTEM`)<br>`%SystemRoot%\System32\config\SYSTEM.LOG*` | reg save → file chain | QF | Services, ShimCache (AppCompatCache), BAM, USB devices, network history, time zone. | T1543.003, T1112, T1091 |
| 18 | `hive_software` | SOFTWARE hive + transaction logs<br>`%SystemRoot%\System32\config\SOFTWARE` (`reg save HKLM\SOFTWARE`)<br>`%SystemRoot%\System32\config\SOFTWARE.LOG*` | reg save → file chain | QF | Installed software, Run keys, network profiles, scheduled task cache (TaskCache). | T1547.001, T1053.005, T1112 |
| 19 | `hive_security` | SECURITY hive + transaction logs<br>`%SystemRoot%\System32\config\SECURITY` (`reg save HKLM\SECURITY`)<br>`%SystemRoot%\System32\config\SECURITY.LOG*` | reg save → file chain | QF | LSA secrets and cached domain credentials (needs SYSTEM hive to decrypt), audit policy. | T1003.004, T1003.005 |
| 20 | `hive_default` | DEFAULT hive + transaction logs<br>`%SystemRoot%\System32\config\DEFAULT` (`reg save HKU\.DEFAULT`)<br>`%SystemRoot%\System32\config\DEFAULT.LOG*` | reg save → file chain | QF | Default user settings applied to new profiles / SYSTEM context. | T1547.001 |
| 21 | `hive_ntuser` | NTUSER.DAT + logs (every profile)<br>`{UserProfile}\NTUSER.DAT` (`reg save HKU\{SID}`)<br>`{UserProfile}\ntuser.dat.LOG*` | reg save → file chain | QF | UserAssist, RecentDocs, RunMRU, TypedPaths, Terminal Server Client MRU, per-user Run keys. | T1547.001, T1204, T1021.001 |
| 22 | `hive_usrclass` | UsrClass.dat + logs (ShellBags, every profile)<br>`{UserProfile}\AppData\Local\Microsoft\Windows\UsrClass.dat` (`reg save HKU\{SID}_Classes`)<br>`{UserProfile}\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG*` | reg save → file chain | QF | ShellBags (folder access, incl. deleted/removable), per-user COM objects. | T1083, T1546.015 |
| 23 | `hive_amcache` | Amcache.hve + logs<br>`%SystemRoot%\appcompat\Programs\Amcache.hve`<br>`%SystemRoot%\appcompat\Programs\Amcache.hve.LOG*` | reg save → file chain | QF | Execution/installation evidence with SHA1 of binaries. | T1204, T1036 |

## EventLogs

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 24 | `evtx_core` | Security, System, Application event logs<br>`Security`<br>`System`<br>`Application` | wevtutil epl → file chain | QF | Logons (4624/4625/4648), process creation (4688), account changes, service installs (7045), log clearing (1102/104). | T1078, T1021, T1136, T1070.001 |
| 25 | `evtx_powershell` | PowerShell logs (Operational, Windows PowerShell, PowerShell 7)<br>`Microsoft-Windows-PowerShell/Operational`<br>`Windows PowerShell`<br>`PowerShellCore/Operational` | wevtutil epl → file chain | QF | Script block logging (4104), module logging, engine start. | T1059.001, T1027 |
| 26 | `evtx_sysmon` | Sysmon Operational (if installed)<br>`Microsoft-Windows-Sysmon/Operational` | wevtutil epl → file chain | QF | Process, network, file, registry, WMI telemetry if Sysmon is deployed. | T1055, T1059, T1071 |
| 27 | `evtx_tasks_wmi` | TaskScheduler and WMI-Activity Operational<br>`Microsoft-Windows-TaskScheduler/Operational`<br>`Microsoft-Windows-WMI-Activity/Operational` | wevtutil epl → file chain | QF | Task registration/execution (106/200/201), WMI subscription activity (5861). | T1053.005, T1546.003, T1047 |
| 28 | `evtx_rdp` | RDP / Terminal Services logs<br>`Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`<br>`Microsoft-Windows-TerminalServices-LocalSessionManager/Admin`<br>`Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational`<br>`Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin`<br>`Microsoft-Windows-TerminalServices-RDPClient/Operational`<br>`Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` | wevtutil epl → file chain | QF | RDP logons, reconnects and outbound RDP (1149, 21-25, 1024). | T1021.001, T1563.002 |
| 29 | `evtx_defender_bits` | Windows Defender and BITS-Client Operational<br>`Microsoft-Windows-Windows Defender/Operational`<br>`Microsoft-Windows-Bits-Client/Operational` | wevtutil epl → file chain | QF | Detections and tampering (1116/1117/5001/5007), BITS jobs (3/59/60). | T1562.001, T1197 |
| – | `evtx_remote_mgmt` | Lateral movement extras (WinRM, SMB client/server, firewall)<br>`Microsoft-Windows-WinRM/Operational`<br>`Microsoft-Windows-SMBServer/Security`<br>`Microsoft-Windows-SmbClient/Security`<br>`Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` | wevtutil epl → file chain | QF | WinRM, SMB client/server security and firewall events for lateral movement. | T1021.006, T1021.002 |
| 30 | `evtx_all` | All remaining event logs (*.evtx)<br>`*` | wevtutil epl → file chain | F | Every other channel (AppLocker, CodeIntegrity, DNS client, ...). | T1070.001 |

## FileSystem

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 31 | `ntfs_mft` | $MFT (raw NTFS)<br>`%SystemDrive%\$MFT` | raw NTFS | F | Every file record with $SI/$FN timestamps: timelines, timestomping, deleted files. | T1070.006, T1070.004 |
| 32 | `ntfs_usnjrnl` | $Extend\$UsnJrnl:$J (raw NTFS, sparse ranges omitted)<br>`%SystemDrive%\$Extend\$UsnJrnl:$J` | raw NTFS | F | File create/rename/delete history (mass renames = ransomware). | T1070.004, T1486 |
| 33 | `ntfs_logfile` | $LogFile (raw NTFS)<br>`%SystemDrive%\$LogFile` | raw NTFS | F | Short-term NTFS transaction history. | T1070.004, T1070.006 |
| 34 | `recyclebin_i` | Recycle Bin $I metadata files (all SIDs)<br>`%SystemDrive%\$Recycle.Bin\*\$I*` | copy → VSS → raw | F | Original path, size and deletion time of recycled files. | T1070.004 |

## Execution

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 35 | `prefetch` | Prefetch files<br>`%SystemRoot%\Prefetch\*.pf` | copy → VSS → raw | QF | Execution count, last 8 run times, files/dirs touched by each executable. | T1204, T1059, T1036 |
| 36 | `srum` | SRUM database (SRUDB.dat + ESE logs)<br>`%SystemRoot%\System32\sru\*` | copy → VSS → raw | QF | Per-application network bytes and resource usage for ~30-60 days. | T1048, T1041 |
| 37 | `pca` | Program Compatibility Assistant (Win11 PCA)<br>`%SystemRoot%\appcompat\pca\*` | copy → VSS → raw | QF | Windows 11 Program Compatibility Assistant execution records. | T1204 |
| 38 | `recentfilecache` | RecentFileCache.bcf (legacy)<br>`%SystemRoot%\appcompat\Programs\RecentFileCache.bcf` | copy → VSS → raw | QF | Execution evidence on legacy (Win7/2008R2) systems. | T1204 |
| 39 | `jumplists` | Jump Lists (Automatic/Custom Destinations, every profile)<br>`{UserProfile}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\*`<br>`{UserProfile}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\*` | copy → VSS → raw | QF | Files/hosts opened per application (incl. mstsc targets). | T1204, T1021.001, T1005 |
| 40 | `lnk_files` | LNK files (Recent, Office Recent, Desktop; every profile)<br>`{UserProfile}\AppData\Roaming\Microsoft\Windows\Recent\*.lnk`<br>`{UserProfile}\AppData\Roaming\Microsoft\Office\Recent\*`<br>`{UserProfile}\Desktop\*.lnk` | copy → VSS → raw | QF | Opened files with target MACB, volume serial and machine ID. | T1204.002, T1547.009 |

## Persistence

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 41 | `tasks_xml` | Scheduled task XML files (System32\Tasks, legacy Tasks)<br>`%SystemRoot%\System32\Tasks\*`<br>`%SystemRoot%\Tasks\*` (recursive) | copy → VSS → raw | F | On-disk task definitions (survive Task Scheduler tampering). | T1053.005 |
| 42 | `wmi_repository` | WMI repository (OBJECTS.DATA, INDEX.BTR, MAPPING*.MAP)<br>`%SystemRoot%\System32\wbem\Repository\*` (recursive) | copy → VSS → raw | F | Offline WMI repository for subscription carving (incl. deleted). | T1546.003, T1047 |

## UserActivity

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 43 | `psreadline` | PSReadLine console history (every profile)<br>`{UserProfile}\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*.txt` | copy → VSS → raw | QF | Interactive PowerShell commands typed by every user. | T1059.001, T1552.001 |
| 44 | `browser_history` | Browser history/downloads (Chrome, Edge, Brave, Firefox)<br>`{UserProfile}\AppData\Local\Google\Chrome\User Data\*\History*`<br>`{UserProfile}\AppData\Local\Google\Chrome\User Data\*\Web Data*`<br>`{UserProfile}\AppData\Local\Microsoft\Edge\User Data\*\History*`<br>`{UserProfile}\AppData\Local\Microsoft\Edge\User Data\*\Web Data*`<br>`{UserProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\History*`<br>`{UserProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\Web Data*`<br>`{UserProfile}\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite*`<br>`{UserProfile}\AppData\Roaming\Mozilla\Firefox\Profiles\*\downloads.sqlite*`<br>`{UserProfile}\AppData\Roaming\Mozilla\Firefox\Profiles\*\formhistory.sqlite*` | copy → VSS → raw | F | Visited URLs, downloads (payload delivery, exfil web services), autofill. | T1189, T1566.002, T1105, T1567 |
| 44 | `browser_sensitive` 🔒 | Browser credential/cookie stores (Login Data, Cookies, Local State, logins.json, key4.db)<br>`{UserProfile}\AppData\Local\Google\Chrome\User Data\*\Login Data*`<br>`{UserProfile}\AppData\Local\Google\Chrome\User Data\*\Cookies*`<br>`{UserProfile}\AppData\Local\Google\Chrome\User Data\*\Network\Cookies*`<br>`{UserProfile}\AppData\Local\Google\Chrome\User Data\Local State`<br>`{UserProfile}\AppData\Local\Microsoft\Edge\User Data\*\Login Data*`<br>`{UserProfile}\AppData\Local\Microsoft\Edge\User Data\*\Cookies*`<br>`{UserProfile}\AppData\Local\Microsoft\Edge\User Data\*\Network\Cookies*`<br>`{UserProfile}\AppData\Local\Microsoft\Edge\User Data\Local State`<br>`{UserProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\Login Data*`<br>`{UserProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\Network\Cookies*`<br>`{UserProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State`<br>`{UserProfile}\AppData\Roaming\Mozilla\Firefox\Profiles\*\cookies.sqlite*`<br>`{UserProfile}\AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json`<br>`{UserProfile}\AppData\Roaming\Mozilla\Firefox\Profiles\*\key4.db` | copy → VSS → raw | F | SENSITIVE - only with -IncludeSensitive. Credential/cookie theft investigation. | T1555.003, T1539 |
| 44 | `dpapi_masterkeys` 🔒 | DPAPI master keys (user + system)<br>`{UserProfile}\AppData\Roaming\Microsoft\Protect\*` (recursive) | copy → VSS → raw | F | SENSITIVE - user DPAPI master keys (needed to decrypt DPAPI blobs). | T1555.004, T1003 |
| 44 | `dpapi_system` 🔒 | System DPAPI master keys<br>`%SystemRoot%\System32\Microsoft\Protect\*` (recursive) | copy → VSS → raw | F | SENSITIVE - machine DPAPI master keys. | T1555.004, T1003 |
| 44 | `credential_vaults` 🔒 | Credential Manager files and vaults<br>`{UserProfile}\AppData\Local\Microsoft\Credentials\*`<br>`{UserProfile}\AppData\Roaming\Microsoft\Credentials\*`<br>`{UserProfile}\AppData\Local\Microsoft\Vault\*` (recursive) | copy → VSS → raw | F | SENSITIVE - Credential Manager files and vaults. | T1555.004 |
| 44 | `credential_vaults_system` 🔒 | System credential vault<br>`%ProgramData%\Microsoft\Vault\*` (recursive) | copy → VSS → raw | F | SENSITIVE - system vault. | T1555.004 |
| 45 | `timeline_activities` | Windows Timeline ActivitiesCache.db<br>`{UserProfile}\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db*` | copy → VSS → raw | F | Windows Timeline: app/file activity with durations. | T1204, T1005 |
| 46 | `rdp_cache` | RDP bitmap cache + Default.rdp<br>`{UserProfile}\AppData\Local\Microsoft\Terminal Server Client\Cache\*`<br>`{UserProfile}\Documents\Default.rdp` | copy → VSS → raw | F | Bitmap cache tiles of outbound RDP sessions, Default.rdp target. | T1021.001 |

## Logs

| Spec # | Id | What / where | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 47 | `setupapi_logs` | setupapi logs (USB first connect)<br>`%SystemRoot%\INF\setupapi.dev*.log`<br>`%SystemRoot%\INF\setupapi.app.log`<br>`%SystemRoot%\INF\setupapi.setup.log` | copy → VSS → raw | F | First connection time of USB/PnP devices. | T1091, T1200 |
| 47 | `wer_reports` | Windows Error Reporting reports (system + users)<br>`%ProgramData%\Microsoft\Windows\WER\*` (recursive) | copy → VSS → raw | F | Crash reports (exploitation, injected/tampered processes). | T1203, T1055 |
| 47 | `wer_reports_user` | Windows Error Reporting reports (per user)<br>`{UserProfile}\AppData\Local\Microsoft\Windows\WER\*` (recursive) | copy → VSS → raw | F | Per-user crash reports. | T1203 |
| 48 | `defender_mplog` | Defender MPLog / MPDetection logs<br>`%ProgramData%\Microsoft\Windows Defender\Support\*.log` | copy → VSS → raw | F | Defender internal logs: scans, detections, exclusion use, process image names. | T1562.001 |
| 48 | `defender_quarantine` ⏸ | Defender quarantine (contains malware - off by default)<br>`%ProgramData%\Microsoft\Windows Defender\Quarantine\*` (recursive) | copy → VSS → raw | F | Quarantined samples (live malware, Defender-encrypted). Off by default. | T1105 |
| 49 | `firewall_log` | Windows Firewall log (pfirewall.log)<br>`%SystemRoot%\System32\LogFiles\Firewall\*.log*` | copy → VSS → raw | F | Allowed/dropped connections if firewall logging is on. | T1071, T1046 |
| 49 | `iis_logs` | IIS and HTTP.sys logs<br>`%SystemDrive%\inetpub\logs\LogFiles\*`<br>`%SystemRoot%\System32\LogFiles\HTTPERR\*` (recursive) | copy → VSS → raw | F | Web requests (web shells, exploitation of public-facing apps). | T1505.003, T1190 |

## Memory (spec #50)

| Spec # | Id | What | Method | Profiles | Forensic value | ATT&CK |
|---|---|---|---|---|---|---|
| 50 | `memory_dump` | `-MemDumpTool <path>` runs YOUR acquisition tool (e.g. WinPmem) first, output in `Memory\`, hashed. Never bundled. | memdump | any | Injected code, credentials in LSASS, network artefacts not on disk. | T1055, T1003.001, T1620 |
