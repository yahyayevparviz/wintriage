# Detection rules

Generated with `wta rules --format md`. Command-line rules (CMD-*) live in `src/wta/data/cmdline.json`; lists (LOLBins, RMM tools, vulnerable drivers, suspicious domains, defaults) in `src/wta/data/lists.json`; suppressions in `src/wta/data/allowlist.json` or `--allowlist`.

| Rule | Severity | Category | Title | ATT&CK |
|---|---|---|---|---|
| ACC-001 | medium | Persistence | Recently created or changed local account | T1136.001 Local Account, T1098 Account Manipulation |
| ACC-002 | medium | Persistence | Built-in account enabled | T1078.001 Default Accounts |
| ACC-003 | medium | Privilege Escalation | Non-default member of local Administrators | T1098 Account Manipulation, T1078.003 Local Accounts |
| ACC-004 | low | Credential Access | Local account does not require a password | T1078.003 Local Accounts |
| BRW-001 | medium | Initial Access | Risky file type downloaded by a browser | T1105 Ingress Tool Transfer, T1204.002 Malicious File |
| BRW-002 | high | Initial Access | Download from IP address or file-sharing site | T1105 Ingress Tool Transfer, T1566.002 Spearphishing Link |
| BRW-003 | low | Exfiltration | Visit to tunnelling / paste / file-sharing service | T1567 Exfiltration Over Web Service, T1102 Web Service |
| CMD-001 | high | Execution | PowerShell encoded command | T1059.001 PowerShell, T1027 Obfuscated Files or Information |
| CMD-002 | high | Execution | PowerShell download cradle | T1059.001 PowerShell, T1105 Ingress Tool Transfer |
| CMD-003 | medium | Execution | Hidden / non-interactive PowerShell | T1059.001 PowerShell, T1564.003 Hidden Window |
| CMD-004 | high | Execution | certutil used to download or decode | T1105 Ingress Tool Transfer, T1140 Deobfuscate/Decode Files or Information |
| CMD-005 | medium | Execution | bitsadmin transfer | T1197 BITS Jobs, T1105 Ingress Tool Transfer |
| CMD-006 | high | Execution | mshta executing remote/inline script | T1218.005 Mshta |
| CMD-007 | high | Execution | rundll32 / regsvr32 proxy execution | T1218.011 Rundll32, T1218.010 Regsvr32 |
| CMD-008 | critical | Execution | LSASS memory dump | T1003.001 LSASS Memory |
| CMD-009 | critical | Execution | Registry hive credential export | T1003.002 Security Account Manager, T1003.004 LSA Secrets |
| CMD-010 | critical | Execution | NTDS.dit extraction | T1003.003 NTDS |
| CMD-011 | critical | Execution | Shadow copy / backup deletion | T1490 Inhibit System Recovery |
| CMD-012 | high | Execution | Event log clearing | T1070.001 Clear Windows Event Logs |
| CMD-013 | high | Execution | Local account created / added to admins | T1136.001 Local Account, T1098 Account Manipulation |
| CMD-014 | high | Execution | Defender tampering | T1562.001 Disable or Modify Tools |
| CMD-015 | high | Execution | AMSI bypass | T1562.001 Disable or Modify Tools |
| CMD-016 | high | Execution | Firewall disabled or opened | T1562.004 Disable or Modify System Firewall |
| CMD-017 | high | Execution | Port proxy (pivot) configured | T1090 Proxy |
| CMD-018 | medium | Execution | Scheduled task created from command line | T1053.005 Scheduled Task |
| CMD-019 | medium | Execution | Service created or reconfigured | T1543.003 Windows Service |
| CMD-020 | medium | Execution | Remote execution tooling | T1569.002 Service Execution, T1021.002 SMB/Windows Admin Shares, T1047 Windows Management Instrumentation |
| CMD-021 | medium | Execution | Domain / AD reconnaissance | T1087.002 Domain Account, T1482 Domain Trust Discovery, T1069.002 Domain Groups |
| CMD-022 | low | Execution | Execution policy bypass | T1059.001 PowerShell |
| CMD-023 | medium | Execution | Archive staging for exfiltration | T1560.001 Archive via Utility |
| CMD-024 | medium | Execution | Download with curl/wget to IP or raw URL | T1105 Ingress Tool Transfer |
| CMD-025 | medium | Execution | Credential hunting | T1552.001 Credentials In Files, T1555 Credentials from Password Stores |
| CMD-026 | high | Execution | Security tool / log tampering via sc or taskkill | T1562.001 Disable or Modify Tools, T1489 Service Stop |
| DEF-001 | high | Defense Evasion | Defender real-time protection disabled | T1562.001 Disable or Modify Tools |
| DEF-002 | medium | Defense Evasion | Defender tamper protection off | T1562.001 Disable or Modify Tools |
| DEF-003 | high | Defense Evasion | Broad or dangerous Defender exclusion | T1562.001 Disable or Modify Tools |
| DEF-004 | medium | Defense Evasion | Defender exclusion present | T1562.001 Disable or Modify Tools |
| DEF-005 | high | Execution | Defender detection history | T1204 User Execution |
| DEF-006 | medium | Defense Evasion | Firewall profile disabled | T1562.004 Disable or Modify System Firewall |
| DEF-007 | medium | Defense Evasion | hosts file contains custom entries | T1565.001 Stored Data Manipulation, T1562 Impair Defenses |
| DEF-008 | low | Defense Evasion | Defender signatures outdated | T1562.001 Disable or Modify Tools |
| DRV-001 | high | Defense Evasion | Kernel driver without a valid signature | T1014 Rootkit, T1553 Subvert Trust Controls |
| DRV-002 | high | Privilege Escalation | Known vulnerable driver present (BYOVD) | T1068 Exploitation for Privilege Escalation, T1562.001 Disable or Modify Tools |
| DRV-003 | critical | Defense Evasion | Kernel driver loaded from a user-writable location | T1014 Rootkit, T1068 Exploitation for Privilege Escalation |
| EVT-001 | high | Defense Evasion | Event log cleared | T1070.001 Clear Windows Event Logs |
| EVT-002 | medium | Persistence | Local user account created | T1136.001 Local Account |
| EVT-003 | high | Privilege Escalation | Member added to a privileged group | T1098 Account Manipulation |
| EVT-004 | high | Credential Access | Password brute force | T1110 Brute Force |
| EVT-005 | critical | Credential Access | Successful logon after brute force | T1110 Brute Force, T1078 Valid Accounts |
| EVT-006 | medium | Lateral Movement | Remote logon from an external IP address | T1021.001 Remote Desktop Protocol, T1133 External Remote Services |
| EVT-007 | medium | Persistence | Service installed | T1543.003 Windows Service, T1569.002 Service Execution |
| EVT-008 | medium | Persistence | Scheduled task created | T1053.005 Scheduled Task |
| EVT-009 | high | Execution | Defender detected malware | T1204 User Execution |
| EVT-010 | high | Defense Evasion | Defender protection disabled or reconfigured | T1562.001 Disable or Modify Tools |
| EVT-011 | high | Persistence | WMI permanent event consumer registered | T1546.003 WMI Event Subscription |
| EVT-012 | medium | Defense Evasion | BITS job downloading from an external URL | T1197 BITS Jobs |
| EVT-013 | low | Lateral Movement | RDP authentication accepted | T1021.001 Remote Desktop Protocol |
| EZ-001 | high | Execution | Known attacker tool executed (execution artifact) | T1588.002 Tool, T1204 User Execution |
| EZ-002 | medium | Execution | Executable from a user-writable path ran (execution artifact) | T1204.002 Malicious File |
| INT-001 | critical | Integrity | Evidence file hash does not match manifest |  |
| INT-002 | medium | Integrity | Evidence file listed in manifest is missing |  |
| INT-003 | info | Integrity | Artifact collection failed |  |
| INT-004 | critical | Integrity | ZIP hash does not match its .sha256 |  |
| NET-001 | high | Command and Control | LOLBin / script host with an external connection | T1071 Application Layer Protocol, T1218 System Binary Proxy Execution |
| NET-002 | high | Command and Control | Process from user-writable path with an external connection | T1071 Application Layer Protocol |
| NET-003 | medium | Command and Control | Connection on a port commonly used by C2/tunnels | T1571 Non-Standard Port |
| NET-004 | low | Command and Control | Unsigned or user-writable process listening on all interfaces | T1571 Non-Standard Port |
| NET-005 | medium | Command and Control | DNS cache entry for tunnelling / dynamic DNS / paste site | T1071.004 DNS, T1568 Dynamic Resolution, T1102 Web Service |
| NET-006 | high | Command and Control | netsh port proxy configured | T1090 Proxy |
| NET-007 | low | Command and Control | System proxy configured | T1090 Proxy |
| PROC-001 | high | Execution | System process running from an unexpected path | T1036.005 Match Legitimate Name or Location |
| PROC-002 | high | Execution | System process with unexpected parent | T1036 Masquerading, T1055 Process Injection |
| PROC-003 | high | Execution | Process name imitates a system process | T1036.005 Match Legitimate Name or Location |
| PROC-004 | high | Initial Access | Office / document reader spawned a shell or LOLBin | T1566.001 Spearphishing Attachment, T1204.002 Malicious File |
| PROC-005 | critical | Persistence | Web server process spawned a shell | T1505.003 Web Shell, T1190 Exploit Public-Facing Application |
| PROC-006 | high | Execution | Unsigned process running from a user-writable location | T1204.002 Malicious File, T1036 Masquerading |
| PROC-007 | medium | Defense Evasion | Process image signature invalid | T1036.001 Invalid Code Signature, T1553.002 Code Signing |
| PROC-008 | high | Execution | Known attacker / dual-use tool running | T1588.002 Tool |
| PROC-009 | high | Defense Evasion | Multiple instances of a single-instance system process | T1036.005 Match Legitimate Name or Location |
| RB-001 | low | Defense Evasion | Executable, script or archive deleted to the Recycle Bin | T1070.004 File Deletion |
| RUN-001 | high | Persistence | Run key / startup entry points to user-writable path or suspicious command | T1547.001 Registry Run Keys / Startup Folder |
| RUN-002 | high | Persistence | Image File Execution Options debugger / SilentProcessExit monitor | T1546.012 Image File Execution Options Injection |
| RUN-003 | high | Persistence | AppInit_DLLs / AppCertDlls configured | T1546.010 AppInit DLLs, T1546.009 AppCert DLLs |
| RUN-004 | high | Persistence | Winlogon Shell / Userinit modified | T1547.004 Winlogon Helper DLL |
| RUN-005 | high | Credential Access | Non-default LSA authentication/security/notification package | T1547.002 Authentication Package, T1547.005 Security Support Provider, T1556.002 Password Filter DLL |
| RUN-006 | high | Persistence | Session Manager BootExecute modified | T1547.001 Registry Run Keys / Startup Folder |
| RUN-007 | high | Persistence | Command Processor AutoRun / logon script / CLR profiler | T1546 Event Triggered Execution, T1037.001 Logon Script (Windows), T1574.012 COR_PROFILER |
| RUN-008 | medium | Persistence | Item in a Startup folder | T1547.001 Registry Run Keys / Startup Folder |
| RUN-009 | high | Persistence | Executable file association hijacked | T1546.001 Change Default File Association |
| RUN-010 | medium | Persistence | Non-default netsh helper DLL | T1546.007 Netsh Helper DLL |
| SVC-001 | high | Persistence | Service binary in a user-writable location | T1543.003 Windows Service |
| SVC-002 | medium | Persistence | Unsigned service binary | T1543.003 Windows Service |
| SVC-003 | high | Persistence | ServiceDll outside the Windows system directories | T1543.003 Windows Service, T1574 Hijack Execution Flow |
| SVC-004 | medium | Defense Evasion | Service present in registry but hidden from the SCM | T1564 Hide Artifacts, T1543.003 Windows Service |
| SVC-005 | low | Privilege Escalation | Unquoted service path containing spaces | T1574.009 Path Interception by Unquoted Path |
| SVC-006 | high | Persistence | Service launches a script interpreter | T1543.003 Windows Service, T1059 Command and Scripting Interpreter |
| SW-001 | medium | Command and Control | Remote access software present | T1219 Remote Access Software |
| TASK-001 | high | Persistence | Scheduled task runs from a user-writable path or suspicious command | T1053.005 Scheduled Task |
| TASK-002 | medium | Persistence | Hidden scheduled task | T1053.005 Scheduled Task, T1564 Hide Artifacts |
| TASK-003 | high | Defense Evasion | Task XML on disk but missing from the live Task Scheduler | T1053.005 Scheduled Task, T1564 Hide Artifacts |
| TASK-004 | medium | Persistence | Task runs a script interpreter as SYSTEM | T1053.005 Scheduled Task, T1059 Command and Scripting Interpreter |
| WMI-001 | critical | Persistence | WMI command-line / script event consumer | T1546.003 WMI Event Subscription |
| WMI-002 | medium | Persistence | WMI event subscription present | T1546.003 WMI Event Subscription |
