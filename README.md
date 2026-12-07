# WinTriage

**Windows incident-response triage, end to end: collect evidence on a suspect host, then analyze it offline into one HTML report.**

```
 suspect host                         evidence package                         analyst machine
 collector/WinTriage.ps1 (or .exe) ─► HOST_CASE_<UTC>.zip (+ .sha256) ─► analyzer: wta analyze ─► report.html (+ .json / .csv)
```

| Part | Folder | Language | What it does |
|---|---|---|---|
| **Collector** | [`collector/`](collector) | PowerShell 5.1 (+ EXE) | Collects 60 forensic artifacts in order of volatility (live state, registry hives, event logs, `$MFT`/`$UsnJrnl`/`$LogFile`, persistence, user activity), handles locked files, and hashes every file for chain of custody. No installs on the target. |
| **Analyzer** | [`analyzer/`](analyzer) | Python 3.11+ | Verifies evidence integrity, runs 100+ detection rules mapped to MITRE ATT&CK, builds a merged timeline, and writes one self-contained offline HTML report. |

> ⚠️ **Authorized use only.** For incident responders and forensic examiners working on systems they are authorized to examine.
> Every finding is a lead for an analyst, not a verdict.

## Quick start

**1. Collect** (elevated Windows PowerShell 5.1 on the suspect host):
```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
E:\wintriage\collector\WinTriage.ps1 -OutputPath E:\Evidence -CaseId IR-2026-001 -Examiner "J. Doe"
```

**2. Analyze** (any OS, on your analyst machine):
```bash
pip install ./analyzer
wta analyze E:/Evidence/WS01_IR-2026-001_<UTC>.zip -o ws01.html
```

No Windows host? `wta demo ./demo` builds a fictitious compromised host and analyzes it.
Sample output: [`analyzer/docs/sample/demo_report.html`](analyzer/docs/sample/demo_report.html).

## Documentation

- Collector: [README](collector/README.md) · [artifacts](collector/docs/ARTIFACTS.md) · [testing](collector/docs/TESTING.md) · [security review](collector/docs/SECURITY_REVIEW.md)
- Analyzer: [README](analyzer/README.md) · [rule catalog](analyzer/docs/RULES.md)

## License

MIT, see [LICENSE](LICENSE).
