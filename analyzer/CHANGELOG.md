# Changelog

## [0.1.0] - unreleased
### Added
- `wta analyze` for WinTriage case folders and ZIPs (with `.sha256` verification and safe extraction).
- 11 analyzers: integrity, processes, network, services/drivers, persistence (tasks incl. on-disk XML, WMI, autoruns, Startup),
  accounts, defenses (Defender/firewall/hosts/RMM tools), event logs (python-evtx or EvtxECmd CSV), PowerShell history,
  browsers (Chromium/Firefox), Recycle Bin, EZ Tools execution artifacts.
- 103 rules with severity and MITRE ATT&CK mapping. Command-line and list data are JSON-driven, with allowlist support.
- Self-contained HTML report (CSP-pinned inline script, filterable findings, ATT&CK table, timeline, detail tables), JSON and CSV exports.
- `wta demo` synthetic compromised host, `wta rules` catalog, `--fail-on` exit code for automation.
- 169 pytest tests including false-positive baseline, XSS, zip-slip, XML entity, evidence-immutability tests.
