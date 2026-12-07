# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/), versioning: SemVer.

## [1.0.0] - unreleased

### Added
- Single-command collector `WinTriage.ps1` (Windows PowerShell 5.1, no external modules) and `build/Build-Exe.ps1` (ps2exe bundle -> `WinTriage.exe`).
- 60 config-driven artifact definitions in `config/artifacts.json` covering all 44 required items plus optional 45-49; memory-acquisition hook (`-MemDumpTool`, item 50).
- Locked-file chain: native export (`reg save`, `wevtutil epl`) -> Volume Shadow Copy (auto-deleted) -> raw NTFS reader (C#, `src/NtfsReader.cs`).
- Raw `$MFT`, `$LogFile`, `$Extend\$UsnJrnl:$J` (sparse ranges omitted) collection.
- Chain of custody: `manifest.csv` (SHA256, MD5, MACB UTC, method, status), `collection_log.jsonl`, `host_info.json`, ZIP + `.sha256`, `report.html`.
- Per-artifact runspace isolation with timeouts; Quick/Full profiles; `-Include/-Exclude/-DryRun/-ListArtifacts/-IncludeSensitive/-MaxFileSizeMB/-NoZip`.
- Pester 5 test suite (config schema, selection, path expansion, manifest/hashing, per-user iteration, VSS cleanup with mocks).

### Status
- Not yet executed on Windows. See `docs/TESTING.md` for the VM validation plan.
