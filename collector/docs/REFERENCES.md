# References and license notes

WinTriage was written from scratch. The projects below were used as **design references only** (which artifacts
matter, common collection patterns). No code, target files or text was copied from them. Artifact *locations*
(e.g. `C:\Windows\Prefetch\*.pf`) are facts about Windows, not copyrightable expression.

| Reference | What was taken (ideas only) | License (from memory, **verify before publishing**) | Flag |
|---|---|---|---|
| KAPE target definitions (EricZimmerman/KapeFiles) | artifact coverage checklist; idea of "targets" as data | MIT (KapeFiles repo). KAPE itself is closed-source freeware | none |
| CyLR (orlikoski/CyLR) | single-binary live collector producing a ZIP | Apache-2.0 | none |
| Velociraptor `Windows.KapeFiles.Targets` | locked-file strategy (raw NTFS fallback), sparse `$J` handling | **AGPL-3.0** | ⚠️ copyleft: deliberately nothing copied, not even artifact YAML. Keep it that way |
| DFIR-ORC (DFIR-ORC/dfir-orc) | config-driven collection, per-file hashing, chain of custody | LGPL-2.1 | none |
| SANS "Windows Forensic Analysis" poster | artifact categories and forensic value wording | © SANS, reference only | do not reproduce poster content/graphics |
| MITRE ATT&CK | technique IDs in ARTIFACTS.md | ATT&CK Terms of Use (attribution required) | add "© MITRE" attribution in README |
| NTFS on-disk format (public documentation: boot sector, FILE records, data runs, $ATTRIBUTE_LIST, INDX) | basis of `src/NtfsReader.cs` | public specifications | none |

Note: these licenses were not re-checked online for this version. Open each repository's LICENSE file and confirm
before the first public release.
