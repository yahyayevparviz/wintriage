# Dot-sourced by every *.Tests.ps1 (inside BeforeAll). Imports all engine modules.
$RepoRoot = Split-Path -Parent $PSScriptRoot
foreach ($m in @('Common', 'Vss', 'Files', 'Registry', 'EventLogs', 'NtfsRaw', 'Volatile', 'Report')) {
    Import-Module -Name (Join-Path -Path (Join-Path -Path $RepoRoot -ChildPath 'modules') -ChildPath ($m + '.psm1')) -Force -DisableNameChecking
}
