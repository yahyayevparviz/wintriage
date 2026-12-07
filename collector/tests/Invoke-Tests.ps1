<#
.SYNOPSIS
    Runs PSScriptAnalyzer and the Pester suite. Works with pwsh on Linux/macOS and Windows PowerShell 5.1.
.EXAMPLE
    pwsh ./tests/Invoke-Tests.ps1
#>
[CmdletBinding()]
param([switch]$SkipLint)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$failed = $false

if (-not $SkipLint) {
    if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) { throw 'Install-Module PSScriptAnalyzer -Scope CurrentUser' }
    Import-Module PSScriptAnalyzer
    $settings = Join-Path -Path $root -ChildPath 'PSScriptAnalyzerSettings.psd1'
    $targets = @(
        (Join-Path -Path $root -ChildPath 'WinTriage.ps1'),
        (Join-Path -Path $root -ChildPath 'modules'),
        (Join-Path -Path $root -ChildPath 'build')
    )
    $findings = foreach ($t in $targets) { Invoke-ScriptAnalyzer -Path $t -Recurse -Settings $settings }
    if (@($findings).Count -gt 0) {
        $findings | Format-Table -AutoSize RuleName, Severity, ScriptName, Line, Message | Out-String -Width 250 | Write-Host
        Write-Host ("PSScriptAnalyzer: {0} finding(s)" -f @($findings).Count) -ForegroundColor Red
        $failed = $true
    } else {
        Write-Host 'PSScriptAnalyzer: clean' -ForegroundColor Green
    }
}

$pester = Get-Module -ListAvailable -Name Pester | Sort-Object Version -Descending | Select-Object -First 1
if ($null -eq $pester -or $pester.Version.Major -lt 5) { throw 'Pester 5+ required: Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck' }
Import-Module Pester -MinimumVersion 5.0.0
$cfg = New-PesterConfiguration
$cfg.Run.Path = $PSScriptRoot
$cfg.Run.PassThru = $true
$cfg.Output.Verbosity = 'Detailed'
$result = Invoke-Pester -Configuration $cfg
if ($result.FailedCount -gt 0) { $failed = $true }

if ($failed) { exit 1 }
exit 0
