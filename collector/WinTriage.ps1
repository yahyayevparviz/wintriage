#Requires -Version 5.1
<#
.SYNOPSIS
    WinTriage - single-command live-response triage collector for a suspected-compromised Windows host.

.DESCRIPTION
    Collects volatile data first, then registry hives, event logs, NTFS metadata ($MFT, $UsnJrnl:$J,
    $LogFile), execution, persistence and user-activity artifacts. Every file is hashed (SHA256 + MD5),
    original MACB timestamps are recorded in manifest.csv, every action is logged to collection_log.jsonl,
    and the case folder is packed into one ZIP whose SHA256 is printed and written to <zip>.sha256.

    Locked files: native export (reg save / wevtutil epl) -> Volume Shadow Copy -> raw NTFS read.

    Artifact definitions live in config/artifacts.json (embedded in the EXE build).

.PARAMETER OutputPath
    Folder that receives the case folder and ZIP. Must NOT be on the system (evidence) volume unless -Force.

.PARAMETER CaseId
    Case identifier used in folder/ZIP names. Allowed: letters, digits, '.', '_', '-' (max 64).

.PARAMETER Examiner
    Examiner name recorded in host_info.json and the log.

.PARAMETER Profile
    Quick (volatile + hives + core event logs + execution, target < 5 min) or Full (everything).

.PARAMETER Include
    Collect only these artifact ids (wildcards allowed). Ignores the profile. See -ListArtifacts.

.PARAMETER Exclude
    Skip these artifact ids (wildcards allowed).

.PARAMETER ListArtifacts
    Print all artifact definitions and exit. Does not require administrator rights.

.PARAMETER DryRun
    Show what would be collected and the sizes. Copies nothing, writes nothing.

.PARAMETER IncludeSensitive
    Also collect browser Login Data/Cookies, DPAPI master keys and credential vaults (off by default).

.PARAMETER MaxFileSizeMB
    Global per-file size cap (0 = only the per-artifact caps from artifacts.json apply).

.PARAMETER NoZip
    Keep the case folder only, do not create the ZIP.

.PARAMETER NoReport
    Do not write report.html.

.PARAMETER NoVss
    Never create a Volume Shadow Copy (locked files go straight to the raw NTFS reader).

.PARAMETER NoRawNtfs
    Never open the volume for raw reads ($MFT/$J/$LogFile are then skipped).

.PARAMETER RawHives
    Also collect the on-disk copy of hives saved with reg save (keeps deleted cells / slack space).

.PARAMETER MemDumpTool
    Path to a memory acquisition tool you supply (e.g. winpmem). It is run FIRST. Never bundled.

.PARAMETER MemDumpArguments
    Argument template for -MemDumpTool; {output} is replaced with the quoted output file path.

.PARAMETER Force
    Allow -OutputPath on the system volume (changes evidence; documented in the log).

.PARAMETER ConfigPath
    Use an alternative artifacts.json.

.EXAMPLE
    .\WinTriage.ps1 -OutputPath E:\Evidence -CaseId IR-2026-001 -Examiner "J. Doe"

.EXAMPLE
    .\WinTriage.ps1 -OutputPath E:\Evidence -CaseId IR-2026-001 -Profile Full -MemDumpTool E:\tools\winpmem_mini_x64.exe

.EXAMPLE
    .\WinTriage.ps1 -DryRun -Profile Full

.NOTES
    Author : Parviz Yahyayev <parvizyahyayev@gmail.com>
    License: MIT
    For authorized incident response and forensic use only.
#>
[CmdletBinding()]
param(
    [string]$OutputPath,

    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$CaseId = 'CASE',

    [ValidateLength(0, 128)]
    [string]$Examiner = '',

    [Alias('Profile')]
    [ValidateSet('Quick', 'Full')]
    [string]$CollectionProfile = 'Quick',

    [string[]]$Include = @(),
    [string[]]$Exclude = @(),
    [switch]$ListArtifacts,
    [switch]$DryRun,
    [switch]$IncludeSensitive,

    [ValidateRange(0, 1048576)]
    [int]$MaxFileSizeMB = 0,

    [switch]$NoZip,
    [switch]$NoReport,
    [switch]$NoVss,
    [switch]$NoRawNtfs,
    [switch]$RawHives,
    [string]$MemDumpTool = '',
    [string]$MemDumpArguments = '{output}',
    [switch]$Force,
    [string]$ConfigPath = ''
)

#region WT-BUNDLE-INSERT
# build/Build-Exe.ps1 inserts the modules, the C# source and artifacts.json here for the EXE build.
#endregion WT-BUNDLE-INSERT

$wtStartUtc = [DateTime]::UtcNow
$wtStopwatch = [Diagnostics.Stopwatch]::StartNew()

function Exit-WTFatal {
    param([string]$Message, [int]$Code = 1)
    Write-Host ('[!] ' + $Message) -ForegroundColor Red
    exit $Code
}

# ------------------------------------------------------------------------------------------- engine
if (-not $script:WTBundled) {
    foreach ($m in @('Common', 'Vss', 'Files', 'Registry', 'EventLogs', 'NtfsRaw', 'Volatile', 'Report')) {
        try {
            Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath ('modules\{0}.psm1' -f $m)) -Force -DisableNameChecking -ErrorAction Stop
        } catch {
            Exit-WTFatal -Message ('Failed to load module {0}: {1}' -f $m, $_.Exception.Message)
        }
    }
    $wtConfigJson = [IO.File]::ReadAllText((Join-Path -Path $PSScriptRoot -ChildPath 'config\artifacts.json'))
    $wtNativeSource = [IO.File]::ReadAllText((Join-Path -Path $PSScriptRoot -ChildPath 'src\NtfsReader.cs'))
} else {
    $wtConfigJson = $script:WTEmbeddedConfig
    $wtNativeSource = $script:WTEmbeddedNative
}
if ($ConfigPath) {
    if (-not [IO.File]::Exists($ConfigPath)) { Exit-WTFatal -Message "ConfigPath not found: $ConfigPath" }
    $wtConfigJson = [IO.File]::ReadAllText($ConfigPath)
}

try {
    $wtConfig = Import-WTConfig -Json $wtConfigJson
} catch {
    Exit-WTFatal -Message $_.Exception.Message
}

if ($ListArtifacts) {
    Show-WTArtifactList -Artifacts $wtConfig.Artifacts
    exit 0
}

# ------------------------------------------------------------------------------------ preconditions
if (-not (Test-WTIsWindows)) { Exit-WTFatal -Message 'WinTriage runs on Windows only.' }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Exit-WTFatal -Message 'Run WinTriage from 64-bit PowerShell (32-bit hosts see a redirected System32 and miss artifacts).'
}
if (-not (Test-WTAdmin)) {
    Exit-WTFatal -Message 'WinTriage must run elevated. Right-click PowerShell -> "Run as administrator" and try again.' -Code 2
}

$idPattern = '^[a-z0-9_*?]+$'
$Include = @($Include | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$Exclude = @($Exclude | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($i in @($Include + $Exclude)) {
    if ($i -notmatch $idPattern) { Exit-WTFatal -Message "Invalid artifact id pattern '$i' (allowed: a-z 0-9 _ * ?)" }
}
$Examiner = [regex]::Replace($Examiner, '[\x00-\x1F\x7F]', '')

$outFull = ''
if (-not $DryRun) {
    if (-not $OutputPath) { Exit-WTFatal -Message '-OutputPath is required (use -DryRun to only preview).' }
    try { $outFull = [IO.Path]::GetFullPath($OutputPath) } catch { Exit-WTFatal -Message "Invalid -OutputPath: $($_.Exception.Message)" }
    if (Test-WTPathOnVolume -Path $outFull -Volume $env:SystemDrive) {
        if (-not $Force) {
            Exit-WTFatal -Code 3 -Message ("-OutputPath {0} is on the system volume {1} (the evidence). Use an external/USB/network location, or add -Force to accept writing to the evidence volume." -f $outFull, $env:SystemDrive)
        }
        Write-Host ('[!] WARNING: writing to the evidence volume {0} (-Force). This overwrites unallocated space and changes $MFT/$UsnJrnl.' -f $env:SystemDrive) -ForegroundColor Yellow
    }
}
if ($IncludeSensitive) {
    Write-Host '[!] -IncludeSensitive: browser credential/cookie stores, DPAPI master keys and credential vaults WILL be collected.' -ForegroundColor Yellow
    Write-Host '    Handle the evidence as credential material (encrypt at rest, restrict access).' -ForegroundColor Yellow
}

$selection = @(Select-WTArtifact -Artifacts $wtConfig.Artifacts -CollectionProfile $CollectionProfile -Include $Include -Exclude $Exclude -IncludeSensitive:$IncludeSensitive)
if (@($selection | Where-Object { $_.Selected }).Count -eq 0 -and -not $MemDumpTool) { Exit-WTFatal -Message 'No artifacts selected. Check -Include/-Exclude (see -ListArtifacts).' }
foreach ($i in $Include) {
    if (-not @($wtConfig.Artifacts | Where-Object { $_.id -like $i })) { Write-Host "[!] -Include '$i' matches no artifact id" -ForegroundColor Yellow }
}

# ------------------------------------------------------------------------------------------ context
$wtProfiles = @(Get-WTUserProfile)
$caseName = '{0}_{1}_{2}' -f (ConvertTo-WTSafeName -Name $env:COMPUTERNAME), $CaseId, $wtStartUtc.ToString('yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture)
$caseRoot = ''
if (-not $DryRun) {
    $caseRoot = Join-Path -Path $outFull -ChildPath $caseName
    if ([IO.Directory]::Exists($caseRoot)) { Exit-WTFatal -Message "Case folder already exists: $caseRoot" }
}
$ctx = New-WTContext -CaseRoot $caseRoot -CaseId $CaseId -Examiner $Examiner -CollectionProfile $CollectionProfile `
    -MaxFileSizeMB $MaxFileSizeMB -DryRun:$DryRun -NoVss:$NoVss -NoRawNtfs:$NoRawNtfs -RawHives:$RawHives `
    -IncludeSensitive:$IncludeSensitive -UserProfiles $wtProfiles
try {
    Initialize-WTOutput -Ctx $ctx
} catch {
    Exit-WTFatal -Message ("Cannot create case folder {0}: {1}" -f $caseRoot, $_.Exception.Message)
}

$wtParams = @{}
foreach ($k in $PSBoundParameters.Keys) { $wtParams[$k] = [string]$PSBoundParameters[$k] }

Write-Host ''
Write-Host ('  WinTriage {0} - Windows DFIR triage collector' -f (Get-WTToolVersion)) -ForegroundColor Cyan
Write-Host ('  Host {0} | Case {1} | Profile {2} | Examiner {3}' -f $env:COMPUTERNAME, $CaseId, $CollectionProfile, $Examiner)
Write-Host ('  Profiles found: {0} | Artifacts selected: {1}' -f $wtProfiles.Count, @($selection | Where-Object { $_.Selected }).Count)
if ($DryRun) { Write-Host '  Mode: DRY RUN (nothing is copied)' -ForegroundColor Yellow } else { Write-Host ('  Output: {0}' -f $caseRoot) }
Write-Host ''

Write-WTLog -Ctx $ctx -EventName 'run_start' -Message 'WinTriage started' -Data @{ parameters = $wtParams; tool_version = (Get-WTToolVersion); bundled = [bool]$script:WTBundled }

# ------------------------------------------------------------------------------------------ collect
$wtHostInfo = $null
try {
    Invoke-WTWithVssCleanup -Ctx $ctx -ScriptBlock {
        if (-not $DryRun) {
            try {
                Initialize-WTNative -Source $wtNativeSource -TempRoot $caseRoot
                $backup = [WinTriage.Privilege]::Enable('SeBackupPrivilege')
                Write-WTLog -Ctx $ctx -EventName 'native_ready' -Message ('SeBackupPrivilege enabled: {0}' -f $backup)
            } catch {
                Write-Host ('[!] Native helpers failed to load ({0}). Locked files and raw NTFS artifacts will fail.' -f $_.Exception.Message) -ForegroundColor Yellow
                Write-WTLog -Ctx $ctx -Level 'ERROR' -EventName 'native_error' -Message (Get-WTErrorMessage $_)
            }

            # 1. memory (most volatile) - only when the examiner supplies a tool
            if ($MemDumpTool) {
                Write-Host '[*] Acquiring memory with the supplied tool (this can take a while)...' -ForegroundColor Cyan
                foreach ($r in @(Invoke-WTMemoryDump -Ctx $ctx -ToolPath $MemDumpTool -ArgumentTemplate $MemDumpArguments)) { Complete-WTResult -Ctx $ctx -Result $r }
            }

            # 2. host identity
            $script:wtHostInfo = Get-WTHostInfo -Ctx $ctx -Parameters $wtParams
            [IO.File]::WriteAllText((Join-Path -Path $caseRoot -ChildPath 'host_info.json'), (ConvertTo-Json -InputObject $script:wtHostInfo -Depth 6), (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
        }

        # 3. artifacts in order of volatility (order field in artifacts.json)
        Invoke-WTCollection -Ctx $ctx -Selection $selection
    }
} finally {
    Close-WTNtfsVolume -Ctx $ctx
    if ($null -ne $ctx.Runspace) {
        try { $ctx.Runspace.Dispose() } catch { Write-Verbose 'runspace dispose failed' }
    }
}
$wtStopwatch.Stop()

if ($DryRun) {
    Show-WTDryRunSummary -Ctx $ctx
    exit 0
}

# ------------------------------------------------------------------------------------------ finish
$wtEndUtc = [DateTime]::UtcNow
if ($null -eq $wtHostInfo) { $wtHostInfo = [ordered]@{ hostname = $env:COMPUTERNAME; case_id = $CaseId } }
$wtHostInfo['collection_end_utc'] = ConvertTo-WTIsoUtc -Value $wtEndUtc
$wtHostInfo['duration_seconds'] = [int]$wtStopwatch.Elapsed.TotalSeconds
$wtHostInfo['summary'] = $ctx.Stats
[IO.File]::WriteAllText((Join-Path -Path $caseRoot -ChildPath 'host_info.json'), (ConvertTo-Json -InputObject $wtHostInfo -Depth 6), (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))

if (-not $NoReport) {
    try {
        Write-WTHtmlReport -Ctx $ctx -HostInfo $wtHostInfo -Path (Join-Path -Path $caseRoot -ChildPath 'report.html')
    } catch {
        Write-Host ('[!] report.html failed: {0}' -f $_.Exception.Message) -ForegroundColor Yellow
    }
}
Write-WTLog -Ctx $ctx -EventName 'run_end' -DurationMs $wtStopwatch.ElapsedMilliseconds -Message 'collection finished' -Data @{ stats = $ctx.Stats }

$wtZip = ''
$wtZipHash = ''
if (-not $NoZip) {
    try {
        Write-Host '[*] Creating evidence ZIP...' -ForegroundColor Cyan
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $wtZip = $caseRoot + '.zip'
        [IO.Compression.ZipFile]::CreateFromDirectory($caseRoot, $wtZip, [IO.Compression.CompressionLevel]::Optimal, $true)
        $wtZipHash = (Get-WTFileHash -Path $wtZip -NoMd5).SHA256
        [IO.File]::WriteAllText($wtZip + '.sha256', ('{0}  {1}' -f $wtZipHash, [IO.Path]::GetFileName($wtZip)) + "`r`n", [Text.Encoding]::ASCII)
        Write-WTLog -Ctx $ctx -EventName 'zip_created' -Message $wtZip -Data @{ sha256 = $wtZipHash }
    } catch {
        Write-Host ('[!] ZIP creation failed: {0}. The case folder is intact.' -f $_.Exception.Message) -ForegroundColor Red
        $wtZip = ''
    }
}

Write-WTSummary -Ctx $ctx -Duration $wtStopwatch.Elapsed -ZipPath $wtZip -ZipHash $wtZipHash
exit 0
