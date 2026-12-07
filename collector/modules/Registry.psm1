# WinTriage - Registry.psm1
# Registry hives ("method": "hive").
#   1. native export: reg.exe save <key>  (when the hive is loaded: SAM/SYSTEM/SOFTWARE/SECURITY/DEFAULT,
#      HKU\<SID> and HKU\<SID>_Classes of logged-on users)
#   2. otherwise the file chain from Files.psm1 (direct copy -> VSS -> raw NTFS)
#   3. transaction logs (.LOG1/.LOG2) are always collected as files
#   -RawHives additionally collects the on-disk hive next to the reg-save copy (keeps slack/deleted cells).
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

function ConvertTo-WTRegistryProviderPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Key)
    if ($Key -match '^HKLM\\(.+)$') { return 'Registry::HKEY_LOCAL_MACHINE\' + $Matches[1] }
    if ($Key -match '^HKU\\(.+)$') { return 'Registry::HKEY_USERS\' + $Matches[1] }
    return ''
}

function Test-WTRegistryKeyLoaded {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Key)
    $p = ConvertTo-WTRegistryProviderPath -Key $Key
    if (-not $p) { return $false }
    return [bool](Test-Path -LiteralPath $p)
}

function Save-WTRegistryHive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Destination,
        [int]$TimeoutSec = 600
    )
    if ($Key -notmatch '^(HKLM|HKU)\\[A-Za-z0-9_.\-]+$') { throw "Refusing unexpected registry key '$Key'" }
    if ($Destination.Contains('"')) { throw 'Invalid destination path' }
    $reg = Join-Path -Path $env:SystemRoot -ChildPath 'System32\reg.exe'
    $r = Invoke-WTProcess -FilePath $reg -ArgumentList ('save "{0}" "{1}" /y' -f $Key, $Destination) -TimeoutSec $TimeoutSec
    if ($r.TimedOut) { throw "reg save timed out after $TimeoutSec s" }
    if ($r.ExitCode -ne 0) { throw ('reg save failed (exit {0}): {1}' -f $r.ExitCode, ($r.StdErr + ' ' + $r.StdOut).Trim()) }
    if (-not [IO.File]::Exists($Destination)) { throw 'reg save reported success but no file was written' }
}

function Invoke-WTHiveArtifact {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $max = Get-WTEffectiveMaxSize -Ctx $Ctx -Artifact $Artifact
    $any = $false
    foreach ($prof in (Get-WTArtifactProfile -Ctx $Ctx -Artifact $Artifact)) {
        $hivePath = Resolve-WTPlaceholder -Template $Artifact.hive_path -UserProfile $prof
        if (-not [IO.File]::Exists((Get-WTLongPath -Path $hivePath))) { continue }
        $any = $true

        # S-1-5-18's HKU key is the DEFAULT hive, not systemprofile\NTUSER.DAT -> never reg save it.
        $key = ''
        if ($Artifact.key) {
            if ($null -eq $prof) {
                $key = $Artifact.key
            } elseif ($prof.Sid -and $prof.Sid -match '^S-1-[0-9-]+$' -and $prof.Sid -ne 'S-1-5-18') {
                $key = Resolve-WTPlaceholder -Template $Artifact.key -UserProfile $prof
            }
        }

        $destRel = Get-WTDestRelativePath -SourcePath $hivePath -UserProfile $prof
        $prior = @()
        $saved = $false
        if ($key -and -not $Ctx.DryRun -and -not $Ctx.CollectedSources.ContainsKey($hivePath) -and (Test-WTRegistryKeyLoaded -Key $key)) {
            $res = New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source $hivePath -Dest $destRel
            Set-WTResultTime -Result $res -Times (Get-WTFileTime -Path $hivePath)
            $rel = Get-WTUniqueDestination -Ctx $Ctx -DestRelative $destRel
            $destFull = Join-Path -Path $Ctx.CaseRoot -ChildPath $rel
            try {
                New-WTDirectory -Path ([IO.Path]::GetDirectoryName($destFull))
                Save-WTRegistryHive -Key $key -Destination $destFull -TimeoutSec $Artifact.timeout_sec
                $res.dest_path = $rel
                $res.status = 'collected'
                $res.method = 'reg_save'
                $res.note = "reg save $key (OS-consistent hive; deleted cells/slack not preserved - use -RawHives for the on-disk copy)"
                $Ctx.CollectedSources[$hivePath] = $true
                $saved = $true
                $res
            } catch {
                $prior = @('reg_save: ' + (Get-WTErrorMessage $_))
                Remove-WTPartialFile -Path $destFull
            }
        }

        if (-not $saved) {
            if (-not $Ctx.CollectedSources.ContainsKey($hivePath)) {
                Copy-WTFile -Ctx $Ctx -Artifact $Artifact -Source $hivePath -DestRelative $destRel -MaxBytes $max -PriorErrors $prior
            }
        } elseif ($Ctx.RawHives) {
            $idx = $destRel.LastIndexOf('\')
            $rawRel = $destRel.Substring(0, $idx) + '\_raw_on_disk' + $destRel.Substring($idx)
            Copy-WTFile -Ctx $Ctx -Artifact $Artifact -Source $hivePath -DestRelative $rawRel -MaxBytes $max
        }

        foreach ($lp in $Artifact.log_paths) {
            $pattern = Resolve-WTPlaceholder -Template ([string]$lp) -UserProfile $prof
            foreach ($f in @(Expand-WTPathPattern -Pattern $pattern)) {
                if ($Ctx.CollectedSources.ContainsKey($f)) { continue }
                Copy-WTFile -Ctx $Ctx -Artifact $Artifact -Source $f -DestRelative (Get-WTDestRelativePath -SourcePath $f -UserProfile $prof) -MaxBytes $max
            }
        }
    }
    if (-not $any) {
        New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source $Artifact.hive_path -Status 'skipped_absent' -ErrorMessage 'hive file not present'
    }
}

Export-ModuleMember -Function '*-WT*'
