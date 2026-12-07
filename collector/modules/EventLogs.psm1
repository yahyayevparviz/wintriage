# WinTriage - EventLogs.psm1
# Event logs ("method": "evtx").
#   1. native export: wevtutil epl <channel>  (consistent copy of a live, locked log)
#   2. fallback: file chain on the .evtx (direct copy -> VSS -> raw NTFS)
#   channels: ["*"] = every channel with records, then every remaining *.evtx file in winevt\Logs.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

function Export-WTEventLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Channel,
        [Parameter(Mandatory)][string]$Destination,
        [int]$TimeoutSec = 900
    )
    if ($Channel -match '["\r\n]' -or $Destination.Contains('"')) { throw 'Invalid channel or destination' }
    $exe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\wevtutil.exe'
    # Export to a neutral temp name first: channel file names contain '%4', which we never want on a command line.
    $dir = [IO.Path]::GetDirectoryName($Destination)
    $tmp = Join-Path -Path $dir -ChildPath ('_wt_epl_{0}.evtx' -f [guid]::NewGuid().ToString('N'))
    try {
        $r = Invoke-WTProcess -FilePath $exe -ArgumentList ('epl "{0}" "{1}" /ow:true' -f $Channel, $tmp) -TimeoutSec $TimeoutSec
        if ($r.TimedOut) { throw "wevtutil epl timed out after $TimeoutSec s" }
        if ($r.ExitCode -ne 0) { throw ('wevtutil epl failed (exit {0}): {1}' -f $r.ExitCode, ($r.StdErr + ' ' + $r.StdOut).Trim()) }
        if (-not [IO.File]::Exists($tmp)) { throw 'wevtutil reported success but no file was written' }
        [IO.File]::Move((Get-WTLongPath -Path $tmp), (Get-WTLongPath -Path $Destination))
    } finally {
        Remove-WTPartialFile -Path $tmp
    }
}

function Get-WTEventChannel {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)
    return (Get-WinEvent -ListLog $Name -ErrorAction Stop)
}

function Invoke-WTEvtxArtifact {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $max = Get-WTEffectiveMaxSize -Ctx $Ctx -Artifact $Artifact
    $all = ($Artifact.channels -contains '*')
    $logs = New-Object System.Collections.Generic.List[object]

    if ($all) {
        foreach ($l in @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue)) {
            if ($null -ne $l -and $l.RecordCount -gt 0) { $logs.Add($l) }
        }
    } else {
        foreach ($ch in $Artifact.channels) {
            try {
                $logs.Add((Get-WTEventChannel -Name $ch))
            } catch {
                New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source "channel:$ch" -Status 'skipped_absent' -ErrorMessage 'channel not present on this host'
            }
        }
    }

    foreach ($log in $logs) {
        $file = [Environment]::ExpandEnvironmentVariables([string]$log.LogFilePath)
        if (-not $file -or $Ctx.CollectedSources.ContainsKey($file)) { continue }
        $destRel = Get-WTDestRelativePath -SourcePath $file
        $res = New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source $file -Dest $destRel -Note ("channel={0}" -f $log.LogName)
        if (-not [IO.File]::Exists((Get-WTLongPath -Path $file))) {
            $res.status = 'skipped_absent'; $res.dest_path = ''; $res.error = 'log file not created on this host'
            $res
            continue
        }
        Set-WTResultTime -Result $res -Times (Get-WTFileTime -Path $file)
        $res.size = [long]$log.FileSize
        if ($max -gt 0 -and [long]$log.FileSize -gt $max) {
            $res.status = 'skipped_size'; $res.dest_path = ''; $res.error = ('size {0} exceeds limit {1}' -f $log.FileSize, $max)
            $res
            continue
        }
        $Ctx.CollectedSources[$file] = $true
        if ($Ctx.DryRun) {
            $res.status = 'dryrun'; $res.method = 'planned'
            $res
            continue
        }
        $rel = Get-WTUniqueDestination -Ctx $Ctx -DestRelative $destRel
        $destFull = Join-Path -Path $Ctx.CaseRoot -ChildPath $rel
        try {
            New-WTDirectory -Path ([IO.Path]::GetDirectoryName($destFull))
            Export-WTEventLog -Channel $log.LogName -Destination $destFull -TimeoutSec $Artifact.timeout_sec
            $res.dest_path = $rel
            $res.status = 'collected'
            $res.method = 'wevtutil'
            $res
        } catch {
            $prior = 'wevtutil: ' + (Get-WTErrorMessage $_)
            Remove-WTPartialFile -Path $destFull
            Copy-WTFile -Ctx $Ctx -Artifact $Artifact -Source $file -DestRelative $destRel -MaxBytes $max -PriorErrors @($prior)
        }
    }

    if ($all) {
        $pattern = Join-Path -Path $env:SystemRoot -ChildPath 'System32\winevt\Logs\*.evtx'
        foreach ($f in @(Expand-WTPathPattern -Pattern $pattern)) {
            if ($Ctx.CollectedSources.ContainsKey($f)) { continue }
            Copy-WTFile -Ctx $Ctx -Artifact $Artifact -Source $f -DestRelative (Get-WTDestRelativePath -SourcePath $f) -MaxBytes $max
        }
    }
}

Export-ModuleMember -Function '*-WT*'
