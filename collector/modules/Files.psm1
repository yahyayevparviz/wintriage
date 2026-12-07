# WinTriage - Files.psm1
# Generic file collection driven by config/artifacts.json ("method": "file").
# Locked-file chain per file:  direct copy (share-all, backup semantics)  ->  VSS  ->  raw NTFS.
# The method that succeeded is recorded per file; failed attempts are kept in the 'note'/'error' column.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

function Get-WTEffectiveMaxSize {
    <# Smallest non-zero limit of artifact.max_size_mb and -MaxFileSizeMB, in bytes (0 = unlimited). #>
    [CmdletBinding()]
    [OutputType([long])]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $vals = @(@([double]$Artifact.max_size_mb, [double]$Ctx.MaxFileSizeMB) | Where-Object { $_ -gt 0 })
    if ($vals.Count -eq 0) { return [long]0 }
    $min = ($vals | Measure-Object -Minimum).Minimum
    return [long]($min * 1MB)
}

function Get-WTArtifactProfile {
    <# Profiles an artifact iterates over: $null (system scope) or the user profiles. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    if ($Artifact.scope -ne 'user') { return , @($null) }
    $list = @($Ctx.UserProfiles | Where-Object { $null -ne $_ -and ($Artifact.include_default_profiles -or $_.Kind -ne 'Default') })
    return , $list
}

function Get-WTArtifactTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $seen = @{}
    foreach ($prof in (Get-WTArtifactProfile -Ctx $Ctx -Artifact $Artifact)) {
        foreach ($pat in $Artifact.paths) {
            $expanded = Resolve-WTPlaceholder -Template ([string]$pat) -UserProfile $prof
            foreach ($f in @(Expand-WTPathPattern -Pattern $expanded -Recurse:([bool]$Artifact.recurse))) {
                if ($seen.ContainsKey($f)) { continue }
                $seen[$f] = $true
                [pscustomobject]@{
                    Source  = $f
                    DestRel = (Get-WTDestRelativePath -SourcePath $f -UserProfile $prof)
                    Profile = $prof
                }
            }
        }
    }
}

function Get-WTUniqueDestination {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][string]$DestRelative)
    $rel = $DestRelative
    $i = 1
    while ([IO.File]::Exists((Get-WTLongPath -Path (Join-Path -Path $Ctx.CaseRoot -ChildPath $rel)))) {
        $rel = '{0}.dup{1}' -f $DestRelative, $i
        $i++
        if ($i -gt 1000) { throw "Too many destination collisions for $DestRelative" }
    }
    return $rel
}

function Get-WTDriveLetter {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)
    if ($Path -match '^([A-Za-z]):\\') { return $Matches[1].ToUpperInvariant() }
    return ''
}

function Copy-WTFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Ctx,
        [Parameter(Mandatory)][object]$Artifact,
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$DestRelative,
        [long]$MaxBytes = 0,
        [string[]]$PriorErrors = @()
    )
    $res = New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source $Source -Dest $DestRelative
    Set-WTResultTime -Result $res -Times (Get-WTFileTime -Path $Source)
    $size = Get-WTFileSize -Path $Source
    $res.size = $size
    if ($size -lt 0) {
        $res.status = 'skipped_absent'; $res.dest_path = ''; $res.error = 'source not found'
        return $res
    }
    if ($MaxBytes -gt 0 -and $size -gt $MaxBytes) {
        $res.status = 'skipped_size'; $res.dest_path = ''; $res.error = ('size {0} exceeds limit {1}' -f $size, $MaxBytes)
        return $res
    }
    $Ctx.CollectedSources[$Source] = $true
    if ($Ctx.DryRun) {
        $res.status = 'dryrun'; $res.method = 'planned'
        return $res
    }

    $rel = Get-WTUniqueDestination -Ctx $Ctx -DestRelative $DestRelative
    $res.dest_path = $rel
    $destFull = Join-Path -Path $Ctx.CaseRoot -ChildPath $rel
    New-WTDirectory -Path ([IO.Path]::GetDirectoryName($destFull))
    $attempts = New-Object System.Collections.Generic.List[string]
    foreach ($e in $PriorErrors) { if ($e) { $attempts.Add($e) } }

    # a) direct, share-friendly copy
    try {
        if ('WinTriage.FileOps' -as [type]) {
            [void][WinTriage.FileOps]::Copy($Source, $destFull, $true)
        } else {
            # native helpers unavailable (Add-Type failed): plain .NET copy, no lock tolerance
            [IO.File]::Copy((Get-WTLongPath -Path $Source), (Get-WTLongPath -Path $destFull), $false)
        }
        $res.method = 'copy'; $res.status = 'collected'; $res.note = ($attempts -join ' | ')
        return $res
    } catch {
        $attempts.Add('copy: ' + (Get-WTErrorMessage $_))
        Remove-WTPartialFile -Path $destFull
    }

    $drive = Get-WTDriveLetter -Path $Source
    # b) volume shadow copy
    if ($drive -and -not $Ctx.NoVss) {
        try {
            $device = Get-WTShadowDevice -Ctx $Ctx -Volume ($drive + ':\')
            [void][WinTriage.FileOps]::Copy(($device + $Source.Substring(2)), $destFull, $false)
            $res.method = 'vss'; $res.status = 'collected'
            $attempts.Add('vss: ok (shadow ' + $Ctx.Vss[$drive + ':\'].Id + ')')
            $res.note = ($attempts -join ' | ')
            return $res
        } catch {
            $attempts.Add('vss: ' + (Get-WTErrorMessage $_))
            Remove-WTPartialFile -Path $destFull
        }
    }

    # c) raw NTFS read
    if ($drive -and -not $Ctx.NoRawNtfs) {
        try {
            $vol = Get-WTNtfsVolume -Ctx $Ctx -Drive $drive
            $rec = $vol.ResolvePath($Source.Substring(2))
            $r = $vol.CopyStream($rec, '', $destFull, $false, $MaxBytes)
            $res.method = 'raw_ntfs'; $res.status = 'collected'
            $attempts.Add(('raw: ok (mft_record={0}; {1})' -f $rec, $r.Notes).Trim())
            $res.note = ($attempts -join ' | ')
            return $res
        } catch {
            $inner = Get-WTInnerException $_
            Remove-WTPartialFile -Path $destFull
            if ($null -ne $inner -and $inner.GetType().Name -eq 'SizeLimitException') {
                $res.status = 'skipped_size'; $res.dest_path = ''; $res.error = $inner.Message
                return $res
            }
            $attempts.Add('raw: ' + (Get-WTErrorMessage $_))
        }
    }

    $res.status = 'failed'
    $res.dest_path = ''
    $res.error = ($attempts -join ' | ')
    return $res
}

function Invoke-WTFileArtifact {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $max = Get-WTEffectiveMaxSize -Ctx $Ctx -Artifact $Artifact
    $emitted = 0
    foreach ($t in @(Get-WTArtifactTarget -Ctx $Ctx -Artifact $Artifact)) {
        if ($Ctx.CollectedSources.ContainsKey($t.Source)) { continue }
        Copy-WTFile -Ctx $Ctx -Artifact $Artifact -Source $t.Source -DestRelative $t.DestRel -MaxBytes $max
        $emitted++
    }
    if ($emitted -eq 0) {
        New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source (($Artifact.paths) -join '; ') `
            -Status 'skipped_absent' -ErrorMessage 'no matching files on this host (or already collected by another artifact)'
    }
}

Export-ModuleMember -Function '*-WT*'
