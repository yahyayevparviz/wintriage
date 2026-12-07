# WinTriage - NtfsRaw.psm1
# Native helper loading (src/NtfsReader.cs via Add-Type) and raw NTFS collection ("method": "ntfs_raw")
# for files the OS never lets you open: $MFT, $LogFile, $Extend\$UsnJrnl:$J.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

function Initialize-WTNative {
    <#
      Compiles the C# helpers. Windows PowerShell's Add-Type writes temporary compiler files to %TEMP%,
      which lives on the evidence volume; -TempRoot redirects TEMP/TMP to the output volume while compiling.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Source, [string]$TempRoot = '')
    if ('WinTriage.NtfsVolume' -as [type]) { return }
    $oldTemp = $env:TEMP
    $oldTmp = $env:TMP
    $tmpDir = ''
    try {
        if ($TempRoot) {
            $tmpDir = Join-Path -Path $TempRoot -ChildPath ('_wt_build_' + [guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($tmpDir)
            $env:TEMP = $tmpDir
            $env:TMP = $tmpDir
        }
        Add-Type -TypeDefinition $Source -Language CSharp -ErrorAction Stop
    } finally {
        $env:TEMP = $oldTemp
        $env:TMP = $oldTmp
        if ($tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Get-WTNtfsVolume {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][string]$Drive)
    $d = $Drive.Substring(0, 1).ToUpperInvariant()
    if (-not $Ctx.Ntfs.ContainsKey($d)) {
        $Ctx.Ntfs[$d] = New-Object -TypeName WinTriage.NtfsVolume -ArgumentList $d
    }
    return $Ctx.Ntfs[$d]
}

function Close-WTNtfsVolume {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx)
    foreach ($k in @($Ctx.Ntfs.Keys)) {
        try { $Ctx.Ntfs[$k].Dispose() } catch { Write-Verbose ("Dispose failed: {0}" -f $_.Exception.Message) }
        $Ctx.Ntfs.Remove($k)
    }
}

function Invoke-WTNtfsRawArtifact {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $vol = [Environment]::ExpandEnvironmentVariables([string]$Artifact.volume)
    if ($vol -notmatch '^([A-Za-z]):?\\?$') {
        return (New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source $vol -Status 'failed' -ErrorMessage "Invalid volume '$vol'")
    }
    $drive = $Matches[1].ToUpperInvariant()
    $display = '{0}:{1}' -f $drive, $Artifact.ntfs_path
    $leaf = $Artifact.ntfs_path.TrimStart('\')
    if ($Artifact.stream) {
        $display += ':' + $Artifact.stream
        $leaf += '_' + $Artifact.stream
    }
    $destRel = Join-WTRelativePath -Prefix @('Disk', $drive) -Rest $leaf
    $res = New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source $display -Dest $destRel

    if ($Ctx.DryRun) {
        $res.status = 'dryrun'; $res.method = 'planned'; $res.note = 'raw NTFS: size determined at collection time'
        return $res
    }
    if ($Ctx.NoRawNtfs) {
        $res.status = 'skipped_disabled'; $res.dest_path = ''; $res.error = '-NoRawNtfs specified'
        return $res
    }

    $max = Get-WTEffectiveMaxSize -Ctx $Ctx -Artifact $Artifact
    $rel = Get-WTUniqueDestination -Ctx $Ctx -DestRelative $destRel
    $res.dest_path = $rel
    $destFull = Join-Path -Path $Ctx.CaseRoot -ChildPath $rel
    try {
        New-WTDirectory -Path ([IO.Path]::GetDirectoryName($destFull))
        $v = Get-WTNtfsVolume -Ctx $Ctx -Drive $drive
        $rec = $v.ResolvePath($Artifact.ntfs_path)
        $r = $v.CopyStream($rec, [string]$Artifact.stream, $destFull, ($Artifact.sparse -eq 'skip'), $max)
        $res.status = 'collected'
        $res.method = 'raw_ntfs'
        if ($null -ne $r.SiTimes) {
            $res.created_utc = ConvertTo-WTIsoUtc -Value ([long]$r.SiTimes[0])
            $res.modified_utc = ConvertTo-WTIsoUtc -Value ([long]$r.SiTimes[1])
            $res.accessed_utc = ConvertTo-WTIsoUtc -Value ([long]$r.SiTimes[2])
            $res.entry_modified_utc = ConvertTo-WTIsoUtc -Value ([long]$r.SiTimes[3])
        }
        $res.note = ('mft_record={0}; logical_size={1}; bytes_written={2}; sparse_skipped={3}; first_data_offset={4}; {5}' -f `
                $rec, $r.LogicalSize, $r.BytesWritten, $r.SparseBytesSkipped, $r.FirstDataOffset, $r.Notes).Trim()
    } catch {
        Remove-WTPartialFile -Path $destFull
        $res.dest_path = ''
        $inner = Get-WTInnerException $_
        if ($null -ne $inner -and $inner.GetType().Name -eq 'SizeLimitException') {
            $res.status = 'skipped_size'
            $res.error = $inner.Message
        } else {
            $res.status = 'failed'
            $res.error = Get-WTErrorMessage $_
        }
    }
    return $res
}

Export-ModuleMember -Function '*-WT*'
