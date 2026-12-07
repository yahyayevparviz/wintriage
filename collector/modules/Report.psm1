# WinTriage - Report.psm1
# Console output (artifact list, dry-run plan, coloured summary) and the self-contained report.html.
# Write-Host is used on purpose: this is the interactive UI. Evidence data never goes through it.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

function Format-WTSize {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Bytes)
    if ($null -eq $Bytes -or [double]$Bytes -lt 0) { return 'n/a' }
    $b = [double]$Bytes
    if ($b -ge 1GB) { return ('{0:N2} GB' -f ($b / 1GB)) }
    if ($b -ge 1MB) { return ('{0:N1} MB' -f ($b / 1MB)) }
    if ($b -ge 1KB) { return ('{0:N1} KB' -f ($b / 1KB)) }
    return ('{0} B' -f [long]$b)
}

function ConvertTo-WTHtml {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Show-WTArtifactList {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Artifacts)
    $rows = foreach ($a in ($Artifacts | Sort-Object -Property order, id)) {
        $flags = @()
        if (-not $a.enabled) { $flags += 'off-by-default' }
        if ($a.sensitive) { $flags += 'SENSITIVE' }
        [pscustomobject]@{
            Id       = $a.id
            Category = $a.category
            Method   = $a.method
            Profiles = ($a.profiles -join ',')
            Flags    = ($flags -join ',')
            Name     = $a.name
        }
    }
    Write-Host ''
    Write-Host ('WinTriage {0} - {1} artifact definitions' -f (Get-WTToolVersion), @($Artifacts).Count) -ForegroundColor Cyan
    Write-Host (($rows | Format-Table -AutoSize | Out-String -Width 220).TrimEnd())
    Write-Host ''
    Write-Host 'Use -Include <id,...> to run specific artifacts, -Exclude <id,...> to skip some (wildcards allowed).' -ForegroundColor DarkGray
}

function Show-WTDryRunSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx)
    $groups = @($Ctx.Results) | Group-Object -Property artifact_id
    $rows = foreach ($g in $groups) {
        $planned = @($g.Group | Where-Object { $_.status -eq 'dryrun' })
        $bytes = [long]0
        foreach ($r in $planned) { if ([long]$r.size -gt 0) { $bytes += [long]$r.size } }
        $other = @($g.Group | Where-Object { $_.status -ne 'dryrun' } | ForEach-Object { $_.status }) | Sort-Object -Unique
        [pscustomobject]@{
            Artifact = $g.Name
            Items    = $planned.Count
            Size     = (Format-WTSize -Bytes $bytes)
            Notes    = ($other -join ',')
        }
    }
    Write-Host ''
    Write-Host 'DRY RUN - nothing was copied. Planned collection:' -ForegroundColor Cyan
    Write-Host (($rows | Format-Table -AutoSize | Out-String -Width 200).TrimEnd())
    Write-Host ('Total known size: {0} (live queries and raw NTFS files are sized at collection time)' -f (Format-WTSize -Bytes $Ctx.Stats.TotalBytes)) -ForegroundColor Cyan
}

function Write-WTSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][TimeSpan]$Duration, [string]$ZipPath = '', [string]$ZipHash = '')
    $s = $Ctx.Stats
    $collected = [int](Get-WTProp $s 'collected' 0)
    $failed = [int](Get-WTProp $s 'failed' 0) + [int](Get-WTProp $s 'timeout' 0)
    $skipped = 0
    foreach ($k in @($s.Keys)) { if ([string]$k -like 'skipped_*') { $skipped += [int]$s[$k] } }

    Write-Host ''
    Write-Host '================ WinTriage summary ================' -ForegroundColor Cyan
    Write-Host ('  Collected : {0}' -f $collected) -ForegroundColor Green
    $skipColor = 'Gray'
    if ($skipped -gt 0) { $skipColor = 'Yellow' }
    Write-Host ('  Skipped   : {0}  (absent / size / sensitive / disabled)' -f $skipped) -ForegroundColor $skipColor
    $failColor = 'Green'
    if ($failed -gt 0) { $failColor = 'Red' }
    Write-Host ('  Failed    : {0}' -f $failed) -ForegroundColor $failColor
    Write-Host ('  Size      : {0}' -f (Format-WTSize -Bytes $s.TotalBytes))
    Write-Host ('  Duration  : {0:hh\:mm\:ss}' -f $Duration)
    Write-Host ('  Output    : {0}' -f $Ctx.CaseRoot)
    if ($ZipPath) {
        Write-Host ('  ZIP       : {0}' -f $ZipPath) -ForegroundColor Cyan
        Write-Host ('  SHA256    : {0}' -f $ZipHash) -ForegroundColor Cyan
    }
    if ($failed -gt 0) {
        Write-Host ''
        Write-Host '  Failures:' -ForegroundColor Red
        foreach ($r in @($Ctx.Results | Where-Object { $_.status -eq 'failed' -or $_.status -eq 'timeout' } | Select-Object -First 15)) {
            $err = [string]$r.error
            if ($err.Length -gt 140) { $err = $err.Substring(0, 140) + '...' }
            Write-Host ('   - [{0}] {1}: {2}' -f $r.artifact_id, $r.source_path, $err) -ForegroundColor Red
        }
        Write-Host '   (full list: manifest.csv / report.html)' -ForegroundColor DarkGray
    }
    Write-Host '===================================================' -ForegroundColor Cyan
}

function Write-WTHtmlReport {
    <# Self-contained HTML (inline CSS, no JavaScript, no external resources). All values are HTML-encoded. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][System.Collections.IDictionary]$HostInfo, [Parameter(Mandatory)][string]$Path)
    $sb = New-Object System.Text.StringBuilder
    $h = { param($v) ConvertTo-WTHtml -Value $v }
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">')
    [void]$sb.AppendLine(('<title>WinTriage report - {0} - {1}</title>' -f (& $h $HostInfo['hostname']), (& $h $Ctx.CaseId)))
    [void]$sb.AppendLine(@'
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1f24;background:#fafbfc}
h1{margin:0 0 4px 0}h2{margin-top:28px;border-bottom:1px solid #d0d7de;padding-bottom:4px}
table{border-collapse:collapse;width:100%;font-size:12px;background:#fff}
th,td{border:1px solid #d0d7de;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-all}
th{background:#f0f3f6;position:sticky;top:0}
.kv td:first-child{width:220px;font-weight:600;word-break:normal}
.collected{color:#1a7f37}.failed,.timeout{color:#cf222e;font-weight:600}
.skipped_absent,.skipped_size,.skipped_sensitive,.skipped_disabled{color:#9a6700}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{background:#fff;border:1px solid #d0d7de;border-radius:6px;padding:10px 16px;min-width:120px}
.card b{display:block;font-size:22px}.muted{color:#57606a;font-size:12px}
</style></head><body>
'@)
    [void]$sb.AppendLine('<h1>WinTriage collection report</h1>')
    [void]$sb.AppendLine(('<div class="muted">WinTriage {0} &middot; generated {1} &middot; for authorized incident response use only</div>' -f (& $h $Ctx.ToolVersion), (& $h (ConvertTo-WTIsoUtc -Value ([DateTime]::UtcNow)))))

    $s = $Ctx.Stats
    [void]$sb.AppendLine('<h2>Summary</h2><div class="cards">')
    foreach ($k in @($s.Keys | Where-Object { $_ -ne 'TotalBytes' } | Sort-Object)) {
        [void]$sb.AppendLine(('<div class="card"><b class="{0}">{1}</b>{0}</div>' -f (& $h $k), (& $h $s[$k])))
    }
    [void]$sb.AppendLine(('<div class="card"><b>{0}</b>total collected</div></div>' -f (& $h (Format-WTSize -Bytes $s.TotalBytes))))

    [void]$sb.AppendLine('<h2>Host</h2><table class="kv">')
    foreach ($k in $HostInfo.Keys) {
        $v = $HostInfo[$k]
        if ($v -is [System.Collections.IDictionary] -or ($v -is [System.Collections.IEnumerable] -and $v -isnot [string])) {
            $v = ConvertTo-Json -InputObject $v -Depth 4 -Compress
        }
        [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td></tr>' -f (& $h $k), (& $h $v)))
    }
    [void]$sb.AppendLine('</table>')

    $fails = @($Ctx.Results | Where-Object { $_.status -eq 'failed' -or $_.status -eq 'timeout' })
    [void]$sb.AppendLine(('<h2>Failures ({0})</h2>' -f $fails.Count))
    if ($fails.Count -gt 0) {
        [void]$sb.AppendLine('<table><tr><th>Artifact</th><th>Source</th><th>Status</th><th>Error</th></tr>')
        foreach ($r in $fails) {
            [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td><td class="{2}">{2}</td><td>{3}</td></tr>' -f (& $h $r.artifact_id), (& $h $r.source_path), (& $h $r.status), (& $h $r.error)))
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<p>None.</p>')
    }

    [void]$sb.AppendLine(('<h2>Items ({0})</h2>' -f @($Ctx.Results).Count))
    [void]$sb.AppendLine('<table><tr><th>Artifact</th><th>Category</th><th>Status</th><th>Method</th><th>Source</th><th>Destination</th><th>Size</th><th>SHA256</th><th>Modified (UTC)</th></tr>')
    foreach ($r in @($Ctx.Results)) {
        [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td><td class="{2}">{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td></tr>' -f `
                    (& $h $r.artifact_id), (& $h $r.category), (& $h $r.status), (& $h $r.method), (& $h $r.source_path),
                (& $h $r.dest_path), (& $h (Format-WTSize -Bytes $r.size)), (& $h $r.sha256), (& $h $r.modified_utc)))
    }
    [void]$sb.AppendLine('</table>')
    [void]$sb.AppendLine('<p class="muted">Hashes of every file are in manifest.csv; the ZIP hash is in &lt;zip&gt;.sha256 next to the archive.</p>')
    [void]$sb.AppendLine('</body></html>')
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
}

Export-ModuleMember -Function '*-WT*'
