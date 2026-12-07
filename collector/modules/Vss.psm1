# WinTriage - Vss.psm1
# Volume Shadow Copy fallback for locked files.
#  - created lazily (only when a direct copy fails) and at most once per volume per run
#  - the shadow ID is registered in $Ctx.Vss BEFORE anything else can fail, so cleanup always knows it
#  - only shadows created by this run are ever deleted (by exact ID)
#  - Invoke-WTWithVssCleanup wraps the whole collection in try/finally (runs on errors and Ctrl+C)
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

function Test-WTShadowId {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Id)
    return ($Id -match '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$')
}

function Invoke-WTShadowCreate {
    <# Creates a ClientAccessible shadow of $Volume (e.g. 'C:\') and returns its ID. #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z]:\\$')][string]$Volume)
    if (-not $PSCmdlet.ShouldProcess($Volume, 'Create volume shadow copy')) { return '' }
    $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $Volume; Context = 'ClientAccessible' } -ErrorAction Stop
    if ($r.ReturnValue -ne 0) { throw ("Win32_ShadowCopy.Create failed for {0} (ReturnValue={1})" -f $Volume, $r.ReturnValue) }
    return [string]$r.ShadowID
}

function Get-WTShadowDeviceObject {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Id)
    if (-not (Test-WTShadowId -Id $Id)) { throw "Invalid shadow ID '$Id'" }
    $sc = Get-CimInstance -ClassName Win32_ShadowCopy -Filter ("ID='{0}'" -f $Id) -ErrorAction Stop
    if ($null -eq $sc -or -not $sc.DeviceObject) { throw "Shadow $Id not found after creation" }
    return [string]$sc.DeviceObject
}

function Remove-WTShadow {
    <# Deletes exactly one shadow copy by ID (WMI first, vssadmin as fallback). #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Id)
    if (-not (Test-WTShadowId -Id $Id)) { throw "Refusing to delete shadow with invalid ID '$Id'" }
    if (-not $PSCmdlet.ShouldProcess($Id, 'Delete volume shadow copy')) { return }
    $wmiError = ''
    try {
        $sc = Get-CimInstance -ClassName Win32_ShadowCopy -Filter ("ID='{0}'" -f $Id) -ErrorAction Stop
        if ($null -ne $sc) { Remove-CimInstance -InputObject $sc -ErrorAction Stop }
    } catch {
        $wmiError = $_.Exception.Message
    }
    $still = $null
    try { $still = Get-CimInstance -ClassName Win32_ShadowCopy -Filter ("ID='{0}'" -f $Id) -ErrorAction Stop } catch { $still = $null }
    if ($null -ne $still) {
        $vssadmin = Join-Path -Path $env:SystemRoot -ChildPath 'System32\vssadmin.exe'
        $r = Invoke-WTProcess -FilePath $vssadmin -ArgumentList ("delete shadows /shadow={0} /quiet" -f $Id) -TimeoutSec 120
        if ($r.ExitCode -ne 0) {
            throw ("Could not delete shadow {0}. WMI: {1}; vssadmin: {2}" -f $Id, $wmiError, ($r.StdOut + $r.StdErr).Trim())
        }
    }
}

function Get-WTShadowDevice {
    <# Returns the \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN path for $Volume, creating the shadow on first use. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][string]$Volume)
    if ($Ctx.NoVss) { throw 'VSS fallback disabled (-NoVss)' }
    $key = $Volume.Substring(0, 1).ToUpperInvariant() + ':\'
    if ($Ctx.Vss.ContainsKey($key)) {
        $e = $Ctx.Vss[$key]
        if ($e.Failed) { throw ("VSS unavailable for {0}: {1}" -f $key, $e.Error) }
        return $e.Device
    }
    $entry = [hashtable]::Synchronized(@{ Volume = $key; Id = ''; Device = ''; Failed = $false; Error = ''; Removed = $false })
    $Ctx.Vss[$key] = $entry
    try {
        $entry.Id = Invoke-WTShadowCreate -Volume $key
        Write-WTLog -Ctx $Ctx -Level 'WARN' -EventName 'vss_create' -Message ("Created shadow {0} on {1}. If this run is killed, remove it with: vssadmin delete shadows /shadow={0} /quiet" -f $entry.Id, $key) -Data @{ shadow_id = $entry.Id; volume = $key }
        $entry.Device = Get-WTShadowDeviceObject -Id $entry.Id
        return $entry.Device
    } catch {
        $entry.Failed = $true
        $entry.Error = Get-WTErrorMessage $_
        Write-WTLog -Ctx $Ctx -Level 'ERROR' -EventName 'vss_error' -Message $entry.Error -Data @{ volume = $key }
        throw
    }
}

function Close-WTVssSession {
    <# Deletes every shadow this run created. Safe to call repeatedly. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx)
    foreach ($key in @($Ctx.Vss.Keys)) {
        $e = $Ctx.Vss[$key]
        if (-not $e.Id -or $e.Removed) { continue }
        try {
            Remove-WTShadow -Id $e.Id -Confirm:$false
            $e.Removed = $true
            Write-WTLog -Ctx $Ctx -EventName 'vss_delete' -Message ("Deleted shadow {0}" -f $e.Id) -Data @{ shadow_id = $e.Id; volume = $key }
        } catch {
            $msg = Get-WTErrorMessage $_
            Write-WTLog -Ctx $Ctx -Level 'ERROR' -EventName 'vss_delete_failed' -Message $msg -Data @{ shadow_id = $e.Id; volume = $key }
            Write-Warning ("Shadow copy {0} could NOT be deleted: {1}. Remove it manually: vssadmin delete shadows /shadow={0} /quiet" -f $e.Id, $msg)
        }
    }
}

function Invoke-WTWithVssCleanup {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][scriptblock]$ScriptBlock)
    try {
        & $ScriptBlock
    } finally {
        if ($null -ne $Ctx.CurrentPs) {
            try { $Ctx.CurrentPs.Stop() } catch { Write-Verbose ("Worker stop failed: {0}" -f $_.Exception.Message) }
        }
        Close-WTVssSession -Ctx $Ctx
    }
}

Export-ModuleMember -Function '*-WT*'
