# WinTriage - Volatile.psm1
# Live-response collectors ("method": "live"). Each collector writes one or more CSV/JSON/TXT files under
# Volatile\ and returns one result per file. Every sub-step is wrapped by Invoke-WTLiveStep so a single
# failing query (e.g. SMB server not running) never loses the other outputs of the same collector.
#
# Read-only by design: CIM/WMI queries, registry reads, built-in console tools by full System32 path.
# Win32_Product is deliberately NOT used (it triggers MSI self-repair = writes to the host).
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

# ------------------------------------------------------------------------------------------- helpers

function Invoke-WTLiveArtifact {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $name = [string]$Artifact.collector
    if ($name -notmatch '^Get-WT[A-Za-z]+$' -or -not (Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue)) {
        return (New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source "live:$name" -Status 'failed' -ErrorMessage "Unknown live collector '$name'")
    }
    if ($Ctx.DryRun) {
        return (New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source "live:$name" -Method 'planned' -Status 'dryrun' -Note 'live query, size known at collection time')
    }
    & $name -Ctx $Ctx -Artifact $Artifact
}

function Export-WTLiveData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Ctx,
        [Parameter(Mandatory)][string]$RelPath,
        [AllowNull()][object]$Data,
        [ValidateSet('csv', 'json', 'txt')][string]$Format = 'csv'
    )
    $full = Join-Path -Path $Ctx.CaseRoot -ChildPath $RelPath
    New-WTDirectory -Path ([IO.Path]::GetDirectoryName($full))
    $enc = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    switch ($Format) {
        'csv' {
            $rows = @($Data | Where-Object { $null -ne $_ })
            if ($rows.Count -eq 0) { [IO.File]::WriteAllText($full, '', $enc) }
            else { $rows | Export-Csv -LiteralPath $full -NoTypeInformation -Encoding UTF8 }
        }
        'json' { [IO.File]::WriteAllText($full, (ConvertTo-Json -InputObject $Data -Depth 6), $enc) }
        'txt' { [IO.File]::WriteAllText($full, ((@($Data) | ForEach-Object { [string]$_ }) -join "`r`n"), $enc) }
    }
}

function Invoke-WTLiveStep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Ctx,
        [Parameter(Mandatory)][object]$Artifact,
        [Parameter(Mandatory)][string]$RelPath,
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [ValidateSet('csv', 'json', 'txt')][string]$Format = 'csv'
    )
    $res = New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Source $Source -Dest $RelPath -Method 'live'
    try {
        $data = & $ScriptBlock
        Export-WTLiveData -Ctx $Ctx -RelPath $RelPath -Data $data -Format $Format
        $res.status = 'collected'
    } catch {
        $res.status = 'failed'
        $res.dest_path = ''
        $res.error = Get-WTErrorMessage $_
    }
    return $res
}

function Invoke-WTNativeCapture {
    <# Runs a built-in console tool from System32 (never via PATH) and returns its output with a header. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Exe, [AllowEmptyString()][string]$Arguments = '', [int]$TimeoutSec = 180)
    $path = Join-Path -Path $env:SystemRoot -ChildPath ('System32\' + $Exe)
    if (-not [IO.File]::Exists($path)) { throw "$Exe is not present on this host" }
    $r = Invoke-WTProcess -FilePath $path -ArgumentList $Arguments -TimeoutSec $TimeoutSec
    if ($r.TimedOut) { throw "$Exe timed out after $TimeoutSec s" }
    $hdr = "# command: {0} {1}`r`n# exit_code: {2}`r`n# captured_utc: {3}`r`n" -f $Exe, $Arguments, $r.ExitCode, (ConvertTo-WTIsoUtc -Value ([DateTime]::UtcNow))
    $text = $hdr + [string]$r.StdOut
    if ($r.StdErr) { $text += "`r`n# stderr:`r`n" + $r.StdErr }
    return $text
}

function Add-WTNativeStep {
    <# Convenience: one Invoke-WTLiveStep that captures a System32 tool to a .txt file. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact, [Parameter(Mandatory)][string]$RelPath,
        [Parameter(Mandatory)][string]$Exe, [AllowEmptyString()][string]$Arguments = '')
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath $RelPath -Source ("cmd:{0} {1}" -f $Exe, $Arguments).Trim() -Format 'txt' -ScriptBlock {
        Invoke-WTNativeCapture -Exe $Exe -Arguments $Arguments
    }
}

function ConvertTo-WTPlainValue {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [DateTime]) { return (ConvertTo-WTIsoUtc -Value $Value) }
    if ($Value -is [byte[]]) { return (ConvertTo-WTHex -Bytes $Value) }
    $tn = $Value.GetType().FullName
    if ($tn -eq 'Microsoft.Management.Infrastructure.CimInstance') {
        $keys = @($Value.CimInstanceProperties | Where-Object { $null -ne $_.Value -and ([string]$_.Flags -match 'Key') } | ForEach-Object { '{0}="{1}"' -f $_.Name, $_.Value })
        if ($keys.Count -eq 0) { $keys = @($Value.CimInstanceProperties | Where-Object { $_.Name -eq 'Name' -and $null -ne $_.Value } | ForEach-Object { 'Name="{0}"' -f $_.Value }) }
        return ('{0}.{1}' -f $Value.CimClass.CimClassName, ($keys -join ','))
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        return ((@($Value) | ForEach-Object { [string](ConvertTo-WTPlainValue -Value $_) }) -join '; ')
    }
    if ($Value -is [ValueType]) { return $Value }
    return [string]$Value
}

function ConvertTo-WTPlainObject {
    <# CimInstance -> ordered dictionary of plain values (JSON friendly). #>
    [CmdletBinding()]
    param([AllowNull()][object]$InputObject)
    $o = [ordered]@{}
    if ($null -eq $InputObject) { return $o }
    if ($null -ne $InputObject.PSObject.Properties['CimInstanceProperties']) {
        foreach ($p in $InputObject.CimInstanceProperties) { $o[$p.Name] = ConvertTo-WTPlainValue -Value $p.Value }
    } else {
        foreach ($p in $InputObject.PSObject.Properties) { $o[$p.Name] = ConvertTo-WTPlainValue -Value $p.Value }
    }
    return $o
}

function Get-WTProcessNameMap {
    [CmdletBinding()]
    param()
    $map = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $map[[int]$p.Id] = $p.ProcessName }
    return $map
}

function Get-WTImagePathFromCommand {
    <# Extracts the executable path from a service/driver/run-key command line. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()][string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($c.StartsWith('\??\')) { $c = $c.Substring(4) }
    if ($c -match '^\\SystemRoot\\') { $c = $env:SystemRoot + $c.Substring(11) }
    elseif ($c -match '^system32\\') { $c = Join-Path -Path $env:SystemRoot -ChildPath $c }
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { return $c.Substring(1, $end - 1) }
        return $c.Trim('"')
    }
    $parts = $c -split ' '
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $cand = ($parts[0..$i] -join ' ')
        if ([IO.File]::Exists($cand)) { return $cand }
        if ([IO.File]::Exists($cand + '.exe')) { return ($cand + '.exe') }
    }
    return $parts[0]
}

function Get-WTBinaryInfo {
    <# SHA256 + Authenticode status/signer of a binary, cached per path. #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Path, [Parameter(Mandatory)][hashtable]$Cache)
    if ([string]::IsNullOrWhiteSpace($Path)) { return [pscustomobject]@{ sha256 = ''; sig_status = ''; signer = '' } }
    if ($Cache.ContainsKey($Path)) { return $Cache[$Path] }
    $info = [pscustomobject]@{ sha256 = ''; sig_status = ''; signer = '' }
    if ([IO.File]::Exists($Path)) {
        try { $info.sha256 = (Get-WTFileHash -Path $Path -NoMd5).SHA256 } catch { $info.sha256 = 'error: ' + (Get-WTErrorMessage $_) }
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $info.sig_status = [string]$sig.Status
            if ($null -ne $sig.SignerCertificate) { $info.signer = $sig.SignerCertificate.Subject }
        } catch {
            $info.sig_status = 'error: ' + (Get-WTErrorMessage $_)
        }
    } else {
        $info.sig_status = 'file_not_found'
    }
    $Cache[$Path] = $info
    return $info
}

function Get-WTLoadedUserHive {
    <# User hives currently loaded under HKEY_USERS (logged-on users and service accounts). #>
    [CmdletBinding()]
    param()
    foreach ($k in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        $sid = [string]$k.PSChildName
        if ($sid -match '^S-1-(5-21|12-1|5-18|5-19|5-20)' -and $sid -notmatch '_Classes$') {
            [pscustomobject]@{ Sid = $sid; Path = 'Registry::HKEY_USERS\' + $sid }
        }
    }
}

function ConvertTo-WTRegistryText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [byte[]]) { return (ConvertTo-WTHex -Bytes $Value) }
    if ($Value -is [string[]]) { return ($Value -join ';') }
    return [string]$Value
}

function Get-WTRegistryValueRow {
    <# One row per value of a registry key (values read without expanding REG_EXPAND_SZ). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ProviderPath, [string]$Location = '', [string]$Hive = '', [string[]]$OnlyValues = @())
    $key = Get-Item -LiteralPath $ProviderPath -ErrorAction SilentlyContinue
    if ($null -eq $key) { return }
    foreach ($vn in $key.GetValueNames()) {
        if ($OnlyValues.Count -gt 0 -and $OnlyValues -notcontains $vn) { continue }
        $v = $key.GetValue($vn, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $name = $vn
        if ($name -eq '') { $name = '(default)' }
        [pscustomobject]@{
            location = $Location
            hive     = $Hive
            key      = ($ProviderPath -replace '^Registry::', '')
            value    = $name
            data     = (ConvertTo-WTRegistryText -Value $v)
        }
    }
}

function ConvertTo-WTLogonTypeName {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$LogonType)
    $map = @{ 0 = 'System'; 2 = 'Interactive'; 3 = 'Network'; 4 = 'Batch'; 5 = 'Service'; 7 = 'Unlock';
        8 = 'NetworkCleartext'; 9 = 'NewCredentials'; 10 = 'RemoteInteractive'; 11 = 'CachedInteractive'; 12 = 'CachedRemoteInteractive'; 13 = 'CachedUnlock' }
    if ($null -eq $LogonType) { return '' }
    $t = [int]$LogonType
    if ($map.ContainsKey($t)) { return $map[$t] }
    return [string]$t
}

# ------------------------------------------------------------------------------------------ collectors

function Get-WTProcessInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $cache = @{}
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\processes.csv' -Source 'CIM:Win32_Process' -ScriptBlock {
        $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
        $names = @{}
        foreach ($p in $procs) { $names[[int]$p.ProcessId] = $p.Name }
        foreach ($p in $procs) {
            $owner = ''
            try {
                $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
                if ($o.ReturnValue -eq 0) { $owner = '{0}\{1}' -f $o.Domain, $o.User }
            } catch {
                $owner = ''
            }
            $bin = Get-WTBinaryInfo -Path ([string]$p.ExecutablePath) -Cache $cache
            $parentName = ''
            if ($names.ContainsKey([int]$p.ParentProcessId)) { $parentName = $names[[int]$p.ParentProcessId] }
            [pscustomobject]@{
                pid          = $p.ProcessId
                ppid         = $p.ParentProcessId
                parent_name  = $parentName
                name         = $p.Name
                path         = $p.ExecutablePath
                command_line = $p.CommandLine
                user         = $owner
                session_id   = $p.SessionId
                start_utc    = (ConvertTo-WTIsoUtc -Value $p.CreationDate)
                threads      = $p.ThreadCount
                handles      = $p.HandleCount
                sha256       = $bin.sha256
                sig_status   = $bin.sig_status
                signer       = $bin.signer
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\tasklist_svc.txt' -Exe 'tasklist.exe' -Arguments '/svc /fo csv'
}

function Get-WTNetConnection {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $pmap = Get-WTProcessNameMap
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\tcp_connections.csv' -Source 'Get-NetTCPConnection' -ScriptBlock {
        foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop)) {
            [pscustomobject]@{
                local_address  = $c.LocalAddress
                local_port     = $c.LocalPort
                remote_address = $c.RemoteAddress
                remote_port    = $c.RemotePort
                state          = [string]$c.State
                pid            = $c.OwningProcess
                process        = $pmap[[int]$c.OwningProcess]
                creation_utc   = (ConvertTo-WTIsoUtc -Value $c.CreationTime)
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\udp_endpoints.csv' -Source 'Get-NetUDPEndpoint' -ScriptBlock {
        foreach ($u in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
            [pscustomobject]@{
                local_address = $u.LocalAddress
                local_port    = $u.LocalPort
                pid           = $u.OwningProcess
                process       = $pmap[[int]$u.OwningProcess]
                creation_utc  = (ConvertTo-WTIsoUtc -Value $u.CreationTime)
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\netstat_ano.txt' -Exe 'netstat.exe' -Arguments '-ano'
}

function Get-WTDnsCache {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\dns_cache.csv' -Source 'Get-DnsClientCache' -ScriptBlock {
        foreach ($d in @(Get-DnsClientCache -ErrorAction Stop)) {
            [pscustomobject]@{
                entry   = $d.Entry
                name    = $d.Name
                type    = [string]$d.Type
                status  = [string]$d.Status
                section = [string]$d.Section
                ttl     = $d.TimeToLive
                data    = $d.Data
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\ipconfig_displaydns.txt' -Exe 'ipconfig.exe' -Arguments '/displaydns'
}

function Get-WTArpCache {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\arp_cache.csv' -Source 'Get-NetNeighbor' -ScriptBlock {
        foreach ($n in @(Get-NetNeighbor -ErrorAction Stop)) {
            [pscustomobject]@{
                if_index       = $n.ifIndex
                interface      = $n.InterfaceAlias
                ip_address     = $n.IPAddress
                mac            = $n.LinkLayerAddress
                state          = [string]$n.State
                address_family = [string]$n.AddressFamily
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\arp_a.txt' -Exe 'arp.exe' -Arguments '-a'
}

function Get-WTNetConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\routes.csv' -Source 'Get-NetRoute' -ScriptBlock {
        foreach ($r in @(Get-NetRoute -ErrorAction Stop)) {
            [pscustomobject]@{
                destination = $r.DestinationPrefix
                next_hop    = $r.NextHop
                interface   = $r.InterfaceAlias
                if_index    = $r.ifIndex
                metric      = $r.RouteMetric
                protocol    = [string]$r.Protocol
                store       = [string]$r.Store
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\ip_addresses.csv' -Source 'Get-NetIPAddress' -ScriptBlock {
        foreach ($a in @(Get-NetIPAddress -ErrorAction Stop)) {
            [pscustomobject]@{
                interface      = $a.InterfaceAlias
                if_index       = $a.InterfaceIndex
                ip_address     = $a.IPAddress
                prefix_length  = $a.PrefixLength
                address_family = [string]$a.AddressFamily
                origin         = [string]$a.PrefixOrigin
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\adapters.csv' -Source 'CIM:Win32_NetworkAdapterConfiguration' -ScriptBlock {
        foreach ($n in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)) {
            [pscustomobject]@{
                description = $n.Description
                mac         = $n.MACAddress
                ip          = (@($n.IPAddress) -join ';')
                gateway     = (@($n.DefaultIPGateway) -join ';')
                dns_servers = (@($n.DNSServerSearchOrder) -join ';')
                dhcp_server = $n.DHCPServer
                dns_domain  = $n.DNSDomain
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\ipconfig_all.txt' -Exe 'ipconfig.exe' -Arguments '/all'
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\route_print.txt' -Exe 'route.exe' -Arguments 'print'
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\portproxy.txt' -Exe 'netsh.exe' -Arguments 'interface portproxy show all'
}

function Get-WTSessionInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\quser.txt' -Exe 'quser.exe'
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\qwinsta.txt' -Exe 'qwinsta.exe'
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\logon_sessions.csv' -Source 'CIM:Win32_LogonSession+Win32_LoggedOnUser' -ScriptBlock {
        $sessions = @{}
        foreach ($s in @(Get-CimInstance -ClassName Win32_LogonSession -ErrorAction Stop)) { $sessions[[string]$s.LogonId] = $s }
        foreach ($link in @(Get-CimInstance -ClassName Win32_LoggedOnUser -ErrorAction Stop)) {
            $lid = [string]$link.Dependent.LogonId
            $s = $sessions[$lid]
            $type = $null; $auth = ''; $start = ''
            if ($null -ne $s) { $type = $s.LogonType; $auth = $s.AuthenticationPackage; $start = ConvertTo-WTIsoUtc -Value $s.StartTime }
            [pscustomobject]@{
                logon_id        = $lid
                domain          = [string]$link.Antecedent.Domain
                user            = [string]$link.Antecedent.Name
                logon_type      = $type
                logon_type_name = (ConvertTo-WTLogonTypeName -LogonType $type)
                auth_package    = $auth
                start_utc       = $start
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\smb_sessions.csv' -Source 'Get-SmbSession' -ScriptBlock {
        foreach ($s in @(Get-SmbSession -ErrorAction Stop)) {
            [pscustomobject]@{
                session_id   = $s.SessionId
                client       = $s.ClientComputerName
                user         = $s.ClientUserName
                dialect      = $s.Dialect
                num_opens    = $s.NumOpens
                seconds_open = $s.SecondsExists
                seconds_idle = $s.SecondsIdle
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\smb_open_files.csv' -Source 'Get-SmbOpenFile' -ScriptBlock {
        foreach ($f in @(Get-SmbOpenFile -ErrorAction Stop)) {
            [pscustomobject]@{ path = $f.Path; share_relative_path = $f.ShareRelativePath; client = $f.ClientComputerName; user = $f.ClientUserName; session_id = $f.SessionId }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\smb_shares.csv' -Source 'Get-SmbShare' -ScriptBlock {
        foreach ($s in @(Get-SmbShare -ErrorAction Stop)) {
            [pscustomobject]@{ name = $s.Name; path = $s.Path; description = $s.Description; scope = $s.ScopeName; current_users = $s.CurrentUsers; special = $s.Special }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\mapped_drives.csv' -Source 'Registry:HKU\*\Network + Get-SmbMapping' -ScriptBlock {
        foreach ($h in @(Get-WTLoadedUserHive)) {
            foreach ($k in @(Get-ChildItem -LiteralPath ($h.Path + '\Network') -ErrorAction SilentlyContinue)) {
                $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                [pscustomobject]@{ source = 'HKU\Network (persistent)'; user_sid = $h.Sid; local = $k.PSChildName; remote = $p.RemotePath; user_name = $p.UserName }
            }
        }
        foreach ($m in @(Get-SmbMapping -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{ source = 'Get-SmbMapping (collector session)'; user_sid = ''; local = $m.LocalPath; remote = $m.RemotePath; user_name = '' }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\net_use.txt' -Exe 'net.exe' -Arguments 'use'
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\sessions\net_session.txt' -Exe 'net.exe' -Arguments 'session'
}

function Get-WTServiceInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $cache = @{}
    $svcRoot = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services'
    $scmNames = @{}
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\services.csv' -Source 'CIM:Win32_Service' -ScriptBlock {
        foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $scmNames[[string]$s.Name] = $true
            $image = Get-WTImagePathFromCommand -CommandLine ([string]$s.PathName)
            $dll = ''
            $params = Get-ItemProperty -LiteralPath ($svcRoot + '\' + $s.Name + '\Parameters') -Name 'ServiceDll' -ErrorAction SilentlyContinue
            if ($null -ne $params) { $dll = [Environment]::ExpandEnvironmentVariables([string]$params.ServiceDll) }
            $bin = Get-WTBinaryInfo -Path $image -Cache $cache
            $dllInfo = Get-WTBinaryInfo -Path $dll -Cache $cache
            $pn = [string]$s.PathName
            $unquoted = (-not $pn.StartsWith('"')) -and ($image -match ' ') -and ($pn -match '\.exe')
            [pscustomobject]@{
                name               = $s.Name
                display_name       = $s.DisplayName
                state              = $s.State
                start_mode         = $s.StartMode
                account            = $s.StartName
                pid                = $s.ProcessId
                path_name          = $pn
                image_path         = $image
                unquoted_with_space = $unquoted
                sha256             = $bin.sha256
                sig_status         = $bin.sig_status
                signer             = $bin.signer
                service_dll        = $dll
                dll_sha256         = $dllInfo.sha256
                dll_sig_status     = $dllInfo.sig_status
                dll_signer         = $dllInfo.signer
                description        = $s.Description
            }
        }
    }
    # Services hidden from the SCM (e.g. via a restrictive security descriptor) still exist in the registry.
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\services_registry.csv' -Source 'Registry:HKLM\SYSTEM\CurrentControlSet\Services' -ScriptBlock {
        foreach ($d in @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction SilentlyContinue)) { $scmNames[[string]$d.Name] = $true }
        foreach ($k in @(Get-ChildItem -LiteralPath $svcRoot -ErrorAction Stop)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $p -or ($null -eq $p.ImagePath -and $null -eq $p.Type)) { continue }
            $dll = ''
            $pp = Get-ItemProperty -LiteralPath ($k.PSPath + '\Parameters') -Name 'ServiceDll' -ErrorAction SilentlyContinue
            if ($null -ne $pp) { $dll = [string]$pp.ServiceDll }
            [pscustomobject]@{
                name        = $k.PSChildName
                image_path  = [string]$p.ImagePath
                type        = $p.Type
                start       = $p.Start
                object_name = [string]$p.ObjectName
                service_dll = $dll
                in_scm      = $scmNames.ContainsKey([string]$k.PSChildName)
            }
        }
    }
}

function Get-WTDriverInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $cache = @{}
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\drivers.csv' -Source 'CIM:Win32_SystemDriver' -ScriptBlock {
        foreach ($d in @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop)) {
            $image = Get-WTImagePathFromCommand -CommandLine ([string]$d.PathName)
            $bin = Get-WTBinaryInfo -Path $image -Cache $cache
            [pscustomobject]@{
                name         = $d.Name
                display_name = $d.DisplayName
                state        = $d.State
                start_mode   = $d.StartMode
                service_type = $d.ServiceType
                path         = $image
                sha256       = $bin.sha256
                sig_status   = $bin.sig_status
                signer       = $bin.signer
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\driverquery.txt' -Exe 'driverquery.exe' -Arguments '/v /fo csv'
}

function Get-WTScheduledTaskInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\scheduled_tasks.csv' -Source 'Get-ScheduledTask' -ScriptBlock {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            $actions = @(foreach ($a in @($t.Actions)) {
                    if ($null -eq $a) { continue }
                    if ($a.PSObject.Properties['Execute'] -and $a.Execute) { ('{0} {1}' -f $a.Execute, $a.Arguments).Trim() }
                    elseif ($a.PSObject.Properties['ClassId'] -and $a.ClassId) { 'COM:{0} {1}' -f $a.ClassId, $a.Data }
                    else { [string]$a.CimClass.CimClassName }
                }) -join ' | '
            $triggers = @(foreach ($tr in @($t.Triggers)) {
                    if ($null -eq $tr) { continue }
                    '{0}(start={1};enabled={2})' -f ($tr.CimClass.CimClassName -replace '^MSFT_Task', ''), $tr.StartBoundary, $tr.Enabled
                }) -join ' | '
            $last = ''; $next = ''; $result = ''
            try {
                $info = Get-ScheduledTaskInfo -InputObject $t -ErrorAction Stop
                $last = ConvertTo-WTIsoUtc -Value $info.LastRunTime
                $next = ConvertTo-WTIsoUtc -Value $info.NextRunTime
                $result = ('0x{0:X8}' -f [int64]$info.LastTaskResult)
            } catch {
                $result = 'n/a'
            }
            $hidden = $false
            if ($null -ne $t.Settings) { $hidden = [bool]$t.Settings.Hidden }
            [pscustomobject]@{
                task_path   = $t.TaskPath
                task_name   = $t.TaskName
                state       = [string]$t.State
                author      = $t.Author
                run_as      = $t.Principal.UserId
                run_level   = [string]$t.Principal.RunLevel
                hidden      = $hidden
                actions     = $actions
                triggers    = $triggers
                registered  = $t.Date
                last_run    = $last
                next_run    = $next
                last_result = $result
                uri         = $t.URI
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\schtasks_query.csv.txt' -Exe 'schtasks.exe' -Arguments '/query /fo csv /v'
}

function Get-WTWmiNamespace {
    [CmdletBinding()]
    param([string]$Root = 'root', [int]$Max = 1000)
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($Root)
    $n = 0
    while ($queue.Count -gt 0 -and $n -lt $Max) {
        $ns = $queue.Dequeue()
        $n++
        $ns
        foreach ($child in @(Get-CimInstance -Namespace $ns -ClassName __NAMESPACE -ErrorAction SilentlyContinue)) {
            $queue.Enqueue(('{0}\{1}' -f $ns, $child.Name))
        }
    }
}

function Get-WTWmiPersistence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $all = New-Object System.Collections.Generic.List[object]
    $state = @{ namespaces = 0 }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\wmi_persistence.csv' -Source 'CIM:__EventFilter/__EventConsumer/__FilterToConsumerBinding (all namespaces)' -ScriptBlock {
        foreach ($ns in @(Get-WTWmiNamespace -Root 'root')) {
            $state.namespaces++
            foreach ($cls in @('__EventFilter', '__EventConsumer', '__FilterToConsumerBinding')) {
                foreach ($inst in @(Get-CimInstance -Namespace $ns -ClassName $cls -ErrorAction SilentlyContinue)) {
                    $props = ConvertTo-WTPlainObject -InputObject $inst
                    $sid = ''
                    if ($inst.CimInstanceProperties.Name -contains 'CreatorSID' -and $null -ne $inst.CreatorSID) {
                        try { $sid = (New-Object -TypeName Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$inst.CreatorSID), 0).Value } catch { $sid = '' }
                    }
                    $detail = @()
                    foreach ($pn in @('Name', 'Query', 'EventNamespace', 'CommandLineTemplate', 'ExecutablePath', 'ScriptingEngine', 'ScriptFileName', 'ScriptText', 'Filter', 'Consumer', 'DestinationServer', 'FileName', 'Text')) {
                        if ($props.Contains($pn) -and $null -ne $props[$pn] -and [string]$props[$pn] -ne '') { $detail += ('{0}={1}' -f $pn, $props[$pn]) }
                    }
                    $all.Add([pscustomobject]@{ namespace = $ns; class = $inst.CimClass.CimClassName; creator_sid = $sid; properties = $props })
                    [pscustomobject]@{
                        namespace   = $ns
                        base_class  = $cls
                        class       = $inst.CimClass.CimClassName
                        name        = [string]$props['Name']
                        creator_sid = $sid
                        details     = ($detail -join ' || ')
                    }
                }
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\wmi_persistence.json' -Source 'CIM (full properties)' -Format 'json' -ScriptBlock {
        [pscustomobject]@{ namespaces_scanned = $state.namespaces; instances = $all.ToArray() }
    }
}

function Get-WTAutorun {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    $cache = @{}
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\autoruns_registry.csv' -Source 'Registry (Run/RunOnce/Winlogon/IFEO/AppInit/LSA/...)' -ScriptBlock {
        $hives = @([pscustomobject]@{ Sid = 'HKLM'; Path = 'Registry::HKEY_LOCAL_MACHINE' }) + @(Get-WTLoadedUserHive)
        $perHive = @(
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
            'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
            'SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows',
            'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
            'SOFTWARE\Microsoft\Command Processor',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad',
            'Environment'
        )
        foreach ($h in $hives) {
            foreach ($rel in $perHive) {
                $only = @()
                if ($rel -like '*Windows NT\CurrentVersion\Windows') { $only = @('Load', 'Run', 'AppInit_DLLs', 'LoadAppInit_DLLs', 'RequireSignedAppInit_DLLs', 'IconServiceLib') }
                elseif ($rel -like '*Winlogon') { $only = @('Shell', 'Userinit', 'Taskman', 'AppSetup', 'System', 'VmApplet', 'GinaDLL') }
                elseif ($rel -eq 'Environment') { $only = @('UserInitMprLogonScript', 'COR_PROFILER', 'COR_ENABLE_PROFILING', 'COR_PROFILER_PATH') }
                elseif ($rel -like '*Command Processor') { $only = @('AutoRun') }
                Get-WTRegistryValueRow -ProviderPath ($h.Path + '\' + $rel) -Location $rel -Hive $h.Sid -OnlyValues $only
            }
        }
        $hklm = 'Registry::HKEY_LOCAL_MACHINE\'
        $single = @(
            @('SYSTEM\CurrentControlSet\Control\Session Manager', @('BootExecute', 'SetupExecute', 'Execute', 'S0InitialCommand')),
            @('SYSTEM\CurrentControlSet\Control\Lsa', @('Authentication Packages', 'Security Packages', 'Notification Packages')),
            @('SYSTEM\CurrentControlSet\Control\Lsa\OSConfig', @('Security Packages')),
            @('SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls', @()),
            @('SYSTEM\CurrentControlSet\Control\NetworkProvider\Order', @('ProviderOrder')),
            @('SOFTWARE\Microsoft\Netsh', @()),
            @('SOFTWARE\Classes\exefile\shell\open\command', @()),
            @('SYSTEM\CurrentControlSet\Control\SafeBoot', @('AlternateShell'))
        )
        foreach ($s in $single) { Get-WTRegistryValueRow -ProviderPath ($hklm + $s[0]) -Location $s[0] -Hive 'HKLM' -OnlyValues $s[1] }
        $withSubkeys = @(
            @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', @('Debugger', 'GlobalFlag', 'VerifierDlls')),
            @('SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', @('Debugger', 'GlobalFlag', 'VerifierDlls')),
            @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit', @('MonitorProcess', 'ReportingMode')),
            @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify', @('DllName')),
            @('SOFTWARE\Microsoft\Active Setup\Installed Components', @('StubPath')),
            @('SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components', @('StubPath')),
            @('SYSTEM\CurrentControlSet\Control\Print\Monitors', @('Driver')),
            @('SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders', @('DllName')),
            @('SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects', @())
        )
        foreach ($w in $withSubkeys) {
            foreach ($k in @(Get-ChildItem -LiteralPath ($hklm + $w[0]) -ErrorAction SilentlyContinue)) {
                $rows = @(Get-WTRegistryValueRow -ProviderPath $k.PSPath -Location $w[0] -Hive 'HKLM' -OnlyValues $w[1])
                if ($w[1].Count -eq 0 -and $rows.Count -eq 0) {
                    [pscustomobject]@{ location = $w[0]; hive = 'HKLM'; key = ($k.PSPath -replace '^.*::', ''); value = '(subkey)'; data = $k.PSChildName }
                }
                $rows
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\autoruns_startup_folders.csv' -Source 'Startup folders (all users + every profile)' -ScriptBlock {
        $dirs = New-Object System.Collections.Generic.List[object]
        $dirs.Add(@('AllUsers', (Join-Path -Path $env:ProgramData -ChildPath 'Microsoft\Windows\Start Menu\Programs\Startup')))
        foreach ($p in @($Ctx.UserProfiles)) {
            $dirs.Add(@($p.OutName, (Join-Path -Path $p.Path -ChildPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')))
        }
        foreach ($d in $dirs) {
            if (-not [IO.Directory]::Exists($d[1])) { continue }
            foreach ($f in @(Get-WTFileInDirectory -Path $d[1])) {
                $bin = Get-WTBinaryInfo -Path $f.FullName -Cache $cache
                [pscustomobject]@{
                    scope        = $d[0]
                    path         = $f.FullName
                    size         = $f.Length
                    created_utc  = (ConvertTo-WTIsoUtc -Value $f.CreationTimeUtc)
                    modified_utc = (ConvertTo-WTIsoUtc -Value $f.LastWriteTimeUtc)
                    sha256       = $bin.sha256
                    sig_status   = $bin.sig_status
                    signer       = $bin.signer
                }
            }
        }
    }
}

function Get-WTFirewallProxy {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\firewall\profiles.csv' -Source 'Get-NetFirewallProfile' -ScriptBlock {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            [pscustomobject]@{
                name             = $p.Name
                enabled          = [string]$p.Enabled
                default_inbound  = [string]$p.DefaultInboundAction
                default_outbound = [string]$p.DefaultOutboundAction
                log_file         = $p.LogFileName
                log_allowed      = [string]$p.LogAllowed
                log_blocked      = [string]$p.LogBlocked
                notify           = [string]$p.NotifyOnListen
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\firewall\rules.csv' -Source 'Get-NetFirewallRule' -ScriptBlock {
        foreach ($r in @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop)) {
            [pscustomobject]@{
                name         = $r.Name
                display_name = $r.DisplayName
                enabled      = [string]$r.Enabled
                direction    = [string]$r.Direction
                action       = [string]$r.Action
                profile      = [string]$r.Profile
                group        = $r.Group
                source       = [string]$r.PolicyStoreSourceType
                description  = $r.Description
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\firewall\netsh_rules_verbose.txt' -Exe 'netsh.exe' -Arguments 'advfirewall firewall show rule name=all verbose'
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\firewall\netsh_allprofiles.txt' -Exe 'netsh.exe' -Arguments 'advfirewall show allprofiles'
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\winhttp_proxy.txt' -Exe 'netsh.exe' -Arguments 'winhttp show proxy'
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\network\proxy_settings.csv' -Source 'Registry: Internet Settings (HKLM + loaded users)' -ScriptBlock {
        $targets = @([pscustomobject]@{ Sid = 'HKLM'; Path = 'Registry::HKEY_LOCAL_MACHINE' }) + @(Get-WTLoadedUserHive)
        foreach ($t in $targets) {
            foreach ($rel in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings')) {
                Get-WTRegistryValueRow -ProviderPath ($t.Path + '\' + $rel) -Location $rel -Hive $t.Sid -OnlyValues @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')
            }
        }
    }
}

function Get-WTLocalAccount {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\accounts\local_users.csv' -Source 'Get-LocalUser | Win32_UserAccount' -ScriptBlock {
        $users = $null
        try { $users = @(Get-LocalUser -ErrorAction Stop) } catch { $users = $null }
        if ($null -ne $users) {
            foreach ($u in $users) {
                [pscustomobject]@{
                    name              = $u.Name
                    sid               = [string]$u.SID
                    enabled           = $u.Enabled
                    last_logon_utc    = (ConvertTo-WTIsoUtc -Value $u.LastLogon)
                    password_last_set = (ConvertTo-WTIsoUtc -Value $u.PasswordLastSet)
                    password_expires  = (ConvertTo-WTIsoUtc -Value $u.PasswordExpires)
                    password_required = $u.PasswordRequired
                    account_expires   = (ConvertTo-WTIsoUtc -Value $u.AccountExpires)
                    description       = $u.Description
                    source            = [string]$u.PrincipalSource
                }
            }
        } else {
            foreach ($u in @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)) {
                [pscustomobject]@{
                    name = $u.Name; sid = $u.SID; enabled = (-not $u.Disabled); last_logon_utc = ''; password_last_set = ''
                    password_expires = [string]$u.PasswordExpires; password_required = $u.PasswordRequired; account_expires = ''
                    description = $u.Description; source = 'Win32_UserAccount'
                }
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\accounts\local_group_members.csv' -Source 'Get-LocalGroup/Get-LocalGroupMember' -ScriptBlock {
        foreach ($g in @(Get-LocalGroup -ErrorAction Stop)) {
            $members = $null
            try { $members = @(Get-LocalGroupMember -SID $g.SID -ErrorAction Stop) } catch { $members = $null }
            if ($null -eq $members) {
                # Get-LocalGroupMember fails on orphaned SIDs - keep the group visible with a pointer to net.exe output
                [pscustomobject]@{ group = $g.Name; group_sid = [string]$g.SID; member = '<enumeration failed - see net_localgroup_admins.txt>'; member_sid = ''; object_class = ''; source = '' }
                continue
            }
            foreach ($m in $members) {
                [pscustomobject]@{ group = $g.Name; group_sid = [string]$g.SID; member = $m.Name; member_sid = [string]$m.SID; object_class = $m.ObjectClass; source = [string]$m.PrincipalSource }
            }
        }
    }
    Add-WTNativeStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\accounts\net_user.txt' -Exe 'net.exe' -Arguments 'user'
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\accounts\net_localgroup_admins.txt' -Source 'net localgroup <S-1-5-32-544>' -Format 'txt' -ScriptBlock {
        # The Administrators group name is localized; resolve it from its well-known SID.
        $sid = New-Object -TypeName Security.Principal.SecurityIdentifier -ArgumentList 'S-1-5-32-544'
        $name = ($sid.Translate([Security.Principal.NTAccount]).Value -split '\\')[-1]
        if ($name -match '["\r\n]') { throw 'unexpected group name' }
        Invoke-WTNativeCapture -Exe 'net.exe' -Arguments ('localgroup "{0}"' -f $name)
    }
}

function Get-WTSoftwareInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\software\installed_software.csv' -Source 'Registry: Uninstall keys (HKLM, WOW6432Node, loaded users)' -ScriptBlock {
        $roots = @(
            @('HKLM', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'),
            @('HKLM-WOW64', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
        )
        foreach ($h in @(Get-WTLoadedUserHive)) { $roots += , @($h.Sid, ($h.Path + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) }
        foreach ($r in $roots) {
            foreach ($k in @(Get-ChildItem -LiteralPath $r[1] -ErrorAction SilentlyContinue)) {
                $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $p -or -not $p.DisplayName) { continue }
                [pscustomobject]@{
                    hive             = $r[0]
                    key              = $k.PSChildName
                    name             = $p.DisplayName
                    version          = $p.DisplayVersion
                    publisher        = $p.Publisher
                    install_date     = $p.InstallDate
                    install_location = $p.InstallLocation
                    install_source   = $p.InstallSource
                    uninstall_string = $p.UninstallString
                }
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\software\hotfixes.csv' -Source 'CIM:Win32_QuickFixEngineering' -ScriptBlock {
        foreach ($q in @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop)) {
            [pscustomobject]@{ hotfix_id = $q.HotFixID; description = $q.Description; installed_on = [string]$q.InstalledOn; installed_by = $q.InstalledBy }
        }
    }
}

function Get-WTDefenderState {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\defender\computer_status.json' -Source 'Get-MpComputerStatus' -Format 'json' -ScriptBlock {
        ConvertTo-WTPlainObject -InputObject (Get-MpComputerStatus -ErrorAction Stop)
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\defender\preferences.json' -Source 'Get-MpPreference' -Format 'json' -ScriptBlock {
        ConvertTo-WTPlainObject -InputObject (Get-MpPreference -ErrorAction Stop)
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\defender\exclusions.csv' -Source 'Get-MpPreference + Registry Exclusions' -ScriptBlock {
        $pref = $null
        try { $pref = Get-MpPreference -ErrorAction Stop } catch { $pref = $null }
        if ($null -ne $pref) {
            foreach ($kind in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress')) {
                foreach ($v in @($pref.$kind)) { if ($v) { [pscustomobject]@{ source = 'Get-MpPreference'; type = $kind; value = $v } } }
            }
        }
        foreach ($base in @('SOFTWARE\Microsoft\Windows Defender\Exclusions', 'SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions')) {
            foreach ($sub in @('Paths', 'Processes', 'Extensions', 'IpAddresses', 'TemporaryPaths')) {
                $key = Get-Item -LiteralPath ('Registry::HKEY_LOCAL_MACHINE\{0}\{1}' -f $base, $sub) -ErrorAction SilentlyContinue
                if ($null -eq $key) { continue }
                foreach ($vn in $key.GetValueNames()) { [pscustomobject]@{ source = "HKLM\$base"; type = $sub; value = $vn } }
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\defender\detections.csv' -Source 'Get-MpThreatDetection' -ScriptBlock {
        foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
            [pscustomobject]@{
                detection_id    = $d.DetectionID
                threat_id       = $d.ThreatID
                detected_utc    = (ConvertTo-WTIsoUtc -Value $d.InitialDetectionTime)
                last_threat_utc = (ConvertTo-WTIsoUtc -Value $d.LastThreatStatusChangeTime)
                process         = $d.ProcessName
                user            = $d.DomainUser
                resources       = (@($d.Resources) -join ' | ')
                action_success  = $d.ActionSuccess
                status_id       = $d.ThreatStatusID
            }
        }
    }
    Invoke-WTLiveStep -Ctx $Ctx -Artifact $Artifact -RelPath 'Volatile\defender\threats.csv' -Source 'Get-MpThreat' -ScriptBlock {
        foreach ($t in @(Get-MpThreat -ErrorAction Stop)) {
            [pscustomobject]@{ threat_id = $t.ThreatID; name = $t.ThreatName; severity_id = $t.SeverityID; category_id = $t.CategoryID; active = $t.IsActive; resources = (@($t.Resources) -join ' | ') }
        }
    }
}

function Invoke-WTMemoryDump {
    <#
      Optional hook (-MemDumpTool): runs a user-supplied memory acquisition tool (e.g. winpmem) FIRST,
      writing into <case>\Memory\. WinTriage never bundles or downloads such a tool.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Ctx,
        [Parameter(Mandatory)][string]$ToolPath,
        [string]$ArgumentTemplate = '{output}',
        [int]$TimeoutSec = 7200
    )
    try {
        $tool = [IO.Path]::GetFullPath($ToolPath)
        if (-not [IO.File]::Exists($tool)) { throw "memory tool not found: $tool" }
        if ([IO.Path]::GetExtension($tool) -ne '.exe') { throw 'memory tool must be an .exe' }
        if ($ArgumentTemplate -notlike '*{output}*') { throw '-MemDumpArguments must contain the {output} placeholder' }
        if ($ArgumentTemplate -match '[&|<>^\r\n]') { throw '-MemDumpArguments contains forbidden characters' }
        $toolHash = (Get-WTFileHash -Path $tool -NoMd5).SHA256
        $memDir = Join-Path -Path $Ctx.CaseRoot -ChildPath 'Memory'
        New-WTDirectory -Path $memDir
        $out = Join-Path -Path $memDir -ChildPath 'memory.raw'
        $argLine = $ArgumentTemplate.Replace('{output}', '"' + $out + '"')
        Write-WTLog -Ctx $Ctx -Level 'WARN' -EventName 'memdump_start' -Message ('{0} {1}' -f $tool, $argLine) -Data @{ tool_sha256 = $toolHash }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-WTProcess -FilePath $tool -ArgumentList $argLine -TimeoutSec $TimeoutSec
        $files = @(Get-WTFileInDirectory -Path $memDir)
        $toolLog = Join-Path -Path $Ctx.CaseRoot -ChildPath 'Memory_tool_output.txt'
        [IO.File]::WriteAllText($toolLog, ("exit_code: {0}`r`ntimed_out: {1}`r`n--- stdout ---`r`n{2}`r`n--- stderr ---`r`n{3}" -f $r.ExitCode, $r.TimedOut, $r.StdOut, $r.StdErr))
        Write-WTLog -Ctx $Ctx -EventName 'memdump_end' -DurationMs $sw.ElapsedMilliseconds -Message ('exit {0}, {1} file(s)' -f $r.ExitCode, $files.Count)
        if ($files.Count -eq 0) { throw ('memory tool produced no output (exit {0}, timed_out {1})' -f $r.ExitCode, $r.TimedOut) }
        foreach ($f in $files) {
            New-WTResult -ArtifactId 'memory_dump' -Category 'Volatile' -Source ('physical memory via {0}' -f [IO.Path]::GetFileName($tool)) `
                -Dest ('Memory\' + $f.Name) -Method 'memdump' -Status 'collected' -Note ('tool_sha256={0}; exit_code={1}' -f $toolHash, $r.ExitCode)
        }
    } catch {
        New-WTResult -ArtifactId 'memory_dump' -Category 'Volatile' -Source $ToolPath -Method 'memdump' -Status 'failed' -ErrorMessage (Get-WTErrorMessage $_)
    }
}

function Get-WTHostInfo {
    <# host_info.json content (also used by the HTML report). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [hashtable]$Parameters = @{})
    $info = [ordered]@{}
    $info['tool'] = 'WinTriage'
    $info['tool_version'] = $Ctx.ToolVersion
    $info['case_id'] = $Ctx.CaseId
    $info['examiner'] = $Ctx.Examiner
    $info['profile'] = $Ctx.CollectionProfile
    $info['collection_start_utc'] = ConvertTo-WTIsoUtc -Value ([DateTime]::UtcNow)
    $info['hostname'] = $env:COMPUTERNAME
    $info['executed_by'] = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $info['powershell_version'] = $PSVersionTable.PSVersion.ToString()
    $info['clr_version'] = [Environment]::Version.ToString()
    $info['parameters'] = $Parameters
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $info['domain'] = $cs.Domain
        $info['part_of_domain'] = $cs.PartOfDomain
        $info['logged_on_user_console'] = $cs.UserName
        $info['manufacturer'] = $cs.Manufacturer
        $info['model'] = $cs.Model
    } catch { $info['computer_system_error'] = Get-WTErrorMessage $_ }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $cv = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        $info['os_caption'] = $os.Caption
        $info['os_version'] = $os.Version
        $info['os_build'] = $os.BuildNumber
        $info['os_ubr'] = if ($null -ne $cv) { $cv.UBR } else { $null }
        $info['os_display_version'] = if ($null -ne $cv) { $cv.DisplayVersion } else { $null }
        $info['os_architecture'] = $os.OSArchitecture
        $info['install_date_utc'] = ConvertTo-WTIsoUtc -Value $os.InstallDate
        $info['last_boot_utc'] = ConvertTo-WTIsoUtc -Value $os.LastBootUpTime
        $info['uptime_seconds'] = [long]((Get-Date) - $os.LastBootUpTime).TotalSeconds
        $info['system_drive'] = $os.SystemDrive
    } catch { $info['os_error'] = Get-WTErrorMessage $_ }
    $tz = [TimeZoneInfo]::Local
    $info['timezone_id'] = $tz.Id
    $info['timezone_utc_offset'] = $tz.GetUtcOffset([DateTime]::UtcNow).ToString()
    $info['timezone_dst_now'] = $tz.IsDaylightSavingTime([DateTime]::Now)
    try {
        $info['network_adapters'] = @(foreach ($n in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)) {
                [ordered]@{ description = $n.Description; mac = $n.MACAddress; ip = @($n.IPAddress); gateway = @($n.DefaultIPGateway); dns = @($n.DNSServerSearchOrder); dhcp = $n.DHCPEnabled }
            })
    } catch { $info['network_error'] = Get-WTErrorMessage $_ }
    try {
        $quser = Join-Path -Path $env:SystemRoot -ChildPath 'System32\quser.exe'
        if ([IO.File]::Exists($quser)) {
            $q = Invoke-WTProcess -FilePath $quser -TimeoutSec 30
            $info['logged_on_users_quser'] = @(($q.StdOut -split "`r?`n") | Where-Object { $_.Trim() })
        }
    } catch { $info['quser_error'] = Get-WTErrorMessage $_ }
    $info['user_profiles'] = @(foreach ($p in @($Ctx.UserProfiles)) { [ordered]@{ name = $p.Name; path = $p.Path; sid = $p.Sid; kind = $p.Kind; out_name = $p.OutName } })
    return $info
}

Export-ModuleMember -Function '*-WT*'
