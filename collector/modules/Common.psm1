# WinTriage - Common.psm1
# Shared engine: config, selection, user profiles, path expansion, results/manifest/log, hashing,
# isolated execution (runspace + timeout) and process execution.
#
# All functions follow the Verb-WT<Noun> naming scheme. New-WTRunspace clones every function that
# matches this scheme into the isolated runspace, so collectors must not depend on module-scoped
# ($script:) state: everything they need travels in the synchronized $Ctx hashtable.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

function Get-WTToolVersion {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return '1.0.0'
}

function Test-WTIsWindows {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    return ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)
}

function Test-WTAdmin {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    if (-not (Test-WTIsWindows)) { return $false }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-WTCaseId {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$CaseId)
    return ($CaseId -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
}

function ConvertTo-WTSafeName {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()][string]$Name, [int]$MaxLength = 64)
    $s = [regex]::Replace([string]$Name, '[^A-Za-z0-9._-]', '_')
    $s = $s.Trim([char[]]@('.', ' '))
    if ($s.Length -gt $MaxLength) { $s = $s.Substring(0, $MaxLength) }
    if ([string]::IsNullOrEmpty($s)) { $s = 'NA' }
    return $s
}

function ConvertTo-WTSafeSegment {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()][string]$Segment)
    # ':' also covers alternate data stream names ($UsnJrnl:$J -> $UsnJrnl_$J)
    $s = [regex]::Replace([string]$Segment, '[<>:"|?*\x00-\x1F]', '_')
    if ($s -eq '.' -or $s -eq '..') { $s = '_' + $s }
    return $s
}

function ConvertTo-WTIsoUtc {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [long] -or $Value -is [int]) {
        if ($Value -le 0 -or $Value -ge 2650467743999999999) { return '' }
        try { $Value = [DateTime]::FromFileTimeUtc([long]$Value) } catch { return '' }
    }
    if ($Value -is [DateTime]) {
        if ($Value -eq [DateTime]::MinValue) { return '' }
        $utc = $Value
        if ($Value.Kind -ne [DateTimeKind]::Utc) { $utc = $Value.ToUniversalTime() }
        return $utc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [Globalization.CultureInfo]::InvariantCulture)
    }
    return [string]$Value
}

function Get-WTProp {
    [CmdletBinding()]
    param([AllowNull()][object]$Object, [Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name) -and $null -ne $Object[$Name]) { return $Object[$Name] }
        return $Default
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { return $Default }
    return $p.Value
}

function Get-WTInnerException {
    [CmdletBinding()]
    param([AllowNull()][object]$ErrorRecord)
    if ($null -eq $ErrorRecord) { return $null }
    $ex = $ErrorRecord
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorRecord.Exception }
    while ($null -ne $ex -and $null -ne $ex.InnerException -and
        ($ex -is [System.Management.Automation.MethodInvocationException] -or
         $ex -is [System.Reflection.TargetInvocationException] -or
         $ex -is [System.Management.Automation.RuntimeException] -and $ex.InnerException -is [System.Exception])) {
        $ex = $ex.InnerException
    }
    return $ex
}

function Get-WTErrorMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$ErrorRecord)
    $ex = Get-WTInnerException -ErrorRecord $ErrorRecord
    if ($null -eq $ex) { return '' }
    if ($ex -is [System.Exception]) { return ($ex.Message -replace '[\r\n]+', ' ').Trim() }
    return [string]$ex
}

function Get-WTLongPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-WTIsWindows)) { return $Path }
    if ($Path.StartsWith('\\?\') -or $Path.StartsWith('\\.\')) { return $Path }
    if ($Path.StartsWith('\\')) { return '\\?\UNC\' + $Path.Substring(2) }
    if ($Path -match '^[A-Za-z]:\\') { return '\\?\' + $Path }
    return $Path
}

function New-WTDirectory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $lp = Get-WTLongPath -Path $Path
    if (-not [IO.Directory]::Exists($lp)) { [void][IO.Directory]::CreateDirectory($lp) }
}

function Remove-WTPartialFile {
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Path)
    # Only ever called on files WinTriage itself created inside the case folder.
    if ([string]::IsNullOrEmpty($Path)) { return }
    try {
        $lp = Get-WTLongPath -Path $Path
        if ([IO.File]::Exists($lp)) { [IO.File]::Delete($lp) }
    } catch {
        Write-Verbose ("Could not remove partial file {0}: {1}" -f $Path, $_.Exception.Message)
    }
}

function Join-WTRelativePath {
    [CmdletBinding()]
    [OutputType([string])]
    param([string[]]$Prefix = @(), [AllowEmptyString()][string]$Rest = '')
    $segs = New-Object System.Collections.Generic.List[string]
    foreach ($p in $Prefix) { if ($p) { $segs.Add((ConvertTo-WTSafeSegment -Segment $p)) } }
    foreach ($s in ($Rest -split '[\\/]')) { if ($s -ne '') { $segs.Add((ConvertTo-WTSafeSegment -Segment $s)) } }
    return ($segs -join '\')
}

function Get-WTDestRelativePath {
    <#
      Maps a source path to its location inside the case folder:
        C:\Windows\System32\config\SAM           -> Disk\C\Windows\System32\config\SAM
        C:\Users\bob\NTUSER.DAT (profile 'bob')  -> Users\bob\NTUSER.DAT
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$SourcePath, [AllowNull()][object]$UserProfile = $null)
    $src = $SourcePath -replace '/', '\'
    if ($null -ne $UserProfile) {
        $root = ([string]$UserProfile.Path -replace '/', '\').TrimEnd('\')
        if ($root -and $src.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
            return (Join-WTRelativePath -Prefix @('Users', [string]$UserProfile.OutName) -Rest $src.Substring($root.Length + 1))
        }
    }
    if ($src -match '^([A-Za-z]):\\(.*)$') {
        return (Join-WTRelativePath -Prefix @('Disk', $Matches[1].ToUpperInvariant()) -Rest $Matches[2])
    }
    if ($src -match '^\\\\([^\\]+)\\(.*)$') {
        return (Join-WTRelativePath -Prefix @('Remote', $Matches[1]) -Rest $Matches[2])
    }
    return (Join-WTRelativePath -Prefix @('Disk', 'root') -Rest $src)
}

function Test-WTPathOnVolume {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Volume)
    # Pure string comparison (testable anywhere). Caller passes a full path.
    $p = $Path
    if ($p.StartsWith('\\?\')) { $p = $p.Substring(4) }
    if ($p -match '^([A-Za-z]):' -and $Volume -match '^([A-Za-z]):?') {
        $pd = $p.Substring(0, 1)
        $vd = $Volume.Substring(0, 1)
        return [string]::Equals($pd, $vd, [StringComparison]::OrdinalIgnoreCase)
    }
    return $false
}

function Resolve-WTPlaceholder {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Template, [AllowNull()][object]$UserProfile = $null)
    $s = $Template
    if ($null -ne $UserProfile) {
        $s = $s.Replace('{UserProfile}', [string]$UserProfile.Path).Replace('{SID}', [string]$UserProfile.Sid)
    }
    return [Environment]::ExpandEnvironmentVariables($s)
}

# --------------------------------------------------------------------------------------------- config

function ConvertTo-WTArtifact {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Raw)
    [pscustomobject]@{
        id                       = [string](Get-WTProp $Raw 'id' '')
        name                     = [string](Get-WTProp $Raw 'name' '')
        spec_ref                 = [int](Get-WTProp $Raw 'spec_ref' 0)
        category                 = [string](Get-WTProp $Raw 'category' '')
        method                   = [string](Get-WTProp $Raw 'method' '')
        profiles                 = @(Get-WTProp $Raw 'profiles' @())
        enabled                  = [bool](Get-WTProp $Raw 'enabled' $true)
        sensitive                = [bool](Get-WTProp $Raw 'sensitive' $false)
        order                    = [int](Get-WTProp $Raw 'order' 1000)
        timeout_sec              = [int](Get-WTProp $Raw 'timeout_sec' 600)
        max_size_mb              = [double](Get-WTProp $Raw 'max_size_mb' 0)
        scope                    = [string](Get-WTProp $Raw 'scope' 'system')
        include_default_profiles = [bool](Get-WTProp $Raw 'include_default_profiles' $false)
        collector                = [string](Get-WTProp $Raw 'collector' '')
        paths                    = @(Get-WTProp $Raw 'paths' @())
        recurse                  = [bool](Get-WTProp $Raw 'recurse' $false)
        hive_path                = [string](Get-WTProp $Raw 'hive_path' '')
        key                      = [string](Get-WTProp $Raw 'key' '')
        log_paths                = @(Get-WTProp $Raw 'log_paths' @())
        channels                 = @(Get-WTProp $Raw 'channels' @())
        volume                   = [string](Get-WTProp $Raw 'volume' '%SystemDrive%')
        ntfs_path                = [string](Get-WTProp $Raw 'ntfs_path' '')
        stream                   = [string](Get-WTProp $Raw 'stream' '')
        sparse                   = [string](Get-WTProp $Raw 'sparse' 'zero')
        description              = [string](Get-WTProp $Raw 'description' '')
    }
}

function Test-WTConfig {
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][object]$Config)
    $errors = New-Object System.Collections.Generic.List[string]
    $validCategories = @('Volatile', 'Registry', 'EventLogs', 'FileSystem', 'Execution', 'Persistence', 'UserActivity', 'Logs')
    $validMethods = @('live', 'hive', 'evtx', 'file', 'ntfs_raw')

    $ver = Get-WTProp $Config 'schema_version' 0
    if ($ver -ne 1) { $errors.Add("schema_version must be 1 (got '$ver')") }
    $arts = @(Get-WTProp $Config 'artifacts' @())
    if ($arts.Count -eq 0) {
        $errors.Add('artifacts array is missing or empty')
        return , $errors.ToArray()
    }

    $seen = @{}
    foreach ($raw in $arts) {
        $a = ConvertTo-WTArtifact -Raw $raw
        $label = $a.id
        if (-not $label) { $label = '<missing id>' }
        if ($a.id -cnotmatch '^[a-z0-9_]{2,48}$') { $errors.Add("${label}: id must match ^[a-z0-9_]{2,48}$") }
        if ($seen.ContainsKey($a.id)) { $errors.Add("${label}: duplicate id") } else { $seen[$a.id] = $true }
        if (-not $a.name) { $errors.Add("${label}: name is required") }
        if ($validCategories -notcontains $a.category) { $errors.Add("${label}: invalid category '$($a.category)'") }
        if ($validMethods -notcontains $a.method) { $errors.Add("${label}: invalid method '$($a.method)'") }
        if ($a.profiles.Count -eq 0) { $errors.Add("${label}: profiles must not be empty") }
        foreach ($pr in $a.profiles) { if (@('Quick', 'Full') -notcontains $pr) { $errors.Add("${label}: invalid profile '$pr'") } }
        if ($a.timeout_sec -lt 5 -or $a.timeout_sec -gt 14400) { $errors.Add("${label}: timeout_sec must be 5..14400") }
        if ($a.max_size_mb -lt 0) { $errors.Add("${label}: max_size_mb must be >= 0") }
        if (@('system', 'user') -notcontains $a.scope) { $errors.Add("${label}: scope must be 'system' or 'user'") }

        switch ($a.method) {
            'live' { if ($a.collector -notmatch '^Get-WT[A-Za-z]+$') { $errors.Add("${label}: live artifacts need collector matching ^Get-WT[A-Za-z]+$") } }
            'file' { if ($a.paths.Count -eq 0) { $errors.Add("${label}: file artifacts need paths") } }
            'hive' {
                if (-not $a.hive_path) { $errors.Add("${label}: hive artifacts need hive_path") }
                if ($a.key -and $a.key -notmatch '^(HKLM|HKU)\\[A-Za-z0-9_{}.\-]+$') { $errors.Add("${label}: key must be HKLM\<name> or HKU\<name>") }
            }
            'evtx' { if ($a.channels.Count -eq 0) { $errors.Add("${label}: evtx artifacts need channels") } }
            'ntfs_raw' {
                if ($a.ntfs_path -notmatch '^\\') { $errors.Add("${label}: ntfs_path must start with '\'") }
                if (@('skip', 'zero') -notcontains $a.sparse) { $errors.Add("${label}: sparse must be 'skip' or 'zero'") }
            }
        }

        $allPaths = @($a.paths) + @($a.log_paths)
        if ($a.hive_path) { $allPaths += $a.hive_path }
        foreach ($pth in $allPaths) {
            if (@($pth -split '[\\/]') -contains '..') { $errors.Add("${label}: '..' is not allowed in paths ($pth)") }
            if ($a.scope -eq 'user' -and -not ([string]$pth).StartsWith('{UserProfile}')) { $errors.Add("${label}: user-scope paths must start with {UserProfile} ($pth)") }
            if ($a.scope -eq 'system' -and ([string]$pth).Contains('{UserProfile}')) { $errors.Add("${label}: {UserProfile} used in a system-scope artifact ($pth)") }
        }
    }
    return , $errors.ToArray()
}

function Import-WTConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Json)
    try {
        $cfg = $Json | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw ("artifacts.json is not valid JSON: {0}" -f $_.Exception.Message)
    }
    $errs = @(Test-WTConfig -Config $cfg)
    if ($errs.Count -gt 0) {
        throw ("artifacts.json failed validation:`n - " + ($errs -join "`n - "))
    }
    $list = @(foreach ($raw in @($cfg.artifacts)) { ConvertTo-WTArtifact -Raw $raw })
    return [pscustomobject]@{ SchemaVersion = 1; Artifacts = $list }
}

function Select-WTArtifact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Artifacts,
        [ValidateSet('Quick', 'Full')][string]$CollectionProfile = 'Quick',
        [string[]]$Include = @(),
        [string[]]$Exclude = @(),
        [switch]$IncludeSensitive
    )
    $inc = @($Include | Where-Object { $_ })
    $exc = @($Exclude | Where-Object { $_ })
    foreach ($a in ($Artifacts | Sort-Object -Property order, id)) {
        $selected = $false
        $reason = ''
        if ($inc.Count -gt 0) {
            foreach ($pat in $inc) { if ($a.id -like $pat) { $selected = $true } }
            if (-not $selected) { $reason = 'not in -Include' }
        } elseif (-not $a.enabled) {
            $reason = 'disabled by default (use -Include)'
        } elseif ($a.profiles -notcontains $CollectionProfile) {
            $reason = "not in profile $CollectionProfile"
        } else {
            $selected = $true
        }
        if ($selected) {
            foreach ($pat in $exc) { if ($a.id -like $pat) { $selected = $false; $reason = 'excluded by -Exclude' } }
        }
        $sensitiveBlocked = $false
        if ($selected -and $a.sensitive -and -not $IncludeSensitive) {
            $selected = $false
            $sensitiveBlocked = $true
            $reason = 'sensitive: requires -IncludeSensitive'
        }
        [pscustomobject]@{ Artifact = $a; Selected = $selected; SensitiveBlocked = $sensitiveBlocked; Reason = $reason }
    }
}

# --------------------------------------------------------------------------------------- user profiles

function Get-WTProfileListEntry {
    [CmdletBinding()]
    param()
    $root = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue
        if ($null -ne $p -and $p.ProfileImagePath) {
            [pscustomobject]@{ Sid = [string]$k.PSChildName; Path = [Environment]::ExpandEnvironmentVariables([string]$p.ProfileImagePath) }
        }
    }
}

function Get-WTProfileDirectory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$UsersRoot)
    if (-not [IO.Directory]::Exists($UsersRoot)) { return }
    $di = New-Object -TypeName IO.DirectoryInfo -ArgumentList $UsersRoot
    foreach ($d in $di.GetDirectories()) {
        if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue } # 'All Users', 'Default User' junctions
        $d.FullName
    }
}

function Get-WTUserProfile {
    <#
      All user profiles: HKLM ProfileList (includes systemprofile, LocalService, NetworkService)
      plus any folder under C:\Users that is not registered (orphaned/deleted accounts).
      Kind = User | System | Default. OutName is unique and filename-safe.
    #>
    [CmdletBinding()]
    param([string]$UsersRoot = '')
    if (-not $UsersRoot) { $UsersRoot = Join-Path -Path ([string]$env:SystemDrive + '\') -ChildPath 'Users' }
    $defaultNames = @('Default', 'Default User', 'Public', 'All Users')
    $systemSids = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')
    $byPath = @{}
    $list = New-Object System.Collections.Generic.List[object]

    $add = {
        param([string]$Sid, [string]$Path, [string]$Source)
        $norm = ($Path -replace '/', '\').TrimEnd('\')
        if (-not $norm -or $byPath.ContainsKey($norm)) { return }
        $leaf = ($norm -split '\\')[-1]
        $kind = 'User'
        if ($systemSids -contains $Sid) { $kind = 'System' }
        elseif ($defaultNames -contains $leaf) { $kind = 'Default' }
        $obj = [pscustomobject]@{ Name = $leaf; Path = $Path; Sid = $Sid; Kind = $kind; Source = $Source; OutName = '' }
        $byPath[$norm] = $obj
        $list.Add($obj)
    }

    foreach ($e in @(Get-WTProfileListEntry)) { & $add $e.Sid $e.Path 'ProfileList' }
    foreach ($d in @(Get-WTProfileDirectory -UsersRoot $UsersRoot)) { & $add '' $d 'Directory' }

    $used = @{}
    foreach ($p in $list) {
        $base = ConvertTo-WTSafeName -Name $p.Name
        $name = $base
        $i = 2
        while ($used.ContainsKey($name)) { $name = '{0}_{1}' -f $base, $i; $i++ }
        $used[$name] = $true
        $p.OutName = $name
    }
    return $list.ToArray()
}

# ------------------------------------------------------------------------------------- path expansion

function Test-WTWildcard {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Text)
    return ($Text.Contains('*') -or $Text.Contains('?'))
}

function Test-WTLike {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Pattern)
    $escaped = $Pattern.Replace('`', '``').Replace('[', '`[').Replace(']', '`]')
    $wp = New-Object -TypeName System.Management.Automation.WildcardPattern -ArgumentList $escaped, ([System.Management.Automation.WildcardOptions]::IgnoreCase)
    return $wp.IsMatch($Name)
}

function Get-WTSubDirectory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $di = New-Object -TypeName IO.DirectoryInfo -ArgumentList $Path
        foreach ($s in $di.GetDirectories()) {
            if (-not ($s.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $s }
        }
    } catch {
        Write-Verbose ("Cannot list {0}: {1}" -f $Path, $_.Exception.Message)
    }
}

function Get-WTFileInDirectory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $di = New-Object -TypeName IO.DirectoryInfo -ArgumentList $Path
        foreach ($f in $di.GetFiles()) { $f }
    } catch {
        Write-Verbose ("Cannot list {0}: {1}" -f $Path, $_.Exception.Message)
    }
}

function Get-WTDirectoryTree {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [int]$MaxDepth = 32)
    # Breadth-first, does not follow junctions/symlinks (avoids loops such as 'Application Data').
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue(@($Path, 0))
    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue()
        $dir = [string]$item[0]
        $depth = [int]$item[1]
        $dir
        if ($depth -ge $MaxDepth) { continue }
        foreach ($s in @(Get-WTSubDirectory -Path $dir)) { $queue.Enqueue(@($s.FullName, ($depth + 1))) }
    }
}

function Expand-WTPathPattern {
    <#
      Expands an absolute path pattern. '*' and '?' are allowed in any segment.
      -Recurse searches the final segment in every sub-directory. Accepts '\' or '/' separators.
      Matching is done with WildcardPattern (avoids the .NET 8.3 quirk where '*.evt' also matches '.evtx').
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Pattern, [switch]$Recurse, [int]$MaxFiles = 200000)

    $root = $null
    $rest = $null
    if ($Pattern -match '^(\\\\[^\\/]+[\\/][^\\/]+)[\\/](.*)$') { $root = $Matches[1] + '\'; $rest = $Matches[2] }
    elseif ($Pattern -match '^([A-Za-z]:)[\\/](.*)$') { $root = $Matches[1] + '\'; $rest = $Matches[2] }
    elseif ($Pattern -match '^/(.*)$') { $root = '/'; $rest = $Matches[1] }
    else { Write-Verbose "Not an absolute path pattern: $Pattern"; return }

    $segments = @($rest -split '[\\/]' | Where-Object { $_ -ne '' })
    if ($segments.Count -eq 0) { return }
    foreach ($seg in $segments) { if ($seg -eq '..') { throw "'..' is not allowed in path patterns: $Pattern" } }

    $dirs = @($root)
    for ($i = 0; $i -lt $segments.Count - 1; $i++) {
        $seg = $segments[$i]
        $next = New-Object System.Collections.Generic.List[string]
        foreach ($d in $dirs) {
            if (Test-WTWildcard -Text $seg) {
                foreach ($sub in @(Get-WTSubDirectory -Path $d)) {
                    if (Test-WTLike -Name $sub.Name -Pattern $seg) { $next.Add($sub.FullName) }
                }
            } else {
                $cand = [IO.Path]::Combine($d, $seg)
                if ([IO.Directory]::Exists($cand)) { $next.Add($cand) }
            }
        }
        $dirs = $next.ToArray()
        if ($dirs.Count -eq 0) { return }
    }

    $leaf = $segments[$segments.Count - 1]
    $count = 0
    foreach ($d in $dirs) {
        $searchDirs = @($d)
        if ($Recurse) { $searchDirs = @(Get-WTDirectoryTree -Path $d) }
        foreach ($sd in $searchDirs) {
            if (Test-WTWildcard -Text $leaf) {
                foreach ($f in @(Get-WTFileInDirectory -Path $sd)) {
                    if (Test-WTLike -Name $f.Name -Pattern $leaf) { $f.FullName; $count++ }
                }
            } else {
                $cand = [IO.Path]::Combine($sd, $leaf)
                if ([IO.File]::Exists($cand)) { $cand; $count++ }
            }
            if ($count -ge $MaxFiles) { Write-Warning "File limit $MaxFiles reached for pattern $Pattern"; return }
        }
    }
}

# ----------------------------------------------------------------------------------- results & output

function Get-WTManifestColumn {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('artifact_id', 'category', 'source_path', 'dest_path', 'size', 'sha256', 'md5',
        'created_utc', 'modified_utc', 'accessed_utc', 'entry_modified_utc',
        'method', 'status', 'error', 'note', 'collected_utc')
}

function New-WTResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ArtifactId,
        [AllowEmptyString()][string]$Category = '',
        [AllowEmptyString()][string]$Source = '',
        [AllowEmptyString()][string]$Dest = '',
        [AllowEmptyString()][string]$Method = '',
        [string]$Status = 'pending',
        [AllowEmptyString()][string]$ErrorMessage = '',
        [AllowEmptyString()][string]$Note = ''
    )
    [pscustomobject]@{
        artifact_id        = $ArtifactId
        category           = $Category
        source_path        = $Source
        dest_path          = $Dest
        size               = [long]-1
        sha256             = ''
        md5                = ''
        created_utc        = ''
        modified_utc       = ''
        accessed_utc       = ''
        entry_modified_utc = ''
        method             = $Method
        status             = $Status
        error              = $ErrorMessage
        note               = $Note
        collected_utc      = (ConvertTo-WTIsoUtc -Value ([DateTime]::UtcNow))
    }
}

function Get-WTFileTime {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $r = [pscustomobject]@{ created_utc = ''; modified_utc = ''; accessed_utc = ''; entry_modified_utc = '' }
    if ('WinTriage.FileOps' -as [type]) {
        try {
            $t = [WinTriage.FileOps]::GetTimes($Path)
            if ($null -ne $t) {
                $r.created_utc = ConvertTo-WTIsoUtc -Value ([long]$t[0])
                $r.modified_utc = ConvertTo-WTIsoUtc -Value ([long]$t[1])
                $r.accessed_utc = ConvertTo-WTIsoUtc -Value ([long]$t[2])
                $r.entry_modified_utc = ConvertTo-WTIsoUtc -Value ([long]$t[3])
                return $r
            }
        } catch {
            Write-Verbose ("GetTimes failed for {0}: {1}" -f $Path, $_.Exception.Message)
        }
    }
    try {
        $fi = New-Object -TypeName IO.FileInfo -ArgumentList (Get-WTLongPath -Path $Path)
        if ($fi.Exists) {
            $r.created_utc = ConvertTo-WTIsoUtc -Value $fi.CreationTimeUtc
            $r.modified_utc = ConvertTo-WTIsoUtc -Value $fi.LastWriteTimeUtc
            $r.accessed_utc = ConvertTo-WTIsoUtc -Value $fi.LastAccessTimeUtc
        }
    } catch {
        Write-Verbose ("FileInfo failed for {0}: {1}" -f $Path, $_.Exception.Message)
    }
    return $r
}

function Set-WTResultTime {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Result, [AllowNull()][object]$Times)
    if ($null -eq $Times) { return }
    $Result.created_utc = $Times.created_utc
    $Result.modified_utc = $Times.modified_utc
    $Result.accessed_utc = $Times.accessed_utc
    $Result.entry_modified_utc = $Times.entry_modified_utc
}

function Get-WTFileSize {
    [CmdletBinding()]
    [OutputType([long])]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $fi = New-Object -TypeName IO.FileInfo -ArgumentList (Get-WTLongPath -Path $Path)
        if ($fi.Exists) { return [long]$fi.Length }
    } catch {
        Write-Verbose ("Size lookup failed for {0}: {1}" -f $Path, $_.Exception.Message)
    }
    return [long]-1
}

function ConvertTo-WTHex {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][byte[]]$Bytes)
    if ($null -eq $Bytes) { return '' }
    return ([BitConverter]::ToString($Bytes)).Replace('-', '')
}

function Get-WTFileHash {
    <# SHA256 + MD5 in a single read pass. MD5 is skipped (empty) on FIPS-enforcing hosts. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$NoMd5)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $md5 = $null
    if (-not $NoMd5) {
        try { $md5 = [System.Security.Cryptography.MD5]::Create() } catch { $md5 = $null }
    }
    $fs = $null
    try {
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $fs = New-Object -TypeName IO.FileStream -ArgumentList (Get-WTLongPath -Path $Path), ([IO.FileMode]::Open), ([IO.FileAccess]::Read), $share, 4194304
        $buf = New-Object -TypeName byte[] -ArgumentList 4194304
        $total = [long]0
        while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
            [void]$sha.TransformBlock($buf, 0, $n, $null, 0)
            if ($null -ne $md5) { [void]$md5.TransformBlock($buf, 0, $n, $null, 0) }
            $total += $n
        }
        [void]$sha.TransformFinalBlock($buf, 0, 0)
        $md5Hex = ''
        if ($null -ne $md5) {
            [void]$md5.TransformFinalBlock($buf, 0, 0)
            $md5Hex = ConvertTo-WTHex -Bytes $md5.Hash
        }
        return [pscustomobject]@{ SHA256 = (ConvertTo-WTHex -Bytes $sha.Hash); MD5 = $md5Hex; Size = $total }
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
        $sha.Dispose()
        if ($null -ne $md5) { $md5.Dispose() }
    }
}

function ConvertTo-WTCsvField {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    if ($s.IndexOfAny([char[]]@('"', ',', "`r", "`n")) -ge 0 -or $s.StartsWith(' ') -or $s.EndsWith(' ')) {
        return '"' + $s.Replace('"', '""') + '"'
    }
    return $s
}

function New-WTContext {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$CaseRoot = '',
        [string]$CaseId = 'CASE',
        [AllowEmptyString()][string]$Examiner = '',
        [string]$CollectionProfile = 'Quick',
        [double]$MaxFileSizeMB = 0,
        [switch]$DryRun,
        [switch]$NoVss,
        [switch]$NoRawNtfs,
        [switch]$RawHives,
        [switch]$IncludeSensitive,
        [object[]]$UserProfiles = @()
    )
    $ctx = [hashtable]::Synchronized(@{})
    $ctx.CaseRoot = $CaseRoot
    $ctx.CaseId = $CaseId
    $ctx.Examiner = $Examiner
    $ctx.CollectionProfile = $CollectionProfile
    $ctx.MaxFileSizeMB = $MaxFileSizeMB
    $ctx.DryRun = [bool]$DryRun
    $ctx.NoVss = [bool]$NoVss
    $ctx.NoRawNtfs = [bool]$NoRawNtfs
    $ctx.RawHives = [bool]$RawHives
    $ctx.IncludeSensitive = [bool]$IncludeSensitive
    $ctx.UserProfiles = @($UserProfiles)
    $ctx.LogPath = ''
    $ctx.ManifestPath = ''
    if ($CaseRoot -and -not $DryRun) {
        $ctx.LogPath = Join-Path -Path $CaseRoot -ChildPath 'collection_log.jsonl'
        $ctx.ManifestPath = Join-Path -Path $CaseRoot -ChildPath 'manifest.csv'
    }
    $ctx.LogLock = New-Object -TypeName System.Object
    $ctx.Vss = [hashtable]::Synchronized(@{})
    $ctx.Ntfs = [hashtable]::Synchronized(@{})
    $ctx.CollectedSources = [hashtable]::Synchronized(@{})
    $ctx.Results = New-Object -TypeName System.Collections.ArrayList
    $ctx.Stats = @{ TotalBytes = [long]0 }
    $ctx.Runspace = $null
    $ctx.CurrentPs = $null
    $ctx.ToolVersion = Get-WTToolVersion
    return $ctx
}

function Initialize-WTOutput {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx)
    if (-not $Ctx.CaseRoot -or $Ctx.DryRun) { return }
    New-WTDirectory -Path $Ctx.CaseRoot
    $enc = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    [IO.File]::WriteAllText($Ctx.ManifestPath, ((Get-WTManifestColumn) -join ',') + "`r`n", $enc)
    [IO.File]::WriteAllText($Ctx.LogPath, '', $enc)
}

function Write-WTLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Ctx,
        [ValidateSet('DEBUG', 'INFO', 'WARN', 'ERROR')][string]$Level = 'INFO',
        [Parameter(Mandatory)][string]$EventName,
        [AllowEmptyString()][string]$ArtifactId = '',
        [AllowEmptyString()][string]$Message = '',
        [AllowNull()][object]$DurationMs = $null,
        [hashtable]$Data = @{}
    )
    if (-not $Ctx.LogPath) { return }
    $entry = [ordered]@{
        ts_utc      = ConvertTo-WTIsoUtc -Value ([DateTime]::UtcNow)
        level       = $Level
        event       = $EventName
        artifact_id = $ArtifactId
        message     = $Message
    }
    if ($null -ne $DurationMs) { $entry['duration_ms'] = [long]$DurationMs }
    foreach ($k in $Data.Keys) { $entry[[string]$k] = $Data[$k] }
    $line = ConvertTo-Json -InputObject $entry -Compress -Depth 5
    [System.Threading.Monitor]::Enter($Ctx.LogLock)
    try {
        [IO.File]::AppendAllText($Ctx.LogPath, $line + "`n", (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
    } finally {
        [System.Threading.Monitor]::Exit($Ctx.LogLock)
    }
}

function Add-WTManifestRow {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Result)
    if (-not $Ctx.ManifestPath) { return }
    $fields = foreach ($c in (Get-WTManifestColumn)) { ConvertTo-WTCsvField -Value (Get-WTProp $Result $c '') }
    $line = ($fields -join ',')
    [System.Threading.Monitor]::Enter($Ctx.LogLock)
    try {
        [IO.File]::AppendAllText($Ctx.ManifestPath, $line + "`r`n", (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
    } finally {
        [System.Threading.Monitor]::Exit($Ctx.LogLock)
    }
}

function Complete-WTResult {
    <# Main-thread post-processing of one result: hash, stats, manifest row, log line. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Result)
    if ($Result.status -eq 'collected' -and $Result.dest_path -and $Ctx.CaseRoot) {
        $full = Join-Path -Path $Ctx.CaseRoot -ChildPath $Result.dest_path
        try {
            $h = Get-WTFileHash -Path $full
            $Result.sha256 = $h.SHA256
            $Result.md5 = $h.MD5
            $Result.size = $h.Size
        } catch {
            $Result.note = (([string]$Result.note) + ' hash_error: ' + (Get-WTErrorMessage $_)).Trim()
        }
    }
    $st = [string]$Result.status
    if (-not $Ctx.Stats.ContainsKey($st)) { $Ctx.Stats[$st] = 0 }
    $Ctx.Stats[$st] = [int]$Ctx.Stats[$st] + 1
    if (($st -eq 'collected' -or $st -eq 'dryrun') -and [long]$Result.size -gt 0) {
        $Ctx.Stats.TotalBytes = [long]$Ctx.Stats.TotalBytes + [long]$Result.size
    }
    [void]$Ctx.Results.Add($Result)
    Add-WTManifestRow -Ctx $Ctx -Result $Result
    $level = 'INFO'
    if ($st -eq 'failed' -or $st -eq 'timeout') { $level = 'ERROR' }
    Write-WTLog -Ctx $Ctx -Level $level -EventName 'item' -ArtifactId $Result.artifact_id -Message $st -Data @{
        source = $Result.source_path; dest = $Result.dest_path; method = $Result.method; error = $Result.error
    }
}

# ---------------------------------------------------------------------------------- process execution

function Invoke-WTProcess {
    <# Runs a native binary (full path) with a hard timeout; kills it on expiry. No shell is involved. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [AllowEmptyString()][string]$ArgumentList = '',
        [int]$TimeoutSec = 300
    )
    $psi = New-Object -TypeName System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $ArgumentList
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            try { $p.Kill() } catch { Write-Verbose ("Kill failed: {0}" -f $_.Exception.Message) }
            return [pscustomobject]@{ ExitCode = -1; StdOut = ''; StdErr = "timed out after $TimeoutSec s"; TimedOut = $true }
        }
        $p.WaitForExit()
        return [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $outTask.Result; StdErr = $errTask.Result; TimedOut = $false }
    } finally {
        $p.Dispose()
    }
}

# ------------------------------------------------------------------------------- isolation / runspace

function New-WTRunspace {
    [CmdletBinding()]
    param()
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($f in @(Get-Command -CommandType Function | Where-Object { $_.Name -match '^[A-Za-z]+-WT[A-Za-z]+$' })) {
        $entry = New-Object -TypeName System.Management.Automation.Runspaces.SessionStateFunctionEntry -ArgumentList $f.Name, $f.Definition
        $iss.Commands.Add($entry)
    }
    $rs = [runspacefactory]::CreateRunspace($iss)
    $rs.Open()
    return $rs
}

function Invoke-WTIsolated {
    <#
      Runs one WT command in a dedicated runspace with a timeout. The main thread polls so that
      Ctrl+C is honoured; on timeout the runspace is abandoned (BeginStop) and a fresh one is used next.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Ctx,
        [Parameter(Mandatory)][string]$Command,
        [Parameter(Mandatory)][hashtable]$Parameters,
        [int]$TimeoutSec = 600,
        [string]$ProgressStatus = '',
        [int]$PercentComplete = 0
    )
    if ($null -eq $Ctx.Runspace -or $Ctx.Runspace.RunspaceStateInfo.State -ne 'Opened') {
        $Ctx.Runspace = New-WTRunspace
    }
    $ps = [powershell]::Create()
    $ps.Runspace = $Ctx.Runspace
    [void]$ps.AddCommand($Command)
    foreach ($k in $Parameters.Keys) { [void]$ps.AddParameter([string]$k, $Parameters[$k]) }
    $Ctx.CurrentPs = $ps
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $completed = $false
    $timedOut = $false
    try {
        $handle = $ps.BeginInvoke()
        $lastTick = -1
        while (-not $handle.AsyncWaitHandle.WaitOne(250)) {
            $secs = [int]$sw.Elapsed.TotalSeconds
            if ($secs -ne $lastTick -and $ProgressStatus) {
                $lastTick = $secs
                Write-Progress -Activity 'WinTriage collection' -Status ('{0} ({1}s)' -f $ProgressStatus, $secs) -PercentComplete $PercentComplete
            }
            if ($sw.Elapsed.TotalSeconds -ge $TimeoutSec) { $timedOut = $true; break }
        }
        if ($timedOut) {
            [void]$ps.BeginStop($null, $null)
            $Ctx.Runspace = $null
            return [pscustomobject]@{ TimedOut = $true; Output = @(); Errors = @("timed out after $TimeoutSec s"); DurationMs = $sw.ElapsedMilliseconds }
        }
        $errs = @()
        $out = @()
        try {
            $out = @($ps.EndInvoke($handle))
        } catch {
            $errs += (Get-WTErrorMessage $_)
        }
        $completed = $true
        foreach ($e in $ps.Streams.Error) { $errs += [string]$e }
        return [pscustomobject]@{ TimedOut = $false; Output = $out; Errors = $errs; DurationMs = $sw.ElapsedMilliseconds }
    } finally {
        $Ctx.CurrentPs = $null
        if (-not $completed -and -not $timedOut) {
            # Ctrl+C or an engine error while waiting: stop the worker before cleanup runs.
            try { $ps.Stop() } catch { Write-Verbose ("Stop failed: {0}" -f $_.Exception.Message) }
        }
        if (-not $timedOut) { $ps.Dispose() }
    }
}

function Invoke-WTArtifact {
    <# Dispatcher executed inside the isolated runspace. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object]$Artifact)
    switch ($Artifact.method) {
        'live' { Invoke-WTLiveArtifact -Ctx $Ctx -Artifact $Artifact }
        'hive' { Invoke-WTHiveArtifact -Ctx $Ctx -Artifact $Artifact }
        'evtx' { Invoke-WTEvtxArtifact -Ctx $Ctx -Artifact $Artifact }
        'file' { Invoke-WTFileArtifact -Ctx $Ctx -Artifact $Artifact }
        'ntfs_raw' { Invoke-WTNtfsRawArtifact -Ctx $Ctx -Artifact $Artifact }
        default { New-WTResult -ArtifactId $Artifact.id -Category $Artifact.category -Status 'failed' -ErrorMessage "Unknown method '$($Artifact.method)'" }
    }
}

function Invoke-WTCollection {
    <# Main loop: one isolated, time-boxed run per artifact. A failure never stops the run. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Ctx, [Parameter(Mandatory)][object[]]$Selection)
    $toRun = @($Selection | Where-Object { $_.Selected })
    $i = 0
    foreach ($sel in $Selection) {
        $a = $sel.Artifact
        if (-not $sel.Selected) {
            if ($sel.SensitiveBlocked) {
                Complete-WTResult -Ctx $Ctx -Result (New-WTResult -ArtifactId $a.id -Category $a.category -Status 'skipped_sensitive' -ErrorMessage $sel.Reason)
            }
            continue
        }
        $i++
        $pct = [int](($i - 1) * 100 / [Math]::Max(1, $toRun.Count))
        $status = '[{0}/{1}] {2}' -f $i, $toRun.Count, $a.name
        Write-Progress -Activity 'WinTriage collection' -Status $status -PercentComplete $pct
        Write-WTLog -Ctx $Ctx -EventName 'artifact_start' -ArtifactId $a.id -Message $a.name -Data @{ method = $a.method; category = $a.category }

        $run = Invoke-WTIsolated -Ctx $Ctx -Command 'Invoke-WTArtifact' -Parameters @{ Ctx = $Ctx; Artifact = $a } `
            -TimeoutSec $a.timeout_sec -ProgressStatus $status -PercentComplete $pct

        $results = New-Object System.Collections.Generic.List[object]
        foreach ($o in @($run.Output)) {
            if ($null -ne $o -and $null -ne $o.PSObject.Properties['artifact_id']) { $results.Add($o) }
        }
        $errText = (@($run.Errors) | Where-Object { $_ }) -join ' | '
        if ($run.TimedOut) {
            $results.Add((New-WTResult -ArtifactId $a.id -Category $a.category -Status 'timeout' -ErrorMessage $errText))
        } elseif ($results.Count -eq 0) {
            if (-not $errText) { $errText = 'collector returned no result' }
            $results.Add((New-WTResult -ArtifactId $a.id -Category $a.category -Status 'failed' -ErrorMessage $errText))
        } elseif ($errText) {
            Write-WTLog -Ctx $Ctx -Level 'WARN' -EventName 'artifact_warning' -ArtifactId $a.id -Message $errText
        }
        foreach ($r in $results) { Complete-WTResult -Ctx $Ctx -Result $r }

        $byStatus = @{}
        foreach ($r in $results) { $byStatus[[string]$r.status] = 1 + [int](Get-WTProp $byStatus ([string]$r.status) 0) }
        Write-WTLog -Ctx $Ctx -EventName 'artifact_end' -ArtifactId $a.id -DurationMs $run.DurationMs -Data @{ items = $results.Count; status = $byStatus }
    }
    Write-Progress -Activity 'WinTriage collection' -Completed
}

Export-ModuleMember -Function '*-WT*'
