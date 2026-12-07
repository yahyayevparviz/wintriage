#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestInit.ps1')

    function New-TestFile {
        param([string]$Path, [string]$Content = 'x')
        $dir = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [IO.File]::WriteAllText($Path, $Content)
    }

    $root = Join-Path -Path $TestDrive -ChildPath 'host'
    New-TestFile (Join-Path $root 'Prefetch/CMD.EXE-1234.pf')
    New-TestFile (Join-Path $root 'Prefetch/POWERSHELL.EXE-5678.pf')
    New-TestFile (Join-Path $root 'Prefetch/not-prefetch.pfx')
    New-TestFile (Join-Path $root 'Chrome/User Data/Default/History')
    New-TestFile (Join-Path $root 'Chrome/User Data/Profile 1/History')
    New-TestFile (Join-Path $root 'Chrome/User Data/Default/Login Data')
    New-TestFile (Join-Path $root 'Tasks/Microsoft/Windows/Defrag/ScheduledDefrag')
    New-TestFile (Join-Path $root 'Tasks/EvilUpdater')
    New-TestFile (Join-Path $root 'brackets/a[1].txt')
}

Describe 'Get-WTDestRelativePath' {
    It 'mirrors system paths under Disk\<drive>' {
        Get-WTDestRelativePath -SourcePath 'C:\Windows\System32\config\SAM' | Should -Be 'Disk\C\Windows\System32\config\SAM'
    }
    It 'maps profile files under Users\<profile>' {
        $p = [pscustomobject]@{ Path = 'C:\Users\bob'; OutName = 'bob' }
        Get-WTDestRelativePath -SourcePath 'C:\Users\bob\NTUSER.DAT' -UserProfile $p | Should -Be 'Users\bob\NTUSER.DAT'
    }
    It 'matches the profile root case-insensitively' {
        $p = [pscustomobject]@{ Path = 'C:\Users\Bob'; OutName = 'Bob' }
        Get-WTDestRelativePath -SourcePath 'c:\users\BOB\AppData\x.txt' -UserProfile $p | Should -Be 'Users\Bob\AppData\x.txt'
    }
    It 'requires a whole-segment profile prefix (bob vs bobby)' {
        $p = [pscustomobject]@{ Path = 'C:\Users\bob'; OutName = 'bob' }
        Get-WTDestRelativePath -SourcePath 'C:\Users\bobby\x.txt' -UserProfile $p | Should -Be 'Disk\C\Users\bobby\x.txt'
    }
    It 'turns an alternate data stream colon into an underscore' {
        Get-WTDestRelativePath -SourcePath 'C:\$Extend\$UsnJrnl:$J' | Should -Be 'Disk\C\$Extend\$UsnJrnl_$J'
    }
    It 'neutralises traversal segments' {
        $r = Get-WTDestRelativePath -SourcePath 'C:\a\..\b'
        ($r -split '\\') | Should -Not -Contain '..'
    }
    It 'maps UNC paths under Remote\<server>' {
        Get-WTDestRelativePath -SourcePath '\\srv\share\x.log' | Should -Be 'Remote\srv\share\x.log'
    }
}

Describe 'Resolve-WTPlaceholder' {
    It 'replaces {UserProfile} and {SID}' {
        $p = [pscustomobject]@{ Path = 'C:\Users\alice'; Sid = 'S-1-5-21-1-2-3-1001' }
        Resolve-WTPlaceholder -Template 'HKU\{SID}_Classes' -UserProfile $p | Should -Be 'HKU\S-1-5-21-1-2-3-1001_Classes'
        Resolve-WTPlaceholder -Template '{UserProfile}\NTUSER.DAT' -UserProfile $p | Should -Be 'C:\Users\alice\NTUSER.DAT'
    }
}

Describe 'Expand-WTPathPattern' {
    It 'matches *.pf exactly (no 8.3 extension quirk)' {
        $r = @(Expand-WTPathPattern -Pattern (Join-Path $root 'Prefetch/*.pf'))
        $r.Count | Should -Be 2
        ($r -join ';') | Should -Not -Match 'pfx'
    }
    It 'expands a wildcard in a middle segment' {
        $r = @(Expand-WTPathPattern -Pattern ($root + '\Chrome\User Data\*\History'))
        $r.Count | Should -Be 2
    }
    It 'does not return credential files for a history pattern' {
        $r = @(Expand-WTPathPattern -Pattern ($root + '\Chrome\User Data\*\History*'))
        ($r -join ';') | Should -Not -Match 'Login Data'
    }
    It 'recurses when asked' {
        @(Expand-WTPathPattern -Pattern (Join-Path $root 'Tasks/*') -Recurse).Count | Should -Be 2
        @(Expand-WTPathPattern -Pattern (Join-Path $root 'Tasks/*')).Count | Should -Be 1
    }
    It 'returns a literal file when it exists' {
        @(Expand-WTPathPattern -Pattern (Join-Path $root 'Tasks/EvilUpdater')).Count | Should -Be 1
    }
    It 'returns nothing for missing paths' {
        @(Expand-WTPathPattern -Pattern (Join-Path $root 'Nope/*.pf')).Count | Should -Be 0
    }
    It 'treats [ ] in names literally' {
        @(Expand-WTPathPattern -Pattern (Join-Path $root 'brackets/a[1]*')).Count | Should -Be 1
    }
    It "refuses '..' segments" {
        { Expand-WTPathPattern -Pattern ($root + '/Tasks/../Prefetch/*.pf') } | Should -Throw
    }
    It 'ignores relative patterns' {
        @(Expand-WTPathPattern -Pattern 'Prefetch\*.pf').Count | Should -Be 0
    }
}
