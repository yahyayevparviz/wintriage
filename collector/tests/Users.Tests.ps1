#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestInit.ps1')
    $cfg = Import-WTConfig -Json (Get-Content -Raw -LiteralPath (Join-Path -Path (Join-Path -Path $RepoRoot -ChildPath 'config') -ChildPath 'artifacts.json'))
}

Describe 'Get-WTUserProfile' {
    BeforeAll {
        Mock -CommandName Get-WTProfileListEntry -ModuleName Common -MockWith {
            [pscustomobject]@{ Sid = 'S-1-5-18'; Path = 'C:\Windows\system32\config\systemprofile' }
            [pscustomobject]@{ Sid = 'S-1-5-19'; Path = 'C:\Windows\ServiceProfiles\LocalService' }
            [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1001'; Path = 'C:\Users\alice' }
            [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1002'; Path = 'C:\Users\Bob' }
            [pscustomobject]@{ Sid = 'S-1-5-21-9-9-9-1003'; Path = 'D:\Profiles\alice' }
        }
        Mock -CommandName Get-WTProfileDirectory -ModuleName Common -MockWith {
            'C:\Users\alice'
            'C:\Users\Bob'
            'C:\Users\Default'
            'C:\Users\Public'
            'C:\Users\ghost'
        }
        $profiles = @(Get-WTUserProfile -UsersRoot 'C:\Users')
    }

    It 'merges ProfileList and C:\Users without duplicates' {
        $profiles.Count | Should -Be 8
        @($profiles | Where-Object { $_.Path -eq 'C:\Users\alice' }).Count | Should -Be 1
    }
    It 'includes system profiles' {
        ($profiles | Where-Object { $_.Sid -eq 'S-1-5-18' }).Kind | Should -Be 'System'
        ($profiles | Where-Object { $_.Sid -eq 'S-1-5-19' }).Kind | Should -Be 'System'
    }
    It 'marks Default and Public as Default kind' {
        ($profiles | Where-Object { $_.Name -eq 'Default' }).Kind | Should -Be 'Default'
        ($profiles | Where-Object { $_.Name -eq 'Public' }).Kind | Should -Be 'Default'
    }
    It 'keeps orphaned folders that have no ProfileList entry' {
        $g = $profiles | Where-Object { $_.Name -eq 'ghost' }
        $g.Source | Should -Be 'Directory'
        $g.Sid | Should -Be ''
    }
    It 'gives colliding profile names unique output names' {
        $names = @($profiles | ForEach-Object { $_.OutName })
        @($names | Sort-Object -Unique).Count | Should -Be $names.Count
        $names | Should -Contain 'alice_2'
    }
}

Describe 'Per-user iteration' {
    BeforeAll {
        function New-TestFile {
            param([string]$Path, [string]$Content = 'x')
            $dir = Split-Path -Parent $Path
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            [IO.File]::WriteAllText($Path, $Content)
        }
        $users = Join-Path $TestDrive 'Users'
        $hist = 'AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt'
        New-TestFile (Join-Path (Join-Path $users 'alice') $hist) 'whoami'
        New-TestFile (Join-Path (Join-Path $users 'bob') $hist) 'Invoke-Mimikatz'
        New-TestFile (Join-Path (Join-Path $users 'Default') $hist) 'template'
        $testProfiles = @(
            [pscustomobject]@{ Name = 'alice'; Path = (Join-Path $users 'alice'); Sid = 'S-1-5-21-1'; Kind = 'User'; Source = 'Test'; OutName = 'alice' },
            [pscustomobject]@{ Name = 'bob'; Path = (Join-Path $users 'bob'); Sid = 'S-1-5-21-2'; Kind = 'User'; Source = 'Test'; OutName = 'bob' },
            [pscustomobject]@{ Name = 'Default'; Path = (Join-Path $users 'Default'); Sid = ''; Kind = 'Default'; Source = 'Test'; OutName = 'Default' }
        )
        $psrl = $cfg.Artifacts | Where-Object { $_.id -eq 'psreadline' }
    }

    It 'visits every non-default profile and maps output under Users\<name>' {
        $ctx = New-WTContext -DryRun -UserProfiles $testProfiles
        $t = @(Get-WTArtifactTarget -Ctx $ctx -Artifact $psrl)
        $t.Count | Should -Be 2
        (@($t.DestRel | Sort-Object) -join ';') | Should -Be ('Users\alice\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt;' +
            'Users\bob\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt')
    }

    It 'includes Default profiles only when the artifact asks for it' {
        $ctx = New-WTContext -DryRun -UserProfiles $testProfiles
        $a = $psrl.PSObject.Copy()
        $a.include_default_profiles = $true
        @(Get-WTArtifactTarget -Ctx $ctx -Artifact $a).Count | Should -Be 3
    }

    It 'DryRun reports sizes and copies nothing' {
        $ctx = New-WTContext -DryRun -UserProfiles $testProfiles
        $r = @(Invoke-WTFileArtifact -Ctx $ctx -Artifact $psrl)
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.status -eq 'dryrun' }).Count | Should -Be 2
        ($r | Where-Object { $_.dest_path -like 'Users\bob\*' }).size | Should -Be 15
    }

    It 'never collects the same source twice across artifacts' {
        $ctx = New-WTContext -DryRun -UserProfiles $testProfiles
        $null = @(Invoke-WTFileArtifact -Ctx $ctx -Artifact $psrl)
        $second = @(Invoke-WTFileArtifact -Ctx $ctx -Artifact $psrl)
        $second.Count | Should -Be 1
        $second[0].status | Should -Be 'skipped_absent'
    }

    It 'applies the smallest size limit' {
        $ctx = New-WTContext -DryRun -UserProfiles $testProfiles -MaxFileSizeMB 5
        $a = $psrl.PSObject.Copy()
        $a.max_size_mb = 200
        Get-WTEffectiveMaxSize -Ctx $ctx -Artifact $a | Should -Be (5MB)
        $a.max_size_mb = 0
        $ctx.MaxFileSizeMB = 0
        Get-WTEffectiveMaxSize -Ctx $ctx -Artifact $a | Should -Be 0
    }
}
