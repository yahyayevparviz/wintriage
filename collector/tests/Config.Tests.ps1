#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestInit.ps1')
    $cfgJson = Get-Content -Raw -LiteralPath (Join-Path -Path (Join-Path -Path $RepoRoot -ChildPath 'config') -ChildPath 'artifacts.json')
    $cfg = Import-WTConfig -Json $cfgJson
    $arts = @($cfg.Artifacts)

    function New-TestConfig {
        param([string]$ArtifactJson)
        return ('{"schema_version":1,"artifacts":[' + $ArtifactJson + ']}' | ConvertFrom-Json)
    }
}

Describe 'config/artifacts.json' {
    It 'parses and passes schema validation' {
        $arts.Count | Should -BeGreaterOrEqual 44
    }

    It 'has unique ids' {
        @($arts.id | Sort-Object -Unique).Count | Should -Be $arts.Count
    }

    It 'maps every required spec item 1..44 to at least one artifact' {
        $refs = @($arts.spec_ref)
        foreach ($n in 1..44) { $refs | Should -Contain $n -Because "spec item $n must be implemented" }
    }

    It 'maps the optional spec items 45..49' {
        $refs = @($arts.spec_ref)
        foreach ($n in 45..49) { $refs | Should -Contain $n }
    }

    It 'references live collectors that exist' {
        foreach ($a in @($arts | Where-Object { $_.method -eq 'live' })) {
            Get-Command -Name $a.collector -CommandType Function -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because $a.id
        }
    }

    It 'flags every credential store as sensitive' {
        foreach ($id in @('browser_sensitive', 'dpapi_masterkeys', 'dpapi_system', 'credential_vaults', 'credential_vaults_system')) {
            ($arts | Where-Object { $_.id -eq $id }).sensitive | Should -BeTrue -Because $id
        }
    }

    It 'never lists credential material in a non-sensitive artifact' {
        foreach ($a in @($arts | Where-Object { -not $_.sensitive })) {
            foreach ($p in @($a.paths)) {
                $p | Should -Not -Match 'Login Data|Cookies|logins\.json|key4\.db|Local State|\\Protect\\|\\Credentials\\|\\Vault\\' -Because $a.id
            }
        }
    }

    It 'keeps raw NTFS and the full event log sweep out of the Quick profile' {
        foreach ($id in @('ntfs_mft', 'ntfs_usnjrnl', 'ntfs_logfile', 'evtx_all')) {
            ($arts | Where-Object { $_.id -eq $id }).profiles | Should -Not -Contain 'Quick'
        }
    }

    It 'orders volatile collection before every disk artifact' {
        $maxVolatile = (@($arts | Where-Object { $_.category -eq 'Volatile' }) | Measure-Object -Property order -Maximum).Maximum
        $minDisk = (@($arts | Where-Object { $_.category -ne 'Volatile' }) | Measure-Object -Property order -Minimum).Minimum
        $maxVolatile | Should -BeLessThan $minDisk
    }

    It 'keeps the Defender quarantine (live malware) disabled by default' {
        ($arts | Where-Object { $_.id -eq 'defender_quarantine' }).enabled | Should -BeFalse
    }

    It 'skips sparse ranges for $UsnJrnl:$J' {
        $j = $arts | Where-Object { $_.id -eq 'ntfs_usnjrnl' }
        $j.stream | Should -Be '$J'
        $j.sparse | Should -Be 'skip'
    }
}

Describe 'Test-WTConfig rejects bad definitions' {
    It 'rejects an unknown method' {
        $c = New-TestConfig '{"id":"x1","name":"n","category":"Execution","method":"shell","profiles":["Full"]}'
        (Test-WTConfig -Config $c) -join ';' | Should -Match 'invalid method'
    }
    It 'rejects duplicate ids' {
        $a = '{"id":"x1","name":"n","category":"Execution","method":"file","profiles":["Full"],"paths":["C:\\a\\*"]}'
        $c = New-TestConfig ($a + ',' + $a)
        (Test-WTConfig -Config $c) -join ';' | Should -Match 'duplicate id'
    }
    It "rejects '..' in paths" {
        $c = New-TestConfig '{"id":"x1","name":"n","category":"Execution","method":"file","profiles":["Full"],"paths":["C:\\a\\..\\b"]}'
        (Test-WTConfig -Config $c) -join ';' | Should -Match "'\.\.' is not allowed"
    }
    It 'rejects user-scope paths without {UserProfile}' {
        $c = New-TestConfig '{"id":"x1","name":"n","category":"UserActivity","method":"file","scope":"user","profiles":["Full"],"paths":["C:\\Users\\*"]}'
        (Test-WTConfig -Config $c) -join ';' | Should -Match 'must start with \{UserProfile\}'
    }
    It 'rejects a collector name outside the Get-WT* allowlist' {
        $c = New-TestConfig '{"id":"x1","name":"n","category":"Volatile","method":"live","profiles":["Full"],"collector":"Invoke-Expression"}'
        (Test-WTConfig -Config $c) -join ';' | Should -Match 'collector'
    }
    It 'rejects a registry key outside HKLM/HKU' {
        $c = New-TestConfig '{"id":"x1","name":"n","category":"Registry","method":"hive","profiles":["Full"],"hive_path":"C:\\x","key":"HKCU\\Software"}'
        (Test-WTConfig -Config $c) -join ';' | Should -Match 'key must be'
    }
    It 'rejects an invalid profile' {
        $c = New-TestConfig '{"id":"x1","name":"n","category":"Execution","method":"file","profiles":["Huge"],"paths":["C:\\a\\*"]}'
        (Test-WTConfig -Config $c) -join ';' | Should -Match 'invalid profile'
    }
    It 'throws from Import-WTConfig on invalid JSON' {
        { Import-WTConfig -Json '{ not json' } | Should -Throw '*not valid JSON*'
    }
}

Describe 'Source hygiene' {
    It 'every script and module parses without errors' {
        $files = @(Get-ChildItem -LiteralPath $RepoRoot -Recurse -Include '*.ps1', '*.psm1' | Where-Object { $_.FullName -notmatch '[\\/]out[\\/]' })
        $files.Count | Should -BeGreaterThan 5
        foreach ($f in $files) {
            $tokens = $null; $errs = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errs)
            @($errs).Count | Should -Be 0 -Because $f.Name
        }
    }

    It 'C# helper uses no C# 6+ syntax (Windows PowerShell 5.1 compiles with C# 5)' {
        $src = Get-Content -Raw -LiteralPath (Join-Path -Path (Join-Path -Path $RepoRoot -ChildPath 'src') -ChildPath 'NtfsReader.cs')
        $src | Should -Not -Match '\$"'
        $src | Should -Not -Match '\?\.[A-Za-z]'
        $src | Should -Not -Match '=>'
        $src | Should -Not -Match 'nameof\('
        $src | Should -Not -Match 'out var '
        $src | Should -Not -Match 'HashSet<|System\.Linq'
    }

    It 'C# helper compiles' {
        $src = Get-Content -Raw -LiteralPath (Join-Path -Path (Join-Path -Path $RepoRoot -ChildPath 'src') -ChildPath 'NtfsReader.cs')
        if (-not ('WinTriage.NtfsVolume' -as [type])) { Add-Type -TypeDefinition $src -Language CSharp }
        ('WinTriage.NtfsVolume' -as [type]) | Should -Not -BeNullOrEmpty
        ('WinTriage.FileOps' -as [type]) | Should -Not -BeNullOrEmpty
    }

    It 'contains no network or upload primitives' {
        $code = (Get-ChildItem -LiteralPath $RepoRoot -Recurse -Include '*.psm1', 'WinTriage.ps1', '*.cs' | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
        $code | Should -Not -Match 'Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|HttpClient|Start-BitsTransfer|System\.Net\.Sockets|TcpClient|UploadFile'
    }

    It 'never uses Win32_Product (it triggers MSI self-repair on the host)' {
        $code = (Get-ChildItem -LiteralPath (Join-Path -Path $RepoRoot -ChildPath 'modules') -Filter '*.psm1' | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
        $code | Should -Not -Match "ClassName\s+Win32_Product|Get-WmiObject\s+Win32_Product"
    }

    It 'the EXE bundle builds and parses' {
        $out = Join-Path -Path $TestDrive -ChildPath 'bundle'
        & (Join-Path -Path (Join-Path -Path $RepoRoot -ChildPath 'build') -ChildPath 'Build-Exe.ps1') -BundleOnly -OutputDirectory $out *> $null
        $bundled = Join-Path -Path $out -ChildPath 'WinTriage.bundled.ps1'
        Test-Path -LiteralPath $bundled | Should -BeTrue
        $tokens = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($bundled, [ref]$tokens, [ref]$errs)
        @($errs).Count | Should -Be 0
        Get-Content -Raw -LiteralPath $bundled | Should -Match '\$script:WTBundled = \$true'
    }
}
