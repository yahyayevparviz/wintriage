#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestInit.ps1')
}

Describe 'Get-WTFileHash' {
    It 'computes SHA256 and MD5 of known content in one pass' {
        $f = Join-Path $TestDrive 'abc.bin'
        [IO.File]::WriteAllBytes($f, [Text.Encoding]::ASCII.GetBytes('abc'))
        $h = Get-WTFileHash -Path $f
        $h.SHA256 | Should -Be 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
        $h.MD5 | Should -Be '900150983CD24FB0D6963F7D28E17F72'
        $h.Size | Should -Be 3
    }
    It 'hashes an empty file' {
        $f = Join-Path $TestDrive 'empty.bin'
        [IO.File]::WriteAllBytes($f, [byte[]]@())
        $h = Get-WTFileHash -Path $f
        $h.SHA256 | Should -Be 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
        $h.MD5 | Should -Be 'D41D8CD98F00B204E9800998ECF8427E'
    }
    It 'agrees with Get-FileHash on a multi-buffer file' {
        $f = Join-Path $TestDrive 'big.bin'
        $bytes = New-Object byte[] (9 * 1024 * 1024 + 17)
        (New-Object Random 42).NextBytes($bytes)
        [IO.File]::WriteAllBytes($f, $bytes)
        (Get-WTFileHash -Path $f).SHA256 | Should -Be (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
        (Get-WTFileHash -Path $f).MD5 | Should -Be (Get-FileHash -LiteralPath $f -Algorithm MD5).Hash
    }
    It 'can skip MD5' {
        $f = Join-Path $TestDrive 'abc.bin'
        (Get-WTFileHash -Path $f -NoMd5).MD5 | Should -Be ''
    }
}

Describe 'ConvertTo-WTCsvField' {
    It 'quotes and escapes per RFC 4180' -TestCases @(
        @{ In = 'plain'; Out = 'plain' },
        @{ In = 'a,b'; Out = '"a,b"' },
        @{ In = 'say "hi"'; Out = '"say ""hi"""' },
        @{ In = "two`r`nlines"; Out = ('"two' + "`r`n" + 'lines"') },
        @{ In = $null; Out = '' }
    ) {
        ConvertTo-WTCsvField -Value $In | Should -Be $Out
    }
}

Describe 'ConvertTo-WTIsoUtc' {
    It 'formats UTC DateTime as ISO 8601 with Z' {
        $d = New-Object DateTime 2026, 1, 2, 3, 4, 5, ([DateTimeKind]::Utc)
        ConvertTo-WTIsoUtc -Value $d | Should -Be '2026-01-02T03:04:05.0000000Z'
    }
    It 'converts FILETIME values' {
        $d = New-Object DateTime 2026, 1, 2, 3, 4, 5, ([DateTimeKind]::Utc)
        ConvertTo-WTIsoUtc -Value ([long]$d.ToFileTimeUtc()) | Should -Be '2026-01-02T03:04:05.0000000Z'
    }
    It 'converts local time to UTC' {
        $local = New-Object DateTime 2026, 6, 1, 12, 0, 0, ([DateTimeKind]::Local)
        ConvertTo-WTIsoUtc -Value $local | Should -Be ($local.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ'))
    }
    It 'returns empty for null / zero / MinValue' {
        ConvertTo-WTIsoUtc -Value $null | Should -Be ''
        ConvertTo-WTIsoUtc -Value ([long]0) | Should -Be ''
        ConvertTo-WTIsoUtc -Value ([DateTime]::MinValue) | Should -Be ''
    }
}

Describe 'Manifest, log and result bookkeeping' {
    BeforeEach {
        $caseRoot = Join-Path $TestDrive ('case_' + [guid]::NewGuid().ToString('N'))
        $ctx = New-WTContext -CaseRoot $caseRoot -CaseId 'T1'
        Initialize-WTOutput -Ctx $ctx
    }

    It 'writes the manifest header with every required column' {
        $hdr = (Get-Content -LiteralPath $ctx.ManifestPath -TotalCount 1) -split ','
        foreach ($c in @('source_path', 'dest_path', 'size', 'sha256', 'md5', 'created_utc', 'modified_utc', 'accessed_utc', 'method', 'status', 'error')) {
            $hdr | Should -Contain $c
        }
    }

    It 'round-trips awkward values through manifest.csv' {
        $r = New-WTResult -ArtifactId 'x' -Category 'Execution' -Source 'C:\a, "quoted"\b.txt' -Dest 'd' -Method 'copy' -Status 'failed' -ErrorMessage "line1`nline2"
        Add-WTManifestRow -Ctx $ctx -Result $r
        $rows = @(Import-Csv -LiteralPath $ctx.ManifestPath)
        $rows.Count | Should -Be 1
        $rows[0].source_path | Should -Be 'C:\a, "quoted"\b.txt'
        $rows[0].error | Should -Match 'line1'
        $rows[0].status | Should -Be 'failed'
    }

    It 'Complete-WTResult hashes collected files and updates stats' {
        [IO.File]::WriteAllText((Join-Path $caseRoot 'x.bin'), 'abc')
        $r = New-WTResult -ArtifactId 'x' -Category 'Execution' -Source 'C:\x.bin' -Dest 'x.bin' -Method 'copy' -Status 'collected'
        Complete-WTResult -Ctx $ctx -Result $r
        $r.sha256 | Should -Be 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
        $r.size | Should -Be 3
        $ctx.Stats['collected'] | Should -Be 1
        $ctx.Stats.TotalBytes | Should -Be 3
        @(Import-Csv -LiteralPath $ctx.ManifestPath).Count | Should -Be 1
    }

    It 'writes one valid JSON object per log line' {
        Write-WTLog -Ctx $ctx -EventName 'artifact_start' -ArtifactId 'a1' -Message 'hello "world"'
        Write-WTLog -Ctx $ctx -Level 'ERROR' -EventName 'artifact_end' -ArtifactId 'a1' -DurationMs 42 -Data @{ items = 3 }
        $lines = @(Get-Content -LiteralPath $ctx.LogPath | Where-Object { $_ })
        $lines.Count | Should -Be 2
        $o = $lines[1] | ConvertFrom-Json
        $o.event | Should -Be 'artifact_end'
        $o.duration_ms | Should -Be 42
        $o.items | Should -Be 3
        $o.ts_utc | Should -Match 'Z$'
    }

    It 'DryRun contexts never write files' {
        $d = New-WTContext -CaseRoot (Join-Path $TestDrive 'dry') -DryRun
        Initialize-WTOutput -Ctx $d
        Write-WTLog -Ctx $d -EventName 'x'
        Test-Path -LiteralPath (Join-Path $TestDrive 'dry') | Should -BeFalse
    }
}
