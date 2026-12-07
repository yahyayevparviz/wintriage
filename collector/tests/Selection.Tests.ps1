#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestInit.ps1')
    $cfg = Import-WTConfig -Json (Get-Content -Raw -LiteralPath (Join-Path -Path (Join-Path -Path $RepoRoot -ChildPath 'config') -ChildPath 'artifacts.json'))
    $arts = @($cfg.Artifacts)

    function Get-SelectedId {
        param([object[]]$Selection)
        return @($Selection | Where-Object { $_.Selected } | ForEach-Object { $_.Artifact.id })
    }
}

Describe 'Select-WTArtifact' {
    It 'Quick contains volatile, hives, core evtx, execution - and no raw NTFS' {
        $ids = Get-SelectedId (Select-WTArtifact -Artifacts $arts -CollectionProfile Quick)
        foreach ($id in @('proc_list', 'hive_sam', 'hive_ntuser', 'evtx_core', 'prefetch', 'psreadline')) { $ids | Should -Contain $id }
        foreach ($id in @('ntfs_mft', 'evtx_all', 'browser_history')) { $ids | Should -Not -Contain $id }
    }

    It 'Full contains raw NTFS but not off-by-default artifacts' {
        $ids = Get-SelectedId (Select-WTArtifact -Artifacts $arts -CollectionProfile Full)
        $ids | Should -Contain 'ntfs_mft'
        $ids | Should -Contain 'ntfs_usnjrnl'
        $ids | Should -Not -Contain 'defender_quarantine'
    }

    It 'returns artifacts sorted by order' {
        $orders = @(Select-WTArtifact -Artifacts $arts -CollectionProfile Full | ForEach-Object { $_.Artifact.order })
        $sorted = @($orders | Sort-Object)
        ($orders -join ',') | Should -Be ($sorted -join ',')
    }

    It '-Include selects only matching ids, regardless of profile' {
        $ids = Get-SelectedId (Select-WTArtifact -Artifacts $arts -CollectionProfile Quick -Include 'hive_*', 'ntfs_mft')
        $ids | Should -Contain 'ntfs_mft'
        $ids | Should -Contain 'hive_sam'
        $ids | Should -Not -Contain 'proc_list'
    }

    It '-Include can enable an off-by-default artifact' {
        $ids = Get-SelectedId (Select-WTArtifact -Artifacts $arts -CollectionProfile Full -Include 'defender_quarantine')
        $ids.Count | Should -Be 1
        $ids[0] | Should -Be 'defender_quarantine'
    }

    It '-Exclude removes artifacts' {
        $ids = Get-SelectedId (Select-WTArtifact -Artifacts $arts -CollectionProfile Quick -Exclude 'proc_*')
        $ids | Should -Not -Contain 'proc_list'
        $ids | Should -Contain 'hive_sam'
    }

    It 'blocks sensitive artifacts without -IncludeSensitive and reports them' {
        $sel = @(Select-WTArtifact -Artifacts $arts -CollectionProfile Full)
        $b = $sel | Where-Object { $_.Artifact.id -eq 'browser_sensitive' }
        $b.Selected | Should -BeFalse
        $b.SensitiveBlocked | Should -BeTrue
    }

    It 'even -Include cannot bypass the sensitive gate' {
        $sel = @(Select-WTArtifact -Artifacts $arts -CollectionProfile Full -Include 'dpapi_*')
        @($sel | Where-Object { $_.Selected }).Count | Should -Be 0
    }

    It 'collects sensitive artifacts with -IncludeSensitive' {
        $ids = Get-SelectedId (Select-WTArtifact -Artifacts $arts -CollectionProfile Full -IncludeSensitive)
        $ids | Should -Contain 'browser_sensitive'
        $ids | Should -Contain 'dpapi_masterkeys'
    }
}

Describe 'Input sanitisation' {
    It 'accepts valid case ids' -TestCases @(
        @{ Id = 'IR-2026-001' }, @{ Id = 'case_7.a' }, @{ Id = 'X' }
    ) {
        Test-WTCaseId -CaseId $Id | Should -BeTrue
    }

    It 'rejects case ids that could escape the output folder or break names' -TestCases @(
        @{ Id = '..\evil' }, @{ Id = 'a/b' }, @{ Id = 'a b' }, @{ Id = '' }, @{ Id = '.hidden' }, @{ Id = ('a' * 65) }, @{ Id = 'x;rm' }
    ) {
        Test-WTCaseId -CaseId $Id | Should -BeFalse
    }

    It 'makes host names filename-safe' {
        ConvertTo-WTSafeName -Name 'WS 01/..\x' | Should -Be 'WS_01_.._x'
        ConvertTo-WTSafeName -Name '' | Should -Be 'NA'
    }

    It 'detects an output path on the evidence volume' -TestCases @(
        @{ P = 'C:\Evidence'; V = 'C:'; R = $true },
        @{ P = 'c:\x\y'; V = 'C:'; R = $true },
        @{ P = '\\?\C:\x'; V = 'C:'; R = $true },
        @{ P = 'E:\Evidence'; V = 'C:'; R = $false },
        @{ P = '\\nas\ir\case'; V = 'C:'; R = $false }
    ) {
        Test-WTPathOnVolume -Path $P -Volume $V | Should -Be $R
    }
}
