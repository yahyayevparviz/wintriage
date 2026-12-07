#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

# VSS lifecycle is tested with mocks: Invoke-WTShadowCreate / Get-WTShadowDeviceObject / Remove-WTShadow
# are the only functions that touch WMI. Real VSS behaviour is verified on Windows VMs (docs/TESTING.md).

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestInit.ps1')
}

Describe 'VSS lifecycle' {
    BeforeEach {
        Mock -CommandName Invoke-WTShadowCreate -ModuleName Vss -MockWith { '{11111111-2222-3333-4444-555555555555}' }
        Mock -CommandName Get-WTShadowDeviceObject -ModuleName Vss -MockWith { '\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy9' }
        Mock -CommandName Remove-WTShadow -ModuleName Vss -MockWith { }
        $ctx = New-WTContext
    }

    It 'creates the shadow lazily and only once per volume' {
        Should -Invoke -CommandName Invoke-WTShadowCreate -ModuleName Vss -Times 0 -Exactly
        Get-WTShadowDevice -Ctx $ctx -Volume 'C:\' | Should -Be '\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy9'
        Get-WTShadowDevice -Ctx $ctx -Volume 'c:' | Should -Be '\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy9'
        Should -Invoke -CommandName Invoke-WTShadowCreate -ModuleName Vss -Times 1 -Exactly
    }

    It 'deletes the shadow it created when the collection throws' {
        { Invoke-WTWithVssCleanup -Ctx $ctx -ScriptBlock { $null = Get-WTShadowDevice -Ctx $ctx -Volume 'C:\'; throw 'boom' } } | Should -Throw '*boom*'
        Should -Invoke -CommandName Remove-WTShadow -ModuleName Vss -Times 1 -Exactly -ParameterFilter { $Id -eq '{11111111-2222-3333-4444-555555555555}' }
    }

    It 'deletes the shadow after a successful run' {
        Invoke-WTWithVssCleanup -Ctx $ctx -ScriptBlock { $null = Get-WTShadowDevice -Ctx $ctx -Volume 'C:\' }
        Should -Invoke -CommandName Remove-WTShadow -ModuleName Vss -Times 1 -Exactly
    }

    It 'still deletes the shadow when the device lookup fails right after creation' {
        Mock -CommandName Get-WTShadowDeviceObject -ModuleName Vss -MockWith { throw 'device not found' }
        { Get-WTShadowDevice -Ctx $ctx -Volume 'C:\' } | Should -Throw '*device not found*'
        Close-WTVssSession -Ctx $ctx
        Should -Invoke -CommandName Remove-WTShadow -ModuleName Vss -Times 1 -Exactly
    }

    It 'does not retry creation after a failure in the same run' {
        Mock -CommandName Invoke-WTShadowCreate -ModuleName Vss -MockWith { throw 'VSS service disabled' }
        { Get-WTShadowDevice -Ctx $ctx -Volume 'C:\' } | Should -Throw
        { Get-WTShadowDevice -Ctx $ctx -Volume 'C:\' } | Should -Throw '*VSS unavailable*'
        Should -Invoke -CommandName Invoke-WTShadowCreate -ModuleName Vss -Times 1 -Exactly
        Close-WTVssSession -Ctx $ctx
        Should -Invoke -CommandName Remove-WTShadow -ModuleName Vss -Times 0 -Exactly
    }

    It 'never creates a shadow with -NoVss' {
        $ctx.NoVss = $true
        { Get-WTShadowDevice -Ctx $ctx -Volume 'C:\' } | Should -Throw '*NoVss*'
        Should -Invoke -CommandName Invoke-WTShadowCreate -ModuleName Vss -Times 0 -Exactly
    }

    It 'does nothing on cleanup when no shadow was created' {
        Invoke-WTWithVssCleanup -Ctx $ctx -ScriptBlock { 'no locked files' } | Should -Be 'no locked files'
        Should -Invoke -CommandName Remove-WTShadow -ModuleName Vss -Times 0 -Exactly
    }

    It 'is idempotent' {
        $null = Get-WTShadowDevice -Ctx $ctx -Volume 'C:\'
        Close-WTVssSession -Ctx $ctx
        Close-WTVssSession -Ctx $ctx
        Should -Invoke -CommandName Remove-WTShadow -ModuleName Vss -Times 1 -Exactly
    }

    It 'warns (does not throw) when deletion fails, so the rest of the shutdown continues' {
        Mock -CommandName Remove-WTShadow -ModuleName Vss -MockWith { throw 'access denied' }
        $null = Get-WTShadowDevice -Ctx $ctx -Volume 'C:\'
        { Close-WTVssSession -Ctx $ctx -WarningVariable w -WarningAction SilentlyContinue } | Should -Not -Throw
    }
}

Describe 'Shadow ID validation (no mocks)' {
    It 'accepts a GUID in braces' {
        Test-WTShadowId -Id '{AB12CD34-0000-1111-2222-333344445555}' | Should -BeTrue
    }
    It 'rejects WQL injection attempts' -TestCases @(
        @{ Id = "{x}' OR ID LIKE '%" }, @{ Id = '' }, @{ Id = 'AB12CD34-0000-1111-2222-333344445555' }
    ) {
        Test-WTShadowId -Id $Id | Should -BeFalse
        { Remove-WTShadow -Id $Id -Confirm:$false } | Should -Throw
    }
}
