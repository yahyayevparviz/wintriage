# PSScriptAnalyzer settings for WinTriage. Every exclusion is justified below.
@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Interactive console tool: the coloured banner/summary IS the user interface. Evidence data is
        # never written through Write-Host (it goes to files); nothing downstream consumes these lines.
        'PSAvoidUsingWriteHost',
        # New-WTResult / New-WTContext / New-WTRunspace / New-WTDirectory only build in-memory objects or
        # folders inside the case directory. The functions that change host state (VSS create/delete)
        # implement SupportsShouldProcess explicitly.
        'PSUseShouldProcessForStateChangingFunctions'
    )
}
