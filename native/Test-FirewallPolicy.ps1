# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'FirewallPolicy.ps1')

function Get-FirewallFixtureSpecifications([string[]]$Programs) {
    $inventory = @{
        Programs = $Programs
        Packages = @(@{ Sid = 'S-1-15-2-1-2-3-4-5-6-7' })
    }
    Get-GuardSpecifications $inventory $script:Adapters
}

function Reset-FirewallFixture([string[]]$Programs = @('C:\Fixture\Claude.exe')) {
    $script:Adapters = @(
        @{ Name = 'Test Ethernet'; Status = 'Up'; Ipv4Present = $true }
        @{ Name = 'Test Wi-Fi'; Status = 'Disconnected'; Ipv4Present = $true }
        @{ Name = 'Test IPv6 Adapter'; Status = 'Up'; Ipv4Present = $false }
    )
    $script:Specs = @(Get-FirewallFixtureSpecifications $Programs)
    $script:Rules = @{}
    $script:Filters = @{}
    for ($i = 0; $i -lt $script:Specs.Count; $i++) {
        $spec = $script:Specs[$i]
        $name = "Test-Rule-$i"
        $script:Rules[$name] = [pscustomobject]@{
            Name = $name; Enabled = 'True'; Direction = 'Outbound'; Action = 'Block'; Profile = 'Any'
            PolicyStoreSource = 'PersistentStore'; PolicyStoreSourceType = 'Local'; EdgeTraversalPolicy = 'Block'
            PrimaryStatus = if ($spec.RequireEnforced) { 'OK' } else { 'Inactive' }
            EnforcementStatus = @('ProfileInactive'; if ($spec.RequireEnforced) { 'Enforced' } else { 'NoInterface' })
        }
        $script:Filters[$name] = @{
            Application = @{ InstanceID = $name; Program = $spec.Program; Package = $spec.Package }
            Address = @{
                InstanceID = $name; LocalAddress = 'Any'
                RemoteAddress = if ($spec.RemoteAddress) { '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' } else { 'Any' }
            }
            Interface = @{ InstanceID = $name; InterfaceAlias = $spec.Alias }
            InterfaceType = @{ InstanceID = $name; InterfaceType = 'Any' }
            Port = @{ InstanceID = $name; Protocol = 'Any'; LocalPort = 'Any'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' }
            Security = @{
                InstanceID = $name; Authentication = 'NotRequired'; Encryption = 'NotRequired'
                OverrideBlockRules = $false; LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any'
            }
            Service = @{ InstanceID = $name; Service = 'Any' }
        }
    }
    $script:RuleNames = @($script:Rules.Keys)
    $script:Profiles = @('Domain','Private','Public' | ForEach-Object {
        [pscustomobject]@{ Name = $_; Enabled = 'True'; AllowLocalFirewallRules = 'True'; DisabledInterfaceAliases = $null }
    })
}

function Get-NetFirewallRule {
    [CmdletBinding()]
    param($PolicyStore, $Name)
    if ($PolicyStore -ne 'ActiveStore') { throw 'Fixture expected the effective store.' }
    $script:Rules.Values | Where-Object Name -In $Name
}

function Get-NetFirewallProfile {
    [CmdletBinding()]
    param($PolicyStore)
    if ($PolicyStore -ne 'ActiveStore') { throw 'Fixture expected the effective store.' }
    $script:Profiles
}

function Get-NetFirewallApplicationFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]$script:Filters[$Rule.Name].Application }
}

function Get-NetFirewallAddressFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]$script:Filters[$Rule.Name].Address }
}

function Get-NetFirewallInterfaceFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]$script:Filters[$Rule.Name].Interface }
}

function Get-NetFirewallInterfaceTypeFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]$script:Filters[$Rule.Name].InterfaceType }
}

function Get-NetFirewallPortFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]$script:Filters[$Rule.Name].Port }
}

function Get-NetFirewallSecurityFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]$script:Filters[$Rule.Name].Security }
}

function Get-NetFirewallServiceFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]$script:Filters[$Rule.Name].Service }
}

function Assert-FirewallRejection([string]$Description, [string]$Expected, [scriptblock]$Check) {
    try {
        & $Check
    } catch {
        if (!$_.Exception.Message.Contains($Expected)) { throw }
        Write-Output "PASS: $Description"
        return
    }
    throw "Firewall policy accepted an invalid fixture: $Description"
}

function Reset-DesktopCodeFirewallFixture {
    Reset-FirewallFixture ($script:OldCodePrograms + $script:CurrentCodePrograms)
    $script:Specs = @(Get-FirewallFixtureSpecifications $script:CurrentCodePrograms)
}

function Get-DesktopCodeFixtureRuleNames([string[]]$Programs, [string[]]$Aliases) {
    foreach ($name in $script:RuleNames) {
        $filter = $script:Filters[$name]
        if ($filter.Application.Program -in $Programs -and $filter.Interface.InterfaceAlias -in $Aliases) {
            $name
        }
    }
}

function Assert-DesktopCodeFirewallRejection([string]$Description, [string]$Expected) {
    Assert-FirewallRejection $Description $Expected {
        Assert-GuardCoverage $script:Specs $script:RuleNames
    }
    Assert-FirewallRejection "$Description (evidence)" $Expected {
        $null = Assert-GuardCoverage $script:Specs $script:RuleNames -IncludeEvidence
    }
}

Reset-FirewallFixture
if ($script:Specs.Count -ne 6 -or $script:Specs.Alias -contains 'Test IPv6 Adapter') {
    throw 'Unexpected firewall scope count.'
}
Assert-GuardProfiles
Assert-GuardCoverage $script:Specs $script:RuleNames -DuringRefresh
'PASS: Allowed full IPv6 blocks and disconnected eligible interfaces while retaining executable and package coverage.'

Reset-FirewallFixture
$script:Rules.Remove('Test-Rule-0')
Assert-FirewallRejection 'A missing effective rule invalidates coverage.' 'missing a recorded firewall rule' {
    Assert-GuardCoverage $script:Specs $script:RuleNames
}

Reset-FirewallFixture
$script:Rules['Test-Rule-0'].Enabled = 'False'
Assert-FirewallRejection 'A disabled effective rule invalidates coverage.' 'has been changed' {
    Assert-GuardCoverage $script:Specs $script:RuleNames
}

Reset-FirewallFixture
$script:Filters['Test-Rule-0'].Port.RemotePort = '443'
Assert-FirewallRejection 'A port-limited block invalidates coverage.' 'narrower match' {
    Assert-GuardCoverage $script:Specs $script:RuleNames
}

Reset-FirewallFixture
$script:Filters['Test-Rule-0'].Application.Program = 'C:\Fixture\Other.exe'
Assert-FirewallRejection 'An unrelated executable rule does not satisfy the original target.' 'no longer cover' {
    Assert-GuardCoverage $script:Specs $script:RuleNames
}

Reset-FirewallFixture
$script:Rules['Test-Rule-0'].PrimaryStatus = 'Inactive'
$script:Rules['Test-Rule-0'].EnforcementStatus = @('NoInterface')
Assert-FirewallRejection 'A currently connected interface needs an enforced block.' 'not enforcing' {
    Assert-GuardCoverage $script:Specs $script:RuleNames
}

Reset-FirewallFixture
$script:Filters['Test-Rule-4'].Address.RemoteAddress = '2001:db8::/32'
Assert-FirewallRejection 'A partial IPv6 block cannot satisfy global IPv6 coverage.' 'unexpected remote address scope' {
    Assert-GuardCoverage $script:Specs $script:RuleNames
}

Assert-FirewallRejection 'Wildcard names cannot expand the recorded firewall policy.' 'identities are invalid' {
    Assert-GuardCoverage $script:Specs @('Test-Rule-*')
}

Reset-FirewallFixture
$script:Profiles[1].AllowLocalFirewallRules = 'False'
Assert-FirewallRejection 'Group policy disabling local rule merge prevents guarded launch.' 'must be enabled' {
    Assert-GuardProfiles
}

Reset-FirewallFixture
$script:Profiles[1].DisabledInterfaceAliases = @('Test Ethernet')
Assert-FirewallRejection 'An interface exempted from the firewall prevents guarded launch.' 'must be enabled' {
    Assert-GuardProfiles
}

Reset-FirewallFixture
$duplicateName = 'Test-Rule-Exact-Duplicate'
$script:Rules[$duplicateName] = $script:Rules['Test-Rule-0'].PSObject.Copy()
$script:Rules[$duplicateName].Name = $duplicateName
$script:Filters[$duplicateName] = @{}
foreach ($kind in $script:Filters['Test-Rule-0'].Keys) {
    $script:Filters[$duplicateName][$kind] = $script:Filters['Test-Rule-0'][$kind].Clone()
    $script:Filters[$duplicateName][$kind].InstanceID = $duplicateName
}
$candidates = @($script:RuleNames) + @($duplicateName, 'Test-Rule-Missing')
$reusable = @(Get-GuardReusableRules $script:Specs $candidates)
$ipv6Key = Get-GuardFirewallKey 'Any' 'C:\Fixture\Claude.exe' '' $script:GuardIpv6RemoteRange
if ($reusable.Count -ne 6 -or @($reusable.Key | Sort-Object -Unique).Count -ne 6 -or
    $reusable.Key -notcontains $ipv6Key -or $reusable.Name -contains 'Test-Rule-Missing') {
    throw 'A missing or duplicate candidate changed the selected required scopes.'
}
'PASS: Selected one effective rule per scope despite duplicate and missing candidates.'

Reset-FirewallFixture
$script:Filters['Test-Rule-0'].Port.RemotePort = '443'
$script:Rules['Test-Rule-1'].Enabled = 'False'
$script:Filters['Test-Rule-4'].Application.Program = 'C:\Fixture\Other.exe'
$reusable = @(Get-GuardReusableRules $script:Specs $script:RuleNames)
if ($reusable.Count -ne 3 -or @($reusable.Name | Where-Object { $_ -in ('Test-Rule-0','Test-Rule-1','Test-Rule-4') }).Count) {
    throw 'Changed or unrelated candidates were selected for reuse.'
}
'PASS: Reuse skips narrowed, disabled, and unrelated active rules without discarding sound candidates.'

Reset-FirewallFixture
$script:Filters['Test-Rule-0'].Remove('Service')
$script:Filters['Test-Rule-1'].Address.IsNegated = $true
$reusable = @(Get-GuardReusableRules $script:Specs $script:RuleNames)
if ($reusable.Count -ne 4 -or $reusable.Name -contains 'Test-Rule-0' -or $reusable.Name -contains 'Test-Rule-1') {
    throw 'An incomplete or negated association was accepted for reuse.'
}
'PASS: Reuse skips candidates with missing or negated filters.'

$script:OldCodePrograms = @(
    'C:\Fixture\Claude-Data\AnthropicPBC.Claude_fnn82j28hfe8t\claude-code\2.1.334\aabbccddeeff\claude.exe'
    'D:\Fixture\claude-code\2.1.334\aabbccddeeff\claude.exe'
)
$script:CurrentCodePrograms = @(
    'C:\Fixture\Claude-Data\AnthropicPBC.Claude_fnn82j28hfe8t\claude-code\2.1.335\b4d854cb6e07\claude.exe'
    'D:\Fixture\claude-code\2.1.335\b4d854cb6e07\claude.exe'
)

Reset-DesktopCodeFirewallFixture
Assert-GuardCoverage $script:Specs $script:RuleNames
'PASS: A retired Desktop Code version with intact blocks does not invalidate current coverage.'
$evidence = Assert-GuardCoverage $script:Specs $script:RuleNames -IncludeEvidence
$required = Get-GuardFirewallRequirements $script:Specs
foreach ($key in $required.Keys) {
    $canonicalKey = $key.ToUpperInvariant()
    if (!$evidence.ContainsKey($canonicalKey) -or $evidence[$canonicalKey] -ne $required[$key]) {
        throw 'Current firewall scope evidence does not match the enforcement requirement.'
    }
}
'PASS: Evidence is produced for every current scope with retired Desktop Code rules still recorded.'
Assert-FirewallRejection 'A refresh must select rules for the current inventory only.' 'do not cover the application inventory' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -DuringRefresh
}

Reset-DesktopCodeFirewallFixture
$missing = @(Get-DesktopCodeFixtureRuleNames $script:CurrentCodePrograms @('Test Ethernet','Test Wi-Fi','Any'))
$script:RuleNames = @($script:RuleNames | Where-Object { $_ -notin $missing })
Assert-DesktopCodeFirewallRejection 'Retired rules cannot replace coverage for every current executable path.' 'no longer cover'

Reset-DesktopCodeFirewallFixture
$missing = @(Get-DesktopCodeFixtureRuleNames $script:CurrentCodePrograms[0] @('Test Ethernet','Test Wi-Fi','Any'))
$script:RuleNames = @($script:RuleNames | Where-Object { $_ -notin $missing })
Assert-DesktopCodeFirewallRejection 'An otherwise complete rule set must still cover every replacement path.' 'no longer cover'

Reset-DesktopCodeFirewallFixture
$name = Get-DesktopCodeFixtureRuleNames $script:CurrentCodePrograms[0] 'Test Ethernet'
$script:Rules[$name].PrimaryStatus = 'Inactive'
$script:Rules[$name].EnforcementStatus = @('ProfileInactive','NoInterface')
Assert-DesktopCodeFirewallRejection 'A replacement executable block for a connected interface must be enforced.' 'not enforcing'

Reset-DesktopCodeFirewallFixture
$name = Get-DesktopCodeFixtureRuleNames $script:CurrentCodePrograms[0] 'Any'
$script:Rules[$name].PrimaryStatus = 'Inactive'
$script:Rules[$name].EnforcementStatus = @('ProfileInactive','NoInterface')
Assert-DesktopCodeFirewallRejection 'A replacement executable must keep its global IPv6 block enforced.' 'not enforcing'

Reset-DesktopCodeFirewallFixture
$missing = @(Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms @('Test Ethernet','Any'))
$script:RuleNames = @($script:RuleNames | Where-Object { $_ -notin $missing })
Assert-DesktopCodeFirewallRejection 'A retired executable with only optional disconnected-interface blocks is rejected.' 'no longer cover'

Reset-DesktopCodeFirewallFixture
$missing = Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms[0] 'Any'
$script:RuleNames = @($script:RuleNames | Where-Object { $_ -ne $missing })
Assert-DesktopCodeFirewallRejection 'A retired executable with no global IPv6 block is rejected.' 'no longer cover'

Reset-DesktopCodeFirewallFixture
$name = Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms[0] 'Test Ethernet'
$script:Rules[$name].PrimaryStatus = 'Inactive'
$script:Rules[$name].EnforcementStatus = @('ProfileInactive','NoInterface')
Assert-DesktopCodeFirewallRejection 'A retired executable block for a connected interface must be enforced.' 'not enforcing'

Reset-DesktopCodeFirewallFixture
$name = Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms[0] 'Any'
$script:Rules[$name].PrimaryStatus = 'Inactive'
$script:Rules[$name].EnforcementStatus = @('ProfileInactive','NoInterface')
Assert-DesktopCodeFirewallRejection 'A retired executable must keep its global IPv6 block enforced.' 'not enforcing'

Reset-DesktopCodeFirewallFixture
$name = Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms[0] 'Test Wi-Fi'
$script:Rules[$name].Enabled = 'False'
Assert-DesktopCodeFirewallRejection 'A malformed retired executable rule is rejected.' 'has been changed'

Reset-DesktopCodeFirewallFixture
$script:Adapters[1].Status = 'Up'
$script:Specs = @(Get-FirewallFixtureSpecifications $script:CurrentCodePrograms)
$oldWiFi = @(Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms 'Test Wi-Fi')
foreach ($name in $script:RuleNames) {
    if ($script:Filters[$name].Interface.InterfaceAlias -eq 'Test Wi-Fi' -and $name -notin $oldWiFi) {
        $script:Rules[$name].PrimaryStatus = 'OK'
        $script:Rules[$name].EnforcementStatus = @('ProfileInactive','Enforced')
    }
}
Assert-DesktopCodeFirewallRejection 'A formerly disconnected interface still needs enforced blocks after it connects.' 'not enforcing'

Reset-DesktopCodeFirewallFixture
$script:Specs = @(Get-FirewallFixtureSpecifications ($script:OldCodePrograms + $script:CurrentCodePrograms))
$missing = Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms[0] 'Test Wi-Fi'
$script:RuleNames = @($script:RuleNames | Where-Object { $_ -ne $missing })
Assert-DesktopCodeFirewallRejection 'A reappearing executable must satisfy every current scope.' 'no longer cover'

function Assert-NewProgramCoverageSignal([bool]$Expected) {
    try { Assert-GuardCoverage $script:Specs $script:RuleNames }
    catch {
        if ([bool]$_.Exception.Data['NewProgramCoverageMissing'] -ne $Expected) { throw }
        return
    }
    throw 'The firewall accepted an incomplete set of recorded rules.'
}

Reset-FirewallFixture $script:OldCodePrograms
$script:Specs = @(Get-FirewallFixtureSpecifications ($script:OldCodePrograms + $script:CurrentCodePrograms))
Assert-NewProgramCoverageSignal $true
'PASS: Complete old blocks plus missing blocks for new executables trigger automatic repair.'

Reset-FirewallFixture $script:OldCodePrograms
$script:Specs = @(Get-FirewallFixtureSpecifications $script:CurrentCodePrograms)
Assert-NewProgramCoverageSignal $true
'PASS: Replacing an old worker at the same rule count still triggers automatic repair.'

Reset-FirewallFixture ($script:OldCodePrograms + $script:CurrentCodePrograms)
$missing = Get-DesktopCodeFixtureRuleNames $script:CurrentCodePrograms[0] 'Any'
$script:RuleNames = @($script:RuleNames | Where-Object { $_ -ne $missing })
Assert-NewProgramCoverageSignal $false
'PASS: Partial coverage for an already recorded program stays a hard failure.'

Reset-FirewallFixture $script:OldCodePrograms
$script:Specs = @(Get-FirewallFixtureSpecifications ($script:OldCodePrograms + $script:CurrentCodePrograms))
$broken = Get-DesktopCodeFixtureRuleNames $script:OldCodePrograms[0] 'Test Ethernet'
$script:Rules[$broken].Enabled = 'False'
Assert-NewProgramCoverageSignal $false
'PASS: A disabled existing block cannot be classified as a new-program update.'

if (!(Test-GuardRecordedProgramExists $PSCommandPath) -or
    (Test-GuardRecordedProgramExists (Join-Path $PSScriptRoot ([guid]::NewGuid().ToString() + '\Missing.exe')))) {
    throw 'An existing or absent recorded path was misclassified.'
}
'PASS: Recorded paths are tested without assuming that a missing parent directory exists.'

& {
    $cli = 'C:\Fixture\Cli\claude.exe'
    function Test-GuardRecordedProgramExists([string]$Program) { $Program -ieq $cli }
    $other = 'C:\Fixture\Desktop\Claude.exe'
    Reset-FirewallFixture @($cli, $other)
    $script:Specs = @(Get-FirewallFixtureSpecifications $other)
    $evidence = Assert-GuardCoverage $script:Specs $script:RuleNames -IncludeEvidence
    $ipv6 = (Get-GuardFirewallKey 'Any' $cli '' $script:GuardIpv6RemoteRange).ToUpperInvariant()
    $disconnected = (Get-GuardFirewallKey 'Test Wi-Fi' $cli '' 'Any').ToUpperInvariant()
    if ($evidence[$ipv6] -ne $true -or !$evidence.ContainsKey($disconnected) -or $evidence[$disconnected] -ne $false) {
        throw 'The approved reader did not report the existing CLI scopes hidden from its PATH.'
    }
    'PASS: Coverage evidence includes a recorded installed CLI despite a different PATH.'

    $missing = Get-DesktopCodeFixtureRuleNames $cli 'Any'
    $script:RuleNames = @($script:RuleNames | Where-Object { $_ -ne $missing })
    Assert-NewProgramCoverageSignal $false
    'PASS: A missing IPv6 block for that recorded CLI is a hard failure.'
}

'45 offline firewall policy checks passed.'
