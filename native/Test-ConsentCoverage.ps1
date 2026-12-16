# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'NativeGuard.ps1'), [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
# Reuse the real policy checks and fake ActiveStore rules and filters.
$null = . (Join-Path $PSScriptRoot 'Test-FirewallPolicy.ps1')
$profileQuery = (Get-Item Function:\Get-NetFirewallProfile).ScriptBlock
$ruleQuery = (Get-Item Function:\Get-NetFirewallRule).ScriptBlock
$portQuery = (Get-Item Function:\Get-NetFirewallPortFilter).ScriptBlock
Reset-FirewallFixture

function Get-NetFirewallProfile {
    [CmdletBinding()]
    param($PolicyStore)
    if ($script:FailureMode -eq 'ProfileDenied') {
        $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
            [UnauthorizedAccessException]::new('Fixture profile denial.'), 'ProfileReadError',
            [System.Management.Automation.ErrorCategory]::PermissionDenied, $null))
    }
    & $profileQuery $PolicyStore
}
function Get-NetFirewallRule {
    [CmdletBinding()]
    param($PolicyStore, $Name)
    $script:RuleReads++
    if ($script:FailureMode -eq 'RuleDenied') {
        $providerFailure = [System.Management.Automation.ErrorRecord]::new(
            [InvalidOperationException]::new('Fixture rule access denied.'), 'Windows System Error 5',
            [System.Management.Automation.ErrorCategory]::PermissionDenied, $null)
        $PSCmdlet.ThrowTerminatingError($providerFailure)
    }
    if ($script:FailureMode -eq 'BrokenProvider') { throw 'Fixture provider unavailable.' }
    & $ruleQuery $PolicyStore $Name
}
function Get-NetFirewallPortFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process {
        if ($script:FailureMode -eq 'FilterDenied') {
            $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
                [UnauthorizedAccessException]::new('Fixture filter denial.'), 'FilterReadError',
                [System.Management.Automation.ErrorCategory]::PermissionDenied, $null))
        }
        $script:PortReads++
        $Rule | & $portQuery
    }
}

function Test-GuardNativeAdministrator { $script:IsElevated }
function Assert-GuardNoDailyPolicy {}
function Get-GuardRefreshTaskState { 'Fixture' }
function Test-GuardDesktopAutoStart { $false }
function Get-GuardInventory { @{} }
function Get-GuardNativeClientProcesses($Inventory) {}
function Get-GuardExitPolicy {}
function Get-GuardStartupRegion { [pscustomobject]@{ Status = 'Allowed' } }
function Get-GuardStartupTimeZone($Probe) { [pscustomobject]@{ TimeZoneStatus = 'Matched' } }
function Read-GuardNativeState([switch]$RequireAdministratorFile) {
    $script:CheckedAdministratorFile = [bool]$RequireAdministratorFile
    $script:FixtureState
}
function Get-GuardNativeContext([string]$Pin, $Status, [switch]$Cli, $CachedInventory, [switch]$CoverageOnly, [switch]$Overview) {
    $script:CheckedScope = [bool]($CoverageOnly -and $Pin -eq $script:FixtureState.VpnGuid)
    $script:Context
}
function Assert-Check([bool]$Passed, [string]$Name) {
    if (-not $Passed) { throw $Name }
    "PASS: $Name"
}
function Assert-Rejected([string]$Text, [string]$Reason, [scriptblock]$Check) {
    try { & $Check }
    catch {
        if (-not $_.Exception.Message.Contains($Text) -or [string]$_.Exception.Data['GuardReason'] -cne $Reason) { throw }
        return
    }
    throw "Expected rejection for $Text"
}

function Read-FixtureProof([string]$Proof) {
    if ($Proof -cnotmatch '^[a-f0-9]{64}\.[A-Za-z0-9+/]+={0,2}$') { throw 'Unexpected proof format.' }
    $topology, $encoded = $Proof -split '\.', 2
    $payload = [Convert]::FromBase64String($encoded)
    if ($payload.Length -eq 0 -or ($payload.Length % 33)) { throw 'Unexpected membership length.' }
    $rows = @{}
    $previous = ''
    for ($offset = 0; $offset -lt $payload.Length; $offset += 33) {
        $id = [BitConverter]::ToString($payload, $offset, 32)
        $flag = $payload[$offset + 32]
        if ([string]::CompareOrdinal($previous, $id) -ge 0 -or $flag -notin @(0, 1)) {
            throw 'Unexpected membership ordering or strength.'
        }
        $rows.Add($id, $flag)
        $previous = $id
    }
    [pscustomobject]@{ Topology = $topology; Rows = $rows }
}

function Get-FixtureProof($State, $Context) {
    Get-GuardFirewallProof $State $Context (Get-GuardFirewallRequirements $Context.Rules)
}

function Find-FixtureRow($Proof, [string]$Key) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Key.ToUpperInvariant())))
        if (!$Proof.Rows.ContainsKey($hash)) { throw 'Expected membership is absent.' }
        return [int]$Proof.Rows[$hash]
    } finally { $sha.Dispose() }
}

function Add-FixtureRule([string]$Name, [string]$From) {
    $script:Rules[$Name] = $script:Rules[$From].PSObject.Copy()
    $script:Rules[$Name].Name = $Name
    $script:Filters[$Name] = @{}
    foreach ($kind in $script:Filters[$From].Keys) {
        $script:Filters[$Name][$kind] = $script:Filters[$From][$kind].Clone()
        $script:Filters[$Name][$kind].InstanceID = $Name
    }
    $script:FixtureState.Rules += $Name
}

$script:IsElevated = $false
$script:RuleReads = 0
$script:PortReads = 0
$pin = '81955971-f591-4a49-8a39-11066c52b87a'
$adapters = @(
    @{ InterfaceGuid = '3af26e7c-bb48-4327-a1c8-9976de00636e'; Name = 'Test Ethernet'; Status = 'Up'; Ipv4Present = $true; ifIndex = 2 }
    @{ InterfaceGuid = '2bac6af0-3bfd-4b6c-96ef-195a6dcc1f97'; Name = 'Test Wi-Fi'; Status = 'Disconnected'; Ipv4Present = $true; ifIndex = 3 }
)
$script:FixtureState = [pscustomobject]@{
    OwnerSid = 'S-1-5-21-111-222-333-1001'
    VpnGuid = $pin
    Rules = @($script:RuleNames | Sort-Object)
    Adapters = @($adapters | ForEach-Object { [pscustomobject]@{ Guid = $_.InterfaceGuid; Alias = $_.Name } })
}
$script:Context = [pscustomobject]@{
    Vpn = @{ InterfaceGuid = $pin; Name = 'Fixture VPN'; Status = 'Up'; ifIndex = 4 }
    Adapters = $adapters
    Rules = $script:Specs
}

$script:FailureMode = 'RuleDenied'
$ordinary = Get-GuardNativeStatus -Overview
Assert-Check ($ordinary.GuardReason -ceq 'firewall-read-denied' -and -not $ordinary.Ready -and -not $ordinary.CanRepair -and
    $ordinary.Firewall -ceq 'Firewall verification needs Windows approval' -and $ordinary.FirewallReaderProcessId -eq 0) 'NetSecurity error 5 requires approval without reporting readiness or repair.'
foreach ($query in 'ProfileDenied', 'FilterDenied') {
    $script:FailureMode = $query
    Assert-Rejected 'requires administrator approval' 'firewall-read-denied' {
        Assert-GuardNativeCoverage $script:FixtureState $script:Context
    }
}

Add-Type -TypeDefinition @"
using System;

namespace ClaudeGuardNative
{
    public static class FirewallVerification
    {
        public static int Calls { get; private set; }
        public static bool Available { get; set; }
        public static bool Reject { get; set; }
        public static string LastProof { get; private set; }
        public static int LastApprovedReaderProcessId { get { return 1234; } }

        public static bool TryCheck(string expectedProof)
        {
            Calls++;
            LastProof = expectedProof;
            if (Reject)
                throw new InvalidOperationException("Fixture freshly checked mismatching firewall.");
            return Available;
        }
    }
}
"@

[ClaudeGuardNative.FirewallVerification]::Available = $true
$script:FailureMode = 'RuleDenied'
$ruleReadsBefore = $script:RuleReads
$first = Get-GuardNativeStatus -Overview
$second = Get-GuardNativeStatus -Cli
$proof = [ClaudeGuardNative.FirewallVerification]::LastProof
$expected = Read-FixtureProof $proof
Assert-Check ($first.Ready -and $second.Ready -and $first.FirewallReaderProcessId -eq 1234 -and
    $second.FirewallReaderProcessId -eq 1234 -and $script:RuleReads -eq $ruleReadsBefore + 2 -and
    [ClaudeGuardNative.FirewallVerification]::Calls -eq 2 -and $expected.Rows.Count -eq $script:Context.Rules.Count) 'Each ordinary check retries the real read and requests all current scopes.'

[ClaudeGuardNative.FirewallVerification]::Reject = $true
$rejected = Get-GuardNativeStatus
Assert-Check (-not $rejected.Ready -and -not $rejected.CanRepair -and $rejected.GuardReason -cne 'firewall-read-denied' -and
    $rejected.FirewallReaderProcessId -eq 0 -and $rejected.Message -match 'mismatching firewall') 'Mismatching reader evidence blocks readiness without reporting access denial.'
[ClaudeGuardNative.FirewallVerification]::Reject = $false
[ClaudeGuardNative.FirewallVerification]::Available = $false
$noReader = Get-GuardNativeStatus
Assert-Check ($noReader.GuardReason -ceq 'firewall-read-denied' -and $noReader.FirewallReaderProcessId -eq 0) 'Reader unavailability clears the earlier status PID.'

$script:FailureMode = 'BrokenProvider'
$callsBefore = [ClaudeGuardNative.FirewallVerification]::Calls
Assert-Rejected 'provider unavailable' '' {
    Assert-GuardNativeCoverage $script:FixtureState $script:Context
}
$script:FailureMode = ''
$missingRule = $script:FixtureState.Rules[0]
$removed = $script:Rules[$missingRule]
$script:Rules.Remove($missingRule)
Assert-Rejected 'missing a recorded firewall rule' '' {
    Assert-GuardNativeCoverage $script:FixtureState $script:Context
}
$script:Rules[$missingRule] = $removed
$script:Filters[$missingRule].Port.RemotePort = '443'
Assert-Rejected 'narrower match' '' {
    Assert-GuardNativeCoverage $script:FixtureState $script:Context
}
$script:Filters[$missingRule].Port.RemotePort = 'Any'
$direct = Get-GuardNativeStatus
Assert-Check ($direct.Ready -and $direct.FirewallReaderProcessId -eq 0 -and
    [ClaudeGuardNative.FirewallVerification]::Calls -eq $callsBefore) 'Direct reads, missing rules, altered filters, and provider failures never use the reader.'

$copyState = $script:FixtureState.PSObject.Copy()
$copyContext = $script:Context.PSObject.Copy()
$copyState.Rules = @($copyState.Rules | Sort-Object -Descending)
$copyState.Adapters = @($copyState.Adapters[1], $copyState.Adapters[0])
$copyContext.Adapters = @($copyContext.Adapters[1], $copyContext.Adapters[0])
$copyContext.Rules = @($copyContext.Rules | Sort-Object Alias, Program, Package -Descending)
$copyContext | Add-Member -NotePropertyName Desktop -NotePropertyValue @{ Path = 'C:\Fixture\SelectedDifferentClient.exe' }
Assert-Check ((Get-FixtureProof $copyState $copyContext) -ceq $proof) 'Proof is independent of scope order and the selected client.'
$copyState.OwnerSid = 'S-1-5-21-111-222-333-1002'
Assert-Check ((Get-FixtureProof $copyState $copyContext) -cne $proof) 'Proof binds the Windows policy owner.'
$copyState.OwnerSid = $script:FixtureState.OwnerSid
$copyState.VpnGuid = '0e54dd06-8584-4ab3-900b-d7125f993c39'
Assert-Check ((Get-FixtureProof $copyState $copyContext) -cne $proof) 'Proof binds the saved VPN identity.'
$copyState.VpnGuid = $pin
$copyState.Rules[0] = 'Different-Rule'
Assert-Check ((Get-FixtureProof $copyState $copyContext) -cne $proof) 'Proof binds all saved rule identities.'
$copyState.Rules = $script:FixtureState.Rules
$copyContext.Adapters[0] = $copyContext.Adapters[0].Clone()
$copyContext.Adapters[0].ifIndex++
Assert-Check ((Get-FixtureProof $copyState $copyContext) -cne $proof) 'Proof binds the active adapter identities.'
$copyContext.Adapters = $script:Context.Adapters
$copyContext.Vpn = $copyContext.Vpn.Clone()
$copyContext.Vpn.ifIndex++
Assert-Check ((Get-FixtureProof $copyState $copyContext) -cne $proof) 'Proof binds the current VPN route identity.'
$copyContext.Vpn = $script:Context.Vpn
$copyState.Adapters[0] = $copyState.Adapters[0].PSObject.Copy()
$copyState.Adapters[0].Alias = 'Retired Ethernet'
Assert-Check ((Get-FixtureProof $copyState $copyContext) -cne $proof) 'Proof binds saved adapter aliases.'
$copyState.Adapters = $script:FixtureState.Adapters

$target = $copyContext.Rules | Where-Object Program | Select-Object -First 1
$changes = @{
    Program = 'C:\Fixture\Different.exe'
    Package = 'S-1-15-2-7-6-5-4-3-2-1'
    RemoteAddress = '2001:db8::/32'
    RequireEnforced = (-not $target.RequireEnforced)
}
foreach ($change in $changes.GetEnumerator()) {
    $oldValue = $target.($change.Key)
    $target.($change.Key) = $change.Value
    Assert-Check ((Get-FixtureProof $copyState $copyContext) -cne $proof) "Proof binds scope $($change.Key)."
    $target.($change.Key) = $oldValue
}

$dispatch = [scriptblock]::Create($ast.EndBlock.Statements[-1].Extent.Text)
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
Assert-Check (-not $verification.Ok -and -not $verification.FirewallProof) 'The fixed elevated mode refuses an ordinary token.'
$script:IsElevated = $true
$beforeRules = $script:RuleReads
$beforePorts = $script:PortReads
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
Assert-Check ($verification.Ok -and $verification.FirewallProof -ceq $proof -and $script:CheckedScope -and
    $script:CheckedAdministratorFile -and $verification.FirewallReaderProcessId -eq 0 -and
    $script:RuleReads -eq $beforeRules + 1 -and $script:PortReads -eq $beforePorts + $script:FixtureState.Rules.Count) 'The fixed mode uses the one validated ActiveStore snapshot and associated filter pass for evidence.'

$upKey = Get-GuardFirewallKey 'Test Ethernet' 'C:\Fixture\Claude.exe' '' 'Any'
$downKey = Get-GuardFirewallKey 'Test Wi-Fi' 'C:\Fixture\Claude.exe' '' 'Any'
Assert-Check ((Find-FixtureRow $expected $upKey) -eq 1 -and (Find-FixtureRow $expected $downKey) -eq 0) 'Ordinary membership requires enforced scopes and accepts optional disconnected scopes.'

Add-FixtureRule 'Test-Rule-Extra' 'Test-Rule-0'
$script:Filters['Test-Rule-Extra'].Application.Program = 'C:\Fixture\Extra.exe'
$extraKey = Get-GuardFirewallKey 'Test Ethernet' 'C:\Fixture\Extra.exe' '' 'Any'
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
$actualSuperset = Read-FixtureProof $verification.FirewallProof
$expectedSubset = Read-FixtureProof (Get-FixtureProof $script:FixtureState $script:Context)
Assert-Check ($verification.Ok -and $actualSuperset.Topology -ceq $expectedSubset.Topology -and
    $actualSuperset.Rows.Count -eq ($expectedSubset.Rows.Count + 1) -and
    (Find-FixtureRow $actualSuperset $extraKey) -eq 1) 'A recorded, validated effective target is reported even outside the reader inventory.'

Add-FixtureRule 'Test-Rule-StrongDuplicate' 'Test-Rule-2'
$script:Rules['Test-Rule-StrongDuplicate'].PrimaryStatus = 'OK'
$script:Rules['Test-Rule-StrongDuplicate'].EnforcementStatus = @('Enforced','ProfileInactive')
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
$strongerProof = Read-FixtureProof $verification.FirewallProof
Assert-Check ($verification.Ok -and $strongerProof.Rows.Count -eq $actualSuperset.Rows.Count -and
    (Find-FixtureRow $strongerProof $downKey) -eq 1) 'Two independently valid blocks for one scope publish the stronger actual enforcement.'
$script:Filters['Test-Rule-StrongDuplicate'].Port.RemotePort = '443'
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
Assert-Check (-not $verification.Ok -and -not $verification.FirewallProof -and
    $verification.Message -match 'narrower match') 'An invalid duplicate rule prevents any proof even when another rule covers its scope.'
$script:Filters['Test-Rule-StrongDuplicate'].Port.RemotePort = 'Any'

$script:Rules['Test-Rule-0'].PrimaryStatus = 'Inactive'
$script:Rules['Test-Rule-0'].EnforcementStatus = @('NoInterface')
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
Assert-Check (-not $verification.Ok -and -not $verification.FirewallProof -and
    $verification.Message -match 'not enforcing') 'A required active block cannot be reported with optional enforcement.'
$script:Rules['Test-Rule-0'].PrimaryStatus = 'OK'
$script:Rules['Test-Rule-0'].EnforcementStatus = @('Enforced')
$script:Filters['Test-Rule-0'].Application.Program = 'C:\Fixture\WrongImage.exe'
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
Assert-Check (-not $verification.Ok -and -not $verification.FirewallProof -and
    $verification.Message -match 'no longer cover') 'An altered target cannot produce effective proof for a required scope.'
$script:Filters['Test-Rule-0'].Application.Program = 'C:\Fixture\Claude.exe'

$script:FailureMode = 'RuleDenied'
$verification = & { $Mode = 'VerifyFirewall'; & $dispatch }
Assert-Check (-not $verification.Ok -and -not $verification.FirewallProof -and
    $verification.GuardReason -cne 'firewall-read-denied' -and [ClaudeGuardNative.FirewallVerification]::Calls -eq $callsBefore) 'Elevated read denial returns without proof or fallback.'
