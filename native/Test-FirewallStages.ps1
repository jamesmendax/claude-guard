# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$env:TEMP = $env:TMP = $env:TMPDIR = $env:DOTNET_CLI_HOME = (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName
. (Join-Path $PSScriptRoot 'FirewallPolicy.ps1')

# Load only the shared synthetic fixture definitions. The parent suite never runs here.
$tokens = $null
$errors = $null
$fixture = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'Test-FirewallPolicy.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Could not parse the shared firewall fixture.' }
foreach ($name in 'Get-FirewallFixtureSpecifications', 'Reset-FirewallFixture', 'Get-NetFirewallRule',
        'Get-NetFirewallProfile', 'Assert-FirewallRejection') {
    $definition = $fixture.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    if (!$definition) { throw "Missing fixture function $name." }
    $body = $definition.Extent.Text
    if ($name -eq 'Reset-FirewallFixture') {
        $adapterAssignment = $definition.Body.EndBlock.Statements[0]
        if ($adapterAssignment.Extent.Text -notmatch '^\$script:Adapters = @\(') {
            throw 'The shared fixture no longer declares its adapter list first.'
        }
        $body = $body.Replace($adapterAssignment.Extent.Text, '$script:Adapters = $script:StageAdapters')
    }
    . ([scriptblock]::Create($body))
}

$script:StageAdapters = @(1..6 | ForEach-Object {
    @{ Name = "Fixture Adapter $_"; Status = if ($_ -eq 6) { 'Disconnected' } else { 'Up' }; Ipv4Present = $true }
})
$script:StageAdapters += @{ Name = 'Fixture IPv6 Adapter'; Status = 'Up'; Ipv4Present = $false }
$programs = @(1..21 | ForEach-Object { "D:\FirewallFixture\Claude-$_.exe" })
$script:AssociationCalls = [Collections.Generic.List[string]]::new()
$script:RuleReads = 0
$script:Fault = $null
$script:DuplicateRule = $false
$script:OriginalRuleMock = ${function:Get-NetFirewallRule}

function Get-NetFirewallRule {
    [CmdletBinding()]
    param($PolicyStore, $Name)
    $script:RuleReads++
    & $script:OriginalRuleMock -PolicyStore $PolicyStore -Name $Name
    if ($script:DuplicateRule) { $script:Rules['Test-Rule-0'].PSObject.Copy() }
}

function Get-FixtureAssociation([string]$Kind, $Rule) {
    $script:AssociationCalls.Add($Kind)
    if (!$script:Rules.ContainsKey($Rule.Name)) { return }
    $filter = $script:Filters[$Rule.Name][$Kind].Clone()
    if ($script:Fault -and $Kind -eq $script:Fault.Kind -and $Rule.Name -eq $script:Fault.Rule) {
        if ($script:Fault.Shape -eq 'Missing') { return }
        if ($script:Fault.Shape -eq 'Negated') { $filter.IsNegated = $true }
        if ($script:Fault.Shape -eq 'Duplicate') { [pscustomobject]$filter.Clone() }
    }
    [pscustomobject]$filter
}

$primary = @('Application', 'Security', 'Service', 'Port', 'InterfaceType')
$network = @('Address', 'Interface')
$filterTemplate = @'
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { Get-FixtureAssociation 'FILTER_KIND' $Rule }
'@
foreach ($kind in $primary + $network) {
    $filterMock = [scriptblock]::Create($filterTemplate.Replace('FILTER_KIND', $kind))
    Set-Item -LiteralPath "Function:\Get-NetFirewall${kind}Filter" -Value $filterMock
}

function Assert-StageCondition([bool]$Condition, [string]$Description) {
    if (!$Condition) { throw "Firewall stage fixture failed: $Description" }
    "PASS: $Description"
}

$contract = 'A' * 64
$wrongContract = 'B' * 64
Reset-FirewallFixture $programs
$script:GuardVerifiedRuleMap = $null
Assert-StageCondition ($script:Specs.Count -eq 154 -and $script:RuleNames.Count -eq 154) 'Fixture covers all 154 application and interface scopes.'
Assert-FirewallRejection 'A stage requires a preceding complete mapping.' 'No full verified rule mapping' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract
}
Assert-GuardProfiles
Assert-GuardCoverage $script:Specs $script:RuleNames -Contract $contract
Assert-StageCondition ($script:GuardVerifiedRuleMap.KeysById.Count -eq 154 -and
    $script:GuardVerifiedRuleMap.Required.Count -eq 154 -and $script:RuleReads -eq 1 -and
    $script:AssociationCalls.Count -eq 154 * 7) 'Full verification read every filter and established the exact mapping.'

$script:AssociationCalls.Clear()
$script:RuleReads = 0
Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract
Assert-StageCondition ($script:RuleReads -eq 1 -and $script:AssociationCalls.Count -eq 154 * 5 -and
    !@($script:AssociationCalls | Where-Object { $_ -notin $primary }).Count) 'Stage 1 reread effective metadata and all primary associations only.'
$identityStamp = $script:GuardVerifiedRuleMap.ReadAt
$script:AssociationCalls.Clear()
$script:RuleReads = 0
Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 2 -Contract $contract
Assert-StageCondition (!$script:RuleReads -and $script:AssociationCalls.Count -eq 154 * 2 -and
    !@($script:AssociationCalls | Where-Object { $_ -notin $network }).Count -and
    $script:GuardVerifiedRuleMap.ReadAt -eq $identityStamp) 'Stage 2 reads all live network associations without renewing the metadata timestamp.'

foreach ($segment in 1, 2) {
    Assert-FirewallRejection "Stage $segment rejects a different contract." 'No full verified rule mapping' {
        Assert-GuardCoverage $script:Specs $script:RuleNames -Segment $segment -Contract $wrongContract
    }
    Assert-FirewallRejection "Stage $segment rejects evidence export mode." 'No full verified rule mapping' {
        Assert-GuardCoverage $script:Specs $script:RuleNames -Segment $segment -Contract $contract -IncludeEvidence
    }
}
$stamp = [Diagnostics.Stopwatch]::GetTimestamp()
$stale = $stamp - 8 * [Diagnostics.Stopwatch]::Frequency
$script:GuardVerifiedRuleMap.ReadAt = $stale
$script:RuleReads = 0
$script:AssociationCalls.Clear()
Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 2 -Contract $contract
Assert-StageCondition ($script:RuleReads -eq 1 -and $script:AssociationCalls.Count -eq 154 * 2 -and
    $script:GuardVerifiedRuleMap.ReadAt -eq $stale) 'Expired identities are reacquired without renewing primary metadata.'
$script:DuplicateRule = $true
try {
    Assert-FirewallRejection 'A duplicate fresh identity cannot renew group two.' 'missing a recorded firewall rule' {
        Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 2 -Contract $contract
    }
} finally { $script:DuplicateRule = $false }
$script:GuardVerifiedRuleMap.ReadAt = [Diagnostics.Stopwatch]::GetTimestamp() + 8 * [Diagnostics.Stopwatch]::Frequency
Assert-FirewallRejection 'Future identities cannot be used in stage 2.' 'identities require a fresh read' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 2 -Contract $contract
}
Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract

$name = 'Test-Rule-0'
$rule = $script:Rules[$name]
$rule.Enabled = 'False'
Assert-FirewallRejection 'Stage 1 rejects changed ActiveStore metadata.' 'has been changed' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract
}
$rule.Enabled = 'True'
$script:Rules.Remove($name)
Assert-FirewallRejection 'Stage 1 rejects a missing effective rule.' 'missing a recorded firewall rule' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract
}
Assert-FirewallRejection 'Stage 2 requires an association even for a previously verified identity.' 'Missing or ambiguous' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 2 -Contract $contract
}
$script:Rules[$name] = $rule
$script:DuplicateRule = $true
Assert-FirewallRejection 'Stage 1 rejects duplicate effective rules.' 'missing a recorded firewall rule' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract
}
$script:DuplicateRule = $false

$mutations = @(
    @('Application','Program','D:\FirewallFixture\Other.exe','verified application scope changed'),
    @('Port','Protocol','TCP','narrower match'),
    @('Port','LocalPort','443','narrower match'),
    @('Port','RemotePort','443','narrower match'),
    @('Port','IcmpType','8','narrower match'),
    @('Port','DynamicTarget','SomeTarget','narrower match'),
    @('Service','Service','OtherService','narrower match'),
    @('Security','Authentication','Required','narrower match'),
    @('Security','Encryption','Required','narrower match'),
    @('Security','OverrideBlockRules',$true,'narrower match'),
    @('Security','LocalUser','OtherUser','narrower match'),
    @('Security','RemoteUser','OtherUser','narrower match'),
    @('Security','RemoteMachine','OtherComputer','narrower match'),
    @('Address','RemoteAddress','2001:db8::/32','unexpected remote address scope'),
    @('Address','LocalAddress','192.0.2.10','local network scope changed'),
    @('Interface','InterfaceAlias','Different Interface','verified interface or address scope changed'),
    @('InterfaceType','InterfaceType','Lan','local network scope changed')
)
foreach ($change in $mutations) {
    $kind, $field, $value, $expected = $change
    $segment = if ($kind -in $primary) { 1 } else { 2 }
    if ($segment -eq 2) { Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract }
    $filter = $script:Filters[$name][$kind]
    $original = $filter[$field]
    $filter[$field] = $value
    try {
        Assert-FirewallRejection "Stage $segment rejects a changed $kind.$field." $expected {
            Assert-GuardCoverage $script:Specs $script:RuleNames -Segment $segment -Contract $contract
        }
    } finally { $filter[$field] = $original }
}

$packageRule = $script:RuleNames | Where-Object { $script:Filters[$_].Application.Package } | Select-Object -First 1
$originalPackage = $script:Filters[$packageRule].Application.Package
$script:Filters[$packageRule].Application.Package = 'S-1-15-2-8-9-10-11-12-13-14'
Assert-FirewallRejection 'Stage 1 rejects a package identity substitution.' 'verified application scope changed' {
    Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract
}
$script:Filters[$packageRule].Application.Package = $originalPackage

foreach ($kind in $primary + $network) {
    $segment = if ($kind -in $primary) { 1 } else { 2 }
    foreach ($shape in 'Missing', 'Duplicate', 'Negated') {
        if ($segment -eq 2) { Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract }
        $originalReadAt = $script:GuardVerifiedRuleMap.ReadAt
        $script:Fault = @{ Kind = $kind; Rule = $name; Shape = $shape }
        try {
            Assert-FirewallRejection "Stage $segment rejects $shape $kind associations." 'Missing or ambiguous' {
                Assert-GuardCoverage $script:Specs $script:RuleNames -Segment $segment -Contract $contract
            }
            if ($script:GuardVerifiedRuleMap.ReadAt -ne $originalReadAt) { throw 'A failed stage renewed the identity timestamp.' }
        } finally { $script:Fault = $null }
    }
}

Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 1 -Contract $contract
Assert-GuardCoverage $script:Specs $script:RuleNames -Segment 2 -Contract $contract
'PASS: Both firewall stages recover after restoring every synthetic association.'
