#Requires -Version 5.1
param([string]$ConsolePath = (Join-Path $PSScriptRoot '.build\ClaudeGuardNativeConsole-2.1.2.16-x64.exe'))
$ErrorActionPreference = 'Stop'

function Assert-LocalPolicy([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

$null = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $ConsolePath).Path)
$resources = @([Globalization.CultureInfo]::GetCultures([Globalization.CultureTypes]::SpecificCultures) | Where-Object {
    $_.TwoLetterISOLanguageName -eq 'zh' -and $_.Name.Split('-').Length -eq 2 -and
        [Globalization.RegionInfo]::new($_.Name).EnglishName -eq 'China'
})
if ($resources.Count -ne 1) { throw 'Windows did not provide an unambiguous test resource.' }
$resourceCulture = $resources[0]
$resourceTag = $resourceCulture.Name
$resourceRegion = [Globalization.RegionInfo]::new($resourceCulture.LCID).TwoLetterISORegionName
$scriptTag = $resourceCulture.TwoLetterISOLanguageName + '-Hans-' + $resourceRegion
$compatibility = [Func[string,string[]]]{
    param($language)
    if ($language -in @('zh-Hans-SG', 'zh-SG')) { return ,([string[]]@($language, $resourceTag)) }
    if ($language -eq $scriptTag) { return ,([string[]]@($resourceTag)) }
    return ,([string[]]@($language))
}
$configured = [ClaudeGuardNative.WindowsStartupRegion]::ResolveConfiguredDisplay($resourceTag, $true, '',
    $false, @('zh-Hans-SG', 'en-US'), @($resourceTag, 'en-US'), $compatibility)
Assert-LocalPolicy ($configured -ceq 'zh-Hans-SG') 'A Singapore display preference must retain its identity when it uses mainland UI resources.'
Assert-LocalPolicy ([ClaudeGuardNative.WindowsStartupRegion]::Evaluate($configured, 'JP').Status -ceq 'Allowed') 'Singapore display with Japan Home Location must pass.'
Assert-LocalPolicy ([ClaudeGuardNative.WindowsStartupRegion]::Evaluate($scriptTag, 'JP').Status -ceq 'Blocked') 'An actual mainland display choice must block.'
Assert-LocalPolicy ([ClaudeGuardNative.WindowsStartupRegion]::Evaluate('en-US', $resourceRegion).Status -ceq 'Blocked') 'Mainland Home Location must block independently.'
Assert-LocalPolicy ([ClaudeGuardNative.WindowsStartupRegion]::Evaluate('', 'JP').Status -ceq 'Unverified') 'Unknown display choice must remain unverified.'

$singaporePreferences = [string[]]@('ja', 'zh-Hans-SG', 'en-US')
$chineseResources = [string[]]@($resourceTag, 'en-US')
$conflict = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    $singaporePreferences, $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($conflict.Status -ceq 'Allowed' -and $conflict.WindowsDisplayLanguage -ceq $resourceTag -and
    $conflict.WindowsUiResourceLanguage -ceq $resourceTag -and $conflict.WindowsHomeLocation -ceq 'JP' -and
    $conflict.EnglishMessage -like '*Applications may still read the mainland Chinese display override*') `
    'A compatible Singapore preference may proceed while reporting the actual Chinese override and resource.'

$equivalentConflict = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $scriptTag, $false,
    $singaporePreferences, $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($equivalentConflict.Status -ceq 'Allowed' -and $equivalentConflict.WindowsDisplayLanguage -ceq $scriptTag) `
    'The explicit Chinese override spelling remains visible in the Singapore compatibility case.'

$blockedMainland = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    $singaporePreferences, $chineseResources, $compatibility, $resourceRegion)
Assert-LocalPolicy ($blockedMainland.Status -ceq 'Blocked') 'Singapore compatibility cannot override a mainland Home Location.'
$unknownRegion = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    $singaporePreferences, $chineseResources, $compatibility, '')
Assert-LocalPolicy ($unknownRegion.Status -ne 'Allowed') 'Singapore compatibility requires a known Home Location.'
$mainlandPreference = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    @('zh-Hans-SG', $resourceTag, 'en-US'), $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($mainlandPreference.Status -ceq 'Blocked') 'An explicit mainland language preference retains the block.'
$mainlandExtended = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    @('zh-Hans-SG', ($scriptTag + '-u-ca-gregory'), 'en-US'), $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($mainlandExtended.Status -ceq 'Blocked') 'A mainland language preference with an extension retains the block.'
$singaporeAlias = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    @('ja', 'zh-SG', 'en-US'), $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($singaporeAlias.Status -ceq 'Allowed') 'The Windows zh-SG alias is recognized as a Singapore preference.'
$noSingapore = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    @('ja', 'en-US'), $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($noSingapore.Status -ceq 'Blocked') 'A Chinese display override without a Singapore preference remains blocked.'
$unknownPreference = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    @('zh-Hans-SG', 'und'), $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($unknownPreference.Status -ceq 'Blocked') 'A partially unknown language list cannot claim Singapore compatibility.'
$pending = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $true,
    $singaporePreferences, $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($pending.Status -ceq 'Unverified') 'A pending Windows language change remains unverified.'
$unreadable = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $false, $resourceTag, $false,
    $singaporePreferences, $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($unreadable.Status -ceq 'Unverified') 'An unreadable Windows override remains unverified.'
$wrongResource = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration('en-US', $true, $resourceTag, $false,
    $singaporePreferences, $chineseResources, $compatibility, 'JP')
Assert-LocalPolicy ($wrongResource.Status -ceq 'Unverified') 'A different active Windows resource cannot establish compatibility.'
$incompatible = [Func[string,string[]]]{
    param($language)
    if ($language -in @('zh-Hans-SG', 'zh-SG')) { return ,([string[]]@('en-US')) }
    return ,([string[]]@($language))
}
$incompatibleSingapore = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration($resourceTag, $true, $resourceTag, $false,
    $singaporePreferences, $chineseResources, $incompatible, 'JP')
Assert-LocalPolicy ($incompatibleSingapore.Status -ceq 'Blocked') 'A Singapore preference with a different resource keeps the block.'

$tokens = $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'NativeGuard.ps1'), [ref]$tokens, [ref]$parseErrors)
Assert-LocalPolicy (-not $parseErrors.Count) 'NativeGuard.ps1 failed to parse.'
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in 'Read-GuardStateJson','Read-GuardNativeState','Assert-GuardStartupRegion'
}, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
function Assert-GuardNativeFolder {}
function Get-GuardNativeOwner { 'fixture-owner' }
function Get-GuardStartupRegion { [ClaudeGuardNative.WindowsStartupRegion]::Evaluate('en-US', $resourceRegion) }

$regionalFailure = try { Assert-GuardStartupRegion } catch { $_.Exception }
Assert-LocalPolicy ($regionalFailure.Data['RegionalStatus'] -ceq 'Blocked' -and
    $regionalFailure.Data['WindowsHomeLocation'] -ceq $resourceRegion) 'The launch check must carry the regional failure details.'

$directory = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('guard-local-policy-' + [guid]::NewGuid())))
$script:GuardState = Join-Path $directory.FullName 'firewall.json'
$policyPath = Join-Path $directory.FullName 'exit-policy.json'
try {
    $label = [string][char]0x4EE5 + [char]0x592A + [char]0x7F51
    $state = [pscustomobject]@{
        Version = 1
        OwnerSid = 'fixture-owner'
        VpnGuid = '019e0648-36ea-4cc5-8798-81934eb2be65'
        Rules = @('ClaudeGuardNative-Block-078fdcfdbecb4a8fb046212ccb9cd232-0')
        Adapters = @([pscustomobject]@{ Alias = $label })
    }
    [IO.File]::WriteAllText($script:GuardState, ($state | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
    Assert-LocalPolicy ((Read-GuardNativeState).Adapters[0].Alias -ceq $label) 'A localized adapter alias must round-trip in a BOM-free UTF-8 file.'
    [IO.File]::WriteAllBytes($script:GuardState, [byte[]]@(0x7B, 0xFF, 0x7D))
    $malformed = try { Read-GuardNativeState } catch { $_.Exception }
    Assert-LocalPolicy ($malformed.Message -like 'The native firewall state file could not be read as valid JSON*') 'Invalid UTF-8 must produce the redacted state error.'

    $missingPolicy = [ClaudeGuardNative.ExitPolicyStore]::ReadWithPresence($policyPath)
    Assert-LocalPolicy (-not $missingPolicy.Found -and -not $missingPolicy.Policy.Enabled) 'An absent exit policy must be classified as missing.'
    [IO.File]::WriteAllText($policyPath, '{"Version":1,"Enabled":false}')
    $disabledPolicy = [ClaudeGuardNative.ExitPolicyStore]::ReadWithPresence($policyPath)
    Assert-LocalPolicy ($disabledPolicy.Found -and -not $disabledPolicy.Policy.Enabled) 'A saved disabled policy must differ from a missing policy.'
    [IO.File]::WriteAllText($policyPath, '{"Version":1,"Enabled":true,"AllowedCountries":["JP"]}')
    $enabledPolicy = [ClaudeGuardNative.ExitPolicyStore]::ReadWithPresence($policyPath)
    Assert-LocalPolicy ($enabledPolicy.Found -and $enabledPolicy.Policy.Enabled -and $enabledPolicy.Policy.AllowedCountries[0] -ceq 'JP') 'An enabled policy must preserve its allowlist.'
    [IO.File]::WriteAllText($policyPath, '{invalid-json')
    $invalidPolicy = try { [ClaudeGuardNative.ExitPolicyStore]::ReadWithPresence($policyPath) } catch { $_.Exception }
    Assert-LocalPolicy ($invalidPolicy -is [Exception]) 'A malformed exit policy must fail explicitly.'
} finally {
    [IO.File]::Delete($script:GuardState)
    [IO.File]::Delete($policyPath)
    $directory.Delete()
}

'PASS: local Windows display and region, firewall UTF-8 state, and exit-policy presence.'
