#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'FirewallPolicy.ps1')

$generation = 'ClaudeGuardNative-Block-' + ('a' * 32)
$names = [string[]]@("$generation-0","$generation-1")
$ruleMode = 'valid'
$queries = [Collections.Generic.List[string]]::new()
function Get-NetFirewallRule {
    param($Name,$PolicyStore)
    if ($PolicyStore -cne 'ActiveStore') { throw 'Unexpected policy store.' }
    $isPattern = ([string]$Name[0]).EndsWith('-*')
    $queries.Add(($Name -join '|'))
    if ($isPattern -and $ruleMode -eq 'denied') { throw 'Wildcard not supported.' }
    foreach ($n in $names) {
        if ($isPattern -and $ruleMode -eq 'missing' -and $n -eq $names[1]) { continue }
        [pscustomobject]@{Name=$n}
    }
    if ($isPattern) {
        [pscustomobject]@{Name="$generation-99"}
        if ($ruleMode -eq 'duplicate') { [pscustomobject]@{Name=$names[0]} }
    }
}
foreach ($ruleMode in 'valid','denied','missing') {
    $queries.Clear()
    $result = @(Get-GuardRecordedActiveRules $names)
    if (($result.Name -join '|') -cne ($names -join '|') -or $queries[0] -cne "$generation-*" -or
        $queries.Count -ne $(if ($ruleMode -eq 'valid') {1} else {2})) { throw "Incorrect exact membership for $ruleMode." }
}
$ruleMode = 'duplicate'
$rejected = $false
try { $null = @(Get-GuardRecordedActiveRules $names) } catch { $rejected = $_.Exception.Message -like '*ambiguous*' }
if (!$rejected) { throw 'Duplicate effective rule was accepted.' }
$queries.Clear()
$null = @(Get-GuardRecordedActiveRules @('Earlier-Rule-Identity'))
if ($queries.Count -ne 1 -or $queries[0] -cne 'Earlier-Rule-Identity') { throw 'Earlier rule names lost their exact query path.' }
'PASS recorded ActiveStore rule lookup: exact saved membership, unexpected extra rule, duplicate and fallback.'
