#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'NativeGuard.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($name in 'Assert-GuardNativeCoverage','Assert-GuardStudioRunActive') {
    $definition = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
Add-Type -TypeDefinition @'
namespace ClaudeGuardNative {
    public static class PreparedFirewallReader {
        public static int Calls;
        public static bool Ready;
        public static bool TryCoverage(string[] names, string[] aliases, string[] programs, string[] packages, string[] remotes, bool[] enforced, System.Func<bool> monitorStop) {
            Calls++;
            if (names.Length != 2 || aliases.Length != 2 || programs.Length != 2 || packages.Length != 2 || remotes.Length != 2 || enforced.Length != 2 ||
                programs[0] != "first.exe" || !string.IsNullOrEmpty(programs[1]) || !string.IsNullOrEmpty(packages[0]) || packages[1] != "second" ||
                aliases[0] != "LAN" || aliases[1] != "Any" || !string.IsNullOrEmpty(remotes[0]) || remotes[1] != "::/0" || enforced[0] || !enforced[1])
                throw new System.ArgumentException("Expected firewall scopes were lost during transport.");
            return Ready;
        }
    }
}
'@
$GuardPreparedFirewall = $true
$script:profiles = 0
$script:coverage = 0
$script:deny = $false
function Get-NetFirewallRule { throw 'Unexpected query in test' }
function Assert-GuardProfiles { $script:profiles++ }
function Assert-GuardCoverage($specs,$names,[switch]$IncludeEvidence,[Func[bool]]$MonitorStopRequested) {
    $script:coverage++
    if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
    if ($script:deny) { throw 'Missing effective rule' }
    if ($IncludeEvidence) { return 'fresh evidence' }
}
function Test-GuardFirewallReadDenied($Failure) { return $false }
$adapter = [pscustomobject]@{InterfaceGuid='abc'; Name='LAN'; Ipv4Present=$true}
$state = @{ Rules=@('rule-one','rule-two'); Adapters=@(@{Guid='abc';Alias='LAN'}) }
$context = @{ Adapters=@($adapter); Rules=@(
    [pscustomobject]@{Alias='LAN';Program='first.exe';Package=$null;RemoteAddress=$null;RequireEnforced=$false}
    [pscustomobject]@{Alias='Any';Program=$null;Package='second';RemoteAddress='::/0';RequireEnforced=$true}
) }
[ClaudeGuardNative.PreparedFirewallReader]::Ready = $true
Assert-GuardNativeCoverage $state $context
if ($script:coverage -or [ClaudeGuardNative.PreparedFirewallReader]::Calls -ne 1) { throw 'Prepared request did not cover both expected scopes' }
$adapter.Name = 'Changed'
try { Assert-GuardNativeCoverage $state $context; throw 'Accepted changed adapter' }
catch { if ($_.Exception.Message -notmatch '^A network interface changed') { throw } }
if ([ClaudeGuardNative.PreparedFirewallReader]::Calls -ne 1) { throw 'Worker consulted before adapter check' }
$adapter.Name = 'LAN'
$evidence = Assert-GuardNativeCoverage $state $context -Direct -IncludeEvidence
if ($evidence -ne 'fresh evidence' -or [ClaudeGuardNative.PreparedFirewallReader]::Calls -ne 1) { throw 'Evidence must be computed directly' }
[ClaudeGuardNative.PreparedFirewallReader]::Ready = $false
Assert-GuardNativeCoverage $state $context
$script:deny = $true
try { Assert-GuardNativeCoverage $state $context; throw 'Accepted missing rule after helper loss' }
catch { if ($_.Exception.Message -ne 'Missing effective rule') { throw } }
if ($script:profiles -ne 3 -or $script:coverage -ne 3) { throw 'Local fallback did not perform both live checks' }
foreach ($workerReply in $false,$true) {
    [ClaudeGuardNative.PreparedFirewallReader]::Ready = $workerReply
    try { Assert-GuardNativeCoverage $state $context -MonitorStopRequested { $true }; throw 'A Studio stop was missed' }
    catch { if (-not $_.Exception.Data['StudioStopRequested']) { throw } }
}
if ($script:coverage -ne 3) { throw 'A confirmed Studio stop retried the local firewall check instead of closing the job' }
[ClaudeGuardNative.PreparedFirewallReader]::Ready = $false
$script:stopPolls = 0
try {
    Assert-GuardNativeCoverage $state $context -MonitorStopRequested { $script:stopPolls++; $script:stopPolls -ge 2 }
    throw 'The local check did not receive the monitor stop callback'
} catch { if (-not $_.Exception.Data['StudioStopRequested']) { throw } }
if ($script:coverage -ne 4 -or $script:stopPolls -ne 2) { throw 'The stop did not occur during local fallback verification' }
'PASS: Prepared admission enforces adapter identity, transports every scope, and falls back to fresh local checks.'
