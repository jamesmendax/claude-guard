# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
$ErrorActionPreference='Stop'
if (-not ('ClaudeGuardNative.GuardMutex' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'GuardMutex.cs') }
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'NativeGuard.ps1'),[ref]$null,[ref]$null)
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)){
    $body = $f.Extent.Text.Replace('[ClaudeGuardNative.CliProcessJob]::new()', '[GuardRoutingFixture.CliProcessJob]::new()')
    . ([scriptblock]::Create($body))
}
$script:GuardFirewallMutexName='Local\ReviewGate-'+[guid]::NewGuid();$script:GuardShutdownConfirmSeconds=1
$Coverage=[pscustomobject]@{Vpn=[pscustomobject]@{Name='lab'};Desktop=[pscustomobject]@{Path='fixture.exe'};Inventory=[pscustomobject]@{Programs=@('fixture.exe');Packages=@()};Adapters=@()}
$State=[pscustomobject]@{OwnerSid='lab';VpnGuid=[guid]::NewGuid();Rules=@('mock')}
$Policy=[pscustomobject]@{Enabled=$true;MonitorIntervalSeconds=99}
function Assert-GuardNoDailyPolicy{}; function Read-GuardNativeState{$State};function Get-GuardNativeContext{$Coverage}
function Assert-GuardNativeCoverage{}; function Assert-GuardProfiles{};function Get-GuardExitPolicy{$Policy}
function Get-GuardStartupRegion { [pscustomobject]@{ Status = 'Allowed' } }
function Get-GuardAdapterIpv4{'192.0.2.2'};function Confirm-GuardSessionExit{[pscustomobject]@{PolicyAllowed=$true}}
function Get-GuardStartupTimeZone{[pscustomobject]@{TimeZoneStatus='Matched';ExitTimeZone='Fixture'}}
function Get-GuardNativeFingerprint{'test'};function Get-GuardSessionZone{'Fixture'}
function New-GuardNetworkWatcher{return $null};function Test-GuardSessionProcessRunning{return $true}
function New-GuardZoneHold {return $null};function Start-GuardSessionZone{$script:starts++};function Restore-GuardSessionZone{$script:restores++}
function Stop-GuardRunningProcesses{throw 'FOREIGN TREE TOUCHED'}
function Wait-GuardMonitorTick{$script:tick++;return $false}
function Get-GuardNativeClientProcesses{
    [pscustomobject]@{Id=41; Created=411L;Path='fixture.exe'}
    if($script:didStart){[pscustomobject]@{Id=52; Created=522L;Path='fixture.exe'}}
}
function Start-GuardNativeCli{
    $script:didStart=$true; $j=[pscustomobject]@{Root=[pscustomobject]@{Id=52;HasExited=$false}}
    $j|Add-Member ScriptMethod GetActiveProcessCount {return 2}
    $j|Add-Member ScriptMethod StopAndConfirm {$script:stopCalls++;if($script:noEvidence){throw 'No confirmation available.'}}
    $j|Add-Member ScriptMethod Dispose {}
    $j
}
function Run([string]$case){
    $script:tick=0;$script:starts=0;$script:restores=0;$script:didStart=$false;$script:stopCalls=0;$script:noEvidence=$case -eq 'uncertain'
    $ParallelOwner=[pscustomobject]@{HasPeer=$true;PeerSharesPolicy=$true;Case=$case}
    $ParallelOwner|Add-Member ScriptMethod Mine {param($process,$born); $process -eq 52 -and $born -eq 522}
    $ParallelOwner|Add-Member ScriptMethod PeerOwns {param($process,$born);$this.Case -ne 'unknown' -and $process -eq 41 -and $born -eq 411}
    $ParallelOwner|Add-Member ScriptMethod PolicyMatches {param($fingerprint);$fingerprint.Length -eq 64 -and $this.Case -ne 'policy'}
    $ParallelOwner|Add-Member ScriptMethod JoinPolicyLease {param($fingerprint)}
    $ParallelOwner|Add-Member ScriptMethod LeavePolicyLease {}
    $ParallelOwner|Add-Member ScriptMethod ClearJob {}
    $cancel=[Func[bool]]{return $script:tick -gt 0}
    try{
        $out=Invoke-GuardNativeDesktop -Cli -Arguments @('--offline-fixture') -StudioStopRequested $cancel
        if($case -ne 'cancel' -or $out.ShutdownStatus -ne 'Confirmed' -or $out.ExitCode -ne 130 -or !$script:didStart -or $script:stopCalls -ne 1){throw 'Incorrect successful cancellation'}
    }catch{
        $d=$_.Exception.Data
        if($case -eq 'unknown'){if($d.GuardReason -ne 'ownership' -or $script:didStart -or $d.ShutdownStatus -ne 'NotAttempted'){throw}}
        elseif($case -eq 'policy'){if($d.GuardReason -ne 'policy' -or $script:didStart -or $d.ShutdownStatus -ne 'NotAttempted'){throw}}
        elseif($case -eq 'uncertain'){if($d.ShutdownStatus -ne 'Unconfirmed' -or $script:stopCalls -ne 1){throw}}
        else{throw}
    }
    if($script:starts -or $script:restores){throw 'Joining or leaving a still-active Desktop changed the machine timezone'}
    "PASS parallel production PS routing: $case"
}
foreach($s in 'cancel','unknown','policy','uncertain'){Run $s}

foreach($gone in $true,$false){
    $script:checked=0;$script:gone=$gone
    function Test-GuardSessionProcessRunning{$script:checked++;return !($script:checked -gt 1 -and $script:gone)}
    $ParallelOwner=[pscustomobject]@{HasPeer=$true}
    $ParallelOwner|Add-Member ScriptMethod Mine {return $false}
    $ParallelOwner|Add-Member ScriptMethod PeerOwns {throw 'peer completed or pipe broke'}
    $r=[pscustomobject]@{Id=13;Created=42000L}
    $err=$null
    try{$obs=@(Get-GuardOwnedObservation @($r))}catch{$err=$_.Exception}
    if($gone){if($err -or $obs.Count -or $script:checked -ne 2){throw 'stale observed identity caused false trip'}}
    elseif(!$err -or $err.Data.GuardReason -ne 'ownership'){throw 'live uncertain identity was ignored'}
    "PASS peer RPC race: same identity gone=$gone"
}

# Drive the Desktop monitor with a simulated Windows job. No application is started.
& {
    Add-Type -TypeDefinition @'
namespace GuardRoutingFixture {
    public sealed class CliProcessJob : System.IDisposable {
        public static int Stops;
        public CliProcessJob Root { get { return this; } }
        public int Id { get { return 52; } }
        public bool HasExited { get { return false; } }
        public bool CreatedRoot { get; private set; }
        public void StartSuspended(string image, string args, string path, bool interactive) { CreatedRoot = true; }
        public bool ContainsObserved(int id, long birth) { return id == 52 && birth == 522; }
        public void Resume() {}
        public int GetActiveProcessCount() { return 2; }
        public void StopAndConfirm(int timeout) { Stops++; }
        public void Dispose() {}
    }
}
'@
    $root = [pscustomobject]@{Id=52; Created=522L; Path='desktop.exe'; ParentId=1; SessionId=1}
    $child = [pscustomobject]@{Id=53; Created=533L; Path='cli.exe'; ParentId=52; SessionId=1}
    $inventory = [pscustomobject]@{Programs=@($root.Path,$child.Path); Packages=@(); DesktopProcessPaths=@($root.Path); CliProcessPaths=@($child.Path); DesktopCodePaths=@()}
    $Coverage = [pscustomobject]@{Vpn=$Coverage.Vpn; Desktop=[pscustomobject]@{Path=$root.Path}; Inventory=$inventory; Adapters=@()}
    $ParallelOwner = [pscustomobject]@{HasPeer=$true; PeerSharesPolicy=$true; Job=$null}
    $ParallelOwner | Add-Member ScriptMethod SetJob {param($job) $this.Job = $job}
    $ParallelOwner | Add-Member ScriptMethod ClearJob {$this.Job = $null}
    $ParallelOwner | Add-Member ScriptMethod Mine {param($id,$birth) ($id -eq 52 -and $birth -eq 522) -or ($id -eq 53 -and $birth -eq 533)}
    $ParallelOwner | Add-Member ScriptMethod PeerOwns {return $false}
    $ParallelOwner | Add-Member ScriptMethod PolicyMatches {return $true}
    $ParallelOwner | Add-Member ScriptMethod JoinPolicyLease {}
    $ParallelOwner | Add-Member ScriptMethod LeavePolicyLease {}
    function Get-GuardNativeClientProcesses {if ($ParallelOwner.Job) {$root; $child}}
    function Get-GuardStartedProcessIdentity {$root}
    function Test-GuardSessionProcessRunning {return $true}
    function Confirm-GuardSessionRoot {return $true}
    function Wait-GuardMonitorTick {throw 'Fixture monitor trip.'}
    if (-not (Test-GuardStandaloneCliPresent @($child) $inventory)) {throw 'Legacy external CLI was missed.'}
    $failure = $null
    try {$null = Invoke-GuardNativeDesktop} catch {$failure = $_.Exception}
    if (-not $failure -or $failure.Message -notlike '*Fixture monitor trip.*' -or
        $failure.Data['ShutdownStatus'] -cne 'Confirmed' -or [GuardRoutingFixture.CliProcessJob]::Stops -ne 1) {
        throw "Owned CLI child changed the Desktop job shutdown result: $failure"
    }
    'PASS confirmed Desktop job shutdown includes its CLI child'
}
