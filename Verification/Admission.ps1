param([string]$AssemblyPath,[string]$Scratch,[string]$TestImage)
$ErrorActionPreference='Stop'
$a=[Reflection.Assembly]::LoadFrom($AssemblyPath)
$r=[IO.StreamReader]::new($a.GetManifestResourceStream('NativeGuard.ps1'))
try { $code=$r.ReadToEnd() } finally { $r.Dispose() }
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($code,[ref]$null,[ref]$errors)
if($errors.Count){throw $errors[0]}
$functions=$ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst]},$false)
. ([scriptblock]::Create(($functions.Extent.Text -join [Environment]::NewLine)))
# Run the compiled admission script with a private Windows job and a network-free test image.
# Only the fixture runs. All external policy, network, time zone and scan results are local doubles.
if([IO.Path]::GetDirectoryName($TestImage) -cne $Scratch -or $Scratch -notmatch '^D:\\' -or
    [IO.Path]::GetFileName($TestImage) -cne 'IdleFixture.exe') { throw 'Fixture path' }
$here=Get-Location
Set-Location -LiteralPath $Scratch
$script:GuardShutdownConfirmSeconds=3
$script:GuardInventoryRefreshSeconds=10
$script:hz=[Diagnostics.Stopwatch]::Frequency
$Mode='Launch'
$GuardPreparedFirewall=$true
$pin='891cc576-f42c-46e3-9317-68042eb3fc3a'
function Stamp { [Diagnostics.Stopwatch]::GetTimestamp() }
function Enter-GuardNativeMutex { [Threading.Mutex]::new($true) }
function Assert-GuardStartupRegion {}
function Get-GuardStartupRegion { @{Status='Allowed'} }
function Assert-GuardNoDailyPolicy {}
function Get-GuardExitPolicy { @{Enabled=$true;Key=if($script:job -and $case -eq 'Policy'){2}else{1}} }
function Read-GuardNativeState {
    $ids=if($case -eq 'Full'){1..4}else{1..40}
    if($script:job -and $case -eq 'Rules'){ $ids[1]=99 }
    [pscustomobject]@{OwnerSid='Fixture';VpnGuid=$pin;Rules=$ids}
}
function Get-GuardNativeContext {
    $script:scans++
    if($case -eq 'Replay' -and $script:scans -eq 2){
        $script:clock=[Diagnostics.Stopwatch]::StartNew()
        [Threading.Thread]::Sleep(4160)
    }
    $idx=if($script:scans -gt 2 -and $case -eq 'Binding'){3}else{2}
    [pscustomobject]@{Vpn=@{InterfaceGuid=$pin;ifIndex=$idx};Desktop=@{Path=$TestImage};
        Inventory=@{Programs=@($TestImage)};Serial=$script:scans}
}
function Get-GuardMonitorContract($state,$context){if($context.Serial -gt 2 -and $case -eq 'Contract'){'changed'}else{'same'}}
function Get-GuardAdapterIpv4 { if($script:job -and $case -eq 'Address'){'changed'}else{'local'} }
function Get-GuardFirewallSeed { 'seed' }
function Get-GuardStartupTimeZone { @{TimeZoneStatus='Matched';ExitTimeZone='Fixture'} }
function New-GuardZoneHold {}
function Start-GuardSessionZone { throw 'No machine changes permitted' }
function Restore-GuardSessionZone { throw 'No machine changes permitted' }
function New-GuardNetworkWatcher {}
function Get-GuardNativeStatus { @{Ready=$true;Ok=$true} }
function New-Proof {
    [pscustomobject]@{Ip='fixture';Ok=$true;PolicyAllowed=$true;Country='SG';AttemptStartedTicks=(Stamp);Attempts=1}
}
function Confirm-GuardSessionExit { $script:proof=New-Proof; $script:proof }
function Start-GuardAdmissionExitRefresh {
    $t=Stamp
    $next=New-Proof
    if($script:job) {
        $script:renewed++
        switch($case) {
            'Exit' { $next.Ip='different' }
            'Denied' { $next.PolicyAllowed=$false; $next | Add-Member NoteProperty FailureStage 'Policy' }
            'Old' { $next.AttemptStartedTicks=$t-1 }
            'Late' { $next.AttemptStartedTicks=$t }
        }
    }
    $script:proof=$next
    [pscustomobject]@{StartedAt=$t;Task=[Threading.Tasks.Task]::FromResult([object]$next);Cancel=[Threading.CancellationTokenSource]::new()}
}
function Start-GuardCoverageRead($s,$c,$stop,$group){
    $script:readCount++
    [pscustomobject]@{Outcome='Verified';VerifiedStart=(Stamp);Group=$group;Consumed=$false;Id=$script:readCount}
}
function Assert-GuardLiveCoverage($s,$c,$stop,$pending) {
    if(!$pending) { return }
    if($pending.Consumed) {throw 'Duplicate read'}
    $pending.Consumed=$true
    if($case -eq 'Replay' -and $script:scans -eq 2 -and !$script:job){[Threading.Thread]::Sleep(54)}
    if($script:job) {
        $script:groups+=@($pending.Group)
        if($case -eq 'Reject' -and $pending.Group -eq 1){$pending.Outcome='Rejected'}
        if($case -eq 'Missing' -and $pending.Group -eq 2){$pending.VerifiedStart=0L}
        if($case -eq 'Changed' -and $pending.Group -eq 2){$pending.Outcome='Changed'}
        if($case -eq 'BadTime' -and $pending.Group -eq 1){$pending.VerifiedStart=(Stamp)-14*$script:hz}
    }
}
function Get-GuardStartedProcessIdentity($p,$expected) {
    if($expected -ine $TestImage -or $p.Id -ne $script:job.Root.Id) { throw 'Unexpected fixture image' }
    $script:pinned=[pscustomobject]@{Id=$p.Id;Created=$p.StartTime.ToFileTimeUtc();SessionId=$p.SessionId;Path=$expected}
    if($case -eq 'Replay') {
        $wait=[math]::Max(0L,7052L-$script:clock.ElapsedMilliseconds)
        [Threading.Thread]::Sleep([int]$wait)
        $script:observed=$script:clock.ElapsedMilliseconds
    } elseif($case -ne 'Fast') { $script:proof.AttemptStartedTicks=(Stamp)-7*$script:hz }
    $script:pinned
}
function Get-GuardNativeClientProcesses($Inventory,[switch]$DetectNewWorkers) {
    if(!$script:job) {
        if($case -eq 'Replay' -and $script:scans -eq 2){ [Threading.Thread]::Sleep(1247) }
        return
    }
    if($script:job.Root.HasExited){return}
    if(!$DetectNewWorkers){throw 'Incomplete discovery'}
    if($case -eq 'MissingRoot'){return}
    if($case -eq 'Late'){[Threading.Thread]::Sleep(6600)}
    $script:pinned
    if($case -eq 'Extra'){[pscustomobject]@{Id=100;Created=100L}}
}
function Test-GuardSessionProcessRunning { $true }
function Assert-GuardSessionProcessesGone {}
function Update-GuardSessionScope($scope,$rows) { @{Running=$rows;AddedRoot=$false} }
function Publish-GuardMonitoring { $script:published++ }
function Wait-GuardMonitorTick {
    if(!$script:job.Root.WaitForExit(3000) -or $script:job.Root.ExitCode -ne 57){throw 'Test image was not resumed correctly'}
    $false
}
function Run-Case($case,[string]$errorStage) {
    $script:job=$script:pinned=$script:proof=$null
    $script:groups=@()
    $script:scans=$script:readCount=$script:renewed=$script:published=$script:live=$script:armed=$script:observers=0
    $script:rootClosed=$false
    $ParallelOwner=[pscustomobject]@{PeerSharesPolicy=$true;HasPeer=$false}
    $ParallelOwner|Add-Member ScriptMethod PolicyMatches {$true}
    $ParallelOwner|Add-Member ScriptMethod JoinPolicyLease {}
    $ParallelOwner|Add-Member ScriptMethod LeavePolicyLease {}
    $ParallelOwner|Add-Member ScriptMethod SetJob {param($j) $script:job=$j}
    $ParallelOwner|Add-Member ScriptMethod Mine {param($id,$born) $id -eq $script:pinned.Id -and $script:job.ContainsObserved($id,$born)}
    $ParallelOwner|Add-Member ScriptMethod ClearJob { $script:rootClosed=$script:job.Root.HasExited }
    $Protection=[pscustomobject]@{LastVerified=$null;Sequence=1}
    $Protection|Add-Member ScriptMethod ArmFirewallSegments {
        param($one,$two)
        if($script:armed++ -or $one -le 0 -or $two -lt $one -or (Stamp)-$one -gt 13*$script:hz){throw 'Bad arm'}
    }
    $Protection|Add-Member ScriptMethod Start {
        param($j,$policy,$ip,$adapter,$guid,$p,$local)
        if($script:armed -ne 1 -or $j.Root.HasExited -or (Stamp)-$local -gt 6.5*$script:hz){throw 'Invalid start'}
        $this.LastVerified=$p
    }
    $Protection|Add-Member ScriptMethod EnsureHealthy {}
    $Protection|Add-Member ScriptMethod MarkLive { $script:live++ }
    $Protection|Add-Member ScriptMethod MarkEnded {}
    $Protection|Add-Member ScriptMethod ConfirmLocal {}
    $Protection|Add-Member ScriptMethod Dispose {}
    $Protection|Add-Member ScriptMethod ReportShutdown {}
    $FirewallMonitor=[pscustomobject]@{}
    $FirewallMonitor|Add-Member ScriptMethod Start {
        param($seed,$contract,$split,$queued,$when)
        if($script:live -ne 1 -or $contract -cne 'same' -or ($split -and (!$queued -or $queued.Consumed -or $queued.Group -ne 1 -or $when -le 0))){throw 'Invalid handoff'}
        $script:observers++
    }
    $fail=$null
    try { $answer=Invoke-GuardNativeDesktop }
    catch { $fail=$_.Exception; $line=$_.ScriptStackTrace }
    if($errorStage) {
        # Unknown process identity can never certify shutdown of all observed processes.
        $required=if($errorStage -eq 'RenewOwnership'){'Unconfirmed'}else{'Confirmed'}
        if(!$fail -or $fail.Data['StartupStage'] -cne $errorStage -or $script:live -or $script:published -or !$script:rootClosed -or
           $script:renewed -gt 1 -or $fail.Data['ShutdownStatus'] -ne $required) {
            throw "$case expected $errorStage, got $($fail.Data['StartupStage']) $($fail.Data['ShutdownStatus']) $($fail.Message) $line"
        }
    } else {
        if($fail){throw "$case failed at $($fail.Data['StartupStage']) $($fail.Message) $line"}
        if(!$answer.Ready -or $script:observers -ne 1 -or $script:live -ne 1 -or $script:published -ne 1 -or !$script:rootClosed){throw "Incomplete lifecycle $case"}
        $want=if($case -eq 'Fast'){''}elseif($case -eq 'Full'){'0'}else{'1,2'}
        if(($script:groups -join ',') -cne $want -or $script:renewed -ne [int]($case -ne 'Fast')){throw "Incorrect renewal $case"}
    }
    "PASS $case"
}
try {
    Run-Case Fast
    Run-Case Full
    Run-Case Slow
    Run-Case Rules RenewPolicy
    Run-Case Policy RenewPolicy
    Run-Case Reject RenewFirewall1
    Run-Case Binding RenewLocal
    Run-Case Address RenewLocal
    Run-Case Contract RenewLocal
    Run-Case Missing RenewFirewall2
    Run-Case Changed RenewFirewall2
    Run-Case MissingRoot RenewOwnership
    Run-Case Extra RenewOwnership
    Run-Case Exit RenewExit
    Run-Case Denied RenewExit
    Run-Case Old RenewExit
    Run-Case BadTime FirewallAge
    Run-Case Replay
    "Original admission duration ms $script:observed"
    Run-Case Late RenewExit
} finally {Set-Location -LiteralPath $here.Path}
