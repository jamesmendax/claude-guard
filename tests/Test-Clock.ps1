#Requires -Version 5.1
param([Parameter(Mandatory=$true)][string]$ImageFile)
$ErrorActionPreference='Stop'
$assembly=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes([IO.Path]::GetFullPath($ImageFile)))
$type=$assembly.GetType('ClaudeGuardNative.SessionProtection',$true)
$hidden=[Reflection.BindingFlags]'NonPublic,Instance'
$timer=[Func[long]] { return [long]$script:instant }
function At([int]$ms) { $script:instant=[long](($ms+100000)*([Diagnostics.Stopwatch]::Frequency/1000.0)) }
function Stamp([int]$ms) { return [long](($ms+100000)*([Diagnostics.Stopwatch]::Frequency/1000.0)) }
function SetField([string]$key,$value) { $type.GetField($key,$hidden).SetValue($script:m,$value) }
function GetField([string]$key) { return $type.GetField($key,$hidden).GetValue($script:m) }
function Require([bool]$ok,[string]$why) { if(!$ok){throw $why} }
function New-Clock {
At 0
$script:m=$type.GetMethod('CreateObservation',[Reflection.BindingFlags]'NonPublic,Static').Invoke($null,$null)
Require ((GetField observationOnly) -and !(GetField job) -and !(GetField thread)) 'Isolation'
SetField now $timer
SetField live $true
SetField running $true
SetField address '192.0.2.8'
SetField index 41
SetField interfaceId 'fixture'
SetField lastLocal (Stamp -1000)
SetField lastRemote (Stamp -1000)
SetField lastFirewallFirst (Stamp -1000)
SetField lastFirewallSecond (Stamp -1000)
SetField firewallSegmentsArmed $true
SetField splitFirewall $true
}
# Keep the old 36 s cadence intact as a required negative control. Its
# second A proof would be 68 s after the prior proof's start. The second
# B would arrive after 69 s. Neither one can receive that much time.
function Run-Round([int]$t,[bool]$slow,[bool]$boundary) {
    At $t
    $m.EnsureHealthy()
    $a=$m.BeginFirewallLane(1)
    At ($t+1000)
    $m.FirewallLaneProfilesChecked(1,$a)
    $m.BeginFirewallFilters(1,$a)
    $b=$m.BeginFirewallLane(2)
    At ($t+2000)
    $m.FirewallLaneProfilesChecked(2,$b)
    $m.BeginFirewallFilters(2,$b)
    At ($t+6000)
    SetField lastRemote (Stamp ($t+5000))
    $m.ConfirmLocal((Stamp $t),'192.0.2.8',41,'fixture',$false)
    $m.FirewallClassRead(1,$a)
    $m.FirewallClassRead(2,$b)
    if ($boundary) {
        At 44999
        $m.EnsureHealthy()
        At 45000
        $refused=$false
        try { $m.EnsureHealthy() } catch { $refused=$true }
        Require ($refused -and $m.TripCauseName -ceq 'Firewall1Expired') 'Late progress crossed the hard stop'
        Require ((GetField lastFirewallFirst) -eq (Stamp 0) -and (GetField lastFirewallSecond) -eq (Stamp 1000)) 'Partial renewal'
        return
    }
    $step=if($slow){18000}else{13000}
    At ($t+$step)
    $m.ConfirmLocal((Stamp ($t+($step-6000))),'192.0.2.8',41,'fixture',$false)
    $m.FirewallClassRead(1,$a)
    $m.FirewallClassRead(2,$b)
    $step=if($slow){30000}else{20000}
    At ($t+$step)
    SetField lastRemote (Stamp ($t+$step-1000))
    $m.ConfirmLocal((Stamp ($t+$step-6000)),'192.0.2.8',41,'fixture',$false)
    $m.FirewallFiltersRead(1,$a)
    $m.FirewallFiltersRead(2,$b)
    At $(if($slow){$t+32000}else{$t+22000})
    $m.ConfirmFirewallLane(1,$a)
    At $(if($slow){$t+34000}else{$t+22400})
    $m.ConfirmFirewallLane(2,$b)
    Require ((GetField lastFirewallFirst) -eq $a -and (GetField lastFirewallSecond) -eq $b -and (GetField verifiedClasses) -eq 0) 'Carryover'
}
New-Clock
Run-Round 0 $true $false
Run-Round 36000 $true $true
# The positive workload reaches 44.5 s from the last A proof start.
# Keep 12 virtual hours with fresh local and remote evidence throughout.
New-Clock
for ($n=0; $n -lt 1920; $n++) { Run-Round ($n*22500) $false $false }
At 43200000
$m.EnsureHealthy()
Require (!$m.Failure -and (GetField localCount) -eq 5760 -and (GetField groupCount) -eq 3840) 'Repeat'
'PASS repeated virtualHours=12 local=5760 groupA=1920 groupB=1920 cutAt=45000 realSessions=0'
