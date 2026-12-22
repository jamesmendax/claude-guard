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
# The fake clock advances 36 s each cycle. Independently inject fresh
# remote observations and use the real local and firewall confirmation paths.
for ($n=0; $n -lt 400; $n++) {
    $t=$n*36000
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
    At ($t+18000)
    $m.ConfirmLocal((Stamp ($t+12000)),'192.0.2.8',41,'fixture',$false)
    $m.FirewallClassRead(1,$a)
    $m.FirewallClassRead(2,$b)
    At ($t+30000)
    SetField lastRemote (Stamp ($t+29000))
    $m.ConfirmLocal((Stamp ($t+24000)),'192.0.2.8',41,'fixture',$false)
    $m.FirewallFiltersRead(1,$a)
    $m.FirewallFiltersRead(2,$b)
    At ($t+32000)
    $m.ConfirmFirewallLane(1,$a)
    At ($t+34000)
    $m.ConfirmFirewallLane(2,$b)
    Require ((GetField lastFirewallFirst) -eq $a -and (GetField lastFirewallSecond) -eq $b -and (GetField verifiedClasses) -eq 0) 'Carryover'
}
At 14400000
$m.EnsureHealthy()
Require (!$m.Failure -and (GetField localCount) -eq 1200 -and (GetField groupCount) -eq 800) 'Repeat'
'PASS repeated virtualHours=4 local=1200 groupA=400 groupB=400 realSessions=0'
