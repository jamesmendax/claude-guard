#Requires -Version 5.1
param([Parameter(Mandatory=$true)][string]$ImageFile)
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$image = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes([IO.Path]::GetFullPath($ImageFile)))
$monitorType = $image.GetType('ClaudeGuardNative.SessionProtection', $true)
$readerType = $image.GetType('ClaudeGuardNative.SessionFirewall', $true)
$instance = [Reflection.BindingFlags]'Instance,NonPublic'
$factory = $monitorType.GetMethod('CreateObservation', [Reflection.BindingFlags]'NonPublic,Static')
$clock = [Func[long]]{ return $script:instant }
$current = $image.GetName().Version.ToString() -ceq '2.1.24.0'
if (!$current) { throw 'Build 2.1.24 is required.' }
function Check([bool]$ok, [string]$message) {
    if (!$ok) { throw "PeerHandoff: $message" }
}
function Stamp([int]$ms) { return [long]((100000L + $ms) * [Diagnostics.Stopwatch]::Frequency / 1000.0) }
function Time([int]$ms) { $script:instant = Stamp $ms }
function SetField($obj, [string]$name, $value) {
    $obj.GetType().GetField($name, $instance).SetValue($obj, $value)
}
function ReadField($obj, [string]$name) { $obj.GetType().GetField($name, $instance).GetValue($obj) }
function Controls([int]$ms) {
    Time $ms
    SetField $m lastLocal $instant
    SetField $m lastRemote $instant
}
function Proofs([int]$ms) {
    Check ((ReadField $m lastFirewallFirst) -eq (Stamp $ms)) 'unexpected first proof'
    Check ((ReadField $m lastFirewallSecond) -eq (Stamp $ms)) 'unexpected second proof'
}
function Refuses([scriptblock]$operation, [string]$message) {
    $cause = $null
    try { $null = & $operation } catch { $cause = $_.Exception.GetBaseException() }
    Check ($cause -is [InvalidOperationException]) $message
}
function Trip([string]$cause) {
    Refuses { $m.EnsureHealthy() } 'expected protection failure'
    Check ($m.TripCauseName -ceq $cause) ("unexpected cutoff: " + $m.TripCauseName)
}

# Read and parse the shipped watcher. Invoke only the side-effect-free planning
# statement from its actual AST; never invoke a resource or a monitor loop.
$stream = $image.GetManifestResourceStream('NativeGuard.ps1')
$inputReader = [IO.StreamReader]::new($stream)
try { $scriptText = $inputReader.ReadToEnd() } finally { $inputReader.Dispose() }
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($scriptText, [ref]$tokens, [ref]$errors)
Check (!$errors.Count) 'packaged watcher did not parse'
$watcher = $ast.Find({ param($n)
    $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-GuardFirewallMonitor'
}, $true)
Check ($null -ne $watcher) 'packaged watcher missing'
$plan = @($watcher.FindAll({ param($n)
    $n -is [Management.Automation.Language.AssignmentStatementAst] -and
        $n.Extent.Text -cmatch '^\$segment\s*=\s*\$Protection\.PlanLocalFirewallRead\(\$segment\)$'
}, $true))
Check ($plan.Count -eq 1) 'unexpected serial planning statement'
$planBlock = [scriptblock]::Create($plan[0].Extent.Text)

$map = @{ Contract = 'contract'; KeysById = @{}; Required = @{} }
for ($i = 0; $i -lt 32; $i++) {
    $map.KeysById["id$i"] = "key$i"
    $map.Required["key$i"] = $true
}
function NewRound {
    $script:m = $factory.Invoke($null, $null)
    Check ((ReadField $m observationOnly) -and !(ReadField $m thread) -and !(ReadField $m job)) 'observation isolation'
    SetField $m now $clock
    SetField $m running $true
    SetField $m live $true
    SetField $m firewallSegmentsArmed $true
    Controls 0
    SetField $m lastFirewallFirst (Stamp -19000)
    SetField $m lastFirewallSecond (Stamp -9600)
    $m.BeginFirewallRead(0)
    Controls 17421
    $m.ConfirmFirewallFull((Stamp 0))
    Proofs 0
    Controls 17451
    if ($current) {
        # No constructor, Start, PreparePeer, AwaitPeerMap or worker body is
        # used here. Both thread slots hold the already running fixture thread.
        $script:r = [Runtime.Serialization.FormatterServices]::GetUninitializedObject($readerType)
        SetField $r lifecycle ([object]::new())
        SetField $r owner $m
        SetField $r activeSeed 'seed'
        SetField $r activeContract 'contract'
        SetField $r thread ([Threading.Thread]::CurrentThread)
        SetField $r peer ([Threading.Thread]::CurrentThread)
    }
}
function Cold {
    Check (!$r.TryStartPeer('seed', 'contract', $map)) 'cold peer promoted'
    Check (!$m.FirewallLanesActive -and $null -eq (ReadField $r assignedMap)) 'cold handoff changed ownership'
    Proofs 0
}
function NoAssignment {
    Check (!$m.FirewallLanesActive -and $null -eq (ReadField $r assignedMap)) 'invalid handoff changed ownership'
}

NewRound
if (!$current) {
    # The old handoff enabled lanes before starting the peer thread. Exercise
    # that exact protection transition without constructing a live worker.
    $m.EnableFirewallLanes()
    Controls 18743
    $first = $m.BeginFirewallLane(1)
    $m.FirewallLaneProfilesChecked(1, $first)
    $m.BeginFirewallFilters(1, $first)
    Controls 22000
    $m.FirewallClassRead(1, $first)
    Controls 30018
    Trip 'Firewall2Expired'
} else {
    Cold
    Controls 18743
    $Protection = $m
    $segment = 1
    . $planBlock
    Check ($segment -eq 0) 'packaged serial plan left the older group idle'
    $m.BeginFirewallRead($segment)
    Controls 30018
    $m.EnsureHealthy()
    Proofs 0
    # Completion after the observed cutoff is synthetic.
    $m.ConfirmFirewallFull((Stamp 18743))
    Proofs 18743
    Check (!$r.TryStartPeer('seed', 'contract', $map)) 'completion promoted a cold peer'
    SetField $r peerReady $true
    Check ($r.TryStartPeer('seed', 'contract', $map)) 'ready peer was not assigned'
    Check ($m.FirewallLanesActive -and $null -ne (ReadField $r assignedMap)) 'missing split or assignment'
    Proofs 18743

    NewRound
    Cold
    Controls 30018
    Trip 'Firewall1Expired'

    NewRound
    Cold
    Controls 18743
    $m.BeginFirewallRead(0)
    Controls 45000
    Trip 'Firewall1Expired'
    Refuses { $m.ConfirmFirewallFull((Stamp 18743)) } 'expired serial proof accepted'
    Proofs 0

    NewRound
    Controls 25000
    SetField $r peerReady $true
    Check (!$r.TryStartPeer('seed', 'contract', $map)) 'insufficient dispatch time accepted'
    NoAssignment
    Proofs 0

    NewRound
    SetField $r peerReady $true
    $bad = $map.Clone()
    $bad.Required = @{ absent = $true }
    Refuses { $r.TryStartPeer('seed', 'contract', $bad) } 'missing map membership accepted'
    NoAssignment
    Proofs 0

    NewRound
    SetField $r peerReady $true
    SetField $r stopping $true
    Refuses { $r.TryStartPeer('seed', 'contract', $map) } 'stopped reader published a handoff'
    NoAssignment
    Proofs 0

    NewRound
    Cold
    $m.RejectFirewall($true)
    Trip 'FirewallCoverage'
    SetField $r peerReady $true
    $promoted = $false
    try { $promoted = $r.TryStartPeer('seed', 'contract', $map) }
    catch { Check ($_.Exception.GetBaseException() -is [InvalidOperationException]) 'unexpected rejection' }
    Check (!$promoted -and $m.FirewallScopeMissing) 'rejected coverage was revived'
    NoAssignment
    Proofs 0
}
"PASS 2.1.24 peer handoff replay"
