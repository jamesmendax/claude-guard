# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
# Exercises firewall proof timing with a synthetic clock and no Windows provider.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConsoleExe,
    [switch]$WorkspaceSource,
    [ValidateSet('recover','recover-window','recover-extended','expired','proactive','pressure','rejected','prepared','untimed','replay','missing','topology','direct-recovery','direct-expired','direct-topology','direct-missing','mapped-slow','mapped-mid','mapped-expired','mapped-ordinary')]
    [string[]]$Scenario = @('recover','recover-window','recover-extended','expired','proactive','pressure','rejected','prepared','untimed','replay','missing','topology','direct-recovery','direct-expired','direct-topology','direct-missing','mapped-slow','mapped-mid','mapped-expired','mapped-ordinary')
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1.' }
$env:TEMP = $env:TMP = $env:TMPDIR = $env:DOTNET_CLI_HOME = (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName
$env:PSModuleAnalysisCachePath='NUL'
$env:GIT_OPTIONAL_LOCKS='0'
foreach ($target in $env:TEMP,$ConsoleExe,$PSScriptRoot) {
    $item = Get-Item -LiteralPath $target -Force
    while ($item) {
        if ($item.FullName -notmatch '^[A-Za-z]:\\' -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The fixture requires direct local paths.'
        }
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
}

$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $ConsoleExe).Path)
$guardScript = if ($WorkspaceSource) {
    [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'NativeGuard.ps1'))
} else {
    $reader = [IO.StreamReader]::new($assembly.GetManifestResourceStream('NativeGuard.ps1'))
    try { $reader.ReadToEnd() } finally { $reader.Dispose() }
}
$errors = $null
$tree = [Management.Automation.Language.Parser]::ParseInput($guardScript,[ref]$null,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
$names = @(
    'Assert-GuardNativeCoverage','Assert-GuardLiveCoverage','Assert-GuardStudioRunActive',
    'Get-GuardFirewallSeed','Get-GuardMonitorContract','Get-GuardFirewallTopologyDigest',
    'Invoke-GuardFirewallMonitor','Test-GuardFirewallReadDenied'
)
$functions = @($tree.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names
},$false))
if ($functions.Count -ne $names.Count) { throw 'The fixture could not locate the firewall monitor.' }
foreach ($function in $functions) {
    # Keep the production control flow and replace its time and delay primitives.
    $definition = $function.Extent.Text.Replace(
        '[Diagnostics.Stopwatch]::GetTimestamp()', '[OfflineFirewallTail.Clock]::Read()').
        Replace('[Threading.Thread]::Sleep($pause)', '(Move-TailClock $pause)')
    . ([scriptblock]::Create($definition))
}
$entry = @($tree.FindAll({param($node)
    $node -is [Management.Automation.Language.IfStatementAst] -and
        $node.Clauses[0].Item1.Extent.Text -ceq '$Mode -eq ''WatchFirewall'''
},$false))
if ($entry.Count -ne 1) { throw 'The fixture could not locate the firewall entry.' }
$watch = [scriptblock]::Create($entry[0].Extent.Text)

$fixture = @'
using System;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using ClaudeGuardNative;

namespace OfflineFirewallTail
{
    public static class Clock
    {
        private const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
        private const string Exit = "203.0.113.42";
        private const string Local = "192.0.2.8";
        public const string Binding = "11e56e52-e522-40da-b288-750d90e1a745";
        private static long now;
        public static int Cuts;
        public static long Read() { return Interlocked.Read(ref now); }
        public static long Ticks(int milliseconds) { return Stopwatch.Frequency * milliseconds / 1000; }

        private static ExitProbeResult Proof()
        {
            return new ExitProbeResult { Ok = true, PolicyAllowed = true, Country = "JP", Ip = Exit,
                AttemptStartedTicks = Read(), Attempts = 1 };
        }

        public static SessionProtection Begin()
        {
            Interlocked.Exchange(ref now, Stopwatch.Frequency);
            Cuts = 0;
            var ctor = typeof(SessionProtection).GetConstructor(Private, null, new[] {
                typeof(Func<long>), typeof(Func<CancellationToken,Task<ExitProbeResult>>), typeof(Action)
            }, null);
            var guard = (SessionProtection)ctor.Invoke(new object[] {
                new Func<long>(Read),
                new Func<CancellationToken,Task<ExitProbeResult>>(delegate { return Task.FromResult(Proof()); }),
                new Action(delegate { Interlocked.Increment(ref Cuts); })
            });
            var policy = ExitPolicy.CreateDefault();
            policy.Enabled = true;
            policy.AllowedIpv4s = new[] { Exit };
            var proof = Proof();
            guard.ArmFirewallSegments(Read(), Read());
            guard.Start(null, policy, Local, 7, Binding, proof, Read());
            guard.MarkLive();
            return guard;
        }

        public static void Advance(SessionProtection guard, int milliseconds)
        {
            long at = Interlocked.Add(ref now, Ticks(milliseconds));
            guard.ConfirmLocal(at, Local, 7, Binding, false);
            if (at - guard.LastVerified.AttemptStartedTicks >= Ticks(4000) &&
                !SpinWait.SpinUntil(delegate {
                    return guard.Failure != null || guard.LastVerified.AttemptStartedTicks == at;
                }, 3000))
                throw new InvalidOperationException("The fixture exit sample did not complete.");
        }

        public static long Counter(SessionProtection guard, string name)
        {
            return (long)typeof(SessionProtection).GetField(name, Private).GetValue(guard);
        }

        public static string Interrupted(SessionProtection guard)
        {
            return (string)typeof(SessionProtection).GetProperty("InterruptedStep", Private).GetValue(guard, null);
        }

        public static Func<bool> Until(SessionProtection guard, long confirmations)
        {
            return delegate { return guard.FirewallStopping || Counter(guard, "groupCount") >= confirmations; };
        }
    }
}
'@
$compiler = [Microsoft.CSharp.CSharpCodeProvider]::new()
try {
    $options = [CodeDom.Compiler.CompilerParameters]::new()
    $options.GenerateInMemory = $true
    $null = $options.ReferencedAssemblies.Add('System.dll')
    $null = $options.ReferencedAssemblies.Add('System.Core.dll')
    $null = $options.ReferencedAssemblies.Add($assembly.Location)
    $result = $compiler.CompileAssemblyFromSource($options,[string[]]@($fixture))
    if ($result.Errors.HasErrors) { throw ($result.Errors | Out-String) }
    $null = $result.CompiledAssembly
} finally { $compiler.Dispose() }

$ordinaryReadCount = 189
$firstSlowRead = $ordinaryReadCount + 1
$secondSlowRead = $firstSlowRead + 1

function Move-TailClock([int]$milliseconds) {
    while ($milliseconds -gt 0) {
        $step = [Math]::Min(4000,$milliseconds)
        [OfflineFirewallTail.Clock]::Advance($Protection,$step)
        $milliseconds -= $step
    }
}
function Read-GuardNativeState {
    @{
        OwnerSid='fixture'; VpnGuid=[OfflineFirewallTail.Clock]::Binding; Rules=@(if ($run.map) { foreach ($n in 1..32) { 'Fixture' + $n } } else { 'Synthetic1';'Synthetic2' })
        Adapters=@(@{Guid=[OfflineFirewallTail.Clock]::Binding;Alias='Synthetic VPN'})
    }
}
function Get-GuardNativeContext([string]$Pin,[switch]$CoverageOnly,$CachedInventory) {
    if (!$CoverageOnly -or $Pin -cne [OfflineFirewallTail.Clock]::Binding -or !$CachedInventory) {
        throw 'Unexpected context request.'
    }
    if ($run.postDelay) {
        # The real monitor rereads the contract before committing any proof.
        $run.postDelay = $false
        Move-TailClock 400
        $run.postchecks++
    }
    $index = if ($run.changed) { 8 } else { 7 }
    $vpn = @{InterfaceGuid=$Pin; Name='Synthetic VPN'; Status='Up'; ifIndex=$index; Ipv4Present=$true}
    @{
        Inventory=$CachedInventory; Vpn=$vpn; Adapters=@($vpn)
        Rules=@(@{Alias=$vpn.Name;Program=$CachedInventory.Programs[0];Package='';RemoteAddress='Any';RequireEnforced=$true})
    }
}
function Assert-GuardNoDailyPolicy {
    if ($run.beforeSecond) {
        # Fresh local policy and adapter work overlaps any already queued request.
        $run.beforeSecond = $false
        Move-TailClock 1240
    }
}
function Get-NetFirewallRule { throw 'Unexpected live rule read.' }

function Start-GuardCoverageRead($SavedState,$KnownContext,[Func[bool]]$StopRequested,[int]$Segment=0) {
    $run.requests++
    if ($run.requests -gt $run.requestLimit) { throw 'The firewall timing fixture failed to stop.' }
    if ($run.directTail -and $run.requests -gt $firstSlowRead) {
        $run.resumed.Add($Segment)
        $run.resumedAt.Add([OfflineFirewallTail.Clock]::Read())
    }
    if ($run.requests -eq $firstSlowRead) { $run.firstSlowQueue = [OfflineFirewallTail.Clock]::Read() }
    if ($run.requests -eq $secondSlowRead) {
        $run.secondSlowQueue = [OfflineFirewallTail.Clock]::Read()
        $run.previousFirst = [OfflineFirewallTail.Clock]::Counter($Protection,'lastFirewallFirst')
        $run.previousSecond = [OfflineFirewallTail.Clock]::Counter($Protection,'lastFirewallSecond')
    }
    $sample = [pscustomobject]@{
        Number=$run.requests; Segment=$Segment; Start=[OfflineFirewallTail.Clock]::Read(); VerifiedStart=0L
    }
    $sample | Add-Member NoteProperty BudgetMs 0
    $sample | Add-Member ScriptMethod ReserveFallback { param([int]$budget) $this.BudgetMs = $budget }
    if ($run.case -eq 'rejected' -and $sample.Number -eq $firstSlowRead) {
        $sample | Add-Member NoteProperty Outcome 'Rejected'
        $sample | Add-Member NoteProperty ElapsedMs 25
    }
    if ($run.directTail -and $sample.Number -gt $ordinaryReadCount) {
        $sample | Add-Member NoteProperty Outcome 'Unavailable'
        $sample | Add-Member NoteProperty ElapsedMs 0
    }
    $sample | Add-Member ScriptMethod Complete { Complete-TailRead $this }
    $sample
}
function Complete-TailRead($sample) {
    if ($sample.Number -le $ordinaryReadCount) {
        if ($run.case -eq 'pressure' -and $sample.Number -eq $ordinaryReadCount) { Move-TailClock 6734 }
        $sample.VerifiedStart = $sample.Start
        return $true
    }
    if ($run.map) {
        if ($sample.Number -ne $firstSlowRead) { throw 'Retrying the failed reader.' }
        Move-TailClock 8000
        return $false
    }
    if ($run.directTail) {
        if ($sample.Number -eq $firstSlowRead) {
            # Loss of the worker reply requires a fresh direct observation.
            Move-TailClock 12000
            $sample.ElapsedMs = 12000
            return $false
        }
        if ($run.directStart.Count -lt 4) {
            # The old scheduler retries a full rebuild after a slow direct pass.
            # At proof age 14970 ms its remaining wait is 11030 ms. Together
            # with the earlier 1240 ms, the request age at timeout is 12270 ms.
            Move-TailClock $sample.BudgetMs
            $sample.ElapsedMs = [int]((([OfflineFirewallTail.Clock]::Read() - $sample.Start) * 1000) / [Diagnostics.Stopwatch]::Frequency)
            $sample.Outcome = 'Timeout'
            return $false
        }
        $sample.Outcome = 'Verified'
        $sample.VerifiedStart = $sample.Start
        return $true
    }
    if ($run.case -eq 'rejected') { return $false }
    if ($run.case -in 'proactive','pressure') {
        if ($sample.Number -eq $firstSlowRead) {
            if ($sample.BudgetMs -lt 15000) { throw 'The valid slow response would be discarded.' }
            Move-TailClock 14500
        }
        else { $run.secondRequestSegment = $sample.Segment }
        $sample.VerifiedStart = $sample.Start
        return $true
    }
    if ($run.case -eq 'prepared') {
        $run.slowSegment = $sample.Segment
        $sample.VerifiedStart = $sample.Start - [OfflineFirewallTail.Clock]::Ticks(500)
        return $true
    }
    if ($run.case -eq 'untimed') { return $true }
    if ($run.case -eq 'replay') {
        $name = if ($sample.Segment -eq 2) { 'lastFirewallSecond' } else { 'lastFirewallFirst' }
        $sample.VerifiedStart = [OfflineFirewallTail.Clock]::Counter($Protection,$name)
        return $true
    }
    $wait = if ($sample.Number -eq $firstSlowRead) { 12000 } else { 6000 }
    Move-TailClock $wait
    return $false
}
function Assert-GuardProfiles {
    $run.directStart.Add([OfflineFirewallTail.Clock]::Read())
    if ($run.directTail -and $run.directStart.Count -gt 1) {
        $run.decisions.Add($Protection.PreparedResult)
        $run.priorFirst.Add([OfflineFirewallTail.Clock]::Counter($Protection,'lastFirewallFirst'))
        $run.priorSecond.Add([OfflineFirewallTail.Clock]::Counter($Protection,'lastFirewallSecond'))
    }
}
function Assert-GuardCoverage($specs,$names,[Func[bool]]$MonitorStopRequested,[int]$Segment=0,[string]$Contract) {
    if ($run.map) {
        if ($names.Count -ne 32 -or $Contract -cne $FirewallContract) { throw 'Wrong map contract.' }
        if ($Segment -eq 0) { $script:GuardVerifiedRuleMap = @{Contract=$Contract} }
        $run.parts.Add($Segment)
        $n = $run.parts.Count
        $delay = if ($n -eq 1) {
            if ($run.case -eq 'mapped-mid') { 9200 }
            elseif ($run.case -eq 'mapped-ordinary') { 6000 }
            else { 22000 }
        } elseif ($n -eq 2 -and $run.case -eq 'mapped-expired') {
            $age = [OfflineFirewallTail.Clock]::Read() - $run.directStart[0]
            Move-TailClock (44999 - [int]($age * 1000 / [Diagnostics.Stopwatch]::Frequency))
            $Protection.EnsureHealthy()
            $run.healthyBeforeDeadline = $true
            Move-TailClock 1
            throw 'A stale map renewal passed its deadline.'
        } elseif ($n -eq 2 -and $run.case -eq 'mapped-mid') { 16000 }
        elseif ($n -eq 2) { 8100 }
        elseif ($n -eq 3 -and $run.case -eq 'mapped-mid') { 14300 }
        else { 4500 }
        Move-TailClock $delay
        return
    }
    if ($run.directTail) {
        switch ($run.directStart.Count) {
            1 {
                # 13230 ms of provider work plus the 400 ms contract reread.
                Move-TailClock 13230
                $run.postDelay = $true
                $run.beforeSecond = $true
                return
            }
            2 {
                if ($run.case -eq 'direct-expired') {
                    $elapsed = [OfflineFirewallTail.Clock]::Read() - $run.directStart[0]
                    Move-TailClock (44999 - [int]($elapsed * 1000 / [Diagnostics.Stopwatch]::Frequency))
                    $Protection.EnsureHealthy()
                    $run.healthyBeforeDeadline = $true
                    Move-TailClock 1
                    throw 'An expired direct verification returned to its caller.'
                }
                if ($run.case -eq 'direct-missing') {
                    $failure = [InvalidOperationException]::new('Synthetic missing scope in direct verification.')
                    $failure.Data['NewProgramCoverageMissing'] = $true
                    throw $failure
                }
                Move-TailClock 11480
                $Protection.EnterFirewall('DirectValidate')
                # A redundant worker wait would put validation at 40009 ms.
                Move-TailClock 2529
                $run.postDelay = $true
                if ($run.case -eq 'direct-topology') { $run.changed = $true }
                return
            }
            # Including each 400 ms postcheck and 100 ms tick, these leave
            # exactly 23000 and 23001 ms on the idle proof clocks.
            3 { Move-TailClock 6500; $run.postDelay = $true; return }
            4 { Move-TailClock 6499; $run.postDelay = $true; return }
            default { throw 'Guard never returned to a prepared full read.' }
        }
    }
    if ($run.case -eq 'pressure') {
        Move-TailClock 16000
        return
    }
    if ($run.case -eq 'missing') {
        $failure = [InvalidOperationException]::new('Synthetic missing firewall rule.')
        $failure.Data['NewProgramCoverageMissing'] = $true
        throw $failure
    }
    if ($run.requests -eq $firstSlowRead) {
        Move-TailClock 3977
        if ($run.case -eq 'topology') { $run.changed = $true }
        return
    }
    if ($run.case -in 'recover-window','recover-extended','expired') {
        $elapsed = [OfflineFirewallTail.Clock]::Read() - $run.directStart[0]
        $elapsedMilliseconds = [int]($elapsed * 1000 / [Diagnostics.Stopwatch]::Frequency)
        if ($run.case -in 'recover-window','recover-extended') {
            $targetAge = if ($run.case -eq 'recover-extended') { 40009 } else { 35000 }
            Move-TailClock ($targetAge - $elapsedMilliseconds)
            return
        }
        # Keep the real worker's read active while crossing the firewall deadline.
        Move-TailClock (44999 - $elapsedMilliseconds)
        $Protection.EnsureHealthy()
        $run.healthyBeforeDeadline = $true
        Move-TailClock 1
        throw 'An expired firewall check returned to its caller.'
    }
    Move-TailClock 7935
}

function Assert-Tail([bool]$ok,[string]$message) {
    if (!$ok) { throw $message }
}
function Test-Tail([string]$case) {
    $Protection = [OfflineFirewallTail.Clock]::Begin()
    try {
        $run = @{
            map=($case -like 'mapped-*'); parts=[Collections.Generic.List[int]]::new()
            directTail=($case -like 'direct-*'); requestLimit=$secondSlowRead
            postDelay=$false; beforeSecond=$false; postchecks=0
            resumed=[Collections.Generic.List[int]]::new(); resumedAt=[Collections.Generic.List[long]]::new()
            decisions=[Collections.Generic.List[string]]::new()
            priorFirst=[Collections.Generic.List[long]]::new(); priorSecond=[Collections.Generic.List[long]]::new()
            case=$case; requests=0; changed=$false; firstSlowQueue=0L; secondSlowQueue=0L; healthyBeforeDeadline=$false
            directStart=[Collections.Generic.List[long]]::new(); previousFirst=0L; previousSecond=0L; slowSegment=0
        }
        $Mode = 'WatchFirewall'
        $GuardPreparedFirewall = $true
        $inventory = @{Programs=@('Synthetic client');Packages=@()}
        $state = Read-GuardNativeState
        $view = Get-GuardNativeContext $state.VpnGuid -CoverageOnly -CachedInventory $inventory
        $FirewallSeed = Get-GuardFirewallSeed $inventory
        $FirewallContract = Get-GuardMonitorContract $state $view
        $FirewallSegmented = $true
        $FirewallFirst = $null
        Move-TailClock 1
        $FirewallQueued = [OfflineFirewallTail.Clock]::Read()
        $limit = if ($case -eq 'prepared') { $firstSlowRead } else { $secondSlowRead }
        if ($case -eq 'direct-recovery') {
            # Four direct proofs, a prepared rebuild and two different segments.
            $limit = $ordinaryReadCount + 7
            $run.requestLimit = $firstSlowRead + 3
        }
        if ($run.map) { $limit = $ordinaryReadCount + 5; $run.requestLimit = $firstSlowRead }
        $StudioStopRequested = [OfflineFirewallTail.Clock]::Until($Protection,$limit)
        $problem = $null
        try { & $watch } catch { $problem = $_ }
        $count = [OfflineFirewallTail.Clock]::Counter($Protection,'groupCount')
        $full = [OfflineFirewallTail.Clock]::Counter($Protection,'fullOk')
        $first = [OfflineFirewallTail.Clock]::Counter($Protection,'lastFirewallFirst')
        $second = [OfflineFirewallTail.Clock]::Counter($Protection,'lastFirewallSecond')
        $cuts = [OfflineFirewallTail.Clock]::Cuts
        if ($run.map) {
            $order = $run.parts -join ','
            if ($case -eq 'mapped-expired') {
                Assert-Tail ($problem -and $cuts -eq 1 -and $run.healthyBeforeDeadline -and $order -eq '0,0' -and
                    $Protection.ProtectionTrip -match '^Firewall1Expired .*firewall1AgeMs=45000 firewall2AgeMs=45000$') 'A second full map must not reset a deadline before it completes.'
            } else {
                if ($problem) { throw "Mapped transition failed after $count checks with $order. $($Protection.ProtectionTrip) $($problem.Exception.Message)" }
                $wanted = switch ($case) {
                    'mapped-slow' { '0,0,1,2,1' }
                    'mapped-mid'  { '0,1,0,1,2' }
                    default       { '0,1,2,1,2' }
                }
                Assert-Tail ($order -eq $wanted -and $cuts -eq 0 -and $count -eq $limit -and $run.requests -eq $firstSlowRead -and
                    $first -eq $run.directStart[$(if ($case -eq 'mapped-slow') { 4 } else { 3 })] -and
                    $second -eq $run.directStart[$(if ($case -eq 'mapped-slow') { 3 } else { 4 })]) "Unexpected map sequence or proof ages for $case ($order)."
            }
            "PASS $case"
            return
        }
        if ($run.directTail) {
            if ($case -eq 'direct-recovery' -and $problem) {
                $step = [OfflineFirewallTail.Clock]::Interrupted($Protection)
                throw "Direct recovery failed after $count confirmations. $($Protection.ProtectionTrip) stage=$step worker=$($run.decisions -join ',') $($problem.Exception.Message)"
            }
            Assert-Tail ($run.directStart.Count -ge 2 -and
                $run.directStart[0] - $run.firstSlowQueue -eq [OfflineFirewallTail.Clock]::Ticks(12000) -and
                $run.directStart[1] - $run.directStart[0] -eq [OfflineFirewallTail.Clock]::Ticks(14970) -and
                $run.decisions[0] -eq '0/Skipped/0/0') 'A redundant rebuild delayed the second full direct check.'
            for ($i=0; $i -lt $run.priorFirst.Count; $i++) {
                Assert-Tail ($run.priorFirst[$i] -eq $run.directStart[$i] -and
                    $run.priorSecond[$i] -eq $run.directStart[$i]) 'Only the prior successful direct start may back both clocks.'
            }
            if ($case -ne 'direct-recovery') {
                Assert-Tail ($problem -and $cuts -eq 1 -and $run.requests -eq $firstSlowRead -and
                    $run.directStart.Count -eq 2 -and $count -eq $firstSlowRead -and $full -eq 1 -and
                    $first -eq $run.directStart[0] -and $second -eq $first) 'An invalid or stuck direct check renewed a proof.'
            }
        }
        switch ($case) {
            'direct-recovery' {
                Assert-Tail ($cuts -eq 0 -and $count -eq $limit -and $full -eq 5 -and
                    $run.directStart.Count -eq 4 -and $run.postchecks -eq 4 -and
                    $run.requests -eq $run.requestLimit -and ($run.resumed -join ',') -eq '0,1,2' -and
                    ($run.decisions -join ',') -eq '0/Skipped/0/0,0/Skipped/0/0,0/Skipped/0/0') 'Slow direct checks must recover through one verified full rebuild before segmentation.'
                Assert-Tail ($run.directStart[2] - $run.directStart[1] -eq [OfflineFirewallTail.Clock]::Ticks(14509) -and
                    $run.directStart[3] - $run.directStart[2] -eq [OfflineFirewallTail.Clock]::Ticks(7000) -and
                    $run.secondSlowQueue - $run.directStart[3] -eq [OfflineFirewallTail.Clock]::Ticks(6999) -and
                    $run.previousFirst -eq $run.directStart[3] -and $run.previousSecond -eq $run.directStart[3] -and
                    $first -eq $run.resumedAt[1] -and $second -eq $run.resumedAt[2]) 'The recovery boundary or evidence timestamps changed.'
            }
            'direct-expired' {
                Assert-Tail ($run.healthyBeforeDeadline -and $run.postchecks -eq 1 -and
                    $Protection.ProtectionTrip -match '^Firewall1Expired .*firewall1AgeMs=45000 firewall2AgeMs=45000$') 'Skipping a worker request must not extend the live deadline.'
                $rejected = $false
                try { $Protection.ConfirmFirewallFull([OfflineFirewallTail.Clock]::Read()) }
                catch { $rejected = $true }
                Assert-Tail ($rejected -and [OfflineFirewallTail.Clock]::Cuts -eq 1) 'Late direct proof reopened the session.'
            }
            'direct-missing' {
                Assert-Tail ($run.postchecks -eq 1 -and $Protection.FirewallScopeMissing -and
                    $Protection.ProtectionTrip.StartsWith('FirewallCoverage ')) 'A missing direct scope did not stop the session immediately.'
            }
            'direct-topology' {
                Assert-Tail ($run.postchecks -eq 2 -and !$Protection.FirewallScopeMissing -and
                    $Protection.ProtectionTrip.StartsWith('FirewallCoverage ')) 'A changed contract survived the postcheck.'
            }
            'recover' {
                if ($problem) {
                    $step = [OfflineFirewallTail.Clock]::Interrupted($Protection)
                    throw "The second fallback failed after $count confirmations. $($Protection.ProtectionTrip) stage=$step. $($problem.Exception.Message)"
                }
                Assert-Tail ($cuts -eq 0 -and $count -eq $secondSlowRead -and $full -eq 2 -and $run.directStart.Count -eq 2) 'Both slow full reads must complete without cutoff.'
                Assert-Tail ($run.directStart[0] - $run.firstSlowQueue -eq [OfflineFirewallTail.Clock]::Ticks(12000) -and
                    $run.secondSlowQueue - $run.firstSlowQueue -eq [OfflineFirewallTail.Clock]::Ticks(16077) -and
                    [OfflineFirewallTail.Clock]::Read() - $run.firstSlowQueue -eq [OfflineFirewallTail.Clock]::Ticks(30012)) 'The fixture did not reproduce the intended timing.'
                Assert-Tail ($run.previousFirst -eq $run.directStart[0] -and $run.previousSecond -eq $run.directStart[0] -and
                    $first -eq $run.directStart[1] -and $second -eq $run.directStart[1]) 'A direct sample must use its own start for both groups.'
            }
            'pressure' {
                if ($problem) { throw $problem }
                Assert-Tail ($cuts -eq 0 -and $run.requests -eq $firstSlowRead -and $count -eq $secondSlowRead -and
                    $full -eq 1 -and $run.directStart.Count -eq 1 -and $first -eq $run.directStart[0] -and
                    $second -eq $first -and $Protection.PreparedResult -eq '0/Skipped/0/0') 'A second expensive request raced the full read.'
            }
            'rejected' {
                Assert-Tail ($problem -and $cuts -eq 1 -and $count -eq $ordinaryReadCount -and
                    $run.directStart.Count -eq 0 -and $Protection.ProtectionTrip.StartsWith('FirewallCoverage ') -and
                    $Protection.PreparedResult -match '/Rejected/') 'A rejected worker proof must stop without retrying the policy.'
            }
            'proactive' {
                if ($problem) { throw $problem }
                Assert-Tail ($cuts -eq 0 -and $count -eq $secondSlowRead -and $full -eq 1 -and
                    $run.secondRequestSegment -eq 0 -and $first -eq $run.secondSlowQueue -and
                    $second -eq $run.secondSlowQueue -and $run.directStart.Count -eq 0) 'A slow segment must prompt a complete prepared verification of both groups.'
            }
            { $_ -in 'recover-window','recover-extended' } {
                if ($problem) { throw $problem }
                $targetAge = if ($case -eq 'recover-extended') { 40009 } else { 35000 }
                Assert-Tail ($cuts -eq 0 -and $count -eq $secondSlowRead -and $full -eq 2 -and $run.directStart.Count -eq 2 -and
                    [OfflineFirewallTail.Clock]::Read() - $run.directStart[0] -eq [OfflineFirewallTail.Clock]::Ticks($targetAge) -and
                    $run.previousFirst -eq $run.directStart[0] -and $run.previousSecond -eq $run.directStart[0] -and
                    $first -eq $run.directStart[1] -and $second -eq $run.directStart[1]) "An active firewall read must renew both groups when the prior proof is $targetAge ms old."
                Assert-Tail ([OfflineFirewallTail.Clock]::Counter($Protection,'firewallSlowRecoveries') -eq 1) 'The slow recovery counter must count the complete read only once.'
            }
            'expired' {
                Assert-Tail ($run.healthyBeforeDeadline -and $problem -and $cuts -eq 1 -and
                    $count -eq $firstSlowRead -and $full -eq 1 -and
                    $first -eq $run.directStart[0] -and $second -eq $run.directStart[0] -and
                    $Protection.ProtectionTrip -match '^Firewall1Expired .*firewall1AgeMs=45000 firewall2AgeMs=45000$') 'An active read must stay healthy at 44,999 ms and cut off at 45,000 ms without fresh evidence.'
                $rejected = $false
                try { $Protection.ConfirmFirewallFull([OfflineFirewallTail.Clock]::Read()) }
                catch { $rejected = $true }
                Assert-Tail ($rejected -and [OfflineFirewallTail.Clock]::Cuts -eq 1) 'Late proof reopened the session.'
            }
            'prepared' {
                if ($problem) { throw $problem }
                $confirmed = if ($run.slowSegment -eq 2) { $second } else { $first }
                $other = if ($run.slowSegment -eq 2) { $first } else { $second }
                $authenticated = $run.firstSlowQueue - [OfflineFirewallTail.Clock]::Ticks(500)
                Assert-Tail ($cuts -eq 0 -and $count -eq $firstSlowRead -and $full -eq 0 -and
                    $run.directStart.Count -eq 0 -and $confirmed -eq $authenticated -and $other -lt $authenticated) 'A prepared read must keep its authenticated start and renew only its own group.'
            }
            'untimed' {
                Assert-Tail ($problem -and $cuts -eq 1 -and $count -eq $ordinaryReadCount -and $full -eq 0 -and
                    $run.directStart.Count -eq 0 -and $Protection.ProtectionTrip.StartsWith('FirewallCoverage ')) 'An untimed positive reply renewed evidence or entered the fallback.'
            }
            'replay' {
                Assert-Tail ($problem -and $cuts -eq 1 -and $count -eq $ordinaryReadCount -and $full -eq 0 -and
                    $Protection.ProtectionTrip.StartsWith('FirewallInvalid ')) 'A replayed positive proof renewed evidence.'
            }
            default {
                Assert-Tail ($problem -and $cuts -eq 1 -and $count -eq $ordinaryReadCount -and $full -eq 0 -and
                    $Protection.ProtectionTrip.StartsWith('FirewallCoverage ') -and
                    $Protection.FirewallScopeMissing -eq ($case -eq 'missing')) "Invalid $case allowed renewal."
            }
        }
        "PASS $case"
    } finally { $Protection.Dispose() }
}

foreach ($case in $Scenario) { Test-Tail $case }
