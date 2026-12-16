# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
# Executes the packaged firewall monitor with synthetic Windows reads.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConsoleExe,
    [switch]$WorkspaceSource,
    [ValidateSet('healthy','names','topology','scope','missing','fallback','cancel','mapped','nomap','enforcement','scope-loss')]
    [string[]]$Scenario = @('healthy','names','topology','scope','missing','fallback','cancel','mapped','nomap','enforcement','scope-loss')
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
$protectionType = $assembly.GetType('ClaudeGuardNative.SessionProtection',$true)
$deadlineFields = [Reflection.BindingFlags]'Static,Public,NonPublic'
$deadlines = [ordered]@{
    FirewallEvidenceMilliseconds = 45000
    EvidenceMilliseconds = 30000
    LocalEvidenceMilliseconds = 30000
    AdmissionFirewallMilliseconds = 13000
}
foreach ($deadline in $deadlines.GetEnumerator()) {
    $field = $protectionType.GetField($deadline.Key,$deadlineFields)
    if (!$field -or $field.GetRawConstantValue() -ne $deadline.Value) {
        throw "Unexpected protection deadline for $($deadline.Key)."
    }
}
function Read-Resource([string]$name) {
    $reader = [IO.StreamReader]::new($assembly.GetManifestResourceStream($name))
    try { $reader.ReadToEnd() } finally { $reader.Dispose() }
}
$native = if ($WorkspaceSource) { [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'NativeGuard.ps1')) }
    else { Read-Resource 'NativeGuard.ps1' }
$core = Read-Resource 'NetworkCore.ps1'

# Replace only the Windows providers. Keep the coverage flow, contract hashing,
# monitor entry, independent thread and PowerShell runspace in production code.
$stubs = @{
    'Assert-GuardNoDailyPolicy' = 'function Assert-GuardNoDailyPolicy {}'
    'Read-GuardNativeState' = @'
function Read-GuardNativeState {
    $names = @('Synthetic1','Synthetic2')
    if ([OfflineFirewall.Fixture]::Scenario -in 'mapped','nomap','enforcement','scope-loss') {
        $names = @(1..168 | ForEach-Object { 'Synthetic' + $_ })
    }
    if ([OfflineFirewall.Fixture]::Changed -and [OfflineFirewall.Fixture]::Scenario -eq 'names') { $names[1] = 'Substituted' }
    @{
        OwnerSid='fixture'; VpnGuid=[OfflineFirewall.Fixture]::Binding; Rules=$names
        Adapters=@(@{Guid=[OfflineFirewall.Fixture]::Binding;Alias='Synthetic VPN'})
    }
}
'@
    'Get-GuardNativeContext' = @'
function Get-GuardNativeContext([string]$Pin,[switch]$CoverageOnly,$CachedInventory) {
    if (!$CoverageOnly -or $Pin -cne [OfflineFirewall.Fixture]::Binding -or !$CachedInventory) {
        throw 'Unexpected context request.'
    }
    $vpn = @{InterfaceGuid=$Pin; Name='Synthetic VPN'; Status='Up'; ifIndex=7; Ipv4Present=$true}
    $inventory = $CachedInventory
    if ([OfflineFirewall.Fixture]::Changed) {
        if ([OfflineFirewall.Fixture]::Scenario -eq 'topology') { $vpn.ifIndex = 8 }
        if ([OfflineFirewall.Fixture]::Scenario -eq 'scope') { $inventory = @{Programs=@('Synthetic changed client');Packages=@()} }
    }
    $enforced = !([OfflineFirewall.Fixture]::Scenario -eq 'enforcement' -and [OfflineFirewall.Fixture]::Changed)
    @{Inventory=$inventory; Vpn=$vpn; Adapters=@($vpn); Rules=@([pscustomobject]@{Alias=$vpn.Name;Program=$inventory.Programs[0]; Package='';RemoteAddress='';RequireEnforced=$enforced})}
}
'@
    'Start-GuardCoverageRead' = @'
function Start-GuardCoverageRead($SavedState,$KnownContext,[Func[bool]]$StopRequested,[int]$Segment=0) {
    [OfflineFirewall.Fixture]::Requested.Enqueue($Segment)
    $pending = [pscustomobject]@{Segment=$Segment;Start=[Diagnostics.Stopwatch]::GetTimestamp();VerifiedStart=0L}
    $pending | Add-Member ScriptMethod Complete {
        [OfflineFirewall.Fixture]::ReadEntered.Set()
        if ([OfflineFirewall.Fixture]::Scenario -eq 'cancel') {
            if (![OfflineFirewall.Fixture]::ReleaseRead.Wait(8000)) { throw 'Fixture did not release its blocked read.' }
        }
        if ([OfflineFirewall.Fixture]::Scenario -in 'names','topology','scope') { [OfflineFirewall.Fixture]::Changed = $true }
        if ([OfflineFirewall.Fixture]::Scenario -in 'fallback','missing','mapped','nomap','enforcement','scope-loss') { return $false }
        $this.VerifiedStart = $this.Start
        return $true
    }
    $pending
}
'@
    'Get-GuardNativeClientProcesses' = 'function Get-GuardNativeClientProcesses { throw "Unexpected process discovery in firewall lane." }'
}
$core += @'

function Get-NetFirewallRule { throw 'Unexpected live firewall rule request.' }
function Assert-GuardProfiles {}
function Assert-GuardCoverage($specifications,$names,[Func[bool]]$MonitorStopRequested,[int]$Segment=0,[string]$Contract) {
    if ($names.Count -ge 32) {
        if ($Contract -cnotmatch '^[A-F0-9]{64}$') {throw 'Missing direct contract.'}
        [OfflineFirewall.Fixture]::Requested.Enqueue(10+$Segment)
        if ($Segment -eq 0 -and [OfflineFirewall.Fixture]::Scenario -ne 'nomap') {
            $script:GuardVerifiedRuleMap = @{Contract=$Contract}
        }
        if ($Segment -eq 1 -and [OfflineFirewall.Fixture]::Scenario -eq 'enforcement') { [OfflineFirewall.Fixture]::Changed = $true }
        if ($Segment -eq 2 -and [OfflineFirewall.Fixture]::Scenario -eq 'scope-loss') { throw [IO.InvalidDataException]::new('Missing required network filter.') }
        return
    }
    [OfflineFirewall.Fixture]::Requested.Enqueue(9)
    if ([OfflineFirewall.Fixture]::Scenario -eq 'missing') {
        $failure = [InvalidOperationException]::new('Synthetic missing firewall rule.')
        $failure.Data['NewProgramCoverageMissing'] = $true
        throw $failure
    }
}
'@
$errors = $null
$tree = [Management.Automation.Language.Parser]::ParseInput($native,[ref]$null,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
$functions = @($tree.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $stubs.ContainsKey($node.Name)
},$false))
if ($functions.Count -ne $stubs.Count) { throw 'The fixture could not isolate the Windows providers.' }
foreach ($function in $functions | Sort-Object {$_.Extent.StartOffset} -Descending) {
    $extent = $function.Extent
    $native = $native.Remove($extent.StartOffset,$extent.EndOffset-$extent.StartOffset).Insert($extent.StartOffset,$stubs[$function.Name])
}
$bridge = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'SessionFirewall.cs')).
    Replace('namespace ClaudeGuardNative','namespace OfflineFirewall')
$bridge = 'using ClaudeGuardNative;' + [Environment]::NewLine + $bridge
$harness = @'
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using ClaudeGuardNative;

namespace OfflineFirewall
{
    internal static class GuardEngine
    {
        internal static InitialSessionState CreateSessionState(params string[] names)
        {
            var session = InitialSessionState.CreateDefault();
            session.Variables.Add(new SessionStateVariableEntry("PSModuleAutoLoadingPreference", "None", ""));
            return session;
        }

        internal static string ReadResource(string name)
        {
            if (name == "NativeGuard.ps1") return Fixture.Native;
            if (name == "NetworkCore.ps1") return Fixture.Core;
            throw new InvalidOperationException("Unexpected resource.");
        }

        internal static void Invoke(PowerShell shell)
        {
            try
            {
                shell.Invoke();
                if (shell.HadErrors) throw new InvalidOperationException(shell.Streams.Error[0].Exception.Message);
            }
            catch (Exception error)
            {
                Fixture.Error = error.GetBaseException().Message;
                throw;
            }
        }
    }

    public static class Fixture
    {
        private const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
        public const string Binding = "11e56e52-e522-40da-b288-750d90e1a745";
        private const string Exit = "203.0.113.42";
        public static string Native, Core, Scenario;
        public static volatile string Error;
        public static volatile bool Changed;
        public static int Cuts;
        public static readonly ConcurrentQueue<int> Requested = new ConcurrentQueue<int>();
        public static readonly ManualResetEventSlim ReadEntered = new ManualResetEventSlim();
        public static readonly ManualResetEventSlim ReleaseRead = new ManualResetEventSlim();

        private static ExitProbeResult Proof()
        {
            return new ExitProbeResult { Ok = true, PolicyAllowed = true, Country = "JP", Ip = Exit,
                AttemptStartedTicks = Stopwatch.GetTimestamp(), Attempts = 1 };
        }

        public static SessionProtection StartProtection()
        {
            Changed = false;
            Cuts = 0;
            Error = null;
            ReadEntered.Reset();
            ReleaseRead.Reset();
            int item;
            while (Requested.TryDequeue(out item)) {}
            var ctor = typeof(SessionProtection).GetConstructor(Private, null, new[] {
                typeof(Func<long>), typeof(Func<CancellationToken,Task<ExitProbeResult>>), typeof(Action)
            }, null);
            var owner = (SessionProtection)ctor.Invoke(new object[] {
                new Func<long>(Stopwatch.GetTimestamp),
                new Func<CancellationToken,Task<ExitProbeResult>>(delegate { return Task.FromResult(Proof()); }),
                new Action(delegate { Interlocked.Increment(ref Cuts); })
            });
            var policy = ExitPolicy.CreateDefault();
            policy.Enabled = true;
            policy.AllowedIpv4s = new[] { Exit };
            var proof = Proof();
            owner.ArmFirewallSegments(proof.AttemptStartedTicks, proof.AttemptStartedTicks);
            owner.Start(null, policy, "192.0.2.8", 7, Binding, proof, proof.AttemptStartedTicks);
            owner.MarkLive();
            return owner;
        }

        public static SessionFirewall Worker(SessionProtection owner) { return new SessionFirewall(owner); }
        public static long Counter(SessionProtection owner, string name)
        {
            return (long)typeof(SessionProtection).GetField(name, Private).GetValue(owner);
        }
        public static bool WaitForReaders()
        {
            var count = typeof(SessionFirewall).GetField("readers", BindingFlags.NonPublic | BindingFlags.Static);
            return SpinWait.SpinUntil(delegate { return (int)count.GetValue(null) == 0; }, 4000);
        }
        public static Thread HoldProcess(SessionProtection owner, ManualResetEventSlim entered, ManualResetEventSlim release)
        {
            var thread = new Thread(new ThreadStart(delegate
            {
                owner.EnterLocal("Processes");
                entered.Set();
                release.Wait();
            }));
            thread.IsBackground = true;
            thread.Start();
            return thread;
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
    $null = $options.ReferencedAssemblies.Add([Management.Automation.PowerShell].Assembly.Location)
    $null = $options.ReferencedAssemblies.Add($assembly.Location)
    $result = $compiler.CompileAssemblyFromSource($options,[string[]]@($bridge,$harness))
    if ($result.Errors.HasErrors) { throw ($result.Errors | Out-String) }
    $null = $result.CompiledAssembly
} finally { $compiler.Dispose() }

[OfflineFirewall.Fixture]::Native = $native
[OfflineFirewall.Fixture]::Core = $core
foreach ($function in $tree.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in @(
        'Get-GuardMonitorContract','Get-GuardFirewallTopologyDigest','Get-GuardFirewallSeed')
},$false)) { . ([scriptblock]::Create($function.Extent.Text)) }
. ([scriptblock]::Create($stubs['Read-GuardNativeState']))
. ([scriptblock]::Create($stubs['Get-GuardNativeContext']))
$inventory = @{Programs=@('Synthetic client');Packages=@()}
$state = Read-GuardNativeState
$view = Get-GuardNativeContext $state.VpnGuid -CoverageOnly -CachedInventory $inventory
$seed = Get-GuardFirewallSeed $inventory
$contract = Get-GuardMonitorContract $state $view

function Assert-Fixture([bool]$ok,[string]$message) {
    if (!$ok) { throw "$message Worker result: $([OfflineFirewall.Fixture]::Error)" }
}
$failures = @()
foreach ($case in $Scenario) {
    [OfflineFirewall.Fixture]::Scenario = $case
    $owner = [OfflineFirewall.Fixture]::StartProtection()
    $state = Read-GuardNativeState
    $view = Get-GuardNativeContext $state.VpnGuid -CoverageOnly -CachedInventory $inventory
    $contract = Get-GuardMonitorContract $state $view
    $worker = [OfflineFirewall.Fixture]::Worker($owner)
    $entered = [Threading.ManualResetEventSlim]::new()
    $release = [Threading.ManualResetEventSlim]::new()
    $process = [OfflineFirewall.Fixture]::HoldProcess($owner,$entered,$release)
    try {
        Assert-Fixture ($entered.Wait(4000)) 'The process lane did not block.'
        $worker.Start($seed,$contract,$true,$null,[Diagnostics.Stopwatch]::GetTimestamp())
        switch ($case) {
            'healthy' {
                $time = [Diagnostics.Stopwatch]::StartNew()
                while ([OfflineFirewall.Fixture]::Counter($owner,'secondOk') -eq 0 -and !$owner.Failure -and $time.ElapsedMilliseconds -lt 4000) {
                    Start-Sleep -Milliseconds 20
                }
                Assert-Fixture (!$owner.Failure -and $process.IsAlive -and
                    [OfflineFirewall.Fixture]::Counter($owner,'firstOk') -ge 1 -and
                    [OfflineFirewall.Fixture]::Counter($owner,'secondOk') -ge 1) 'Both firewall groups must renew while the process lane is blocked.'
            }
            'fallback' {
                $time = [Diagnostics.Stopwatch]::StartNew()
                while ([OfflineFirewall.Fixture]::Counter($owner,'fullOk') -eq 0 -and !$owner.Failure -and $time.ElapsedMilliseconds -lt 4000) {
                    Start-Sleep -Milliseconds 20
                }
                $requests = [OfflineFirewall.Fixture]::Requested.ToArray()
                Assert-Fixture (!$owner.Failure -and $requests[0] -eq 1 -and $requests -contains 9 -and
                    [OfflineFirewall.Fixture]::Counter($owner,'fullOk') -eq 1 -and
                    [OfflineFirewall.Fixture]::Counter($owner,'firstOk') -eq 1 -and
                    [OfflineFirewall.Fixture]::Counter($owner,'secondOk') -eq 1) 'Segment fallback must verify complete coverage before renewing both groups.'
            }
            'mapped' {
                $time = [Diagnostics.Stopwatch]::StartNew()
                while ([OfflineFirewall.Fixture]::Counter($owner,'secondOk') -lt 3 -and !$owner.Failure -and $time.ElapsedMilliseconds -lt 7500) { Start-Sleep -Milliseconds 10 }
                $sequence = [OfflineFirewall.Fixture]::Requested.ToArray() -join ','
                Assert-Fixture (!$owner.Failure -and $sequence.StartsWith('1,10,11,12,11,12') -and
                    [OfflineFirewall.Fixture]::Counter($owner,'fullOk') -eq 1 -and
                    [OfflineFirewall.Fixture]::Counter($owner,'firstOk') -ge 3 -and
                    [OfflineFirewall.Fixture]::Counter($owner,'secondOk') -ge 3) ('Broken local handoff. Requests ' + $sequence)
            }
            {$_ -in 'nomap','enforcement','scope-loss'} {
                Assert-Fixture ([OfflineFirewall.Fixture]::WaitForReaders()) 'A broken direct reader remained live.'
                $expected = @{'nomap'=0; 'enforcement'=1; 'scope-loss'=2}[$case]
                Assert-Fixture ([OfflineFirewall.Fixture]::Cuts -eq 1 -and $owner.ProtectionTrip.StartsWith('FirewallCoverage ') -and
                    [OfflineFirewall.Fixture]::Counter($owner,'groupCount') -eq $expected) ('Untrusted local result was accepted for ' + $case)
            }
            'cancel' {
                Assert-Fixture ([OfflineFirewall.Fixture]::ReadEntered.Wait(4000)) 'The worker never entered its blocked Windows read.'
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $worker.Dispose()
                Assert-Fixture ($clock.ElapsedMilliseconds -lt 800 -and $process.IsAlive) 'Disposal waited for the blocked Windows read.'
                [OfflineFirewall.Fixture]::ReleaseRead.Set()
                Assert-Fixture ([OfflineFirewall.Fixture]::WaitForReaders()) 'The cancelled worker did not retire.'
                Assert-Fixture (!$owner.Failure -and [OfflineFirewall.Fixture]::Cuts -eq 0 -and
                    [OfflineFirewall.Fixture]::Counter($owner,'groupCount') -eq 0) 'Cancellation renewed firewall evidence or stopped the session itself.'
            }
            default {
                Assert-Fixture ([OfflineFirewall.Fixture]::WaitForReaders()) "The worker did not reject $case while held."
                Assert-Fixture ($process.IsAlive -and [OfflineFirewall.Fixture]::Cuts -eq 1 -and
                    $owner.ProtectionTrip.StartsWith('FirewallCoverage ') -and
                    $owner.FirewallScopeMissing -eq ($case -eq 'missing') -and
                    [OfflineFirewall.Fixture]::Counter($owner,'groupCount') -eq 0) "The worker accepted a result after $case changed."
            }
        }
        "PASS $case"
    } catch {
        $failures += "FAIL $case. $($_.Exception.Message)"
    } finally {
        $worker.Dispose()
        [OfflineFirewall.Fixture]::ReleaseRead.Set()
        $release.Set()
        $process.Join()
        $release.Dispose()
        $entered.Dispose()
        $owner.Dispose()
        if (![OfflineFirewall.Fixture]::WaitForReaders()) { throw 'The firewall fixture did not retire.' }
    }
}
if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
