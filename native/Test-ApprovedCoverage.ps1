#Requires -Version 5.1
# In-memory consent mailbox. Never start the approved reader or use the registry,
# live Windows providers, production policy, a client or an exit host.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
foreach ($folder in @([IO.Path]::GetTempPath(), $env:TEMP, $env:TMP)) {
    if ($folder -notmatch '^[A-Za-z]:\\' -or ![IO.Directory]::Exists($folder) -or
        ([IO.DirectoryInfo]::new($folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Use existing local temporary directories without redirection.'
    }
}
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'FirewallVerification.cs'))
$source = [regex]::Replace($source, '(?ms)^        private static Scope GetScope\(\).*?^        \}',
    '        private static Scope GetScope() { throw new Exception("Unexpected live scope request"); }')
if (!$source.Contains('Unexpected live scope request')) { throw 'Failed to isolate the Windows reader.' }
$source += @'
namespace ClaudeGuardNative
{
    internal enum ConsentProofKind { Lease, Proof }
    internal static class ConsentProofFiles
    {
        internal const int MaxProofBytes = 1024 * 1024 - 1;
        internal static string Read(string key, ConsentProofKind kind) { throw new Exception("Unexpected file read"); }
        internal static void Write(string key, ConsentProofKind kind, string value) { throw new Exception("Unexpected file write"); }
        internal static void Remove(string key, ConsentProofKind kind) { throw new Exception("Unexpected file removal"); }
    }
    public static class ApprovedFixture
    {
        private static long now;
        private static int checks;
        private static string Active;
        private static readonly string Id = new string('a',32);
        private static readonly ManualResetEventSlim Done = new ManualResetEventSlim();
        public static string Expected
        {
            get
            {
                byte[] row = new byte[33];
                row[0] = 2;
                row[32] = 1;
                return new string('b',64) + "." + Convert.ToBase64String(row);
            }
        }
        public static FirewallVerification.PendingCheck Begin(string expected)
        {
            return Schedule(expected, Expected);
        }
        private static FirewallVerification.PendingCheck Schedule(string expected, string actual)
        {
            Done.Reset();
            Active = Id + "/42/1111/91000";
            Interlocked.Exchange(ref now, Stopwatch.Frequency);
            var reader = new FirewallVerification.Lease(Id,42,1111,91000);
            var mailbox = new FirewallVerification.Mailbox();
            string proof = null;
            mailbox.Now = () => 1000;
            mailbox.CanStillBeRunning = candidate => true;
            mailbox.Read = kind => kind == ConsentProofKind.Lease ? Active : proof;
            mailbox.Write = (kind,value) => proof = value;
            mailbox.WriteRequest = request => {
                if (!FirewallVerification.IsCurrentRequest(request,Id))
                    throw new Exception("Invalid nonce");
                FirewallVerification.VerifyRequest("fixture",mailbox,reader,request,() => actual,1500);
            };
            return new FirewallVerification.PendingCheck(expected, () => Interlocked.Read(ref now), pending => {
                pending.Reader = reader;
                pending.Transport = mailbox;
                try { return FirewallVerification.CheckThrough("fixture",mailbox,expected,1800); }
                finally { Done.Set(); }
            });
        }
        private static void Check(bool ok)
        {
            if (!ok) throw new Exception("Failed approved check " + checks);
            checks++;
        }
        private static void Reject<T>(Action action) where T:Exception
        {
            try { action(); }
            catch (T) { checks++; return; }
            throw new Exception("Expected " + typeof(T).Name);
        }
        public static int Run()
        {
            var ok = Begin(Expected);
            Check(Done.Wait(3000));  // The worker runs while the caller is still gathering requirements.
            Check(ok.VerifiedStart == 0);
            Interlocked.Exchange(ref now, Stopwatch.Frequency * 3);
            Check(ok.CompleteApproved(Expected, null) == 42 && ok.VerifiedStart == Stopwatch.Frequency);
            Reject<InvalidOperationException>(() => ok.CompleteApproved(Expected, null));
            var changed = Begin(Expected);
            Check(Done.Wait(3000));
            Reject<InvalidOperationException>(() => changed.CompleteApproved(Expected + "x",null));
            Check(changed.VerifiedStart == 0);
            var lost = Begin(Expected);
            Check(Done.Wait(3000));
            Active = Id + "/42/2222/91000";
            Reject<InvalidOperationException>(() => lost.CompleteApproved(Expected,null));
            Check(lost.VerifiedStart == 0);
            var slow = Begin(Expected);
            Check(Done.Wait(3000));
            Check(slow.Remaining() == 20000);
            Interlocked.Exchange(ref now, Stopwatch.Frequency * 20);
            Check(slow.Remaining() == 1000);
            Check(slow.CompleteApproved(Expected, null) == 42 && slow.VerifiedStart == Stopwatch.Frequency);
            var stale = Begin(Expected);
            Check(Done.Wait(3000));
            Interlocked.Exchange(ref now, Stopwatch.Frequency * 21);
            Reject<TimeoutException>(() => stale.CompleteApproved(Expected,null));
            Check(stale.VerifiedStart == 0);
            var stopped = Begin(Expected);
            Check(Done.Wait(3000));
            Reject<OperationCanceledException>(() => stopped.CompleteApproved(Expected,() => true));
            var invalid = Schedule(Expected,"rejected");
            Reject<InvalidOperationException>(() => invalid.CompleteApproved(Expected,null));
            var weak = Schedule(Expected,Expected.Substring(0,Expected.Length-1) + "A");
            Reject<InvalidOperationException>(() => weak.CompleteApproved(Expected,null));
            Check(stopped.VerifiedStart == 0 && invalid.VerifiedStart == 0 && weak.VerifiedStart == 0);
            return checks;
        }
    }
}
'@
Add-Type -TypeDefinition $source -ReferencedAssemblies 'System.dll','System.Core.dll'
$count = [ClaudeGuardNative.ApprovedFixture]::Run()
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'NativeGuard.ps1'),[ref]$null,[ref]$null)
foreach ($name in 'Start-GuardCoverageRead','Assert-GuardNativeCoverage','Assert-GuardStudioRunActive') {
    $definition = $ast.Find({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    },$false).Extent.Text
    $definition = $definition.Replace('[ClaudeGuardNative.FirewallVerification]::BeginCheck($proof)',
        '[ClaudeGuardNative.ApprovedFixture]::Begin($proof)')
    $definition = $definition.Replace('[ClaudeGuardNative.FirewallVerification]::BeginCheck($expected)',
        '[ClaudeGuardNative.ApprovedFixture]::Begin($expected)')
    if ($definition.Contains('::BeginCheck(')) { throw 'A real request remains in the fixture.' }
    . ([scriptblock]::Create($definition))
}
function Get-GuardFirewallRequirements { @{test=$true} }
function Get-GuardFirewallProof { [ClaudeGuardNative.ApprovedFixture]::Expected }
function Get-NetFirewallRule { throw 'Unexpected rule query.' }
function Assert-GuardProfiles { $script:reads++; throw [UnauthorizedAccessException]::new('Synthetic denial.') }
function Test-GuardFirewallReadDenied($err) { $err.Exception -is [UnauthorizedAccessException] }
function Test-GuardNativeAdministrator { $false }
$script:reads = 0
$script:GuardFirewallReaderProcessId = 42
$GuardPreparedFirewall = $Protection = $true
$state = @{OwnerSid='fixture'}
$context = @{Adapters=@();Rules=@('requirement')}
$pending = Start-GuardCoverageRead $state $context $null
if (!$pending) { throw 'Approved read was not queued.' }
Assert-GuardNativeCoverage $state $context -Pending $pending
if ($script:reads -ne 1 -or $script:GuardFirewallReaderProcessId -ne 42 -or !$pending.VerifiedStart) {
    throw 'Fresh approved reply was not consumed through ordinary access denial.'
}
$pending = Start-GuardCoverageRead $state $context $null
try {
    Assert-GuardNativeCoverage $state $context -Pending $pending -MonitorStopRequested { $true }
    throw 'A Studio stop was ignored.'
} catch { if (!$_.Exception.Data['StudioStopRequested']) { throw } }
if ($pending.VerifiedStart -or $script:GuardFirewallReaderProcessId) { throw 'Cancelled proof was accepted.' }
"PASS $count offline approved-reader assertions and PowerShell handoff with cancellation."
# The live denial fallback must use the bounded approved request and its start.
$Mode = 'WatchFirewall'
$Protection = New-Object PSObject
$Protection | Add-Member ScriptMethod EnterFirewall { param($stage) }
$Protection | Add-Member ScriptMethod BeginFirewallRead { param($segment) if ($segment -ne 0) { throw 'Expected a full fallback.' } }
$evidence = $null
Assert-GuardNativeCoverage $state $context -ReadEvidence ([ref]$evidence)
if (!$evidence -or $evidence.Source -cne 'Approved' -or $evidence.Started -le 0 -or
    $script:GuardFirewallReaderProcessId -ne 42) { throw 'No bounded live proof.' }
'PASS bounded live denial fallback with its own timestamp.'
