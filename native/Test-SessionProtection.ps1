# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
# Run in a fresh Windows PowerShell process. Only injected clocks, transports and
# cutoff callbacks are used. No live process, session, saved policy or socket.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
foreach ($folder in @([IO.Path]::GetTempPath(), $env:TEMP, $env:TMP)) {
    if ($folder -notmatch '^[A-Za-z]:\\' -or ![IO.Directory]::Exists($folder) -or
        ([IO.DirectoryInfo]::new($folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Use existing local temporary directories without redirection.'
    }
}
$imports = @()
$units = foreach ($name in 'CliProcessJob.cs','CliWorkspace.cs','ExitProbe.cs','SessionProtection.cs') {
    $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot $name) -Encoding UTF8 -Raw
    $start = $source.IndexOf('namespace ClaudeGuardNative')
    if ($start -lt 0) {throw "Missing namespace in $name"}
    $imports += $source.Substring(0,$start) -split '\r?\n' | Where-Object {$_ -match '^using '}
    $source.Substring($start)
}
$tests = @"
namespace ClaudeGuardNative
{
    public static class OfflineProtectionTest
    {
        private const string Binding = "11e56e52-e522-40da-b288-750d90e1a745";
        private const string Local = "192.0.2.8";
        private const string Exit = "203.0.113.6";
        private static int checks;
        private static long Stamp(int ms)
        {
            return Stopwatch.Frequency + Stopwatch.Frequency * ms / 1000;
        }
        private static void Check(bool good, string reason)
        {
            if (!good) throw new InvalidOperationException(reason);
            checks++;
        }
        private static void Await(Func<bool> ready, string reason)
        {
            Check(SpinWait.SpinUntil(ready, 3000), reason);
        }
        private static void Reject(Action action, string message)
        {
            try { action(); }
            catch (InvalidOperationException error)
            {
                Check(error.Message.Contains(message), "Wrong refusal: " + error.Message);
                return;
            }
            throw new InvalidOperationException("Missing refusal: " + message);
        }
        private static ExitProbeResult Proof(int ms)
        {
            return new ExitProbeResult { Ok = true, PolicyAllowed = true, Country = "JP", Ip = Exit,
                AttemptStartedTicks = Stamp(ms), Attempts = 1 };
        }
        private sealed class Fixture : IDisposable
        {
            internal readonly SessionProtection Guard;
            internal readonly List<TaskCompletionSource<ExitProbeResult>> Pending = new List<TaskCompletionSource<ExitProbeResult>>();
            internal int Cuts, Cancelled, CutAt = -1;
            private int ms, reads;
            private volatile Action<int> replyWhenDue;

            internal Fixture(bool start = true)
            {
                Guard = new SessionProtection(Read, Request, delegate {
                    CutAt = Volatile.Read(ref ms);
                    Interlocked.Increment(ref Cuts);
                });
                if (start) Start(0);
            }
            internal void Start(int observedAt, int localAt = -1)
            {
                var policy = ExitPolicy.CreateDefault();
                policy.Enabled = true;
                policy.AllowedIpv4s = new[] { Exit };
                Guard.Start(null, policy, Local, 7, Binding, Proof(observedAt), Stamp(localAt < 0 ? observedAt : localAt));
            }
            private long Read()
            {
                int value = Volatile.Read(ref ms);
                var deliver = replyWhenDue;
                if (deliver != null) deliver(value);
                Interlocked.Increment(ref reads);
                return Stamp(value);
            }
            private Task<ExitProbeResult> Request(CancellationToken token)
            {
                var item = new TaskCompletionSource<ExitProbeResult>();
                token.Register(delegate { Interlocked.Increment(ref Cancelled); item.TrySetCanceled(); });
                lock(Pending) Pending.Add(item);
                return item.Task;
            }
            internal int Count { get { lock(Pending) return Pending.Count; } }
            internal void Advance(int time)
            {
                if (time < ms) throw new InvalidOperationException("Clock regression");
                Volatile.Write(ref ms, time);
            }
            internal void Poll(int time)
            {
                Advance(time);
                // Two clock reads force the watchdog through at least one iteration
                // after the time change. This does not confirm local evidence.
                int before = Volatile.Read(ref reads);
                Await(() => Volatile.Read(ref reads) >= before + 2, "Clock was not observed");
            }
            internal void LocalOk(int time, bool recheck = false)
            {
                Advance(time);
                Guard.ConfirmLocal(Stamp(time), Local, 7, Binding, recheck);
            }
            internal void KeepLocalAndExitFresh(int start)
            {
                for (int i = 1; i <= 7; i++)
                {
                    int time = start + i * 4000;
                    RequestAt(time, i);
                    Reply(Proof(time));
                    Accepted(i + 1);
                    LocalOk(time);
                }
            }
            internal void RequestAt(int time, int number)
            {
                Advance(time);
                Await(() => Count == number, "Expected probe " + number + " at " + time);
            }
            internal void Reply(ExitProbeResult result)
            {
                TaskCompletionSource<ExitProbeResult> item;
                lock(Pending) item = Pending[Pending.Count-1];
                item.SetResult(result);
            }
            // Deliver from the clock callback so a deadline and its response
            // become visible in the same watchdog iteration.
            internal void ReplyAt(int time, ExitProbeResult result)
            {
                TaskCompletionSource<ExitProbeResult> item;
                lock(Pending) item = Pending[Pending.Count-1];
                replyWhenDue = delegate(int current)
                {
                    if (current < time) return;
                    replyWhenDue = null;
                    item.TrySetResult(result);
                };
                Advance(time);
            }
            internal void Accepted(int sequence)
            {
                Await(() => Guard.Sequence == sequence, "Healthy proof refused");
                Check(Cuts == 0 && Guard.Failure == null && Guard.ProtectionTrip == "", "Unexpected shutdown");
            }
            internal void ExpectCut(int expected, string message = null)
            {
                Await(() => Volatile.Read(ref Cuts) == 1, "Missing cutoff");
                Check(CutAt == expected && CutAt <= 45000 && Guard.Failure != null &&
                      (message == null || Guard.Failure.Contains(message)) && !Guard.CutoffFailed,
                    "Wrong cutoff time or failure reason");
                for (int i = 0; i < 3; i++)
                {
                    try { Guard.EnsureHealthy(); throw new Exception("Reopened after cutoff"); }
                    catch (InvalidOperationException) { }
                }
                Check(Cuts == 1, "Repeated cutoff");
            }
            public void Dispose() { Guard.Dispose(); }
        }

        public static string Run()
        {
            checks = 0;
            Check(SessionProtection.SampleMilliseconds == 4000 && SessionProtection.EvidenceMilliseconds == 30000 && SessionProtection.LocalEvidenceMilliseconds == 30000 && SessionProtection.FirewallEvidenceMilliseconds == 45000,
                "Unexpected monitor timings");
            using (var f = new Fixture())
            {
                int reports = 0;
                f.Guard.Alert = delegate(string status) { reports++; return true; };
                f.Guard.ReportShutdown("Confirmed", "LocalCheckFailed", Stamp(0), null);
                Check(reports == 0 && f.Guard.TripId == null, "Preflight failure reported as live");
                f.Guard.MarkLive();
                f.Guard.MarkEnded();
                f.Guard.ReportShutdown("Confirmed", "LocalCheckFailed", Stamp(0), null);
                Check(reports == 0 && f.Guard.TripId == null, "Ordinary exit reported as live");
            }
            using (var f = new Fixture())
            {
                string reported = "";
                int notifications = 0;
                f.Guard.Alert = delegate(string status)
                {
                    reported = status + ":" + f.Guard.ProtectionTrip;
                    notifications++;
                    return true;
                };
                f.Guard.MarkLive();
                f.LocalOk(100);
                f.Advance(1500);
                f.Guard.ReportShutdown("Unconfirmed", "ProxyChanged", Stamp(500), "EnvVar");
                f.Guard.ReportShutdown("Confirmed", "LocalCheckFailed", Stamp(1500), null);
                Check(notifications == 1 && f.Guard.TripLogged && f.Guard.TripProxy == "EnvVar" &&
                      reported == "Unconfirmed:ProxyChanged exitAgeMs=500 localAgeMs=400 firewall1AgeMs=-1 firewall2AgeMs=-1",
                    "Missing local fault or shutdown time inflated ages");
            }
            using (var f = new Fixture())
            {
                string firstId = null, lastId = null, outcome = null;
                int events = 0;
                f.Guard.Alert = delegate(string status)
                {
                    if (f.Cuts != 1) return false;
                    if (status == "Pending") firstId = f.Guard.TripId;
                    else lastId = f.Guard.TripId;
                    outcome = status;
                    Interlocked.Increment(ref events);
                    return true;
                };
                f.Guard.MarkLive();
                f.RequestAt(4000,1);
                f.Reply(new ExitProbeResult { Attempts = 3, TransientFailure = true,
                    FailureStage = "TCP", AttemptHistory = "TCP.Timeout,TCP.Timeout,TCP.Timeout" });
                f.ExpectCut(4000,"not verified");
                Await(() => Volatile.Read(ref events) == 1, "Missing post-cutoff event");
                Check(outcome == "Pending" && !f.Guard.TripLogged, "Unconfirmed shutdown marked final");
                f.Guard.MarkEnded();
                f.Guard.ReportShutdown("Confirmed", "LocalCheckFailed", Stamp(5000), null);
                Check(events == 2 && outcome == "Confirmed" && firstId != null && firstId.Length == 32 &&
                      firstId == lastId && f.Guard.TripLogged && f.Guard.ProtectionTrip.StartsWith("ExitUnverified "),
                    "Lost final confirmation, reason or event identity");
            }
            using(var f = new Fixture())
            {
                f.Guard.MarkLive();
                int trips = 0;
                f.Guard.Alert = delegate(string status) { trips++; return true; };
                f.Poll(3999);
                Check(f.Count == 0, "Early periodic request");
                f.RequestAt(4000, 1);
                // One logical transport call includes the retry. The first attempt
                // times out at 7 s, the second starts at 8 s and returns at 10 s.
                f.Poll(7000);
                f.LocalOk(9000);
                Check(f.Count == 1 && f.Guard.Sequence == 1 && f.Cuts == 0, "Overlapping retry or premature cutoff");
                f.Advance(10000);
                var proof = Proof(8000);
                proof.Attempts = 2;
                proof.AttemptHistory = "TCP.Timeout,Policy.Verified";
                f.Reply(proof);
                f.Accepted(2);
                f.Poll(11999);
                Check(f.Count == 1, "Recovery triggered an early extra request");
                f.RequestAt(12000, 2);
                f.Reply(Proof(12000));
                f.Accepted(3);
                Check(trips == 0 && f.Guard.TripId == null, "Recovered retry raised a live cutoff");
            }
            using(var f = new Fixture())
            {
                f.RequestAt(4000,1);
                f.Guard.MarkLive();
                // Six seconds and a 500 ms pause for each of two failed attempts.
                f.LocalOk(12000);
                f.Poll(13001);
                Check(f.Cuts == 0 && f.Count == 1 && f.Guard.Sequence == 1, "Former exit deadline interrupted retry");
                f.Advance(19000);
                var third = Proof(17000);
                third.Attempts = 3;
                third.AttemptHistory = "TLS.Timeout,TCP.Timeout,Policy.Verified";
                f.Reply(third);
                f.Accepted(2);
                f.Poll(20999);
                Check(f.Count == 1 && f.Guard.TripId == null, "Third-attempt recovery triggered another request or a trip");
                f.RequestAt(21000, 2);
                f.Reply(Proof(21000));
                f.Accepted(3);
            }
            using(var f = new Fixture())
            {
                f.RequestAt(4000,1);
                f.LocalOk(29000);
                f.Poll(29999);
                Check(f.Count == 1 && f.Cuts == 0, "Pending request extended or shortened remote allowance");
                f.Advance(30000);
                f.ExpectCut(30000, "Exit verification expired");
                f.Advance(38000);
                Check(f.Guard.ProtectionTrip == "ExitExpired exitAgeMs=30000 localAgeMs=1000 firewall1AgeMs=-1 firewall2AgeMs=-1",
                    "Lost original proof ages while waiting for shutdown");
            }
            using(var f = new Fixture())
            {
                f.RequestAt(4000,1);
                f.LocalOk(26800);
                f.ReplyAt(30175, Proof(26900));
                f.ExpectCut(30175, "Exit verification expired");
                Check(f.Guard.Sequence == 1, "Accepted late proof after clock jump");
            }
            using(var f = new Fixture())
            {
                for (int i=1; i<=7; i++)
                {
                    f.RequestAt(i*4000, i);
                    f.Reply(Proof(i*4000));
                    f.Accepted(i+1);
                }
                f.Poll(29999);
                f.Advance(30000);
                f.ExpectCut(30000, "Local protection verification expired");
                Check(f.Guard.ProtectionTrip == "LocalExpired exitAgeMs=2000 localAgeMs=30000 firewall1AgeMs=-1 firewall2AgeMs=-1",
                    "Local timeout was attributed to an exit failure");
            }
            using (var f = new Fixture(false))
            {
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                f.Start(0);
                f.Guard.MarkLive();
                Check(!f.Guard.FirewallStopping, "Live firewall worker stopped too early");
                f.Guard.EnterLocal("Processes");
                for (int i = 1; i <= 7; i++)
                {
                    int time = i * 4000;
                    f.RequestAt(time, i);
                    f.Reply(Proof(time));
                    f.Accepted(i + 1);
                    f.Guard.ConfirmFirewallFull(Stamp(time));
                }
                f.Poll(29999);
                f.Advance(30000);
                f.ExpectCut(30000, "Local protection verification expired");
                Check(f.Guard.FirewallStopping && f.Guard.InterruptedStep == "0/Processes/30000" &&
                      f.Guard.ProtectionTrip == "LocalExpired exitAgeMs=2000 localAgeMs=30000 firewall1AgeMs=2000 firewall2AgeMs=2000",
                    "Fresh firewall and exit evidence extended stalled process verification");
            }
            using (var f = new Fixture(false))
            {
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                f.Start(0);
                f.Guard.EnterFirewall("Rules");
                f.KeepLocalAndExitFresh(0);
                f.Poll(29999);
                f.Advance(30000);
                Reject(() => f.Guard.ConfirmFirewallFull(Stamp(30000)), "Firewall segment 1 verification expired");
                f.ExpectCut(30000, "Firewall segment 1 verification expired");
                Check(f.Guard.InterruptedStep == "0/Rules/30000" &&
                      f.Guard.ProtectionTrip == "Firewall1Expired exitAgeMs=2000 localAgeMs=2000 firewall1AgeMs=30000 firewall2AgeMs=30000",
                    "Full verification revived expired firewall evidence");
            }
            foreach (int completedAt in new[] { 29999, 30000 })
            {
                using (var f = new Fixture(false))
                {
                    f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                    f.Start(0);
                    f.RequestAt(4000, 1);
                    f.LocalOk(29000);
                    f.Guard.ConfirmFirewallFull(Stamp(29000));
                    f.Poll(29998);
                    var third = Proof(29000);
                    third.Attempts = 3;
                    third.AttemptHistory = "TLS.Timeout,TCP.Timeout,Policy.Verified";
                    f.ReplyAt(completedAt, third);
                    if (completedAt == 29999)
                    {
                        f.Accepted(2);
                        f.Poll(30000);
                        f.Guard.EnsureHealthy();
                    }
                    else
                    {
                        f.ExpectCut(30000, "Exit verification expired");
                        Check(f.Guard.Sequence == 1, "Third attempt revived expired exit evidence");
                    }
                }
            }
            using (var f = new Fixture(false))
            {
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                f.Start(0);
                f.Advance(100);
                f.Guard.ConfirmFirewallFull(Stamp(100));
                f.Advance(200);
                f.Guard.ConfirmFirewallSegment(2, Stamp(200));
                f.Advance(300);
                Reject(() => f.Guard.ConfirmFirewallFull(Stamp(200)), "invalid start time");
                f.ExpectCut(300, "invalid start time");
                Check(f.Guard.ProtectionTrip == "FirewallInvalid exitAgeMs=300 localAgeMs=300 firewall1AgeMs=200 firewall2AgeMs=100",
                    "Replayed full verification partially renewed firewall evidence");
            }
            using (var f = new Fixture(false))
            using (var processEntered = new ManualResetEventSlim())
            using (var releaseProcess = new ManualResetEventSlim())
            {
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                f.Start(0);
                f.Guard.MarkLive();
                int pending = 0;
                f.Guard.Alert = delegate(string status)
                {
                    if (status == "Pending" && f.Cuts == 1) Interlocked.Increment(ref pending);
                    return true;
                };
                var process = new Thread(delegate()
                {
                    f.Guard.EnterLocal("Processes");
                    processEntered.Set();
                    releaseProcess.Wait();
                });
                process.IsBackground = true;
                process.Start();
                try
                {
                    Check(processEntered.Wait(3000), "Process check did not block");
                    f.Advance(100);
                    f.Guard.EnterFirewall("Rules");
                    f.Guard.RejectFirewall(true);
                    f.ExpectCut(100);
                    Check(f.Guard.FirewallStopping && f.Guard.FirewallScopeMissing && process.IsAlive &&
                          f.Guard.InterruptedStep == "0/Rules/0" &&
                          f.Guard.ProtectionTrip == "FirewallCoverage exitAgeMs=100 localAgeMs=100 firewall1AgeMs=100 firewall2AgeMs=100",
                        "Missing firewall coverage did not immediately cut off a live session during a process check");
                    Await(() => Volatile.Read(ref pending) == 1, "Missing live firewall notification after cutoff");
                }
                finally
                {
                    releaseProcess.Set();
                    process.Join();
                }
            }
            foreach(string fault in new[] { "denied", "sameCountryWrongIp", "country", "exhausted", "stale" })
            {
                using(var f = new Fixture())
                {
                    f.RequestAt(4000, 1);
                    var proof = Proof(4000);
                    if (fault == "denied") proof.PolicyAllowed = false;
                    if (fault == "sameCountryWrongIp") proof.Ip = "203.0.113.7";
                    if (fault == "country") proof.Country = "US";
                    if (fault == "exhausted") { proof.Ok = false; proof.PolicyAllowed = false; proof.Attempts = 3; }
                    if (fault == "stale") proof.AttemptStartedTicks = Stamp(3999);
                    f.Reply(proof);
                    f.ExpectCut(4000, fault == "stale" ? "stale" : fault == "exhausted" ? "not verified" : "rejected");
                    Check(f.Count == 1 && f.Guard.Sequence == 1, "A denial received another request");
                }
            }
            using(var f = new Fixture())
            {
                f.LocalOk(1100, true);
                f.RequestAt(1100, 1);
                f.Guard.Dispose();
                f.Guard.Dispose();
                Check(f.Cancelled == 1 && f.Cuts == 0 && f.Pending[0].Task.IsCanceled, "Disposal did not cancel transport once");
            }
            using(var f = new Fixture(false))
            {
                Reject(() => f.Guard.ArmFirewallSegments(Stamp(0), Stamp(1)), "stale or invalid");
                Reject(() => f.Guard.ArmFirewallSegments(0, Stamp(0)), "stale or invalid");
                f.Advance(100);
                Reject(() => f.Guard.ArmFirewallSegments(Stamp(100), Stamp(99)), "stale or invalid");
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(100));
                Reject(() => f.Guard.ArmFirewallSegments(Stamp(99), Stamp(100)), "only be armed once");
                f.Advance(13000);
                Reject(() => f.Start(13000), "Prelaunch firewall segment");
                Check(f.Cuts == 0 && f.Count == 0, "Expired admission started protection");
            }
            using(var f = new Fixture())
            {
                Reject(() => f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0)), "before protection starts");
                Reject(() => f.Guard.ConfirmFirewallSegment(1, Stamp(0)), "has not been armed");
                f.Guard.EnsureHealthy();
                Check(f.Cuts == 0, "Unsegmented behavior changed");
            }
            using(var f = new Fixture(false))
            {
                f.Advance(100);
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(100));
                f.Start(100);
                f.KeepLocalAndExitFresh(100);
                f.Guard.ConfirmFirewallSegment(2, Stamp(28100));
                f.Poll(29999);
                f.Advance(30000);
                Reject(() => f.Guard.ConfirmFirewallSegment(1, Stamp(30000)), "Firewall segment 1 verification expired");
                f.ExpectCut(30000, "Firewall segment 1 verification expired");
                Check(f.Guard.ProtectionTrip == "Firewall1Expired exitAgeMs=1900 localAgeMs=1900 firewall1AgeMs=30000 firewall2AgeMs=1900",
                    "First segment timeout lost its identity");
            }
            using(var f = new Fixture(false))
            {
                f.Advance(100);
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(100));
                f.Start(100);
                f.KeepLocalAndExitFresh(100);
                f.Guard.ConfirmFirewallSegment(1, Stamp(28100));
                f.Poll(30099);
                f.Advance(30100);
                f.ExpectCut(30100, "Firewall segment 2 verification expired");
                Check(f.Guard.ProtectionTrip == "Firewall2Expired exitAgeMs=2000 localAgeMs=2000 firewall1AgeMs=2000 firewall2AgeMs=30000",
                    "Second segment timeout lost its identity");
            }
            using (var f = new Fixture(false))
            {
                f.Advance(100);
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(100));
                f.Start(100);
                f.RequestAt(4100, 1);
                f.Advance(5800);
                f.Guard.ConfirmFirewallSegment(1, Stamp(200));
                f.LocalOk(5800);
                f.Advance(8800);
                f.Guard.ConfirmFirewallSegment(2, Stamp(5900));
                f.LocalOk(8800);
                f.Advance(11900);
                f.Guard.ConfirmFirewallSegment(1, Stamp(8900));
                f.LocalOk(11900);
                f.Poll(12500);
                var proof = Proof(10600);
                proof.Attempts = 3;
                proof.AttemptHistory = "TLS.Timeout,TCP.Timeout,Policy.Verified";
                f.Reply(proof);
                f.Accepted(2);
                // The third attempt's start, not the recovery time, sets the cadence.
                f.RequestAt(14600, 2);
                f.Reply(Proof(14600));
                f.Accepted(3);
            }
            // A pending read cannot lengthen the other group's clock or start after expiry.
            foreach (int segment in new[] { 0, 1, 2 })
            using (var f = new Fixture(false))
            {
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                f.Start(0);
                f.Guard.MarkLive();
                f.KeepLocalAndExitFresh(0);
                f.Guard.EnterFirewall("QueueRead");
                if (segment != 0) f.Guard.BeginFirewallRead(segment);
                Check(f.Guard.FirewallRemainingMs() == 2000, "Another group received extra time");
                f.Advance(30000);
                Reject(() => f.Guard.BeginFirewallRead(0), "verification expired");
                f.ExpectCut(30000, segment == 1 ? "segment 2 verification expired" : "segment 1 verification expired");
            }
            foreach (int group in new[] { 1, 2 })
            using (var f = new Fixture(false))
            {
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                f.Start(0);
                f.Guard.MarkLive();
                f.KeepLocalAndExitFresh(0);
                f.Guard.ConfirmFirewallSegment(3 - group, Stamp(28000));
                f.Guard.BeginFirewallRead(group);
                Check(f.Guard.FirewallRemainingMs() == 17000, "Incorrect remaining time");
                f.Poll(35000);
                f.Guard.BeginFirewallRead(group);
                Check(f.Guard.FirewallRemainingMs() == 10000, "Restarting a read bought more time");
                f.Poll(44999);
                f.Advance(45000);
                Reject(() => f.Guard.ConfirmFirewallSegment(group, Stamp(28000)), "verification expired");
                f.ExpectCut(45000, "segment " + group + " verification expired");
            }
            // A delayed first firewall renewal must stay within the allowed window.
            // Exercise each possible integer millisecond of peer slack.
            using (var f = new Fixture(false))
            {
                f.Guard.ArmFirewallSegments(Stamp(0),Stamp(0));
                f.Start(0);
                f.Guard.MarkLive();
                Reject(() => f.Guard.FinishObservation(), "No active diagnostic");
                for (int ms = 0; ms < 30000; ms++)
                {
                    f.Advance(ms);
                    int first = f.Guard.PlanLocalFirewallRead(1);
                    int second = f.Guard.PlanLocalFirewallRead(2);
                    Check(first == (ms >= 15000 ? 0 : 1) && second == (ms >= 15000 ? 0 : 2),
                          "Incorrect local group selection");
                    Check(f.Guard.FirewallRemainingMs() == (int)((Stamp(30000)-Stamp(ms))*1000L/Stopwatch.Frequency),
                          "Planning changed a deadline");
                }
            }
            using (var f = new Fixture(false))
            {
                f.Guard.ArmFirewallSegments(Stamp(0),Stamp(0));
                f.Start(0);
                f.Guard.MarkLive();
                f.Advance(14000);
                f.Guard.BeginFirewallRead(1);
                f.Guard.ConfirmFirewallSegment(1,Stamp(12000));
                f.Advance(17000);
                Check(f.Guard.PlanLocalFirewallRead(2) == 2 && f.Guard.PlanLocalFirewallRead(1) == 0,
                      "Selection must depend on the peer, not the oldest start");
            }
            using (var f = new Fixture(false))
            {
                // A diagnostic cannot own a real job. Exercise its finalization
                // with the deterministic fixture clock instead of the network.
                typeof(SessionProtection).GetField("observationOnly", System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.NonPublic).SetValue(f.Guard, true);
                f.Guard.ArmFirewallSegments(Stamp(0),Stamp(0));
                f.Start(0);
                f.Guard.MarkLive();
                f.Guard.BeginFirewallRead(0);
                f.KeepLocalAndExitFresh(0);
                f.Poll(35000);
                f.Guard.FinishObservation();
                Check(f.Cuts == 0 && f.Guard.Failure == null && f.Guard.FirewallStopping,
                      "Finishing the observation incorrectly shortened a live read");
                Reject(() => f.Guard.FinishObservation(), "No active diagnostic");
            }
            using (var f = new Fixture(false))
            {
                f.Advance(4589);
                f.Guard.ArmFirewallSegments(Stamp(0), Stamp(4236));
                f.Start(4589, 4236);
                f.RequestAt(8589, 1);
                f.Poll(13027);
                f.Guard.EnsureHealthy();
                Check(f.Cuts == 0, "Earlier 13.027 s cutoff recurred");
                f.Reply(Proof(8589));
                f.Accepted(2);
                f.Guard.ConfirmFirewallSegment(1, Stamp(5000));
                f.LocalOk(13027);
                Check(f.Cuts == 0, "Slow first renewal failed");
            }
            foreach (int invalidStart in new[] {99, 100, 201})
            {
                using(var f = new Fixture(false))
                {
                    f.Advance(100);
                    f.Guard.ArmFirewallSegments(Stamp(0), Stamp(0));
                    f.Start(100);
                    f.Guard.ConfirmFirewallSegment(1, Stamp(100));
                    f.Advance(200);
                    Reject(() => f.Guard.ConfirmFirewallSegment(1, Stamp(invalidStart)), "invalid start time");
                    f.ExpectCut(200, "invalid start time");
                }
            }
            using(var f = new Fixture())
            {
                const int loops = 20000;
                f.LocalOk(1);
                Stopwatch timer = Stopwatch.StartNew();
                for(int i=0; i<loops; i++) { f.Guard.EnsureHealthy(); f.LocalOk(1); }
                timer.Stop();
                Check(f.Count == 0 && f.Cuts == 0, "Health polling produced extra network checks");
                return String.Format("PASS {0} offline assertions. {1} in-memory EnsureHealthy + ConfirmLocal pairs in {2:F2} ms ({3:F2} us/pair). Excludes network and OS inventory.",
                    checks, loops, timer.Elapsed.TotalMilliseconds, timer.Elapsed.TotalMilliseconds * 1000 / loops);
            }
        }
    }
}
"@
$combined = (@($imports | Sort-Object -Unique) + @($units) + @($tests)) -join [Environment]::NewLine
Add-Type -TypeDefinition $combined -ReferencedAssemblies 'System.dll','System.Core.dll','System.Web.Extensions.dll'
[ClaudeGuardNative.OfflineProtectionTest]::Run()

# Execute the production local polling loop with synthetic dependencies.
$tree = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'NativeGuard.ps1'), [ref]$null, [ref]$null)
$loop = @($tree.FindAll({param($node)
    $node -is [Management.Automation.Language.DoWhileStatementAst] -and
        $node.Extent.Text.Contains('$Protection.ConfirmLocal(')
}, $true))
if ($loop.Count -ne 1) { throw 'Expected one local session monitoring loop.' }
$poll = [scriptblock]::Create($loop[0].Extent.Text)

function Test-OfflinePolling([bool]$reject) {
    $run = @{contracts=0; local=0; active=0; rechecks=0; started=0L; ended=$false}
    $ParallelOwner = $StudioStopRequested = $null
    $Cli = $true
    $exitPolicy = @{Enabled=$true}
    $state = @{OwnerSid='fixture';VpnGuid=[guid]::NewGuid();Rules=@('rule')}
    $rules = 'rule'
    $context = @{Inventory=@{Programs=@('fixture')}; Vpn=@{ifIndex=7;InterfaceGuid=$state.VpnGuid}}
    $firewallContract = 'fixture'
    $inventoryClock = [Diagnostics.Stopwatch]::StartNew()
    $inventoryRefreshSec = 10
    $cliJob = [pscustomobject]@{}
    $cliJob | Add-Member ScriptMethod GetActiveProcessCount { $run.active++; [int]($run.active -le 8) }
    $cliJob | Add-Member ScriptMethod StopAndConfirm {}
    $started = [pscustomobject]@{ExitCode=0;HasExited=$true}
    $started | Add-Member ScriptMethod WaitForExit { $true }
    $Protection = [pscustomobject]@{Sequence=1;LastVerified=$null}
    $Protection | Add-Member ScriptMethod EnsureHealthy {}
    $Protection | Add-Member ScriptMethod MarkEnded { $run.ended = $true }
    $Protection | Add-Member ScriptMethod ConfirmLocal {param($time,$address,$index,$binding,$recheck)
        if ($run.contracts -ne $run.local+1 -or $time -ne $run.started -or
            $address -cne 'fixture' -or $index -ne 7 -or $binding -cne [string]$state.VpnGuid) {
            throw 'Missing or invalid local evidence.'
        }
        if ($recheck) { $run.rechecks++ }
        $run.local++
    }
    function Get-GuardNativeClientProcesses {}
    function Get-GuardOwnedObservation {}
    function Assert-GuardNoDailyPolicy {}
    function Read-GuardNativeState { $state }
    function Get-GuardNativeContext { $context }
    function Get-GuardExitPolicy { $exitPolicy }
    function Get-GuardAdapterIpv4 { 'fixture' }
    function Publish-GuardMonitoring {}
    function Wait-GuardMonitorTick { $run.local -eq 4 }
    function Start-GuardCoverageRead { throw 'Local polling started a firewall read.' }
    function Assert-GuardLiveCoverage { throw 'Local polling waited for firewall evidence.' }
    function Get-GuardMonitorContract($saved,$current) {
        if ($saved -ne $state -or $current -ne $context) { throw 'Incorrect local contract inputs.' }
        $run.started = $localPollStart
        $run.contracts++
        if ($reject -and $run.contracts -eq 3) { return 'changed' }
        'fixture'
    }
    try { & $poll }
    catch {
        if (!$reject -or $_.Exception.Message -cne 'The firewall requirements changed during the protected session.' -or
            $run.local -ne 2 -or $run.contracts -ne 3) { throw }
        return
    }
    if ($reject -or !$run.ended -or $run.local -ne 8 -or $run.contracts -ne 8 -or $run.rechecks -ne 1) {
        throw 'Unexpected local monitoring result.'
    }
}
Test-OfflinePolling $false
Test-OfflinePolling $true
'PASS offline local polling continues without firewall reads and rejects a changed contract.'
