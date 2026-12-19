using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // Four seconds is a sampling cadence, never a fresh allowance after a failed request.
    // Evidence clocks use elapsed time from the START of their last successful observation.
    // A dedicated thread can cut the job even when DNS, HTTPS, WMI or the UI is stuck.
    public sealed class SessionProtection : IDisposable
    {
        public const int SampleMilliseconds = 4000;
        // A stalled reader or probe cannot hold a live session open indefinitely.
        // Normal probes still start every four seconds. A conclusive failure or
        // exhausted attempt limit still cuts the session before this backstop.
        public const int EvidenceMilliseconds = 30000;
        public const int LocalEvidenceMilliseconds = 30000;
        private const int AdmissionFirewallMilliseconds = 13000;
        private const int FirewallIdleMilliseconds = 30000;
        public const int FirewallEvidenceMilliseconds = 45000;
        private int firewallReadMask;
        private long firewallSlowRecoveries;
        private bool splitFirewall;
        private long firstLaneStart, secondLaneStart;

        public bool FirewallLanesActive { get { lock (gate) return splitFirewall; } }

        // Let an in-flight Windows query finish before competing for another
        // turn. The wait is measured from this group's last verified START.
        // Leave at least nine seconds for dispatch before the idle deadline.
        private const int LaneTurnMilliseconds = 21000;
        private const int ProgressLimitMilliseconds = 50000;
        private int laneProfiles, turnOwner;
        private long turnExpires;
        public int FirewallTurnWaitMs(int segment)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            lock (gate)
            {
                if (!splitFirewall || !running || !live || closing || failure != null ||
                    (firewallReadMask & segment) != 0) return 0;
                long t = now();
                long prior = segment == 1 ? lastFirewallFirst : lastFirewallSecond;
                long left = prior + Ticks(LaneTurnMilliseconds) - t;
                if (left <= 0) return 0;
                int other = 3 - segment;
                if ((firewallReadMask & other) != 0)
                {
                    // A reader already waiting gets the next turn. A stopped
                    // waiter cannot hold the slot for more than a few polls.
                    turnOwner = segment;
                    turnExpires = t + Ticks(250);
                }
                else if (turnOwner != other || t >= turnExpires)
                {
                    // Keep the turn through a short preflight. A reservation
                    // grants no credit and cannot start or renew a check.
                    turnOwner = segment;
                    turnExpires = t + Ticks(1000);
                    return 0;
                }
                return Math.Max(1, (int)Math.Min(50L, left * 1000L / Stopwatch.Frequency));
            }
        }

        // Only the current direct read can report freshly validated profiles.
        // This transition does not confirm any rule or move either proof clock.
        public void FirewallLaneProfilesChecked(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            Cause cause;
            long t;
            lock (gate)
            {
                if (!splitFirewall || !running || !live || closing || failure != null)
                    throw new InvalidOperationException(failure ?? "Protection stopped.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && ((firewallReadMask & segment) == 0 || (laneProfiles & segment) != 0 ||
                    started != (segment == 1 ? firstLaneStart : secondLaneStart) || started > t ||
                    Expired(started, t, FirewallIdleMilliseconds)))
                    cause = Cause.FirewallInvalid;
                if (cause == Cause.None)
                {
                    laneProfiles |= segment;
                    return;
                }
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }


        // The groups can enter their profile checks independently. Do not
        // interleave two expensive filter walks on a busy shared provider
        // when the earlier walk can finish first. Waiting consumes the new
        // read's own budget and can neither start nor renew an observation.
        private const int PeerStartupMilliseconds = 3000;
        private const int FilterReserveMilliseconds = 20000;
        private int filtering;

        public int FirewallFilterWaitMs(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            lock (gate)
            {
                if (!splitFirewall || !running || !live || closing || failure != null ||
                    (laneProfiles & segment) == 0 || (filtering & segment) != 0 ||
                    started != (segment == 1 ? firstLaneStart : secondLaneStart))
                    throw new InvalidOperationException(failure ?? "No verified profile for this filter read.");
                long t = now();
                int other = 3 - segment;
                if ((filtering & other) != 0 && (segment == 1 ? secondLaneStart : firstLaneStart) < started)
                {
                    long proof = segment == 1 ? lastFirewallFirst : lastFirewallSecond;
                    // Reserve the same service time against both deadlines.
                    long release = Math.Min(started + Ticks(FirewallIdleMilliseconds),
                        proof + Ticks(FirewallLimit(segment))) - Ticks(FilterReserveMilliseconds);
                    if (t < release)
                        return Math.Max(1, (int)Math.Min(50L, (release - t) * 1000L / Stopwatch.Frequency));
                }
                filtering |= segment;
                return 0;
            }
        }

        public void FirewallFiltersRead(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            lock (gate)
            {
                if ((filtering & segment) == 0 || started != (segment == 1 ? firstLaneStart : secondLaneStart))
                    throw new InvalidOperationException("Mismatched firewall filter completion.");
                filtering &= ~segment;
            }
        }

        // Promote only a completed, fresh, live full pass. A handoff or a
        // queued worker never marks either group as in progress.
        public void EnableFirewallLanes()
        {
            Cause cause;
            long t;
            lock (gate)
            {
                if (splitFirewall || !running || !live || closing || failure != null ||
                    !firewallSegmentsArmed || firewallReadMask != 0 || fullOk == 0 ||
                    lastFirewallFirst != lastFirewallSecond)
                    throw new InvalidOperationException(failure ?? "A live full firewall verification is required.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None) { splitFirewall = true; return; }
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        // Keep one outstanding provider read per group. Its actual start is
        // also the unique receipt. The other reader owns its own bit and clock.
        public long BeginFirewallLane(int segment)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            Cause cause;
            long t;
            lock (gate)
            {
                if (!splitFirewall || !running || !live || closing || failure != null ||
                    (firewallReadMask & segment) != 0)
                    throw new InvalidOperationException(failure ?? "No available firewall lane.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && t <= (segment == 1 ? lastFirewallFirst : lastFirewallSecond))
                    cause = Cause.FirewallInvalid;
                if (cause == Cause.None)
                {
                    if (turnOwner == segment) turnOwner = 0;
                    if (segment == 1) firstLaneStart = t; else secondLaneStart = t;
                    firewallReadMask |= segment;
                    Monitor.Pulse(gate);
                    return t;
                }
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        public void ConfirmFirewallLane(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            ConfirmFirewall(segment, started, true);
        }

        // A queued check is idle. A blocked profile check, prepared request
        // or serial read keeps its normal limit. A direct read already past
        // profiles gets at most five more seconds, and only while a result
        // younger than the unchanged acceptance age can still arrive.
        private int FirewallLimit(int group)
        {
            if (!live || (firewallReadMask & group) == 0) return FirewallIdleMilliseconds;
            if (!splitFirewall || (laneProfiles & group) == 0) return FirewallEvidenceMilliseconds;
            long gap = group == 1 ? firstLaneStart - lastFirewallFirst : secondLaneStart - lastFirewallSecond;
            long freshUntil = FirewallIdleMilliseconds + gap * 1000L / Stopwatch.Frequency;
            return (int)Math.Max(FirewallEvidenceMilliseconds, Math.Min(ProgressLimitMilliseconds, freshUntil));
        }

        private long FirewallDue()
        {
            return Math.Min(lastFirewallFirst + Ticks(FirewallLimit(1)),
                            lastFirewallSecond + Ticks(FirewallLimit(2)));
        }

        // An idle peer cannot borrow the active group's deadline. If less
        // than a normal slow pass remains, start real work on both groups.
        // Selection by itself never renews a proof or changes a deadline.
        public int PlanLocalFirewallRead(int proposed)
        {
            if (proposed != 1 && proposed != 2) throw new ArgumentOutOfRangeException("proposed");
            lock (gate)
            {
                if (!running || !live || closing || failure != null || !firewallSegmentsArmed || splitFirewall || firewallReadMask != 0)
                    throw new InvalidOperationException(failure ?? "No idle pair of firewall proofs.");
                const int peerReserveMilliseconds = 15000;
                long peerStart = proposed == 1 ? lastFirewallSecond : lastFirewallFirst;
                return now() - peerStart >= Ticks(FirewallIdleMilliseconds - peerReserveMilliseconds) ? 0 : proposed;
            }
        }

        public void BeginFirewallRead(int segment)
        {
            if (segment < 0 || segment > 2) throw new ArgumentOutOfRangeException("segment");
            Cause cause;
            long t;
            lock (gate)
            {
                if (splitFirewall || !running || !live || closing || failure != null || !firewallSegmentsArmed)
                    throw new InvalidOperationException(failure ?? "No serial firewall verifier.");
                t = now();
                // Never start or broaden a read after an existing deadline.
                cause = Timeout(t);
                if (cause == Cause.None)
                {
                    firewallReadMask = segment == 0 ? 3 : segment;
                    Monitor.Pulse(gate);
                    return;
                }
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }
        private readonly object gate = new object();
        private readonly CancellationTokenSource stop = new CancellationTokenSource();
        private readonly List<SafeWaitHandle> adopted = new List<SafeWaitHandle>();
        private readonly Func<long> now;
        private readonly Func<CancellationToken, Task<ExitProbeResult>> fixture;
        private readonly Action fixtureStop;
        private readonly ExitProbe.MonitorTransport fixtureTransport;
        private bool companionInvalidated;
        private long companionStarted, companionReplaced, companionDenied;
        private ExitProbeResult last;
        private ExitProbeResult rejected;
        private volatile ExitProbe.Progress inFlight;
        private volatile ExitProbe.Progress.Frame localStep;
        private volatile bool firewallMissing;
        private long firstOk, secondOk, fullOk;
        private int maxFirstGap, maxSecondGap, maxFirewallRead, maxProcessRead;
        private long directPasses, approvedPasses;
        private int maxPreparedWait, maxDirectCheck, maxApprovedCheck;

        // A fresh peer still needs a new runspace, modules and a contract
        // check. Keep the verified serial path when that start is too close.
        public bool CanStartFirewallPeer()
        {
            return FirewallRemainingMs() > PeerStartupMilliseconds;
        }

        public int FirewallRemainingMs()
        {
            lock (gate)
            {
                if (!running || closing || failure != null || !firewallSegmentsArmed) return 0;
                long due = FirewallDue();
                return (int)Math.Max(0L, Math.Min((long)FirewallEvidenceMilliseconds,
                    (due - now()) * 1000L / Stopwatch.Frequency));
            }
        }

        // The inactive group can have a shorter deadline than a full check.
        // Budget the handoff against BOTH clocks, without arming any new read.
        // Only a reader may change its active bit. Neither clock is renewed here.
        public int PreparedWaitBudgetMs()
        {
            lock (gate)
            {
                if (!running || !live || closing || failure != null || !firewallSegmentsArmed || splitFirewall || firewallReadMask == 0)
                    return 0;
                long t = now();
                long fullDue = Math.Min(lastFirewallFirst, lastFirewallSecond) + Ticks(FirewallEvidenceMilliseconds);
                // The five additional seconds belong to full verification and the second contract check.
                // Never spend the extra time waiting for the same background request.
                long handoff = Math.Min(FirewallDue() - Ticks(500), fullDue - Ticks(19000));
                return (int)Math.Max(0L, Math.Min(15000L, (handoff - t) * 1000L / Stopwatch.Frequency));
            }
        }

        private string preparedResult = "";
        private long preparedLateOk, preparedFallbacks, directOnlyReads;
        // A healthy peer must never overwrite the stage recorded for a
        // slow group. These diagnostics are independent of the proof clocks.
        private sealed class FirewallTrace
        {
            internal Thread Reader;
            internal long Queue, Direct, Validated, Recheck;
            internal int Ordinal;
            internal ExitProbe.Progress.Frame Step;
        }
        private readonly FirewallTrace serialTrace = new FirewallTrace();
        private readonly FirewallTrace firstTrace = new FirewallTrace();
        private readonly FirewallTrace secondTrace = new FirewallTrace();

        public void BindFirewallTrace(int group)
        {
            if (group != 1 && group != 2) throw new ArgumentOutOfRangeException("group");
            lock (gate)
            {
                if (!splitFirewall || closing || failure != null) return;
                FirewallTrace trace = group == 1 ? firstTrace : secondTrace;
                trace.Reader = Thread.CurrentThread;
                trace.Queue = now();
                trace.Ordinal = 1;
                trace.Step = new ExitProbe.Progress.Frame { Stage = "QueueRead", Start = trace.Queue };
            }
        }

        private FirewallTrace ReaderTrace()
        {
            if (splitFirewall && Thread.CurrentThread == firstTrace.Reader) return firstTrace;
            if (splitFirewall && Thread.CurrentThread == secondTrace.Reader) return secondTrace;
            return serialTrace;
        }
        private string interruptedFirewallTiming = "";
        internal string InterruptedFirewallTiming { get { lock (gate) return interruptedFirewallTiming; } }
        public string PreparedResult { get { lock (gate) return preparedResult; } }

        public void RecordPreparedResult(string result, int segment, int elapsed, int budget)
        {
            lock (gate)
            {
                if (!live || closing || failure != null || elapsed < 0 || budget < 0 || segment < 0 || segment > 2) return;
                if (result == "Verified")
                {
                    if (elapsed >= (segment == 0 ? 6000 : 8000)) ++preparedLateOk;
                }
                else if (result == "Skipped") ++directOnlyReads;
                else ++preparedFallbacks;
                preparedResult = String.Format(CultureInfo.InvariantCulture, "{0}/{1}/{2}/{3}",
                    segment, result, Math.Min(999999, elapsed), Math.Min(15000, budget));
            }
        }

        public void RecordFirewallRead(string source, long queued, long started)
        {
            lock (gate)
            {
                long t = now();
                if (!live || closing || failure != null || started <= 0 || started > t) return;
                if (source == "Direct")
                {
                    directPasses++;
                    maxDirectCheck = Math.Max(maxDirectCheck, GapMs(started, t));
                }
                else if (source == "Approved")
                {
                    approvedPasses++;
                    maxApprovedCheck = Math.Max(maxApprovedCheck, GapMs(started, t));
                }
                maxPreparedWait = Math.Max(maxPreparedWait, GapMs(queued, started));
            }
        }

        public bool FirewallStopping { get { return !live || failure != null || Volatile.Read(ref disposed) != 0; } }
        public bool FirewallScopeMissing { get { return firewallMissing; } }
        public void EnterFirewall(string stage)
        {
            long stamp = now();
            lock (gate)
            {
                if (failure != null || closing) return;
                FirewallTrace trace = ReaderTrace();
                if (stage == "QueueRead" || (trace.Queue == 0 && stage == "Rules"))
                {
                    ++trace.Ordinal;
                    trace.Queue = stamp;
                    trace.Direct = trace.Validated = trace.Recheck = 0;
                    preparedResult = "";
                }
                if (stage == "DirectProfiles") trace.Direct = stamp;
                if (stage == "DirectValidate") trace.Validated = stamp;
                if (stage == "Rules" && trace.Direct != 0) trace.Recheck = stamp;
                trace.Step = new ExitProbe.Progress.Frame { Stage = stage, Start = stamp };
            }
        }
        // This worker can initiate shutdown even while the owner is blocked in WMI.
        public void RejectFirewall(bool missing)
        {
            lock (gate)
            {
                if (FirewallStopping) return;
                companionInvalidated = true;
            }
            if (missing) firewallMissing = true;
            Trip(Cause.FirewallCoverage, null, now(), true);
        }
        public void EnterLocal(string stage)
        {
            long at = now();
            var previous = localStep;
            if (previous != null && previous.Stage == "Processes")
                Interlocked.Exchange(ref maxProcessRead, Math.Max(maxProcessRead, GapMs(previous.Start, at)));
            localStep = new ExitProbe.Progress.Frame { Stage = stage, Start = at };
        }
        internal ExitProbe.Progress.Frame InterruptedProbe { get; private set; }
        internal string InterruptedStep { get { return InterruptedProbe == null ? "" : InterruptedProbe.Token(tripTime); } }
        private ExitPolicy policy;
        private string address, interfaceId, openingIp, openingCountry;
        private int index;
        private long lastLocal, lastRemote, requestedAt;
        private long lastFirewallFirst, lastFirewallSecond;
        private bool firewallSegmentsArmed;
        private bool running, closing;
        private int disposed;
        private volatile string failure;
        private enum Cause
        {
            None, ExitExpired, LocalExpired, Firewall1Expired, Firewall2Expired,
            LocalInvalid, BindingChanged, FirewallInvalid, ExitInterrupted, ExitRejected,
            ExitUnverified, ExitStale, MonitorError, FirewallCoverage, RouteChanged,
            ProxyChanged, ProcessIdentity, PolicyChanged, TimeZoneChanged, LocalCheckFailed
        }
        private Cause tripCause;
        private long tripTime;
        private Thread thread;
        private CliProcessJob job;
        private bool cutoffFailed;
        private long sequence;
        // The admission monitor starts while the client is still suspended. A
        // rejected admission is not a live cutoff. Only the owner marks handoff.
        private volatile bool live;
        private volatile bool wasLive;
        public void MarkLive() { wasLive = true; live = true; }

        // Aggregate accepted live checks in memory. The launch owner reads the
        // final counters after monitoring ends. No network or file I/O in Watch.
        private long okCount, secondTry, thirdTry, totalLatency, overThree, localCount, groupCount;
        private int maxLatency, maxExitGap, maxLocalGap, maxGroupGap;
        private static int GapMs(long start, long end)
        {
            return (int)Math.Max(0L, Math.Min(999999L, (end - start) * 1000L / Stopwatch.Frequency));
        }
        internal string TimingSummary()
        {
            if (!wasLive || fixtureStop != null) return "";
            lock (gate)
            {
                return String.Format(CultureInfo.InvariantCulture,
                    "exitOk={0} secondTry={1} thirdTry={2} over3s={3} meanOkMs={4} maxOkMs={5} maxExitGapMs={6} localOk={7} maxLocalGapMs={8} firewallOk={9} maxFirewallGapMs={10} firewall1Ok={11} firewall2Ok={12} fullReads={13} maxFirewall1GapMs={14} maxFirewall2GapMs={15} maxFirewallReadMs={16} maxProcessScanMs={17} directOk={18} approvedOk={19} maxPreReadMs={20} maxDirectMs={21} maxApprovedMs={22} slowFirewallRecoveries={23} companionStarted={24} companionReplaced={25} companionDenied={26}",
                    okCount, secondTry, thirdTry, overThree, okCount == 0 ? -1 : totalLatency / okCount,
                    okCount == 0 ? -1 : maxLatency, okCount == 0 ? -1 : maxExitGap, localCount,
                    localCount == 0 ? -1 : maxLocalGap, groupCount, groupCount == 0 ? -1 : maxGroupGap,
                    firstOk, secondOk, fullOk, firstOk == 0 ? -1 : maxFirstGap, secondOk == 0 ? -1 : maxSecondGap,
                    groupCount == 0 ? -1 : maxFirewallRead, maxProcessRead, directPasses, approvedPasses,
                    maxPreparedWait, maxDirectCheck, maxApprovedCheck, firewallSlowRecoveries,
                    companionStarted, companionReplaced, companionDenied)
                    + String.Format(CultureInfo.InvariantCulture, " latePreparedOk={0} preparedFallbacks={1} directOnlyReads={2}", preparedLateOk, preparedFallbacks, directOnlyReads);
            }
        }
        public void MarkEnded()
        {
            // Emergency cutoff can itself cause the owner to observe an empty job.
            lock (gate) { if (failure == null) live = false; }
        }

        private readonly object publication = new object();
        private bool finalPublished;
        internal Func<string, bool> Alert { get; set; }
        internal string TripId { get; private set; }
        internal bool TripLogged { get; private set; }
        internal string TripProxy { get; private set; }

        private void PublishTrip(string status)
        {
            // The reporting lock is independent of the deadline lock. The owner
            // may finish confirmation before the emergency thread has reported.
            if (!live || Alert == null) return;
            lock (publication)
            {
                if (finalPublished) return;
                if (status != "Pending") finalPublished = true;
                try
                {
                    if (TripId == null) TripId = Guid.NewGuid().ToString("N");
                    bool recorded = Alert(status);
                    if (finalPublished) TripLogged = recorded;
                }
                catch { } // Diagnostics cannot affect shutdown or its result.
            }
        }

        // Called only after the owner has attempted shutdown. A local check can
        // fail without triggering the independent deadline thread.
        public void ReportShutdown(string status, string reason, long detectedAt, string proxy)
        {
            if (!live || (status != "Confirmed" && status != "Unconfirmed")) return;
            lock (gate)
            {
                if (tripCause == Cause.None)
                {
                    switch (reason)
                    {
                        case "FirewallCoverage": tripCause = Cause.FirewallCoverage; break;
                        case "RouteChanged": tripCause = Cause.RouteChanged; break;
                        case "ProxyChanged": tripCause = Cause.ProxyChanged; TripProxy = proxy; break;
                        case "ProcessIdentity": tripCause = Cause.ProcessIdentity; break;
                        case "PolicyChanged": tripCause = Cause.PolicyChanged; break;
                        case "TimeZoneChanged": tripCause = Cause.TimeZoneChanged; break;
                        default: tripCause = Cause.LocalCheckFailed; break;
                    }
                    tripTime = detectedAt;
                    InterruptedProbe = localStep;
                }
            }
            PublishTrip(status);
        }

        internal SessionProtection() { now = Stopwatch.GetTimestamp; }

        // A separate installed diagnostic can exercise the real timers and
        // transport without receiving a process handle or a client job.
        private readonly bool observationOnly;
        private SessionProtection(bool observe) : this() { observationOnly = observe; }
        internal static SessionProtection CreateObservation() { return new SessionProtection(true); }

        // Complete a client-free observation against the LIVE deadlines.
        // A real client cannot use this method to stop its watchdog.
        public void FinishObservation()
        {
            Cause cause;
            long t;
            lock (gate)
            {
                if (!observationOnly || !running || !live || closing || failure != null)
                    throw new InvalidOperationException(failure ?? "No active diagnostic monitor.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None)
                {
                    closing = true;
                    live = false;
                    Monitor.PulseAll(gate);
                    return;
                }
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        public long[] ObservationCounters()
        {
            if (!observationOnly) throw new InvalidOperationException("Not a diagnostic monitor.");
            lock (gate)
            {
                long t = now();
                return new long[] { firstOk, secondOk, directPasses, preparedLateOk, localCount, okCount,
                    GapMs(lastFirewallFirst, t), GapMs(lastFirewallSecond, t), GapMs(lastLocal, t), GapMs(lastRemote, t),
                    maxFirstGap, maxSecondGap, maxLocalGap, maxExitGap, preparedFallbacks };
            }
        }
        // The internal constructor allows deterministic clock and transport tests, never a user option.
        internal SessionProtection(Func<long> clock, Func<CancellationToken,Task<ExitProbeResult>> sample, Action cut)
            : this(clock, sample, cut, null) { }

        internal SessionProtection(Func<long> clock, Func<CancellationToken,Task<ExitProbeResult>> sample, Action cut,
            ExitProbe.MonitorTransport transport)
        {
            if (clock == null || (sample == null) == (transport == null) || cut == null)
                throw new ArgumentNullException();
            now = clock;
            fixture = sample;
            fixtureStop = cut;
            fixtureTransport = transport;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(SafeWaitHandle process, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeWaitHandle process, uint milliseconds);

        private static long Ticks(int ms) { return Stopwatch.Frequency * ms / 1000; }
        private static bool Expired(long stamp, long t, int limit = EvidenceMilliseconds)
        {
            return stamp <= 0 || t < stamp || t - stamp >= Ticks(limit);
        }
        public string Failure { get { lock (gate) return failure; } }
        // No formatting or I/O on the cutoff path. All four clocks freeze on failure.
        private int AgeAtTrip(long stamp)
        {
            if (stamp <= 0 || stamp > tripTime) return -1;
            return (int)Math.Min(999999.0, (tripTime - stamp) * 1000.0 / Stopwatch.Frequency);
        }
        public string ProtectionTrip
        {
            get
            {
                lock (gate)
                {
                    if (tripCause == Cause.None) return "";
                    return String.Format(CultureInfo.InvariantCulture,
                        "{0} exitAgeMs={1} localAgeMs={2} firewall1AgeMs={3} firewall2AgeMs={4}",
                        tripCause, AgeAtTrip(lastRemote), AgeAtTrip(lastLocal),
                        AgeAtTrip(lastFirewallFirst), AgeAtTrip(lastFirewallSecond));
                }
            }
        }
        public bool CutoffFailed { get { lock (gate) return cutoffFailed; } }
        public ExitProbeResult Rejected { get { lock (gate) return rejected; } }
        public ExitProbeResult LastVerified { get { lock (gate) return last; } }
        public long Sequence { get { lock (gate) return sequence; } }

        // A project is always data. Only the suspended child gets this working directory.
        private string requestedWorkspace;
        internal void BindWorkspace(string directory)
        {
            if (requestedWorkspace != null || running || closing)
                throw new InvalidOperationException("The CLI working folder is already bound.");
            requestedWorkspace = CliWorkspace.ResolveLocalDirectory(directory);
        }
        public bool WorkspaceRequested { get { return requestedWorkspace != null; } }
        public string ResolveWorkspace(string directory)
        {
            if (String.IsNullOrEmpty(directory))
                throw new InvalidOperationException("The selected working folder was lost. Choose it again.");
            string path = CliWorkspace.ResolveLocalDirectory(directory);
            if (requestedWorkspace != null &&
                !String.Equals(requestedWorkspace, path, StringComparison.Ordinal))
                throw new InvalidOperationException("The selected working folder changed. Choose it again.");
            return path;
        }

        // Ownership of an already verified process handle is transferred to this monitor.
        // No process search by name, PID alone or guessed descendants is permitted here.
        public void TrackAdopted(SafeWaitHandle handle)
        {
            if (handle == null || handle.IsInvalid || handle.IsClosed) throw new ArgumentException("Missing process handle.");
            lock (gate)
            {
                if (observationOnly || closing || failure != null || job != null)
                {
                    handle.Dispose();
                    throw new InvalidOperationException("Guard cannot attach another process.");
                }
                for (int k = adopted.Count - 1; k >= 0; --k)
                {
                    if (WaitForSingleObject(adopted[k], 0) != 0) continue;
                    adopted[k].Dispose();
                    adopted.RemoveAt(k);
                }
                adopted.Add(handle);
            }
        }

        // The caller supplies the start times of two independently verified reads, in order.
        public void ArmFirewallSegments(long firstStarted, long secondStarted)
        {
            lock (gate)
            {
                if (running || closing || failure != null || firewallSegmentsArmed)
                    throw new InvalidOperationException("Firewall segment evidence can only be armed once before protection starts.");
                long t = now();
                if (secondStarted < firstStarted || Expired(firstStarted, t, AdmissionFirewallMilliseconds) || Expired(secondStarted, t, AdmissionFirewallMilliseconds))
                    throw new InvalidOperationException("Initial firewall segment evidence is stale or invalid.");
                lastFirewallFirst = firstStarted;
                lastFirewallSecond = secondStarted;
                firewallSegmentsArmed = true;
            }
        }

        public void Start(CliProcessJob target, ExitPolicy currentPolicy, string localAddress,
            int interfaceIndex, string id, ExitProbeResult initial, long localStart)
        {
            if (initial == null || !initial.Ok || !initial.PolicyAllowed || String.IsNullOrEmpty(initial.Ip)
                || currentPolicy == null || !currentPolicy.Enabled)
                throw new InvalidOperationException("No verified initial exit for this session.");
            var snapshot = ExitPolicyStore.NormalizeAndValidate(currentPolicy);
            if (fixtureStop == null)
            {
                Guid verify;
                if (String.IsNullOrEmpty(localAddress) || !Guid.TryParse(id, out verify) ||
                    verify == Guid.Empty || interfaceIndex <= 0) throw new InvalidOperationException("Missing verified network binding.");
                if (target != null && !target.CreatedRoot) throw new InvalidOperationException("Guarded process is missing.");
            }
            lock (gate)
            {
                if (running || closing || failure != null) throw new InvalidOperationException("Guard protection already used.");
                if (observationOnly)
                {
                    if (target != null || adopted.Count != 0) throw new InvalidOperationException("A diagnostic cannot own a client.");
                }
                else if (fixtureStop == null && ((target == null) == (adopted.Count == 0)))
                    throw new InvalidOperationException("Exactly one verified session scope is required.");
                long t = now();
                if (Expired(initial.AttemptStartedTicks, t) || Expired(localStart, t) ||
                    t - initial.AttemptStartedTicks > Ticks(6500) || t - localStart > Ticks(6500))
                    throw new InvalidOperationException("Prelaunch verification is too old to safely resume the client. Check again.");
                if (FirewallTimeout(t, AdmissionFirewallMilliseconds) != Cause.None)
                    throw new InvalidOperationException("Prelaunch firewall segment verification is too old to safely resume the client. Check again.");
                policy = snapshot;
                job = target;
                address = localAddress;
                index = interfaceIndex;
                interfaceId = id;
                openingIp = initial.Ip;
                openingCountry = initial.Country ?? "";
                last = initial;
                lastLocal = localStart;
                lastRemote = initial.AttemptStartedTicks;
                sequence = 1;
                thread = new Thread(Watch) { IsBackground = true, Name = "Guard session deadline" };
                running = true;
                thread.Start();
            }
        }

        private Cause Timeout(long t)
        {
            if (Expired(lastRemote, t)) return Cause.ExitExpired;
            if (Expired(lastLocal, t, LocalEvidenceMilliseconds)) return Cause.LocalExpired;
            if (!firewallSegmentsArmed) return Cause.None;
            if (Expired(lastFirewallFirst, t, FirewallLimit(1))) return Cause.Firewall1Expired;
            if (Expired(lastFirewallSecond, t, FirewallLimit(2))) return Cause.Firewall2Expired;
            return Cause.None;
        }

        private Cause FirewallTimeout(long t, int limit)
        {
            if (!firewallSegmentsArmed) return Cause.None;
            if (Expired(lastFirewallFirst, t, limit)) return Cause.Firewall1Expired;
            if (Expired(lastFirewallSecond, t, limit)) return Cause.Firewall2Expired;
            return Cause.None;
        }

        private static string Describe(Cause cause)
        {
            switch (cause)
            {
                case Cause.ExitExpired: return "Exit verification expired. Guard stopped the session.";
                case Cause.LocalExpired: return "Local protection verification expired. Guard stopped the session.";
                case Cause.Firewall1Expired: return "Firewall segment 1 verification expired. Guard stopped the session.";
                case Cause.Firewall2Expired: return "Firewall segment 2 verification expired. Guard stopped the session.";
                case Cause.FirewallCoverage: return "The active firewall coverage could not be verified. Guard stopped the session.";
                case Cause.LocalInvalid: return "Local checks did not finish in time.";
                case Cause.BindingChanged: return "The active VPN binding changed.";
                case Cause.FirewallInvalid: return "Firewall segment verification was replayed or had an invalid start time. Guard stopped the session.";
                case Cause.ExitInterrupted: return "The exit check could not finish.";
                case Cause.ExitRejected: return "The verified exit changed or was rejected.";
                case Cause.ExitUnverified: return "The exit was not verified after the allowed attempts.";
                case Cause.ExitStale: return "The exit check is stale.";
                default: return "The independent protection monitor failed.";
            }
        }

        public void EnsureHealthy()
        {
            Cause cause;
            long t;
            lock (gate)
            {
                if (!running || closing) throw new InvalidOperationException("Protection is not running.");
                if (failure != null) throw new InvalidOperationException(failure);
                t = now();
                cause = Timeout(t);
            }
            if (cause == Cause.None) return;
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        // The caller supplies the start of a *complete* successful local poll, never a heartbeat.
        public void ConfirmLocal(long started, string verifiedLocal, int verifiedIndex, string verifiedId, bool recheck)
        {
            Cause cause;
            long t;
            lock (gate)
            {
                if (!running || closing || failure != null) throw new InvalidOperationException(failure ?? "Protection stopped.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && (started < lastLocal || Expired(started,t, LocalEvidenceMilliseconds)))
                    cause = Cause.LocalInvalid;
                if (cause == Cause.None && (verifiedIndex != index || !String.Equals(verifiedLocal, address, StringComparison.Ordinal) ||
                    String.IsNullOrWhiteSpace(verifiedId) || !String.Equals(verifiedId.Trim('{','}'), interfaceId.Trim('{','}'), StringComparison.OrdinalIgnoreCase)))
                    cause = Cause.BindingChanged;
                if (cause == Cause.None)
                {
                    if (live) { ++localCount; maxLocalGap = Math.Max(maxLocalGap, GapMs(lastLocal, t)); }
                lastLocal = started;
                    // Repeated notifications for the same verified binding must not
                    // invalidate all outstanding responses during a route notification burst.
                    if (recheck && requestedAt == 0) requestedAt = t;
                    Monitor.Pulse(gate);
                    return;
                }
                companionInvalidated = true;
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        // The firewall reader has its own timeline. Neither lane can renew the other.
        public void ConfirmFirewallSegment(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            ConfirmFirewall(segment, started);
        }

        public void ConfirmFirewallFull(long started) { ConfirmFirewall(0, started); }

        private void ConfirmFirewall(int segment, long started, bool lane = false)
        {
            Cause cause;
            long t;
            lock (gate)
            {
                if (!running || closing || failure != null) throw new InvalidOperationException(failure ?? "Protection stopped.");
                if (!firewallSegmentsArmed) throw new InvalidOperationException("Firewall segment evidence has not been armed.");
                if (wasLive && !live) throw new InvalidOperationException("The protected session has ended.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && (splitFirewall != lane || (lane &&
                    ((firewallReadMask & segment) == 0 ||
                    started != (segment == 1 ? firstLaneStart : secondLaneStart)))))
                    cause = Cause.FirewallInvalid;
                // A full read is indivisible. A partial result only covers its own group.
                if (cause == Cause.None && (Expired(started, t, FirewallIdleMilliseconds) ||
                    (segment != 2 && started <= lastFirewallFirst) || (segment != 1 && started <= lastFirewallSecond)))
                    cause = Cause.FirewallInvalid;
                if (cause == Cause.None)
                {
                    if (live)
                    {
                        if ((segment != 2 && t - lastFirewallFirst >= Ticks(FirewallIdleMilliseconds)) ||
                            (segment != 1 && t - lastFirewallSecond >= Ticks(FirewallIdleMilliseconds)))
                            ++firewallSlowRecoveries;
                        ++groupCount;
                        if (segment == 0) ++fullOk;
                        if (segment != 2) { ++firstOk; maxFirstGap = Math.Max(maxFirstGap, GapMs(lastFirewallFirst, t)); }
                        if (segment != 1) { ++secondOk; maxSecondGap = Math.Max(maxSecondGap, GapMs(lastFirewallSecond, t)); }
                        maxGroupGap = Math.Max(maxFirstGap, maxSecondGap);
                        maxFirewallRead = Math.Max(maxFirewallRead, GapMs(started, t));
                    }
                    if (lane)
                    {
                        if (segment == 1) firstLaneStart = 0; else secondLaneStart = 0;
                        filtering &= ~segment;
                        laneProfiles &= ~segment;
                        firewallReadMask &= ~segment;
                    }
                    else firewallReadMask = 0;
                    if (segment != 2) lastFirewallFirst = started;
                    if (segment != 1) lastFirewallSecond = started;
                    Monitor.Pulse(gate);
                    return;
                }
                companionInvalidated = true;
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        private int DeadlineWait(long t, int nominal)
        {
            long due = Math.Min(lastRemote + Ticks(EvidenceMilliseconds), lastLocal + Ticks(LocalEvidenceMilliseconds));
            if (firewallSegmentsArmed)
                due = Math.Min(due, FirewallDue());
            return (int)Math.Min(nominal, Math.Max(1L, (due - t) * 1000L / Stopwatch.Frequency));
        }

        private bool MatchesOpening(ExitProbeResult response)
        {
            return response != null && response.Ok && response.PolicyAllowed &&
                String.Equals(response.Ip, openingIp, StringComparison.Ordinal) &&
                String.Equals(response.Country ?? "", openingCountry, StringComparison.OrdinalIgnoreCase);
        }

        private Cause CompanionDenial(ExitProbeResult response)
        {
            if (response == null) return Cause.None;
            if (response.Ok) return MatchesOpening(response) ? Cause.None : Cause.ExitRejected;
            if (response.FailureStage == "Bind") return Cause.BindingChanged;
            if (response.FailureReason == "Certificate" || response.FailureReason == "Authentication")
                return Cause.ExitUnverified;
            return response.TransientFailure ? Cause.None : Cause.ExitUnverified;
        }

        private bool CanStartCompanion(ExitProbe.Progress round, ExitProbe.PendingTls pending, long t)
        {
            return pending != null && live && !closing && failure == null && !companionInvalidated &&
                round.Pending == pending && round.Current.Stage == "TLS" && !pending.Handshake.IsCompleted &&
                t - pending.AttemptStarted < Ticks(ExitProbe.MonitorAttemptMs) &&
                t - pending.Started >= Ticks(ExitProbe.PendingTlsMs) &&
                (requestedAt == 0 || pending.AttemptStarted >= requestedAt) &&
                Timeout(t) == Cause.None;
        }

        private Task<ExitProbeResult> StartCompanion(ExitProbe.Progress round, ExitProbe.PendingTls pending)
        {
            var token = stop.Token;
            var work = Task.Factory.StartNew(delegate
            {
                lock (gate)
                {
                    if (!CanStartCompanion(round, pending, now())) return null;
                    ++companionStarted;
                }
                return pending.Probe(token);
            }, token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            // Shutdown can retire the watcher before the worker publishes a fault.
            work.ContinueWith(t => { GC.KeepAlive(t.Exception); }, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            return work;
        }

        private bool CanReplace(ExitProbeResult primary, ExitProbeResult alternate, long launched, long t)
        {
            return live && !companionInvalidated && ExitProbe.RecoverableTls(primary) && primary.Attempts == 3 &&
                MatchesOpening(alternate) && ExitProbe.ValidCompanionTiming(alternate) &&
                primary.AttemptStartedTicks >= launched && alternate.AttemptStartedTicks > primary.AttemptStartedTicks &&
                alternate.AttemptFinishedTicks < primary.AttemptFinishedTicks && primary.AttemptFinishedTicks <= t &&
                !Expired(alternate.AttemptStartedTicks, t) &&
                (requestedAt == 0 || primary.AttemptStartedTicks >= requestedAt);
        }

        private void Watch()
        {
            try
            {
                Task<ExitProbeResult> current = null;
                Task<ExitProbeResult> companion = null;
                ExitProbe.Progress observed = null, companionRound = null;
                long launched = 0;
                for (;;)
                {
                    bool begin = false, companionVeto = false;
                    ExitProbe.PendingTls startCompanion = null;
                    Cause cause;
                    long t;
                    ExitProbeResult deny = null;
                    lock (gate)
                    {
                        if (closing || failure != null) return;
                        bool primaryDone = current != null && current.IsCompleted;
                        bool companionDone = companion != null && companion.IsCompleted;
                        t = now();
                        cause = Timeout(t);
                        ExitProbeResult alternate = null;
                        if (cause == Cause.None && companionDone)
                        {
                            ExitProbeResult candidate = companion.Status == TaskStatus.RanToCompletion ? companion.Result : null;
                            if (live)
                            {
                                cause = CompanionDenial(candidate);
                                if (cause != Cause.None)
                                {
                                    ++companionDenied;
                                    companionVeto = true;
                                    deny = candidate;
                                }
                                else if (companionRound == observed)
                                    alternate = candidate;
                            }
                            if (companionRound != observed || current == null || primaryDone || !MatchesOpening(candidate))
                            {
                                companion = null;
                                companionRound = null;
                            }
                        }
                        if (cause == Cause.None && primaryDone)
                        {
                            if (current.IsFaulted || current.IsCanceled)
                            {
                                if (current.IsFaulted) GC.KeepAlive(current.Exception);
                                cause = Cause.ExitInterrupted;
                            }
                            else
                            {
                                ExitProbeResult response = current.Result;
                                bool replaced = CanReplace(response, alternate, launched, t);
                                if (replaced)
                                {
                                    alternate.Attempts = response.Attempts;
                                    alternate.AttemptHistory = response.AttemptHistory + ",Companion.Verified";
                                    if (!String.IsNullOrEmpty(response.AttemptTiming) && !String.IsNullOrEmpty(alternate.AttemptTiming))
                                        alternate.AttemptTiming = response.AttemptTiming + "," + alternate.AttemptTiming;
                                    ++companionReplaced;
                                    response = alternate;
                                }
                                if (!MatchesOpening(response))
                                {
                                    cause = response != null && response.Ok ?
                                        Cause.ExitRejected : Cause.ExitUnverified;
                                    deny = response;
                                }
                                else if (response.AttemptStartedTicks < launched || Expired(response.AttemptStartedTicks,t))
                                    cause = Cause.ExitStale;
                                else if (requestedAt == 0 || response.AttemptStartedTicks >= requestedAt)
                                {
                                    if (live)
                                    {
                                        int latency = GapMs(response.AttemptStartedTicks, t);
                                        ++okCount;
                                        if (response.Attempts == 2) ++secondTry;
                                        if (response.Attempts == 3 && !replaced) ++thirdTry;
                                        if (latency >= 3000) ++overThree;
                                        totalLatency += latency;
                                        maxLatency = Math.Max(maxLatency, latency);
                                        maxExitGap = Math.Max(maxExitGap, GapMs(lastRemote, t));
                                    }
                                    lastRemote = response.AttemptStartedTicks;
                                    last = response;
                                    sequence++;
                                    requestedAt = 0;
                                }
                            }
                            if (cause == Cause.None) inFlight = null;
                            current = null;
                        }
                        if (cause == Cause.None)
                        {
                            if (current == null && (requestedAt > 0 || t-lastRemote >= Ticks(SampleMilliseconds)))
                            {
                                begin = true;
                                launched = t;
                            }
                            else if (current != null && companion == null && !observed.CompanionScheduled &&
                                CanStartCompanion(observed, observed.Pending, t))
                            {
                                startCompanion = observed.Pending;
                                observed.CompanionScheduled = true;
                            }
                            else
                            {
                                // No network or PowerShell calls on the deadline thread.
                                Monitor.Wait(gate, DeadlineWait(t, current == null && companion == null ? 90 : 25));
                            }
                        }
                    }
                    if (cause != Cause.None) { Trip(cause, deny, t, companionVeto); return; }
                    if (begin)
                    {
                        // The async API performs all I/O off this thread. Queue even the API call
                        // so a blocked worker or type initializer cannot hold up the deadline.
                        var token = stop.Token;
                        observed = new ExitProbe.Progress(now);
                        observed.Enter("Queue");
                        inFlight = observed;
                        ExitProbe.Progress round = observed;
                        current = Task.Run<ExitProbeResult>(delegate {
                            return fixture == null
                                ? ExitProbe.StartTrackedMonitor(policy, address, index, interfaceId, token, round, fixtureTransport)
                                : fixture(token);
                        }, token);
                    }
                    if (startCompanion != null)
                    {
                        companionRound = observed;
                        try { companion = StartCompanion(observed, startCompanion); }
                        catch (TaskSchedulerException) { companionRound = null; }
                    }
                }
            }
            catch { Trip(Cause.MonitorError,null,Stopwatch.GetTimestamp()); }
        }

        private void Trip(Cause cause, ExitProbeResult response, long t, bool requireLive = false)
        {
            lock (gate)
            {
                if (closing || failure != null || (requireLive && !live)) return;
                tripCause = cause;
                tripTime = t;
                failure = Describe(cause);
                rejected = response;
                // No cancellation callback, UI work, logging or wait may precede cutoff.
                try
                {
                    if (observationOnly) { /* Capture the decision without acting on any process. */ }
                    else if (fixtureStop != null) fixtureStop();
                    else if (job != null) job.CutOff();
                    else
                    {
                        foreach (SafeWaitHandle h in adopted)
                        {
                            try
                            {
                                if (WaitForSingleObject(h,0)!=0 && !TerminateProcess(h,1) && WaitForSingleObject(h,0)!=0)
                                    cutoffFailed=true;
                            }
                            catch { cutoffFailed=true; }
                        }
                    }
                }
                catch { cutoffFailed=true; }
                ExitProbe.Progress pending = inFlight;
                if (pending != null && response == null && (cause == Cause.ExitExpired || cause == Cause.ExitInterrupted))
                    InterruptedProbe = pending.Current;
                else if (cause == Cause.Firewall1Expired || cause == Cause.Firewall2Expired ||
                    cause == Cause.FirewallCoverage || cause == Cause.FirewallInvalid)
                {
                    FirewallTrace trace = splitFirewall && cause == Cause.Firewall1Expired ? firstTrace
                        : splitFirewall && cause == Cause.Firewall2Expired ? secondTrace : ReaderTrace();
                    InterruptedProbe = trace.Step ?? serialTrace.Step ?? localStep;
                    // Durations and counters only. Collect after emergency enforcement.
                    interruptedFirewallTiming = String.Format(CultureInfo.InvariantCulture,
                        "{0}/{1}/{2}/{3}/{4}", Math.Min(999999, trace.Ordinal), AgeAtTrip(trace.Queue),
                        AgeAtTrip(trace.Direct), AgeAtTrip(trace.Validated), AgeAtTrip(trace.Recheck));
                }
                else if (cause == Cause.LocalExpired ||
                    cause == Cause.BindingChanged || cause == Cause.LocalInvalid)
                    InterruptedProbe = localStep;
                Monitor.PulseAll(gate);
            }
            try { stop.Cancel(); } catch { }
            PublishTrip("Pending");
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed,1) != 0) return;
            lock (gate) { closing=true; Monitor.PulseAll(gate); }
            if (thread!=null && thread.IsAlive && thread!=Thread.CurrentThread) thread.Join(750);
            // Only after the worker is retiring can cancellation touch a pending socket.
            try { stop.Cancel(); } catch { }
            lock (gate)
            {
                foreach (SafeWaitHandle h in adopted) h.Dispose();
                adopted.Clear();
            }
            stop.Dispose();
        }
    }
}
