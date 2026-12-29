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
    public sealed partial class SessionProtection : IDisposable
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
        private int confirmedSerialSegments;
        private long firewallSlowRecoveries;
        private bool splitFirewall;
        // A verified admission map can route the two independent reads. It is
        // never evidence of a live pass. Limit this route to the serial caps.
        private System.Collections.Hashtable startupMembership;
        private bool startupDispatch, focusedRetry;
        private Thread startupOwner;
        private long directSecondStart;
        private int firstFocusedReads;
        private long firstLaneStart, secondLaneStart;
        private long firstCompleted, secondCompleted;

        public bool FirewallLanesActive { get { lock (gate) return splitFirewall; } }

        // A turn is only a scheduling hint. It must not reduce the idle reserve
        // or spend the next reader's time sitting behind an expensive query.
        private const int LaneTurnMilliseconds = 15000;
        private const int DispatchReserveMilliseconds = 9000;
        private const int LiveReadMilliseconds = 40000;
        private int laneProfiles, turnOwner, verifiedClasses;
        private long turnExpires;
        private bool preflightStarted;

        private int ReservePreflight(int segment, long t)
        {
            turnOwner = segment;
            turnExpires = t + Ticks(1000);
            preflightStarted = true;
            return 0;
        }
        public int FirewallTurnWaitMs(int segment)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            lock (gate)
            {
                if (!splitFirewall || !running || !live || closing || failure != null ||
                    (firewallReadMask & segment) != 0) return 0;
                // The startup pair owns one reader per group. A slow sibling
                // must not prevent either reader from checking its own rules.
                if (startupDispatch && (firstFocusedReads & segment) != 0) return 0;
                long t = now();
                long prior = segment == 1 ? lastFirewallFirst : lastFirewallSecond;
                // A has the earlier expiry. Two cold association streams at
                // once can exhaust its remaining budget. Let the first live A
                // go first while B still has its dispatch reserve. Any
                // earlier release of the provider wakes B on the next poll.
                int turn = segment == 2 && directFirstStart != 0
                    ? FirewallIdleMilliseconds - DispatchReserveMilliseconds
                    : LaneTurnMilliseconds;
                long left = prior + Ticks(turn) - t;
                // A reader out of scheduling slack never waits. It can still
                // tell a less urgent peer that a preflight is already under way.
                if (left <= 0) return ReservePreflight(segment, t);
                int other = 3 - segment;
                if ((firewallReadMask & other) != 0 &&
                    ((filtersEntered & other) == 0 || (filtering & other) != 0))
                {
                    // A reader already waiting gets the next turn. A stopped
                    // waiter cannot hold the slot for more than a few polls.
                    turnOwner = segment;
                    turnExpires = t + Ticks(250);
                    preflightStarted = false;
                }
                else if (turnOwner != other || t >= turnExpires)
                {
                    // Keep the turn through a short preflight. A reservation
                    // grants no credit and cannot start or renew a check.
                    return ReservePreflight(segment, t);
                }
                return Math.Max(1, (int)Math.Min(50L, left * 1000L / Stopwatch.Frequency));
            }
        }

        // The one-second hint used to disappear between a fresh policy read
        // and provider entry. Hand it to the route stage exactly once. No
        // reactivation after expiry, no read receipt, and no change to either
        // reader's original turn limit, dispatch reserve or evidence clocks.
        public void FirewallPolicyLoaded(int segment)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            lock (gate)
            {
                if (!preflightStarted || turnOwner != segment || !splitFirewall || !running ||
                    !live || closing || failure != null || (firewallReadMask & segment) != 0) return;
                preflightStarted = false;
                long t = now();
                if (t < turnExpires) turnExpires = t + Ticks(1000);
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


        private int filtersEntered, filtering;

        // Once this lane has checked profiles, read its filters immediately.
        // Keep the entry and exit bound to this receipt until confirmation.
        public void BeginFirewallFilters(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            lock (gate)
            {
                if (!splitFirewall || !running || !live || closing || failure != null ||
                    (laneProfiles & segment) == 0 || (filtersEntered & segment) != 0 ||
                    started != (segment == 1 ? firstLaneStart : secondLaneStart))
                    throw new InvalidOperationException(failure ?? "No verified profile for this filter read.");
                filtersEntered |= segment;
                filtering |= segment;
            }
        }

        // Only a completed, membership-checked class on the current read can
        // earn the bounded slow-read window. Never advance the last proof.
        public void FirewallClassRead(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            Cause cause;
            long t;
            lock (gate)
            {
                if (!running || !live || closing || failure != null || !splitFirewall)
                    throw new InvalidOperationException(failure ?? "No live firewall reader.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && ((filtering & laneProfiles & firewallReadMask & segment) == 0 ||
                    started != (segment == 1 ? firstLaneStart : secondLaneStart) ||
                    Expired(started, t, (verifiedClasses & segment) == 0 ? FirewallIdleMilliseconds : LiveReadMilliseconds)))
                    cause = Cause.FirewallInvalid;
                if (cause == Cause.None)
                {
                    verifiedClasses |= segment;
                    return;
                }
            }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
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

        // A full local proof, or two separately confirmed live segments,
        // can hand work to a ready pair. Keep both original proof clocks.
        public void EnableFirewallLanes()
        {
            EnableLanes(false);
        }

        internal bool TryEnableVerifiedPair()
        {
            return EnableLanes(true);
        }

        // Only the primary thread can invite a standby during a real
        // direct read. A queued request never qualifies as a direct read.
        private long directFirstStart;
        // These are scheduling inputs only. No proof timestamp is taken from them.
        private long startupReadTicks, serialRequestAt;
        internal int pairedTransfers;
        internal int firstTransfers, secondTransfers;
        private Thread directFirstThread;
        internal bool TryJoinDirectFirst(long started)
        {
            if (started <= 0) throw new ArgumentOutOfRangeException("started");
            return EnableLanes(true, started);
        }

        internal bool TryJoinStartupFirst(long started, System.Collections.Hashtable map)
        {
            if (started <= 0 || map == null) return false;
            return EnableLanes(true, started, map);
        }

        // A timed first pass may release B immediately. If B was already
        // queued before the other runspace was ready, the caller must
        // consume it first. Only a real direct B can invite a concurrent A.
        internal bool TryDispatchAfterFirst(System.Collections.Hashtable map, long secondStart)
        {
            if (map == null || secondStart < 0) return false;
            return EnableLanes(true, secondStart, map, true);
        }

        private bool EnableLanes(bool pair, long started = 0, System.Collections.Hashtable admission = null,
            bool afterFirst = false)
        {
            Cause cause;
            long t;
            lock (gate)
            {
                if (splitFirewall || !running || !live || closing || failure != null ||
                    !firewallSegmentsArmed || firewallReadMask != (started == 0 ? 0 : afterFirst ? 2 : 1))
                    throw new InvalidOperationException(failure ?? "Unexpected serial firewall reader.");
                if (started != 0 && (!pair || started != (afterFirst ? directSecondStart : directFirstStart) ||
                    started <= (afterFirst ? lastFirewallSecond : lastFirewallFirst) ||
                    directFirstThread != Thread.CurrentThread))
                    throw new InvalidOperationException("Unmatched primary firewall observation.");
                if (!pair && (fullOk == 0 || lastFirewallFirst != lastFirewallSecond))
                    throw new InvalidOperationException("A live full firewall verification is required.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None)
                {
                    if (admission != null)
                    {
                        if (!Object.ReferenceEquals(startupMembership, admission) || fullOk != 0) return false;
                        if (afterFirst)
                        {
                            if (startupOwner != Thread.CurrentThread || firstOk != 1 || secondOk > 1 ||
                                confirmedSerialSegments != (secondOk == 0 ? 1 : 3) ||
                                (started != 0 && secondOk != 0)) return false;
                        }
                        else if (started == 0 || !focusedRetry || firstOk != 0 || secondOk != 0)
                            return false;
                    }
                    else if (pair && (confirmedSerialSegments != 3 ||
                        FirewallDue() - t <= Ticks(DispatchReserveMilliseconds))) return false;
                    if (started != 0)
                    {
                        if (t < started || t - started >= Ticks(FirewallIdleMilliseconds - DispatchReserveMilliseconds))
                            return false;
                        FirewallTrace active = afterFirst ? secondTrace : firstTrace;
                        if (afterFirst) secondLaneStart = started; else firstLaneStart = started;
                        active.Reader = Thread.CurrentThread;
                        active.ReadNumber = serialTrace.ReadNumber;
                        active.Queue = serialTrace.Queue;
                        active.Ordinal = serialTrace.Ordinal;
                        active.Preparation = serialTrace.Preparation;
                        active.Direct = serialTrace.Direct;
                        active.Step = serialTrace.Step;
                    }
                    if (started == 0 || afterFirst)
                        firstTrace.Step = new ExitProbe.Progress.Frame { Stage = "Dispatch", Start = t };
                    if (started == 0 || !afterFirst)
                        secondTrace.Step = new ExitProbe.Progress.Frame { Stage = "Dispatch", Start = t };
                    startupDispatch = admission != null;
                    if (startupDispatch) focusedRetry = true;
                    startupOwner = null;
                    firstFocusedReads = focusedRetry ? 3 : 0;
                    startupMembership = null;
                    splitFirewall = true;
                    return true;
                }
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
            GuardRunLog.FirewallRound row = new GuardRunLog.FirewallRound();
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
                    FirewallTrace trace = segment == 1 ? firstTrace : secondTrace;
                    ++trace.ReadNumber;
                    row = Round(trace, segment, t, t);
                    Monitor.Pulse(gate);
                }
            }
            if (cause == Cause.None) { GuardRunLog.RecordRound("FirewallBegin", row); return t; }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        public void ConfirmFirewallLane(int segment, long started)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            ConfirmFirewall(segment, started, true);
        }

        // Serial reads, idle checks and requests with no checked class keep
        // the ordinary bounds. A slow success retains its dispatch reserve.
        private int FirewallLimit(int group)
        {
            if (!live) return FirewallIdleMilliseconds;
            if ((firewallReadMask & group) == 0)
            {
                // A completed direct read can consume nearly all of the idle
                // window. Preserve the original nine-second dispatch reserve
                // once, measured from that group's own successful completion.
                // Queuing or reporting progress cannot move this deadline.
                if (!splitFirewall) return FirewallIdleMilliseconds;
                long start = group == 1 ? lastFirewallFirst : lastFirewallSecond;
                long complete = group == 1 ? firstCompleted : secondCompleted;
                if (complete <= start) return FirewallIdleMilliseconds;
                int elapsed = Math.Min(LiveReadMilliseconds, GapMs(start, complete));
                return Math.Min(FirewallEvidenceMilliseconds,
                    Math.Max(FirewallIdleMilliseconds, elapsed + DispatchReserveMilliseconds));
            }
            // A partial provider response or an ordinary fallback must never
            // buy more time than the focused reader's last successful proof.
            return FirewallEvidenceMilliseconds;
        }

        private long FirewallGroupDue(int group)
        {
            long prior = group == 1 ? lastFirewallFirst : lastFirewallSecond;
            if (splitFirewall && (firstFocusedReads & group) != 0)
            {
                // First pass only, each group retires its own bit on success.
                // No progress allowance or inherited receipt during the retry.
                if ((firewallReadMask & group) == 0) return prior + Ticks(FirewallIdleMilliseconds);
                long began = group == 1 ? firstLaneStart : secondLaneStart;
                return Math.Min(prior + Ticks(FirewallEvidenceMilliseconds), began + Ticks(FirewallIdleMilliseconds));
            }
            // The first serial read never gains time from the handoff, even
            // after valid class callbacks. Retain its original proof and read limits.
            if (group == 1 && splitFirewall && directFirstStart != 0)
                return Math.Min(prior + Ticks(FirewallEvidenceMilliseconds), directFirstStart + Ticks(FirewallIdleMilliseconds));
            if (live && splitFirewall && (verifiedClasses & laneProfiles & firewallReadMask & group) != 0)
            {
                long current = group == 1 ? firstLaneStart : secondLaneStart;
                // Two independent hard stops, both measured in monotonic ticks.
                // Neither queueing nor more class callbacks can move them.
                return Math.Min(prior + Ticks(FirewallEvidenceMilliseconds), current + Ticks(LiveReadMilliseconds));
            }
            return prior + Ticks(FirewallLimit(group));
        }

        private long FirewallDue()
        {
            return Math.Min(FirewallGroupDue(1), FirewallGroupDue(2));
        }

        // With a matching membership map, keep separate checks separate.
        // The cold, still-combined initial read has its own path below.
        // Selection by itself never renews a proof or changes a deadline.
        public int PlanLocalFirewallRead(int proposed)
        {
            return SelectSerialScope(proposed, 0);
        }

        // A failed transport cannot broaden the authenticated scope.
        public int PlanFirewallRetry(int proposed)
        {
            return SelectSerialScope(proposed, proposed);
        }

        public int PlanMissingFirewallRead(int proposed)
        {
            return SelectSerialScope(proposed, 0, true);
        }

        private int SelectSerialScope(int proposed, int expectedMask, bool unavailable = false)
        {
            if (proposed != 1 && proposed != 2) throw new ArgumentOutOfRangeException("proposed");
            lock (gate)
            {
                if (!running || !live || closing || failure != null || !firewallSegmentsArmed || splitFirewall || firewallReadMask != expectedMask)
                    throw new InvalidOperationException(failure ?? "Mismatched serial firewall request.");
                long peerStart = proposed == 1 ? lastFirewallSecond : lastFirewallFirst;
                bool tight = now() - peerStart >= Ticks(FirewallIdleMilliseconds - 15000);
                // A cold reader following a single successful full verification
                // has no staggered proofs yet. Keep its original joint renewal
                // when both expire together. This is never a transport retry.
                if (!unavailable && expectedMask == 0 && !focusedRetry && tight && fullOk > 0 &&
                    lastFirewallFirst == lastFirewallSecond) return 0;
                // Selecting a group cannot start it, even for a warm standby.
                if (unavailable || expectedMask != 0 || tight) focusedRetry = true;
                return proposed;
            }
        }

        public void BeginFirewallRead(int segment) { BeginSerialRead(segment, false); }

        public long BeginDirectFirst() { return BeginSerialRead(1, true); }
        public long BeginDirectSecond() { return BeginSerialRead(2, true); }

        private long BeginSerialRead(int segment, bool direct)
        {
            if (segment < 0 || segment > 2) throw new ArgumentOutOfRangeException("segment");
            Cause cause;
            long t;
            GuardRunLog.FirewallRound row = new GuardRunLog.FirewallRound();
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
                    directFirstStart = direct && segment == 1 ? t : 0;
                    directSecondStart = direct && segment == 2 ? t : 0;
                    serialRequestAt = t;
                    directFirstThread = direct ? Thread.CurrentThread : null;
                    ++serialTrace.ReadNumber;
                    // Prepared or approved replies carry their own measured
                    // start, known only at confirmation. This is the request.
                    row = Round(serialTrace, segment, direct ? t : 0, t);
                    Monitor.Pulse(gate);
                }
            }
            if (cause == Cause.None) { GuardRunLog.RecordRound("FirewallRequest", row); return t; }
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
        private long companionStarted, companionReplaced, companionDenied, finalStarted, finalReplaced;
        private ExitProbeResult last;
        private ExitProbeResult rejected;
        private volatile ExitProbe.Progress inFlight;
        private volatile ExitProbe.Progress.Frame localStep;
        private volatile bool firewallMissing;
        private long firstOk, secondOk, fullOk;
        private int maxFirstGap, maxSecondGap, maxFirewallRead, maxProcessRead;
        private long directPasses, approvedPasses;
        private int maxPreparedWait, maxDirectCheck, maxApprovedCheck;

        // Reserve the ordinary dispatch window for both ready readers.
        // A short reserve keeps both groups under serial supervision.
        public bool CanStartFirewallPeer()
        {
            return FirewallRemainingMs() > DispatchReserveMilliseconds;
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

        // A serial segment goes straight to the provider if a worker
        // wait would consume the next dispatch window.
        public bool PreferLocalFirewallRead(int proposed)
        {
            if (proposed < 0 || proposed > 2) throw new ArgumentOutOfRangeException("proposed");
            int left = FirewallRemainingMs();
            return left <= (proposed != 0 ? 15000 : 12000);
        }

        // The inactive group can have a shorter deadline than a full check.
        // Budget the handoff against BOTH clocks, without arming any new read.
        // Only a reader may change its active bit. Neither clock is renewed here.
        private const int RetryReserveMilliseconds = 17000;
        private const int RetryDispatchMilliseconds = 1500;

        public int PreparedWaitBudgetMs() { return WaitForPrepared(0); }

        // The caller has a complete authenticated map for this contract.
        // Preserve time for the outstanding group before its peer needs a
        // simultaneous check. Do not extend any proof or reader deadline.
        public int MappedWaitBudgetMs(int segment)
        {
            if (segment != 1 && segment != 2) throw new ArgumentOutOfRangeException("segment");
            return WaitForPrepared(segment);
        }

        private int WaitForPrepared(int mapped)
        {
            lock (gate)
            {
                if (!running || !live || closing || failure != null || !firewallSegmentsArmed || splitFirewall || firewallReadMask == 0)
                    return 0;
                long t = now();
                long fullDue = Math.Min(lastFirewallFirst, lastFirewallSecond) + Ticks(FirewallEvidenceMilliseconds);
                // Only a verified startup map allows a focused first retry. Until
                // then keep the original reserve for a potential whole read.
                long handoff = Math.Min(FirewallDue() - Ticks(500), fullDue - Ticks(19000));
                if (mapped != 0)
                {
                    if (mapped != firewallReadMask)
                        throw new InvalidOperationException("The pending firewall group changed.");
                    long peer = mapped == 1 ? lastFirewallSecond : lastFirewallFirst;
                    if (startupMembership != null && firstOk == 0 && secondOk == 0 &&
                        fullOk == 0 && mapped == 1)
                    {
                        // Use this admission's real A duration as the expected
                        // response time, at least one poll period. Hold an absolute
                        // end from the actual request, never from a later poll.
                        // The pipe independently counts time already in its queue.
                        long responseDue = serialRequestAt + Math.Max(Ticks(SampleMilliseconds), startupReadTicks);
                        long retryDue = lastFirewallFirst + Ticks(FirewallEvidenceMilliseconds - 16000);
                        long dispatchDue = peer + Ticks(FirewallIdleMilliseconds - DispatchReserveMilliseconds);
                        handoff = Math.Min(responseDue, Math.Min(retryDue, dispatchDue));
                    }
                    else
                    {
                        // Passing the peer reserve must never buy a second wait.
                        long latest = peer + Ticks(FirewallIdleMilliseconds - RetryReserveMilliseconds - RetryDispatchMilliseconds);
                        handoff = Math.Min(handoff, Math.Max(t + Ticks(100), latest));
                    }
                }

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
            internal long ReadNumber, Preparation;
            internal int Ordinal;
            internal ExitProbe.Progress.Frame Step;
        }
        private readonly FirewallTrace serialTrace = new FirewallTrace();
        private readonly FirewallTrace firstTrace = new FirewallTrace();
        private readonly FirewallTrace secondTrace = new FirewallTrace();
        private static long nextSession;
        internal readonly long LogSession = Interlocked.Increment(ref nextSession);
        internal Action<long> ResourceCutoff;

        // Snapshot only primitive fields while the protection lock is held.
        // The caller appends the row after releasing that lock.
        private GuardRunLog.FirewallRound Round(FirewallTrace trace, int group, long start, long observed)
        {
            return new GuardRunLog.FirewallRound {
                session = LogSession, group = group, sampleNumber = trace.ReadNumber, queueNumber = trace.Ordinal,
                queuedTicks = trace.Queue, preparationTicks = trace.Preparation,
                receiptStartTicks = start, observedTicks = observed, ticksPerSecond = Stopwatch.Frequency,
                previousFirstTicks = lastFirewallFirst, previousSecondTicks = lastFirewallSecond,
                previousFirstAgeMs = lastFirewallFirst > 0 ? GapMs(lastFirewallFirst, observed) : -1,
                previousSecondAgeMs = lastFirewallSecond > 0 ? GapMs(lastFirewallSecond, observed) : -1
            };
        }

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
            GuardRunLog.Write("RecordPreparedResult", segment + "/" + result + "/" + elapsed + "/" + budget);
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
            GuardRunLog.Write("RecordFirewallRead", source + " queued=" + queued + " started=" + started);
        }

        internal readonly AssociationBudget FirewallAssociationBudget = new AssociationBudget();

        // Read the existing deadlines as scheduling hints. The association
        // worker never holds its own gate while reading the owner state.
        internal AssociationBudget.Deadlines FirewallAssociationDeadlines()
        {
            lock (gate)
                return new AssociationBudget.Deadlines(Stopwatch.GetTimestamp(), FirewallGroupDue(1), FirewallGroupDue(2));
        }

        public bool FirewallStopping { get { return !live || failure != null || Volatile.Read(ref disposed) != 0; } }
        public bool FirewallScopeMissing { get { return firewallMissing; } }

        // Only the owner of a real first A fallback can overlap association
        // work with its two scoped queries. This permission is not a receipt.
        public bool IsStartupFilterRetry()
        {
            lock (gate)
            {
                return running && live && !closing && failure == null && focusedRetry &&
                    firstOk == 0 && fullOk == 0 && directFirstStart > 0 &&
                    directFirstThread == Thread.CurrentThread && (firewallReadMask & 1) != 0 &&
                    (splitFirewall ? (firstFocusedReads & 1) != 0 : startupMembership != null);
            }
        }
        // Only a bound, live direct reader with current profile evidence
        // can start an association pair. A worker cannot issue a receipt.
        public bool CanReadFilterPair(int segment, long started)
        {
            if (segment != 1 && segment != 2) return false;
            lock (gate)
            {
                if (!running || !live || !splitFirewall || closing || failure != null ||
                    (filtering & firewallReadMask & laneProfiles & segment) == 0 ||
                    started <= 0 || started != (segment == 1 ? firstLaneStart : secondLaneStart)) return false;
                return Thread.CurrentThread == (segment == 1 ? firstTrace.Reader : secondTrace.Reader);
            }
        }

        public void EnterFirewall(string stage)
        {
            long stamp = now();
            bool preparing = false;
            GuardRunLog.FirewallRound row = new GuardRunLog.FirewallRound();
            lock (gate)
            {
                if (failure != null || closing) return;
                FirewallTrace trace = ReaderTrace();
                if (stage == "QueueRead" || (trace.Queue == 0 && stage == "Rules"))
                {
                    ++trace.Ordinal;
                    trace.Queue = stamp;
                    trace.Preparation = trace.Direct = trace.Validated = trace.Recheck = 0;
                    preparedResult = "";
                }
                if (stage == "DirectProfiles") trace.Direct = stamp;
                if (stage == "Rules" && trace.Direct == 0 && trace.Preparation == 0)
                {
                    trace.Preparation = stamp;
                    int group = trace == firstTrace ? 1 : trace == secondTrace ? 2 : 0;
                    row = Round(trace, group, 0, stamp);
                    ++row.sampleNumber;
                    preparing = true;
                }
                if (stage == "DirectValidate") trace.Validated = stamp;
                if (stage == "Rules" && trace.Direct != 0) trace.Recheck = stamp;
                trace.Step = new ExitProbe.Progress.Frame { Stage = stage, Start = stamp };
            }
            GuardRunLog.Write("EnterFirewall", stage);
            if (preparing) GuardRunLog.RecordRound("FirewallPrepare", row);
        }
        private PreparedFirewallReader.PendingCoverage guardedFirst;

        // Install the negative-only listener while the root is still suspended.
        // A subsequent positive response still requires exact snapshot matching.
        public void WatchPendingFirst(PreparedFirewallReader.PendingCoverage first)
        {
            if (first == null) return;
            lock (gate)
            {
                if (!running || live || wasLive || closing || failure != null || !firewallSegmentsArmed ||
                    first.Segment != 1 || first.Outcome != "Pending" || guardedFirst != null)
                    throw new InvalidOperationException("Invalid startup firewall handoff.");
                guardedFirst = first;
            }
            first.ObserveRejection(RejectPendingRequest);
        }

        private void RejectPendingRequest()
        {
            lock (gate)
            {
                if (!running || closing || failure != null || (wasLive && !live)) return;
                companionInvalidated = true;
            }
            Trip(Cause.FirewallCoverage, null, now());
            GuardRunLog.Write("FirewallRetired", "result=Rejected");
        }

        public void ObserveRetiredRequest(PreparedFirewallReader.PendingCoverage pending)
        {
            if (pending == null || (pending.Outcome != "Timeout" && pending.Outcome != "Unavailable"))
                throw new InvalidOperationException("Only an unanswered request can transfer its refusal.");
            lock (gate)
            {
                if (!running || !live || closing || failure != null || !firewallSegmentsArmed ||
                    splitFirewall || firewallReadMask != (pending.Segment == 0 ? 3 : pending.Segment))
                    throw new InvalidOperationException("Retired request does not belong to this observation.");
            }
            pending.ObserveRejection(RejectPendingRequest);
            EnsureHealthy();
        }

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
            if (previous != null && (previous.Stage == "Processes" || previous.Stage == "ProcessRefresh"))
                Interlocked.Exchange(ref maxProcessRead, Math.Max(maxProcessRead, GapMs(previous.Start, at)));
            localStep = new ExitProbe.Progress.Frame { Stage = stage, Start = at };
            GuardRunLog.Write("EnterLocal", stage);
        }
        internal ExitProbe.Progress.Frame InterruptedProbe { get; private set; }
        internal string InterruptedStep { get { return InterruptedProbe == null ? "" : InterruptedProbe.Token(tripTime); } }
        private ExitPolicy policy;
        private string address, interfaceId, openingIp, openingCountry;
        private int index;
        private long lastLocal, lastRemote, requestedAt;
        private long lastExitCompleted;

        // Keep the four-second start cadence for normal samples. A slow success
        // must not trigger another TLS connection on the same scheduler tick.
        // Time spent waiting still counts against the original proof clock.
        private bool ExitSampleDue(long t)
        {
            if (requestedAt > 0) return true;
            if (recovery != null && recovery.Retrying) return t >= recovery.NotBefore;
            long age = t - lastRemote;
            if (age < Ticks(SampleMilliseconds)) return false;
            return lastExitCompleted == 0 || t - lastExitCompleted >= Ticks(1000) ||
                age >= Ticks(EvidenceMilliseconds - 3 * ExitProbe.MonitorAttemptMs - 2000);
        }
        private long localCompleted, checkedRound, checkedUntil;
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
        public string TripCauseName { get { lock (gate) return tripCause == Cause.None ? "" : tripCause.ToString(); } }
        private long tripTime;
        private Thread thread;
        private CliProcessJob job;
        private bool cutoffFailed;
        private long sequence;
        // The admission monitor starts while the client is still suspended. A
        // rejected admission is not a live cutoff. Only the owner marks handoff.
        private volatile bool live;
        private volatile bool wasLive;
        public void MarkLive() { lock (gate) { wasLive = true; live = true; } }

        // Aggregate accepted live checks in memory. The launch owner reads the
        // final counters after monitoring ends. No network or file I/O in Watch.
        private long okCount, secondTry, thirdTry, totalLatency, overThree, localCount, groupCount;
        private long recoveredRounds, recoveredAttempts;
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
                    + String.Format(CultureInfo.InvariantCulture, " latePreparedOk={0} preparedFallbacks={1} directOnlyReads={2} finalStarted={3} finalReplaced={4} recoveredRounds={5} recoveredAttempts={6}",
                        preparedLateOk, preparedFallbacks, directOnlyReads, finalStarted, finalReplaced, recoveredRounds, recoveredAttempts);
            }
        }
        public void MarkEnded()
        {
            // Emergency cutoff can itself cause the owner to observe an empty job.
            lock (gate) { if (failure == null) live = false; }
            GuardRunLog.Write("MarkEnded", "returned");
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
            bool existingTrip;
            var phase = localStep;
            lock (gate)
            {
                existingTrip = tripCause != Cause.None;
                if (!existingTrip)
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
            GuardRunLog.Write("ReportShutdown", status + " cause=" + TripCauseName +
                " observedCheck=" + (existingTrip ? "ExistingTrip" : reason) +
                " ownerPhase=" + (phase == null ? "Unknown" : phase.Stage) + " detectedAt=" + detectedAt);
        }

        internal SessionProtection() { now = Stopwatch.GetTimestamp; }

        // A separate installed diagnostic can exercise the real timers and
        // transport without receiving a process handle or a client job.
        private readonly bool observationOnly;
        private bool finishRequested, observationComplete;
        private SessionProtection(bool observe) : this() { observationOnly = observe; }
        internal static SessionProtection CreateObservation() { return new SessionProtection(true); }

        private long[] observedStartup;
        private long independentRequests;
        private ExitProbeResult observedIndependent;

        // A diagnostic cannot have a client, a job, or a source of
        // synthetic time. A caller can neither supply nor edit the proof.
        internal long[] ReadObservationPair(System.Management.Automation.Runspaces.Runspace reader, byte[] scope)
        {
            lock (gate)
            {
                if (!observationOnly || running || closing || failure != null || fixtureStop != null ||
                    firewallSegmentsArmed || observedStartup != null || job != null || adopted.Count != 0)
                    throw new InvalidOperationException("An unused client-free observation is required.");
                observedStartup = PreparedFirewallReader.ReadObservationPair(reader, scope);
                return (long[])observedStartup.Clone();
            }
        }

        internal string ObservationExitDetails()
        {
            lock (gate)
            {
                if (!observationOnly) throw new InvalidOperationException("Not a diagnostic monitor.");
                var proof = observedIndependent;
                return "requests=" + independentRequests.ToString(CultureInfo.InvariantCulture) +
                    (proof == null ? "" : " result=" + proof.AttemptHistory + " durationMs=" +
                        GapMs(proof.AttemptStartedTicks, proof.AttemptFinishedTicks).ToString(CultureInfo.InvariantCulture) +
                        " cancelled=" + proof.AttemptBudgetCanceled.ToString());
            }
        }

        // Complete a client-free observation against the LIVE deadlines.
        // A real client cannot use this method to stop its watchdog.
        public void FinishObservation()
        {
            Cause cause;
            long t;
            lock (gate)
            {
                if (!observationOnly || !running || !live || closing || failure != null || finishRequested)
                    throw new InvalidOperationException(failure ?? "No active diagnostic monitor.");
                if (thread != null)
                {
                    // Watch owns the final verdict. A finished worker or pending
                    // confirmation may already contain a decisive mismatch.
                    finishRequested = true;
                    Monitor.PulseAll(gate);
                    while (!closing && failure == null && live && thread.IsAlive)
                        Monitor.Wait(gate, 100);
                    if (!observationComplete || failure != null)
                        throw new InvalidOperationException(failure ?? "Diagnostic observation interrupted.");
                    return;
                }
                // Isolated, clock-only fixtures have no asynchronous workers.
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
        // A guarded launch can prepare two authenticated groups sequentially.
        // Each group has its own original 13 s read window. Retain both actual
        // starts and reserve at least 3 s of the live idle limit for dispatch.
        private const int StartupPairMilliseconds = FirewallIdleMilliseconds - 3000;
        private long finalLocalStart;

        // At age 26 s the legacy full-rebuild wait was already zero.
        // Allow 3 s for dispatch and preflight, and keep a dispatch margin
        // before the second admission cap. This asks for work, never credit.
        public static bool NeedsStartupRefresh(long first, long second, long nowTicks)
        {
            return second < first || Expired(first, nowTicks, FirewallEvidenceMilliseconds - 19000 - 3000) ||
                Expired(second, nowTicks, 20000 - 3000);
        }

        internal bool WarmStartupPeer()
        {
            lock (gate)
            {
                return running && live && !closing && failure == null && firewallSegmentsArmed &&
                    startupFirst != null && startupSecond != null;
            }
        }

        private static bool ValidStartupPair(long a, long aDone, long b, long bDone, long local, long t)
        {
            return a > 0 && a <= aDone && aDone <= b && b <= bDone && bDone <= local && local <= t &&
                !Expired(a, aDone, AdmissionFirewallMilliseconds) &&
                !Expired(b, bDone, AdmissionFirewallMilliseconds) &&
                !Expired(a, t, StartupPairMilliseconds) && !Expired(b, t, 20000) &&
                !Expired(local, t, 6500);
        }

        private PreparedFirewallReader.PendingCoverage startupFirst, startupSecond;

        // A verified admission map can route the first direct read and its
        // peer. Taking this map cannot supply a live receipt or start a lane.
        public System.Collections.Hashtable TakeStartupMembership(string contract, string[] names,
            string[] aliases, string[] programs, string[] packages, string[] remotes, bool[] enforced)
        {
            PreparedFirewallReader.PendingCoverage first, second;
            lock (gate)
            {
                if (!live || failure != null || closing || splitFirewall) return null;
                first = startupFirst;
                second = startupSecond;
                startupFirst = startupSecond = null;
            }
            if (first == null || second == null) return null;
            byte[] scope = PreparedFirewallReader.Pack(names, aliases, programs, packages, remotes, enforced);
            if (!first.StartupMatches(scope) || !second.StartupMatches(scope)) return null;
            var map = second.ConfirmedMembership(contract) ?? first.ConfirmedMembership(contract);
            lock (gate)
            {
                if (!live || closing || failure != null || splitFirewall) return null;
                startupMembership = map;
                return map;
            }
        }

        public void ArmVerifiedStartup(PreparedFirewallReader.PendingCoverage first, long a, long aDone,
            PreparedFirewallReader.PendingCoverage second, long b, long bDone, long local)
        {
            lock (gate)
            {
                if (running || closing || failure != null || firewallSegmentsArmed || observationOnly ||
                    first == null || second == null || first.Segment != 1 || second.Segment != 2 ||
                    first.Outcome != "Verified" || second.Outcome != "Verified" ||
                    first.VerifiedStart < a || first.VerifiedStart > aDone ||
                    second.VerifiedStart < b || second.VerifiedStart > bDone ||
                    !ValidStartupPair(a, aDone, b, bDone, local, now()) ||
                    !first.ClaimStartup() || !second.ClaimStartup())
                    throw new InvalidOperationException("Incomplete or stale startup firewall checks.");
                lastFirewallFirst = a;
                startupReadTicks = aDone - a;
                lastFirewallSecond = b;
                finalLocalStart = local;
                startupFirst = first;
                startupSecond = second;
                firewallSegmentsArmed = true;
            }
        }

        private bool StartupFirewallExpired(long t)
        {
            if (finalLocalStart == 0) return FirewallTimeout(t, AdmissionFirewallMilliseconds) != Cause.None;
            return Expired(lastFirewallFirst, t, StartupPairMilliseconds) ||
                   Expired(lastFirewallSecond, t, 20000) || Expired(finalLocalStart, t, 6500);
        }

        public void RequireFreshResume()
        {
            lock (gate)
            {
                long t = now();
                if (!running || closing || failure != null || live || wasLive ||
                    (guardedFirst != null && guardedFirst.Denied) ||
                    Expired(lastLocal, t, 6500) || Expired(lastRemote, t, 6500) || StartupFirewallExpired(t) ||
                    // A pause between the suspended renewal decision and this
                    // final gate must not consume the first dispatch reserve.
                    (finalLocalStart != 0 && NeedsStartupRefresh(lastFirewallFirst, lastFirewallSecond, t)))
                    throw new InvalidOperationException("The suspended job cannot resume on expired startup evidence.");
            }
        }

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
            var snapshot = ExitPolicyStore.NormalizeAndValidate(currentPolicy);
            if (!ExitPolicyStore.IsApprovedSessionExit(snapshot, initial))
                throw new InvalidOperationException("The initial exit must match an approved IPv4 address and any configured country rules.");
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
                if (StartupFirewallExpired(t) || (finalLocalStart != 0 &&
                    (target == null || localStart != finalLocalStart || initial.AttemptStartedTicks < localStart)))
                    throw new InvalidOperationException("Prelaunch firewall segment verification is too old to safely resume the client. Check again.");
                if (observationOnly && observedStartup != null)
                {
                    long[] pair = observedStartup;
                    if (firewallSegmentsArmed || initial.AttemptStartedTicks < localStart ||
                        !ValidStartupPair(pair[0], pair[1], pair[2], pair[3], localStart, t))
                        throw new InvalidOperationException("Stale or incomplete observation group.");
                    lastFirewallFirst = pair[0];
                    startupReadTicks = pair[1] - pair[0];
                    lastFirewallSecond = pair[2];
                    firewallSegmentsArmed = true;
                    observedStartup = null;
                }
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

        // A slow successful read already consumed part of the next round's
        // wall time. A newly checked identity, route and unchanged rule contract
        // may reserve the remainder of ONE poll, never renew a successful proof.
        // No credit at startup, during idle time, or for a repeated checkpoint.
        private long LocalDue()
        {
            long normal = lastLocal + Ticks(LocalEvidenceMilliseconds);
            return live && checkedRound > lastLocal ? Math.Max(normal, checkedUntil) : normal;
        }

        // A reader can shorten its own wait. Only the watchdog may grant evidence.
        // A scheduled follow-up never changes lastLocal or its checkpoint.
        public long CurrentLocalDeadline()
        {
            lock (gate)
            {
                if (!running || !live || closing || failure != null || lastLocal <= 0)
                    throw new InvalidOperationException(failure ?? "Local monitor is not active.");
                return LocalDue();
            }
        }

        // A process observed in exit teardown still belongs to this live
        // round. A bounded signal wait cannot renew a local or remote check.
        private Func<long> exitObservationDeadline;
        public Func<long> ExitObservationDeadline
        {
            get
            {
                if (exitObservationDeadline == null)
                    exitObservationDeadline = delegate { EnsureHealthy(); return CurrentLocalDeadline(); };
                return exitObservationDeadline;
            }
        }

        public long LocalNetworkRevision()
        {
            return NetworkRevision();
        }

        public void CheckLocalProgress(long started, string local, int adapter, string id)
        {
            CheckLocalProgressLimited(started, local, adapter, id, 0);
        }

        // A delayed process refresh may postpone binding validation, but may
        // never extend the old checkpoint allowance by the time it waited.
        public void CheckLocalProgressLimited(long started, string local, int adapter, string id, long creditBasis)
        {
            Cause cause;
            long t, until = 0;
            lock (gate)
            {
                if (!running || !live || closing || failure != null)
                    throw new InvalidOperationException(failure ?? "Local monitor is not active.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && (started <= lastLocal || started < localCompleted ||
                    (creditBasis != 0 && (creditBasis < started || creditBasis > t)) ||
                    Expired(started, t, LocalEvidenceMilliseconds) || checkedRound != 0))
                    cause = Cause.LocalInvalid;
                if (cause == Cause.None && !SameLocalBinding(local, adapter, id))
                    cause = Cause.BindingChanged;
                if (cause == Cause.None)
                {
                    checkedRound = started;
                    if (localCompleted > lastLocal && firewallSegmentsArmed && splitFirewall &&
                        (!startupDispatch || (firstOk > 0 && secondOk > 0)))
                    {
                        long basis = creditBasis == 0 ? t : creditBasis;
                        until = Math.Min(lastLocal + Ticks(45000),
                            Math.Min(localCompleted + Ticks(LocalEvidenceMilliseconds), basis + Ticks(12000)));
                        checkedUntil = until;
                    }
                }
                else companionInvalidated = true;
            }
            if (cause != Cause.None)
            {
                Trip(cause, null, t);
                throw new InvalidOperationException(Describe(cause));
            }
            GuardRunLog.Write("LocalCheckpoint", "start=" + started + " checked=" + t + " until=" + until);
        }

        private bool SameLocalBinding(string local, int adapter, string id)
        {
            return adapter == index && String.Equals(local, address, StringComparison.Ordinal) &&
                !String.IsNullOrWhiteSpace(id) && String.Equals(id.Trim('{','}'), interfaceId.Trim('{','}'),
                    StringComparison.OrdinalIgnoreCase);
        }

        private Cause Timeout(long t)
        {
            if (lastRemote <= 0 || t < lastRemote) return Cause.ExitExpired;
            if (recovery != null && recovery.Retrying)
            {
                if (t >= recovery.StopAt) return Cause.ExitExpired;
                if (recovery.Network != NetworkRevision()) return Cause.RouteChanged;
                if (!uniqueLocalBinding) return Cause.BindingChanged;
                if (Expired(lastLocal, t, RecentLocalMs)) return Cause.LocalExpired;
                if (Expired(lastFirewallFirst, t, FirewallIdleMilliseconds)) return Cause.Firewall1Expired;
                if (Expired(lastFirewallSecond, t, FirewallIdleMilliseconds)) return Cause.Firewall2Expired;
                if (!ReservationCurrent(t)) return Cause.ExitUnverified;
            }
            if (t >= ExitDue(t)) return Cause.ExitExpired;
            if (lastLocal <= 0 || t < lastLocal || t >= LocalDue()) return Cause.LocalExpired;
            if (!firewallSegmentsArmed) return Cause.None;
            if (lastFirewallFirst <= 0 || t < lastFirewallFirst || t >= FirewallGroupDue(1)) return Cause.Firewall1Expired;
            if (lastFirewallSecond <= 0 || t < lastFirewallSecond || t >= FirewallGroupDue(2)) return Cause.Firewall2Expired;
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
                case Cause.RouteChanged: return "The network changed while exit verification was pending.";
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
            ConfirmObservedLocal(started, verifiedLocal, verifiedIndex, verifiedId, recheck, fixtureTransport != null);
        }

        public void ConfirmObservedLocal(long started, string verifiedLocal, int verifiedIndex,
            string verifiedId, bool recheck, bool unique)
        {
            Cause cause;
            long t, previousStart = 0, previousCompletion = 0;
            bool checkedBinding = false;
            lock (gate)
            {
                if (!running || closing || failure != null) throw new InvalidOperationException(failure ?? "Protection stopped.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && (started < lastLocal || started < localCompleted ||
                    (checkedRound != 0 && checkedRound != started) || Expired(started,t, LocalEvidenceMilliseconds)))
                    cause = Cause.LocalInvalid;
                if (cause == Cause.None && (!SameLocalBinding(verifiedLocal, verifiedIndex, verifiedId) ||
                    (!unique && recovery != null && recovery.Retrying)))
                    cause = Cause.BindingChanged;
                if (cause == Cause.None)
                {
                    uniqueLocalBinding = unique;
                    if (live) { ++localCount; maxLocalGap = Math.Max(maxLocalGap, GapMs(lastLocal, t)); }
                    previousStart = lastLocal;
                    previousCompletion = localCompleted;
                    checkedBinding = checkedRound != 0;
                    lastLocal = started;
                    localCompleted = t;
                    checkedRound = checkedUntil = 0;
                    // Repeated notifications for the same verified binding must not
                    // invalidate all outstanding responses during a route notification burst.
                    if (recheck && requestedAt == 0) requestedAt = t;
                    Monitor.Pulse(gate);
                }
                else companionInvalidated = true;
            }
            if (cause == Cause.None)
            {
                if (GuardRunLog.Recording)
                    GuardRunLog.Write("LocalConfirmed", "start=" + started + " end=" + t +
                        " roundMs=" + GapMs(started, t) + " evidenceMs=" + GapMs(previousStart, t) +
                        " checkpoint=" + checkedBinding + " previousCompleted=" + previousCompletion);
                return;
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
            GuardRunLog.FirewallRound row = new GuardRunLog.FirewallRound();
            lock (gate)
            {
                if (!running || closing || failure != null) throw new InvalidOperationException(failure ?? "Protection stopped.");
                if (!firewallSegmentsArmed) throw new InvalidOperationException("Firewall segment evidence has not been armed.");
                if (wasLive && !live) throw new InvalidOperationException("The protected session has ended.");
                t = now();
                cause = Timeout(t);
                if (cause == Cause.None && (splitFirewall != lane ||
                    (!lane && firewallReadMask != 0 && firewallReadMask != (segment == 0 ? 3 : segment)) ||
                    (lane &&
                    ((firewallReadMask & segment) == 0 ||
                    started != (segment == 1 ? firstLaneStart : secondLaneStart)))))
                    cause = Cause.FirewallInvalid;
                // A full read is indivisible. A partial result only covers its own group.
                bool classRead = lane && (verifiedClasses & segment) != 0;
                if (cause == Cause.None && (Expired(started, t, classRead ? LiveReadMilliseconds : FirewallIdleMilliseconds) ||
                    (lane && (filtering & segment) != 0) ||
                    (segment != 2 && started <= lastFirewallFirst) || (segment != 1 && started <= lastFirewallSecond)))
                    cause = Cause.FirewallInvalid;
                if (cause == Cause.None)
                {
                    FirewallTrace trace = lane ? (segment == 1 ? firstTrace : secondTrace) : serialTrace;
                    row = Round(trace, segment, started, t);
                    if (live)
                    {
                        if ((segment != 2 && t - lastFirewallFirst >= Ticks(FirewallIdleMilliseconds)) ||
                            (segment != 1 && t - lastFirewallSecond >= Ticks(FirewallIdleMilliseconds)))
                            ++firewallSlowRecoveries;
                        ++groupCount;
                        if (segment == 0) ++fullOk;
                        // Admission, a full pass, queueing and partial progress
                        // are never substitutes for two live segment receipts.
                        if (!lane)
                            confirmedSerialSegments = segment == 0 ? 0 :
                                (confirmedSerialSegments | (firewallReadMask == segment ? segment : 0));
                        if (segment != 2) { ++firstOk; maxFirstGap = Math.Max(maxFirstGap, GapMs(lastFirewallFirst, t)); }
                        if (segment != 1) { ++secondOk; maxSecondGap = Math.Max(maxSecondGap, GapMs(lastFirewallSecond, t)); }
                        maxGroupGap = Math.Max(maxFirstGap, maxSecondGap);
                        maxFirewallRead = Math.Max(maxFirewallRead, GapMs(started, t));
                    }
                    guardedFirst = null;
                    if (lane)
                    {
                        firstFocusedReads &= ~segment;
                        if (segment == 1) firstLaneStart = 0;
                        else secondLaneStart = 0;
                        filtersEntered &= ~segment;
                        filtering &= ~segment;
                        laneProfiles &= ~segment;
                        verifiedClasses &= ~segment;
                        firewallReadMask &= ~segment;
                    }
                    else
                    {
                        // Keep the routing map only across the first timed
                        // serial A and its immediately following timed B.
                        if (startupMembership != null && live && fullOk == 0 && firstOk == 1 &&
                            segment == 1 && secondOk == 0 && confirmedSerialSegments == 1)
                            startupOwner = Thread.CurrentThread;
                        else if (segment != 2 || startupOwner != Thread.CurrentThread || firstOk != 1 ||
                            secondOk != 1 || confirmedSerialSegments != 3 || fullOk != 0)
                        {
                            startupMembership = null;
                            startupOwner = null;
                        }
                        firewallReadMask = 0;
                    }
                    if (segment != 2)
                    {
                        lastFirewallFirst = started;
                        firstCompleted = lane ? t : 0;
                        directFirstStart = 0;
                        directFirstThread = null;
                    }
                    if (segment != 1)
                    {
                        lastFirewallSecond = started;
                        secondCompleted = lane ? t : 0;
                        directSecondStart = 0;
                        if (!lane) directFirstThread = null;
                    }
                    Monitor.Pulse(gate);
                }
                else companionInvalidated = true;
            }
            if (cause == Cause.None) { GuardRunLog.RecordRound("FirewallConfirm", row); return; }
            Trip(cause, null, t);
            throw new InvalidOperationException(Describe(cause));
        }

        private int DeadlineWait(long t, int nominal)
        {
            long due = Math.Min(ExitDue(t), LocalDue());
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

        private static bool IndependentAvailable(ExitProbe.Progress round)
        {
            return round != null && round.Independent != null && !round.IndependentDispatched;
        }

        private bool CanStartCompanion(ExitProbe.Progress round, ExitProbe.PendingTls pending, long t)
        {
            // The two remaining checks run in sequence. Reserve the same
            // windows used by dispatch, including the independent lookup.
            int reserve = ExitProbe.ConfirmationWindow(IndependentAvailable(round)) +
                ExitProbe.ConfirmationWindow(false);
            return pending != null && !round.Recovery && live && !closing && failure == null && !companionInvalidated &&
                round.Pending == pending && round.Current.Stage == "TLS" && !pending.Handshake.IsCompleted &&
                t - pending.AttemptStarted < Ticks(ExitProbe.MonitorAttemptMs) &&
                // Keep the usual two-second delay whenever both windows fit.
                // A pending third handshake and the minimum stagger still apply.
                (t - pending.Started >= Ticks(ExitProbe.PendingTlsMs) ||
                    (t - pending.Started >= Ticks(100) &&
                    t - lastRemote >= Ticks(EvidenceMilliseconds - reserve))) &&
                (requestedAt == 0 || pending.AttemptStarted >= requestedAt) &&
                Timeout(t) == Cause.None;
        }

        // The first supplemental slot can check the same approved exit through
        // another operator. A fresh result must still belong to this exact round.
        private sealed class ExitConfirmation
        {
            internal ExitProbe.Progress Round;
            internal ExitProbe.PendingTls Target;
            internal long Queued, Due;
            internal long AttemptStarted;
            internal bool Final, Dispatched, Independent;
            internal Task<ExitProbeResult> Work;
        }

        private ExitConfirmation PlanConfirmation(ExitProbe.Progress round, ExitProbe.PendingTls target, long t, bool final)
        {
            bool independent = IndependentAvailable(round);
            int window = ExitProbe.ConfirmationWindow(independent);
            return new ExitConfirmation {
                Round = round, Target = target, Queued = t, Final = final,
                Independent = independent,
                AttemptStarted = target == null ? round.IndependentAttempt : target.AttemptStarted,
                Due = Math.Min(lastRemote + Ticks(EvidenceMilliseconds), t + Ticks(window))
            };
        }

        private Task<ExitProbeResult> StartConfirmation(ExitConfirmation check)
        {
            var token = stop.Token;
            var work = Task.Factory.StartNew(delegate
            {
                lock (gate)
                {
                    long t = now();
                    if (!live || closing || failure != null || companionInvalidated || inFlight != check.Round ||
                        t < check.Queued || t >= check.Due || Timeout(t) != Cause.None ||
                        (requestedAt != 0 && check.AttemptStarted < requestedAt)) return null;
                    if (!check.Final && !CanStartCompanion(check.Round, check.Target, t)) return null;
                    if (check.Independent)
                    {
                        if (check.Round.IndependentDispatched || check.Round.Independent == null ||
                            check.AttemptStarted != check.Round.IndependentAttempt) return null;
                        check.Round.IndependentDispatched = true;
                    }
                    else if (check.Target == null) return null;
                    check.Dispatched = true;
                    if (observationOnly && check.Independent) { ++independentRequests; observedIndependent = null; }
                    if (check.Final) ++finalStarted;
                    else ++companionStarted;
                }
                if (check.Independent) return check.Round.Independent(token, check.Due);
                return check.Target.Probe(token, check.Due, check.Final);
            }, token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            work.ContinueWith(t => { GC.KeepAlive(t.Exception); }, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            return work;
        }

        // A third primary failure can precede both TLS and a concurrent
        // check. An independent request has its own DNS lookup and socket.
        // A same-site retry still requires a completed pinned handshake.
        private ExitConfirmation AfterPrimary(ExitProbe.Progress round, ExitProbeResult primary, long launched, long t)
        {
            if (round == null || round != inFlight || round.Recovery || round.CompanionScheduled ||
                !live || closing || failure != null || companionInvalidated ||
                lastRemote + Ticks(EvidenceMilliseconds) - t < Ticks(2000)) return null;
            var target = round.Pending;
            if ((target == null || !target.Handshake.IsCompleted) &&
                (round.Independent == null || round.IndependentDispatched)) return null;
            var plan = PlanConfirmation(round, target, t, true);
            if (!MayConfirm(primary, plan, launched, t)) return null;
            round.CompanionScheduled = true;
            return plan;
        }

        private bool MayConfirm(ExitProbeResult primary, ExitConfirmation check, long launched, long t)
        {
            return live && !companionInvalidated && check != null && check.Round == inFlight &&
                ExitProbe.RecoverableProofLoss(primary) && primary.Attempts == 3 &&
                primary.AttemptStartedTicks == check.AttemptStarted &&
                (!check.Independent || check.Round.IndependentAttempt == check.AttemptStarted) &&
                primary.AttemptStartedTicks >= launched && primary.AttemptStartedTicks < check.Queued &&
                primary.AttemptFinishedTicks >= primary.AttemptStartedTicks && primary.AttemptFinishedTicks <= t &&
                (requestedAt == 0 || primary.AttemptStartedTicks >= requestedAt);
        }

        private bool CanReplace(ExitProbeResult alternate, ExitConfirmation check, long t)
        {
            return MatchesOpening(alternate) && ExitProbe.ValidCompanionTiming(alternate) &&
                alternate.AttemptStartedTicks >= check.Queued && alternate.AttemptFinishedTicks < check.Due &&
                alternate.AttemptFinishedTicks <= t && !Expired(alternate.AttemptStartedTicks, t);
        }

        private void Watch()
        {
            try
            {
                Task<ExitProbeResult> current = null;
                ExitConfirmation confirmation = null;
                ExitProbe.Progress observed = null;
                long launched = 0;
                string reservationResult = null;
                for (;;)
                {
                    bool begin = false, companionVeto = false, independentAccepted = false;
                    bool startingRecovery = false, retrying = false, recovered = false;
                    long launchRevision = -1, replyDeadline = 0, retryDeadline = 0;
                    ExitConfirmation start = null;
                    Cause cause;
                    long t;
                    ExitProbeResult deny = null;
                    lock (gate)
                    {
                        if (closing || failure != null || (wasLive && !live)) return;
                        bool primaryDone = current != null && current.IsCompleted;
                        bool done = confirmation != null && confirmation.Work.IsCompleted;
                        t = now();
                        cause = Timeout(t);
                        ExitProbeResult alternate = null;
                        if (cause == Cause.None && done)
                        {
                            var worker = confirmation.Work;
                            ExitProbeResult candidate = worker.Status == TaskStatus.RanToCompletion ? worker.Result : null;
                            if (observationOnly && confirmation.Independent) observedIndependent = candidate;
                            // A conflicting result can veto even after a primary success.
                            // It can never authorize another round.
                            if (live)
                            {
                                cause = CompanionDenial(candidate);
                                if (cause != Cause.None)
                                {
                                    ++companionDenied;
                                    companionVeto = true;
                                    deny = candidate;
                                }
                                else if (confirmation.Round == observed)
                                    alternate = candidate;
                            }
                            // The handshake can finish between planning and
                            // dispatch. A skipped worker sent no request and
                            // provided no verdict. Only this same completed
                            // handshake may still qualify for a final check.
                            if (confirmation.Round == observed && !confirmation.Final &&
                                !confirmation.Dispatched && confirmation.Target.Handshake.IsCompleted &&
                                worker.Status == TaskStatus.RanToCompletion && candidate == null)
                            {
                                observed.CompanionScheduled = false;
                                confirmation = null;
                            }
                            else if (confirmation.Round != observed || current == null)
                                confirmation = null;
                        }
                        if (cause == Cause.None && primaryDone && confirmation == null &&
                            current.Status == TaskStatus.RanToCompletion)
                            start = AfterPrimary(observed, current.Result, launched, t);
                        bool eligible = cause == Cause.None && primaryDone &&
                            current.Status == TaskStatus.RanToCompletion && MayConfirm(current.Result, confirmation, launched, t);
                        if (eligible)
                        {
                            // A transient result does not disprove the last good exit.
                            // Do not cancel an in-flight check just because its sibling
                            // finished first. Never wait on the worker or move a clock.
                            // An expired deadline invalidates a positive answer. A cancelled
                            // transport can still be publishing its negative result. Let it
                            // finish before deciding on the existing final slot. Never overlap
                            // workers, accept late evidence, reset a timer or block the gate.
                            bool mayFinish = !confirmation.Final && confirmation.Dispatched &&
                                confirmation.Target != null && lastRemote + Ticks(EvidenceMilliseconds) - t >= Ticks(2000);
                            // An independent check may now be the last usable slot. It may
                            // publish a transport failure, but cannot renew a late receipt.
                            if (!confirmation.Final && confirmation.Dispatched && recovery == null &&
                                lastRemote + Ticks(EvidenceMilliseconds) - t < Ticks(2000))
                                reservationResult = ReserveRecovery(observed, current.Result, t, confirmation, null);
                            if (!done && (t < confirmation.Due || mayFinish || WaitingForFinalReturn(confirmation, t)))
                            {
                                Monitor.Wait(gate, DeadlineWait(t, 25));
                                continue;
                            }
                            // Both paths can encounter the same short tunnel outage.
                            // At most one fresh, non-overlapping check may use the
                            // remaining original window. Never repeat a policy denial.
                            if (done && !confirmation.Final && ExitProbe.RecoverableProofLoss(alternate) &&
                                alternate.AttemptStartedTicks >= confirmation.Queued &&
                                alternate.AttemptFinishedTicks >= alternate.AttemptStartedTicks &&
                                alternate.AttemptFinishedTicks <= t &&
                                lastRemote + Ticks(EvidenceMilliseconds) - t >= Ticks(2000))
                            {
                                start = PlanConfirmation(observed, confirmation.Target, t, true);
                            }
                        }
                        if (cause == Cause.None && start != null && start.Final && primaryDone)
                            reservationResult = ReserveRecovery(observed, current.Result, t, start, alternate);
                        if (cause == Cause.None && primaryDone && start == null)
                        {
                            if (current.IsFaulted || current.IsCanceled)
                            {
                                if (current.IsFaulted) GC.KeepAlive(current.Exception);
                                cause = Cause.ExitInterrupted;
                            }
                            else
                            {
                                ExitProbeResult response = current.Result;
                                bool replaced = eligible && !Expired(lastRemote,t) &&
                                    CanReplace(alternate, confirmation, t);
                                if (eligible && done && !replaced && StartRecovery(confirmation, alternate, t))
                                    startingRecovery = true;
                                if (replaced)
                                {
                                    alternate.Attempts = response.Attempts;
                                    alternate.AttemptHistory = response.AttemptHistory +
                                        (confirmation.Independent ? ",Independent.Verified" :
                                         confirmation.Final ? ",Final.Verified" : ",Companion.Verified");
                                    independentAccepted = confirmation.Independent;
                                    if (!String.IsNullOrEmpty(response.AttemptTiming) && !String.IsNullOrEmpty(alternate.AttemptTiming))
                                        alternate.AttemptTiming = response.AttemptTiming + "," + alternate.AttemptTiming;
                                    if (confirmation.Final) ++finalReplaced;
                                    else ++companionReplaced;
                                    response = alternate;
                                }
                                if (startingRecovery)
                                {
                                    // No receipt, no clock update. The previous round is finished.
                                }
                                else if (!MatchesOpening(response))
                                {
                                    cause = response != null && response.Ok ?
                                        Cause.ExitRejected : Cause.ExitUnverified;
                                    deny = response;
                                }
                                else if (observed.Recovery && (!ReservationCurrent(t) ||
                                    observed.NetworkAtQueue != NetworkRevision()))
                                    cause = Cause.ExitUnverified;
                                else if (response.AttemptStartedTicks < launched || Expired(response.AttemptStartedTicks,t))
                                    cause = Cause.ExitStale;
                                else if (requestedAt == 0 || response.AttemptStartedTicks >= requestedAt)
                                {
                                    if (live)
                                    {
                                        int latency = GapMs(response.AttemptStartedTicks, t);
                                        ++okCount;
                                        if (observed.Recovery)
                                        {
                                            ++recoveredRounds;
                                            recoveredAttempts += response.Attempts;
                                        }
                                        else if (response.Attempts == 2) ++secondTry;
                                        else if (response.Attempts == 3 && !replaced) ++thirdTry;
                                        if (latency >= 3000) ++overThree;
                                        totalLatency += latency;
                                        maxLatency = Math.Max(maxLatency, latency);
                                        maxExitGap = Math.Max(maxExitGap, GapMs(lastRemote, t));
                                    }
                                    recovered = observed.Recovery;
                                    recovery = null;
                                    lastProofNetwork = observed.NetworkAtQueue;
                                    lastRemote = response.AttemptStartedTicks;
                                    lastExitCompleted = t;
                                    last = response;
                                    sequence++;
                                    requestedAt = 0;
                                }
                            }
                            if (cause == Cause.None) inFlight = null;
                            if (done) confirmation = null;
                            current = null;
                        }
                        if (cause == Cause.None && start == null)
                        {
                            var pending = observed == null ? null : observed.Pending;
                            if (observationOnly && finishRequested && current == null &&
                                confirmation == null && requestedAt == 0)
                            {
                                observationComplete = true;
                                closing = true;
                                live = false;
                                Monitor.PulseAll(gate);
                                return;
                            }
                            if (current == null && (!finishRequested || requestedAt > 0) && ExitSampleDue(t))
                            {
                                begin = true;
                                launched = t;
                                retrying = recovery != null && recovery.Retrying;
                                if (retrying) retryDeadline = recovery.StopAt;
                                launchRevision = NetworkRevision();
                                if (live && requestedAt == 0 && !retrying && okCount > 0)
                                    replyDeadline = lastRemote + Ticks(EvidenceMilliseconds);
                            }
                            else if (current != null && confirmation == null && !observed.CompanionScheduled &&
                                CanStartCompanion(observed, pending, t))
                            {
                                start = PlanConfirmation(observed, pending, t, false);
                                observed.CompanionScheduled = true;
                            }
                            else
                            {
                                Monitor.Wait(gate, DeadlineWait(t, current == null && confirmation == null ? 90 : 25));
                            }
                        }
                    }
                    if (cause != Cause.None) { Trip(cause, deny, t, companionVeto); return; }
                    if (reservationResult != null)
                        GuardRunLog.Write("ExitProbe.Recovery", "stage=Reserve result=" + reservationResult);
                    reservationResult = null;
                    if (startingRecovery) GuardRunLog.Write("ExitProbe.Recovery",
                        "stage=Granted maxAgeMs=" + RecoveryAgeMs.ToString(CultureInfo.InvariantCulture));
                    if (recovered) GuardRunLog.Write("ExitProbe.Recovery", "stage=Verified");
                    if (independentAccepted) GuardRunLog.Write("ExitProbe.IndependentAccepted", "PolicyAndOpeningMatched");
                    if (begin)
                    {
                        var token = stop.Token;
                        observed = new ExitProbe.Progress(now) {
                            MatchesSession = MatchesOpening,
                            NetworkAtQueue = launchRevision, Recovery = retrying, ReplyDeadline = replyDeadline,
                            RecoveryDeadline = retryDeadline,
                            BeforeRecoveryAttempt = retrying ? (Func<bool>)AllowRecoveryDispatch : null,
                            AllowIndependent = !retrying && IndependentExit.CountryKnown(openingCountry)
                        };
                        observed.Enter("Queue");
                        inFlight = observed;
                        ExitProbe.Progress round = observed;
                        current = Task.Run<ExitProbeResult>(delegate {
                            return fixture == null
                                ? ExitProbe.StartTrackedMonitor(policy, address, index, interfaceId, token, round, fixtureTransport)
                                : fixture(token);
                        }, token);
                    }
                    if (start != null)
                    {
                        confirmation = start;
                        try { confirmation.Work = StartConfirmation(start); }
                        catch (TaskSchedulerException) { confirmation = null; }
                    }
                }
            }
            catch { Trip(Cause.MonitorError,null,now()); }
        }

        private void Trip(Cause cause, ExitProbeResult response, long t, bool requireLive = false)
        {
            long localDeadline = 0, stopReturned = 0;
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
                // Only sample diagnostics AFTER requesting the job cutoff.
                if (cause == Cause.LocalExpired)
                {
                    stopReturned = Stopwatch.GetTimestamp();
                    localDeadline = LocalDue();
                    if (recovery != null && recovery.Retrying)
                        localDeadline = Math.Min(localDeadline, lastLocal + Ticks(RecentLocalMs));
                }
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
            // Enforcement has already been requested. Capture any pending
            // associations before cancellation can retire the remaining rows.
            if (GuardRunLog.Recording && (cause == Cause.Firewall1Expired || cause == Cause.Firewall2Expired ||
                cause == Cause.FirewallInvalid || cause == Cause.FirewallCoverage))
            {
                try
                {
                    GuardRunLog.Write("Filter.Cutoff", "session=" + LogSession + " decided=" + t +
                        " frequency=" + Stopwatch.Frequency + FirewallAssociationBudget.Activity());
                }
                catch (Exception) { }
            }
            try { stop.Cancel(); } catch { }
            Action<long> request = Volatile.Read(ref ResourceCutoff);
            if (request != null) try { request(t); } catch (Exception) { }
            PublishTrip("Pending");
            if (localDeadline > 0 && GuardRunLog.Recording)
                GuardRunLog.Write("LocalCutoff", "due=" + localDeadline + " decided=" + t +
                    " stopReturned=" + stopReturned + " frequency=" + Stopwatch.Frequency +
                    " lateMs=" + GapMs(localDeadline, t) + " requested=" + (!observationOnly && !cutoffFailed));
            if (recovery != null && recovery.Retrying)
                GuardRunLog.Write("ExitProbe.Recovery", "stage=Stopped cause=" + cause.ToString());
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
