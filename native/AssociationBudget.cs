using System;
using System.Diagnostics;
using System.Globalization;
using System.Threading;

namespace ClaudeGuardNative
{
    // One budget per protection owner. Only association subscriptions use it.
    // Its gate protects bookkeeping, never a provider call or proof check.
    internal sealed class AssociationBudget
    {
        internal const int LaneLimit = 12;
        internal const int DefaultLimit = 16;
        private const int Reserve = 4;
        internal readonly object Gate = new object();
        internal readonly int Limit;
        private readonly Lane[] lanes = new Lane[2];
        // Retain only counters from each most recent collector. No provider,
        // identity, filter, subscription or prior proof is held by a Lane.
        private readonly Lane[] recent = new Lane[2];
        private readonly int[] occupied = new int[2];
        private int last = 1;
        private Deadlines due = new Deadlines(0, Int64.MaxValue, Int64.MaxValue);

        internal AssociationBudget(int limit = DefaultLimit)
        {
            if (limit < LaneLimit || limit > 2 * LaneLimit) throw new ArgumentOutOfRangeException("limit");
            Limit = limit;
        }

        internal struct Deadlines
        {
            internal readonly long Sample, First, Second;
            internal Deadlines(long sample, long first, long second)
            {
                Sample = sample; First = first; Second = second;
            }
        }

        internal void Prioritize(Deadlines deadlines)
        {
            lock (Gate)
            {
                if (deadlines.Sample < due.Sample) return;
                bool changed = due.First != deadlines.First || due.Second != deadlines.Second;
                due = deadlines;
                if (changed) Monitor.PulseAll(Gate);
            }
        }

        internal sealed class Metrics
        {
            internal int Starts, Retired, Retries, LanePeak, SharedPeak, CapacityWaits;
            internal long CapacityTicks, ProviderTicks, DisposeTicks;
            internal long LastReply, LastSuccess, LongestReply;
            internal int Terminals;

            // The callback already holds the admission gate. No logging,
            // calls into the session or allocation while it is held.
            internal void Terminal(long began, long ended, bool accepted)
            {
                ++Terminals;
                LastReply = ended;
                if (accepted) LastSuccess = ended;
                LongestReply = Math.Max(LongestReply, ended - began);
            }

            private static long Ms(long ticks) { return ticks * 1000L / Stopwatch.Frequency; }

            internal string Describe(int limit)
            {
                return String.Format(CultureInfo.InvariantCulture,
                    " limit={0} lanePeak={1} sharedPeak={2} starts={3} retired={4} pending={5} retries={6}" +
                    " capacityWaits={7} capacityMs={8} providerSumMs={9} disposeSumMs={10}" +
                    " terminals={11} longestReplyMs={12}",
                    limit, LanePeak, SharedPeak, Starts, Retired, Starts - Retired, Retries,
                    CapacityWaits, Ms(CapacityTicks), Ms(ProviderTicks), Ms(DisposeTicks),
                    Terminals, Ms(LongestReply));
            }
        }

        internal Lane Open(int group, int pending, Metrics metrics)
        {
            if (group != 1 && group != 2) throw new ArgumentOutOfRangeException("group");
            if (pending <= 0 || metrics == null) throw new ArgumentException("No pending association work.");
            lock (Gate)
            {
                int index = group - 1;
                if (lanes[index] != null) throw new InvalidOperationException("Association reader already active.");
                metrics.SharedPeak = occupied[0] + occupied[1];
                return recent[index] = lanes[index] = new Lane(this, index, pending, metrics);
            }
        }

        // The sampler must not hold up a provider or the stop path. Copy numeric
        // state without waiting, then format it after leaving the gate.
        private struct Observation
        {
            private readonly int active, occupied, pending, started, replies, retired, peak;
            private readonly long capacityTicks, lastReply, lastSuccess;

            internal Observation(AssociationBudget owner, int index, long stamp)
            {
                var lane = owner.recent[index];
                active = owner.lanes[index] != null ? 1 : 0;
                occupied = owner.occupied[index];
                pending = lane == null ? 0 : lane.Pending;
                started = lane == null ? 0 : Volatile.Read(ref lane.Stats.Starts);
                replies = lane == null ? 0 : lane.Stats.Terminals;
                retired = lane == null ? 0 : Volatile.Read(ref lane.Stats.Retired);
                peak = lane == null ? 0 : lane.Stats.SharedPeak;
                capacityTicks = lane == null ? 0 : lane.Waited(stamp);
                lastReply = lane == null ? 0 : lane.Stats.LastReply;
                lastSuccess = lane == null ? 0 : lane.Stats.LastSuccess;
            }

            internal string Fields(string prefix)
            {
                return String.Format(CultureInfo.InvariantCulture,
                    " {0}Active={1} {0}Slots={2} {0}Unissued={3} {0}Starts={4} {0}Terminals={5}" +
                    " {0}Retired={6} {0}PeakBoth={7} {0}CapacityTicks={8} {0}LastReply={9} {0}LastSuccess={10}",
                    prefix, active, occupied, pending, started, replies, retired, peak,
                    capacityTicks, lastReply, lastSuccess);
            }
        }

        internal string Activity()
        {
            if (!Monitor.TryEnter(Gate)) return " busy=1";
            Observation first, second;
            long stamp;
            try
            {
                stamp = Stopwatch.GetTimestamp();
                first = new Observation(this, 0, stamp);
                second = new Observation(this, 1, stamp);
            }
            finally { Monitor.Exit(Gate); }
            return " busy=0 sampled=" + stamp + " limit=" + Limit +
                first.Fields("a") + second.Fields("b");
        }

        private int Reserved(int index)
        {
            Lane lane = lanes[index];
            return lane == null ? 0 : Math.Max(0, Math.Min(Reserve - occupied[index], lane.Pending));
        }

        private bool HasRoom(Lane lane, int free)
        {
            return lane != null && lane.Waiting && lane.Pending > 0 && occupied[lane.Index] < LaneLimit &&
                free > Reserved(1 - lane.Index);
        }

        private bool MayEnter(Lane lane)
        {
            int free = Limit - occupied[0] - occupied[1];
            if (!HasRoom(lane, free)) return false;
            int peer = 1 - lane.Index;
            if (!HasRoom(lanes[peer], free)) return true;
            int ownReserve = Reserved(lane.Index), peerReserve = Reserved(peer);
            if (ownReserve != peerReserve) return ownReserve > peerReserve;
            if (due.First != due.Second) return lane.Index == (due.First < due.Second ? 0 : 1);
            return lane.Index != last;
        }

        internal sealed class Lane : IDisposable
        {
            private readonly AssociationBudget budget;
            internal readonly int Index;
            internal readonly Metrics Stats;
            internal int Pending;
            internal bool Waiting;
            private long waitBegan;

            internal Lane(AssociationBudget budget, int index, int pending, Metrics metrics)
            {
                this.budget = budget;
                Index = index;
                Pending = pending;
                Stats = metrics;
            }

            // Called with Gate held, also immediately before waiting so a
            // provider callback or a peer retirement cannot lose its wakeup.
            internal bool MayEnter() { return budget.MayEnter(this); }

            internal bool TryEnter()
            {
                lock (budget.Gate)
                {
                    if (budget.lanes[Index] != this || Pending == 0) throw new InvalidOperationException("No association slot requested.");
                    Waiting = true;
                    if (!MayEnter())
                    {
                        if (waitBegan == 0)
                        {
                            waitBegan = Stopwatch.GetTimestamp();
                            ++Stats.CapacityWaits;
                        }
                        return false;
                    }
                    EndWait();
                    --Pending;
                    int active = ++budget.occupied[Index];
                    int shared = active + budget.occupied[1 - Index];
                    Stats.LanePeak = Math.Max(Stats.LanePeak, active);
                    Stats.SharedPeak = Math.Max(Stats.SharedPeak, shared);
                    Lane peer = budget.lanes[1 - Index];
                    if (peer != null) peer.Stats.SharedPeak = Math.Max(peer.Stats.SharedPeak, shared);
                    budget.last = Index;
                    Monitor.PulseAll(budget.Gate);
                    return true;
                }
            }

            internal long Waited(long stamp)
            {
                return Stats.CapacityTicks + (waitBegan == 0 ? 0 : stamp - waitBegan);
            }

            private void EndWait()
            {
                if (waitBegan != 0) Stats.CapacityTicks += Stopwatch.GetTimestamp() - waitBegan;
                waitBegan = 0;
                Waiting = false;
            }

            internal void RetireSlot()
            {
                lock (budget.Gate)
                {
                    --budget.occupied[Index];
                    Monitor.PulseAll(budget.Gate);
                }
            }

            public void Dispose()
            {
                lock (budget.Gate)
                {
                    if (budget.lanes[Index] != this) return;
                    EndWait();
                    budget.lanes[Index] = null;
                    // Unconfirmed disposals keep their slots charged for
                    // the rest of the owner's lifetime, even on a new pair.
                    Monitor.PulseAll(budget.Gate);
                }
            }
        }
    }
}
