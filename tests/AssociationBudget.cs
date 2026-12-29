using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using ClaudeGuardNative;

internal static class AssociationBudgetFixture
{
    private const int Count = 336;

    private static void Check(bool condition, string observation)
    {
        if (!condition) throw new InvalidOperationException(observation);
    }

    private sealed class Schedule
    {
        private readonly AssociationBudget budget;
        private readonly AssociationBudget.Lane[] lanes = new AssociationBudget.Lane[2];
        private readonly AssociationBudget.Metrics[] metrics = { new AssociationBudget.Metrics(), new AssociationBudget.Metrics() };
        private readonly List<int>[] due = { new List<int>(), new List<int>() };
        private readonly int[] started = new int[2];
        private readonly int[] retired = new int[2];
        private readonly int[] finished = new int[2];
        private readonly int[] latency;
        private readonly int join;
        private int peak;

        internal Schedule(int cap, bool earlierIsA, int delayedPeer)
        {
            budget = new AssociationBudget(cap);
            latency = earlierIsA ? new[] {55, 38} : new[] {38, 55};
            budget.Prioritize(new AssociationBudget.Deadlines(1, earlierIsA ? 8000 : 9000, earlierIsA ? 9000 : 8000));
            join = delayedPeer;
        }

        private bool Start(int index, int now)
        {
            var lane = lanes[index];
            if (lane == null || started[index] == Count || due[index].Count == AssociationBudget.LaneLimit || !lane.TryEnter()) return false;
            due[index].Add(now + latency[index] + started[index] % 5);
            ++started[index];
            ++metrics[index].Starts;
            peak = Math.Max(peak, due[0].Count + due[1].Count);
            Check(due[index].Count <= AssociationBudget.LaneLimit && peak <= budget.Limit, "outstanding cap");
            return true;
        }

        internal int[] Run()
        {
            lanes[0] = budget.Open(1, Count, metrics[0]);
            for (int now = 0; now < 10000 && retired[0] + retired[1] < 2 * Count; ++now)
            {
                if (now == join) lanes[1] = budget.Open(2, Count, metrics[1]);
                for (int i = 0; i < 2; ++i)
                {
                    for (int slot = due[i].Count - 1; slot >= 0; --slot)
                    {
                        if (due[i][slot] > now) continue;
                        due[i].RemoveAt(slot);
                        lanes[i].RetireSlot();
                        ++metrics[i].Retired;
                        if (++retired[i] == Count)
                        {
                            finished[i] = now;
                            lanes[i].Dispose();
                        }
                    }
                }
                bool progress;
                do { progress = Start(0, now) | Start(1, now); } while (progress);
                if (now == 0 && join != 0) Check(started[0] == 12, "standalone width");
                if (now == join + 60) Check(retired[0] != 0 && started[1] >= 4, "reserved peer progress");
                Check(started[0] == retired[0] + due[0].Count && started[1] == retired[1] + due[1].Count, "lease accounting");
            }
            Check(retired[0] == Count && retired[1] == Count, "both groups completed without deadlock");
            Check(peak == budget.Limit && metrics[0].SharedPeak == peak && metrics[1].SharedPeak == peak, "aggregate high water mark");
            foreach (var stats in metrics) Check(stats.Starts == Count && stats.Retired == Count, "balanced completion counters");
            return finished;
        }
    }

    private static void Priority()
    {
        var budget = new AssociationBudget(16);
        using (var a = budget.Open(1, 20, new AssociationBudget.Metrics()))
        using (var b = budget.Open(2, 20, new AssociationBudget.Metrics()))
        {
            for (int i = 0; i < 8; ++i)
                Check(a.TryEnter() && b.TryEnter(), "paired admission");
            budget.Prioritize(new AssociationBudget.Deadlines(2, 300, 200));
            Check(!a.TryEnter() && !b.TryEnter(), "full shared pool");
            b.RetireSlot();
            Check(!a.TryEnter() && b.TryEnter(), "earlier B receives spare slot");
            Check(!b.TryEnter(), "B remains backlogged");
            budget.Prioritize(new AssociationBudget.Deadlines(3, 100, 200));
            budget.Prioritize(new AssociationBudget.Deadlines(2, 300, 200));
            a.RetireSlot();
            Check(!b.TryEnter() && a.TryEnter(), "updated A priority survives a stale sample");
            for (int i = 0; i < 8; ++i) { a.RetireSlot(); b.RetireSlot(); }
        }
    }

    // Exercise the monitor wakeup with an admission queued on one thread and
    // subscription retirement or reader cancellation performed on another.
    private static void WakeOnRetirement(bool cancelWaitingPeer)
    {
        var budget = new AssociationBudget(12);
        using (var a = budget.Open(1, 20, new AssociationBudget.Metrics()))
        using (var b = budget.Open(2, 20, new AssociationBudget.Metrics()))
        using (var queued = new ManualResetEvent(false))
        {
            for (int i = 0; i < 8; ++i) Check(a.TryEnter(), "A reserves room for B");
            if (!cancelWaitingPeer)
                for (int i = 0; i < 4; ++i) Check(b.TryEnter(), "B takes reserved slots");
            var waiter = cancelWaitingPeer ? a : b;
            Exception failure = null;
            bool entered = false;
            var worker = new Thread(delegate()
            {
                try
                {
                    lock (budget.Gate)
                    {
                        Check(!waiter.TryEnter(), "reader blocks at capacity");
                        queued.Set();
                        while (!waiter.MayEnter()) Check(Monitor.Wait(budget.Gate, 3000), "missed wakeup");
                        entered = waiter.TryEnter();
                    }
                }
                catch (Exception e) { failure = e; queued.Set(); }
            }) { IsBackground = true };
            worker.Start();
            Check(queued.WaitOne(3000), "worker did not queue");
            lock (budget.Gate) Check(!entered, "slot reused before retirement");
            if (cancelWaitingPeer) b.Dispose();
            else a.RetireSlot();
            Check(worker.Join(4000) && failure == null && entered, "worker resumed");
            waiter.RetireSlot();
            for (int i = 0; i < (cancelWaitingPeer ? 8 : 7); ++i) a.RetireSlot();
            if (!cancelWaitingPeer) for (int i = 0; i < 4; ++i) b.RetireSlot();
        }
    }

    private static void Fault()
    {
        var budget = new AssociationBudget(12);
        var a = budget.Open(1, 20, new AssociationBudget.Metrics());
        Check(a.TryEnter() && a.TryEnter(), "A opens subscriptions");
        a.RetireSlot();
        // One disposal failed. Keep its slot charged, and abandon A's
        // unused demand so B can use every remaining slot independently.
        a.Dispose();
        using (var b = budget.Open(2, 20, new AssociationBudget.Metrics()))
        {
            for (int i = 0; i < 11; ++i) Check(b.TryEnter(), "B progresses after A faults");
            Check(!b.TryEnter(), "unconfirmed disposal remains charged");
            for (int i = 0; i < 11; ++i) b.RetireSlot();
        }
    }

    private static void Metrics()
    {
        var stats = new AssociationBudget.Metrics {
            Starts = 2, Retired = 1, Retries = 1,
            ProviderTicks = Stopwatch.Frequency, DisposeTicks = 2 * Stopwatch.Frequency
        };
        stats.Terminal(10, Stopwatch.Frequency + 10, true);
        stats.Terminal(Stopwatch.Frequency + 11, Stopwatch.Frequency + 12, false);
        Check(stats.LastSuccess == Stopwatch.Frequency + 10 && stats.LastReply == Stopwatch.Frequency + 12,
            "successful and failed responses have distinct timestamps");
        string row = stats.Describe(16);
        Check(row.Contains("starts=2 retired=1 pending=1 retries=1"), "pending counter formatting");
        Check(row.EndsWith("providerSumMs=1000 disposeSumMs=2000 terminals=2 longestReplyMs=1000", StringComparison.Ordinal), "duration formatting");
    }

    private static void SampleDoesNotWait()
    {
        var budget = new AssociationBudget();
        string observation = null;
        var thread = new Thread(() => { observation = budget.Activity(); }) { IsBackground = true };
        lock (budget.Gate)
        {
            thread.Start();
            Check(thread.Join(2000), "sampler waited on the collector gate");
            Check(observation == " busy=1", "unstable snapshot was treated as sample");
        }
        Check(budget.Activity().Contains(" aActive=0 aSlots=0 "), "idle counters");
    }

    private static int Main()
    {
        try
        {
            Check(new AssociationBudget().Limit == 16 && AssociationBudget.LaneLimit == 12, "production defaults");
            foreach (int cap in new[] {12, 16, 20, 24})
            {
                int[] first = new Schedule(cap, true, 0).Run();
                int[] second = new Schedule(cap, false, 17).Run();
                int[] repeat = new Schedule(cap, false, 17).Run();
                Check(second[0] == repeat[0] && second[1] == repeat[1], "deterministic simulated completion");
                Console.WriteLine("cap={0} simultaneous={1}/{2} delayed={3}/{4}", cap, first[0], first[1], second[0], second[1]);
            }
            SampleDoesNotWait();
            Priority();
            WakeOnRetirement(false);
            WakeOnRetirement(true);
            Fault();
            Metrics();
            Console.WriteLine("PASS priority retirement cancellation fault metrics");
            return 0;
        }
        catch (Exception e)
        {
            Console.WriteLine("FAIL " + e.Message);
            return 1;
        }
    }
}
