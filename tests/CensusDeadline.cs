// Exercise the packaged two-reader coordinator with a deterministic 1 kHz clock.
// No PowerShell runspace, process provider, client, session or transport is used.
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Threading;

internal static class CensusDeadline
{
    const BindingFlags Access = BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public;
    static Type coordinator;
    static int checks;

    static void Require(bool ok, string description)
    {
        if (!ok) throw new InvalidOperationException(description);
        checks++;
    }

    static void Reject<T>(Action operation) where T : Exception
    {
        Exception failure = null;
        try { operation(); }
        catch (TargetInvocationException error) { failure = error.InnerException; }
        Require(failure is T, "Expected " + typeof(T).Name);
    }

    sealed class Reader : IDisposable
    {
        readonly object handle;
        readonly List<string> events = new List<string>();
        readonly ManualResetEvent[] started = Pair(), release = Pair(), closed = Pair();
        readonly int[] calls = new int[2];
        long clock;
        internal int Deny = -1, Empty = -1;

        static ManualResetEvent[] Pair()
        {
            return new[] {new ManualResetEvent(false), new ManualResetEvent(false)};
        }
        internal Reader()
        {
            handle = Activator.CreateInstance(coordinator, Access, null, new object[] {
                (Func<string>)(() => Read(0)), (Func<string>)(() => Read(1)),
                (Action)(() => closed[0].Set()), (Action)(() => closed[1].Set()),
                (Func<long>)(() => Interlocked.Read(ref clock)), 1000L,
                (Action<string, string>)Log
            }, null);
        }
        internal void At(long t) { Interlocked.Exchange(ref clock, t); }
        string Read(int lane)
        {
            int call = Interlocked.Increment(ref calls[lane]);
            started[lane].Set();
            if (!release[lane].WaitOne(10000)) throw new InvalidOperationException("Fixture provider blocked.");
            if (lane == Deny) throw new UnauthorizedAccessException();
            return lane == Empty ? null : lane + "-" + call;
        }
        void Log(string action, string detail)
        {
            lock (events) events.Add(action + " " + detail);
        }
        internal bool Logged(string marker)
        {
            lock (events) return events.Exists(line => line.Contains(marker));
        }
        internal void Await(string marker)
        {
            Require(SpinWait.SpinUntil(() => Logged(marker), 5000), "Missing trace " + marker);
        }
        internal void Entered(int lane)
        {
            Require(started[lane].WaitOne(5000), "Reader was not dispatched.");
        }
        internal void Release(int lane) { release[lane].Set(); }
        internal void HoldNext(int lane)
        {
            started[lane].Reset();
            release[lane].Reset();
        }
        internal int Count(int lane) { return Interlocked.CompareExchange(ref calls[lane], 0, 0); }
        object Call(string name, params object[] values)
        {
            return coordinator.GetMethod(name, Access).Invoke(handle, values);
        }
        internal void Begin(long poll, long limit) { Call("BeginBefore", poll, true, limit); }
        internal void Legacy(long poll) { Call("Begin", poll, false); }
        internal bool Slice(long poll) { return (bool)Call("WaitForSlice", poll); }
        internal string Receive(long poll) { return (string)Call("Receive", poll); }
        public void Dispose()
        {
            ((IDisposable)handle).Dispose();
            for (int i = 0; i < 2; i++) Release(i);
            for (int i = 0; i < 2; i++)
            {
                var workers = (Thread[])coordinator.GetField("workers", Access).GetValue(handle);
                if (workers[i] != null)
                    Require(workers[i].Join(5000) && closed[i].WaitOne(0), "Reader did not close.");
                started[i].Dispose();
                release[i].Dispose();
                closed[i].Dispose();
            }
        }
    }

    // The incident poll began 13,714 ms into the previous proof. The process
    // table was requested at 28,725 ms. Its own poll age was only 15,011 ms.
    static void Schedule(int left, int delay)
    {
        long poll = left == 1275 ? 113714L : 100000L;
        long issued = 130000L - left;
        using (var r = new Reader())
        {
            r.At(issued);
            r.Begin(poll, 130000);
            r.Entered(0);
            Require(r.Logged("stopAt=130000 rescueAt=" + (issued + delay) + " remainingMs=" + left),
                "Scheduler lost the inherited cutoff.");
            if (delay > 0)
            {
                r.At(issued + delay - 1);
                Require(!r.Slice(poll) && r.Count(1) == 0 && !r.Logged(".Rescue "), "Early fallback.");
                r.At(issued + delay);
                Require(!r.Slice(poll), "Blocked read completed.");
            }
            // The immediate path must launch without waiting for a caller slice.
            r.Entered(1);
            Require(r.Logged(".Rescue ") && r.Count(0) == 1 && r.Count(1) == 1, "Duplicate or absent fallback.");
            r.At(issued + delay + 250);
            r.Release(1);
            r.Await(".Complete ");
            Require(r.Slice(poll) && r.Receive(poll) == "1-1", "Wrong current result.");
            r.At(130001);
            r.Release(0);
            r.Await(".DiscardLate ");
            Reject<InvalidOperationException>(() => r.Receive(poll));
        }
    }

    static void OwnerBusy()
    {
        // At dispatch the second provider still has 100 ms to wait. Hold the
        // owner out of WaitForSlice for the entire round, as during a route read.
        using (var r = new Reader())
        {
            r.At(125900);
            r.Begin(113714, 130000);
            r.Entered(0);
            Require(!r.Logged(".Rescue "), "Delayed fallback queued too early.");
            r.At(126000);
            r.Entered(1);
            r.At(126200);
            r.Release(1);
            r.Await(".Complete ");
            Require(r.Receive(113714) == "1-1" && r.Logged(".Rescue "),
                "Busy owner prevented scheduled fallback.");
        }
        using (var r = new Reader())
        {
            r.At(125900);
            r.Begin(113714, 130000);
            r.Entered(0);
            r.At(130000);
            r.Release(0);
            r.Await(".DiscardLate ");
            Require(!r.Logged(".Rescue ") && r.Count(1) == 0, "A stale wake started a provider.");
            Reject<TimeoutException>(() => r.Receive(113714));
        }
        // A completed poll must disarm its outstanding wake. A later normal
        // poll cannot inherit the previous deadline or dispatch its fallback.
        using (var r = new Reader())
        {
            r.At(125900);
            r.Begin(113714, 130000);
            r.Entered(0);
            r.Release(0);
            r.Await(".Complete ");
            Require(r.Receive(113714) == "0-1", "Fast primary missed.");
            r.HoldNext(0);
            r.At(126200);
            r.Begin(126200, 143714);
            r.Entered(0);
            r.At(126700);
            r.Release(0);
            Require(SpinWait.SpinUntil(() => r.Slice(126200), 5000), "Next primary blocked.");
            Require(r.Receive(126200) == "0-2" && r.Count(1) == 0 && !r.Logged(".Rescue "),
                "Previous reserve affected the next round.");
        }
        using (var r = new Reader())
        {
            r.At(100000);
            r.Legacy(100000);
            r.Entered(0);
            r.At(102500);
            r.Release(0);
            r.Await(".Complete ");
            Require(r.Receive(100000) == "0-1" && !r.Logged(".Rescue "), "Legacy clock was autonomous.");
        }
    }

    static void Boundaries()
    {
        using (var r = new Reader())
        {
            r.At(128725);
            Reject<TimeoutException>(() => r.Begin(113714, 128725));
            Reject<TimeoutException>(() => r.Begin(113714, 0));
            Reject<TimeoutException>(() => r.Begin(128726, 130000));
            Require(!r.Logged(".Queued ") && r.Count(0) + r.Count(1) == 0, "Expired poll reached a provider.");
            r.Begin(113714, 130000);
            r.Entered(0);
            r.Entered(1);
            Reject<InvalidOperationException>(() => r.Begin(128726, 130000));
            Reject<InvalidOperationException>(() => r.Slice(113715));
            r.At(130000);
            Reject<TimeoutException>(() => r.Slice(113714));
            r.Release(0);
            r.Release(1);
            r.Await(".DiscardLate ");
            Reject<TimeoutException>(() => r.Receive(113714));
            Require(r.Count(0) + r.Count(1) == 2 && !r.Logged(".Accepted "), "Stalled query escaped the bound.");
        }
        using (var r = new Reader())
        {
            r.At(128725);
            r.Begin(113714, 130000);
            r.Entered(0);
            r.Entered(1);
            r.At(129999);
            r.Release(0);
            r.Await(".Complete ");
            r.At(130000);
            Reject<TimeoutException>(() => r.Receive(113714));
            Require(!r.Logged(".Accepted "), "Late consumption renewed a prior proof.");
        }
        using (var r = new Reader())
        {
            r.At(100000);
            r.Begin(100000, Int64.MaxValue);
            r.Entered(0);
            r.At(130000);
            Reject<TimeoutException>(() => r.Slice(100000));
            Require(!r.Logged(".Rescue "), "Late caller launched a reader after the base ceiling.");
        }
    }

    static void HardFailure(int bad, bool empty, bool validFirst)
    {
        using (var r = new Reader())
        {
            if (empty) r.Empty = bad; else r.Deny = bad;
            r.At(128725);
            r.Begin(113714, 130000);
            r.Entered(0);
            r.Entered(1);
            if (validFirst)
            {
                r.Release(1 - bad);
                r.Await(".Complete ");
            }
            r.Release(bad);
            r.Await(".Error ");
            if (!validFirst)
            {
                r.Release(1 - bad);
                r.Await(".DiscardLate ");
            }
            Reject<InvalidOperationException>(() => r.Receive(113714));
            Require(!r.Logged(".Accepted "), "Hard error masked by the other provider.");
        }
    }

    static void PriorReader()
    {
        using (var r = new Reader())
        {
            r.Deny = 0;
            r.At(128725);
            r.Begin(113714, 130000);
            r.Entered(0);
            r.Entered(1);
            r.Release(1);
            r.Await(".Complete ");
            Require(r.Receive(113714) == "1-1", "First observation missing.");
            r.HoldNext(1);
            r.At(129000);
            r.Begin(129000, 143714);
            r.Entered(1);
            Require(r.Logged(".PriorBusy "), "Started another primary worker.");
            r.Release(0);
            r.Await(".DiscardLate ");
            Require(!r.Slice(129000), "A stale error entered the new generation.");
            r.Release(1);
            Require(SpinWait.SpinUntil(() => r.Slice(129000), 5000), "Second result missing.");
            Require(r.Receive(129000) == "1-2" && r.Count(0) == 1 && r.Count(1) == 2,
                "Mixed generations or excess work.");
        }
    }

    static int Main(string[] args)
    {
        try
        {
            var image = Assembly.Load(File.ReadAllBytes(args[0]));
            Require(image.GetName().Version.ToString() == "2.1.36.0", "Unexpected build.");
            var census = image.GetType("ClaudeGuardNative.ProcessCensus", true);
            Require(census.GetMethod("BeginBefore", new[] {typeof(long), typeof(bool), typeof(long)}) != null,
                "Public deadline entry missing.");
            coordinator = image.GetType("ClaudeGuardNative.ProcessReadCoordinator" + (char)96 + "1", true)
                .MakeGenericType(typeof(string));
            Schedule(1275, 0);
            Schedule(4000, 0);
            Schedule(4001, 1);
            Schedule(5000, 1000);
            Schedule(6000, 2000);
            Schedule(7686, 2000);
            Schedule(30000, 2000);
            OwnerBusy();
            Boundaries();
            foreach (int bad in new[] {0, 1})
                foreach (bool empty in new[] {false, true})
                    foreach (bool first in new[] {false, true})
                        HardFailure(bad, empty, first);
            PriorReader();
            Console.WriteLine("PASS census deadlines leftMs=1275 delayMs=0 reserveMs=4000 checks=" + checks);
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetBaseException().Message);
            return 1;
        }
    }
}
