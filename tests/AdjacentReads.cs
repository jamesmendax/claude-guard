using System;
using System.Collections;
using System.Diagnostics;
using System.IO;
using System.Reflection;

// Monotonic replay of the packaged decision code. Observation mode has no
// watchdog thread, client job or process handles. Synthetic provider events
// and the clock advance only when the fixture supplies them.
internal static class AdjacentReads
{
    const BindingFlags Instance = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
    const BindingFlags Static = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
    const long RecordedFrequency = 10000000;
    const long A92 = 3662794562782, A92Done = 3662941386784;
    const long A93 = 3662974038689, A93Done = 3663236648361;
    const long A94 = 3663239059170, Cutoff = 3663424038689, Decision = 3663424142493;
    const long B99 = 3662877746530, B99Done = 3663109030657;
    const long B100 = 3663109797829, B100Done = 3663270513205, B101 = 3663270988261;
    const string AExpired = "Firewall1Expired", BExpired = "Firewall2Expired";
    static Type monitor, resources;
    static string stage = "load";
    static int checks, cases;

    static void Check(bool ok, string reason)
    {
        if (!ok) throw new InvalidOperationException(reason);
        ++checks;
    }

    static long Ms(long value) { return value * Stopwatch.Frequency / 1000; }

    static long Recorded(long tick)
    {
        return Ms(200000) + (long)((tick - A92) * (decimal)Stopwatch.Frequency / RecordedFrequency);
    }

    static void Refused(Action action)
    {
        try { action(); }
        catch (TargetInvocationException error)
        {
            if (error.InnerException is InvalidOperationException) return;
            throw;
        }
        throw new InvalidOperationException("The packaged decision failed to refuse the operation.");
    }

    sealed class Observation : IDisposable
    {
        readonly object state;
        internal long Clock { get; private set; }

        internal Observation(long start, bool prime = true)
        {
            state = monitor.GetMethod("CreateObservation", Static).Invoke(null, null);
            Check((bool)Get("observationOnly") && Get("job") == null && Get("thread") == null,
                "The fixture unexpectedly owns a live process or watchdog.");
            Set("now", (Func<long>)(() => Clock));
            Set("live", true);
            Set("running", true);
            Set("firewallSegmentsArmed", true);
            Set("lastFirewallFirst", start - Ms(250));
            Set("lastFirewallSecond", start - Ms(200));
            At(start);

            // Supply a stand-in for the authenticated admission map. Exercise
            // the same confirmed serial A and AssignedAfterFirst transition.
            var map = new Hashtable();
            Set("startupMembership", map);
            Call("BeginFirewallRead", 1);
            At(start + Ms(1));
            Call("ConfirmFirewallSegment", 1, start);
            Check((bool)Call("TryDispatchAfterFirst", map, 0L), "AssignedAfterFirst refused the handoff.");
            Check((bool)Get("splitFirewall") && (bool)Get("startupDispatch") && (bool)Get("focusedRetry") &&
                (int)Get("firstFocusedReads") == 3, "AssignedAfterFirst did not enable the mapped limits.");

            if (prime)
            {
                At(start + Ms(2));
                Round(1);
                At(start + Ms(3));
                Round(2);
                Check((int)Get("firstFocusedReads") == 0, "A completed pair did not release the startup bits.");
            }
        }

        internal object Call(string name, params object[] args)
        {
            return monitor.GetMethod(name, Instance).Invoke(state, args);
        }

        internal object Get(string name) { return monitor.GetField(name, Instance).GetValue(state); }
        void Set(string name, object value) { monitor.GetField(name, Instance).SetValue(state, value); }

        internal void At(long time)
        {
            Check(time >= Clock, "The fixture attempted to move its monotonic clock backwards.");
            Clock = time;
            // Synthesize valid, independent observations so this test isolates
            // firewall time. Neither value is used as a firewall receipt.
            Set("lastLocal", time - Ms(2000));
            Set("lastRemote", time - Ms(4107));
        }

        internal long Prior(int lane)
        {
            return (long)Get(lane == 1 ? "lastFirewallFirst" : "lastFirewallSecond");
        }

        internal long Due(int lane) { return (long)Call("FirewallGroupDue", lane); }

        internal long Begin(int lane, bool profiles = true)
        {
            long started = (long)Call("BeginFirewallLane", lane);
            Check(started == Clock, "The lane did not keep its actual start.");
            if (profiles) OpenFilters(lane, started);
            return started;
        }

        internal void OpenFilters(int lane, long started)
        {
            Call("FirewallLaneProfilesChecked", lane, started);
            Call("BeginFirewallFilters", lane, started);
        }

        internal void CompleteFilters(int lane, long started)
        {
            long prior = Prior(lane);
            Call("FirewallClassRead", lane, started);
            Call("FirewallClassRead", lane, started);
            Call("FirewallFiltersRead", lane, started);
            Check(Prior(lane) == prior, "Filter progress renewed a proof before policy and route checks.");
        }

        internal void Confirm(int lane, long started)
        {
            long peer = Prior(3 - lane);
            Call("ConfirmFirewallLane", lane, started);
            Check(Prior(lane) == started, "A complete proof used the finish instead of the read start.");
            Check(Prior(3 - lane) == peer, "A complete proof renewed the peer's clock.");
        }

        internal void Round(int lane)
        {
            long started = Begin(lane);
            CompleteFilters(lane, started);
            Confirm(lane, started);
        }

        internal string DecisionAt(long time) { return Call("Timeout", time).ToString(); }

        internal void Stopped(string cause)
        {
            Check(Get("tripCause").ToString() == cause, "Wrong cutoff cause: " + Get("tripCause"));
            Check((long)Get("tripTime") == Clock, "Wrong cutoff tick.");
        }

        internal void RequireCutoff(string cause)
        {
            Refused(() => Call("EnsureHealthy"));
            Stopped(cause);
        }

        public void Dispose() { ((IDisposable)state).Dispose(); }
    }

    static long RecordedBegin(Observation run, int lane, long tick)
    {
        run.At(Recorded(tick));
        return run.Begin(lane);
    }

    static void RecordedFinish(Observation run, int lane, long started, long tick)
    {
        run.At(Recorded(tick));
        run.CompleteFilters(lane, started);
        run.Confirm(lane, started);
    }

    static void Incident(bool recordedCutoff, int offset)
    {
        stage = recordedCutoff ? "recorded-A94-without-proof" : "hypothetical-A94-proof-at-offset-" + offset;
        Check(Cutoff - A93 == 45 * RecordedFrequency && Decision - Cutoff == 103804 &&
            Cutoff - A94 == 184979519 && A94 - A93Done == 2410809 &&
            Decision - B100 == 314344664, "Recorded clock inputs changed.");
        using (var run = new Observation(Recorded(A92) - Ms(5000)))
        {
            long a92 = RecordedBegin(run, 1, A92);
            long b99 = RecordedBegin(run, 2, B99);
            RecordedFinish(run, 1, a92, A92Done);
            long a93 = RecordedBegin(run, 1, A93);
            RecordedFinish(run, 2, b99, B99Done);
            long b100 = RecordedBegin(run, 2, B100);
            RecordedFinish(run, 1, a93, A93Done);
            long a94 = RecordedBegin(run, 1, A94);
            RecordedFinish(run, 2, b100, B100Done);
            RecordedBegin(run, 2, B101);

            long due = run.Due(1);
            Check(due == Recorded(Cutoff) && run.Due(2) == b100 + Ms(45000),
                "The recorded A94 or B101 deadline was extended or shortened.");
            // The trace has four completed A filter classes and a pending
            // post-read policy check. The filter transition below is modeled.
            run.At(due - Ms(2620));
            run.CompleteFilters(1, a94);
            run.At(due - Ms(797));
            Check(run.Prior(1) == a93 && run.Prior(2) == b100, "Incomplete A94 changed a proof.");
            run.At(due - 1);
            run.Call("EnsureHealthy");
            Check(run.DecisionAt(due) == AExpired, "A94 did not expire at the exact 45-second boundary.");

            if (recordedCutoff)
            {
                run.At(Recorded(Decision));
                run.RequireCutoff(AExpired);
            }
            else
            {
                // The alternative supplies complete policy, route and contract
                // proof at a made-up time. That proof is absent in the trace.
                run.At(due + offset);
                if (offset < 0)
                {
                    run.Confirm(1, a94);
                    run.At(due);
                    run.Call("EnsureHealthy");
                }
                else
                {
                    Refused(() => run.Call("ConfirmFirewallLane", 1, a94));
                    run.Stopped(AExpired);
                }
            }
            Check(run.Prior(1) == (!recordedCutoff && offset < 0 ? a94 : a93) && run.Prior(2) == b100,
                "The A94 outcome changed an unverified or peer proof.");
        }
        ++cases;
    }

    static void Finish(Observation run, int lane, long started)
    {
        run.CompleteFilters(lane, started);
        run.Confirm(lane, started);
    }

    static void RefreshFast(Observation run, int slow)
    {
        if ((slow & 1) == 0) run.Round(1);
        if ((slow & 2) == 0) run.Round(2);
    }

    static void Slow(int slow, int proven, bool modeledPressure = false)
    {
        stage = "adjacent-slow-" + slow + "-completed-" + proven + "-pressure-" + modeledPressure;
        const long MiB = 1024 * 1024;
        bool pressured = (bool)resources.GetMethod("UnderPressure", Static).Invoke(null,
            new object[] {8192 * MiB, (modeledPressure ? 434 : 1425) * MiB, -1L, -1L});
        Check(pressured == modeledPressure, "Synthetic resource classification changed.");

        long first = Ms(100000);
        using (var run = new Observation(first - Ms(1000)))
        {
            run.At(first);
            for (int lane = 1; lane <= 2; ++lane)
                if ((slow & lane) != 0) run.Begin(lane);
            RefreshFast(run, slow);

            run.At(first + Ms(15000));
            RefreshFast(run, slow);
            run.At(first + Ms(26000));
            for (int lane = 1; lane <= 2; ++lane)
                if ((slow & lane) != 0) Finish(run, lane, first);

            long second = first + Ms(26250);
            run.At(second);
            for (int lane = 1; lane <= 2; ++lane)
                if ((slow & lane) != 0) run.Begin(lane);
            run.At(first + Ms(35000));
            RefreshFast(run, slow);

            long due = first + Ms(45000);
            run.At(due - Ms(1000));
            for (int lane = 1; lane <= 2; ++lane)
            {
                if ((slow & lane) == 0) continue;
                run.CompleteFilters(lane, second);
                Check(run.Due(lane) == due, "Progress or pressure moved the maximum prior proof age.");
            }
            run.At(due - 1);
            run.Call("EnsureHealthy");
            // Deliver B first if both final results are present, to check that
            // confirming the later group leaves the earlier group unchanged.
            for (int lane = 2; lane >= 1; --lane)
                if ((proven & lane) != 0) run.Confirm(lane, second);

            run.At(due);
            int absent = slow & ~proven;
            if (absent == 0) run.Call("EnsureHealthy");
            else run.RequireCutoff((absent & 1) != 0 ? AExpired : BExpired);
            for (int lane = 1; lane <= 2; ++lane)
                if ((slow & lane) != 0)
                    Check(run.Prior(lane) == ((proven & lane) == 0 ? first : second), "An absent result replaced a proof.");
        }
        ++cases;
    }

    static void Idle()
    {
        stage = "ordinary-idle-30-seconds";
        using (var run = new Observation(Ms(100000)))
        {
            long prior = run.Prior(1);
            long due = prior + Ms(30000);
            Check(run.Due(1) == due, "The ordinary idle allowance changed.");
            run.At(due - 1);
            run.Call("EnsureHealthy");
            run.At(due);
            Refused(() => run.Begin(1));
            run.Stopped(AExpired);
            Check(run.Prior(1) == prior, "Expired idle evidence was renewed.");
        }
        ++cases;
    }

    static void ReadGate(bool firstMapped)
    {
        stage = firstMapped ? "first-mapped-read-30-seconds" : "recurring-read-40-seconds";
        using (var run = new Observation(Ms(100000), !firstMapped))
        {
            long prior = run.Prior(1);
            run.At(Ms(100100));
            long started = run.Begin(1);
            run.At(started + Ms(5000));
            run.CompleteFilters(1, started);
            run.Round(2);
            run.At(started + Ms(20000));
            run.Round(2);
            long due = started + Ms(firstMapped ? 30000 : 40000);
            Check(run.Due(1) == due && due < prior + Ms(45000), "The earlier active read deadline changed.");
            run.At(due - 1);
            run.Call("EnsureHealthy");
            run.At(due);
            Refused(() => run.Call("ConfirmFirewallLane", 1, started));
            run.Stopped(AExpired);
        }
        ++cases;
    }

    static void ProgressGate(bool profiles)
    {
        stage = profiles ? "profile-callback-at-30-seconds" : "first-class-callback-at-30-seconds";
        using (var run = new Observation(Ms(100000)))
        {
            run.At(Ms(100100));
            long started = run.Begin(1, !profiles);
            run.At(started + Ms(15000));
            run.Round(2);
            run.At(started + Ms(30000) - 1);
            run.Call("EnsureHealthy");
            run.At(started + Ms(30000));
            Refused(() => run.Call(profiles ? "FirewallLaneProfilesChecked" : "FirewallClassRead", 1, started));
            run.Stopped("FirewallInvalid");
        }
        ++cases;
    }

    static void Coverage(bool mismatch)
    {
        stage = mismatch ? "wrong-receipt" : "provider-error";
        using (var run = new Observation(Ms(100000)))
        {
            long previousA = run.Prior(1), previousB = run.Prior(2);
            run.At(Ms(100100));
            long a = run.Begin(1);
            run.At(Ms(100101));
            long b = run.Begin(2);
            run.At(Ms(105000));
            Finish(run, 2, b);
            if (mismatch)
            {
                run.CompleteFilters(1, a);
                Refused(() => run.Call("ConfirmFirewallLane", 1, b));
                run.Stopped("FirewallInvalid");
            }
            else
            {
                // WatchFirewall's catch path reports a provider failure with
                // no completed evidence for A. This is separate from expiry.
                run.Call("RejectFirewall", false);
                run.Stopped("FirewallCoverage");
                Refused(() => run.Call("EnsureHealthy"));
            }
            Check(run.Prior(1) == previousA && previousB < b && run.Prior(2) == b,
                "A failed lane changed previously verified evidence.");
        }
        ++cases;
    }

    static int Main(string[] args)
    {
        try
        {
            Check(args.Length == 1, "Expected one verified packaged image.");
            var image = Assembly.Load(File.ReadAllBytes(args[0]));
            Check(image.GetName().Version.ToString() == "2.1.36.0", "Wrong packaged version.");
            var log = image.GetType("ClaudeGuardNative.GuardRunLog", true);
            Check(!(bool)log.GetProperty("Recording", Static).GetValue(null, null), "Unexpected session logging.");
            monitor = image.GetType("ClaudeGuardNative.SessionProtection", true);
            resources = image.GetType("ClaudeGuardNative.ResourceSnapshot", true);
            Incident(true, 0);
            Incident(false, -1);
            Incident(false, 0);
            Incident(false, 1);
            Slow(1, 1);
            Slow(2, 2);
            Slow(3, 3);
            Slow(1, 0);
            Slow(2, 0);
            Slow(3, 0);
            Slow(3, 1);
            Slow(3, 2);
            Slow(3, 3, true);
            Slow(3, 0, true);
            Idle();
            ReadGate(true);
            ReadGate(false);
            ProgressGate(true);
            ProgressGate(false);
            Coverage(true);
            Coverage(false);
            Check(cases == 21, "Incomplete fixture coverage.");
            Console.WriteLine("PASS adjacent reads cases={0} checks={1} recordedMissingProof=1 hypotheticalBoundaries=3 modeledPressure=2", cases, checks);
            return 0;
        }
        catch (Exception failure)
        {
            Console.WriteLine("FAIL " + stage + " " + failure.GetBaseException().Message);
            return 1;
        }
    }
}
