using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Management.Infrastructure;

// Load the actual candidate classes in a private fixture. Only rule rows,
// subscription notifications and the proof clock are supplied by the fixture.
internal static class AssistantCollectors
{
    const BindingFlags Static = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
    const BindingFlags Instance = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
    const int RuleCount = 12;
    const int Rounds = 6;
    const int WaitMs = 4000;
    static Type protection;
    static MethodInfo collect, deadlines;
    static string stage = "setup";
    static int completedBatches, retries, stops, lateRows;

    static void Check(bool valid, string message)
    {
        if (!valid) throw new InvalidOperationException(message);
    }
    static long Ms(long value) { return value * Stopwatch.Frequency / 1000L; }
    static void Await(Func<bool> ready, string message)
    {
        Check(SpinWait.SpinUntil(ready, WaitMs), message);
    }

    sealed class Guard : IDisposable
    {
        internal readonly object Target, Budget;
        internal readonly int Capacity;
        internal readonly string Role;
        internal readonly Delegate Deadlines;
        long clock;
        internal long Time { get { return Interlocked.Read(ref clock); } }

        internal Guard(bool assistant, long origin)
        {
            Role = assistant ? "assistant" : "desktop";
            Target = assistant ? protection.GetMethod("CreateAssistant", Static).Invoke(null, null)
                : Activator.CreateInstance(protection, true);
            Budget = Read("FirewallAssociationBudget");
            Capacity = (int)Budget.GetType().GetField("Limit", Instance).GetValue(Budget);
            object managed = protection.GetProperty("ManagedAssistant", Instance).GetValue(Target, null);
            Check(Capacity == (assistant ? 12 : 16) && (bool)managed == assistant, "Wrong packaged owner budget.");
            Deadlines = Delegate.CreateDelegate(typeof(Func<>).MakeGenericType(deadlines.ReturnType), Target, deadlines);
            Write("now", (Func<long>)(() => Time));
            At(origin);
            Call("ArmFirewallSegments", origin - Ms(250), origin - Ms(200));
            Write("running", true);
            Call("MarkLive");
            Check(Read("job") == null && Read("thread") == null && ((ICollection)Read("adopted")).Count == 0,
                "The fixture acquired a live target or watchdog.");

            var map = new Hashtable();
            Write("startupMembership", map);
            At(origin + Ms(1));
            Call("BeginFirewallRead", 1);
            At(origin + Ms(2));
            Call("ConfirmFirewallSegment", 1, origin + Ms(1));
            Check((bool)Call("TryDispatchAfterFirst", map, 0L), "Could not dispatch the focused pair.");
            At(origin + Ms(3));
            Checkpoint(1);
            At(origin + Ms(4));
            Checkpoint(2);
        }

        object Read(string name) { return protection.GetField(name, Instance).GetValue(Target); }
        void Write(string name, object value) { protection.GetField(name, Instance).SetValue(Target, value); }
        internal object Call(string name, params object[] values)
        {
            return protection.GetMethod(name, Instance).Invoke(Target, values);
        }
        internal long Prior(int lane) { return (long)Read(lane == 1 ? "lastFirewallFirst" : "lastFirewallSecond"); }
        internal long Due(int lane) { return (long)Call("FirewallGroupDue", lane); }
        internal bool Stopping
        {
            get { return (bool)protection.GetProperty("FirewallStopping", Instance).GetValue(Target, null); }
        }
        internal void At(long time)
        {
            lock (Read("gate"))
            {
                Check(time >= Time, "The model clock moved backwards.");
                // Supply current, independent local and exit evidence. These
                // clocks cannot complete a firewall receipt.
                Write("lastLocal", time);
                Write("lastRemote", time);
                Interlocked.Exchange(ref clock, time);
            }
        }
        internal long Begin(int lane)
        {
            long started = (long)Call("BeginFirewallLane", lane);
            Call("FirewallLaneProfilesChecked", lane, started);
            Call("BeginFirewallFilters", lane, started);
            Call("FirewallClassRead", lane, started);
            return started;
        }
        internal void Finish(int lane, long started)
        {
            long sibling = Prior(3 - lane);
            Call("FirewallClassRead", lane, started);
            Call("FirewallFiltersRead", lane, started);
            Call("ConfirmFirewallLane", lane, started);
            Check(Prior(lane) == started && Prior(3 - lane) == sibling, "A completion renewed the wrong proof.");
        }
        internal void Checkpoint(int lane) { Finish(lane, Begin(lane)); }
        internal void Healthy() { Call("EnsureHealthy"); }
        internal void Expire(long time)
        {
            At(time - 1);
            Healthy();
            At(time);
            try { Healthy(); }
            catch (TargetInvocationException error)
            {
                if (!(error.InnerException is InvalidOperationException)) throw;
                string cause = (string)protection.GetProperty("TripCauseName", Instance).GetValue(Target, null);
                Check(cause == "Firewall1Expired" && (long)Read("tripTime") == time && Stopping,
                    "The stopped owner did not expire at the exact prior-proof limit.");
                ++stops;
                return;
            }
            throw new InvalidOperationException("The missing proof passed its deadline.");
        }
        public void Dispose()
        {
            ((IDisposable)Target).Dispose();
        }
    }

    static CimInstance Row(string type, string id)
    {
        var row = new CimInstance(type, @"root\standardcimv2");
        row.CimInstanceProperties.Add(CimProperty.Create("InstanceID", id, CimType.String, CimFlags.Key));
        return row;
    }
    static string Id(CimInstance row) { return (string)row.CimInstanceProperties["InstanceID"].Value; }

    sealed class Request : IDisposable
    {
        internal readonly int Index;
        readonly Lane lane;
        readonly IObserver<CimInstance> observer;
        int disposed;

        internal Request(Lane lane, int index, IObserver<CimInstance> observer)
        {
            this.lane = lane;
            this.observer = observer;
            Index = index;
        }
        internal void Send()
        {
            observer.OnNext(Row(lane.Types[Index % 2], Id(lane.Rules[Index / 2])));
            observer.OnCompleted();
        }
        internal void Timeout()
        {
            var fault = new CimException("Synthetic association timeout.");
            typeof(CimException).GetField("<NativeErrorCode>k__BackingField", Instance)
                .SetValue(fault, NativeErrorCode.InvalidOperationTimeout);
            Check(fault.NativeErrorCode == NativeErrorCode.InvalidOperationTimeout, "Wrong synthetic terminal code.");
            observer.OnError(fault);
        }
        internal void SendLate()
        {
            Check(Volatile.Read(ref disposed) == 1, "The old subscription was still held.");
            using (var row = Row(lane.Types[Index % 2], Id(lane.Rules[Index / 2])))
            {
                observer.OnNext(row);
                observer.OnCompleted();
                try
                {
                    Check(row.CimInstanceProperties["InstanceID"] == null, "A late row was kept.");
                }
                catch (ObjectDisposedException) { }
                ++lateRows;
            }
        }
        public void Dispose()
        {
            Check(Interlocked.Exchange(ref disposed, 1) == 0, "An association subscription retired twice.");
            lane.Retire();
        }
    }

    sealed class Lane : IDisposable
    {
        internal readonly string[] Types;
        internal readonly CimInstance[] Rules = new CimInstance[RuleCount];
        internal readonly long Stamp;
        readonly Guard owner;
        readonly int group;
        readonly bool pauseFirst;
        readonly object metrics;
        readonly ConcurrentQueue<Request> notifications = new ConcurrentQueue<Request>();
        readonly int[] attempts = new int[RuleCount * 2];
        readonly ManualResetEvent unpause = new ManualResetEvent(false);
        readonly Thread thread;
        CimInstance[][] result;
        Exception failure;
        int active, started, retired, retriedIndex = -1;
        volatile bool abort;

        internal Lane(Guard owner, int group, bool pauseFirst)
        {
            this.owner = owner;
            this.group = group;
            this.pauseFirst = pauseFirst;
            Stamp = owner.Begin(group);
            metrics = Activator.CreateInstance(owner.Budget.GetType().GetNestedType("Metrics", BindingFlags.NonPublic), true);
            Types = group == 1 ? new[] {"MSFT_NetProtocolPortFilter", "MSFT_NetInterfaceTypeFilter"} :
                new[] {"MSFT_NetInterfaceFilter", "MSFT_NetAddressFilter"};
            for (int i = 0; i < Rules.Length; ++i)
                Rules[i] = Row("MSFT_NetFirewallRule", owner.Role + "-" + group + "-" + i);
            thread = new Thread(Collect) {IsBackground = true};
        }
        internal int Active { get { return Volatile.Read(ref active); } }
        internal bool Ended { get { return !thread.IsAlive; } }
        internal void Start() { thread.Start(); }
        internal void Unpause() { unpause.Set(); }
        internal void Retire()
        {
            Interlocked.Decrement(ref active);
            Interlocked.Increment(ref retired);
        }
        int Metric(string name) { return (int)metrics.GetType().GetField(name, Instance).GetValue(metrics); }

        void Collect()
        {
            try
            {
                owner.Call("BindFirewallTrace", group);
                Check((bool)owner.Call("CanReadFilterPair", group, Stamp), "The real owner refused scoped work.");
                Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe = Subscribe;
                Func<bool> stopped = () => abort || owner.Stopping;
                result = (CimInstance[][])collect.Invoke(null,
                    new object[] {Rules, Types, subscribe, stopped, owner.Budget, group, owner.Deadlines, metrics});
            }
            catch (TargetInvocationException error) { failure = error.InnerException; }
            catch (Exception error) { failure = error; }
        }

        IDisposable Subscribe(int column, CimInstance row, IObserver<CimInstance> observer)
        {
            int index = Array.IndexOf(Rules, row) * 2 + column;
            Check(index >= 0 && index < attempts.Length && Thread.CurrentThread == thread, "Unbound association request.");
            var request = new Request(this, index, observer);
            int count = Interlocked.Increment(ref attempts[index]);
            Check(count == 1 || (index == Volatile.Read(ref retriedIndex) && count == 2),
                "An association timeout expanded beyond one identity and column.");
            int total = Interlocked.Increment(ref started);
            Check(Interlocked.Increment(ref active) <= 12, "A lane exceeded twelve subscriptions.");
            notifications.Enqueue(request);
            // Let one lane occupy a window first without preventing the other
            // from joining the same real budget. No budget lock is held here.
            if (pauseFirst && total == 4 && !unpause.WaitOne(WaitMs))
                throw new TimeoutException("The other lane did not enter the collector.");
            return request;
        }

        internal Request InjectTimeout()
        {
            Request original;
            Check(notifications.TryDequeue(out original), "No association was pending for the timeout.");
            Volatile.Write(ref retriedIndex, original.Index);
            original.Timeout();
            Await(() => Volatile.Read(ref attempts[original.Index]) == 2, "The exact timed-out association was not retried.");
            ++retries;
            return original;
        }

        internal void Pump()
        {
            Request next;
            while (notifications.TryDequeue(out next)) next.Send();
        }

        internal Request FirstOutstanding()
        {
            Request next;
            Check(notifications.TryPeek(out next), "The cut-off lane had no covered request.");
            return next;
        }

        internal void Accept()
        {
            Check(thread.Join(WaitMs), "The completed collector did not exit.");
            if (failure != null) throw failure;
            Check(result != null && result.Length == 2 && Active == 0 && started == retired,
                "A completed call could not account for its subscriptions.");
            Check(Metric("Starts") == RuleCount * 2 + (retriedIndex < 0 ? 0 : 1) &&
                Metric("Retries") == (retriedIndex < 0 ? 0 : 1) && Metric("Retired") == started &&
                Metric("SharedPeak") == owner.Capacity, "The actual collector budget did not reach and retain its expected cap.");
            for (int i = 0; i < attempts.Length; ++i)
            {
                int column = i % 2, row = i / 2;
                Check(attempts[i] == (i == retriedIndex ? 2 : 1) && result[column].Length == RuleCount &&
                    Id(result[column][row]) == Id(Rules[row]) && result[column][row].CimSystemProperties.ClassName == Types[column],
                    "A call repeated, lost, or crossed rule and column identities.");
            }
        }

        internal void Cancelled()
        {
            Check(thread.Join(WaitMs) && failure is OperationCanceledException && result == null && Active == 0 &&
                started == retired && retriedIndex < 0, "The expired collector did not cancel and retire in its own scope.");
            for (int i = 0; i < attempts.Length; ++i)
                Check(attempts[i] <= 1, "Cutoff caused additional queries.");
        }

        public void Dispose()
        {
            abort = true;
            unpause.Set();
            if (thread.IsAlive) Check(thread.Join(WaitMs), "The fixture collector did not retire.");
            if (result != null) foreach (var column in result) foreach (var row in column) row.Dispose();
            foreach (var row in Rules) row.Dispose();
            unpause.Dispose();
        }
    }

    sealed class Batch : IDisposable
    {
        internal readonly Guard Owner;
        internal readonly Lane First, Second;
        internal int Active { get { return First.Active + Second.Active; } }

        internal Batch(Guard owner, long start)
        {
            Owner = owner;
            owner.At(start);
            First = new Lane(owner, 1, true);
            owner.At(start + Ms(1));
            Second = new Lane(owner, 2, false);
        }

        internal void Fill()
        {
            First.Start();
            Await(() => First.Active == 4, "First lane did not acquire its initial slots.");
            Second.Start();
            Await(() => Second.Active >= 4, "Second lane did not acquire its reserved slots.");
            First.Unpause();
            Await(() => Active == Owner.Capacity, "The owner could not fill its real paired limit.");
            Check(First.Active > 0 && Second.Active > 0, "The lanes did not overlap within one owner.");
        }

        internal void Finish(long at, bool secondOnly = false)
        {
            Owner.At(at);
            Await(delegate
            {
                if (!secondOnly) First.Pump();
                Second.Pump();
                return (secondOnly || First.Ended) && Second.Ended;
            }, "The collector could not drain while its sibling was held.");
            Second.Accept();
            Owner.Finish(2, Second.Stamp);
            if (secondOnly) return;
            First.Accept();
            Owner.Finish(1, First.Stamp);
            ++completedBatches;
        }

        public void Dispose()
        {
            try { First.Dispose(); }
            finally { Second.Dispose(); }
        }
    }

    static void StartBoth(Batch first, Batch later)
    {
        first.Fill();
        later.Fill();
        Check(first.Active + later.Active == 28 && !first.Owner.Stopping && !later.Owner.Stopping,
            "The Desktop and assistant budgets did not overlap independently at 16 + 12.");
    }

    static void RunOrder(bool assistantFirst)
    {
        string order = assistantFirst ? "assistant-first" : "desktop-first";
        using (var desktop = new Guard(false, Ms(100000)))
        using (var assistant = new Guard(true, Ms(100000)))
        {
            Guard first = assistantFirst ? assistant : desktop;
            Guard later = assistantFirst ? desktop : assistant;
            Check(!Object.ReferenceEquals(first.Budget, later.Budget), "The owners shared a collector budget.");
            for (int turn = 0; turn < Rounds; ++turn)
            {
                stage = order + "-cycle-" + (turn + 1);
                long at = Math.Max(first.Time, later.Time) + Ms(5200);
                using (var a = new Batch(first, at))
                using (var b = new Batch(later, at + Ms(5)))
                {
                    StartBoth(a, b);
                    Batch quick = turn % 2 == 0 ? a : b;
                    Batch slow = turn % 2 == 0 ? b : a;
                    long held = slow.Owner.Prior(1), due = slow.Owner.Due(1);
                    Request original = quick.First.InjectTimeout();
                    quick.Finish(at + Ms(14000));
                    original.SendLate();
                    Check(slow.Active == slow.Owner.Capacity && slow.Owner.Prior(1) == held && slow.Owner.Due(1) == due,
                        "A completed or retried request affected the other owner.");
                    slow.Finish(at + Ms(19000));
                }
            }

            stage = order + "-cutoff";
            long start = Math.Max(first.Time, later.Time) + Ms(5400);
            using (var a = new Batch(first, start))
            using (var b = new Batch(later, start + Ms(5)))
            {
                StartBoth(a, b);
                long original = first.Prior(1), due = first.Due(1);
                Check(due == original + Ms(45000), "The in-flight lane changed its 45-second bound.");
                Request late = a.First.FirstOutstanding();
                a.Finish(start + Ms(10000), secondOnly: true);
                b.Finish(start + Ms(12000));
                // Keep the healthy lanes fresh with individually modeled
                // successful polls. The outstanding association remains held.
                first.At(due - Ms(1500));
                first.Checkpoint(2);
                later.At(due - Ms(1400));
                later.Checkpoint(1);
                later.At(due - Ms(1300));
                later.Checkpoint(2);
                Check(a.First.Active > 0 && first.Prior(1) == original && first.Due(1) == due,
                    "Other work granted the unfinished lane extra evidence time.");
                first.Expire(due);
                a.First.Cancelled();
                late.SendLate();
                Check(first.Prior(1) == original, "A cut-off result renewed its proof.");
                later.At(due);
                later.Healthy();
            }
        }
    }

    static int Main(string[] args)
    {
        try
        {
            Check(args.Length == 2 && Environment.Is64BitProcess, "Expected one verified candidate image.");
            byte[] bytes = File.ReadAllBytes(args[0]);
            using (var sha = SHA256.Create())
                Check(String.Equals(BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", ""), args[1],
                    StringComparison.OrdinalIgnoreCase), "The candidate image changed.");
            var image = Assembly.Load(bytes);
            Check(image.GetName().Version.ToString() == "2.1.33.0" &&
                !(bool)image.GetType("ClaudeGuardNative.GuardRunLog", true).GetProperty("Recording", Static).GetValue(null, null),
                "The fixture loaded the wrong image or logging is enabled.");
            protection = image.GetType("ClaudeGuardNative.SessionProtection", true);
            deadlines = protection.GetMethod("FirewallAssociationDeadlines", Instance);
            collect = image.GetType("ClaudeGuardNative.FirewallAssociations", true).GetMethod("CollectWindow", Static);
            RunOrder(false);
            RunOrder(true);
            Check(completedBatches == 26 && retries == 12 && stops == 2 && lateRows == 14, "Incomplete fixture coverage.");
            Console.WriteLine("PASS assistant collectors orders=2 repeats=12 ownerBatches=26 peak=16+12 exactRetries=12 cutoffMs=45000 stops=2 lateRows=14");
            return 0;
        }
        catch (Exception error)
        {
            Exception cause = error.GetBaseException();
            Console.Error.WriteLine("Assistant collectors failed at " + stage + ": " + cause.GetType().Name + " " + cause.Message);
            return 1;
        }
    }
}
