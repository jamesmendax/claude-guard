using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;
using Microsoft.Management.Infrastructure;

internal static class WindowBudget
{
    private const int Count = 24;
    private const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;
    private static readonly string[][] Types = {
        new[] {"MSFT_NetProtocolPortFilter", "MSFT_NetInterfaceTypeFilter"},
        new[] {"MSFT_NetInterfaceFilter", "MSFT_NetAddressFilter"}
    };
    private static Type budgetType, metricsType;
    private static MethodInfo collect;
    private static string stage;

    private static void Check(bool condition, string invariant)
    {
        if (!condition) throw new InvalidOperationException(invariant);
    }

    private static CimInstance Row(string type, string key)
    {
        var row = new CimInstance(type, @"root\standardcimv2");
        row.CimInstanceProperties.Add(CimProperty.Create("InstanceID", key, CimType.String, CimFlags.Key));
        return row;
    }

    private static string Key(CimInstance row) { return (string)row.CimInstanceProperties["InstanceID"].Value; }

    private static void Released(CimInstance row)
    {
        try { Key(row); }
        catch (ObjectDisposedException) { return; }
        throw new InvalidOperationException("Row still held after release.");
    }

    private static object Budget(int cap)
    {
        return Activator.CreateInstance(budgetType, Hidden, null, new object[] {cap}, null);
    }

    private sealed class Ticket : IDisposable
    {
        internal readonly Provider Owner;
        internal readonly int Group;
        internal readonly string Class, Key;
        internal readonly IObserver<CimInstance> Observer;
        internal bool Sent, Fault, Disposed;

        internal Ticket(Provider owner, int group, string type, string key, IObserver<CimInstance> observer)
        {
            Owner = owner;
            Group = group;
            Class = type;
            Key = key;
            Observer = observer;
        }

        internal void Reply()
        {
            Observer.OnNext(Row(Class, Key));
            Observer.OnCompleted();
        }

        internal void SendLate()
        {
            var late = Row(Class, Key);
            Observer.OnNext(late);
            Observer.OnError(new IOException("Late synthetic error."));
            Observer.OnCompleted();
            Released(late);
        }

        public void Dispose() { Owner.Retire(this); }
    }

    private sealed class Provider
    {
        private readonly object gate = new object();
        private readonly int cap;
        private readonly int[] active = new int[2];
        private readonly List<Ticket> tickets = new List<Ticket>();
        private int peak;

        internal Provider(int cap) { this.cap = cap; }

        internal IDisposable Bind(int group, int column, CimInstance rule, IObserver<CimInstance> observer)
        {
            var ticket = new Ticket(this, group, Types[group][column], Key(rule), observer);
            lock (gate)
            {
                ++active[group];
                peak = Math.Max(peak, active[0] + active[1]);
                Check(active[group] <= 12 && peak <= cap, "native subscription ceiling");
                tickets.Add(ticket);
                Monitor.PulseAll(gate);
            }
            return ticket;
        }

        internal void Retire(Ticket ticket)
        {
            lock (gate)
            {
                Check(!ticket.Disposed, "duplicate subscription disposal");
                ticket.Disposed = true;
                if (ticket.Fault) throw new IOException("Synthetic disposal failure.");
                --active[ticket.Group];
                Monitor.PulseAll(gate);
            }
        }

        private void Until(Func<bool> ready, string context)
        {
            var timer = Stopwatch.StartNew();
            lock (gate)
            {
                while (!ready())
                {
                    int remaining = 4000 - (int)timer.ElapsedMilliseconds;
                    Check(remaining > 0, context);
                    Monitor.Wait(gate, remaining);
                }
            }
        }

        internal void Expect(int group, int count)
        {
            Until(delegate { return active[group] == count; }, "missing outstanding subscriptions");
        }

        internal Ticket Take(int group)
        {
            Ticket next = null;
            Until(delegate
            {
                foreach (var ticket in tickets)
                {
                    if (ticket.Group != group || ticket.Sent || ticket.Disposed) continue;
                    next = ticket;
                    next.Sent = true;
                    return true;
                }
                return false;
            }, "peer could not start another subscription");
            return next;
        }

        internal void Replies(int group, int count)
        {
            for (int i = 0; i < count; ++i) Take(group).Reply();
        }

        internal void CheckCounts(int expectedPeak, int expectedActive)
        {
            lock (gate)
                Check(peak == expectedPeak && active[0] + active[1] == expectedActive, "outstanding subscription accounting");
        }
    }

    private sealed class Pair : IDisposable
    {
        private readonly int group;
        private readonly object budget;
        private readonly Provider provider;
        private readonly object metrics = Activator.CreateInstance(metricsType, true);
        private readonly CimInstance[] rules = new CimInstance[Count];
        private readonly ManualResetEvent opened = new ManualResetEvent(false);
        private readonly Thread thread;
        private CimInstance[][] results;
        private Exception failure;
        private int canceled;

        internal Pair(int group, object budget, Provider provider)
        {
            this.group = group;
            this.budget = budget;
            this.provider = provider;
            for (int i = 0; i < Count; ++i) rules[i] = Row("MSFT_NetFirewallRule", group + "-rule-" + i);
            thread = new Thread(Run) { IsBackground = true };
            thread.Start();
        }

        private bool Stop()
        {
            opened.Set();
            return Volatile.Read(ref canceled) != 0;
        }

        private void Run()
        {
            Func<int, CimInstance, IObserver<CimInstance>, IDisposable> bind =
                delegate(int column, CimInstance rule, IObserver<CimInstance> observer) { return provider.Bind(group, column, rule, observer); };
            try
            {
                results = (CimInstance[][])collect.Invoke(null, new object[] {
                    rules, Types[group], bind, (Func<bool>)Stop, budget, group + 1, null, metrics
                });
            }
            catch (TargetInvocationException error) { failure = error.InnerException; }
            catch (Exception error) { failure = error; }
        }

        internal void Opened() { Check(opened.WaitOne(4000), "collector never registered"); }
        internal void Cancel() { Volatile.Write(ref canceled, 1); }

        private int CountOf(string name) { return (int)metricsType.GetField(name, Hidden).GetValue(metrics); }

        internal void Complete(int starts, int retired, Type error)
        {
            Check(thread.Join(4000), "collector deadlocked");
            Check(CountOf("Starts") == starts && CountOf("Retired") == retired, "product timing counters");
            if (error != null)
            {
                Check(results == null && failure != null && failure.GetType() == error, "fault or cancellation was accepted");
                return;
            }
            Check(failure == null && results != null && results.Length == 2, "pair did not complete");
            for (int column = 0; column < 2; ++column)
            {
                Check(results[column].Length == Count, "column count");
                for (int i = 0; i < Count; ++i)
                {
                    var row = results[column][i];
                    Check(row.CimSystemProperties.ClassName == Types[group][column] && Key(row) == Key(rules[i]), "class and rule binding");
                }
            }
        }

        public void Dispose()
        {
            Cancel();
            Check(thread.Join(4000), "fixture worker still running");
            if (results != null) foreach (var column in results) foreach (var row in column) row.Dispose();
            foreach (var rule in rules) rule.Dispose();
            opened.Dispose();
        }
    }

    private static string Sample(object budget)
    {
        string message = null;
        for (int i = 0; i < 100; ++i)
        {
            message = (string)budgetType.GetMethod("Activity", Hidden).Invoke(budget, null);
            if (message != " busy=1") return message;
            Thread.Sleep(1);
        }
        throw new InvalidOperationException("no stable sample");
    }

    private static void Both(int cap)
    {
        var budget = Budget(cap);
        var provider = new Provider(cap);
        using (var a = new Pair(0, budget, provider))
        {
            provider.Expect(0, 12);
            using (var b = new Pair(1, budget, provider))
            {
                b.Opened();
                int givenA = cap == 12 ? 1 : 0;
                if (givenA != 0) provider.Replies(0, givenA);
                provider.Expect(1, cap == 12 ? 1 : cap - 12);
                var pending = Sample(budget);
                Check(pending.Contains(" aActive=1 ") && pending.Contains(" bActive=1 ") &&
                    pending.Contains(" bLastReply=0 ") && pending.Contains(" bTerminals=0 "), "stalled collector sample");
                // Complete B with A still waiting for a terminal response.
                provider.Replies(1, 2 * Count);
                b.Complete(2 * Count, 2 * Count, null);
                provider.Replies(0, 2 * Count - givenA);
                a.Complete(2 * Count, 2 * Count, null);
            }
        }
        provider.CheckCounts(cap, 0);
        var done = Sample(budget);
        Check(done.Contains(" aActive=0 aSlots=0 aUnissued=0 aStarts=48 aTerminals=48 aRetired=48 ") &&
            done.Contains(" bActive=0 bSlots=0 bUnissued=0 bStarts=48 bTerminals=48 bRetired=48 ") &&
            !done.Contains(" aLastReply=0 ") && !done.EndsWith(" bLastSuccess=0"), "final counters");
    }

    private static void Fault(bool cancel)
    {
        var budget = Budget(12);
        var provider = new Provider(12);
        using (var a = new Pair(0, budget, provider))
        {
            provider.Expect(0, 12);
            Ticket ticket = provider.Take(0);
            if (cancel) a.Cancel();
            else
            {
                ticket.Fault = true;
                ticket.Reply();
            }
            a.Complete(12, cancel ? 12 : 11, cancel ? typeof(OperationCanceledException) : typeof(IOException));
            ticket.SendLate();
        }
        using (var b = new Pair(1, budget, provider))
        {
            provider.Expect(1, cancel ? 12 : 11);
            provider.Replies(1, 2 * Count);
            b.Complete(2 * Count, 2 * Count, null);
        }
        provider.CheckCounts(12, cancel ? 0 : 1);
        var done = Sample(budget);
        Check(done.Contains(cancel ? " aSlots=0 " : " aSlots=1 ") && done.Contains(" aStarts=12 ") &&
            done.Contains(" bRetired=48 "), "cancellation and failed retirement counts");
    }

    private static int Main(string[] args)
    {
        try
        {
            stage = "load";
            Check(args.Length == 1, "expected packaged image");
            var assembly = Assembly.Load(File.ReadAllBytes(args[0]));
            Check(assembly.GetName().Version.ToString() == "2.1.33.0", "wrong candidate release");
            budgetType = assembly.GetType("ClaudeGuardNative.AssociationBudget", true);
            metricsType = budgetType.GetNestedType("Metrics", BindingFlags.NonPublic);
            collect = assembly.GetType("ClaudeGuardNative.FirewallAssociations", true)
                .GetMethod("CollectWindow", BindingFlags.Static | BindingFlags.NonPublic);
            foreach (int cap in new[] {12, 16, 20, 24})
            {
                stage = "cap " + cap;
                Both(cap);
            }
            stage = "cancel";
            Fault(true);
            stage = "failed disposal";
            Fault(false);
            Console.WriteLine("PASS caps=12/16/20/24 classes=4 peer=independent cancellation=drained disposal=charged late=discarded");
            return 0;
        }
        catch (Exception e)
        {
            Console.WriteLine("FAIL " + stage + " " + e.GetBaseException().Message);
            return 1;
        }
    }
}
