using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Threading;
using Microsoft.Management.Infrastructure;

// In-memory providers only. A and B have private rule objects and distinct
// filter classes. The coordinator controls delivery, never an elapsed-time race.
internal static class DualProvider
{
    const int Count = 168;
    const int Width = 12;
    const int Watchdog = 8000;
    static MethodInfo collect, pair, networkPair;
    static string stage = "load";

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidOperationException("Dual provider invariant failed.");
    }

    static CimInstance Row(string type, int n)
    {
        var row = new CimInstance(type, @"root\standardcimv2");
        row.CimInstanceProperties.Add(CimProperty.Create("InstanceID", "rule" + n, CimType.String, CimFlags.Key));
        return row;
    }

    static CimException Failure(NativeErrorCode code)
    {
        var error = new CimException("Synthetic provider response.");
        typeof(CimException).GetField("<NativeErrorCode>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic).SetValue(error, code);
        Check(error.NativeErrorCode == code);
        return error;
    }

    static void Released(CimInstance row)
    {
        try { var values = row.CimInstanceProperties["InstanceID"]; Check(values == null); }
        catch (ObjectDisposedException) { return; }
        throw new InvalidOperationException("Provider row was not released.");
    }

    enum Outcome { Pass, Recover, Denied, Partial, Twice, RetryDenied, WrongClass, WrongId }

    sealed class Lease : IDisposable
    {
        readonly Action release;
        internal Lease(Action release) { this.release = release; }
        public void Dispose() { release(); }
    }

    sealed class Lane : IDisposable
    {
        readonly string[] types;
        readonly Outcome outcome;
        readonly int target;
        readonly CimInstance[] rules = new CimInstance[Count];
        readonly Dictionary<CimInstance,int> position = new Dictionary<CimInstance,int>();
        readonly IObserver<CimInstance>[] initial = new IObserver<CimInstance>[Width];
        readonly ManualResetEvent filled = new ManualResetEvent(false);
        readonly ManualResetEvent replaced = new ManualResetEvent(false);
        readonly int[] calls;
        readonly bool[] outstanding;
        readonly CimInstance[] sent;
        readonly Thread worker;
        IObserver<CimInstance> replacement;
        int active, max, binds, releases;
        bool duplicateRelease;
        volatile bool abort;
        Exception error;
        CimInstance[][] result;

        internal Lane(bool first, bool paired, Outcome outcome)
        {
            this.outcome = outcome;
            types = first ? (paired ? new[] { "MSFT_NetProtocolPortFilter", "MSFT_NetInterfaceTypeFilter" }
                                  : new[] { "MSFT_NetProtocolPortFilter" })
                          : (paired ? new[] { "MSFT_NetInterfaceFilter", "MSFT_NetAddressFilter" }
                                    : new[] { "MSFT_NetInterfaceFilter" });
            target = first ? 3 : 9;
            calls = new int[Count * types.Length];
            outstanding = new bool[calls.Length];
            sent = new CimInstance[calls.Length];
            for (int i = 0; i < Count; ++i)
            {
                rules[i] = Row("MSFT_NetFirewallRule", i);
                position.Add(rules[i], i);
            }
            worker = new Thread(Run) { IsBackground = true };
        }

        internal bool Retried
        {
            get { return outcome == Outcome.Recover || outcome == Outcome.Twice || outcome == Outcome.RetryDenied; }
        }

        internal bool Passed { get { return result != null && error == null; } }

        internal bool ExpectedPass { get { return outcome == Outcome.Pass || outcome == Outcome.Recover; } }

        internal void Start() { worker.Start(); }

        internal void AwaitInitial()
        {
            Check(filled.WaitOne(Watchdog));
            Held();
            for (int i = 0; i < Width; ++i) Check(initial[i] != null && calls[i] == 1);
        }

        internal void Held()
        {
            Check(worker.IsAlive && Volatile.Read(ref active) == Width);
            Check(result == null && error == null);
        }

        bool Stop()
        {
            Check(Thread.CurrentThread == worker);
            return abort;
        }

        void Run()
        {
            try
            {
                if (types.Length == 1)
                {
                    Func<CimInstance, IObserver<CimInstance>, IDisposable> subscribe =
                        delegate(CimInstance rule, IObserver<CimInstance> observer) { return Bind(0, rule, observer); };
                    var rows = (CimInstance[])collect.Invoke(null, new object[] {rules, types[0], subscribe, (Func<bool>)Stop});
                    result = new[] { rows };
                }
                else
                {
                    Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe = Bind;
                    result = (CimInstance[][])(types[0] == "MSFT_NetInterfaceFilter" ? networkPair : pair).Invoke(null, new object[] {rules, subscribe, (Func<bool>)Stop});
                }
            }
            catch (TargetInvocationException ex) { error = ex.InnerException; }
            catch (Exception ex) { error = ex; }
        }

        IDisposable Bind(int column, CimInstance rule, IObserver<CimInstance> observer)
        {
            Check(Thread.CurrentThread == worker && column >= 0 && column < types.Length);
            int id = position[rule] * types.Length + column;
            Check(!outstanding[id]);
            outstanding[id] = true;
            int attempt = ++calls[id];
            ++binds;
            max = Math.Max(max, Interlocked.Increment(ref active));
            Check(max <= Width);

            // Both readers must fill a whole window before any callback runs.
            // Hold the replacement as well, so its peer must finish independently.
            if (attempt == 2)
            {
                Check(Retried && id == target && replacement == null && releases == 1);
                replacement = observer;
                replaced.Set();
            }
            else
            {
                Check(attempt == 1);
                if (id < Width)
                {
                    Check(initial[id] == null);
                    initial[id] = observer;
                    if (binds == Width) filled.Set();
                }
                else Deliver(id, observer);
            }

            bool closed = false;
            return new Lease(delegate {
                if (closed || !outstanding[id] || Thread.CurrentThread != worker) duplicateRelease = true;
                closed = true;
                outstanding[id] = false;
                Interlocked.Decrement(ref active);
                ++releases;
            });
        }

        void Deliver(int id, IObserver<CimInstance> observer)
        {
            Check(sent[id] == null);
            sent[id] = Row(types[id % types.Length], id / types.Length);
            observer.OnNext(sent[id]);
            observer.OnCompleted();
        }

        internal void Timeout()
        {
            if (Retried) initial[target].OnError(Failure(NativeErrorCode.InvalidOperationTimeout));
        }

        internal void AwaitReplacement()
        {
            if (!Retried) return;
            Check(replaced.WaitOne(Watchdog));
            Held();
            Check(replacement != null && replacement != initial[target] && calls[target] == 2);
            Check(binds == Width + 1 && releases == 1);
        }

        internal void Complete()
        {
            var observer = Retried ? replacement : initial[target];
            if (ExpectedPass)
            {
                for (int id = Width - 1; id >= 0; --id)
                    Deliver(id, id == target ? observer : initial[id]);
            }
            else if (outcome == Outcome.Denied || outcome == Outcome.RetryDenied)
                observer.OnError(Failure(NativeErrorCode.AccessDenied));
            else if (outcome == Outcome.Twice)
                observer.OnError(Failure(NativeErrorCode.InvalidOperationTimeout));
            else
            {
                string type = outcome == Outcome.WrongClass ? "MSFT_NetServiceFilter" : types[target % types.Length];
                int n = target / types.Length + (outcome == Outcome.WrongId ? 1 : 0);
                sent[target] = Row(type, n);
                observer.OnNext(sent[target]);
                if (outcome == Outcome.Partial) observer.OnError(Failure(NativeErrorCode.InvalidOperationTimeout));
                else observer.OnCompleted();
            }
            Check(worker.Join(Watchdog));
            Check(active == 0 && max == Width && !duplicateRelease && releases == binds);
            Check((result != null) == ExpectedPass);
            if (ExpectedPass) Check(error == null && result.Length == types.Length);
            else
            {
                Check(error is InvalidDataException);
                if (outcome == Outcome.Denied || outcome == Outcome.RetryDenied)
                    Check(error.InnerException is CimException &&
                        ((CimException)error.InnerException).NativeErrorCode == NativeErrorCode.AccessDenied);
                if (outcome == Outcome.Partial || outcome == Outcome.Twice)
                    Check(error.InnerException is CimException &&
                        ((CimException)error.InnerException).NativeErrorCode == NativeErrorCode.InvalidOperationTimeout);
            }
            for (int id = 0; id < calls.Length; ++id)
            {
                Check(!outstanding[id]);
                int expected = ExpectedPass || id < Width ? 1 : 0;
                if (Retried && id == target) ++expected;
                Check(calls[id] == expected);
                if (!ExpectedPass)
                {
                    if (sent[id] != null) Released(sent[id]);
                    continue;
                }
                var column = result[id % types.Length];
                int n = id / types.Length;
                Check(column.Length == Count && Object.ReferenceEquals(column[n], sent[id]));
                Check(column[n].CimSystemProperties.ClassName == types[id % types.Length]);
                Check((string)column[n].CimInstanceProperties["InstanceID"].Value == "rule" + n);
            }
        }

        public void Dispose()
        {
            abort = true;
            if (worker.IsAlive && !worker.Join(Watchdog)) throw new TimeoutException("Synthetic worker did not exit.");
            filled.Dispose();
            replaced.Dispose();
            if (result != null) foreach (var column in result) foreach (var row in column) { row.Dispose(); Released(row); }
            foreach (var row in rules) row.Dispose();
        }
    }

    static int scenarios, accepted;
    static void Exercise(bool paired, Outcome first, Outcome second, bool finishFirst, bool expected)
    {
        stage = (paired ? "pair" : "single") + "-" + first + "-" + second;
        using (var a = new Lane(true, paired, first))
        using (var b = new Lane(false, paired, second))
        {
            a.Start();
            b.Start();
            a.AwaitInitial();
            b.AwaitInitial();
            a.Held();
            b.Held();
            // Inject both terminal timeouts before waiting for either retry.
            a.Timeout();
            b.Timeout();
            a.AwaitReplacement();
            b.AwaitReplacement();
            var early = finishFirst ? a : b;
            var late = finishFirst ? b : a;
            early.Complete();
            late.Held();
            late.Complete();
            // This is a collector test. Session-level cutoff is tested separately.
            Check((a.Passed && b.Passed) == expected);
            if (a.Passed && b.Passed) ++accepted;
            ++scenarios;
        }
    }

    static int Main(string[] args)
    {
        try
        {
            Check(args.Length == 1);
            var image = Assembly.Load(File.ReadAllBytes(args[0]));
            Check(image.GetName().Version.ToString() == "2.1.36.0");
            var reader = image.GetType("ClaudeGuardNative.FirewallAssociations", true);
            const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
            collect = reader.GetMethod("Collect", flags);
            pair = reader.GetMethod("CollectPair", flags);
            networkPair = reader.GetMethod("CollectNetworkPair", flags);
            Check(collect != null && pair != null && networkPair != null);
            foreach (bool paired in new[] {false, true})
            {
                Exercise(paired, Outcome.Pass, Outcome.Pass, true, true);
                Exercise(paired, Outcome.Recover, Outcome.Pass, false, true);
                Exercise(paired, Outcome.Pass, Outcome.Recover, true, true);
                Exercise(paired, Outcome.Recover, Outcome.Recover, true, true);
                Exercise(paired, Outcome.Recover, Outcome.Recover, false, true);
                Exercise(paired, Outcome.Denied, Outcome.Recover, true, false);
                Exercise(paired, Outcome.Recover, Outcome.Denied, false, false);
                Exercise(paired, Outcome.RetryDenied, Outcome.Recover, true, false);
                Exercise(paired, Outcome.Recover, Outcome.RetryDenied, false, false);
                Exercise(paired, Outcome.Denied, Outcome.Denied, false, false);
                Exercise(paired, Outcome.Twice, Outcome.Recover, true, false);
                Exercise(paired, Outcome.Recover, Outcome.Twice, false, false);
                Exercise(paired, Outcome.Partial, Outcome.Pass, false, false);
                Exercise(paired, Outcome.Pass, Outcome.Partial, true, false);
                Exercise(paired, Outcome.WrongClass, Outcome.Pass, true, false);
                Exercise(paired, Outcome.Pass, Outcome.WrongId, false, false);
            }
            Check(scenarios == 32 && accepted == 10);
            Console.WriteLine("PASS scenarios=32 accepted=10 rejected=22 identities=168 readers=2 peakPerReader=12");
            return 0;
        }
        catch (Exception err)
        {
            Console.WriteLine("FAIL " + stage + " " + err.GetBaseException().GetType().Name);
            return 1;
        }
    }
}
