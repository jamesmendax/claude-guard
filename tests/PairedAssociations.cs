using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Threading;
using Microsoft.Management.Infrastructure;

// Load the packaged collectors only. Neither public Windows reader is called.
// The in-memory provider owns the clock. It never opens a session or reads rules.
internal static class PairedAssociations
{
    const int Count = 168;
    const int Fault = 57;
    static readonly string[] Types = { "MSFT_NetProtocolPortFilter", "MSFT_NetInterfaceTypeFilter" };
    static MethodInfo one, pair;
    static string stage = "load";

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidOperationException("Association invariant failed.");
    }

    static CimInstance Row(string type, int n)
    {
        var row = new CimInstance(type, @"root\standardcimv2");
        if (n >= 0) row.CimInstanceProperties.Add(CimProperty.Create("InstanceID", "rule" + n,
            CimType.String, CimFlags.Key));
        return row;
    }

    static CimException ProviderFailure(NativeErrorCode code)
    {
        var error = new CimException("Synthetic terminal result.");
        typeof(CimException).GetField("<NativeErrorCode>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic).SetValue(error, code);
        Check(error.NativeErrorCode == code);
        return error;
    }

    sealed class Lease : IDisposable
    {
        readonly Action release;
        internal Lease(Action release) { this.release = release; }
        public void Dispose() { release(); }
    }

    sealed class Ticket
    {
        internal int Due;
        internal Action Complete;
    }

    sealed class Provider
    {
        readonly int owner = Thread.CurrentThread.ManagedThreadId;
        readonly string mode;
        readonly int badColumn;
        readonly Dictionary<CimInstance,int> index = new Dictionary<CimInstance,int>();
        readonly int[,] calls = new int[2, Count];
        readonly bool[,] live = new bool[2, Count];
        readonly List<CimInstance> sent = new List<CimInstance>();
        readonly List<Ticket> waiting = new List<Ticket>();
        readonly int[] liveByType = new int[2];
        readonly int[] starts = { -1, -1 };
        readonly int[] latencies = { 5935, 8365 };
        int active, peak, binds, released, now, overlap, batches, attempts;
        bool duplicateRelease;

        internal Provider(string mode, int badColumn)
        {
            this.mode = mode;
            this.badColumn = badColumn;
        }

        CimInstance Make(string type, int n)
        {
            var row = Row(type, n);
            sent.Add(row);
            return row;
        }

        // Deliver terminal callbacks from a separate thread, reversing each
        // group. No task scheduling or elapsed wall time determines the result.
        void Flush()
        {
            Check(waiting.Count > 0);
            int soonest = Int32.MaxValue;
            foreach (var job in waiting) soonest = Math.Min(soonest, job.Due);
            now = Math.Max(now, soonest);
            Exception fault = null;
            var worker = new Thread(delegate() {
                try
                {
                    Check(Thread.CurrentThread.ManagedThreadId != owner);
                    for (int i = waiting.Count - 1; i >= 0; --i)
                    {
                        if (waiting[i].Due > now) continue;
                        waiting[i].Complete();
                        waiting.RemoveAt(i);
                    }
                }
                catch (Exception err) { fault = err; }
            });
            worker.IsBackground = true;
            worker.Start();
            Check(worker.Join(5000));
            if (fault != null) throw fault;
            ++batches;
        }

        bool Stop()
        {
            Check(Thread.CurrentThread.ManagedThreadId == owner && ++attempts < 1000);
            if (mode == "cancel" && active != 0) return true;
            if (mode == "finalCancel" && released == Count * 2) return true;
            if (waiting.Count != 0 && waiting.Count == active) Flush();
            return false;
        }

        IDisposable Bind(int column, CimInstance rule, IObserver<CimInstance> receive)
        {
            Check(Thread.CurrentThread.ManagedThreadId == owner);
            int n = index[rule];
            Check(column >= 0 && column < 2 && !live[column,n]);
            ++calls[column,n];
            bool bad = n == Fault && column == badColumn;
            string type = Types[column];
            if (bad && mode == "throw")
            {
                receive.OnNext(Make(type,n));
                throw new IOException("Provider stopped during subscription.");
            }
            if (bad && mode == "unbound")
            {
                receive.OnNext(Make(type,n));
                receive.OnCompleted();
                return null;
            }
            if (starts[column] < 0) starts[column] = now;
            live[column,n] = true;
            ++liveByType[column];
            peak = Math.Max(peak, ++active);
            overlap = Math.Max(overlap, Math.Min(liveByType[0], liveByType[1]));
            ++binds;
            Check(peak <= 12);
            if (mode == "serial" || mode == "paired" || mode == "cancel" || mode == "reverse")
            {
                waiting.Add(new Ticket {
                    Due = mode == "reverse" ? now : now + latencies[column],
                    Complete = delegate { receive.OnNext(Make(type,n)); receive.OnCompleted(); }
                });
            }
            else if (bad && mode == "denied") receive.OnError(ProviderFailure(NativeErrorCode.AccessDenied));
            else if (bad && mode == "missing") receive.OnCompleted();
            else if (bad && mode == "emptyError") receive.OnError(null);
            else if (bad && mode == "other") receive.OnError(new TimeoutException());
            else if (bad && mode == "null") { receive.OnNext(null); receive.OnCompleted(); }
            else if (bad && (mode == "twice" || (mode == "retry" && calls[column,n] == 1)))
                receive.OnError(ProviderFailure(NativeErrorCode.InvalidOperationTimeout));
            else
            {
                var row = Make(bad && mode == "cross" ? Types[1-column] : type,
                    bad && mode == "foreign" ? n+1 : bad && mode == "noKey" ? -1 : n);
                receive.OnNext(row);
                if (bad && mode == "duplicate") receive.OnNext(Make(type,n));
                if (bad && mode == "sameRow") receive.OnNext(row);
                if (bad && mode == "partial") receive.OnError(ProviderFailure(NativeErrorCode.InvalidOperationTimeout));
                else
                {
                    receive.OnCompleted();
                    if (bad && mode == "extra") receive.OnError(ProviderFailure(NativeErrorCode.AccessDenied));
                }
            }
            return new Lease(delegate {
                if (!live[column,n]) duplicateRelease = true;
                Check(Thread.CurrentThread.ManagedThreadId == owner);
                --liveByType[column];
                live[column,n] = false;
                --active;
                ++released;
                if (bad && mode == "release") throw new IOException("Synthetic release failure.");
            });
        }

        CimInstance[] Single(CimInstance[] rules, int column)
        {
            Func<CimInstance, IObserver<CimInstance>, IDisposable> subscribe =
                delegate(CimInstance rule, IObserver<CimInstance> receive) { return Bind(column, rule, receive); };
            return (CimInstance[])one.Invoke(null, new object[] {rules, Types[column], subscribe, (Func<bool>)Stop});
        }

        internal static void Released(CimInstance row)
        {
            try { var values = row.CimInstanceProperties["InstanceID"]; Check(values == null); }
            catch (ObjectDisposedException) { return; }
            throw new InvalidOperationException("Row was not released.");
        }

        internal void Run(CimInstance[] rules)
        {
            for (int n = 0; n < rules.Length; ++n) index.Add(rules[n], n);
            bool serial = mode == "serial";
            bool modeled = serial || mode == "paired";
            bool positive = modeled || mode == "retry" || mode == "reverse" || mode == "normal";
            Exception failure = null;
            CimInstance[][] rows = null;
            try
            {
                if (serial)
                {
                    var ports = Single(rules, 0);
                    try { rows = new[] { ports, Single(rules, 1) }; }
                    catch { foreach (var row in ports) row.Dispose(); throw; }
                }
                else
                {
                    Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe = Bind;
                    rows = (CimInstance[][])pair.Invoke(null, new object[] {rules, subscribe, (Func<bool>)Stop});
                }
            }
            catch (TargetInvocationException invocation) { failure = invocation.InnerException; }
            try
            {
                Check((rows != null) == positive && (failure == null) == positive);
                Check(active == 0 && liveByType[0] == 0 && liveByType[1] == 0 && !duplicateRelease);
                Check(released == binds && peak == (serial ? 6 : 12));
                Check(overlap == (serial ? 0 : 6));
                if (modeled)
                {
                    Check(starts[0] == 0 && starts[1] == (serial ? 5935 : 0));
                    Check(now == (serial ? 14300 : 8365) && batches == 2);
                    Console.Write(mode + "ModelMs=" + now + " ");
                }
                if (positive)
                {
                    Check(rows.Length == 2 && binds == rules.Length * 2 + (mode == "retry" ? 1 : 0));
                    for (int c = 0; c < 2; ++c)
                    {
                        Check(rows[c].Length == rules.Length);
                        for (int n = 0; n < rules.Length; ++n)
                        {
                            Check(rows[c][n].CimSystemProperties.ClassName == Types[c]);
                            Check((string)rows[c][n].CimInstanceProperties["InstanceID"].Value == "rule" + n);
                            Check(calls[c,n] == (mode == "retry" && c == badColumn && n == Fault ? 2 : 1));
                        }
                    }
                }
                else if (mode == "cancel" || mode == "finalCancel")
                {
                    Check(failure is OperationCanceledException);
                    if (mode == "cancel") Check(waiting.Count == 12);
                    while (waiting.Count != 0) Flush();
                }
                else
                {
                    if (mode == "throw" || mode == "release") Check(failure is IOException);
                    else if (mode == "unbound") Check(failure is InvalidOperationException);
                    else Check(failure is InvalidDataException);
                    Check(calls[badColumn,Fault] == (mode == "twice" ? 2 : 1));
                }
            }
            finally
            {
                if (rows != null) foreach (var column in rows) foreach (var row in column) row.Dispose();
            }
            foreach (var row in sent) Released(row);
        }
    }

    static void DuplicateIdentity(CimInstance rule)
    {
        int binds = 0, releases = 0;
        var rows = new List<CimInstance>();
        Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe =
            delegate(int column, CimInstance input, IObserver<CimInstance> receive)
        {
            Check(Object.ReferenceEquals(rule, input));
            var row = Row(Types[column], 0);
            rows.Add(row);
            receive.OnNext(row);
            receive.OnCompleted();
            ++binds;
            return new Lease(delegate { ++releases; });
        };
        try { pair.Invoke(null, new object[] {new[] {rule, rule}, subscribe, null}); }
        catch (TargetInvocationException err)
        {
            Check(err.InnerException is InvalidDataException && releases == binds && binds == 4);
            foreach (var row in rows) Provider.Released(row);
            return;
        }
        throw new InvalidOperationException("Duplicate identity accepted.");
    }

    // Exercise the real worker boundary with a deterministic, local query.
    // The query deliberately holds copies of each input during cancellation.
    static void Transfer(Assembly image, CimInstance rule, string mode)
    {
        const BindingFlags hidden = BindingFlags.Instance | BindingFlags.NonPublic;
        var mt = image.GetType("ClaudeGuardNative.SessionProtection", true);
        var guard = mt.GetMethod("CreateObservation", BindingFlags.NonPublic | BindingFlags.Static).Invoke(null,null);
        long t = System.Diagnostics.Stopwatch.GetTimestamp();
        foreach (var key in new[] {"running", "live"}) mt.GetField(key, hidden).SetValue(guard, true);
        foreach (var key in new[] {"lastLocal", "lastRemote"}) mt.GetField(key, hidden).SetValue(guard, t);
        var pt = image.GetType("ClaudeGuardNative.FilterPipeline", true);
        CimInstance copied = null, port = null, kind = null;
        Thread worker = null;
        bool canceled = false;
        using (var began = new ManualResetEvent(false))
        using (var allow = new ManualResetEvent(false))
        {
            Func<CimInstance[],Func<bool>,CimInstance[][]> callback = delegate(CimInstance[] copy, Func<bool> stop)
            {
                worker = Thread.CurrentThread;
                copied = copy[0];
                began.Set();
                if (!allow.WaitOne(3000)) throw new TimeoutException();
                canceled = stop();
                if (mode == "error") throw new IOException();
                port = Row(Types[0], 0);
                if (mode == "partial") return new[] {new[]{port}, new CimInstance[0]};
                kind = Row(Types[1], 0);
                return new[] {new[]{port}, new[]{kind}};
            };
            var task = (IDisposable)Activator.CreateInstance(pt, hidden, null, new object[]{new[]{rule},guard,callback}, null);
            var take = pt.GetMethod("Take");
            try
            {
                Check(began.WaitOne(3000) && worker != Thread.CurrentThread && copied != rule);
                Check((string)copied.CimInstanceProperties["InstanceID"].Value == "rule0");
                if (mode == "cancel")
                {
                    bool refused = false;
                    try { take.Invoke(task, new object[]{"Port", (Func<bool>)(() => true)}); }
                    catch (TargetInvocationException ex) { refused = ex.InnerException is OperationCanceledException; }
                    Check(refused);
                    task.Dispose();
                }
                if (mode == "close") task.Dispose();
                if (mode == "stop") mt.GetField("live", hidden).SetValue(guard, false);
                allow.Set();
                Check(worker.Join(3000));
                Provider.Released(copied);
                if (mode == "ok" || mode == "abandon")
                {
                    Check(!canceled);
                    bool wrong = false;
                    try { take.Invoke(task, new object[]{"InterfaceType", null}); }
                    catch (TargetInvocationException ex) { wrong = ex.InnerException is InvalidOperationException; }
                    Check(wrong);
                    var first = (CimInstance[])take.Invoke(task, new object[]{"Port", null});
                    Check(first.Length == 1 && first[0] == port);
                    bool duplicate = false;
                    try { take.Invoke(task, new object[]{"Port", null}); }
                    catch (TargetInvocationException ex) { duplicate = ex.InnerException is InvalidOperationException; }
                    Check(duplicate);
                    if (mode == "ok")
                    {
                        var second = (CimInstance[])take.Invoke(task, new object[]{"InterfaceType", null});
                        Check(second.Length == 1 && second[0] == kind);
                    }
                    task.Dispose();
                    Check(port.CimInstanceProperties["InstanceID"] != null);
                    port.Dispose();
                    if (mode == "ok") { Check(kind.CimInstanceProperties["InstanceID"] != null); kind.Dispose(); }
                }
                else
                {
                    bool rejected = false;
                    try { take.Invoke(task, new object[]{"Port", null}); }
                    catch (TargetInvocationException ex)
                    {
                        rejected = mode == "error" || mode == "partial" ?
                            ex.InnerException is InvalidDataException : ex.InnerException is OperationCanceledException;
                    }
                    Check(rejected);
                    Check(canceled == (mode == "cancel" || mode == "close" || mode == "stop"));
                }
                Check((int)mt.GetField("pairedTransfers", hidden).GetValue(guard) == (mode == "ok" ? 1 : 0));
                Check((long)mt.GetField("lastLocal", hidden).GetValue(guard) == t);
                Check((long)mt.GetField("lastRemote", hidden).GetValue(guard) == t);
            }
            finally
            {
                task.Dispose();
                allow.Set();
                if (worker != null) Check(worker.Join(3000));
            }
            if (port != null) Provider.Released(port);
            if (kind != null) Provider.Released(kind);
            Check(rule.CimInstanceProperties["InstanceID"] != null);
        }
    }

    static int Main(string[] args)
    {
        var rules = new CimInstance[Count];
        try
        {
            Check(args.Length == 1);
            var image = Assembly.Load(File.ReadAllBytes(args[0]));
            Check(image.GetName().Version.ToString() == "2.1.36.0");
            var reader = image.GetType("ClaudeGuardNative.FirewallAssociations", true);
            const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
            one = reader.GetMethod("Collect", flags);
            pair = reader.GetMethod("CollectPair", flags);
            var native = reader.GetMethod("ReadPair", new[] { typeof(CimInstance[]), typeof(Func<bool>) });
            Check(one != null && pair != null && native != null && native.ReturnType == typeof(CimInstance[][]));
            for (int n = 0; n < Count; ++n) rules[n] = Row("MSFT_NetFirewallRule", n);

            // One fully occupied paired window with two measured class delays.
            // A model of simultaneous stalls, not a live provider speed estimate.
            var slice = new CimInstance[6];
            Array.Copy(rules, slice, slice.Length);
            foreach (var mode in new string[] { "serial", "paired" })
            {
                stage = mode;
                new Provider(mode, 0).Run(slice);
            }
            foreach (var mode in new string[] { "normal", "reverse", "cancel", "finalCancel" })
            {
                stage = mode;
                new Provider(mode, 0).Run(rules);
            }
            foreach (var mode in new string[] { "retry", "twice", "missing", "denied", "partial",
                "foreign", "cross", "noKey", "duplicate", "sameRow", "emptyError", "other", "extra",
                "null", "throw", "unbound", "release" })
            {
                for (int c = 0; c < 2; ++c)
                {
                    stage = mode + c;
                    new Provider(mode, c).Run(rules);
                }
            }
            stage = "duplicateIdentity";
            DuplicateIdentity(rules[0]);
            foreach (var test in new[] {"ok", "abandon", "partial", "error", "close", "cancel", "stop"})
            {
                stage = "transfer-" + test;
                Transfer(image, rules[0], test);
            }
            Console.WriteLine("PASS identities=168 peak=12 columns=2 transfers=7");
            return 0;
        }
        catch (Exception err)
        {
            Console.WriteLine("FAIL " + stage + " " + err.GetBaseException().GetType().Name);
            return 1;
        }
        finally
        {
            foreach (var rule in rules) if (rule != null) rule.Dispose();
        }
    }
}
