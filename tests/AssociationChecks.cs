using System;
using System.Collections.Generic;
using System.IO;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using Microsoft.Management.Infrastructure;

// Do not query the machine. Call the compiled collector with in-memory
// CIM identities and deliberately misordered terminal notifications.
internal static class AssociationChecks
{
    const int Count = 168;
    const int Fault = 57;
    const string Kind = "MSFT_NetInterfaceFilter";
    static MethodInfo collect;
    static void Verify(bool condition)
    {
        if (!condition) throw new InvalidOperationException("Association check failed.");
    }
    static CimInstance Make(string type, int n)
    {
        var row = new CimInstance(type, @"root\standardcimv2");
        row.CimInstanceProperties.Add(CimProperty.Create("InstanceID", "rule" + n, CimType.String, CimFlags.Key));
        return row;
    }
    static CimException FaultCode(NativeErrorCode code)
    {
        var error = new CimException("Injected provider result.");
        typeof(CimException).GetField("<NativeErrorCode>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic).SetValue(error, code);
        Verify(error.NativeErrorCode == code);
        return error;
    }
    sealed class Release : IDisposable
    {
        readonly Action release;
        bool disposed;
        internal Release(Action callback) { release = callback; }
        public void Dispose() { Verify(!disposed); disposed = true; release(); }
    }
    sealed class Scenario
    {
        readonly string kind;
        readonly Dictionary<CimInstance, int> position = new Dictionary<CimInstance, int>();
        readonly int[] calls = new int[Count];
        readonly bool[] inUse = new bool[Count];
        readonly List<Action> pending = new List<Action>();
        int active, maximum, requested, disposed;
        internal Scenario(string name) { kind = name; }

        internal void Run(CimInstance[] rules)
        {
            for (int i = 0; i < Count; ++i) position.Add(rules[i], i);
            bool positive = kind == "good" || kind == "timeout" || kind == "reverse";
            Func<CimInstance, IObserver<CimInstance>, IDisposable> subscribe = Subscribe;
            Func<bool> stop = Stop;
            CimInstance[] rows = null;
            Exception fault = null;
            try
            {
                rows = (CimInstance[])collect.Invoke(null, new object[] {rules, Kind, subscribe, stop});
            }
            catch (TargetInvocationException failure) { fault = failure.InnerException; }
            try
            {
                Verify((rows != null) == positive && active == 0 && maximum <= 12 && maximum > 1 &&
                    requested == disposed);
                if (positive)
                {
                    Verify(fault == null && rows.Length == Count);
                    for (int n = 0; n < Count; ++n) {
                        Verify((string)rows[n].CimInstanceProperties["InstanceID"].Value == "rule" + n);
                        Verify(calls[n] == (kind == "timeout" && n == Fault ? 2 : 1));
                    }
                }
                else if (kind == "cancel")
                {
                    Verify(fault is OperationCanceledException);
                    // A row delivered after cleanup cannot become evidence.
                    foreach (Action after in pending) after();
                }
                else
                {
                    Verify(fault is InvalidDataException);
                    Verify(calls[Fault] == (kind == "twice" ? 2 : 1));
                }
            }
            finally { if (rows != null) foreach (var item in rows) item.Dispose(); }
        }
        bool Stop()
        {
            if (kind == "cancel" && active > 0) return true;
            for (int n = pending.Count - 1; n >= 0; --n) pending[n]();
            pending.Clear();
            return false;
        }
        IDisposable Subscribe(CimInstance rule, IObserver<CimInstance> observer)
        {
            int n = position[rule];
            Verify(!inUse[n]);
            inUse[n] = true;
            ++calls[n]; ++requested; ++active;
            maximum = Math.Max(maximum, active);
            if (kind == "reverse" || kind == "cancel")
            {
                pending.Add(delegate { observer.OnNext(Make(Kind, n)); observer.OnCompleted(); });
            }
            else if (n == Fault && kind == "denied")
                observer.OnError(FaultCode(NativeErrorCode.AccessDenied));
            else if (n == Fault && kind == "missing")
                observer.OnCompleted();
            else if (n == Fault && (kind == "twice" || (kind == "timeout" && calls[n] == 1)))
                observer.OnError(FaultCode(NativeErrorCode.InvalidOperationTimeout));
            else
            {
                observer.OnNext(Make(n == Fault && kind == "class" ? "MSFT_NetServiceFilter" : Kind,
                    n == Fault && kind == "foreign" ? 1000 : n));
                if (n == Fault && kind == "duplicate") observer.OnNext(Make(Kind, n));
                if (n == Fault && kind == "partial")
                    observer.OnError(FaultCode(NativeErrorCode.InvalidOperationTimeout));
                else observer.OnCompleted();
            }
            return new Release(delegate { Verify(inUse[n]); inUse[n] = false; --active; ++disposed; });
        }
    }

    // Never attach to an installed worker. The queue has no thread servicing
    // it, so the test can finish an old request under the real queue lock.
    const BindingFlags Fields = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
    static object Value(object obj, string name) { return obj.GetType().GetField(name, Fields).GetValue(obj); }
    static void Set(object obj, string name, object value) { obj.GetType().GetField(name, Fields).SetValue(obj, value); }
    static object Call(object obj, string name, params object[] values)
    {
        return obj.GetType().GetMethod(name, Fields).Invoke(obj, values);
    }

    static void PipeDrain(Type pending, string mode)
    {
        var item = System.Runtime.Serialization.FormatterServices.GetUninitializedObject(pending);
        pending.GetProperty("Segment").GetSetMethod(true).Invoke(item, new object[] { 1 });
        pending.GetProperty("Outcome").GetSetMethod(true).Invoke(item, new object[] { "Timeout" });
        var completion = new System.Threading.Tasks.TaskCompletionSource<bool>();
        Set(item, "liveDeadline", mode == "live" ? 0L : -1L);
        Set(item, "age", Stopwatch.StartNew());
        Set(item, "consumed", 1);
        Set(item, "response", completion.Task);
        int visits = 0;
        Func<bool> cancel = delegate {
            ++visits;
            if (mode == "cancel") return true;
            if (mode == "refused") Set(item, "policyRejected", true);
            completion.TrySetResult(mode == "late");
            return false;
        };
        Verify((bool)Call(item, "CanRetryAdmission", cancel) == (mode == "lost" || mode == "late"));
        Verify((long)Value(item, "verifiedStart") == 0 && (string)pending.GetProperty("Outcome").GetValue(item,null) == "Timeout");
        Verify((visits == 0) == (mode == "live"));
    }

    static void WorkerDrain(Type type, string mode)
    {
        var queue = Activator.CreateInstance(type, true);
        object gate = Value(queue, "gate");
        var payload = new byte[] { 1, 3, 5, 7 };
        byte op = 5;
        object old;
        long oldAt;
        lock (gate)
        {
            Call(queue, "Join", op, payload);
            old = Call(queue, "Dispatch");
            oldAt = Stopwatch.GetTimestamp() - Stopwatch.Frequency * (mode == "young" || mode == "orphan" ? 1 : 14);
            Set(old, "Started", oldAt);
            if (mode == "orphan") Set(old, "Waiters", 0);
            if (mode == "exhausted")
            {
                object[] test = {op, payload, Stopwatch.StartNew(), 0, false};
                Verify(!(bool)Call(queue, "RetireStaleSegment", test) && !(bool)test[4]);
                return;
            }
        }
        Exception error = null;
        bool success = false;
        object[] args = {op, payload, 0L, false, null};
        var reader = new Thread(delegate() {
            try { success = (bool)Call(queue, "Check", args); }
            catch (Exception e) { error = e; }
        });
        reader.IsBackground = true;
        reader.Start();
        Verify(SpinWait.SpinUntil(delegate {
            return (reader.ThreadState & System.Threading.ThreadState.WaitSleepJoin) != 0 || !reader.IsAlive;
        }, 4000));
        bool young = mode == "young";
        bool denied = mode == "denied";
        long newAt = 0;
        lock (gate)
        {
            Verify(reader.IsAlive && Value(queue, "running") == old);
            Verify((int)Value(old, "Waiters") == (young ? 2 : mode == "orphan" ? 0 : 1));
            object list = Value(queue, "pending");
            var size = list.GetType().GetProperty("Count");
            Verify((int)size.GetValue(list, null) == 0);
            Set(old, "Rejected", denied);
            Set(old, "Passed", !denied);
            Set(old, "Finished", true);
            Set(queue, "running", null);
            Monitor.PulseAll(gate);
            if (!young && !denied)
            {
                var until = Stopwatch.StartNew();
                while ((int)size.GetValue(list, null) == 0 && until.ElapsedMilliseconds < 4000)
                    Monitor.Wait(gate,100);
                Verify((int)size.GetValue(list, null) == 1);
                object replacement = Call(queue, "Dispatch");
                Verify(replacement != old && (byte)Value(replacement,"Operation") == op &&
                    Object.ReferenceEquals(Value(replacement,"Payload"),payload));
                newAt = (long)Value(replacement,"Started");
                Verify(newAt > oldAt);
                Set(replacement, "Passed", true);
                Set(replacement, "Finished", true);
                Set(queue, "running", null);
                Monitor.PulseAll(gate);
            }
        }
        Verify(reader.Join(4000) && error == null && success != denied && (bool)args[3] == denied);
        Verify((long)args[2] == (young ? oldAt : newAt));
    }
    static void AdmissionCases(Assembly image)
    {
        var host = image.GetType("ClaudeGuardNative.PreparedFirewallReader", true);
        Type pending = host.GetNestedType("PendingCoverage", BindingFlags.Public);
        Type queue = host.GetNestedType("CoverageQueue", BindingFlags.NonPublic);
        foreach(string key in new string[] {"cancel","lost","late","refused","live"}) PipeDrain(pending,key);
        foreach(string key in new string[] {"young","orphan","stale","denied","exhausted"}) WorkerDrain(queue,key);
        Console.Write("drain=10 ");
    }

    static int Main(string[] args)
    {
        try
        {
            Verify(args.Length == 1);
            var image = Assembly.Load(File.ReadAllBytes(args[0]));
            Verify(image.GetName().Version.ToString() == "2.1.36.0");
            AdmissionCases(image);
            collect = image.GetType("ClaudeGuardNative.FirewallAssociations", true)
                .GetMethod("Collect", BindingFlags.Static | BindingFlags.NonPublic);
            var rules = new CimInstance[Count];
            try
            {
                for (int i = 0; i < Count; ++i) rules[i] = Make("MSFT_NetFirewallRule", i);
                foreach (var kind in new string[] {"good","timeout","reverse","denied","missing","foreign",
                    "twice","class","duplicate","partial","cancel"})
                {
                    Console.Write(kind + " ");
                    new Scenario(kind).Run(rules);
                }
                Console.WriteLine("PASS identities=168 timeoutRequests=169 otherRepeated=0");
                return 0;
            }
            finally { foreach (var item in rules) if (item != null) item.Dispose(); }
        }
        catch (Exception err) { Console.WriteLine(err.GetBaseException().GetType().Name); return 1; }
    }
}
