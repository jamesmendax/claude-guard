using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace ClaudeGuardNative
{
    // A worker owns its provider and all unmanaged rows. Only copied fields from a
    // complete enumeration can reach the existing identity and scope checks.
    public sealed class ProcessCensusRow
    {
        public int ProcessId { get; private set; }
        public int ParentProcessId { get; private set; }
        public int SessionId { get; private set; }
        public string Name { get; private set; }
        public string ExecutablePath { get; private set; }
        public DateTime? CreationDate { get; private set; }

        private static object Field(CimInstance item, string key)
        {
            var property = item.CimInstanceProperties[key];
            if (property == null) throw new InvalidOperationException("Process property missing: " + key);
            return property.Value;
        }

        private static int Number(CimInstance item, string key)
        {
            object raw = Field(item, key);
            if (!(raw is uint)) throw new InvalidOperationException("Invalid process number: " + key);
            return checked((int)(uint)raw);
        }

        internal ProcessCensusRow(CimInstance item)
        {
            if (item == null || !String.Equals(item.CimSystemProperties.ClassName, "Win32_Process",
                StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Unexpected process class.");
            ProcessId = Number(item, "ProcessId");
            ParentProcessId = Number(item, "ParentProcessId");
            SessionId = Number(item, "SessionId");
            Name = (string)Field(item, "Name");
            if (String.IsNullOrEmpty(Name)) throw new InvalidOperationException("Unnamed process.");
            // Keep genuine missing paths and birth times. The existing handle,
            // registered-service and signed-child checks decide what they mean.
            ExecutablePath = (string)Field(item, "ExecutablePath");
            object date = Field(item, "CreationDate");
            if (date != null) CreationDate = (DateTime)date;
        }
    }

    // This coordinator cannot update the session, firewall or exit clocks.
    // Requests have an exact poll and generation. No queue or prior winner is shared.
    internal sealed class ProcessReadCoordinator<T> : IDisposable where T : class
    {
        private sealed class Request
        {
            internal long Poll, Generation, Queued, Began, Ended, StopAt, RescueAt;
            internal bool Refresh;
            internal int Lane;
            internal Exception Error;
            internal T Result;
        }

        private readonly object gate = new object();
        private readonly Func<T>[] providers;
        private readonly Action[] close;
        private readonly Func<long> now;
        private readonly Action<string, string> log;
        private readonly long frequency;
        private readonly Thread[] workers = new Thread[2];
        private readonly Request[] jobs = new Request[2];
        private Request winner;
        private bool disposed, active, refresh, autonomous;
        private long generation, poll, queued, deadline, rescueAt;
        private int submitted;
        internal const int RescueMilliseconds = 2000;
        // A planning reserve for the alternate read plus matching and binding.
        // It can only bring a fallback forward. It never grants extra time.
        internal const int RescueReserveMilliseconds = 4000;

        internal ProcessReadCoordinator(Func<T> primary, Func<T> alternate, Action closeFirst,
            Action closeSecond, Func<long> clock, long ticksPerSecond, Action<string, string> write)
        {
            if (primary == null || alternate == null || clock == null || write == null ||
                ticksPerSecond < 1000 || ticksPerSecond > Int64.MaxValue / 30000)
                throw new ArgumentException("Invalid process collector.");
            providers = new[] { primary, alternate };
            close = new[] { closeFirst, closeSecond };
            now = clock;
            frequency = ticksPerSecond;
            log = write;
        }

        private long Millis(long elapsed)
        {
            return elapsed < 0 ? -1 : (long)(elapsed * 1000.0 / frequency);
        }

        private long Ticks(int milliseconds)
        {
            return (frequency / 1000L) * milliseconds +
                ((frequency % 1000L) * milliseconds + 999L) / 1000L;
        }

        private static long Add(long start, long duration)
        {
            return start > Int64.MaxValue - duration ? Int64.MaxValue : start + duration;
        }

        private void Record(string action, Request job, long t)
        {
            string details = "round=" + job.Poll + " query=" + job.Generation +
                " phase=" + (job.Refresh ? "ProcessRefresh" : "Processes") +
                " reader=" + (job.Lane == 0 ? "Cmdlet" : "LocalCim") +
                " queued=" + job.Queued + " began=" + job.Began + " observed=" + t +
                " frequency=" + frequency + " waitMs=" + Millis(t - job.Queued) +
                " readMs=" + (job.Began == 0 ? -1L : Millis((job.Ended == 0 ? t : job.Ended) - job.Began)) +
                " stopAt=" + job.StopAt + " rescueAt=" + job.RescueAt +
                " remainingMs=" + Millis(job.StopAt - t);
            if (job.Error != null) details += " error=" + job.Error.GetType().Name + " hresult=" + job.Error.HResult;
            log("Inventory.Census." + action, details);
        }

        // Transport loss can be retried. A bad table, access denial or any
        // identity failure is terminal and never treated as a slow transport.
        private static bool Transient(Exception error)
        {
            if (error == null) return false;
            Exception root = error.GetBaseException();
            return root is TimeoutException ||
                root.HResult == unchecked((int)0x800705B4) ||
                root.HResult == unchecked((int)0x800706BA) ||
                root.HResult == unchecked((int)0x800706BE);
        }

        // A deadline-aware poll may run its route work before calling WaitForSlice.
        // Let the idle reader wait on the same gate, without a timer callback,
        // a third worker or a second provider call in a healthy round. Every
        // wake re-evaluates the current generation and the live owner state.
        private void WaitForRequest(int lane)
        {
            while (!disposed && jobs[lane] == null)
            {
                int wait = Timeout.Infinite;
                if (autonomous && active && winner == null && submitted == (1 << (1 - lane)))
                {
                    long t = now();
                    if (t >= queued && t < deadline)
                    {
                        TryRescue(t);
                        if (jobs[lane] != null) break;
                        wait = Math.Max(1, (int)Math.Ceiling((rescueAt - t) * 1000.0 / frequency));
                    }
                }
                Monitor.Wait(gate, wait);
            }
        }

        private void Run(int lane)
        {
            try
            {
                while (true)
                {
                    Request work;
                    lock (gate)
                    {
                        WaitForRequest(lane);
                        if (disposed) return;
                        work = jobs[lane];
                        long at = now();
                        if (!active || work.Generation != generation || winner != null ||
                            at < work.Queued || at >= work.StopAt)
                        {
                            jobs[lane] = null;
                            Record("DiscardBeforeStart", work, at);
                            Monitor.PulseAll(gate);
                            continue;
                        }
                        work.Began = at;
                        Record("Start", work, work.Began);
                    }
                    T value = null;
                    Exception failure = null;
                    try
                    {
                        value = providers[lane]();
                        if (value == null) throw new InvalidOperationException("Incomplete process query.");
                    }
                    catch (Exception e) { failure = e; }
                    lock (gate)
                    {
                        work.Ended = now();
                        work.Error = failure;
                        jobs[lane] = null;
                        // A denial observed before consumption vetoes a pending success.
                        // Never let a late result from another generation affect this one.
                        bool transient = Transient(failure);
                        if (disposed || !active || generation != work.Generation || work.Ended >= work.StopAt ||
                            (winner != null && (winner.Error != null || failure == null || transient)))
                            Record("DiscardLate", work, work.Ended);
                        else if (transient && (submitted != 3 || jobs[1-lane] != null))
                        {
                            Record("TransportError", work, work.Ended);
                            // An already running rescue has the same deadline.
                            // A previous round may still occupy the other slot.
                            // Wait for that slot, never consume its prior answer.
                            TryRescue(now());
                        }
                        else
                        {
                            work.Result = value;
                            winner = work;
                            Record(failure == null ? "Complete" : "Error", work, work.Ended);
                        }
                        Monitor.PulseAll(gate);
                    }
                }
            }
            finally
            {
                try { if (close[lane] != null) close[lane](); }
                catch (Exception error) { log("Inventory.Census.CloseError", error.GetType().Name); }
            }
        }

        private void EnsureWorker(int lane)
        {
            if (workers[lane] != null) return;
            var thread = new Thread(() => Run(lane));
            thread.Name = lane == 0 ? "Guard process table" : "Guard independent process table";
            thread.IsBackground = true;
            thread.Start();
            workers[lane] = thread;
        }

        private void Submit(int lane, long t)
        {
            if (jobs[lane] != null || (submitted & (1 << lane)) != 0)
                throw new InvalidOperationException("Duplicate process reader.");
            var work = new Request { Poll = poll, Generation = generation, Refresh = refresh,
                Lane = lane, Queued = t, StopAt = deadline, RescueAt = rescueAt };
            jobs[lane] = work;
            submitted |= 1 << lane;
            Record(submitted == 3 ? "Rescue" : lane == 0 ? "Queued" : "PriorBusy", work, t);
            EnsureWorker(lane);
            Monitor.PulseAll(gate);
        }

        private void TryRescue(long t)
        {
            if (disposed || !active || winner != null || submitted == 3 || t < queued || t >= deadline) return;
            int first = submitted == 1 ? 0 : 1;
            if (jobs[1-first] == null && (t >= rescueAt || jobs[first] == null))
                Submit(1-first, t);
        }

        private long Check(long round)
        {
            if (disposed || !active || round != poll)
                throw new InvalidOperationException("Process poll mismatch.");
            long t = now();
            if (t < queued || t < poll || t >= deadline)
                throw new TimeoutException("Process poll expired.");
            return t;
        }

        internal void Begin(long round, bool second)
        {
            StartPoll(round, second, Int64.MaxValue, false);
        }

        internal void BeginBefore(long round, bool refresh, long stopAtTicks)
        {
            StartPoll(round, refresh, stopAtTicks, true);
        }

        private void StartPoll(long round, bool refresh, long stopAtTicks, bool autonomous)
        {
            lock (gate)
            {
                if (disposed || active || round <= 0 || round < poll ||
                    (round == poll && (!refresh || this.refresh)))
                    throw new InvalidOperationException("Invalid process poll.");
                long t = now();
                long stop = Math.Min(stopAtTicks, Add(round, Ticks(SessionProtection.LocalEvidenceMilliseconds)));
                if (t < round || t >= stop)
                    throw new TimeoutException("Invalid process poll time.");
                if (jobs[0] != null && jobs[1] != null)
                    throw new InvalidOperationException("Both process readers are busy.");
                generation++;
                active = true;
                queued = t;
                poll = round;
                this.refresh = refresh;
                deadline = stop;
                this.autonomous = autonomous;
                rescueAt = Add(t, Ticks(RescueMilliseconds));
                if (autonomous)
                    rescueAt = Math.Max(t, Math.Min(rescueAt, stop - Ticks(RescueReserveMilliseconds)));
                submitted = 0;
                winner = null;
                int first = jobs[0] == null ? 0 : 1;
                Submit(first, t);
                if (autonomous)
                {
                    // Queue both now if earlier work has already used the reserve.
                    TryRescue(Check(round));
                    EnsureWorker(1 - first);
                }
            }
        }

        internal bool WaitForSlice(long round)
        {
            lock (gate)
            {
                long t = Check(round);
                if (winner != null) return true;
                TryRescue(t);
                long next = submitted != 3 && rescueAt > t ? rescueAt : deadline;
                int wait = (int)Math.Max(1L, Math.Min(50L, Millis(next - t)));
                Monitor.Wait(gate, wait);
                TryRescue(Check(round));
                return winner != null;
            }
        }

        internal T Receive(long round)
        {
            lock (gate)
            {
                long t = Check(round);
                var answer = winner;
                if (answer == null || answer.Poll != round || answer.Generation != generation ||
                    answer.Began < queued || answer.Ended < answer.Began || answer.Ended > t)
                    throw new InvalidOperationException("No complete current process observation.");
                active = false;
                winner = null;
                if (answer.Error != null)
                    throw new InvalidOperationException("Windows could not complete the process table.", answer.Error);
                Record("Accepted", answer, t);
                return answer.Result;
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                disposed = true;
                active = false;
                winner = null;
                foreach (Request job in jobs) if (job != null) Record("Abandon", job, now());
                // Never wait for Windows on the watchdog or shutdown thread.
                Monitor.PulseAll(gate);
            }
        }
    }

    public sealed class ProcessCensus : IDisposable
    {
        private static readonly string[] Columns = {
            "ProcessId", "ParentProcessId", "Name", "SessionId", "CreationDate", "ExecutablePath" };
        private readonly ProcessReadCoordinator<ProcessCensusRow[]> coordinator;
        private readonly int owner;
        private Runspace primary;

        public ProcessCensus()
        {
            using (var process = Process.GetCurrentProcess()) owner = process.Id;
            coordinator = new ProcessReadCoordinator<ProcessCensusRow[]>(ViaCmdlet, ViaLocalCim,
                () => { if (primary != null) primary.Dispose(); }, null,
                Stopwatch.GetTimestamp, Stopwatch.Frequency, GuardRunLog.Write);
        }

        internal static ProcessCensusRow[] Validate(List<ProcessCensusRow> rows, int owner)
        {
            var seen = new HashSet<int>();
            foreach (var row in rows)
                if (row == null || !seen.Add(row.ProcessId))
                    throw new InvalidOperationException("Duplicate or absent process identity.");
            if (owner <= 0 || !seen.Contains(owner))
                throw new InvalidOperationException("Incomplete process snapshot.");
            return rows.ToArray();
        }

        private ProcessCensusRow[] ViaCmdlet()
        {
            if (primary == null)
            {
                var opened = RunspaceFactory.CreateRunspace(GuardEngine.CreateSessionState("CimCmdlets"));
                try
                {
                    opened.ThreadOptions = PSThreadOptions.ReuseThread;
                    opened.Open();
                    primary = opened;
                }
                catch { opened.Dispose(); throw; }
            }
            using (var command = PowerShell.Create())
            {
                command.Runspace = primary;
                command.AddCommand("Get-CimInstance").AddParameter("ClassName", "Win32_Process")
                    .AddParameter("Property", Columns).AddParameter("OperationTimeoutSec", 30U)
                    .AddParameter("ErrorAction", ActionPreference.Stop);
                var data = new List<ProcessCensusRow>();
                using (var output = new PSDataCollection<PSObject>())
                {
                    try
                    {
                        try { command.Invoke<PSObject, PSObject>(null, output, null); }
                        finally { output.Complete(); }
                        if (command.HadErrors || command.Streams.Error.Count != 0 ||
                            command.InvocationStateInfo.State != PSInvocationState.Completed)
                            throw new InvalidOperationException("Incomplete process command.");
                        foreach (var row in output)
                            data.Add(new ProcessCensusRow(row == null ? null : row.BaseObject as CimInstance));
                    }
                    finally
                    {
                        foreach (var row in output)
                        {
                            var obj = row == null ? null : row.BaseObject as CimInstance;
                            if (obj != null) obj.Dispose();
                        }
                    }
                }
                return Validate(data, owner);
            }
        }

        private ProcessCensusRow[] ViaLocalCim()
        {
            // No name, owner, job, PID, path or session filter. Both lanes ask
            // Windows for precisely the same columns, including opaque services.
            using (var client = CimSession.Create(null))
            using (var options = new CimOperationOptions())
            {
                options.Timeout = TimeSpan.FromSeconds(30);
                var data = new List<ProcessCensusRow>();
                string query = "SELECT " + String.Join(",", Columns) + " FROM Win32_Process";
                foreach (var row in client.QueryInstances(@"root\cimv2", "WQL", query, options))
                    using (row) data.Add(new ProcessCensusRow(row));
                return Validate(data, owner);
            }
        }

        public void Begin(long round, bool refresh) { coordinator.Begin(round, refresh); }
        public void BeginBefore(long round, bool refresh, long stopAtTicks)
        {
            coordinator.BeginBefore(round, refresh, stopAtTicks);
        }
        public bool WaitForSlice(long round) { return coordinator.WaitForSlice(round); }
        public ProcessCensusRow[] Receive(long round)
        {
            var rows = coordinator.Receive(round);
            GuardRunLog.Write("Inventory.Census.Rows", "round=" + round + " rows=" + rows.Length);
            return rows;
        }
        public void Dispose() { coordinator.Dispose(); }
    }
}
