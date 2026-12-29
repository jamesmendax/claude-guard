using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using Microsoft.Management.Infrastructure;

namespace ClaudeGuardNative
{
    // A live reader owns its checked rule identities. Start its two
    // per-rule columns while the owner checks the scoped classes.
    // This worker has no way to confirm a proof, write policy or start a job.
    public sealed class FilterPipeline : IDisposable
    {
        private readonly object sync = new object();
        private readonly SessionProtection owner;
        private readonly bool network;
        private readonly AssociationBudget.Metrics metrics = new AssociationBudget.Metrics();
        private readonly long began = Stopwatch.GetTimestamp();
        private CimInstance[][] result;
        private Exception error;
        private bool done;
        private volatile bool closed;
        private int next;
        private readonly Func<CimInstance[], Func<bool>, CimInstance[][]> read;

        private static void Release(CimInstance[] rows)
        {
            if (rows == null) return;
            foreach (var row in rows)
            {
                if (row == null) continue;
                try { row.Dispose(); } catch (Exception) { }
            }
        }

        private static void Drop(CimInstance[][] columns)
        {
            if (columns != null) foreach (var column in columns) Release(column);
        }

        private bool Cancelled()
        {
            return closed || owner.FirewallStopping;
        }

        private FilterPipeline(CimInstance[] rules, SessionProtection monitor,
            Func<CimInstance[], Func<bool>, CimInstance[][]> query)
            : this(rules, monitor, query, false) { }

        private FilterPipeline(CimInstance[] rules, SessionProtection monitor,
            Func<CimInstance[], Func<bool>, CimInstance[][]> query, bool second)
        {
            network = second;
            if (monitor == null || rules == null || rules.Length == 0)
                throw new ArgumentException("Missing live firewall work.");
            owner = monitor;
            read = query;
            if (Cancelled()) throw new OperationCanceledException();
            // The owner can unwind on a rule rejection at any instant.
            // Never share disposable CIM objects across the two threads.
            var copy = new CimInstance[rules.Length];
            try
            {
                for (int i = 0; i < copy.Length; ++i)
                {
                    if (Cancelled()) throw new OperationCanceledException();
                    copy[i] = new CimInstance(rules[i]);
                }
                var worker = new Thread(new ParameterizedThreadStart(Collect)) {
                    Name = network ? "Guard network associations" : "Guard primary associations", IsBackground = true
                };
                worker.Start(copy);
            }
            catch
            {
                Release(copy);
                throw;
            }
        }

        public static FilterPipeline Begin(CimInstance[] rules, SessionProtection monitor)
        {
            return new FilterPipeline(rules, monitor, null, false);
        }

        public static FilterPipeline BeginNetwork(CimInstance[] rules, SessionProtection monitor)
        {
            return new FilterPipeline(rules, monitor, null, true);
        }

        private void Collect(object input)
        {
            var rules = (CimInstance[])input;
            CimInstance[][] batch = null;
            Exception failure = null;
            try
            {
                if (Cancelled()) throw new OperationCanceledException();
                batch = read == null ? FirewallAssociations.ReadScheduledPair(rules, Cancelled, owner, network, metrics) :
                    read(rules, Cancelled);
                if (batch == null || batch.Length != 2 || batch[0] == null || batch[1] == null ||
                    batch[0].Length != rules.Length || batch[1].Length != rules.Length)
                    throw new InvalidDataException("Incomplete paired association result.");
            }
            catch (Exception ex) { failure = ex; }
            finally
            {
                Release(rules);
                lock (sync)
                {
                    if (!closed && failure == null)
                    {
                        result = batch;
                        batch = null;
                    }
                    error = failure;
                    done = true;
                    Monitor.PulseAll(sync);
                }
                Drop(batch);
                if (GuardRunLog.Recording)
                    GuardRunLog.Write("Filter.Paired", "group=" + (network ? "2" : "1") + " count=" + rules.Length +
                        " elapsedMs=" + ElapsedMs + " completed=" + (failure == null) + " session=" + owner.LogSession +
                        metrics.Describe(owner.FirewallAssociationBudget.Limit));
            }
        }

        public long ElapsedMs
        {
            get { return (Stopwatch.GetTimestamp() - began) * 1000L / Stopwatch.Frequency; }
        }

        // Only the owner invokes the shell stop callback. Transfer each
        // column once. All existing per-row and final scope checks still run.
        public CimInstance[] Take(string kind, Func<bool> stop)
        {
            int index = kind == (network ? "Interface" : "Port") ? 0 :
                kind == (network ? "Address" : "InterfaceType") ? 1 : -1;
            if (index < 0) throw new ArgumentOutOfRangeException("kind");
            for (;;)
            {
                if (Cancelled() || (stop != null && stop())) throw new OperationCanceledException();
                owner.EnsureHealthy();
                lock (sync)
                {
                    if (closed || next != index) throw new InvalidOperationException("Invalid column handoff.");
                    if (!done) { Monitor.Wait(sync, 25); continue; }
                    if (error != null) throw new InvalidDataException("Incomplete effective filter check.", error);
                    var column = result[index];
                    result[index] = null;
                    ++next;
                    if (next == 2)
                    {
                        Interlocked.Increment(ref owner.pairedTransfers);
                        if (network) Interlocked.Increment(ref owner.secondTransfers);
                        else Interlocked.Increment(ref owner.firstTransfers);
                    }
                    return column;
                }
            }
        }

        public void Dispose()
        {
            CimInstance[][] leftover;
            lock (sync)
            {
                if (closed) return;
                closed = true;
                leftover = result;
                result = null;
                Monitor.PulseAll(sync);
            }
            var gate = owner.FirewallAssociationBudget.Gate;
            lock (gate) Monitor.PulseAll(gate);
            Drop(leftover);
        }
    }
}
