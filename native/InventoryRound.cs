using System;
using System.Collections;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;
using System.Threading.Tasks;

namespace ClaudeGuardNative
{
    // One producer, one consumer, one local poll. A scan never advances a
    // watchdog clock. The owner must still bind its result to live coverage,
    // the current process roster and the final policy before confirming.
    public sealed class InventoryRound : IDisposable
    {
        private Runspace session;
        private Task<PSObject> pending;
        private long start;
        private bool disposed;

        public void Begin(long round, Hashtable signatures)
        {
            if (disposed || pending != null || round <= 0 || round > Stopwatch.GetTimestamp())
                throw new InvalidOperationException("Invalid inventory start.");
            start = round;
            // Cache entries are replaced, never mutated. The reader owns its
            // dictionary and repeats the file revision check on every lookup.
            var cache = session != null ? null :
                (signatures == null ? new Hashtable() : (Hashtable)signatures.Clone());
            pending = Task.Factory.StartNew(() => Read(round, cache), CancellationToken.None,
                TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);
            GuardRunLog.Write("Inventory.Queued", "start=" + round);
        }

        private PSObject Read(long round, Hashtable cache)
        {
            long began = Stopwatch.GetTimestamp();
            try
            {
                if (session == null)
                {
                    session = RunspaceFactory.CreateRunspace(GuardEngine.CreateSessionState("Appx", "CimCmdlets"));
                    session.Open();
                    using (var init = PowerShell.Create())
                    {
                        init.Runspace = session;
                        init.AddScript(GuardEngine.ReadResource("NetworkCore.ps1"), false);
                        GuardEngine.Invoke(init);
                    }
                    // Keep updates made by the worker on subsequent polls.
                    session.SessionStateProxy.SetVariable("GuardSignatureCache", cache);
                }
                session.SessionStateProxy.SetVariable("RecordGuardRun", GuardRunLog.Recording);
                using (var command = PowerShell.Create())
                {
                    command.Runspace = session;
                    command.AddCommand("Get-GuardConcurrentInventory");
                    var values = GuardEngine.Invoke(command);
                    if (values.Count != 1 || values[0] == null || values[0].Properties["Inventory"] == null ||
                        values[0].Properties["Files"] == null)
                        throw new InvalidOperationException("Incomplete installation inventory.");
                    return values[0];
                }
            }
            finally
            {
                GuardRunLog.Write("Inventory.Reader", "start=" + round + " began=" + began +
                    " ended=" + Stopwatch.GetTimestamp());
            }
        }

        public bool WaitForSlice(long round)
        {
            if (disposed || pending == null || round != start)
                throw new InvalidOperationException("Unmatched inventory wait.");
            // Report the original discovery exception on the owner, independent
            // of whether the task completed just before or during this slice.
            if (pending.IsCompleted) return true;
            try { return pending.Wait(75); }
            catch (AggregateException)
            {
                if (!pending.IsFaulted && !pending.IsCanceled) throw;
                return true;
            }
        }

        public PSObject Receive(long round)
        {
            Task<PSObject> work = pending;
            if (disposed || work == null || round != start)
                throw new InvalidOperationException("Unmatched inventory round.");
            long before = Stopwatch.GetTimestamp();
            if (!work.IsCompleted)
                throw new InvalidOperationException("The inventory is still in progress.");
            if (work.IsFaulted || work.IsCanceled)
            {
                pending = null;
                GuardRunLog.Write("Inventory.Fault", "start=" + round + " ageMs=" +
                    (before - round) * 1000L / Stopwatch.Frequency);
                return work.GetAwaiter().GetResult();
            }
            long end = Stopwatch.GetTimestamp();
            if (end < round || (end - round) * 1000L >=
                (long)SessionProtection.LocalEvidenceMilliseconds * Stopwatch.Frequency)
                throw new TimeoutException("Installation inventory is stale.");
            pending = null;
            GuardRunLog.Write("Inventory.Join", "start=" + round + " ageMs=" +
                (before - round) * 1000L / Stopwatch.Frequency);
            return work.GetAwaiter().GetResult();
        }

        private void Close()
        {
            try { if (session != null) session.Dispose(); }
            catch (Exception error) { GuardRunLog.Error("Inventory.Dispose", error); }
        }

        // A slow read must never delay job termination. The isolated reader is
        // read-only and has no reference to the protected job or monitor.
        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            var work = pending;
            pending = null;
            if (work == null) { Close(); return; }
            work.ContinueWith(t =>
            {
                if (t.IsFaulted) GuardRunLog.Error("Inventory.Read", t.Exception.GetBaseException());
                Close();
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
    }
}
