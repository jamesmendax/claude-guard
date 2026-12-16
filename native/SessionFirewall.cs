using System;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;

namespace ClaudeGuardNative
{
    // One independently scheduled reader per live owner. The PowerShell instance,
    // module state and all mutable application objects belong to this thread only.
    public sealed class SessionFirewall : IDisposable
    {
        private readonly SessionProtection owner;
        private readonly object lifecycle = new object();
        private Thread thread;
        private volatile bool stopping;
        private static int readers;
        private const int MaximumReaders = 8;

        internal SessionFirewall(SessionProtection owner)
        {
            if (owner == null) throw new ArgumentNullException("owner");
            this.owner = owner;
        }

        private bool IsStopping() { return stopping || owner.FirewallStopping; }

        // A seed is data, never script text. The prefetch is a typed, single-use
        // transport operation, not a PowerShell object shared between runspaces.
        public void Start(string seed, string contract, bool segmented,
            PreparedFirewallReader.PendingCoverage first, long queued)
        {
            if (String.IsNullOrEmpty(seed) || String.IsNullOrEmpty(contract) ||
                queued <= 0 || queued > Stopwatch.GetTimestamp())
                throw new InvalidOperationException("The verified firewall scope is missing.");
            lock (lifecycle)
            {
                if (IsStopping() || thread != null) throw new InvalidOperationException("Invalid firewall worker lifetime.");
                if (Interlocked.Increment(ref readers) > MaximumReaders)
                {
                    Interlocked.Decrement(ref readers);
                    throw new InvalidOperationException("No independent firewall reader slot is available.");
                }
                try
                {
                    owner.EnterFirewall("Start");
                    thread = new Thread(new ThreadStart(delegate { Run(seed, contract, segmented, first, queued); }))
                        { IsBackground = true, Name = "Guard firewall verification" };
                    thread.Start();
                }
                catch
                {
                    thread = null;
                    Interlocked.Decrement(ref readers);
                    throw;
                }
            }
        }

        private void Run(string seed, string contract, bool segmented,
            PreparedFirewallReader.PendingCoverage first, long queued)
        {
            try
            {
                if (IsStopping()) return;
                using (Runspace session = RunspaceFactory.CreateRunspace(
                    GuardEngine.CreateSessionState("CimCmdlets", "NetAdapter", "NetTCPIP", "NetSecurity")))
                {
                    try
                    {
                        session.Open();
                        if (IsStopping()) return;
                        session.SessionStateProxy.SetVariable("GuardPreparedFirewall", true);
                        using (PowerShell shell = PowerShell.Create())
                        {
                            shell.Runspace = session;
                            try
                            {
                                shell.AddScript(GuardEngine.ReadResource("NetworkCore.ps1"), false);
                                GuardEngine.Invoke(shell);
                                shell.Commands.Clear();
                                if (IsStopping()) return;
                                shell.AddScript(GuardEngine.ReadResource("NativeGuard.ps1"), false)
                                    .AddParameter("Mode", "WatchFirewall")
                                    .AddParameter("Protection", owner)
                                    .AddParameter("FirewallSeed", seed)
                                    .AddParameter("FirewallContract", contract)
                                    .AddParameter("FirewallSegmented", segmented)
                                    .AddParameter("FirewallFirst", first)
                                    .AddParameter("FirewallQueued", queued)
                                    .AddParameter("StudioStopRequested", new Func<bool>(IsStopping));
                                GuardEngine.Invoke(shell);
                            }
                            finally
                            {
                                // Unexpected return or a broken pipeline is a failure, never a fresh sample.
                                if (!IsStopping()) owner.RejectFirewall(false);
                            }
                        }
                    }
                    catch { if (!IsStopping()) owner.RejectFirewall(false); }
                }
            }
            catch { if (!IsStopping()) owner.RejectFirewall(false); }
            finally { Interlocked.Decrement(ref readers); }
        }

        public void Dispose()
        {
            Thread retiring;
            lock (lifecycle)
            {
                stopping = true;
                retiring = thread;
            }
            // A blocked Windows provider must not delay job cutoff, or own the next
            // session's clocks. The reader remains responsible for its own resources.
            if (retiring != null && retiring != Thread.CurrentThread && retiring.IsAlive) retiring.Join(150);
        }
    }
}
