using System;
using System.Collections;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;

namespace ClaudeGuardNative
{
    // One owner with at most two readers. Each PowerShell instance,
    // module state and all mutable application objects belong to this thread only.
    public sealed class SessionFirewall : IDisposable
    {
        private readonly SessionProtection owner;
        private readonly object lifecycle = new object();
        private Thread thread, peer;
        private string activeSeed, activeContract;
        private static int peerReaders;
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
                    activeSeed = seed;
                    activeContract = contract;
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

        // Copy immutable strings and booleans only. CIM identities, script
        // wrappers, clocks and mutable reader state never cross runspaces.
        private static Hashtable CopyColumns(object input, bool booleanValues)
        {
            Hashtable source = Scalar(input) as Hashtable;
            if (source == null || source.Count == 0) throw new InvalidOperationException("Missing firewall map.");
            Hashtable copy = new Hashtable(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry row in source)
            {
                string key = Scalar(row.Key) as string;
                object value = Scalar(row.Value);
                if (String.IsNullOrWhiteSpace(key) || (booleanValues ? !(value is bool) : String.IsNullOrWhiteSpace(value as string)))
                    throw new InvalidOperationException("Invalid firewall map column.");
                copy.Add(key, value);
            }
            return copy;
        }

        private static object Scalar(object input)
        {
            PSObject wrapped = input as PSObject;
            return wrapped == null ? input : wrapped.BaseObject;
        }

        private static Hashtable CopyMap(string contract, Hashtable verified)
        {
            if (verified == null || String.IsNullOrEmpty(contract) ||
                !String.Equals(Scalar(verified["Contract"]) as string, contract, StringComparison.Ordinal))
                throw new InvalidOperationException("Unverified firewall map.");
            Hashtable keys = CopyColumns(verified["KeysById"], false);
            Hashtable required = CopyColumns(verified["Required"], true);
            if (keys.Count < 32) throw new InvalidOperationException("No segmented rule map.");
            // Enforced legacy rows may be a strict superset. Preserve all
            // rows and require coverage in the same direction as the full pass.
            Hashtable covered = new Hashtable(StringComparer.OrdinalIgnoreCase);
            foreach (string key in keys.Values) covered[key] = true;
            foreach (string key in required.Keys)
                if (!covered.ContainsKey(key)) throw new InvalidOperationException("Missing firewall scope.");
            return new Hashtable(StringComparer.OrdinalIgnoreCase) {
                { "Contract", contract }, { "KeysById", keys }, { "Required", required },
                { "ReadAt", 0L }, { "Identities", null }, { "PeerIdentityStart", 0L }
            };
        }

        // Only the first complete, verified direct read may enable this pair.
        // The peer receives no proof timestamp or permission to renew group 1.
        public bool TryStartPeer(string seed, string contract, Hashtable verified)
        {
            lock (lifecycle)
            {
                if (IsStopping() || thread == null || peer != null || seed != activeSeed || contract != activeContract)
                    throw new InvalidOperationException("Invalid firewall peer lifetime.");
                Hashtable map = CopyMap(contract, verified);
                if (Interlocked.Increment(ref peerReaders) > MaximumReaders)
                {
                    Interlocked.Decrement(ref peerReaders);
                    // Capacity alone is not a policy failure. The original serial
                    // verifier remains mandatory until a peer can be admitted.
                    return false;
                }
                try
                {
                    owner.EnableFirewallLanes();
                    long queued = Stopwatch.GetTimestamp();
                    peer = new Thread(new ThreadStart(delegate { Run(seed, contract, true, null, queued, map); }))
                        { IsBackground = true, Name = "Guard firewall scope verification" };
                    peer.Start();
                    return true;
                }
                catch
                {
                    peer = null;
                    Interlocked.Decrement(ref peerReaders);
                    throw;
                }
            }
        }

        private void Run(string seed, string contract, bool segmented,
            PreparedFirewallReader.PendingCoverage first, long queued, Hashtable peerMap = null)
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
                                    .AddParameter("FirewallMonitor", this)
                                    .AddParameter("FirewallLaneMap", peerMap)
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
            finally
            {
                if (peerMap == null) Interlocked.Decrement(ref readers);
                else Interlocked.Decrement(ref peerReaders);
            }
        }

        public void Dispose()
        {
            Thread retiring, retiringPeer;
            lock (lifecycle)
            {
                stopping = true;
                retiring = thread;
                retiringPeer = peer;
            }
            // A blocked Windows provider must not delay job cutoff, or own the next
            // session's clocks. The reader remains responsible for its own resources.
            Stopwatch budget = Stopwatch.StartNew();
            foreach (Thread worker in new[] { retiring, retiringPeer })
            {
                int left = 150 - (int)budget.ElapsedMilliseconds;
                if (left > 0 && worker != null && worker != Thread.CurrentThread && worker.IsAlive) worker.Join(left);
            }
        }
    }
}
