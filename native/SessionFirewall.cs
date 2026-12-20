using System;
using System.Collections;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;

namespace ClaudeGuardNative
{
    // A private monitor invocation has no progress UI. Keep cumulative counts
    // for diagnostics while releasing provider records in small batches.
    internal sealed class FirewallProgressBuffer : IDisposable
    {
        private const int BatchSize = 32;
        private readonly PSDataCollection<ProgressRecord> progress;
        private readonly int previousInterval;
        private long drained;
        private int disposed, finalBuffered;

        public FirewallProgressBuffer(PowerShell shell)
        {
            if (shell == null) throw new ArgumentNullException("shell");
            progress = shell.Streams.Progress;
            previousInterval = progress.DataAddedCount;
            // Setup ran on this same shell. Count only the following invocation.
            if (progress.Count != 0) progress.ReadAll();
            progress.DataAddedCount = BatchSize;
            progress.DataAdded += OnDataAdded;
        }

        public long DrainedCount { get { return Interlocked.Read(ref drained); } }
        public int BufferedCount { get { return Volatile.Read(ref disposed) == 2 ? finalBuffered : progress.Count; } }

        private void Drain()
        {
            Interlocked.Add(ref drained, progress.ReadAll().Count);
        }

        private void OnDataAdded(object sender, DataAddedEventArgs args)
        {
            Drain();
        }

        public void Dispose()
        {
            // The owner disposes after the synchronous invocation has returned.
            if (Interlocked.CompareExchange(ref disposed, 1, 0) != 0) return;
            progress.DataAdded -= OnDataAdded;
            Drain();
            finalBuffered = progress.Count;
            progress.DataAddedCount = previousInterval;
            Volatile.Write(ref disposed, 2);
        }
    }

    // One owner with at most two readers. Each PowerShell instance,
    // module state and all mutable application objects belong to this thread only.
    public sealed class SessionFirewall : IDisposable
    {
        private readonly SessionProtection owner;
        private readonly object lifecycle = new object();
        private Thread thread, peer;
        private string activeSeed, activeContract;
        private bool peerReady;
        private Hashtable assignedMap;
        private long peerQueued;
        private static int peerReaders;
        private volatile bool stopping;
        private static int readers;
        private const int MaximumReaders = 8;
        private readonly object sampleGate = new object();
        private readonly Thread resourceSampler;
        private bool samplingFinished;
        private long cutoffTicks;
        private volatile FirewallProgressBuffer primaryProgress, peerProgress;

        internal SessionFirewall(SessionProtection owner)
        {
            if (owner == null) throw new ArgumentNullException("owner");
            this.owner = owner;
            if (GuardRunLog.Recording)
            {
                try
                {
                    var sampler = new Thread(SampleResources) {
                        IsBackground = true, Name = "Guard resource samples", Priority = ThreadPriority.BelowNormal
                    };
                    sampler.Start();
                    resourceSampler = sampler;
                    Volatile.Write(ref owner.ResourceCutoff, RequestCutoffSample);
                }
                catch (Exception) { GuardRunLog.Write("ResourceSamplerUnavailable", "Start"); }
            }
        }

        private void RequestCutoffSample(long stamp)
        {
            lock (sampleGate) { cutoffTicks = stamp; Monitor.Pulse(sampleGate); }
        }

        private void SampleResources()
        {
            bool first = true;
            for (;;)
            {
                long trigger;
                bool final;
                lock (sampleGate)
                {
                    if (!first && !samplingFinished && cutoffTicks == 0) Monitor.Wait(sampleGate, 15000);
                    trigger = first ? 0 : cutoffTicks;
                    if (!first) cutoffTicks = 0;
                    final = samplingFinished;
                }
                try
                {
                    FirewallProgressBuffer a = primaryProgress, b = peerProgress;
                    GuardRunLog.RecordResources(owner.LogSession,
                        trigger != 0 ? "Cutoff" : first ? "Start" : final ? "Close" : "Periodic", trigger,
                        a == null ? -1 : a.DrainedCount, a == null ? -1 : a.BufferedCount,
                        b == null ? -1 : b.DrainedCount, b == null ? -1 : b.BufferedCount);
                }
                catch (Exception) { GuardRunLog.Write("ResourceSamplerUnavailable", "Sample"); }
                if (final && !first && trigger == 0) return;
                first = false;
            }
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

        private void PeerStage(string stage)
        {
            if (!GuardRunLog.Recording) return;
            long stamp = Stopwatch.GetTimestamp();
            GuardRunLog.Write("FirewallPeer", "session=" + owner.LogSession + " stage=" + stage +
                " ticks=" + stamp + " elapsedMs=" + (stamp - peerQueued) * 1000L / Stopwatch.Frequency);
        }

        // Optional preparation has no policy, rule receipt, or authority to
        // change a deadline. The serial reader continues checking both groups.
        public void PreparePeer()
        {
            lock (lifecycle)
            {
                if (IsStopping() || thread == null || peer != null || owner.FirewallLanesActive) return;
                if (Interlocked.Increment(ref peerReaders) > MaximumReaders)
                {
                    Interlocked.Decrement(ref peerReaders);
                    return;
                }
                try
                {
                    peerQueued = Stopwatch.GetTimestamp();
                    peer = new Thread(new ThreadStart(delegate { Run(activeSeed, activeContract, true, null, peerQueued, true); }))
                        { IsBackground = true, Name = "Guard firewall scope verification" };
                    PeerStage("Queued");
                    peer.Start();
                }
                catch
                {
                    peer = null;
                    Interlocked.Decrement(ref peerReaders);
                    PeerStage("StartFailed");
                }
            }
        }

        // Called from the second script after opening its runspace, loading
        // modules and checking its private seed. Only this thread ever waits.
        public Hashtable AwaitPeerMap(string seed, string contract)
        {
            lock (lifecycle)
            {
                if (IsStopping()) return null;
                if (peer == null || peerReady || assignedMap != null || seed != activeSeed || contract != activeContract)
                    throw new InvalidOperationException("Invalid standby verifier.");
                PeerStage("Ready");
                peerReady = true;
                try
                {
                    while (assignedMap == null && !IsStopping()) Monitor.Wait(lifecycle, 200);
                    if (IsStopping()) return null;
                    return assignedMap;
                }
                finally { peerReady = false; }
            }
        }

        // A fresh full proof is still required even if preparation was fast.
        // Copy the current map only at the point of transfer. A cold or failed
        // runspace never takes the second group away from the serial reader.
        public bool TryStartPeer(string seed, string contract, Hashtable verified)
        {
            lock (lifecycle)
            {
                if (IsStopping() || thread == null || assignedMap != null || seed != activeSeed || contract != activeContract)
                    throw new InvalidOperationException("Invalid firewall peer lifetime.");
                if (peer == null) PreparePeer();
                if (peer == null) return false;
                if (!peerReady || !owner.CanStartFirewallPeer())
                {
                    PeerStage("SerialContinues");
                    return false;
                }
                Hashtable map = CopyMap(contract, verified);
                if (!owner.CanStartFirewallPeer()) return false;
                owner.EnableFirewallLanes();
                assignedMap = map;
                Monitor.PulseAll(lifecycle);
            }
            PeerStage("Assigned");
            return true;
        }

        private void UnexpectedEnd(bool standby)
        {
            if (IsStopping()) return;
            if (standby && !owner.FirewallLanesActive) { PeerStage("PreparationFailed"); return; }
            owner.RejectFirewall(false);
        }

        private void Run(string seed, string contract, bool segmented,
            PreparedFirewallReader.PendingCoverage first, long queued, bool standby = false)
        {
            try
            {
                if (IsStopping()) return;
                if (standby) PeerStage("ThreadStarted");
                using (Runspace session = RunspaceFactory.CreateRunspace(
                    GuardEngine.CreateSessionState("CimCmdlets", "NetAdapter", "NetTCPIP", "NetSecurity")))
                {
                    try
                    {
                        if (standby) PeerStage("ModuleOpen");
                        session.Open();
                        if (standby) PeerStage("ModuleReady");
                        if (IsStopping()) return;
                        session.SessionStateProxy.SetVariable("GuardPreparedFirewall", true);
                        using (PowerShell shell = PowerShell.Create())
                        {
                            shell.Runspace = session;
                            try
                            {
                                if (standby) PeerStage("LoadCore");
                                shell.AddScript(GuardEngine.ReadResource("NetworkCore.ps1"), false);
                                GuardEngine.Invoke(shell);
                                if (standby) PeerStage("CoreReady");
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
                                    .AddParameter("FirewallStandby", standby)
                                    .AddParameter("StudioStopRequested", new Func<bool>(IsStopping));
                                using (var progress = new FirewallProgressBuffer(shell))
                                {
                                    if (!standby) primaryProgress = progress;
                                    else { peerProgress = progress; PeerStage("LoadMonitor"); }
                                    GuardEngine.Invoke(shell);
                                }
                            }
                            finally
                            {
                                // Unexpected return or a broken pipeline is a failure, never a fresh sample.
                                UnexpectedEnd(standby);
                            }
                        }
                    }
                    catch { UnexpectedEnd(standby); }
                }
            }
            catch { UnexpectedEnd(standby); }
            finally
            {
                if (!standby) Interlocked.Decrement(ref readers);
                else Interlocked.Decrement(ref peerReaders);
                FirewallProgressBuffer progress = !standby ? primaryProgress : peerProgress;
                if (progress != null)
                    GuardRunLog.ProgressClosed(owner.LogSession, !standby ? 1 : 2, progress);
            }
        }

        public void Dispose()
        {
            Thread retiring, retiringPeer;
            lock (lifecycle)
            {
                stopping = true;
                Monitor.PulseAll(lifecycle);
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
            if (resourceSampler == null) return;
            Volatile.Write(ref owner.ResourceCutoff, null);
            lock (sampleGate) { samplingFinished = true; Monitor.Pulse(sampleGate); }
            // This is the owner's teardown, never the deadline worker. Give the
            // final snapshot a bounded chance to reach the process log before Finish.
            if (owner.FirewallStopping && resourceSampler != Thread.CurrentThread && !resourceSampler.Join(250))
                GuardRunLog.Write("ResourceSamplerIncomplete", "CloseTimeout");
        }
    }
}
