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
        private volatile bool standbyLoading;
        private bool StopPeerPreparation() { return stopping || (!standbyLoading && owner.FirewallStopping); }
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
                long trigger, due = 0;
                bool final;
                lock (sampleGate)
                {
                    if (!first && !samplingFinished && cutoffTicks == 0)
                    {
                        due = Stopwatch.GetTimestamp() + 15L * Stopwatch.Frequency;
                        Monitor.Wait(sampleGate, 15000);
                    }
                    trigger = first ? 0 : cutoffTicks;
                    if (!first) cutoffTicks = 0;
                    final = samplingFinished;
                    if (final || trigger != 0) due = trigger;
                }
                try
                {
                    FirewallProgressBuffer a = primaryProgress, b = peerProgress;
                    GuardRunLog.RecordResources(owner.LogSession,
                        trigger != 0 ? "Cutoff" : first ? "Start" : final ? "Close" : "Periodic", trigger,
                        due, a, b);
                    GuardRunLog.Write("Filter.Activity", "session=" + owner.LogSession + " trigger=" + trigger +
                        " frequency=" + Stopwatch.Frequency + owner.FirewallAssociationBudget.Activity());
                }
                catch (Exception) { GuardRunLog.Write("ResourceSamplerUnavailable", "Sample"); }
                if (final && !first && trigger == 0) return;
                first = false;
            }
        }

        private bool IsStopping() { return stopping || owner.FirewallStopping; }

        // The primary loads the actual scripts before admission starts. Its
        // private runspace waits here without any scope, job or proof clock.
        public sealed class PrimaryRequest
        {
            public string Seed { get; internal set; }
            public string Contract { get; internal set; }
            public bool Segmented { get; internal set; }
            public PreparedFirewallReader.PendingCoverage First { get; internal set; }
            public long Queued { get; internal set; }
        }

        private long primaryQueued;
        private bool primaryReady, primaryReleased, primaryFailed;
        private PrimaryRequest primaryRequest;

        private void PrimaryStage(string stage)
        {
            if (!GuardRunLog.Recording) return;
            long stamp = Stopwatch.GetTimestamp();
            GuardRunLog.Write("FirewallPrimary", "session=" + owner.LogSession + " stage=" + stage +
                " ticks=" + stamp + " elapsedMs=" + (stamp - primaryQueued) * 1000L / Stopwatch.Frequency);
        }

        public void PreparePrimary()
        {
            lock (lifecycle)
            {
                if (stopping || thread != null || primaryFailed)
                    throw new InvalidOperationException("Invalid firewall preparation.");
                if (Interlocked.Increment(ref readers) > MaximumReaders)
                {
                    Interlocked.Decrement(ref readers);
                    throw new InvalidOperationException("No independent firewall reader slot is available.");
                }
                try
                {
                    primaryQueued = Stopwatch.GetTimestamp();
                    thread = new Thread(new ThreadStart(delegate { Run(null, null, false, null, 0L); }))
                        { IsBackground = true, Name = "Guard firewall verification" };
                    PrimaryStage("Queued");
                    thread.Start();
                }
                catch
                {
                    thread = null;
                    primaryFailed = true;
                    Interlocked.Decrement(ref readers);
                    throw;
                }
            }
        }

        // A failed preparation cannot release a client. Check cancellation
        // outside the lock. No transport request is aging during this wait.
        public void RequirePrimaryReady(Func<bool> cancelled)
        {
            for (;;)
            {
                if (cancelled != null && cancelled()) throw new OperationCanceledException();
                lock (lifecycle)
                {
                    if (stopping || thread == null || primaryFailed || primaryReleased)
                        throw new InvalidOperationException("The firewall reader did not prepare.");
                    if (primaryReady) return;
                    if (Stopwatch.GetTimestamp() - primaryQueued >= 30L * Stopwatch.Frequency)
                        throw new TimeoutException("The firewall reader did not finish loading.");
                    Monitor.Wait(lifecycle, 100);
                }
            }
        }

        // Called only by the loaded primary script. The owner may dispose
        // before launch. FirewallStopping is deliberately true before MarkLive.
        public PrimaryRequest AwaitPrimary()
        {
            PrimaryRequest request;
            lock (lifecycle)
            {
                if (stopping) return null;
                if (thread == null || primaryReady || primaryReleased || primaryFailed)
                    throw new InvalidOperationException("Invalid firewall reader rendezvous.");
                PrimaryStage("Ready");
                primaryReady = true;
                Monitor.PulseAll(lifecycle);
                while (!stopping && !primaryReleased) Monitor.Wait(lifecycle);
                primaryReady = false;
                request = primaryRequest;
                primaryRequest = null;
            }
            if (IsStopping()) return null;
            PrimaryStage("Released");
            return request;
        }

        public void Start(string seed, string contract, bool segmented,
            PreparedFirewallReader.PendingCoverage first, long queued)
        {
            if (String.IsNullOrEmpty(seed) || String.IsNullOrEmpty(contract) ||
                queued <= 0 || queued > Stopwatch.GetTimestamp())
                throw new InvalidOperationException("The verified firewall scope is missing.");
            lock (lifecycle)
            {
                if (IsStopping() || !primaryReady || primaryFailed || primaryReleased)
                    throw new InvalidOperationException("The firewall reader is not available.");
                if (standbyLoading && (!segmented || seed != activeSeed || contract != activeContract))
                    throw new InvalidOperationException("The startup firewall scope changed.");
                bool warm = segmented && owner.WarmStartupPeer();
                activeSeed = seed;
                activeContract = contract;
                owner.EnterFirewall("Start");
                primaryRequest = new PrimaryRequest {
                    Seed = seed, Contract = contract, Segmented = segmented, First = first, Queued = queued
                };
                primaryReleased = true;
                standbyLoading = false;
                Monitor.PulseAll(lifecycle);
                // Prepare both readers for a verified segmented admission.
                // Neither receives credit while the primary checks scope.
                if (warm) PreparePeer();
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

        internal static Hashtable CopyMap(string contract, Hashtable verified)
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
        public void PrepareStartupPeer(string seed, string contract)
        {
            if (String.IsNullOrEmpty(seed) || String.IsNullOrEmpty(contract))
                throw new InvalidOperationException("Cannot prepare an empty scope.");
            lock (lifecycle)
            {
                // Only the admission owner can load an unassigned second
                // runspace. The script parks before the first policy query.
                if (stopping || thread == null || primaryFailed || !primaryReady || primaryReleased ||
                    !owner.FirewallStopping || peer != null) return;
                activeSeed = seed;
                activeContract = contract;
                QueuePeer(true);
            }
        }

        public void PreparePeer()
        {
            lock (lifecycle)
            {
                if (IsStopping() || thread == null || peer != null || owner.FirewallLanesActive) return;
                QueuePeer(false);
            }
        }

        private void QueuePeer(bool early)
        {
            // The lifecycle lock serializes the capacity check and publication.
            if (thread != null && peer == null)
            {
                if (Interlocked.Increment(ref peerReaders) > MaximumReaders)
                {
                    Interlocked.Decrement(ref peerReaders);
                    return;
                }
                try
                {
                    standbyLoading = early;
                    string seed = activeSeed, contract = activeContract;
                    peerQueued = Stopwatch.GetTimestamp();
                    peer = new Thread(new ThreadStart(delegate { Run(seed, contract, true, null, peerQueued, true); }))
                        { IsBackground = true, Name = "Guard firewall scope verification" };
                    PeerStage("Queued");
                    peer.Start();
                }
                catch
                {
                    peer = null;
                    standbyLoading = false;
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
                if (StopPeerPreparation()) return null;
                if (peer == null || peerReady || assignedMap != null || seed != activeSeed || contract != activeContract)
                    throw new InvalidOperationException("Invalid standby verifier.");
                PeerStage("Ready");
                peerReady = true;
                try
                {
                    while (assignedMap == null && !StopPeerPreparation()) Monitor.Wait(lifecycle, 200);
                    if (standbyLoading || IsStopping()) return null;
                    return assignedMap;
                }
                finally { peerReady = false; }
            }
        }

        // A warm peer needs verified membership and a real dispatch.
        // Copy the current map only at the point of transfer. A cold or failed
        // runspace never takes the second group away from the serial reader.
        public bool TryStartPeer(string seed, string contract, Hashtable verified)
        {
            return AssignPeer(seed, contract, verified, false);
        }

        public bool TryStartVerifiedPair(string seed, string contract, Hashtable verified)
        {
            return AssignPeer(seed, contract, verified, true);
        }

        public bool TryJoinVerifiedFirst(string seed, string contract, Hashtable verified, long started)
        {
            if (started <= 0) throw new ArgumentOutOfRangeException("started");
            return AssignPeer(seed, contract, verified, true, started);
        }

        public bool TryStartAfterFirst(string seed, string contract, Hashtable verified)
        {
            return AssignPeer(seed, contract, verified, true, 0, true);
        }

        public bool TryJoinVerifiedSecond(string seed, string contract, Hashtable verified, long started)
        {
            if (started <= 0) throw new ArgumentOutOfRangeException("started");
            return AssignPeer(seed, contract, verified, true, started, true);
        }

        private bool AssignPeer(string seed, string contract, Hashtable verified, bool pair, long started = 0,
            bool afterFirst = false)
        {
            lock (lifecycle)
            {
                if (standbyLoading || IsStopping() || thread == null || assignedMap != null || seed != activeSeed || contract != activeContract)
                    throw new InvalidOperationException("Invalid firewall peer lifetime.");
                if (peer == null && !pair) PreparePeer();
                if (peer == null) return false;
                if (!peerReady || (!afterFirst && started == 0 && !owner.CanStartFirewallPeer()))
                {
                    PeerStage("SerialContinues");
                    return false;
                }
                Hashtable map = CopyMap(contract, verified);
                if (afterFirst)
                {
                    // On B fallback the primary keeps B. The standby gets A
                    // with a private copy of the same verified membership.
                    if (started > 0) map["DispatchGroup"] = 1;
                    if (!owner.TryDispatchAfterFirst(verified, started)) return false;
                }
                else if (started == 0 && !owner.CanStartFirewallPeer()) return false;
                else if (pair)
                {
                    if (started != 0)
                    {
                        if (!owner.TryJoinDirectFirst(started) && !owner.TryJoinStartupFirst(started, verified))
                            return false;
                    }
                    else if (!owner.TryEnableVerifiedPair()) return false;
                }
                else owner.EnableFirewallLanes();
                assignedMap = map;
                Monitor.PulseAll(lifecycle);
            }
            PeerStage(afterFirst ? (started > 0 ? "JoinedSecond" : "AssignedAfterFirst") :
                started != 0 ? "JoinedFirst" : pair ? "AssignedPair" : "Assigned");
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
                if (stopping || (standby && StopPeerPreparation())) return;
                if (standby) PeerStage("ThreadStarted"); else PrimaryStage("ThreadStarted");
                using (Runspace session = RunspaceFactory.CreateRunspace(
                    GuardEngine.CreateSessionState("CimCmdlets", "NetAdapter", "NetTCPIP", "NetSecurity")))
                {
                    try
                    {
                        if (standby) PeerStage("ModuleOpen"); else PrimaryStage("ModuleOpen");
                        session.Open();
                        if (standby) PeerStage("ModuleReady"); else PrimaryStage("ModuleReady");
                        if (stopping || (standby && StopPeerPreparation())) return;
                        session.SessionStateProxy.SetVariable("GuardPreparedFirewall", true);
                        using (PowerShell shell = PowerShell.Create())
                        {
                            shell.Runspace = session;
                            try
                            {
                                if (standby) PeerStage("LoadCore");
                                shell.AddScript(GuardEngine.ReadResource("NetworkCore.ps1"), false);
                                GuardEngine.Invoke(shell);
                                if (standby) PeerStage("CoreReady"); else PrimaryStage("CoreReady");
                                shell.Commands.Clear();
                                if (stopping || (standby && StopPeerPreparation())) return;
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
                if (!standby)
                {
                    bool failed;
                    lock (lifecycle)
                    {
                        failed = !primaryReleased && !stopping;
                        if (failed) primaryFailed = true;
                        primaryReady = false;
                        primaryRequest = null;
                        Monitor.PulseAll(lifecycle);
                    }
                    if (failed) PrimaryStage("PreparationFailed");
                    Interlocked.Decrement(ref readers);
                }
                else
                {
                    lock (lifecycle)
                    {
                        // Never revive an assigned reader. An optional loader
                        // that failed before assignment must release its slot.
                        if (peer == Thread.CurrentThread && assignedMap == null)
                        {
                            peerReady = standbyLoading = false;
                            peer = null;
                            Monitor.PulseAll(lifecycle);
                        }
                    }
                    Interlocked.Decrement(ref peerReaders);
                }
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
