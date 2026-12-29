using System;
using System.Diagnostics;
using System.Threading;

namespace ClaudeGuardNative
{
    // One optional, unprivileged dispatcher per running dashboard. This class
    // never launches a model or a shell and has no path to a Guard trip.
    internal sealed class BridgeController : IDisposable
    {
        private readonly object gate = new object();
        private readonly Action<BridgeView> publish;
        private BridgeView last;
        private bool disposed, occupied, operating, stop, autoStart, savingOff;
        private readonly ManualResetEventSlim wake = new ManualResetEventSlim(false);

        internal BridgeController(Action<BridgeView> changed) { publish = changed; }
        private void Push(BridgeView view, bool force)
        {
            lock (gate)
            {
                if (disposed) return;
                if (stop && (view.State == "on" || view.State == "starting")) view = view.Stopping();
                if (!force && view.SameDisplay(last)) return;
                last = view;
                publish(view);
            }
        }
        internal void Restore() { Queue(null, true); }
        internal void Refresh() { Queue(null, false); }
        internal void Set(bool enabled) { Queue(enabled, false); }

        private void Queue(bool? desired, bool restoring)
        {
            lock (gate)
            {
                if (disposed) return;
                if (occupied)
                {
                    if (desired == false && operating && !stop)
                    {
                        stop = savingOff = true;
                        wake.Set();
                        Push(last.Stopping(), true);
                    }
                    else if (last != null) Push(last, true);
                    return;
                }
                stop = operating = savingOff = false;
                occupied = true;
                wake.Reset();
                Push(new BridgeView("starting", desired.GetValueOrDefault(false)), true);
                try
                {
                    var worker = new Thread(new ThreadStart(delegate { Run(desired, restoring); }));
                    worker.IsBackground = true;
                    worker.Priority = ThreadPriority.BelowNormal;
                    worker.Name = "Optional Bridge";
                    worker.Start();
                }
                catch (Exception)
                {
                    occupied = false;
                    Push(BridgeView.Attention("unconfirmed", autoStart), true);
                }
            }
        }

        private bool Stopping { get { lock (gate) return stop || disposed; } }
        private void Run(bool? desired, bool restoring)
        {
            BridgeView result;
            try { result = Attempt(desired, restoring); }
            catch (Exception) { result = BridgeView.Attention("unconfirmed", autoStart); }
            lock (gate)
            {
                if (disposed) { wake.Dispose(); return; }
                occupied = operating = stop = false;
                Push(result, true);
            }
        }
        private BridgeView Attempt(bool? desired, bool restoring)
        {
            try
            {
                if (desired == false) BridgeInstall.SavePreference(false);
                autoStart = BridgeInstall.PreferenceEnabled();
            }
            catch (Exception) { return BridgeView.Attention("preference", autoStart); }
            bool start = desired == true || (restoring && autoStart);
            if (start && !BridgeWorkers.RoomToStart(ResourceSnapshot.Capture(0)))
                return BridgeView.Attention("memory", autoStart);
            if (!BridgeInstall.Configured && !start && !autoStart) return new BridgeView("off",false);
            if (!BridgeInstall.Configured && start) return BridgeView.Attention("setup",false);
            string idle = BridgeWorkers.Check();
            if (idle != "ok") return BridgeView.Attention(idle, autoStart);
            if (!start || Stopping)
                return autoStart ? BridgeView.Attention("unconfirmed", true) : new BridgeView("off", false);
            using (var install = new BridgeInstall())
            {
                try { install.Verify(); }
                catch (Exception) { return BridgeView.Attention("setup", autoStart); }
                if (Stopping) return BridgeView.Attention("unconfirmed", autoStart);
                return OwnDispatcher(desired == true, install);
            }
        }
        private void StopPreference()
        {
            lock (gate)
            {
                if (!savingOff) return;
                savingOff = false;
            }
            try
            {
                BridgeInstall.SavePreference(false);
                autoStart = false;
            }
            catch (Exception) { autoStart = true; }
        }

        private BridgeView OwnDispatcher(bool saveOn, BridgeInstall install)
        {
            using (var child = new Process())
            {
                var life = new BridgeLifecycle(Stopwatch.GetTimestamp());
                var sync = new object();
                bool broken = false, exited = false, sent = false, online = false;
                child.StartInfo = install.StartInfo();
                child.OutputDataReceived += delegate(object sender, DataReceivedEventArgs data)
                {
                    lock (sync)
                    {
                        if (data.Data == null)
                        {
                            if (!life.Terminal) life.Fail();
                        }
                        else life.Read(data.Data, Stopwatch.GetTimestamp());
#if BRIDGE_FIXTURE
                        Console.Error.WriteLine("frame "+life.Last.State+" "+life.StopRequested+" "+life.Unconfirmed+" "+life.Terminal+" "+(data.Data==null?"EOF":data.Data));
#endif
                        wake.Set();
                    }
                };
                // Diagnostics here are fixed reason codes. Do not save streams,
                // tool arguments or user data in the protection log.
#if BRIDGE_FIXTURE
                child.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs data) { if(data.Data!=null && data.Data.StartsWith("REASON ")) Console.Error.WriteLine(data.Data); };
#else
                child.ErrorDataReceived += delegate { };
#endif
                if (!child.Start()) return BridgeView.Attention("setup", autoStart);
                try
                {
                    lock (gate) operating = true;
                    child.BeginErrorReadLine();
                    child.BeginOutputReadLine();
                    while (!(exited = child.HasExited))
                    {
                        wake.Wait(500);
                        wake.Reset();
                        bool stopping = Stopping;
                        BridgeView view;
                        bool send;
                        lock (sync)
                        {
                            if (stopping) life.RequestStop();
                            if (life.Stale(Stopwatch.GetTimestamp())) life.Fail();
                            send = life.StopRequested && !sent;
                            view = life.Last;
                        }
                        if (send)
                        {
                            sent = true;
                            try
                            {
                                byte[] packet = { 115, 116, 111, 112, 10 };
                                child.StandardInput.BaseStream.Write(packet, 0, packet.Length);
                                child.StandardInput.BaseStream.Flush();
                            }
                            catch (Exception) { broken = true; }
                            finally { try { child.StandardInput.Close(); } catch (Exception) { broken = true; } }
                        }
                        StopPreference();
                        if (!online && view.State == "on" && !Stopping)
                        {
                            online = true;
                            if (saveOn && !autoStart)
                            {
                                try { BridgeInstall.SavePreference(true); autoStart = true; }
                                catch (Exception)
                                {
                                    lock (gate) { stop = savingOff = true; }
                                    broken = true;
                                    wake.Set();
                                    continue;
                                }
                            }
                        }
                        if (view.State == "attention" && autoStart) view = BridgeView.Attention("unconfirmed", true);
                        Push(view, false);
                    }
                }
                finally
                {
                    if (!exited)
                    {
                        try { child.StandardInput.Close(); } catch (Exception) { }
                    }
                    // Wait for redirected output callbacks as well as process exit.
                    child.WaitForExit();
                }
                lock (gate) operating = false;
                StopPreference();
                bool empty = BridgeWorkers.Check() == "ok";
#if BRIDGE_FIXTURE
                Console.Error.WriteLine("final code="+child.ExitCode+" empty="+empty+" broken="+broken+" preference="+autoStart);
#endif
                if (broken) return BridgeView.Attention("unconfirmed", autoStart);
                lock (sync) return life.Finish(child.ExitCode, empty, autoStart);
            }
        }
        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                disposed = true;
                if (occupied) wake.Set();
                else wake.Dispose();
            }
        }
    }
}
