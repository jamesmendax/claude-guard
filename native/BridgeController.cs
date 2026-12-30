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
        private bool disposed, occupied, stop, preferenceFailure;
        private volatile bool autoStart;
        private readonly ManualResetEventSlim wake = new ManualResetEventSlim(false);

        internal BridgeController(Action<BridgeView> changed) { publish = changed; }
        private void Push(BridgeView view, bool force)
        {
            lock (gate)
            {
                if (disposed) return;
                if (stop && occupied && view.State != "stopping") return;
                if (!force && view.SameDisplay(last)) return;
                last = view;
                publish(view);
            }
        }
        internal void Restore() { Queue(null); }
        internal void Refresh() { Queue(null); }
        internal void Set(bool enabled) { Queue(enabled); }

        private void Queue(bool? desired)
        {
            lock (gate)
            {
                if (disposed) return;
                if (occupied && desired != false)
                {
                    if (last != null) Push(last, true);
                    return;
                }
                if (desired == true && !BridgeInstall.Configured)
                {
                    Push(BridgeView.Attention("setup", false), true);
                    return;
                }
                // Only explicit user choices write this file. Off wins even if
                // startup, a backoff timer or an exit races the button click.
                if (desired.HasValue)
                {
                    try
                    {
                        BridgeInstall.SavePreference(desired.Value);
                        autoStart = desired.Value;
                        preferenceFailure = false;
                    }
                    catch (Exception) { preferenceFailure = true; }
                }
                if (desired == false)
                {
                    stop = true;
                    Push(last == null ? new BridgeView("stopping", false) : last.Stopping(), true);
                    if (occupied) { wake.Set(); return; }
                }
                else if (preferenceFailure)
                {
                    Push(BridgeView.Attention("preference", true), true);
                    return;
                }
                else
                {
                    stop = false;
                    Push(new BridgeView("starting", autoStart), true);
                }
                occupied = true;
                wake.Reset();
                try
                {
                    var worker = new Thread(new ThreadStart(Run));
                    worker.IsBackground = true;
                    worker.Priority = ThreadPriority.BelowNormal;
                    worker.Name = "Optional Bridge";
                    worker.Start();
                }
                catch (Exception)
                {
                    occupied = false;
                    Push(preferenceFailure ? BridgeView.Attention("preference", true) :
                        BridgeView.Attention("unconfirmed", autoStart), true);
                }
            }
        }

        private bool Stopping { get { lock (gate) return stop || disposed; } }
        internal static int RetrySeconds(int failures)
        {
            return 1 << Math.Min(5, Math.Max(0, failures));
        }

        private void Run()
        {
            int failures = 0;
            for (;;)
            {
                BridgeView result;
                bool boundaryChecked = false;
                try { result = Attempt(ref boundaryChecked); }
                catch (Exception) { result = BridgeView.Attention("unconfirmed", autoStart); }
                lock (gate)
                {
                    if (disposed) { wake.Dispose(); return; }
                    if (stop)
                    {
                        if (preferenceFailure) result = BridgeView.Attention("preference", true);
                        else if (!boundaryChecked && result.State != "off")
                        {
                            // Off arrived after the attempt, before this lock.
                            // Recheck all hosts without holding the UI lock.
                            continue;
                        }
                    }
                    else if (autoStart && result.State == "attention" &&
                        result.Reason != "setup" && result.Reason != "preference")
                    {
                        wake.Reset();
                        Push(new BridgeView("recovering", true, result.Reason), true);
                        result = null;
                    }
                    if (result != null)
                    {
                        occupied = false;
                        Push(result, true);
                        return;
                    }
                }
                wake.Wait(RetrySeconds(failures) * 1000);
                failures = Math.Min(failures + 1, 5);
            }
        }

        private BridgeView Attempt(ref bool boundaryChecked)
        {
            lock (gate)
            {
                if (!stop && !disposed)
                {
                    try { autoStart = BridgeInstall.PreferenceEnabled(); }
                    catch (Exception) { return BridgeView.Attention("preference", autoStart); }
                    if (autoStart && last.State != "recovering") Push(new BridgeView("starting", true), false);
                }
            }
            if (!BridgeInstall.Configured && !autoStart && !Stopping)
                return new BridgeView("off", false);
            if (autoStart && !Stopping && !BridgeWorkers.RoomToStart(ResourceSnapshot.Capture(0)))
                return BridgeView.Attention("memory", true);
            bool checkOff = !autoStart || Stopping;
            // A complete absence check or a child exit is conclusive for this
            // attempt. Never turn a failed check into an immediate retry loop.
            boundaryChecked = checkOff;
            string idle = BridgeWorkers.Check(checkOff);
            if (idle != "ok") return BridgeView.Attention(idle, autoStart);
            if (checkOff) return new BridgeView("off", false);
            if (Stopping) return BridgeView.Attention("unconfirmed", autoStart);
            using (var install = new BridgeInstall())
            {
                try { install.Verify(); }
                catch (Exception) { return BridgeView.Attention("setup", autoStart); }
                return OwnDispatcher(install, ref boundaryChecked);
            }
        }

        private BridgeView OwnDispatcher(BridgeInstall install, ref bool boundaryChecked)
        {
            using (var child = new Process())
            {
                var life = new BridgeLifecycle(Stopwatch.GetTimestamp());
                var sync = new object();
                bool broken = false, exited = false, sent = false;
                child.OutputDataReceived += delegate(object sender, DataReceivedEventArgs data)
                {
                    lock (sync)
                    {
                        if (data.Data == null)
                        {
                            if (!life.Terminal) life.Fail();
                        }
                        else life.Read(data.Data, Stopwatch.GetTimestamp());
                        wake.Set();
                    }
                };
                // Diagnostics here are fixed reason codes. Do not save streams,
                // tool arguments or user data in the protection log.
                child.ErrorDataReceived += delegate { };
                lock (gate)
                {
                    if (stop || disposed) return BridgeView.Attention("unconfirmed", autoStart);
                    try { autoStart = BridgeInstall.PreferenceEnabled(); }
                    catch (Exception) { return BridgeView.Attention("preference", autoStart); }
                    if (!autoStart) return BridgeView.Attention("unconfirmed", false);
                    child.StartInfo = install.StartInfo();
                    if (!child.Start()) return BridgeView.Attention("unconfirmed", true);
                    boundaryChecked = true;
                }
                try
                {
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
                bool empty = BridgeWorkers.Check(Stopping) == "ok";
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
