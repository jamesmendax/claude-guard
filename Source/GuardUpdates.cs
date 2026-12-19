using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Threading;

namespace ClaudeGuardNative
{
    internal static class GuardUpdates
    {
        private static readonly string Installed = Path.Combine(@"D:\Program Files\Claude Guard Native",
            GuardEngine.DisplayVersion, "ClaudeGuardNativeConsole.exe");

        private static void RequestPolicy(bool manual)
        {
            string state = DesktopUpdatePolicy.Inspect();
            if (DesktopUpdatePolicy.Matches(state, manual)) return;
            if (state == "machine-policy" || state == "user-policy" || state == "managed-off")
                throw new InvalidOperationException("Existing Claude policy was left intact. Administrator review is required.");
            if (!Program.LocalDriveDirectory(Path.GetDirectoryName(Installed)) ||
                (File.GetAttributes(Installed) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The installed update helper could not be verified.");
            string sid;
            using (WindowsIdentity id = WindowsIdentity.GetCurrent()) sid = id.User.Value;
            var psi = new ProcessStartInfo(Installed,
                (manual ? "--updates-manual-admin " : "--updates-protect-admin ") + sid)
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(Installed),
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (Process helper = Process.Start(psi))
            {
                if (helper == null || !helper.WaitForExit(30000) || helper.ExitCode != 0 ||
                    !DesktopUpdatePolicy.Matches(DesktopUpdatePolicy.Inspect(), manual))
                    throw new InvalidOperationException("The Desktop update policy could not be verified. No new client was opened.");
            }
        }

        internal static int Admin(string sid, bool manual)
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                    if (!GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck() ||
                        id.User.Value != sid || !Program.LocalDriveDirectory(Path.GetDirectoryName(Installed)))
                        return 2;
                DesktopUpdatePolicy.Apply(manual);
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
        }

        internal static WorkerVersionLock Protect(bool desktop)
        {
            if (desktop) RequestPolicy(false);
            var gate = WorkerVersionLock.Open(true);
            try
            {
                if (!gate.Locked) gate.Set(true);
                return gate;
            }
            catch { gate.Dispose(); throw; }
        }

        internal static void BeginManual()
        {
            if (GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck())
                throw new InvalidOperationException("Run the installed console as your ordinary user.");
            CheckIdle();
            RequestPolicy(true);
            try
            {
                CheckIdle();
                using (var gate = WorkerVersionLock.Open(false)) gate.Set(false);
            }
            catch
            {
                RequestPolicy(false);
                throw;
            }
        }

        internal static void EndManual()
        {
            try
            {
                using (var gate = WorkerVersionLock.Open(false)) gate.Set(true);
            }
            finally { RequestPolicy(false); }
        }

        private static void CheckIdle()
        {
            foreach (string name in new[] { "Claude", "ClaudeCode", "ClaudeDesktop", "Claude-Desktop", "claude-code" })
                foreach (var p in Process.GetProcessesByName(name))
                    using (p)
                        if (!p.HasExited) throw new InvalidOperationException("Claude is active. Finish that session before maintenance.");
        }

        internal static int Inspect(bool apply)
        {
            Mutex[] slots = null;
            try
            {
                if (GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck()) return 2;
                if (apply)
                {
                    slots = GuardMutex.EnterSession(@"Global\ClaudeGuardNativeFirewallSetup",
                        new[] { @"Global\ClaudeGuardNativeSession", @"Global\ClaudeGuardNativeSession-Studio" }, 0, null);
                    if (slots == null) throw new InvalidOperationException("Guard is busy. No session was stopped.");
                    CheckIdle();
                }
                using (var gate = apply ? Protect(true) : WorkerVersionLock.Open(true))
                {
                    string state = DesktopUpdatePolicy.Inspect();
                    bool locked = gate.Locked;
                    bool cli = Environment.GetEnvironmentVariable("DISABLE_AUTOUPDATER") == "1";
                    Console.WriteLine("DesktopPolicy={0} Workers={1} VersionGate={2} CliAutoUpdateDisabled={3}",
                        state, gate.Workers, locked, cli);
                    return locked && cli && DesktopUpdatePolicy.Matches(state,false) ? 0 : 1;
                }
            }
            catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
            finally { GuardMutex.Release(slots); }
        }
    }
}
