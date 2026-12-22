using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Threading;

namespace ClaudeGuardNative
{
    internal static class GuardUpdates
    {
        private static readonly string Installed = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Claude Guard Native",
            GuardEngine.DisplayVersion, "ClaudeGuardNativeConsole.exe");

        // Never change the system or user's environment. Only Guard-launched
        // children inherit this setting after an explicit opt-in.
        internal static void ConfigureCliEnvironment()
        {
            if (DesktopUpdatePolicy.Enrolled(DesktopUpdatePolicy.Inspect()))
                Environment.SetEnvironmentVariable("DISABLE_AUTOUPDATER", "1");
        }

        private static void RequestPolicy(bool manual, bool restore = false)
        {
            string state = DesktopUpdatePolicy.Inspect();
            string target = restore ? "absent" : manual ? "manual" : "guard-off";
            if (state == target) return;
            if (restore ? !DesktopUpdatePolicy.CanRestore(state) :
                manual ? state != "guard-off" : (state != "absent" && state != "manual" && state != "empty"))
                throw new InvalidOperationException("Existing Claude policy was left intact. Administrator review is required.");
            if (!Program.LocalDriveDirectory(Path.GetDirectoryName(Installed)) ||
                (File.GetAttributes(Installed) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The installed update helper could not be verified.");
            string sid;
            using (WindowsIdentity id = WindowsIdentity.GetCurrent()) sid = id.User.Value;
            var psi = new ProcessStartInfo(Installed,
                (restore ? "--updates-restore-admin " : manual ? "--updates-manual-admin " : "--updates-protect-admin ") + sid)
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(Installed),
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (Process helper = Process.Start(psi))
            {
                if (helper == null || !helper.WaitForExit(30000) || helper.ExitCode != 0 ||
                    DesktopUpdatePolicy.Inspect() != target)
                    throw new InvalidOperationException("The Desktop update policy could not be verified. No new client was opened.");
            }
        }

        internal static int Admin(string sid, bool manual) { return RunAdmin(sid, manual, false); }
        internal static int RestoreAdmin(string sid) { return RunAdmin(sid, false, true); }

        private static int RunAdmin(string sid, bool manual, bool restore)
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                    if (!GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck() ||
                        id.User.Value != sid || !Program.LocalDriveDirectory(Path.GetDirectoryName(Installed)))
                        return 2;
                CheckIdle();
                if (restore) DesktopUpdatePolicy.Restore();
                else DesktopUpdatePolicy.Apply(manual);
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
        }

        internal static WorkerVersionLock Protect(bool desktop)
        {
            string state = DesktopUpdatePolicy.Inspect();
            if (!DesktopUpdatePolicy.Enrolled(state)) return null;
            if (state != "guard-off" && state != "manual")
                throw new InvalidOperationException("Update protection is incomplete. Run --protect-updates before launching.");
            ConfigureCliEnvironment();
            // A standalone CLI has no embedded Desktop worker to protect.
            if (!desktop) return null;
            var gate = WorkerVersionLock.Open(false);
            try
            {
                if (gate.HasFolders && !gate.Locked) gate.Set(true);
                if (DesktopUpdatePolicy.Inspect() != state)
                    throw new InvalidOperationException("Desktop update policy changed during verification.");
                return gate;
            }
            catch { gate.Dispose(); throw; }
        }

        internal static void BeginManual()
        {
            if (GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck())
                throw new InvalidOperationException("Run the installed console as your ordinary user.");
            CheckIdle();
            if (DesktopUpdatePolicy.Inspect() != "guard-off")
                throw new InvalidOperationException("Manual maintenance requires prior enrollment with --protect-updates.");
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

        private static Mutex[] EnterMaintenance()
        {
            Mutex[] slots = GuardMutex.EnterSession(@"Global\ClaudeGuardNativeFirewallSetup",
                new[] { @"Global\ClaudeGuardNativeSession", @"Global\ClaudeGuardNativeSession-Studio" }, 0, null);
            if (slots == null) throw new InvalidOperationException("Guard is busy. No session was stopped.");
            return slots;
        }

        internal static int Restore()
        {
            Mutex[] slots = null;
            try
            {
                if (GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck()) return 2;
                slots = EnterMaintenance();
                CheckIdle();
                string state = DesktopUpdatePolicy.Inspect();
                if (state == "absent") return 0;
                if (!DesktopUpdatePolicy.CanRestore(state))
                    throw new InvalidOperationException("Existing Claude policy was left intact.");
                using (var gate = WorkerVersionLock.Open(false))
                {
                    bool locked = gate.Locked;
                    if (!locked && gate.AnyGate)
                        throw new InvalidOperationException("Incomplete worker protection. Run --protect-updates before restoring.");
                    if (locked) gate.Set(false);
                    try { RequestPolicy(false, true); }
                    catch
                    {
                        if (locked) gate.Set(true);
                        throw;
                    }
                }
                Console.WriteLine("Guard update protection removed for this user.");
                return 0;
            }
            catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
            finally { GuardMutex.Release(slots); }
        }

        internal static int Inspect(bool apply)
        {
            Mutex[] slots = null;
            try
            {
                if (GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck()) return 2;
                if (apply)
                {
                    slots = EnterMaintenance();
                    CheckIdle();
                }
                using (var gate = WorkerVersionLock.Open(false))
                {
                    if (apply)
                    {
                        if (!DesktopUpdatePolicy.Enrolled(DesktopUpdatePolicy.Inspect()) && gate.AnyGate)
                            throw new InvalidOperationException("Existing worker restrictions were left intact.");
                        RequestPolicy(false);
                        CheckIdle();
                        if (gate.HasFolders && !gate.Locked) gate.Set(true);
                    }
                    ConfigureCliEnvironment();
                    string state = DesktopUpdatePolicy.Inspect();
                    bool locked = gate.Locked;
                    bool cli = Environment.GetEnvironmentVariable("DISABLE_AUTOUPDATER") == "1";
                    Console.WriteLine("DesktopPolicy={0} Workers={1} VersionGate={2} CliAutoUpdateDisabled={3}",
                        state, gate.Workers, gate.HasFolders ? locked.ToString() : "not-installed", cli);
                    return (!gate.HasFolders || locked) && cli && state == "guard-off" ? 0 : 1;
                }
            }
            catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
            finally { GuardMutex.Release(slots); }
        }
    }
}
