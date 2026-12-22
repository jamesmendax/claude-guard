using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Security;
using System.Security.Principal;
using System.Threading;

namespace ClaudeGuardNative
{
    // Only the Store edition managed by this Windows user may be updated here.
    internal static class DesktopMaintenance
    {
        internal const int Current = 0, Updated = 10, Allowed = 11, Paused = 12,
            Cancelled = 20, Busy = 21, Offline = 22, UnknownEdition = 23,
            InUse = 24, Unverified = 25, Managed = 26, Failed = 27, Service = 28,
            CannotSave = 29, NeedsConsent = 42;

        private static bool Idle()
        {
            foreach (string name in new[] { "Claude", "ClaudeDesktop", "Claude-Desktop", "ClaudeCode", "claude-code" })
                foreach (Process p in Process.GetProcessesByName(name))
                    using (p) if (!p.HasExited) return false;
            return true;
        }

        private static int Preference(bool allow)
        {
            Mutex[] slots = null;
            try
            {
                slots = GuardMutex.EnterSession(@"Global\ClaudeGuardNativeFirewallSetup",
                    new[] { @"Global\ClaudeGuardNativeSession", @"Global\ClaudeGuardNativeSession-Studio" }, 0, null);
                if (slots == null || !Idle()) return Busy;
                bool? old = DesktopUpdatePolicy.ReadAutomatic();
                if (!old.HasValue) return Managed;
                if (old.Value != allow) DesktopUpdatePolicy.SetAutomatic(allow);
                return DesktopUpdatePolicy.ReadAutomatic() == allow ? (allow ? Allowed : Paused) : CannotSave;
            }
            finally { GuardMutex.Release(slots); }
        }

        // Run only embedded scripts in a fresh session restricted to system modules.
        internal static int Store(bool apply, bool inspectOnly, Action requestPage = null)
        {
            if (apply && (inspectOnly || !GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck())) return Failed;
            if (!Idle()) return Busy;
            try
            {
                using (Runspace session = RunspaceFactory.CreateRunspace(GuardEngine.CreateSessionState(
                    "CimCmdlets", "NetAdapter", "NetTCPIP", "Appx", "NetSecurity", "ScheduledTasks")))
                using (PowerShell shell = PowerShell.Create())
                {
                    session.Open();
                    shell.Runspace = session;
                    Action<string> log = value => GuardRunLog.Write("DesktopStore", value);
                    shell.AddScript(GuardEngine.ReadResource("DesktopStore.ps1"))
                        .AddParameter("Apply", apply).AddParameter("InspectOnly", inspectOnly)
                        .AddParameter("Product", typeof(DesktopMaintenance).Assembly).AddParameter("StoreEventSink", log)
                        .AddParameter("RequestPage", requestPage);
                    var results = shell.Invoke();
                    if (results.Count != 1 || results[0] == null || !(results[0].BaseObject is int)) return Failed;
                    int status = (int)results[0].BaseObject;
                    GuardRunLog.Write("DesktopMaintenance", "apply=" + apply + " result=" + status);
                    return status;
                }
            }
            catch (Exception error)
            {
                GuardRunLog.Write("DesktopMaintenance", "error=" + error.GetType().Name + " hr=" + error.HResult);
                return Failed;
            }
        }

        private const string PageEvent = @"Local\ClaudeGuardDesktopStore-";
        private static void OpenProductPage()
        {
            // The Microsoft Store client, never the administrator helper, owns downloads.
            const string uri = "ms-windows-store://pdp/?ProductId=9P6K58THS811";
            try
            {
                if (GuardEngine.IsElevated() || !Idle()) return;
                using (var page = Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true })) { }
                GuardRunLog.Write("DesktopStore", "requested-original-product");
            }
            catch (Exception ex)
            {
                GuardRunLog.Write("DesktopStore", "open-error=" + ex.GetType().Name + " hr=" + ex.HResult);
            }
        }

        internal static int Run(string action)
        {
            bool update = action == "update";
            if (!update && action != "allow" && action != "pause") return Failed;
            if (GuardEngine.IsElevated() || !Idle()) return Busy;
            string helper = GuardEngine.GetCurrentRefreshConsole();
            if (String.IsNullOrEmpty(helper) || !Program.LocalDriveDirectory(Path.GetDirectoryName(helper)))
                return Failed;
            if (update)
            {
                int probe = Store(false, false);
                if (probe != NeedsConsent) return probe;
            }
            else
            {
                try { return Preference(action == "allow"); }
                catch (UnauthorizedAccessException) { }
                catch (SecurityException) { }
                catch (Exception) { return CannotSave; }
            }
            try
            {
                string args;
                string token = Guid.NewGuid().ToString("N");
                using (var id = WindowsIdentity.GetCurrent())
                using (var self = Process.GetCurrentProcess())
                {
                    if (self.SessionId <= 0) return Failed;
                    args = "--desktop-maintenance-admin " + action + " " + id.User.Value + " " +
                        self.SessionId.ToString(CultureInfo.InvariantCulture) + " " + token;
                }
                var psi = new ProcessStartInfo(helper, args) { WorkingDirectory = Path.GetDirectoryName(helper),
                    UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
                using (var open = new EventWaitHandle(false, EventResetMode.AutoReset, PageEvent + token))
                using (var child = Process.Start(psi))
                {
                    if (child == null) return Failed;
                    bool opened = false;
                    while (!child.WaitForExit(400))
                        if (update && !opened && open.WaitOne(0)) { opened = true; OpenProductPage(); }
                    int result = child.ExitCode;
                    if (update) return result == Current || result == Updated ||
                        (result >= Cancelled && result <= Service) ? result : Failed;
                    if (result == Busy || result == Managed) return result;
                    bool allow = action == "allow";
                    return result == (allow ? Allowed : Paused) && DesktopUpdatePolicy.ReadAutomatic() == allow ?
                        result : CannotSave;
                }
            }
            catch (Win32Exception ex) { return ex.NativeErrorCode == 1223 ? Cancelled : Failed; }
            catch (Exception) { return update ? Failed : CannotSave; }
        }

        internal static int Admin(string action, string sid, string session, string token)
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                using (var self = Process.GetCurrentProcess())
                    if (!GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck() ||
                        self.SessionId <= 0 || sid != id.User.Value ||
                        session != self.SessionId.ToString(CultureInfo.InvariantCulture)) return Failed;
                Guid request;
                if (!Guid.TryParseExact(token, "N", out request)) return Failed;
                if (action == "update")
                {
                    using (var signal = EventWaitHandle.OpenExisting(PageEvent + request.ToString("N"),
                        System.Security.AccessControl.EventWaitHandleRights.Modify))
                        return Store(true, false, delegate { signal.Set(); });
                }
                if (action == "allow" || action == "pause") return Preference(action == "allow");
                return Failed;
            }
            catch (Exception) { return action == "update" ? Failed : CannotSave; }
        }

        internal static int Command(string operation)
        {
            int result = operation == "check" ? Store(false, true) : Run(operation);
            Console.WriteLine("DesktopUpdate={0}", result);
            switch (result)
            {
                case Current: Console.WriteLine("The original Desktop app is current. Protection verified."); return 0;
                case Updated: Console.WriteLine("Desktop updated. Protection verified."); return 0;
                case Allowed: Console.WriteLine("In-app automatic updates are on."); return 0;
                case Paused: Console.WriteLine("In-app automatic updates are off."); return 0;
                case Busy: Console.WriteLine("Finish all Claude sessions and retry."); break;
                case InUse: Console.WriteLine("Windows is still using this package. No session was closed."); break;
                case Managed: Console.WriteLine("This setting is managed outside Guard."); break;
                case Cancelled: Console.WriteLine("The administrator request was cancelled."); break;
                case Unverified: Console.WriteLine("Protection needs verification before launch."); break;
                case NeedsConsent: Console.WriteLine("A same-edition update is available."); break;
                case Offline: Console.WriteLine("Windows could not check the Store. Retry later."); break;
                default: Console.WriteLine("Windows did not confirm completion. Review the Guard update record."); break;
            }
            return result;
        }
    }
}
