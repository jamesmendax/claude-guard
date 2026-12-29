using System;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;
#if !GUARD_CONSOLE
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;
#endif

[assembly: AssemblyTitle("Claude Guard Native")]
[assembly: AssemblyProduct("Claude Guard Native")]
[assembly: AssemblyDescription("Local Windows VPN and firewall launch guard")]
[assembly: AssemblyVersion("2.1.33.0")]
[assembly: AssemblyFileVersion("2.1.33.0")]

namespace ClaudeGuardNative
{
    internal sealed class GuardResult
    {
        public bool Ok;
        public bool Ready;
        public bool CanConfigure;
        public bool CanRepair;
        public string FirewallSetupReason;
        internal bool NewProgramCoverageMissing;
        internal bool RetryAfterRepair;
        public string Route;
        public string Firewall;
        public string Claude;
        public string Message;
        public int ExitCode;
        public string VpnName;
        public int BlockedAdapterCount;
        public int ProtectedTargetCount;
        public bool DesktopReady;
        public bool CliReady;
        public string CliDiscovery;
        public string ProxyIssue;
        public string ExitStatus;
        public string ExitFailureStage;
        public string ProtectionTrip;
        internal string TripId;
        internal string InterruptedStep;
        internal string PreparedResult;
        internal string FirewallTiming;
        internal bool TripLogged;
        public int ExitProbeAttempts;
        public string ExitAttemptHistory;
        public string ExitAttemptTiming;
        public string AdmissionTiming;
        public string StartupStage;
        public bool ProcessIdentityFailure;
        public string ShutdownStatus;
        public string GuardReason;
        internal string FirewallProof;
        public int FirewallReaderProcessId;
        public string TimeZoneStatus;
        public string RegionalStatus;
        public string RegionalMessage;
        public string WindowsDisplayLanguage;
        public string WindowsUiResourceLanguage;
        public string WindowsHomeLocation;
        public string WindowsTimeZone;
        public string ExitTimeZone;
        public string ExitIp;
        public string ExitMaskedIp;
        public string ExitCountry;
        public string ExitColo;
        public string CheckedUtc;
        public string ExitCheckedUtc;
        public string RefreshTaskState;
        public bool DesktopAutoStart;
        public bool DesktopAutoStartChecked;
        public int RunningClaudeCount;
        public bool VerifiedStudioOnly;
        public bool VerifiedDesktopSession;
        internal string[] DesktopWindowPaths;
        public bool SessionMonitored;
        public bool AdoptedSession;

        internal static GuardResult Failure(string message)
        {
            return new GuardResult
            {
                Route = "Not checked",
                Firewall = "Unverified",
                Claude = "Not checked",
                Message = message,
                ExitCode = 1,
                VpnName = "",
                ProxyIssue = "None",
                ExitStatus = "Not checked",
                ExitFailureStage = "",
                ExitAttemptHistory = "",
                ExitAttemptTiming = "",
                ShutdownStatus = "",
                TimeZoneStatus = "",
                WindowsTimeZone = "",
                ExitTimeZone = "",
                ExitIp = "",
                ExitMaskedIp = "",
                ExitCountry = "",
                ExitColo = "",
                RefreshTaskState = "Not checked"
            };
        }
    }

    internal static class GuardEngine
    {
        internal const string VersionText = "2.1.33";
        internal const string DisplayVersion = VersionText;

        internal static ExitProbeResult CheckExit(ExitPolicy policy)
        {
            return ExitProbe.CheckAfterPreflight(policy, delegate
            {
                using (Runspace session = RunspaceFactory.CreateRunspace(
                    CreateSessionState("CimCmdlets", "NetAdapter", "NetTCPIP")))
                {
                    session.Open();
                    using (PowerShell shell = PowerShell.Create())
                    {
                        shell.Runspace = session;
                        shell.AddScript(ReadResource("NetworkCore.ps1"), false);
                        Invoke(shell);
                        shell.Commands.Clear();
                        // Verify locally before resolving or contacting the external probe host.
                        shell.AddScript(@"
$ErrorActionPreference = 'Stop'
$vpn = Get-GuardVpnAdapter
$addresses = @(Get-NetIPAddress -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 -ErrorAction Stop |
    Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' })
if (-not $addresses.Count) { throw 'The verified VPN has no preferred IPv4 address.' }
[pscustomobject]@{ Address = [string]$addresses[0].IPAddress; InterfaceIndex = [int]$vpn.ifIndex; InterfaceId = [string]$vpn.InterfaceGuid }
");
                        Collection<PSObject> values = Invoke(shell);
                        if (values.Count != 1)
                            throw new InvalidOperationException("The VPN source address could not be verified.");
                        return new ExitProbeBinding {
                            Address = ReadProperty<string>(values[0], "Address"),
                            InterfaceIndex = ReadProperty<int>(values[0], "InterfaceIndex"),
                            InterfaceId = ReadProperty<string>(values[0], "InterfaceId")
                        };
                    }
                }
            });
        }

        internal static string ReadResource(string name)
        {
            Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
            if (stream == null)
                throw new InvalidOperationException("A packaged Native Guard resource is missing.");
            using (var reader = new StreamReader(stream))
                return reader.ReadToEnd();
        }

        internal static InitialSessionState CreateSessionState(params string[] names)
        {
            string moduleRoot = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules");
            var state = InitialSessionState.CreateDefault();
            state.Variables.Add(new SessionStateVariableEntry(
                "PSModuleAutoLoadingPreference", "None", "Load only the Windows inbox modules."));
            var modules = new string[names.Length];
            for (int i = 0; i < names.Length; i++)
            {
                modules[i] = Path.Combine(moduleRoot, names[i], names[i] + ".psd1");
                if (!File.Exists(modules[i]))
                    throw new InvalidOperationException("This Windows installation lacks the " + names[i] + " module.");
            }
            if (modules.Length != 0)
                state.ImportPSModule(modules);
            return state;
        }

        internal static Collection<PSObject> Invoke(PowerShell shell)
        {
            Collection<PSObject> result;
            try { result = shell.Invoke(); }
            catch (Exception error)
            {
                GuardRunLog.Error("PowerShell.Invoke", error);
                try
                {
                    var runtime = error as RuntimeException;
                    if (runtime != null && runtime.ErrorRecord != null)
                        GuardRunLog.ScriptError("PowerShell.Invoke.ErrorRecord", runtime.ErrorRecord);
                    foreach (ErrorRecord record in shell.Streams.Error)
                        GuardRunLog.ScriptError("PowerShell.Streams.Error", record);
                }
                catch (Exception) { }
                throw;
            }
            if (shell.Streams.Error.Count != 0)
            {
                foreach (ErrorRecord record in shell.Streams.Error)
                    GuardRunLog.ScriptError("PowerShell.Streams.Error", record);
                throw new InvalidOperationException(shell.Streams.Error[0].Exception.Message);
            }
            return result;
        }

        private static T ReadProperty<T>(PSObject value, string name)
        {
            PSPropertyInfo property = value.Properties[name];
            if (property == null)
                throw new InvalidOperationException("The network check returned an incomplete result.");
            return LanguagePrimitives.ConvertTo<T>(property.Value);
        }

        private static T ReadOptionalProperty<T>(PSObject value, string name, T fallback)
        {
            PSPropertyInfo property = value.Properties[name];
            if (property == null || property.Value == null)
                return fallback;
            return LanguagePrimitives.ConvertTo<T>(property.Value);
        }

        internal static bool IsElevated()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        internal static bool InstalledForMonitorCheck() { return IsInstalledConsole(); }

        internal static int ObserveStartup(bool sustained = false)
        {
            if (IsElevated() || !IsInstalledConsole() || !Console.IsOutputRedirected) return 2;
            GuardResult result = RunWindowsChecks(sustained ? "StatusEndurance" : "StatusStartup", null, null, null, null);
            Console.WriteLine("END " + (result.Ok ? "Complete" : "Incomplete"));
            return result.Ok ? 0 : 1;
        }

        internal static GuardResult Run(string mode)
        {
            return Run(mode, null, null);
        }

        internal static GuardResult Run(string mode, string timeZone, string[] cliArguments,
            Action<GuardResult> onMonitoringUpdate = null, Func<bool> studioStopRequested = null, string workspace = null, bool manualUpdate = false)
        {
            GuardRunLog.Write("GuardEngine.Run", mode);
            if (mode == "FocusDesktop")
            {
                GuardResult status = Run("StatusOverview");
                if (!status.Ok || !status.VerifiedDesktopSession || status.ProcessIdentityFailure || status.Route != "VPN route verified" ||
                    status.Firewall != "Effective blocks verified" || status.ExitStatus != "Verified" || status.TimeZoneStatus != "Matched")
                    return GuardResult.Failure(status.Message);
                try { GuardedDesktopWindow.Focus(status.DesktopWindowPaths); }
                catch (Exception error) { return GuardResult.Failure(error.Message); }
                return status;
            }
            GuardResult result = RunWindowsChecks(mode, timeZone, cliArguments, onMonitoringUpdate, studioStopRequested, workspace, manualUpdate);
            bool launching = mode == "Launch" || mode == "LaunchCli";
            bool approvedReader = false;
            bool attemptedRepair = false;
            while (launching && !result.Ok)
            {
                if (studioStopRequested != null && studioStopRequested() && result.ShutdownStatus != "Unconfirmed")
                {
                    if (result.TripId != null) break;
                    result.Ok = true;
                    result.ExitCode = 130;
                    if (String.IsNullOrEmpty(result.ShutdownStatus)) result.ShutdownStatus = "NotAttempted";
                    result.Message = "The managed Claude Code request was cancelled.";
                    break;
                }
                bool needsReader = !approvedReader && NeedsFirewallApproval(result);
                bool needsRepair = !attemptedRepair && result.CanRepair && result.ShutdownStatus != "Unconfirmed" &&
                    (studioStopRequested == null || result.NewProgramCoverageMissing);
                if (!needsReader && !needsRepair) break;
                if (needsReader)
                {
                    approvedReader = true;
                    GuardResult approval = RequestFirewallVerification();
                    if (studioStopRequested != null && studioStopRequested()) continue;
                    if (!approval.Ok)
                    {
                        result.Message = approval.Message;
                        if (studioStopRequested != null) result.ShutdownStatus = "NotAttempted";
                        break;
                    }
                }
                else
                {
                    attemptedRepair = true;
                    GuardResult repair = result.NewProgramCoverageMissing
                        ? RunWindowsChecks("RequestRefresh", null, null, null, studioStopRequested)
                        : null;
                    if (studioStopRequested != null && studioStopRequested()) continue;
                    if ((repair == null || !repair.Ok) && studioStopRequested == null)
                        repair = RequestConfiguration(repair: true);
                    if (repair == null || !repair.Ok)
                    {
                        if (repair != null) result.Message += " " + repair.Message;
                        break;
                    }
                    if (result.ShutdownStatus == "Confirmed" && !result.RetryAfterRepair)
                    {
                        // The user may have been working in the closed session. Update
                        // coverage immediately, but require an explicit launch for a new session.
                        GuardResult status = RunWindowsChecks(mode == "LaunchCli" ? "StatusCli" : "StatusOverview",
                            null, null, null, null);
                        if (status.Ready && status.Firewall == "Effective blocks verified" && status.Route == "VPN route verified")
                        {
                            result.CanRepair = false;
                            result.Firewall = status.Firewall;
                            result.Message += " Windows verified the repaired rules. Start Claude again from Guard.";
                        }
                        break;
                    }
                }
                // Every retry uses a new admission, including the exit and firewall checks.
                if (!result.Ok && !String.IsNullOrEmpty(result.StartupStage)) GuardDiagnostics.Record(mode, result);
                result = RunWindowsChecks(mode, timeZone, cliArguments, onMonitoringUpdate, studioStopRequested, workspace, manualUpdate);
            }
            GuardRunLog.Result(mode + ".Return", result);
            GuardDiagnostics.Record(mode, result);
            return result;
        }

        internal static bool NeedsFirewallApproval(GuardResult result)
        {
            return result != null && result.GuardReason == "firewall-read-denied" &&
                !result.SessionMonitored && !result.AdoptedSession &&
                (String.IsNullOrEmpty(result.ShutdownStatus) || result.ShutdownStatus == "NotAttempted");
        }

        internal static GuardResult RequestFirewallVerification()
        {
            try
            {
                FirewallVerification.EnsureApprovedReader();
                return new GuardResult { Ok = true };
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                return GuardResult.Failure(error.NativeErrorCode == 1223
                    ? "Windows approval for firewall verification was cancelled."
                    : error.Message + " (Windows error " + error.NativeErrorCode + ").");
            }
            catch (Exception error)
            {
                Exception cause = error.GetBaseException();
                if (cause == error)
                    return GuardResult.Failure(error.Message);
                var native = cause as System.ComponentModel.Win32Exception;
                string detail = native == null ? cause.Message :
                    cause.Message + " (Windows error " + native.NativeErrorCode + ").";
                return GuardResult.Failure(error.Message + " " + detail);
            }
        }

        internal static string ReadEffectiveFirewallProof()
        {
            using (var reader = new ApprovedFirewallChecks())
            using (var hash = SHA256.Create())
            {
                // The diagnostic receipt exposes a fixed fingerprint of this live check.
                // The consent reader returns the complete verified scopes to the client.
                byte[] digest = hash.ComputeHash(Encoding.UTF8.GetBytes(reader.Read()));
                return BitConverter.ToString(digest).Replace("-", "").ToLowerInvariant();
            }
        }

        internal sealed class ApprovedFirewallChecks : IDisposable
        {
            private readonly object gate = new object();
            private Runspace session;
            private sealed class SignatureSet
            {
                internal readonly System.Collections.Hashtable Files = new System.Collections.Hashtable(StringComparer.OrdinalIgnoreCase);
                internal readonly Stopwatch Age = Stopwatch.StartNew();
            }
            private SignatureSet signatures = new SignatureSet();
            private System.Threading.Tasks.Task<SignatureSet> refresh;
            private volatile bool closing;

            // Refresh only signed-file receipts outside the live provider loop.
            // Never pass rules, policy, inventory or network observations across requests.
            private SignatureSet RefreshSignatures(string[] paths)
            {
                var next = new SignatureSet();
                try
                {
                    if (closing) return null;
                    using (Runspace isolated = OpenWindowsChecksRunspace(WindowsModuleRoot()))
                    using (PowerShell shell = PowerShell.Create())
                    {
                        isolated.SessionStateProxy.SetVariable("GuardRenewalFiles", next.Files);
                        shell.Runspace = isolated;
                        shell.AddScript(@"param([string[]]$Paths)
$ErrorActionPreference = 'Stop'
$script:GuardSignatureCache = $GuardRenewalFiles
foreach ($file in $Paths) { $null = Test-GuardAnthropicSignature -Path $file }
", false).AddParameter("Paths", paths);
                        Invoke(shell);
                    }
                    return next;
                }
                catch { return null; }
            }

            private System.Collections.Hashtable CurrentSignatures()
            {
                // Keep a single renewal per authorized reader. FileRevision and
                // publisher are rechecked even on the first use of a fresh set.
                if (refresh != null && refresh.IsCompleted)
                {
                    SignatureSet next = refresh.Status == System.Threading.Tasks.TaskStatus.RanToCompletion ? refresh.Result : null;
                    if (refresh.IsFaulted) GC.KeepAlive(refresh.Exception);
                    refresh = null;
                    // An incomplete renewal cannot keep a stale signature alive.
                    signatures = next ?? new SignatureSet();
                }
                if (signatures.Age.ElapsedMilliseconds >= 300000 || signatures.Files.Count > 128)
                    signatures = new SignatureSet();
                if (refresh == null && signatures.Files.Count > 0 && signatures.Age.ElapsedMilliseconds >= 120000)
                {
                    var paths = new string[signatures.Files.Count];
                    signatures.Files.Keys.CopyTo(paths, 0);
                    refresh = System.Threading.Tasks.Task.Run(() => RefreshSignatures(paths));
                }
                return signatures.Files;
            }

            internal string Read()
            {
                lock (gate)
                {
                    if (closing) throw new ObjectDisposedException("ApprovedFirewallChecks");
                    try
                    {
                        if (session == null)
                            session = OpenWindowsChecksRunspace(WindowsModuleRoot());
                        // Private to this approved reader. Each hit requires a fresh file
                        // identity, revision and publisher comparison in ApplicationInventory.
                        session.SessionStateProxy.SetVariable("GuardApprovedSignatureCache", CurrentSignatures());
                        using (PowerShell shell = PowerShell.Create())
                        {
                            shell.Runspace = session;
                            // Inventory, effective profiles, rules and filters are always read anew.
                            shell.AddScript(ReadResource("NativeGuard.ps1"), false).AddParameter("Mode", "VerifyFirewall");
                            Collection<PSObject> values = Invoke(shell);
                            if (values.Count != 1)
                                throw new InvalidOperationException("Windows did not return one firewall verification result.");
                            GuardResult check = ReadResult(values[0]);
                            if (!check.Ok && check.NewProgramCoverageMissing)
                                return FirewallVerification.NewProgramNeedsCoverage;
                            if (!check.Ok || String.IsNullOrEmpty(check.FirewallProof))
                                throw new InvalidOperationException(check.Message);
                            return check.FirewallProof;
                        }
                    }
                    finally
                    {
                        if (closing) CloseSession();
                    }
                }
            }

            public void Dispose()
            {
                closing = true;
                // A timed-out provider call must not keep the consent helper waiting to exit.
                if (!Monitor.TryEnter(gate)) return;
                try { CloseSession(); }
                finally { Monitor.Exit(gate); }
            }

            private void CloseSession()
            {
                if (session == null) return;
                session.Dispose();
                session = null;
            }
        }

        private static string WindowsModuleRoot()
        {
            return Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules");
        }

        private static Runspace OpenWindowsChecksRunspace(string moduleRoot, bool preparedFirewall = false, bool readTaskStatus = true)
        {
            string schedPath = Path.Combine(moduleRoot, "ScheduledTasks", "ScheduledTasks.psd1");
            var modules = new System.Collections.Generic.List<string> { "CimCmdlets", "NetAdapter", "NetTCPIP", "Appx" };
            if (!preparedFirewall) modules.Add("NetSecurity");
            if (readTaskStatus && File.Exists(schedPath)) modules.Add("ScheduledTasks");
            Runspace session = RunspaceFactory.CreateRunspace(CreateSessionState(modules.ToArray()));
            try
            {
                session.Open();
                session.SessionStateProxy.SetVariable("GuardPreparedFirewall", preparedFirewall);
                using (PowerShell shell = PowerShell.Create())
                {
                    shell.Runspace = session;
                    shell.AddScript(ReadResource("NetworkCore.ps1"), false);
                    Invoke(shell);
                    shell.Commands.Clear();
                    shell.AddScript(ReadResource("NativeSession.ps1"), false);
                    Invoke(shell);
                }
                return session;
            }
            catch
            {
                session.Dispose();
                throw;
            }
        }

        private static GuardResult RunWindowsChecks(string mode, string timeZone, string[] cliArguments,
            Action<GuardResult> onMonitoringUpdate, Func<bool> studioStopRequested, string workspace = null, bool manualUpdate = false)
        {
            GuardRunLog.Write("RunWindowsChecks", mode);
            GuardResult result = RunWindowsChecksCore(mode, timeZone, cliArguments, onMonitoringUpdate,
                studioStopRequested, workspace, manualUpdate);
            GuardRunLog.Result(mode + ".Checks", result);
            return result;
        }

        private static GuardResult RunWindowsChecksCore(string mode, string timeZone, string[] cliArguments,
            Action<GuardResult> onMonitoringUpdate, Func<bool> studioStopRequested, string workspace = null, bool manualUpdate = false)
        {
            const string writerName = @"Global\ClaudeGuardNativeFirewallSetup";
            const string desktopSlot = @"Global\ClaudeGuardNativeSession";
            const string studioSlot = @"Global\ClaudeGuardNativeSession-Studio";
            Mutex[] admission = null;
            EventWaitHandle[] conversationGroup = null;
            Stopwatch admissionClock = Stopwatch.StartNew();
            ParallelRun owner = null;
            WorkerVersionLock versionLock = null;
            bool returnToManualOnly = false;
            try
            {
                bool launching = mode == "Launch" || mode == "LaunchCli";
                bool sessionMode = launching || mode == "Adopt";
                bool startup = mode == "StatusStartup" || mode == "StatusEndurance";
                if (startup && (IsElevated() || !IsInstalledConsole() || cliArguments != null || workspace != null))
                    return GuardResult.Failure("The idle diagnostic requires the installed ordinary-user console.");
                bool maintenance = mode == "Refresh" || mode == "RemoveRules";
                if (sessionMode && IsElevated())
                    return RejectBeforeLaunch("Open Guard normally to monitor a Claude session.", studioStopRequested);
                var managed = studioStopRequested == null ? null : studioStopRequested.Target as StudioCliRun;
                bool assistant = mode == "LaunchCli" && managed != null && managed.IsAssistant;
                if (assistant && !SessionProtection.MayPrepareAssistant())
                    return RejectBeforeLaunch(SessionProtection.AssistantHold, studioStopRequested, "capacity");
                if ((mode == "Configure" || mode == "Repair" || maintenance) && !IsElevated())
                    return GuardResult.Failure("Firewall setup requires administrator approval.");
                if (mode == "Refresh" && !IsInstalledConsole())
                    return GuardResult.Failure("Run background refresh through the installed Native Guard " + VersionText + " console.");
                // A protected job already validates the effective store and application
                // inventory. Do not race a full administrative inventory against that
                // bounded read. This is a scheduling result, never admission evidence.
                bool scheduled = mode == "Refresh" && IsBackgroundSession();
                if (scheduled)
                {
                    if (GuardMutex.HasConversationGroup(studioSlot))
                        return DeferredMaintenance();
                    Mutex[] idle = GuardMutex.EnterSession(writerName, new[] { desktopSlot, studioSlot }, 0, null);
                    if (idle == null) return DeferredMaintenance();
                    GuardMutex.Release(idle);
                }
                if (sessionMode || startup || mode == "StatusMonitor" || mode == "RemoveRules")
                {
                    if (launching)
                    {
                        admission = GuardMutex.EnterConversation(writerName, desktopSlot, studioSlot, ParallelRun.GroupIdentity,
                            mode == "LaunchCli", ParallelRun.CliSlotCount, GuardMutex.ForegroundWaitMs, studioStopRequested,
                            ParallelRun.HasVerifiedGroupOwner,
                            index => owner = new ParallelRun(index < 0 ? "Desktop" : ParallelRun.CliRole(index)),
                            out conversationGroup, manualUpdate);
                    }
                    else if (sessionMode || startup || mode == "StatusMonitor")
                    {
                        // The diagnostic takes the same idle-only slots as an observer.
                        // It cannot run over a client's live coverage checks.
                        admission = GuardMutex.EnterSession(writerName, new[] { desktopSlot, studioSlot }, 0, null);
                    }
                    else
                    {
                        Mutex writer = GuardMutex.TryEnter(writerName, 0);
                        if (writer != null) admission = new[] { writer };
                    }
                    if (admission == null)
                    {
                        if (studioStopRequested != null && studioStopRequested())
                            return new GuardResult { Ok = true, ExitCode = 130, ShutdownStatus = "NotAttempted",
                                Message = "The managed Claude Code request was cancelled before launch." };
                        return RejectBeforeLaunch(launching
                            ? "The requested Guard slot or firewall writer is occupied, or another Guard build or installation is active."
                            : "The requested Guard slot or firewall writer is occupied.", studioStopRequested, "capacity");
                    }
                }

                if (manualUpdate)
                {
                    if (mode != "Launch" || !IsInstalledConsole() || IsElevated() || admission == null)
                        return GuardResult.Failure("Manual updates require a separate guarded Desktop session.");
                    GuardUpdates.BeginManual();
                    returnToManualOnly = true;
                }
                else if (sessionMode)
                {
                    versionLock = GuardUpdates.Protect(mode == "Launch");
                }
                string moduleRoot = WindowsModuleRoot();
                bool preparedFirewall = (sessionMode || mode.StartsWith("Status", StringComparison.Ordinal)) && !IsElevated();
                if (preparedFirewall) PreparedFirewallReader.Start();
                using (SessionProtection protection = startup ? SessionProtection.CreateObservation() :
                    assistant ? SessionProtection.CreateAssistant() :
                    (sessionMode || mode == "StatusMonitor") ? new SessionProtection() : null)
                using (SessionFirewall firewall = (sessionMode || startup) ? new SessionFirewall(protection) : null)
                using (Runspace session = OpenWindowsChecksRunspace(moduleRoot, preparedFirewall,
                    mode != "LaunchCli" || onMonitoringUpdate != null))
                {
                    using (PowerShell shell = PowerShell.Create())
                    {
                        shell.Runspace = session;
                        shell.AddScript(ReadResource("NativeGuard.ps1"), false).AddParameter("Mode", mode);
                        if (scheduled) shell.AddParameter("ScheduledMaintenance", true);
                        if (mode == "RequestRefresh")
                            shell.AddParameter("RefreshConsolePath", GetCurrentRefreshConsole());
                        if (launching) shell.AddParameter("AdmissionClock", admissionClock);
                        if (!String.IsNullOrEmpty(timeZone))
                            shell.AddParameter("TimeZoneId", timeZone);
                        if (owner != null) shell.AddParameter("ParallelOwner", owner);
                        if (protection != null)
                        {
                            // The owner confirms shutdown separately. Both stages are
                            // recorded before the GUI receives their advisory event.
                            if (!startup) protection.Alert = delegate(string shutdown)
                            {
                                GuardRunLog.Write("SessionProtection.Alert", shutdown + " " + protection.ProtectionTrip
                                + " " + protection.InterruptedStep);
                            try { return GuardDiagnostics.RecordTrip(mode, protection, shutdown); }
                                finally { GuardAlert.PublishTrip(); }
                            };
                            shell.AddParameter("Protection", protection);
                        if (firewall != null) shell.AddParameter("FirewallMonitor", firewall);
                        }
                        if (workspace != null)
                        {
                            if (mode != "LaunchCli" || IsElevated())
                                return RejectBeforeLaunch("Only an ordinary guarded CLI can use a project directory.", studioStopRequested);
                            if (protection == null)
                                return RejectBeforeLaunch("A protected workspace requires a live session monitor.", studioStopRequested);
                            protection.BindWorkspace(workspace);
                            shell.AddParameter("CliDirectory", CliWorkspace.ResolveLocalDirectory(workspace));
                        }
                        if (cliArguments != null)
                            shell.AddParameter("CliArguments", cliArguments);
                        if (onMonitoringUpdate != null)
                            shell.AddParameter("OnMonitoringStarted",
                                new Action<PSObject>(value => { var snapshot = ReadResult(value); GuardRunLog.Result("Publish-GuardMonitoring", snapshot); onMonitoringUpdate(snapshot); }));
                        if (studioStopRequested != null)
                            shell.AddParameter("StudioStopRequested", studioStopRequested);
                        Collection<PSObject> values;
                        try { values = Invoke(shell); }
                        finally
                        {
                            if (startup)
                            {
                                Console.WriteLine("SUMMARY " + protection.TimingSummary());
                                if (protection.Failure != null)
                                    Console.WriteLine("TRIP " + protection.ProtectionTrip + " " + protection.InterruptedStep + " " + protection.PreparedResult);
                            }
                            else if (protection != null) GuardDiagnostics.RecordMonitorSummary(mode, protection);
                        }
                        if (values.Count != 1)
                            return GuardResult.Failure("The network check did not return one status result.");
                        GuardResult answer = ReadResult(values[0]);
                        if (protection != null && !answer.Ok && protection.TripId != null)
                        {
                            GuardDiagnostics.ApplyMonitorTrip(answer, protection);
                            answer.TripLogged = protection.TripLogged;
                        }
                        return answer;
                    }
                }
            }
            catch (Exception error)
            {
                GuardRunLog.Error(mode + ".RunWindowsChecks", error);
                return GuardResult.Failure(error.Message);
            }
            finally
            {
                try
                {
                    if (owner != null) owner.Dispose();
                }
                finally
                {
                    try
                    {
                        if (versionLock != null) versionLock.Dispose();
                        if (returnToManualOnly) GuardUpdates.EndManual();
                    }
                    finally
                    {
                        try { GuardMutex.Release(admission); }
                        finally { if (conversationGroup != null) foreach (EventWaitHandle handle in conversationGroup) handle.Dispose(); }
                    }
                }

            }
        }

        private static bool IsBackgroundSession()
        {
            using (Process current = Process.GetCurrentProcess()) return current.SessionId == 0;
        }

        private static GuardResult DeferredMaintenance()
        {
            return new GuardResult { Ok = true, Ready = false, ExitCode = 0,
                Firewall = "Not checked", GuardReason = "maintenance-deferred",
                Message = "Guard is busy. Background maintenance will retry on its next scheduled run." };
        }

        private static GuardResult RejectBeforeLaunch(string message, Func<bool> studioStopRequested, string reason="policy")
        {
            GuardResult result = GuardResult.Failure(message);
            result.GuardReason=reason;
            result.StartupStage = reason == "capacity" ? "Admission" : "Policy";
            if (studioStopRequested != null) result.ShutdownStatus = "NotAttempted";
            return result;
        }

        private static GuardResult ReadResult(PSObject result)
        {
            return new GuardResult
            {
                Ok = ReadProperty<bool>(result, "Ok"),
                GuardReason=ReadOptionalProperty<string>(result,"GuardReason",""),
                FirewallProof = ReadOptionalProperty<string>(result, "FirewallProof", ""),
                FirewallReaderProcessId = ReadOptionalProperty<int>(result, "FirewallReaderProcessId", 0),
                Ready = ReadProperty<bool>(result, "Ready"),
                CanConfigure = ReadProperty<bool>(result, "CanConfigure"),
                CanRepair = ReadProperty<bool>(result, "CanRepair"),
                FirewallSetupReason = ReadOptionalProperty<string>(result, "FirewallSetupReason", ""),
                NewProgramCoverageMissing = ReadOptionalProperty<bool>(result, "NewProgramCoverageMissing", false),
                RetryAfterRepair = ReadOptionalProperty<bool>(result, "RetryAfterRepair", false),
                Route = ReadProperty<string>(result, "Route"),
                Firewall = ReadProperty<string>(result, "Firewall"),
                Claude = ReadProperty<string>(result, "Claude"),
                Message = ReadProperty<string>(result, "Message"),
                ExitCode = ReadProperty<int>(result, "ExitCode"),
                VpnName = ReadOptionalProperty<string>(result, "VpnName", ""),
                BlockedAdapterCount = ReadOptionalProperty<int>(result, "BlockedAdapterCount", 0),
                ProtectedTargetCount = ReadOptionalProperty<int>(result, "ProtectedTargetCount", 0),
                DesktopReady = ReadOptionalProperty<bool>(result, "DesktopReady", false),
                CliReady = ReadOptionalProperty<bool>(result, "CliReady", false),
                CliDiscovery = ReadOptionalProperty<string>(result, "CliDiscovery", ""),
                ProxyIssue = ReadOptionalProperty<string>(result, "ProxyIssue", "None"),
                ExitStatus = ReadOptionalProperty<string>(result, "ExitStatus", "Not checked"),
                ExitFailureStage = ReadOptionalProperty<string>(result, "ExitFailureStage", ""),
                ProtectionTrip = ReadOptionalProperty<string>(result, "ProtectionTrip", ""),
                ExitProbeAttempts = ReadOptionalProperty<int>(result, "ExitProbeAttempts", 0),
                ExitAttemptHistory = ReadOptionalProperty<string>(result, "ExitAttemptHistory", ""),
                ExitAttemptTiming = ReadOptionalProperty<string>(result, "ExitAttemptTiming", ""),
                AdmissionTiming = ReadOptionalProperty<string>(result, "AdmissionTiming", ""),
                StartupStage = ReadOptionalProperty<string>(result, "StartupStage", ""),
                ProcessIdentityFailure = ReadOptionalProperty<bool>(result, "ProcessIdentityFailure", false),
                ShutdownStatus = ReadOptionalProperty<string>(result, "ShutdownStatus", ""),
                TimeZoneStatus = ReadOptionalProperty<string>(result, "TimeZoneStatus", ""),
                RegionalStatus = ReadOptionalProperty<string>(result, "RegionalStatus", "Not checked"),
                RegionalMessage = ReadOptionalProperty<string>(result, "RegionalMessage", ""),
                WindowsDisplayLanguage = ReadOptionalProperty<string>(result, "WindowsDisplayLanguage", ""),
                WindowsUiResourceLanguage = ReadOptionalProperty<string>(result, "WindowsUiResourceLanguage", ""),
                WindowsHomeLocation = ReadOptionalProperty<string>(result, "WindowsHomeLocation", ""),
                WindowsTimeZone = ReadOptionalProperty<string>(result, "WindowsTimeZone", ""),
                ExitTimeZone = ReadOptionalProperty<string>(result, "ExitTimeZone", ""),
                ExitIp = ReadOptionalProperty<string>(result, "ExitIp", ""),
                ExitMaskedIp = ReadOptionalProperty<string>(result, "ExitMaskedIp", ""),
                ExitCountry = ReadOptionalProperty<string>(result, "ExitCountry", ""),
                ExitColo = ReadOptionalProperty<string>(result, "ExitColo", ""),
                CheckedUtc = ReadOptionalProperty<string>(result, "CheckedUtc", ""),
                ExitCheckedUtc = ReadOptionalProperty<string>(result, "ExitCheckedUtc", ""),
                RefreshTaskState = ReadOptionalProperty<string>(result, "RefreshTaskState", "Not checked"),
                DesktopAutoStart = ReadOptionalProperty<bool>(result, "DesktopAutoStart", false),
                DesktopAutoStartChecked = ReadOptionalProperty<bool>(result, "DesktopAutoStartChecked", false),
                VerifiedStudioOnly = ReadOptionalProperty<bool>(result,"VerifiedStudioOnly",false),
                VerifiedDesktopSession = ReadOptionalProperty<bool>(result,"VerifiedDesktopSession",false),
                DesktopWindowPaths = ReadOptionalProperty<string[]>(result, "DesktopWindowPaths", null),
                RunningClaudeCount = ReadOptionalProperty<int>(result, "RunningClaudeCount", 0),
                SessionMonitored = ReadOptionalProperty<bool>(result, "SessionMonitored", false),
                AdoptedSession = ReadOptionalProperty<bool>(result, "AdoptedSession", false)
            };
        }

        private static bool IsInstalledConsole()
        {
            string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Claude Guard Native", DisplayVersion, "ClaudeGuardNativeConsole.exe");
            return String.Equals(Application.ExecutablePath, installed, StringComparison.OrdinalIgnoreCase);
        }

        internal static string GetCurrentRefreshConsole()
        {
            string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Claude Guard Native");
            string directory = Path.Combine(root, DisplayVersion);
            string console = Path.Combine(directory, "ClaudeGuardNativeConsole.exe");
            string gui = Path.Combine(directory, "ClaudeGuardNative.exe");
            if (!IsInstalledConsole() && !String.Equals(Application.ExecutablePath, gui, StringComparison.OrdinalIgnoreCase))
                return null;
            if (!File.Exists(console)) return null;
            foreach (string path in new[] { root, directory, console })
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return null;
            return console;
        }

        internal static string FindSiblingConsole()
        {
            string folder = Path.GetDirectoryName(Application.ExecutablePath);
            if (String.IsNullOrEmpty(folder))
                return null;
            string[] candidates = new[]
            {
                Path.Combine(folder, "ClaudeGuardNativeConsole-" + VersionText + "-x64.exe"),
                Path.Combine(folder, "ClaudeGuardNativeConsole.exe")
            };
            foreach (string candidate in candidates)
            {
                if (File.Exists(candidate))
                    return candidate;
            }
            return null;
        }


        private const string LogonRunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string TrayRunName = "Claude Guard Tray";

        internal static bool ShouldMigrateTray(string command, string installRoot, Version nextVersion, object approval)
        {
            if (String.IsNullOrEmpty(command)) return false;
            Match match = Regex.Match(command,
                @"\A""" + Regex.Escape(installRoot + "\\") + @"([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)\\ClaudeGuardNative\.exe""\z",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            Version previous;
            if (!match.Success || !Version.TryParse(match.Groups[1].Value, out previous) ||
                match.Groups[1].Value != previous.ToString() || previous >= nextVersion) return false;
            // Explorer's Run approval remains under the same value name. Skip disabled or unknown states.
            if (approval == null) return true;
            byte[] state = approval as byte[];
            if (state == null || state.Length != 12 || (state[0] != 2 && state[0] != 6)) return false;
            for (int index = 1; index < state.Length; index++)
                if (state[index] != 0) return false;
            return true;
        }

        internal static void MigrateTrayAtLogon()
        {
            string installRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Claude Guard Native");
            string gui = Path.Combine(installRoot, VersionText, "ClaudeGuardNative.exe");
            if (!File.Exists(gui)) return;
            try
            {
                using (Mutex mutex = GuardMutex.TryEnter(@"Global\ClaudeGuardNativeInstallation", 0))
                {
                    if (mutex == null) return;
                    try
                    {
                        using (RegistryKey run = Registry.CurrentUser.OpenSubKey(LogonRunKey, true))
                        using (RegistryKey approved = Registry.CurrentUser.OpenSubKey(
                            @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", false))
                        {
                            if (run == null) return;
                            string current = run.GetValue(TrayRunName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            if (ShouldMigrateTray(current, installRoot, new Version(VersionText),
                                approved == null ? null : approved.GetValue(TrayRunName)) &&
                                run.GetValueKind(TrayRunName) == RegistryValueKind.String)
                                run.SetValue(TrayRunName, "\"" + gui + "\"", RegistryValueKind.String);
                        }
                    }
                    finally { mutex.ReleaseMutex(); }
                }
            }
            catch (UnauthorizedAccessException) { }
            catch (System.Security.SecurityException) { }
            catch (IOException) { }
            catch (WaitHandleCannotBeOpenedException) { }
        }

        // Windows starts the windowless GUI entry in this user's interactive session.
        // Portable copies and administrative maintenance processes never register themselves.
        internal static void RememberPrewarmAtLogon(bool migrateTray = false)
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Claude Guard Native", VersionText);
            string gui = Path.Combine(directory, "ClaudeGuardNative.exe");
            if ((!String.Equals(Application.ExecutablePath, gui, StringComparison.OrdinalIgnoreCase) && !IsInstalledConsole()) ||
                !File.Exists(gui)) return;
            try
            {
                using (var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                {
                    const string name = "Claude Guard Prewarm";
                    string value = "\"" + gui + "\" --prewarm";
                    if (key != null && !String.Equals(key.GetValue(name) as string, value, StringComparison.OrdinalIgnoreCase))
                        key.SetValue(name, value, Microsoft.Win32.RegistryValueKind.String);
                }
                if (migrateTray) MigrateTrayAtLogon();
            }
            catch (UnauthorizedAccessException) { }
            catch (System.Security.SecurityException) { }
            catch (IOException) { }
        }

        internal static string RunElevatedConsoleMaintenance(string consolePath, string arguments)
        {
            try
            {
                var start = new ProcessStartInfo(consolePath, arguments)
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WorkingDirectory = Path.GetDirectoryName(consolePath) ?? Environment.SystemDirectory
                };
                using (Process worker = Process.Start(start))
                {
                    if (worker == null)
                        return UiStrings.T("Windows did not start the maintenance command.", "Windows 未能启动维护命令。");
                    worker.WaitForExit();
                    return worker.ExitCode == 0
                        ? UiStrings.T("Maintenance command completed successfully (" + arguments + ").", "维护操作已完成（" + arguments + "）。")
                        : UiStrings.T("Maintenance command exited with code " + worker.ExitCode + ". Run it in an elevated terminal to inspect full output.",
                            "维护命令返回非零退出码（" + worker.ExitCode + "），请在管理员终端执行以查看详细日志。");
                }
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                if (error.NativeErrorCode == 1223)
                    return UiStrings.T("Administrator approval was cancelled.", "已取消管理员授权。");
                return error.Message;
            }
            catch (Exception error)
            {
                return error.Message;
            }
        }

        internal static string RunConsoleReadOnly(string consolePath, string arguments)
        {
            try
            {
                var start = new ProcessStartInfo(consolePath, arguments)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    WorkingDirectory = Path.GetDirectoryName(consolePath) ?? Environment.SystemDirectory
                };
                using (Process worker = Process.Start(start))
                {
                    if (worker == null)
                        return UiStrings.T("Could not start console verification.", "无法启动控制台校验。");
                    string stdout = worker.StandardOutput.ReadToEnd().Trim();
                    string stderr = worker.StandardError.ReadToEnd().Trim();
                    worker.WaitForExit();
                    string combined = String.IsNullOrEmpty(stdout) ? stderr : (String.IsNullOrEmpty(stderr) ? stdout : stdout + Environment.NewLine + stderr);
                    return String.IsNullOrEmpty(combined)
                        ? UiStrings.T("Verification exited with code " + worker.ExitCode + ".", "校验已结束，退出码 " + worker.ExitCode + "。")
                        : combined;
                }
            }
            catch (Exception error)
            {
                return error.Message;
            }
        }


        internal static GuardResult RequestConfiguration(string statusMode = "Status", bool repair = false)
        {

            string operation = repair ? "repair" : "setup";
            try
            {
                if (IsElevated())
                    return Run(repair ? "Repair" : "Configure");
                string sid;
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                    sid = identity.User.Value;
                string command = repair ? "--repair-admin " : "--configure-admin ";
                var start = new ProcessStartInfo(Application.ExecutablePath, command + sid)
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WorkingDirectory = Environment.SystemDirectory
                };
                using (Process worker = Process.Start(start))
                {
                    if (worker == null)
                        return GuardResult.Failure("Windows did not start firewall " + operation + ".");
                    worker.WaitForExit();
                    if (worker.ExitCode != 0)
                        return GuardResult.Failure("Firewall " + operation + " did not complete. Check local protection again.");
                }
                return repair ? new GuardResult { Ok = true } : Run(statusMode);
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                return GuardResult.Failure(error.NativeErrorCode == 1223
                    ? "Firewall " + operation + " was cancelled." : error.Message);
            }
            catch (Exception error)
            {
                return GuardResult.Failure(error.Message);
            }
        }
    }

    internal static class Program
    {
#if !GUARD_CONSOLE
        // The first dashboard holds one local pipe. A second copy can only
        // request the existing dashboard or the ordinary guarded shortcut.
        // No paths, user data, exit instructions or grants cross this channel.
        private sealed class DashboardChannel : IDisposable
        {
            [DllImport("kernel32.dll")]
            private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint id);
            [DllImport("kernel32.dll")]
            private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint id);
            [DllImport("advapi32.dll", SetLastError = true)]
            private static extern bool OpenProcessToken(IntPtr process, uint rights, out IntPtr token);
            [DllImport("advapi32.dll", SetLastError = true)]
            private static extern bool GetTokenInformation(IntPtr token, int informationClass,
                out int value, int size, out int returned);
            [DllImport("kernel32.dll")]
            private static extern bool CloseHandle(IntPtr handle);
            [DllImport("user32.dll")]
            private static extern bool AllowSetForegroundWindow(uint process);

            private readonly string name;
            private readonly SecurityIdentifier user;
            private readonly int session;
            private readonly NamedPipeServerStream server;
            private GuardMainWindow window;
            private volatile bool closing;

            internal DashboardChannel()
            {
                using (var identity = WindowsIdentity.GetCurrent()) user = identity.User;
                using (var process = Process.GetCurrentProcess()) session = process.SessionId;
                if (user == null || session <= 0 || GuardEngine.IsElevated())
                    throw new UnauthorizedAccessException();
                name = "ClaudeGuard.Dashboard." + GuardEngine.DisplayVersion + "." + user.Value + "." + session;
                var acl = new PipeSecurity();
                acl.SetAccessRuleProtection(true, false);
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                    PipeAccessRights.FullControl, AccessControlType.Deny));
                acl.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
                try
                {
                    server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous, 256, 256, acl);
                }
                catch (IOException) { server = null; }
                catch (UnauthorizedAccessException) { server = null; }
            }

            internal bool Primary { get { return server != null; } }

            private bool KnownPeer(PipeStream pipe, bool receiving)
            {
                uint pid;
                bool identified = receiving ? GetNamedPipeClientProcessId(pipe.SafePipeHandle, out pid) :
                    GetNamedPipeServerProcessId(pipe.SafePipeHandle, out pid);
                if (!identified || pid == 0 || pid > Int32.MaxValue) return false;
                using (var peer = Process.GetProcessById((int)pid))
                {
                    IntPtr token;
                    if (peer.SessionId != session || peer.HasExited ||
                        !String.Equals(peer.MainModule.FileName, Application.ExecutablePath, StringComparison.OrdinalIgnoreCase))
                        return false;
                    // Query only. WindowsPrincipal.IsInRole may try to duplicate
                    // a primary token, which is forbidden on a query handle.
                    const uint query = 8;
                    if (!OpenProcessToken(peer.Handle, query, out token))
                        throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                    try
                    {
                        const int tokenElevation = 20;
                        int elevated, bytes;
                        if (!GetTokenInformation(token, tokenElevation, out elevated, sizeof(int), out bytes))
                            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                        if (bytes != sizeof(int) || elevated != 0) return false;
                        using (var identity = new WindowsIdentity(token))
                        {
                            var groups = identity.Groups;
                            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                            if (!user.Equals(identity.User) || groups == null ||
                                groups.Contains(administrators) || peer.HasExited) return false;
                        }
                    }
                    finally { CloseHandle(token); }
                    if (!receiving) AllowSetForegroundWindow(pid);
                    GuardRunLog.Write("Dashboard.Peer", receiving ? "Client verified" : "Server verified");
                    return true;
                }
            }

            private static int ReadSignal(PipeStream pipe, int timeout)
            {
                byte[] one = new byte[1];
                IAsyncResult pending = pipe.BeginRead(one, 0, 1, null, null);
                if (!pending.AsyncWaitHandle.WaitOne(timeout)) return -1;
                return pipe.EndRead(pending) == 1 ? one[0] : -1;
            }

            internal bool Forward(bool launch)
            {
                using (var client = new NamedPipeClientStream(".", name, PipeDirection.InOut,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
                {
                    client.Connect(1800);
                    if (!KnownPeer(client, false)) return false;
                    byte signal = launch ? (byte)2 : (byte)1;
                    client.WriteByte(signal);
                    bool accepted = ReadSignal(client, 4500) == signal;
                    GuardRunLog.Write("Dashboard.Forward", accepted ? "Acknowledged" : "No reply");
                    return accepted;
                }
            }

            internal void Listen(GuardMainWindow dashboard)
            {
                if (window != null) return;
                window = dashboard;
                server.BeginWaitForConnection(Receive, null);
            }

            private void Receive(IAsyncResult pending)
            {
                try
                {
                    server.EndWaitForConnection(pending);
                    if (closing || !KnownPeer(server, true)) return;
                    int signal = ReadSignal(server, 1200);
                    if ((signal != 1 && signal != 2) || closing || window.Dispatcher.HasShutdownStarted) return;
                    window.Dispatcher.BeginInvoke(new Action(delegate { window.ReceiveShortcut(signal == 2); }));
                    server.WriteByte((byte)signal);
                    // Give the peer a bounded chance to consume the acknowledgement.
                    ReadSignal(server, 500);
                }
                catch (IOException e) { GuardRunLog.Error("Dashboard.Receive", e); }
                catch (InvalidOperationException e) { GuardRunLog.Error("Dashboard.Receive", e); }
                catch (UnauthorizedAccessException e) { GuardRunLog.Error("Dashboard.Receive", e); }
                catch (ArgumentException e) { GuardRunLog.Error("Dashboard.Receive", e); }
                catch (System.ComponentModel.Win32Exception e) { GuardRunLog.Error("Dashboard.Receive", e); }
                catch (System.Security.SecurityException e) { GuardRunLog.Error("Dashboard.Receive", e); }
                finally
                {
                    if (!closing)
                    {
                        try
                        {
                            // A peer that closed its end leaves a broken connection.
                            // Disconnect also resets that state for the next shortcut.
                            server.Disconnect();
                        }
                        catch (IOException) { }
                        catch (InvalidOperationException) { }
                        try
                        {
                            if (!closing) server.BeginWaitForConnection(Receive, null);
                        }
                        catch (IOException) { }
                        catch (InvalidOperationException) { }
                    }
                }
            }

            public void Dispose()
            {
                closing = true;
                if (server != null) server.Dispose();
            }
        }

        private static int ShowDashboard(bool autoLaunchDesktop)
        {
            GuardRunLog.Write("ShowDashboard", autoLaunchDesktop ? "LaunchDesktop" : "Open");
            DashboardChannel channel;
            try
            {
                channel = new DashboardChannel();
                if (!channel.Primary)
                {
                    using (channel)
                        if (channel.Forward(autoLaunchDesktop)) return 0;
                    return DashboardUnavailable();
                }
            }
            catch (IOException e) { GuardRunLog.Error("Dashboard.Connect", e); return DashboardUnavailable(); }
            catch (InvalidOperationException e) { GuardRunLog.Error("Dashboard.Connect", e); return DashboardUnavailable(); }
            catch (UnauthorizedAccessException e) { GuardRunLog.Error("Dashboard.Connect", e); return DashboardUnavailable(); }
            catch (ArgumentException e) { GuardRunLog.Error("Dashboard.Connect", e); return DashboardUnavailable(); }
            catch (System.ComponentModel.Win32Exception e) { GuardRunLog.Error("Dashboard.Connect", e); return DashboardUnavailable(); }
            catch (System.Security.SecurityException e) { GuardRunLog.Error("Dashboard.Connect", e); return DashboardUnavailable(); }
            catch (TimeoutException e) { GuardRunLog.Error("Dashboard.Connect", e); return DashboardUnavailable(); }
            using (channel)
            {
                if (!GuardEngine.IsElevated())
                {
                    GuardEngine.RememberPrewarmAtLogon();
                    PreparedFirewallReader.Start();
                }
                GuardMainWindow.IdentifyDashboard();
                var wpfApp = new System.Windows.Application();
                var guardWindow = new GuardMainWindow(autoLaunchDesktop);
                guardWindow.Loaded += delegate { channel.Listen(guardWindow); };
                using (GuardAlert.Listen(GuardMainWindow.SignalProtectionTrip))
                    wpfApp.Run(guardWindow);
            }
            return 0;
        }

        private static int DashboardUnavailable()
        {
            OrbitForms.Show(UiStrings.T("Open Guard normally from your Windows desktop. If Guard is running, use its tray icon.",
                "\u8bf7\u4ece Windows \u684c\u9762\u6b63\u5e38\u6253\u5f00 Guard\u3002\u5982\u679c Guard \u5df2\u5728\u8fd0\u884c\uff0c\u8bf7\u7528\u6258\u76d8\u56fe\u6807\u6253\u5f00\u3002"),
                "Claude Guard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 1;
        }
#endif

        // Reject network paths, device names and filesystem redirects.
        internal static bool LocalDriveDirectory(string path)
        {
            try
            {
                if (String.IsNullOrEmpty(path) || !Regex.IsMatch(path, @"\A[A-Za-z]:\\") ||
                    path.IndexOf(':', 2) >= 0) return false;
                var current = new DirectoryInfo(path);
                if (!String.Equals(current.FullName, path, StringComparison.OrdinalIgnoreCase) ||
                    new DriveInfo(current.Root.FullName).DriveType != DriveType.Fixed) return false;
                for (; current != null; current = current.Parent)
                    if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                return true;
            }
            catch (Exception) { return false; }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            Environment.SetEnvironmentVariable("PSModuleAnalysisCachePath", "NUL");
            if (args.Length == 1 && args[0] == "--prewarm-worker")
                return PreparedFirewallReader.RunWorker();
            if (args.Length == 1 && args[0] == "--prewarm")
            {
                if (GuardEngine.IsElevated()) return 1;
                GuardEngine.RememberPrewarmAtLogon(migrateTray: true);
                PreparedFirewallReader.StartAndDispatch();
                return 0;
            }
            if (args.Length == 1 && args[0] == "--prewarm-status")
                return PreparedFirewallReader.Ready() ? 0 : 1;
            if (args.Length == 1 && args[0] == "--stop-prewarm")
                return PreparedFirewallReader.Stop() ? 0 : 1;
            if (args.Length == 2 && args[0] == "--verify-firewall-admin")
            {
                using (var reader = new GuardEngine.ApprovedFirewallChecks())
                    return FirewallVerification.RunApprovedReader(args[1], reader.Read);
            }
            GuardRunLog.Begin();
            int processCode = 1;
            try
            {
                processCode = Dispatch(args);
                return processCode;
            }
            catch (Exception error)
            {
                GuardRunLog.Error("Program.Main", error);
                throw;
            }
            finally { GuardRunLog.Finish(processCode); }
        }

        private static int Dispatch(string[] args)
        {
            if (args.Length == 2 && args[0] == "--status-json")
            {
                GuardResult result = GuardEngine.Run("Status");
                try
                {
                    string destination = Path.GetFullPath(args[1]);
                    if (!String.Equals(destination, args[1], StringComparison.OrdinalIgnoreCase) ||
                        !LocalDriveDirectory(Path.GetDirectoryName(destination)) || destination.IndexOf(':', 2) >= 0) return 1;
                    using (var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write))
                    using (var writer = new StreamWriter(file, new UTF8Encoding(false)))
                        writer.Write(new JavaScriptSerializer().Serialize(result));
                    return result.Ok ? 0 : 1;
                }
                catch (IOException) { return 2; }
                catch (UnauthorizedAccessException) { return 2; }
            }
            if (args.Length == 2 && (args[0] == "--configure-admin" || args[0] == "--repair-admin"))
            {
                bool repair = args[0] == "--repair-admin";
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    if (!GuardEngine.IsElevated() || identity.User.Value != args[1])
                    {
                        OrbitForms.Show("Approve this firewall change using the same Windows account that runs Claude.",
                            "Claude Guard Native", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return 1;
                    }
                }
                GuardResult result = GuardEngine.Run(repair ? "Repair" : "Configure");
#if GUARD_CONSOLE
                Console.Error.WriteLine(result.Message);
#else
                if (!repair || !result.Ok)
                    OrbitForms.Show(result.Message, "Claude Guard Native", MessageBoxButtons.OK,
                        result.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
#endif
                return result.Ok ? 0 : 1;
            }
            if (args.Length > 0 && args[0] == "--dns-admin")
                return DnsSettingsWindow.RunAdmin(args);
#if GUARD_CONSOLE
            return RunConsole(args);
#else
            bool regional = args.Length == 1 && args[0] == "--region";
            bool autoLaunchDesktop = args.Length == 1 && args[0] == "--launch-desktop";
            if (args.Length != 0 && !regional && !autoLaunchDesktop)
                return 2;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (regional)
            {
                using (var window = new RegionalSettingsWindow())
                {
                    using (System.Drawing.Icon appIcon = AppIcons.CreateTrayIcon(GuardIconState.Ready))
                    {
                        window.Icon = appIcon;
                        window.StartPosition = FormStartPosition.CenterScreen;
                        window.ShowInTaskbar = true;
                        Application.Run(window);
                    }
                }
                return 0;
            }
            return ShowDashboard(autoLaunchDesktop);
#endif
        }

#if GUARD_CONSOLE
        private static int RunConsole(string[] args)
        {
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--help"))
                return PrintUsage(0);
            if (args[0] == "--status" && (args.Length == 1 || (args.Length == 2 && args[1] == "--cli")))
            {
                GuardResult result = GuardEngine.Run(args.Length == 2 ? "StatusCli" : "Status");
                Console.WriteLine(new JavaScriptSerializer().Serialize(result));
                return result.Ready ? 0 : 1;
            }
            if (args[0] == "--observe-startup" && args.Length == 1) return GuardEngine.ObserveStartup();
            if (args[0] == "--observe-monitor" && args.Length == 1) return GuardEngine.ObserveStartup(true);
            if (args.Length == 1 && args[0] == "--restore-updates") return GuardUpdates.Restore();
            if (args.Length == 2 && args[0] == "--updates-restore-admin") return GuardUpdates.RestoreAdmin(args[1]);
            if (args.Length == 2 && (args[0] == "--updates-manual-admin" || args[0] == "--updates-protect-admin"))
                return GuardUpdates.Admin(args[1], args[0] == "--updates-manual-admin");
            if (args.Length == 1 && (args[0] == "--protect-updates" || args[0] == "--update-state"))
                return GuardUpdates.Inspect(args[0] == "--protect-updates");
            if (args.Length == 5 && args[0] == "--desktop-maintenance-admin")
                return DesktopMaintenance.Admin(args[1], args[2], args[3], args[4]);
            if (args.Length == 1 && args[0] == "--manual-desktop-update")
                return DesktopMaintenance.Command("update");
            if (args.Length == 1 && args[0] == "--check-desktop-update")
                return DesktopMaintenance.Command("check");
            if (args.Length == 1 && (args[0] == "--desktop-auto-on" || args[0] == "--desktop-auto-off"))
                return DesktopMaintenance.Command(args[0] == "--desktop-auto-on" ? "allow" : "pause");
            if (args[0] == "--verify-local-monitor" && args.Length == 1)
            {
                if (GuardEngine.IsElevated() || !GuardEngine.InstalledForMonitorCheck()) return 2;
                GuardResult measured = GuardEngine.Run("StatusMonitor");
                Console.WriteLine(new JavaScriptSerializer().Serialize(new { measured.Ok, measured.Message }));
                return measured.Ok ? 0 : 1;
            }
            if (args[0] == "--check-exit")
                return RunExitCheck(args);
            if (args[0] == "--stop-claude" && args.Length == 1)
                return Report(GuardEngine.Run("StopClaude"));
            if (args[0] == "--configure" && (args.Length == 1 || (args.Length == 2 && args[1] == "--cli")))
                return Report(GuardEngine.RequestConfiguration(args.Length == 2 ? "StatusCli" : "Status"));
            if (args[0] == "--refresh" && args.Length == 1)
                return Report(GuardEngine.Run("Refresh"));
            if (args[0] == "--remove-rules" && args.Length == 1)
                return Report(GuardEngine.Run("RemoveRules"));
            if (args[0] == "--verify-package" && args.Length == 1)
                return RunMaintenance("ValidatePackage", false, false);
            if (args[0] == "--install" && (args.Length == 1 || (args.Length == 2 && args[1] == "--enable-refresh")))
                return RunMaintenance("Install", args.Length == 2, false);
            if (args[0] == "--disable-refresh" && args.Length == 1)
                return RunMaintenance("DisableRefresh", false, false);
            if (args[0] == "--uninstall" && (args.Length == 1 || (args.Length == 2 && args[1] == "--remove-rules")))
                return RunMaintenance("Remove", false, args.Length == 2);
            if (args[0] != "--desktop" && args[0] != "--cli")
                return PrintUsage(2);

            bool cli = args[0] == "--cli";
            string zone = null;
            int next = 1;
            if (next < args.Length && args[next] == "--time-zone")
            {
                if (next + 1 == args.Length || String.IsNullOrWhiteSpace(args[next + 1]))
                    return PrintUsage(2);
                zone = args[next + 1];
                next += 2;
            }
            string workspace = null;
            if (cli && next < args.Length && args[next] == "--workspace")
            {
                if (next + 1 >= args.Length || GuardEngine.IsElevated()) return PrintUsage(2);
                try { workspace = CliWorkspace.ResolveLocalDirectory(args[next + 1]); }
                catch (Exception) { return Report(GuardResult.Failure("Choose an existing local project folder without path redirects.")); }
                next += 2;
            }
            string[] childArguments = new string[0];
            if (cli && next < args.Length && args[next] == "--")
            {
                next += 1;
                childArguments = new string[args.Length - next];
                Array.Copy(args, next, childArguments, 0, childArguments.Length);
                next = args.Length;
            }
            if (next != args.Length)
                return PrintUsage(2);

            StudioCliRun studioRun = null;
            if (cli)
            {
                try { studioRun = StudioCliRun.FromEnvironment(); }
                catch { return Report(GuardResult.Failure("Guard could not claim a new, safe Studio run directory.")); }
            }
            using (studioRun)
            {
                // GUI launches already carry an explicit child option. Plain terminal
                // launches and resumes get the same default without modifying Studio.
                if (cli && studioRun == null && !GuardEngine.IsElevated() &&
                    !Console.IsInputRedirected && !Console.IsOutputRedirected)
                    childArguments = CliWorkspace.InteractiveArguments(childArguments);
                // The child receives console control signals. Keep the guard alive for cleanup.
                ConsoleCancelEventHandler keepGuardOpen = delegate(object sender, ConsoleCancelEventArgs e)
                {
                    if (e.SpecialKey == ConsoleSpecialKey.ControlC)
                        e.Cancel = true;
                };
                Console.CancelKeyPress += keepGuardOpen;
                try
                {
                    Func<bool> stopRequested = studioRun == null ? (Func<bool>)null : studioRun.StopRequested;
                    string launchMode = cli ? "LaunchCli" : (ParallelRun.DesktopPresentForUi() ? "FocusDesktop" : "Launch");
                    GuardResult result = GuardEngine.Run(launchMode, zone, childArguments,
                        studioStopRequested: stopRequested, workspace: workspace);
                    // Live cutoff alerts come from the monitor. An admission refusal
                    // or an ordinary CLI exit never creates a live shutdown event.
                    int exitCode = Report(result);
                    string studioReason = result.GuardReason == "firewall-coverage" ? "policy" : result.GuardReason;
                    if (studioRun != null && !studioRun.TryPublishReason(result.Ok, result.ShutdownStatus, exitCode, studioReason))
                        Console.Error.WriteLine("Guard could not publish the Studio run outcome.");
                    return exitCode;
                }
                finally { Console.CancelKeyPress -= keepGuardOpen; }
            }
        }

        private static int RunExitCheck(string[] args)
        {
            try
            {
                ExitPolicy policy = ExitPolicyStore.Load();
                bool hasOverride = false;
                for (int i = 1; i < args.Length; i++)
                {
                    if (args[i] == "--host" && i + 1 < args.Length)
                    {
                        policy.TargetHost = args[++i];
                    }
                    else if (args[i] == "--allow-country" && i + 1 < args.Length)
                    {
                        policy.AllowedCountries = ExitPolicyStore.ParseCsvTokens(args[++i]);
                        policy.Enabled = true;
                        hasOverride = true;
                    }
                    else if (args[i] == "--allow-ip" && i + 1 < args.Length)
                    {
                        policy.AllowedIpv4s = ExitPolicyStore.ParseCsvTokens(args[++i]);
                        policy.Enabled = true;
                        hasOverride = true;
                    }
                    else
                    {
                        return PrintUsage(2);
                    }
                }
                if (hasOverride)
                    policy = ExitPolicyStore.NormalizeAndValidate(policy);
                ExitProbeResult result = GuardEngine.CheckExit(policy);
                Console.WriteLine(new JavaScriptSerializer().Serialize(result));
                return (result.Ok && result.PolicyAllowed) ? 0 : 1;
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error.Message);
                return 1;
            }
        }

        private static int Report(GuardResult result)
        {
            if (!result.Ok && result.StartupStage == "Exit" &&
                IdleLaunchStatusRecheck.IsRetryableFailure(result))
            {
                Console.Error.WriteLine("Claude did not start. The secure exit check ended without a verified reply " +
                    "(attempts: " + result.ExitProbeAttempts.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                    "). Check the connection and try again. No command was replayed.");
            }
            else Console.Error.WriteLine(result.Message);
            return result.Ok ? result.ExitCode : 1;
        }

        private static int RunMaintenance(string action, bool enableRefresh, bool removeRules)
        {
            try
            {
                bool verifying = action == "ValidatePackage";
                if (!verifying && !GuardEngine.IsElevated())
                    throw new InvalidOperationException("Open Windows Terminal as administrator under the Windows account that will use Native Guard.");
                if (action == "Remove" &&
                    Application.ExecutablePath.EndsWith("\\ClaudeGuardNativeConsole.exe", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Run uninstall from the portable console in the extracted package.");
                string[] modules = verifying ? new string[0] : new[] { "CimCmdlets", "ScheduledTasks" };
                using (Runspace session = RunspaceFactory.CreateRunspace(GuardEngine.CreateSessionState(modules)))
                {
                    session.Open();
                    using (PowerShell shell = PowerShell.Create())
                    {
                        shell.Runspace = session;
                        shell.AddScript(GuardEngine.ReadResource("Manage-NativeGuard.ps1"))
                            .AddParameter("Action", action)
                            .AddParameter("PackageDirectory", Path.GetDirectoryName(Application.ExecutablePath));
                        if (enableRefresh)
                            shell.AddParameter("EnableRefresh");
                        if (removeRules)
                            shell.AddParameter("RemoveRules");
                        foreach (PSObject item in GuardEngine.Invoke(shell))
                            Console.WriteLine(item.ToString());
                    }
                }
                if (action == "Install") GuardEngine.MigrateTrayAtLogon();
                return 0;
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error.Message);
                return 1;
            }
        }

        private static int PrintUsage(int exitCode)
        {
            TextWriter writer = exitCode == 0 ? Console.Out : Console.Error;
            writer.WriteLine("Claude Guard Native " + GuardEngine.DisplayVersion);
            writer.WriteLine("  --update-state | --protect-updates | --restore-updates | --manual-desktop-update");
            writer.WriteLine("  --check-desktop-update | --desktop-auto-on | --desktop-auto-off");
            writer.WriteLine("  --status [--cli]");
            writer.WriteLine("  --verify-local-monitor | --observe-startup | --observe-monitor (idle only, redirect output)");
            writer.WriteLine("  --prewarm | --prewarm-status | --stop-prewarm");
            writer.WriteLine("  --check-exit [--host HOST] [--allow-country US,JP] [--allow-ip IP1,IP2]");
            writer.WriteLine("  --configure [--cli]");
            writer.WriteLine("  --desktop [--time-zone ID]");
            writer.WriteLine("  --cli [--time-zone ID] [--workspace LOCAL_DIRECTORY] [-- CLAUDE_ARGUMENTS...]");
            writer.WriteLine("    Interactive CLI sessions use the client permission settings unless explicitly overridden.");
            writer.WriteLine("  --install [--enable-refresh] | --disable-refresh | --uninstall [--remove-rules]");
            writer.WriteLine("  --stop-claude");
            writer.WriteLine("  --verify-package");
            writer.WriteLine("  --remove-rules");
            return exitCode;
        }
#endif
    }
}
