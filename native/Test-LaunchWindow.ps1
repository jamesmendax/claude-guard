#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
# Exercise the production transitions with a headless window and a worker that never launches a process.
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ui\GuardMainWindow.cs'))
$methods = foreach ($name in 'StartGuardedDesktopLaunch','OpenDesktop','TryPendingDesktopLaunch','DesktopFocusCompleted',
        'MonitoringUpdated','ActionCompleted','DescribeGuardFailure','CheckCurrentSession','RequiresCoverageRecheck') {
    $match = [regex]::Match($source, "(?ms)^        (?:private void|internal static string|internal static bool) $name\([^\r\n]*\)\s*?^        \{.*?^        \}")
    if (-not $match.Success) { throw "Missing window method $name." }
    $match.Value
}
# Compile the production admission loop against a scripted sequence of checks.
# Nothing in this fixture starts Guard or a client, requests consent, or reads live rules.
$engine = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Program.cs'))
$admission = [regex]::Match($engine, '(?ms)^            GuardResult result = RunWindowsChecks\(mode, timeZone, cliArguments, onMonitoringUpdate, studioStopRequested, workspace, manualUpdate\);.*?^            return result;')
$approval = [regex]::Match($engine, '(?ms)^        internal static bool NeedsFirewallApproval\(GuardResult result\).*?^        \}')
if (!$admission.Success -or !$approval.Success) { throw 'Missing Guard admission or approval logic.' }
$fixture = @'
using System;
using System.Collections.Generic;
using Forms = System.Windows.Forms;
public class LaunchWindowFixture {
    internal class GuardResult {
        public bool Ready, Ok, SessionMonitored, AdoptedSession, DesktopAutoStart, DesktopAutoStartChecked, VerifiedStudioOnly, VerifiedDesktopSession;
        public int RunningClaudeCount, ExitProbeAttempts;
        public string ExitStatus, ExitAttemptHistory, ShutdownStatus, GuardReason, Firewall;
        public string RefreshTaskState, VpnName, ExitMaskedIp, ExitCountry, Message, Claude;
        public bool NewProgramCoverageMissing, CanRepair, RetryAfterRepair;
        public int ExitCode;
        public string Route;
    }
    class UiStrings {
        public static bool AutoMinimizeToTray;
        public static string T(string en, string zh) {return en;}
        public static string MaskAddresses(string text) {return text;}
    }
    class GuardEngine {
        public const string VersionText = "fixture";
        static readonly Queue<GuardResult> answers = new Queue<GuardResult>();
        static readonly List<string> calls = new List<string>();
        static GuardResult Next(string mode) {
            calls.Add(mode);
            return answers.Dequeue();
        }
        static GuardResult RunWindowsChecks(string mode, string zone, string[] arguments, Action<GuardResult> update, Func<bool> stop, string workspace = null, bool manualUpdate = false) {
            return Next(mode);
        }
        static GuardResult RequestFirewallVerification() { return Next("Approval"); }
        static GuardResult RequestConfiguration(bool repair) { return Next(repair ? "Repair" : "Configure"); }
        static class GuardDiagnostics { public static void Record(string mode, GuardResult result) {} }
        /* APPROVAL */
        static GuardResult Admit(string mode, string timeZone, string[] cliArguments, Action<GuardResult> onMonitoringUpdate, Func<bool> studioStopRequested, string workspace = null, bool manualUpdate = false) {
            /* ADMISSION */
        }
        static GuardResult RunSequence(string sequence, params GuardResult[] results) {
            calls.Clear();
            foreach (var item in results) answers.Enqueue(item);
            var actual = Admit(sequence.Split(',')[0], null, null, null, null);
            Check(answers.Count == 0 && String.Join(",", calls.ToArray()) == sequence, "Unexpected admission steps for " + sequence);
            return actual;
        }
        static GuardResult Missing(string shutdown) {
            return new GuardResult { GuardReason = "firewall-coverage", CanRepair = true, NewProgramCoverageMissing = true,
                ShutdownStatus = shutdown, Firewall = "Repair required" };
        }
        public static void TestRepair() {
            var pass = new GuardResult { Ok = true, Ready = true, Route = "VPN route verified", Firewall = "Effective blocks verified" };
            var failed = new GuardResult { Message = "Refresh unavailable" };
            var changed = new GuardResult { Firewall = "Setup required" };
            Check(RunSequence("Launch", changed) == changed, "An adapter change is not repairable.");
            Check(RunSequence("LaunchCli", Missing("Unconfirmed")).CanRepair, "No repair before confirmed shutdown.");
            var repaired = RunSequence("Launch,RequestRefresh,Launch", Missing(null), pass, pass);
            Check(repaired == pass, "New program coverage requires a fresh admission.");
            var rejected = RunSequence("LaunchCli,RequestRefresh,LaunchCli", Missing(null), pass, Missing(null));
            Check(!rejected.Ok, "A second coverage failure must stop the attempt.");
            var denied = RunSequence("Launch,RequestRefresh,Repair", Missing(null), failed, failed);
            Check(!denied.Ok && denied.Message.Contains("Refresh unavailable"), "Preserve the repair failure.");
            foreach (string mode in new[] {"Launch", "LaunchCli"}) {
                string path = mode + ",RequestRefresh," + (mode == "LaunchCli" ? "StatusCli" : "StatusOverview");
                var closed = RunSequence(path, Missing("Confirmed"), pass, pass);
                Check(!closed.Ok && !closed.CanRepair && closed.Firewall == pass.Firewall && !closed.Ready,
                    "Confirmed closure requires a status check and an explicit new request.");
                foreach (var incomplete in new[] {
                    new GuardResult { Ready=false, Route=pass.Route, Firewall=pass.Firewall },
                    new GuardResult { Ready=true, Route="Unverified", Firewall=pass.Firewall },
                    new GuardResult { Ready=true, Route=pass.Route, Firewall="Unverified" }
                }) {
                    var pending = RunSequence(path, Missing("Confirmed"), pass, incomplete);
                    Check(!pending.Ok && pending.CanRepair && pending.Firewall != pass.Firewall,
                        "A failed fresh check must not mark the repair verified.");
                }
            }
            var needsReader = new GuardResult { GuardReason = "firewall-read-denied" };
            Check(!RunSequence("Launch,Approval,Launch", needsReader, pass, needsReader).Ok, "Reader approval may be requested once.");
            Check(!RunSequence("Launch,Approval", needsReader, failed).Ok, "Denied approval must stop the attempt.");
        }
    }
    public static void CheckRepair() { GuardEngine.TestRepair(); }
    class ExitPolicyStore { public const string DefaultPath = "fixture-exit-policy"; }
    class ParallelRun {
        public static bool DesktopPresent, StudioPresent;
        public static bool DesktopPresentForUi() { return DesktopPresent; }
        public static bool StudioPresentForUi() { return StudioPresent; }
    }
    class Tray {
        public int Warnings;
        public void ShowBalloonTip(int ms, string title, string body, Forms.ToolTipIcon icon) {
            if (icon == Forms.ToolTipIcon.Warning) Warnings++;
        }
    }
    readonly Tray tray = new Tray();
    bool IsLoaded = true, IsVisible, pendingAutoLaunch, desktopFocusPending, closeAfterFocus, closed;
    string activeMode, sessionZone;
    GuardResult lastResult = new GuardResult {Ready = true};
    int starts, focuses;
    int actionVersion, resultVersion;
    bool hardFailure;
    int observedCount;
    bool peerHintPresent;
    string observedClients, attemptedClients, attemptedPolicyFiles;
    DateTime lastIdleCheckUtc, lastAdoptionAttemptUtc;
    void StartAction(string mode) { starts++; activeMode = mode; }
    void StartDesktopFocus(bool closeAfterFocus) { focuses++; desktopFocusPending = true; this.closeAfterFocus = closeAfterFocus; }
    void Close() { closed = true; }
    void Hide() { IsVisible = false; }
    void RestoreWindow() { IsVisible = true; }
    void SetTrayText(string text) {}
    void SyncVisualState() {}
    void RecordCheckCompletion(string mode, GuardResult result, DateTime utc) {}
    int statusChecks;
    void TriggerStatusCheck() { statusChecks++; }
    string ReadClientProcessSignature(out int count) { count = observedCount; return count.ToString(); }
    string ReadFileSignature(string path) { return "fixture"; }
    bool CanOpenDesktop(GuardResult result, string zone, string mode) {
        return result != null && ((mode == null && (result.Ready || result.VerifiedDesktopSession)) ||
            ((mode == "Adopt" || mode == "Launch") && result.SessionMonitored && result.VerifiedDesktopSession));
    }
    /* PRODUCTION TRANSITIONS */
    static void Check(bool value, string reason) { if(!value) throw new Exception(reason); }
    public static void CheckConcurrentDesktop() {
        var closedSession = new LaunchWindowFixture { activeMode = "Launch" };
        var cutoff = new GuardResult { Ok = false, GuardReason = "firewall-coverage", ShutdownStatus = "Confirmed",
            Firewall = "Effective blocks verified", Message = "Repaired" };
        closedSession.ActionCompleted("Launch", cutoff, DateTime.UtcNow);
        Check(closedSession.statusChecks == 1 && closedSession.starts == 0 && closedSession.focuses == 0,
            "A repaired and confirmed closure triggers one status check without replaying the launch.");
        cutoff.ShutdownStatus = "Unconfirmed";
        closedSession.ActionCompleted("Launch", cutoff, DateTime.UtcNow);
        cutoff.ShutdownStatus = "Confirmed";
        cutoff.Firewall = "Unverified";
        closedSession.ActionCompleted("Launch", cutoff, DateTime.UtcNow);
        Check(closedSession.statusChecks == 1 && closedSession.starts == 0,
            "Unconfirmed shutdown or failed repair must not request the success follow-up.");
        var verifiedPeer = new GuardResult { Ok = true, VerifiedDesktopSession = true };
        var shortcut = new LaunchWindowFixture { pendingAutoLaunch = true, activeMode = "Status" };
        shortcut.ActionCompleted("Status", verifiedPeer, DateTime.UtcNow);
        shortcut.TryPendingDesktopLaunch(true);
        shortcut.StartGuardedDesktopLaunch();
        Check(!shortcut.pendingAutoLaunch && shortcut.closeAfterFocus && shortcut.focuses == 1 && shortcut.starts == 0,
            "A shortcut focuses the verified Desktop exactly once without starting a monitor.");
        shortcut.DesktopFocusCompleted(new GuardResult { Ok = true }, shortcut.closeAfterFocus);
        Check(shortcut.closed, "The shortcut's transient Guard window should close after focusing Desktop.");

        var monitor = new LaunchWindowFixture { pendingAutoLaunch = true, activeMode = "Adopt" };
        monitor.MonitoringUpdated("Adopt", new GuardResult { Ok = true, SessionMonitored = true });
        Check(monitor.focuses == 0 && monitor.pendingAutoLaunch, "An unverified adoption must not consume a shortcut request.");
        var verifiedMonitor = new GuardResult { Ok = true, SessionMonitored = true, VerifiedDesktopSession = true };
        monitor.MonitoringUpdated("Adopt", verifiedMonitor);
        monitor.MonitoringUpdated("Adopt", verifiedMonitor);
        Check(!monitor.pendingAutoLaunch && monitor.focuses == 1 && !monitor.closeAfterFocus && monitor.activeMode == "Adopt",
            "The first verified callback consumes the shortcut without replacing the active monitor.");
        monitor.DesktopFocusCompleted(new GuardResult { Message = "Window unavailable" }, monitor.closeAfterFocus);
        Check(!monitor.desktopFocusPending && monitor.IsVisible && monitor.tray.Warnings == 1 &&
            monitor.lastResult == verifiedMonitor && monitor.activeMode == "Adopt", "A failed focus remains visible and preserves the monitor.");
        monitor.StartGuardedDesktopLaunch();
        Check(monitor.focuses == 2 && monitor.starts == 0, "The verified Desktop can be focused again after completion.");
    }
    public static void CheckPeerRouting() {
        var window = new LaunchWindowFixture {observedCount = 2};
        ParallelRun.DesktopPresent = true;
        window.CheckCurrentSession(false);
        Check(window.activeMode == "Status", "A peer marker must trigger a read-only ownership check first.");
        window.activeMode = null;
        window.lastResult = new GuardResult {VerifiedDesktopSession = true};
        window.CheckCurrentSession(false);
        Check(window.activeMode == null, "A verified Desktop must not be adopted a second time.");
        window.CheckCurrentSession(true);
        Check(window.activeMode == "Status", "Re-check must observe the existing guard.");
        window.activeMode = null;
        window.lastResult = new GuardResult();
        window.CheckCurrentSession(false);
        Check(window.activeMode == "Adopt", "An unproven peer must not disable ordinary adoption.");
        ParallelRun.DesktopPresent = false;
    }
    public static void Run(bool minimize, bool initiallyVisible) {
        UiStrings.AutoMinimizeToTray = minimize;
        var window = new LaunchWindowFixture {IsVisible = initiallyVisible};
        window.actionVersion = 7;
        window.StartGuardedDesktopLaunch();
        Check(window.IsVisible && window.starts == 1, "Launch progress must be visible from the window or tray.");
        window.StartGuardedDesktopLaunch();
        Check(window.starts == 1, "Duplicate launch while checking.");
        var status = new GuardResult {SessionMonitored = false};
        window.MonitoringUpdated("Launch", status);
        Check(window.IsVisible, "Hidden before monitoring confirmation.");
        status = new GuardResult {SessionMonitored = true};
        window.MonitoringUpdated("Launch", status);
        Check(window.resultVersion == 7 && !window.hardFailure, "Monitoring must publish the current check without an alarm.");
        Check(window.IsVisible == !minimize, "First confirmed monitoring update ignored the preference.");
        window.RestoreWindow();
        window.MonitoringUpdated("Launch", status);
        Check(window.IsVisible, "A later update hid a reopened window.");
        window.Hide();
        window.ActionCompleted("Launch", new GuardResult {Ok = false, Message = "fixture"}, DateTime.UtcNow);
        Check(window.hardFailure && window.resultVersion == 7, "A session failure must preserve its check version and raise the alarm.");
        Check(window.IsVisible && window.tray.Warnings == 1, "A failed launch must restore the window and warn.");
        var failure = new GuardResult {ExitStatus="Probe failed", ExitProbeAttempts=3, ExitAttemptHistory="TLS.Timeout,TLS.Timeout,TLS.Timeout", ShutdownStatus="Unconfirmed", Message="original failure"};
        Check(DescribeGuardFailure(failure).Contains("has not confirmed"), "The warning must preserve unconfirmed closure.");
        failure.ShutdownStatus = "Confirmed";
        Check(DescribeGuardFailure(failure).Contains("Windows confirmed"), "The warning must distinguish confirmed closure.");
        failure.ExitAttemptHistory = "TLS.Timeout,TLS.Timeout,Policy.Mismatch";
        Check(DescribeGuardFailure(failure) == failure.Message, "A mixed history must keep the original failure.");
        var occupied = new GuardResult {GuardReason="capacity", Message="Access denied"};
        Check(DescribeGuardFailure(occupied).Contains("reserve a session"), "Lock contention must identify the session and never diagnose a VPN outage.");
        window.lastResult = new GuardResult {Ready = false};
        window.StartGuardedDesktopLaunch();
        Check(window.starts == 1, "A blocked launch started.");
    }
}
'@
$fixture = $fixture.Replace('/* PRODUCTION TRANSITIONS */', ($methods -join [Environment]::NewLine))
$fixture = $fixture.Replace('/* APPROVAL */', $approval.Value).Replace('/* ADMISSION */', $admission.Value)
Add-Type -TypeDefinition $fixture -ReferencedAssemblies System.Windows.Forms -IgnoreWarnings -WarningAction SilentlyContinue
[LaunchWindowFixture]::CheckRepair()
'PASS new-program repair, failed refresh, fresh admission, confirmed shutdown, failed rechecks and one-time approval'
[LaunchWindowFixture]::CheckPeerRouting()
'PASS existing Desktop ownership selects observation and preserves adoption for unverified clients'
[LaunchWindowFixture]::CheckConcurrentDesktop()
'PASS verified Desktop focus preserves the active monitor and consumes shortcut requests once'
foreach ($minimize in $true,$false) {
    foreach ($initiallyVisible in $true,$false) {
        [LaunchWindowFixture]::Run($minimize,$initiallyVisible)
        "PASS launch visibility: minimize=$minimize initiallyVisible=$initiallyVisible"
    }
}
