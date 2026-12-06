#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
# Exercise the production transitions with a headless window and a worker that never launches a process.
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ui\GuardMainWindow.cs'))
$methods = foreach ($name in 'StartGuardedDesktopLaunch','MonitoringUpdated','ActionCompleted') {
    $match = [regex]::Match($source, "(?ms)^        private void $name\([^\r\n]*\)\s*?^        \{.*?^        \}")
    if (-not $match.Success) { throw "Missing window method $name." }
    $match.Value
}
$fixture = @'
using System;
using Forms = System.Windows.Forms;
public class LaunchWindowFixture {
    class GuardResult {
        public bool Ready, Ok, SessionMonitored, AdoptedSession, DesktopAutoStart, VerifiedStudioOnly;
        public int RunningClaudeCount;
        public string RefreshTaskState, VpnName, ExitMaskedIp, ExitCountry, Message, Claude;
    }
    class UiStrings { public static bool AutoMinimizeToTray; public static string T(string en, string zh) {return en;} }
    class GuardEngine { public const string VersionText = "fixture"; }
    class Tray {
        public int Warnings;
        public void ShowBalloonTip(int ms, string title, string body, Forms.ToolTipIcon icon) {
            if (icon == Forms.ToolTipIcon.Warning) Warnings++;
        }
    }
    readonly Tray tray = new Tray();
    bool IsLoaded = true, IsVisible, pendingAutoLaunch;
    string activeMode, sessionZone;
    GuardResult lastResult = new GuardResult {Ready = true};
    int starts;
    void StartAction(string mode) { starts++; activeMode = mode; }
    void Hide() { IsVisible = false; }
    void RestoreWindow() { IsVisible = true; }
    void SetTrayText(string text) {}
    void SyncVisualState() {}
    void RecordCheckCompletion(string mode, GuardResult result, DateTime utc) {}
    void TriggerStatusCheck() {}
    void ReadClientProcessSignature(out int count) { count = 0; }
    bool CanLaunchDesktop(GuardResult result, string zone) { return result != null && result.Ready; }
    /* PRODUCTION TRANSITIONS */
    static void Check(bool value, string reason) { if(!value) throw new Exception(reason); }
    public static void Run(bool minimize, bool initiallyVisible) {
        UiStrings.AutoMinimizeToTray = minimize;
        var window = new LaunchWindowFixture {IsVisible = initiallyVisible};
        window.StartGuardedDesktopLaunch();
        Check(window.IsVisible && window.starts == 1, "Launch progress must be visible from the window or tray.");
        window.StartGuardedDesktopLaunch();
        Check(window.starts == 1, "Duplicate launch while checking.");
        var status = new GuardResult {SessionMonitored = false};
        window.MonitoringUpdated("Launch", status);
        Check(window.IsVisible, "Hidden before monitoring confirmation.");
        status = new GuardResult {SessionMonitored = true};
        window.MonitoringUpdated("Launch", status);
        Check(window.IsVisible == !minimize, "First confirmed monitoring update ignored the preference.");
        window.RestoreWindow();
        window.MonitoringUpdated("Launch", status);
        Check(window.IsVisible, "A later update hid a reopened window.");
        window.Hide();
        window.ActionCompleted("Launch", new GuardResult {Ok = false, Message = "fixture"}, DateTime.UtcNow);
        Check(window.IsVisible && window.tray.Warnings == 1, "A failed launch must restore the window and warn.");
        window.lastResult = new GuardResult {Ready = false};
        window.StartGuardedDesktopLaunch();
        Check(window.starts == 1, "A blocked launch started.");
    }
}
'@
$fixture = $fixture.Replace('/* PRODUCTION TRANSITIONS */', ($methods -join [Environment]::NewLine))
Add-Type -TypeDefinition $fixture -ReferencedAssemblies System.Windows.Forms -IgnoreWarnings -WarningAction SilentlyContinue
foreach ($minimize in $true,$false) {
    foreach ($initiallyVisible in $true,$false) {
        [LaunchWindowFixture]::Run($minimize,$initiallyVisible)
        "PASS launch visibility: minimize=$minimize initiallyVisible=$initiallyVisible"
    }
}
