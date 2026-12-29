using System;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Diagnostics;
using System.Threading;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace ClaudeGuardNative
{
    internal static partial class GuardDiagnostics
    {
        private const int MaxBytes = 65536;
        private const string ExitAttemptPattern = "(?:Configuration|Route|Bind|DNS|TCP|TLS|HTTP|Trace|Policy)\\.(?:Timeout|Reset|Transport|Authentication|Certificate|Rejected|Invalid|Unavailable|Other|Verified)";
        private static readonly Regex ExitHistoryPattern = new Regex(
            "\\A" + ExitAttemptPattern + "(?:," + ExitAttemptPattern + "){0,11}(?:,(?:Companion|Final|Independent)\\.Verified)?\\z", RegexOptions.CultureInvariant);
        // Each attempt is ordinal/count:DNS/TCP/TLS/HTTP/TLS socket timeout/total. All times are in ms, capped at 999999.
        // Zero destinations means resolution did not complete; -1 means a stage or timeout was not reached.
        // The socket timeout is per operation. It is not a deadline for the whole TLS handshake.
        private const string ExitTimingPattern = "[0-9]{1,6}/[0-9]{1,6}:(?:-1|[0-9]{1,6})(?:/(?:-1|[0-9]{1,6})){4}/[0-9]{1,6}";
        private static readonly Regex ExitAttemptTimingPattern = new Regex(
            "\\A" + ExitTimingPattern + "(?:," + ExitTimingPattern + "){0,11}\\z", RegexOptions.CultureInvariant);
        private const string ProtectionAge = "(?:-1|[0-9]{1,6})";
        private static readonly Regex StepPattern = new Regex(
            @"\A(?:[0-9]|1[0-2])/(?:Queue|Start|Bind|DNS|TCP|TLS|HTTP|Trace|Retry|Result|"
            + @"Job|Processes|DesktopJob|Rules|Inventory|Route|Binding|ProcessRefresh|Scope|Policy|ConfirmBinding|Tick|"
            + @"Dispatch|WaitTurn|QueueRead|Firewall|Approved|"
            + @"Direct(?:Import|Profiles|Rules|Application|Address|Interface|InterfaceType|Port|Security|Service|Validate))/[0-9]{1,6}\z",
            RegexOptions.CultureInvariant);
        private static readonly Regex ProtectionTripPattern = new Regex(
            "\\A(?:ExitExpired|LocalExpired|Firewall1Expired|Firewall2Expired|LocalInvalid|BindingChanged|"
            + "FirewallInvalid|ExitInterrupted|ExitRejected|ExitUnverified|ExitStale|MonitorError|"
            + "FirewallCoverage|RouteChanged|ProxyChanged|ProcessIdentity|PolicyChanged|TimeZoneChanged|LocalCheckFailed)"
            + " exitAgeMs=" + ProtectionAge + " localAgeMs=" + ProtectionAge
            + " firewall1AgeMs=" + ProtectionAge + " firewall2AgeMs=" + ProtectionAge + "\\z",
            RegexOptions.CultureInvariant);
        private static readonly Encoding Utf8 = new UTF8Encoding(false);
        internal static readonly string LogFolder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClaudeGuardNative");

        internal static bool SafeLogs(bool create)
        {
            try
            {
                string parent = Path.GetDirectoryName(LogFolder);
                if (!Program.LocalDriveDirectory(parent)) return false;
                if (create && !Directory.Exists(LogFolder)) Directory.CreateDirectory(LogFolder);
                return Program.LocalDriveDirectory(LogFolder);
            }
            catch (Exception) { return false; }
        }

        // Only the in-process monitor creates this ID. Refusals, CLI exit codes and
        // cancelled launches cannot acquire the marker through a PowerShell result.
        internal static bool LiveTrip(GuardResult result)
        {
            Guid id;
            return !result.Ok && Guid.TryParseExact(result.TripId, "N", out id) && id != Guid.Empty &&
                !String.IsNullOrEmpty(result.ProtectionTrip) && ProtectionTripPattern.IsMatch(result.ProtectionTrip) &&
                (result.ShutdownStatus == "Pending" || result.ShutdownStatus == "Confirmed" || result.ShutdownStatus == "Unconfirmed");
        }

        internal static bool RecordTrip(string action, SessionProtection monitor, string shutdown)
        {
            var result = new GuardResult
            {
                ShutdownStatus = shutdown
            };
            ApplyMonitorTrip(result, monitor);
            return LiveTrip(result) && TryRecord(action, result);
        }

        internal static string LiveTripDescription(GuardResult result, bool chinese)
        {
            if (!LiveTrip(result)) return "";
            return DescribeTripCause(result.ProtectionTrip.Substring(0, result.ProtectionTrip.IndexOf(' ')), chinese);
        }

        internal static void ApplyMonitorTrip(GuardResult result, SessionProtection monitor)
        {
            // Only the monitor supplies this name and ID. Preserve the owner's independent
            // Windows shutdown result and any details captured by the failing local check.
            string cause = monitor.TripCauseName;
            result.ProtectionTrip = monitor.ProtectionTrip;
            result.TripId = monitor.TripId;
            if (cause.Length == 0 || result.TripId == null) return;
            if (cause != "FirewallCoverage" || result.GuardReason != "firewall-read-denied")
                result.GuardReason = Regex.Replace(cause, "([a-z0-9])([A-Z])", "$1-$2").ToLowerInvariant();
            if (cause == "ProcessIdentity") result.ProcessIdentityFailure = true;
            if (!String.IsNullOrEmpty(monitor.TripProxy)) result.ProxyIssue = monitor.TripProxy;
            ExitProbeResult rejected = monitor.Rejected;
            if (rejected != null)
            {
                result.ExitStatus = rejected.Ok ? "Policy mismatch" : "Probe failed";
                result.ExitFailureStage = rejected.Ok ? "Policy" : rejected.FailureStage;
                result.ExitCheckedUtc = rejected.CheckedUtc;
                result.ExitProbeAttempts = rejected.Attempts;
                result.ExitAttemptHistory = rejected.AttemptHistory;
                result.ExitAttemptTiming = rejected.AttemptTiming;
            }
            else if (monitor.Failure != null)
            {
                // An adopted session can reuse an admission object. Keep only
                // the interrupted operation and the current monitor's evidence.
                bool exit = cause.StartsWith("Exit", StringComparison.Ordinal);
                result.ExitStatus = exit ? "Probe failed" : "Not checked";
                result.ExitFailureStage = cause == "ExitExpired" ? "Deadline" : "";
                result.ExitCheckedUtc = "";
                result.ExitProbeAttempts = 0;
                result.ExitAttemptHistory = "";
                result.ExitAttemptTiming = "";
            }
            AddInterruptedStep(result, monitor);
        }

        internal static void AddInterruptedStep(GuardResult result, SessionProtection monitor)
        {
            var frame = monitor.InterruptedProbe;
            if (frame == null) return;
            result.InterruptedStep = monitor.InterruptedStep;
            result.PreparedResult = monitor.PreparedResult;
            result.FirewallTiming = monitor.InterruptedFirewallTiming;
            if (frame.Number == 0) return;
            result.ExitProbeAttempts = frame.Number;
            result.ExitAttemptHistory = frame.History;
            result.ExitAttemptTiming = frame.Timings;
        }

        internal static void RecordMonitorSummary(string mode, SessionProtection monitor)
        {
            try
            {
                if (mode != "Launch" && mode != "LaunchCli" && mode != "Adopt") return;
                if (GuardEngine.IsElevated()) return;
                string summary = monitor.TimingSummary();
                if (String.IsNullOrEmpty(summary)) return;
                if (!SafeLogs(true)) return;
                string line = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture) +
                    " MonitorSummary " + mode + " " + summary + Environment.NewLine;
                AppendEvent(LogFolder, line, 75);
            }
            catch (Exception) { } // Logging cannot affect the shutdown or its outcome.
        }

        internal static void Record(string action, GuardResult result)
        {
            // If confirmation could not be appended, allow one more attempt when
            // the script returns after cleanup. Successful early writes need no copy.
            if (result.TripLogged) return;
            if (TryRecord(action, result) && LiveTrip(result)) GuardAlert.PublishTrip();
        }

        private static bool TryRecord(string action, GuardResult result)
        {
            try
            {
                if (GuardEngine.IsElevated()) return false;
                if (!SafeLogs(true)) return false;
                int wait = LiveTrip(result) ? (result.ShutdownStatus == "Pending" ? 300 : 3000) :
                    (!result.Ok && StartupLabel(result.StartupStage, false).Length > 0 ? 1000 : 100);
                return AppendEvent(LogFolder, FormatEvent(action, result), wait);
            }
            catch (Exception) { return false; }
        }

        private static bool AppendEvent(string folder, string line, int waitMs)
        {
            string path = Path.Combine(folder, "events.log");
            string previous = Path.Combine(folder, "events.previous.log");
            string lockPath = Path.Combine(folder, "events.lock");
            var clock = Stopwatch.StartNew();
            do
            {
                try
                {
                    using (var guard = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                    {
                        if (LogLength(path) + Utf8.GetByteCount(line) > MaxBytes)
                        {
                            LogLength(previous);
                            File.Delete(previous);
                            File.Move(path, previous);
                        }
                        File.AppendAllText(path, line, Utf8);
                        return true;
                    }
                }
                catch (IOException error)
                {
                    // The GUI, a status query or another job may be reading or
                    // rotating the same file. Only sharing/lock conflicts are temporary.
                    int code = error.HResult & 0xffff;
                    if ((code != 32 && code != 33) || clock.ElapsedMilliseconds >= waitMs) return false;
                    Thread.Sleep(15);
                }
            } while (clock.ElapsedMilliseconds < waitMs);
            return false;
        }

        internal static string FormatEvent(string action, GuardResult result)
        {
            string outcome = !result.Ok ? "failed" : result.Ready ? "ready" : "completed";
            switch (action)
            {
                case "Launch": case "LaunchCli": case "Adopt": case "Status": case "StatusCli":
                case "StatusOverview": case "StatusMonitor": case "Repair": case "Configure":
                case "VerifyFirewall": case "Refresh": case "RemoveRules": case "StopClaude": case "RequestRefresh":
                    break;
                default: action = "Unknown"; break;
            }
            string exit = "", proxy = "";
            switch (result.ExitStatus)
            {
                case "Policy mismatch": case "Probe failed": case "Disabled": case "Not configured": case "Verified":
                    exit = " exit=" + result.ExitStatus; break;
            }
            switch (result.ProxyIssue)
            {
                case "EnvVar": case "SystemProxy": case "ManualProxy": case "AutoConfig": case "AutoDetect": case "WinHttp":
                    proxy = " proxy=" + result.ProxyIssue; break;
            }
            string startup = !result.Ok && !LiveTrip(result) && (action == "Launch" || action == "LaunchCli") &&
                StartupLabel(result.StartupStage, false).Length > 0 ? " startupStage=" + result.StartupStage : "";
            return DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                + " " + action + " " + outcome + exit + proxy
                + (result.RegionalStatus == "Blocked" || result.RegionalStatus == "Unverified" ? " regional=" + result.RegionalStatus : "")
                + startup + FormatTripFields(result)
                + Environment.NewLine;
        }

        private static string FormatTripFields(GuardResult result)
        {
            var fields = new StringBuilder();
            if (result.GuardReason == "admission-local-expired" || result.GuardReason == "admission-firewall-expired")
                fields.Append(" admissionFailure=").Append(result.GuardReason);
            switch (result.ExitFailureStage)
            {
                case "Configuration":
                case "Deadline":
                case "Route":
                case "DNS":
                case "Bind":
                case "TCP":
                case "TLS":
                case "HTTP":
                case "Trace":
                case "Policy":
                    fields.Append(" exitStage=").Append(result.ExitFailureStage);
                    break;
            }
            if (result.ExitProbeAttempts > 0 || (result.ExitProbeAttempts == 0 && fields.Length > 0))
                fields.Append(" exitAttempts=").Append(result.ExitProbeAttempts.ToString(CultureInfo.InvariantCulture));
            if (!String.IsNullOrEmpty(result.ExitAttemptHistory) && ExitHistoryPattern.IsMatch(result.ExitAttemptHistory))
                fields.Append(" exitHistory=").Append(result.ExitAttemptHistory);
            if (!result.Ok && result.ExitProbeAttempts > 0 && !String.IsNullOrEmpty(result.ExitAttemptTiming) &&
                ExitAttemptTimingPattern.IsMatch(result.ExitAttemptTiming))
                fields.Append(" exitTiming=").Append(result.ExitAttemptTiming);
            if (!result.Ok && !LiveTrip(result) && !String.IsNullOrEmpty(result.AdmissionTiming) &&
                Regex.IsMatch(result.AdmissionTiming, @"\A(?:(?:-|[0-9]{1,6})/){3}[0-9]{1,6}\z", RegexOptions.CultureInvariant))
                fields.Append(" admissionMs=").Append(result.AdmissionTiming);
            if (!result.Ok && !String.IsNullOrEmpty(result.ProtectionTrip) && ProtectionTripPattern.IsMatch(result.ProtectionTrip))
                fields.Append(" trip=").Append(result.ProtectionTrip);
            if (LiveTrip(result))
            {
                fields.Append(" live=1 tripId=").Append(result.TripId);
                if (!String.IsNullOrEmpty(result.InterruptedStep) && StepPattern.IsMatch(result.InterruptedStep))
                    fields.Append(" interrupted=").Append(result.InterruptedStep);
                if (!String.IsNullOrEmpty(result.PreparedResult) && Regex.IsMatch(result.PreparedResult,
                    @"\A[0-2]/(?:Verified|Timeout|Unavailable|Changed|Rejected|Stopped|Skipped)/[0-9]{1,6}/[0-9]{1,5}\z", RegexOptions.CultureInvariant))
                    fields.Append(" prepared=").Append(result.PreparedResult);
                if (!String.IsNullOrEmpty(result.FirewallTiming) && Regex.IsMatch(result.FirewallTiming,
                    @"\A[0-9]{1,6}(?:/(?:-1|[0-9]{1,6})){4}\z", RegexOptions.CultureInvariant))
                    fields.Append(" firewallTiming=").Append(result.FirewallTiming);
            }
            if (result.ProcessIdentityFailure)
                fields.Append(" failureStage=ProcessIdentity");
            else if (result.GuardReason == "firewall-coverage")
                fields.Append(" failureStage=FirewallCoverage");
            switch (result.ShutdownStatus)
            {
                case "Pending":
                case "Confirmed":
                case "Unconfirmed":
                case "NotAttempted":
                    fields.Append(" shutdown=").Append(result.ShutdownStatus);
                    break;
            }
            return fields.ToString();
        }

        private static long LogLength(string path)
        {
            if (!File.Exists(path))
                return 0;
            var file = new FileInfo(path);
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The diagnostic log is not a regular file.");
            return file.Length;
        }

        private static string FormatCheckedUtc(string value)
        {
            DateTime time;
            return DateTime.TryParseExact(value, "O", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out time)
                && time.Kind == DateTimeKind.Utc ? time.ToString("O", CultureInfo.InvariantCulture) : "Unknown";
        }

        internal static void Export(string path, GuardResult last)
        {
            using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
            using (var writer = new StreamWriter(output, Utf8))
            {
                writer.WriteLine("Claude Guard Native " + GuardEngine.VersionText);
                writer.WriteLine("Created " + DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
                writer.WriteLine("Status checked UTC: " + FormatCheckedUtc(last == null ? null : last.CheckedUtc));
                writer.WriteLine("Exit probe UTC: " + FormatCheckedUtc(last == null ? null : last.ExitCheckedUtc));
                if (last != null)
                {
                    writer.WriteLine("Route: " + last.Route + (String.IsNullOrEmpty(last.VpnName) ? "" : " (" + last.VpnName + ")"));
                    writer.WriteLine("Firewall: " + last.Firewall + " (targets=" + last.ProtectedTargetCount + ", blockedAdapters=" + last.BlockedAdapterCount + ")");
                    writer.WriteLine("Claude: " + last.Claude + " (desktop=" + last.DesktopReady + ", cli=" + last.CliReady + ")");
                    writer.WriteLine("Windows language/region gate: " + last.RegionalStatus + " " + last.RegionalMessage);
                    writer.WriteLine("ProxyIssue: " + (String.IsNullOrEmpty(last.ProxyIssue) ? "None" : last.ProxyIssue));
                    writer.WriteLine("Exit: " + (String.IsNullOrEmpty(last.ExitStatus) ? "Not checked" : last.ExitStatus) +
                        (String.IsNullOrEmpty(last.ExitMaskedIp) ? "" : " " + last.ExitMaskedIp) +
                        (String.IsNullOrEmpty(last.ExitCountry) ? "" : " " + last.ExitCountry) +
                        (String.IsNullOrEmpty(last.ExitColo) ? "" : "/" + last.ExitColo) + FormatTripFields(last));
                    writer.WriteLine("AutoRefresh: " + (String.IsNullOrEmpty(last.RefreshTaskState) ? "Not checked" : last.RefreshTaskState));
                }
                writer.WriteLine();
                writer.WriteLine("Recent local events");
                foreach (string name in new[] { "events.previous.log", "events.log" })
                {
                    string source = Path.Combine(LogFolder, name);
                    long length = LogLength(source);
                    if (length > 0 && length <= MaxBytes)
                        writer.Write(File.ReadAllText(source, Utf8));
                }
            }
        }
    }
}
