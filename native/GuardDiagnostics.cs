using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace ClaudeGuardNative
{
    internal static class GuardDiagnostics
    {
        private const int MaxBytes = 65536;
        private const string ExitAttemptPattern = "(?:Configuration|Route|Bind|DNS|TCP|TLS|HTTP|Trace|Policy)\\.(?:Timeout|Reset|Transport|Authentication|Certificate|Rejected|Invalid|Other|Verified)";
        private static readonly Regex ExitHistoryPattern = new Regex(
            "\\A" + ExitAttemptPattern + "(?:," + ExitAttemptPattern + "){0,4}\\z", RegexOptions.CultureInvariant);
        // Each attempt is ordinal/count:DNS/TCP/TLS/HTTP/TLS socket timeout/total. All times are in ms, capped at 999999.
        // Zero destinations means resolution did not complete; -1 means a stage or timeout was not reached.
        // The socket timeout is per operation. It is not a deadline for the whole TLS handshake.
        private const string ExitTimingPattern = "[0-9]{1,6}/[0-9]{1,6}:(?:-1|[0-9]{1,6})(?:/(?:-1|[0-9]{1,6})){4}/[0-9]{1,6}";
        private static readonly Regex ExitAttemptTimingPattern = new Regex(
            "\\A" + ExitTimingPattern + "(?:," + ExitTimingPattern + "){0,4}\\z", RegexOptions.CultureInvariant);
        private static readonly Encoding Utf8 = new UTF8Encoding(false);
        internal static readonly string LogFolder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClaudeGuardNative");

        internal static void Record(string action, GuardResult result)
        {
            try
            {
                // Background maintenance runs elevated and reports on its own output stream.
                if (GuardEngine.IsElevated())
                    return;
                DirectoryInfo directory = Directory.CreateDirectory(LogFolder);
                if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                    return;
                string path = Path.Combine(LogFolder, "events.log");
                string previous = Path.Combine(LogFolder, "events.previous.log");
                string line = FormatEvent(action, result);

                using (var guard = new FileStream(Path.Combine(LogFolder, "events.lock"),
                    FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                {
                    if (LogLength(path) + Utf8.GetByteCount(line) > MaxBytes)
                    {
                        LogLength(previous);
                        File.Delete(previous);
                        File.Move(path, previous);
                    }
                    File.AppendAllText(path, line, Utf8);
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        internal static string FormatEvent(string action, GuardResult result)
        {
            string outcome = !result.Ok ? "failed" : result.Ready ? "ready" : "completed";
            return DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                + " " + action + " " + outcome
                + (String.IsNullOrEmpty(result.ExitStatus) || result.ExitStatus == "Not checked" ? "" : " exit=" + result.ExitStatus)
                + (String.IsNullOrEmpty(result.ProxyIssue) || result.ProxyIssue == "None" ? "" : " proxy=" + result.ProxyIssue)
                + (result.RegionalStatus == "Blocked" || result.RegionalStatus == "Unverified" ? " regional=" + result.RegionalStatus : "")
                + FormatTripFields(result)
                + Environment.NewLine;
        }

        private static string FormatTripFields(GuardResult result)
        {
            var fields = new StringBuilder();
            switch (result.ExitFailureStage)
            {
                case "Configuration":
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
            if (result.ProcessIdentityFailure)
                fields.Append(" failureStage=ProcessIdentity");
            else if (result.GuardReason == "firewall-coverage")
                fields.Append(" failureStage=FirewallCoverage");
            switch (result.ShutdownStatus)
            {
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
