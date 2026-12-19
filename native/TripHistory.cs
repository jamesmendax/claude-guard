using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace ClaudeGuardNative
{
    internal static partial class GuardDiagnostics
    {
        // A local event is not an authorization source. Render only the typed, allowlisted fields.
        private sealed class TripEntry
        {
            internal DateTime When;
            internal string Mode, Cause, Shutdown, Key, Stage, History, Timing;
            internal string[] Ages;
            internal string Admission, Interrupted, Startup;
            internal bool Legacy, BeforeLaunch;
        }

        private static readonly Regex TripIdentity = new Regex(@"\A[a-f0-9]{32}\z", RegexOptions.CultureInvariant);
        private static readonly Regex TripStage = new Regex(@"\A(?:DNS|TCP|TLS|HTTP|Trace|Bind|Configuration|Route|Deadline|Policy)\z", RegexOptions.CultureInvariant);
        internal static string StartupLabel(string stage, bool zh)
        {
            switch (stage)
            {
                case "Admission": return zh ? "\u53d6\u5f97\u542f\u52a8\u6743\u9650" : "Guard startup lock";
                case "Region": return zh ? "Windows \u8bed\u8a00\u548c\u5730\u533a" : "Windows language and region";
                case "Policy": return zh ? "\u8bfb\u53d6\u9632\u62a4\u8bbe\u7f6e" : "Saved protection policy";
                case "Inventory": return zh ? "\u6838\u5bf9\u5e94\u7528\u548c\u7f51\u7edc" : "Application and network details";
                case "Ownership": return zh ? "\u6838\u5bf9\u8fdb\u7a0b\u5f52\u5c5e" : "Process ownership";
                case "Firewall": return zh ? "\u6838\u5bf9\u9632\u706b\u5899\u89c4\u5219" : "Firewall coverage";
                case "Exit": return zh ? "\u6838\u5bf9\u7f51\u7edc\u51fa\u53e3" : "Exit verification";
                case "TimeZone": return zh ? "\u6838\u5bf9\u65f6\u533a" : "Session time zone";
                case "Local": return zh ? "\u68c0\u67e5\u672c\u673a\u7f51\u7edc\u548c\u5e94\u7528" : "Local network and applications";
                case "Binding": return zh ? "\u6838\u5bf9\u7f51\u5361\u548c\u5730\u5740" : "Network adapter and address";
                case "Creation": return zh ? "Windows \u5efa\u7acb\u8fdb\u7a0b" : "Windows process creation";
                case "Identity": return zh ? "\u6838\u5bf9\u5e94\u7528\u8eab\u4efd" : "Application identity";
                case "Package": return zh ? "\u6838\u5bf9\u5b89\u88c5\u5305\u548c\u8fdb\u7a0b\u5f52\u5c5e" : "Windows app registration and job membership";
                case "Freshness": return zh ? "\u6838\u5bf9\u672c\u673a\u548c\u51fa\u53e3\u68c0\u67e5\u662f\u5426\u4ecd\u7136\u6709\u6548" : "Age of local and exit checks";
                case "FirewallAge": return zh ? "\u6838\u5bf9\u9632\u706b\u5899\u68c0\u67e5\u662f\u5426\u4ecd\u7136\u6709\u6548" : "Age of firewall checks";
                case "Monitor": return zh ? "\u542f\u52a8\u9632\u62a4\u76d1\u63a7" : "Starting the protection monitor";
                case "Resume": return zh ? "\u653e\u884c\u53d7\u4fdd\u62a4\u7684\u5e94\u7528" : "Resuming the protected application";
                case "RenewPolicy": return zh ? "\u590d\u6838\u9632\u62a4\u8bbe\u7f6e" : "Rechecking the protection policy";
                case "RenewLocal": return zh ? "\u590d\u6838\u7f51\u7edc\u548c\u5e94\u7528" : "Rechecking the network and applications";
                case "RenewExit": return zh ? "\u590d\u6838\u7f51\u7edc\u51fa\u53e3" : "Rechecking the exit";
                case "RenewFirewall1": return zh ? "\u590d\u6838\u7b2c 1 \u7ec4\u9632\u706b\u5899\u89c4\u5219" : "Rechecking firewall group 1";
                case "RenewFirewall2": return zh ? "\u590d\u6838\u7b2c 2 \u7ec4\u9632\u706b\u5899\u89c4\u5219" : "Rechecking firewall group 2";
                case "RenewFirewall": return zh ? "\u590d\u6838\u9632\u706b\u5899\u89c4\u5219" : "Rechecking firewall coverage";
                case "RenewOwnership": return zh ? "\u590d\u6838\u7b49\u5019\u653e\u884c\u7684\u8fdb\u7a0b" : "Rechecking the suspended process";
                case "RenewTimeZone": return zh ? "\u590d\u6838\u65f6\u533a" : "Rechecking the time zone";
                default: return "";
            }
        }

        private static string TripField(string line, string field)
        {
            string prefix = " " + field + "=";
            int index = line.IndexOf(prefix, StringComparison.Ordinal);
            if (index < 0) return "";
            int start = index + prefix.Length;
            int end = line.IndexOf(' ', start);
            return end < 0 ? line.Substring(start) : line.Substring(start, end - start);
        }

        private static TripEntry ParseTripLine(string line)
        {
            if (String.IsNullOrEmpty(line) || line.Length > 4096) return null;
            string[] parts = line.Split(new[] { ' ' }, 4);
            DateTime timestamp;
            if (parts.Length != 4 || parts[2] != "failed" ||
                (parts[1] != "LaunchCli" && parts[1] != "Launch" && parts[1] != "Adopt") ||
                !DateTime.TryParseExact(parts[0], "O", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out timestamp) ||
                timestamp.Kind != DateTimeKind.Utc) return null;
            string shutdown = TripField(line, "shutdown");
            string trip = TripField(line, "trip");
            string key = TripField(line, "tripId");
            string live = TripField(line, "live");
            string admission = TripField(line, "admissionMs");
            bool measured = Regex.IsMatch(admission, @"\A(?:(?:-|[0-9]{1,6})/){3}[0-9]{1,6}\z", RegexOptions.CultureInvariant);
            string startup = TripField(line, "startupStage");
            bool hasStartup = parts[1] != "Adopt" && live == "" && key == "" && StartupLabel(startup, false).Length > 0 &&
                (shutdown == "" || shutdown == "NotAttempted" || shutdown == "Confirmed" || shutdown == "Unconfirmed");
            bool legacy = !hasStartup && live == "" && key == "" && trip == "" && !measured &&
                (shutdown == "Confirmed" || shutdown == "Unconfirmed") &&
                (line + " ").IndexOf(" exit=Probe failed ", StringComparison.Ordinal) >= 0;
            bool before = hasStartup || live == "" && key == "" && trip == "" &&
                ((measured && (shutdown == "Confirmed" || shutdown == "Unconfirmed")) ||
                 (shutdown == "NotAttempted" && (measured || (line + " ").IndexOf(" exit=Probe failed ", StringComparison.Ordinal) >= 0 ||
                  (line + " ").IndexOf(" exit=Policy mismatch ", StringComparison.Ordinal) >= 0 ||
                  TripStage.IsMatch(TripField(line, "exitStage")) || TripField(line,"failureStage") == "FirewallCoverage")));
            if (!legacy && !before && (live != "1" || !TripIdentity.IsMatch(key) || key == new string('0', 32))) return null;
            string stage = TripField(line, "exitStage");
            string history = TripField(line, "exitHistory");
            string timing = TripField(line, "exitTiming");
            string step = TripField(line, "interrupted");
            return new TripEntry
            {
                When = timestamp, Mode = parts[1], Cause = trip, Shutdown = shutdown, Legacy = legacy, BeforeLaunch = before, Key = key,
                Startup = hasStartup ? startup : "",
                Stage = TripStage.IsMatch(stage) ? stage : "",
                History = ExitHistoryPattern.IsMatch(history) ? history : "",
                Timing = ExitAttemptTimingPattern.IsMatch(timing) ? timing : "",
                Admission = measured ? admission : "",
                Interrupted = live == "1" && StepPattern.IsMatch(step) ? step : "",
                Ages = new[] { TripField(line,"exitAgeMs"), TripField(line,"localAgeMs"),
                    TripField(line,"firewall1AgeMs"), TripField(line,"firewall2AgeMs") }
            };
        }

        private static string DescribeTripCause(string cause, bool zh)
        {
            switch (cause)
            {
                case "ExitExpired": return zh ? "\u51fa\u53e3\u8d85\u8fc7\u65f6\u9650\u4ecd\u672a\u91cd\u65b0\u6838\u9a8c\u901a\u8fc7\u3002" : "The last verified exit was too old.";
                case "LocalExpired": return zh ? "\u672c\u673a\u9632\u62a4\u68c0\u67e5\u672a\u6309\u65f6\u5b8c\u6210\u3002" : "The local protection check did not finish in time.";
                case "Firewall1Expired": return zh ? "\u7b2c 1 \u7ec4\u9632\u706b\u5899\u89c4\u5219\u672a\u6309\u65f6\u6838\u9a8c\u3002" : "Firewall check 1 did not finish in time.";
                case "Firewall2Expired": return zh ? "\u7b2c 2 \u7ec4\u9632\u706b\u5899\u89c4\u5219\u672a\u6309\u65f6\u6838\u9a8c\u3002" : "Firewall check 2 did not finish in time.";
                case "LocalInvalid": return zh ? "\u672c\u673a\u68c0\u67e5\u7ed3\u679c\u7f3a\u5931\u6216\u5df2\u8fc7\u671f\u3002" : "The local check returned missing or stale evidence.";
                case "BindingChanged": return zh ? "\u53d7\u4fdd\u62a4\u7684\u7f51\u5361\u6216\u7f51\u5361\u5730\u5740\u5df2\u6539\u53d8\u3002" : "The protected network adapter or its address changed.";
                case "FirewallInvalid": return zh ? "\u9632\u706b\u5899\u6821\u9a8c\u65f6\u95f4\u5f02\u5e38\uff0c\u7ed3\u679c\u65e0\u6cd5\u786e\u8ba4\u3002" : "Guard could not verify the time of the firewall check.";
                case "ExitInterrupted": return zh ? "\u51fa\u53e3\u68c0\u67e5\u88ab\u4e2d\u65ad\u3002" : "The exit check was interrupted.";
                case "ExitRejected": return zh ? "\u51fa\u53e3\u53d1\u751f\u53d8\u5316\u6216\u4e0d\u7b26\u5408\u5df2\u6279\u51c6\u7684\u7b56\u7565\u3002" : "The exit changed or did not match the approved policy.";
                case "ExitUnverified": return zh ? "\u51fa\u53e3\u672a\u80fd\u6838\u9a8c\u901a\u8fc7\u3002" : "The exit could not be verified.";
                case "ExitStale": return zh ? "\u6536\u5230\u7684\u51fa\u53e3\u6838\u9a8c\u7ed3\u679c\u5df2\u7ecf\u8fc7\u671f\u3002" : "The exit check returned an expired result.";
                case "MonitorError": return zh ? "\u5b88\u536b\u76d1\u63a7\u7a0b\u5e8f\u53d1\u751f\u5185\u90e8\u9519\u8bef\u3002" : "The protection monitor reported an internal error.";
                case "FirewallCoverage": return zh ? "\u65e0\u6cd5\u786e\u8ba4\u9632\u706b\u5899\u5df2\u8986\u76d6\u6240\u6709\u53d7\u4fdd\u62a4\u7684\u7a0b\u5e8f\u548c\u7f51\u5361\u3002" : "The required firewall coverage could not be confirmed.";
                case "RouteChanged": return zh ? "\u65e0\u6cd5\u786e\u8ba4\u6d41\u91cf\u4ecd\u8d70\u53d7\u4fdd\u62a4\u7684\u7ebf\u8def\u3002" : "The protected route could not be confirmed.";
                case "ProxyChanged": return zh ? "\u7cfb\u7edf\u4ee3\u7406\u6821\u9a8c\u5931\u8d25\u3002" : "The proxy check failed.";
                case "ProcessIdentity": return zh ? "\u65e0\u6cd5\u6838\u5bf9\u8fd0\u884c\u4e2d\u7a0b\u5e8f\u7684\u8eab\u4efd\u3002" : "Guard could not verify the running program.";
                case "PolicyChanged": return zh ? "\u9632\u62a4\u7b56\u7565\u5df2\u66f4\u6539\u6216\u65e0\u6cd5\u6838\u5b9e\u3002" : "The protection policy changed or could not be verified.";
                case "TimeZoneChanged": return zh ? "\u4f1a\u8bdd\u65f6\u533a\u6821\u9a8c\u5931\u8d25\u3002" : "The session time zone could not be verified.";
                case "LocalCheckFailed": return zh ? "\u672c\u673a\u9632\u62a4\u68c0\u67e5\u5931\u8d25\uff0c\u5177\u4f53\u9879\u76ee\u672a\u8bb0\u5f55\u3002" : "A local protection check failed. The component was not recorded.";
                default: return zh ? "\u5b88\u536b\u89e6\u53d1\u4e86\u4fdd\u62a4\uff0c\u672a\u80fd\u786e\u5b9a\u5177\u4f53\u539f\u56e0\u3002" : "Guard tripped. The cause is unavailable.";
            }
        }

        private static string DescribeTripAge(string value, bool zh)
        {
            int n;
            if (!Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out n) || n > 999999)
                return zh ? "\u672a\u5355\u72ec\u8ba1\u65f6" : "not timed separately";
            return (n / 1000m).ToString("0.000", CultureInfo.InvariantCulture) + (zh ? " \u79d2" : " s");
        }

        private static string StageName(string step, bool zh)
        {
            if (!zh) return step;
            switch (step)
            {
                case "Job": return "\u68c0\u67e5\u53d7\u4fdd\u62a4\u8fdb\u7a0b";
                case "QueueRead": return "\u63d0\u4ea4\u9632\u706b\u5899\u68c0\u67e5";
                case "Processes": return "\u6838\u5bf9\u8fdb\u7a0b\u8eab\u4efd";
                case "Rules": return "\u8bfb\u53d6\u672c\u673a\u89c4\u5219";
                case "Inventory": return "\u68c0\u67e5\u7a0b\u5e8f\u548c\u7f51\u7edc\u914d\u7f6e";
                case "Firewall": return "\u6838\u5bf9\u5b9e\u9645\u751f\u6548\u7684\u9632\u706b\u5899\u89c4\u5219";
                case "Scope": return "\u6838\u5bf9\u9632\u62a4\u8303\u56f4";
                case "Tick": return "\u7b49\u5f85\u4e0b\u4e00\u6b21\u68c0\u67e5";
                case "Queue": return "\u7b49\u5f85\u540e\u53f0\u68c0\u67e5";
                case "Start": return "\u51c6\u5907\u68c0\u67e5";
                case "Configuration": return "\u914d\u7f6e";
                case "Route": return "\u7f51\u7edc\u7ebf\u8def";
                case "Bind": return "\u6838\u5bf9\u7f51\u5361";
                case "DNS": return "\u89e3\u6790\u57df\u540d (DNS)";
                case "TCP": return "\u5efa\u7acb\u8fde\u63a5 (TCP)";
                case "TLS": return "\u5efa\u7acb\u52a0\u5bc6\u8fde\u63a5 (TLS)";
                case "HTTP": return "\u7b49\u5019\u670d\u52a1\u5668\u54cd\u5e94 (HTTP)";
                case "Trace": return "\u8bfb\u53d6\u51fa\u53e3\u4fe1\u606f";
                case "Policy": return "\u6838\u5bf9\u5141\u8bb8\u7684\u51fa\u53e3";
                case "Deadline": return "\u8d85\u8fc7\u6838\u9a8c\u65f6\u9650";
                case "Retry": return "\u7b49\u5f85\u91cd\u8bd5";
                case "Result": return "\u5904\u7406\u7ed3\u679c";
                default: return step;
            }
        }

        private static void DescribeTrip(StringBuilder output, TripEntry e, bool zh)
        {
            string mode = e.Mode == "LaunchCli" ? "CLI" : e.Mode == "Launch" ? "Desktop" : (zh ? "\u63a5\u7ba1\u5df2\u6709\u4f1a\u8bdd" : "Adopted session");
            string stop = e.Shutdown == "Confirmed" ? (zh ? "\u5df2\u786e\u8ba4\u505c\u6b62" : "Shutdown confirmed") :
                e.Shutdown == "Unconfirmed" ? (zh ? "\u5c1a\u672a\u786e\u8ba4\u505c\u6b62" : "Shutdown unconfirmed") :
                e.Shutdown == "Pending" ? (zh ? "\u7b49\u5f85\u505c\u6b62\u7ed3\u679c\uff0c\u8bf7\u5237\u65b0" : "Shutdown pending. Refresh for the result.") :
                (zh ? "\u505c\u6b62\u7ed3\u679c\u672a\u77e5" : "Shutdown result unavailable");
            if (e.BeforeLaunch)
            {
                string heading = zh ? "\u542f\u52a8\u88ab\u62e6\u622a" : "Launch blocked before session start";
                stop = e.Shutdown == "NotAttempted" || String.IsNullOrEmpty(e.Shutdown) ? heading : heading + "   " + stop;
            }
            output.Append(e.When.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture))
                  .Append("   ").Append(mode).Append("   ").AppendLine(stop);
            if (e.BeforeLaunch)
            {
                if (e.Startup.Length != 0)
                    output.Append(zh ? "\u542f\u52a8\u5931\u8d25\u73af\u8282    " : "Startup step    ").AppendLine(StartupLabel(e.Startup, zh));
                if (e.Stage == "Deadline") output.AppendLine(zh ? "\u542f\u52a8\u524d\u672a\u80fd\u53ca\u65f6\u83b7\u5f97\u6700\u65b0\u6838\u9a8c\u7ed3\u679c\u3002" : "Guard could not obtain fresh evidence before launch.");
                else if (e.Stage.Length == 0 && e.Startup.Length == 0) output.AppendLine(zh ? "\u542f\u52a8\u524d\u68c0\u67e5\u672a\u901a\u8fc7\uff0c\u5177\u4f53\u73af\u8282\u672a\u8bb0\u5f55\u3002" : "Preflight check failed. The failed stage was not recorded.");
            }
            else if (e.Legacy)
            {
                output.AppendLine(zh ? "\u65e7\u7248\u8bb0\u5f55\u4e3a\u63a2\u6d4b\u5931\u8d25\u3002\u65e7\u7248\u672a\u8bb0\u5f55\u5177\u4f53\u539f\u56e0\u548c\u5404\u9879\u65f6\u957f\u3002" :
                    "Legacy probe failure. The earlier version did not record the specific cause or check ages.");
            }
            else
            {
                output.Append(DescribeTripCause(e.Cause, zh));
                if (!String.IsNullOrEmpty(e.Cause) && ProtectionTripPattern.IsMatch(e.Cause + " exitAgeMs=0 localAgeMs=0 firewall1AgeMs=0 firewall2AgeMs=0"))
                    output.Append("  (").Append(e.Cause).Append(")");
                output.AppendLine();
                output.Append(zh ? "\u8ddd\u4e0a\u6b21\u901a\u8fc7\u68c0\u67e5\u7684\u8d77\u59cb\u65f6\u95f4    \u51fa\u53e3 " : "Age of last successful checks    Exit ")
                    .Append(DescribeTripAge(e.Ages[0], zh)).Append(zh ? "    \u672c\u673a " : "    Local ").AppendLine(DescribeTripAge(e.Ages[1], zh));
                output.Append(zh ? "\u9632\u706b\u5899\u7b2c 1 \u7ec4 " : "Firewall group 1 ").Append(DescribeTripAge(e.Ages[2], zh))
                    .Append(zh ? "    \u7b2c 2 \u7ec4 " : "    Group 2 ").AppendLine(DescribeTripAge(e.Ages[3], zh));
            }
            if (e.Stage.Length != 0) output.Append(zh ? "\u5931\u8d25\u73af\u8282 " : "Failed stage ").AppendLine(StageName(e.Stage, zh));
            if (e.Interrupted.Length != 0)
            {
                string[] step = e.Interrupted.Split('/');
                output.Append(zh ? "\u4e2d\u65ad\u65f6\u6b63\u5728\u8fdb\u884c\u7684\u6b65\u9aa4    " : "In progress at cutoff    ");
                if (step[0] != "0") output.Append(zh ? "\u5c1d\u8bd5 " : "Attempt ").Append(step[0]).Append("   ");
                output.Append(StageName(step[1], zh)).Append("   ").AppendLine(DescribeTripAge(step[2], zh));
            }
            if (e.BeforeLaunch && e.Admission.Length != 0)
            {
                string[] t = e.Admission.Split('/');
                output.Append(zh ? "\u542f\u52a8\u590d\u6838\u7d2f\u8ba1\u7528\u65f6\uff08\u6beb\u79d2\uff09    \u672c\u673a " : "Elapsed from final recheck start (ms)    Local ").Append(t[0])
                    .Append(zh ? "    \u9632\u706b\u5899 " : "    Firewall ").Append(t[1]).Append(zh ? "    \u8fdb\u7a0b " : "    Processes ").Append(t[2])
                    .Append(zh ? "    \u7ed3\u675f " : "    End ").AppendLine(t[3]);
            }
            if (e.History.Length != 0)
            {
                string[] attempts = e.History.Split(',');
                string[] times = e.Timing.Split(',');
                for (int i = 0; i < attempts.Length; ++i)
                {
                    output.Append(zh ? "\u5c1d\u8bd5 " : "Attempt ").Append(i + 1).Append("   ").Append(attempts[i]);
                    if (times.Length == attempts.Length && times[i].Length != 0)
                    {
                        int last = times[i].LastIndexOf('/');
                        output.Append("   ").Append(times[i].Substring(last + 1)).Append(" ms");
                    }
                    output.AppendLine();
                }
            }
        }

        internal static string FormatTripLog(IEnumerable<string> lines, bool zh)
        {
            var entries = new List<TripEntry>();
            var incidents = new Dictionary<string, TripEntry>(StringComparer.Ordinal);
            foreach (string line in lines)
            {
                TripEntry e = ParseTripLine(line);
                if (e == null) continue;
                if (e.Legacy || e.BeforeLaunch) { entries.Add(e); continue; }
                TripEntry initial;
                if (!incidents.TryGetValue(e.Key, out initial))
                {
                    incidents.Add(e.Key, e);
                    entries.Add(e);
                    continue;
                }
                if (initial.Mode != e.Mode) continue;
                if (e.When < initial.When) initial.When = e.When;
                if (e.Shutdown == "Confirmed" || e.Shutdown == "Unconfirmed") initial.Shutdown = e.Shutdown;
                if (initial.Cause.Length == 0) initial.Cause = e.Cause;
                if (initial.Stage.Length == 0) initial.Stage = e.Stage;
                if (initial.History.Length == 0) initial.History = e.History;
                if (initial.Timing.Length == 0) initial.Timing = e.Timing;
                if (initial.Interrupted.Length == 0) initial.Interrupted = e.Interrupted;
                for (int n = 0; n < initial.Ages.Length; n++)
                    if (initial.Ages[n].Length == 0) initial.Ages[n] = e.Ages[n];
            }
            if (entries.Count == 0) return zh ? "\u672c\u673a\u4fdd\u7559\u7684\u65e5\u5fd7\u91cc\u6ca1\u6709\u7194\u65ad\u8bb0\u5f55\u3002\u521a\u521a\u53d1\u751f\u7194\u65ad\u65f6\uff0c\u8bf7\u7a0d\u540e\u5237\u65b0\u3002" :
                "No trips are recorded in the retained local logs. Refresh if Guard has just stopped a session.";
            entries.Sort((x, y) => y.When.CompareTo(x.When));
            var output = new StringBuilder();
            foreach (TripEntry e in entries)
            {
                if (output.Length > 0) output.AppendLine();
                DescribeTrip(output, e, zh);
            }
            return output.ToString().TrimEnd();
        }

        internal static string ReadTripLog(bool chinese)
        {
            var lines = new List<string>();
            bool unavailable = false;
            foreach (string name in new[] { "events.previous.log", "events.log" })
            {
                try
                {
                    if ((File.GetAttributes(LogFolder) & FileAttributes.ReparsePoint) != 0)
                        throw new IOException("The local log folder is redirected.");
                    string file = Path.Combine(LogFolder, name);
                    if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                        throw new IOException("The local log file is redirected.");
                    using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        if (stream.Length > MaxBytes) throw new IOException("Unexpected log size.");
                        byte[] bytes = new byte[(int)stream.Length];
                        int total = 0, read;
                        while (total < bytes.Length && (read = stream.Read(bytes, total, bytes.Length - total)) > 0)
                            total += read;
                        if (total != bytes.Length) unavailable = true;
                        lines.AddRange(Utf8.GetString(bytes, 0, total).Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries));
                    }
                }
                catch (FileNotFoundException) { }
                catch (DirectoryNotFoundException) { }
                catch (IOException) { unavailable = true; }
                catch (UnauthorizedAccessException) { unavailable = true; }
                catch (System.Security.SecurityException) { unavailable = true; }
            }
            string text = FormatTripLog(lines, chinese);
            if (!unavailable) return text;
            string notice = chinese ? "\u90e8\u5206\u65e5\u5fd7\u65e0\u6cd5\u8bfb\u53d6\uff0c\u8bb0\u5f55\u53ef\u80fd\u4e0d\u5b8c\u6574\u3002\u8bf7\u7a0d\u540e\u5237\u65b0\u3002" :
                "Some log files could not be read. This list may be incomplete. Refresh to retry.";
            return text.IndexOf(Environment.NewLine, StringComparison.Ordinal) < 0 ? notice : notice + Environment.NewLine + Environment.NewLine + text;
        }
    }
}
