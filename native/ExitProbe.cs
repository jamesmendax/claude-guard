using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace ClaudeGuardNative
{
    public sealed class ExitPolicy
    {
        public int Version = 1;
        public bool Enabled = false;
        public string TargetHost = "claude.ai";
        public string[] AllowedCountries = new string[0];
        public string[] AllowedIpv4s = new string[0];
        public int MonitorIntervalSeconds = 45;
        public int TransientFailureTolerance = 3;

        public static ExitPolicy CreateDefault()
        {
            return new ExitPolicy
            {
                Version = 1,
                Enabled = false,
                TargetHost = "claude.ai",
                AllowedCountries = new string[0],
                AllowedIpv4s = new string[0],
                MonitorIntervalSeconds = 45,
                TransientFailureTolerance = 3
            };
        }
    }

    public sealed class ExitProbeResult
    {
        public bool Ok;
        public bool PolicyAllowed;
        public bool TransientFailure;
        public string FailureStage;
        public string FailureReason = "";
        public string AttemptHistory = "";
        public string AttemptTiming = "";
        public int Attempts;
        [ScriptIgnore] public long AttemptStartedTicks;
        [ScriptIgnore] public long AttemptFinishedTicks { get; internal set; }
        internal bool AttemptBudgetCanceled;
        // Internal transport observation only. Neither a policy nor a
        // deserialized result can grant additional proof lifetime.
        internal bool ReplyObserved, EmptyResponseRead;
        // Written only by the local independent transport, never read from a response.
        internal int IndependentLookupMs;
        public string Host;
        public string Ip;
        public string MaskedIp;
        public string Country;
        public string Colo;
        public int LatencyMs;
        public string CheckedUtc;
        public string Message;

        public ExitProbeResult()
        {
            FailureStage = "";
            Host = "";
            Ip = "";
            MaskedIp = "";
            Country = "";
            Colo = "";
            CheckedUtc = "";
            Message = "";
        }
    }

    public sealed class ExitPolicyReadResult
    {
        public bool Found;
        public ExitPolicy Policy;
    }

    public static class ExitPolicyStore
    {
        private const int MaxPolicyBytes = 65536;
        private static readonly Encoding Utf8 = new UTF8Encoding(false);
        private static readonly Regex HostPattern = new Regex(
            @"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$",
            RegexOptions.Compiled);
        private static readonly Regex CountryPattern = new Regex(@"^[A-Z]{2}$", RegexOptions.Compiled);

        public static string DefaultPath
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "ClaudeGuardNative",
                    "exit-policy.json");
            }
        }

        public static ExitPolicy Load()
        {
            return Load(DefaultPath);
        }

        public static ExitPolicy Load(string path)
        {
            return ReadWithPresence(path).Policy;
        }

        public static ExitPolicyReadResult ReadWithPresence()
        {
            return ReadWithPresence(DefaultPath);
        }

        public static ExitPolicyReadResult ReadWithPresence(string path)
        {
            if (String.IsNullOrWhiteSpace(path))
                return MissingPolicy();

            FileAttributes attributes;
            try { attributes = File.GetAttributes(path); }
            catch (FileNotFoundException) { return MissingPolicy(); }
            catch (DirectoryNotFoundException) { return MissingPolicy(); }
            if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new IOException("The exit policy is not a regular file.");

            string folder = Path.GetDirectoryName(path);
            if (!String.IsNullOrEmpty(folder) && Directory.Exists(folder))
            {
                var dirInfo = new DirectoryInfo(folder);
                if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("The exit policy directory is not a regular directory.");
            }
            var info = new FileInfo(path);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.Length > MaxPolicyBytes)
                throw new IOException("The exit policy file could not be trusted.");

            string json = File.ReadAllText(path, Utf8);
            var serializer = new JavaScriptSerializer();
            ExitPolicy parsed = serializer.Deserialize<ExitPolicy>(json);
            if (parsed == null)
                throw new InvalidOperationException("The exit policy file is empty or malformed.");
            return new ExitPolicyReadResult { Found = true, Policy = NormalizeAndValidate(parsed) };
        }

        private static ExitPolicyReadResult MissingPolicy()
        {
            return new ExitPolicyReadResult { Found = false, Policy = ExitPolicy.CreateDefault() };
        }

        public static void Save(ExitPolicy policy)
        {
            Save(policy, DefaultPath);
        }

        public static void Save(ExitPolicy policy, string path)
        {
            ExitPolicy clean = NormalizeAndValidate(policy);
            string folder = Path.GetDirectoryName(path);
            if (String.IsNullOrWhiteSpace(folder))
                throw new InvalidOperationException("Invalid exit policy path.");

            DirectoryInfo dir = Directory.CreateDirectory(folder);
            if ((dir.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The exit policy directory is not a regular directory.");

            if (File.Exists(path))
            {
                var existing = new FileInfo(path);
                if ((existing.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("The exit policy file is not a regular file.");
            }

            string json = new JavaScriptSerializer().Serialize(clean);
            string temp = Path.Combine(folder, "exit-policy-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllText(temp, json, Utf8);
                if (File.Exists(path))
                    File.Replace(temp, path, null);
                else
                    File.Move(temp, path);
            }
            finally
            {
                if (File.Exists(temp))
                    File.Delete(temp);
            }
        }

        public static ExitPolicy NormalizeAndValidate(ExitPolicy policy)
        {
            if (policy == null)
                return ExitPolicy.CreateDefault();
            if (policy.Version != 1)
                throw new InvalidOperationException("Unsupported exit policy version.");

            string host = NormalizeHost(policy.TargetHost);
            string[] countries = NormalizeCountries(policy.AllowedCountries);
            string[] ipv4s = NormalizeIpv4s(policy.AllowedIpv4s);
            int interval = policy.MonitorIntervalSeconds;
            if (interval < 15)
                interval = 15;
            if (interval > 300)
                interval = 300;

            int tolerance = policy.TransientFailureTolerance;
            if (tolerance <= 0)
                tolerance = 3;
            if (tolerance > 5)
                tolerance = 5;

            return new ExitPolicy
            {
                Version = 1,
                Enabled = policy.Enabled,
                TargetHost = host,
                AllowedCountries = countries,
                AllowedIpv4s = ipv4s,
                MonitorIntervalSeconds = interval,
                TransientFailureTolerance = tolerance
            };
        }

        // A diagnostic may test a country alone. A protected session also
        // needs an explicitly saved address. Never learn it from the probe.
        public static bool IsApprovedSessionExit(ExitPolicy policy, ExitProbeResult sample)
        {
            if (policy == null || !policy.Enabled || sample == null || !sample.Ok ||
                !sample.PolicyAllowed || String.IsNullOrEmpty(sample.Ip))
                return false;

            ExitPolicy clean;
            try { clean = NormalizeAndValidate(policy); }
            catch (InvalidOperationException) { return false; }
            if (!clean.Enabled || Array.IndexOf(clean.AllowedIpv4s, sample.Ip) < 0)
                return false;
            return clean.AllowedCountries.Length == 0 ||
                Array.IndexOf(clean.AllowedCountries, sample.Country) >= 0;
        }

        public static string NormalizeHost(string host)
        {
            string trimmed = host == null ? "" : host.Trim().ToLowerInvariant();
            if (trimmed.Length == 0)
                return "claude.ai";
            if (trimmed.Length > 253 || !HostPattern.IsMatch(trimmed))
                throw new InvalidOperationException("Invalid exit probe host name: " + host);
            return trimmed;
        }

        public static string[] NormalizeCountries(IEnumerable<string> raw)
        {
            var set = new HashSet<string>(StringComparer.Ordinal);
            var list = new List<string>();
            if (raw != null)
            {
                foreach (string item in raw)
                {
                    if (String.IsNullOrWhiteSpace(item))
                        continue;
                    string code = item.Trim().ToUpperInvariant();
                    if (!CountryPattern.IsMatch(code) || code == "XX" || code == "T1")
                        throw new InvalidOperationException("Invalid ISO 3166-1 alpha-2 country code: " + item);
                    if (set.Add(code))
                        list.Add(code);
                }
            }
            list.Sort(StringComparer.Ordinal);
            return list.ToArray();
        }

        public static string[] ParseCsvTokens(string text)
        {
            if (String.IsNullOrWhiteSpace(text))
                return new string[0];
            string[] parts = text.Split(new[] { ',', ';', '\r', '\n', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            return parts;
        }

        public static string[] NormalizeIpv4s(IEnumerable<string> raw)
        {
            var set = new HashSet<string>(StringComparer.Ordinal);
            var list = new List<string>();
            if (raw != null)
            {
                foreach (string item in raw)
                {
                    if (String.IsNullOrWhiteSpace(item))
                        continue;
                    string trimmed = item.Trim();
                    IPAddress ip;
                    if (!IPAddress.TryParse(trimmed, out ip) ||
                        ip.AddressFamily != AddressFamily.InterNetwork ||
                        !String.Equals(ip.ToString(), trimmed, StringComparison.Ordinal))
                        throw new InvalidOperationException("Invalid canonical IPv4 address: " + item);
                    if (set.Add(trimmed))
                        list.Add(trimmed);
                }
            }
            list.Sort(StringComparer.Ordinal);
            return list.ToArray();
        }

        public static string MaskIpv4(string ip)
        {
            if (String.IsNullOrWhiteSpace(ip))
                return "";
            IPAddress parsed;
            if (!IPAddress.TryParse(ip, out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
                return "***";
            byte[] octets = parsed.GetAddressBytes();
            return octets[0].ToString(CultureInfo.InvariantCulture) + "." +
                octets[1].ToString(CultureInfo.InvariantCulture) + ".*.*";
        }
    }

    public sealed class ExitProbeBinding
    {
        public string Address;
        public int InterfaceIndex;
        public string InterfaceId;
    }

    public static class ExitProbe
    {
        private const int MaxResponseBytes = 16384;
        private static readonly Regex CountryPattern = new Regex(@"^[A-Z]{2}$", RegexOptions.Compiled);

        internal static ExitProbeResult CheckAfterPreflight(ExitPolicy policy, Func<ExitProbeBinding> preflight)
        {
            return new ProbeTrace("InitialPreflight").Run(
                () => CheckAfterPreflightCore(policy, preflight), CancellationToken.None);
        }

        private static ExitProbeResult CheckAfterPreflightCore(ExitPolicy policy, Func<ExitProbeBinding> preflight)
        {
            ExitPolicy clean = ExitPolicyStore.NormalizeAndValidate(policy);
            ExitProbeBinding binding;
            try
            {
                ProbeTrace.Stage("PreflightRoute");
                binding = preflight();
                if (binding == null || ParseOptionalIpv4(binding.Address) == null ||
                    binding.InterfaceIndex <= 0 || String.IsNullOrWhiteSpace(binding.InterfaceId))
                    throw new InvalidOperationException("The verified VPN has no usable IPv4 address.");
                FindSourceInterface(ParseOptionalIpv4(binding.Address), binding.InterfaceIndex, binding.InterfaceId);
            }
            catch (Exception error)
            {
                return new ExitProbeResult {
                    FailureStage = "Route", Attempts = 0, Host = clean.TargetHost,
                    CheckedUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    Message = "Exit probe skipped: local VPN route verification failed. " + error.Message
                };
            }
            return CheckOnInterface(clean, 6000, false, binding.Address, binding.InterfaceIndex, binding.InterfaceId);
        }

        // Resolve a fresh unambiguous IPv4 locally without a trip through
        // the same CIM provider currently serving both firewall readers.
        // Multiple addresses, unsupported interfaces or errors use the original
        // Windows selector. No address is remembered between calls.
        public static string SingleAdapterAddress(int expectedIndex, string expectedId)
        {
            if (expectedIndex <= 0 || String.IsNullOrWhiteSpace(expectedId)) return null;
            string address;
            int unused;
            if (LiveAdapterBinding.TryRead(null, expectedIndex, expectedId, out address, out unused))
                return address;
            return ManagedSingleAdapterAddress(expectedIndex, expectedId);
        }

        private static string ManagedSingleAdapterAddress(int expectedIndex, string expectedId)
        {
            try
            {
                string address = null;
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up ||
                        !nic.Supports(NetworkInterfaceComponent.IPv4)) continue;
                    var properties = nic.GetIPProperties();
                    var ipv4 = properties.GetIPv4Properties();
                    if (ipv4 == null) return null;
                    bool selected = ipv4.Index == expectedIndex;
                    if (selected != String.Equals(nic.Id.Trim('{','}'), expectedId.Trim('{','}'),
                        StringComparison.OrdinalIgnoreCase)) return null;
                    foreach (var item in properties.UnicastAddresses)
                    {
                        var ip = item.Address;
                        if (ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip) ||
                            ip.Equals(IPAddress.Any)) continue;
                        string value = ip.ToString();
                        if (value.StartsWith("169.254.", StringComparison.Ordinal)) continue;
                        if (!seen.Add(value)) return null;
                        if (!selected) continue;
                        if (address != null || item.DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred)
                            return null;
                        address = value;
                    }
                }
                return address;
            }
            catch (NetworkInformationException) { return null; }
            catch (NotSupportedException) { return null; }
        }

        private static int FindSourceInterface(IPAddress address, int expectedIndex, string expectedId)
        {
            if (address == null || address.AddressFamily != AddressFamily.InterNetwork ||
                address.Equals(IPAddress.Any) || IPAddress.IsLoopback(address))
                throw new InvalidOperationException("A specific VPN IPv4 source address is required.");
            int owner;
            string unused;
            if (!LiveAdapterBinding.TryRead(address, expectedIndex, expectedId, out unused, out owner))
                return ManagedSourceInterface(address, expectedIndex, expectedId);
            if (owner == 0)
                throw new InvalidOperationException("The VPN source interface is no longer available.");
            return owner;
        }

        private static int ManagedSourceInterface(IPAddress address, int expectedIndex, string expectedId)
        {
            int index = 0;
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                IPInterfaceProperties properties = nic.GetIPProperties();
                foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                {
                    if (!address.Equals(unicast.Address)) continue;
                    IPv4InterfaceProperties ipv4 = properties.GetIPv4Properties();
                    if (ipv4 == null || ipv4.Index <= 0 || (index != 0 && index != ipv4.Index))
                        throw new InvalidOperationException("The VPN source address has no unique interface identity.");
                    if ((expectedIndex > 0 && ipv4.Index != expectedIndex) ||
                        (!String.IsNullOrEmpty(expectedId) && !String.Equals(nic.Id.Trim('{', '}'), expectedId.Trim('{', '}'), StringComparison.OrdinalIgnoreCase)))
                        throw new InvalidOperationException("The VPN source interface identity changed after verification.");
                    index = ipv4.Index;
                }
            }
            if (index == 0)
                throw new InvalidOperationException("The VPN source interface is no longer available.");
            return index;
        }

        internal static void BindToInterface(Socket socket, IPAddress address, int expectedIndex, string expectedId)
        {
            int index = FindSourceInterface(address, expectedIndex, expectedId);
            // IP_UNICAST_IF uses an interface index in network byte order (Windows Winsock).
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(index));
            socket.Bind(new IPEndPoint(address, 0));
        }

        public static ExitProbeResult ParseTrace(string host, string body, int latencyMs)
        {
            var result = new ExitProbeResult
            {
                Host = host ?? "",
                LatencyMs = latencyMs < 0 ? 0 : latencyMs,
                CheckedUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
            };

            if (String.IsNullOrWhiteSpace(body))
            {
                result.Ok = false;
                result.TransientFailure = true;
                result.FailureStage = "Trace";
                result.Message = "Exit probe returned an empty trace response.";
                return result;
            }

            string rawIp = "";
            string rawLoc = "";
            string rawColo = "";

            string[] lines = body.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                int eq = line.IndexOf('=');
                if (eq <= 0)
                    continue;
                string key = line.Substring(0, eq).Trim();
                string val = line.Substring(eq + 1).Trim();
                if (String.Equals(key, "ip", StringComparison.OrdinalIgnoreCase))
                    rawIp = val;
                else if (String.Equals(key, "loc", StringComparison.OrdinalIgnoreCase))
                    rawLoc = val.ToUpperInvariant();
                else if (String.Equals(key, "colo", StringComparison.OrdinalIgnoreCase))
                    rawColo = val.ToUpperInvariant();
            }

            IPAddress parsedIp;
            if (String.IsNullOrEmpty(rawIp) ||
                !IPAddress.TryParse(rawIp, out parsedIp) ||
                parsedIp.AddressFamily != AddressFamily.InterNetwork ||
                !String.Equals(parsedIp.ToString(), rawIp, StringComparison.Ordinal))
            {
                result.Ok = false;
                result.TransientFailure = false;
                result.FailureStage = "Trace";
                result.Message = String.IsNullOrEmpty(rawIp)
                    ? "Exit probe response did not include an IPv4 address."
                    : "Exit probe returned a non-IPv4 or malformed address.";
                return result;
            }

            result.Ip = rawIp;
            result.MaskedIp = ExitPolicyStore.MaskIpv4(rawIp);
            if (CountryPattern.IsMatch(rawLoc) && rawLoc != "XX" && rawLoc != "T1")
                result.Country = rawLoc;
            if (rawColo.Length > 0 && rawColo.Length <= 16)
                result.Colo = rawColo;

            result.Ok = true;
            result.PolicyAllowed = true;
            result.Message = BuildSummaryMessage(result, "Observed IPv4 exit");
            return result;
        }

        public static ExitProbeResult Evaluate(ExitProbeResult sample, ExitPolicy policy)
        {
            if (sample == null)
            {
                return new ExitProbeResult
                {
                    Ok = false,
                    PolicyAllowed = false,
                    TransientFailure = true,
                    FailureStage = "Trace",
                    CheckedUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    Message = "Exit probe did not return a sample."
                };
            }

            if (!sample.Ok)
            {
                sample.PolicyAllowed = false;
                return sample;
            }

            if (policy == null || !policy.Enabled)
            {
                sample.PolicyAllowed = true;
                sample.FailureStage = "";
                sample.Message = BuildSummaryMessage(sample, "Exit observed (policy enforcement off)");
                return sample;
            }

            ExitPolicy clean = ExitPolicyStore.NormalizeAndValidate(policy);
            bool hasCountries = clean.AllowedCountries != null && clean.AllowedCountries.Length > 0;
            bool hasIps = clean.AllowedIpv4s != null && clean.AllowedIpv4s.Length > 0;

            if (!hasCountries && !hasIps)
            {
                sample.PolicyAllowed = false;
                sample.TransientFailure = false;
                sample.FailureStage = "Policy";
                sample.Message = "Exit verification is enabled, but no allowed country codes or IPv4 addresses are configured.";
                return sample;
            }

            if (hasIps)
            {
                bool ipMatched = false;
                foreach (string allowed in clean.AllowedIpv4s)
                {
                    if (String.Equals(allowed, sample.Ip, StringComparison.Ordinal))
                    {
                        ipMatched = true;
                        break;
                    }
                }
                if (!ipMatched)
                {
                    sample.PolicyAllowed = false;
                    sample.TransientFailure = false;
                    sample.FailureStage = "Policy";
                    sample.Message = BuildSummaryMessage(sample, "Blocked: observed IPv4 is not in the allowlist");
                    return sample;
                }
            }

            if (hasCountries)
            {
                bool countryMatched = false;
                if (!String.IsNullOrEmpty(sample.Country))
                {
                    foreach (string allowed in clean.AllowedCountries)
                    {
                        if (String.Equals(allowed, sample.Country, StringComparison.Ordinal))
                        {
                            countryMatched = true;
                            break;
                        }
                    }
                }
                if (!countryMatched)
                {
                    sample.PolicyAllowed = false;
                    sample.TransientFailure = false;
                    sample.FailureStage = "Policy";
                    string expected = String.Join(", ", clean.AllowedCountries);
                    string observed = String.IsNullOrEmpty(sample.Country) ? "unknown" : sample.Country;
                    sample.Message = "Blocked: observed country '" + observed + "' is outside allowed countries (" +
                        expected + ") [" + sample.MaskedIp + "].";
                    return sample;
                }
            }

            sample.PolicyAllowed = true;
            sample.TransientFailure = false;
            sample.FailureStage = "";
            sample.Message = BuildSummaryMessage(sample, "Exit verified");
            return sample;
        }

        public static ExitProbeResult CheckWithPolicy(ExitPolicy policy, int timeoutMs, bool allowRetryOnTransient, string localBindIpv4)
        {
            return CheckWithPolicyCore(policy, timeoutMs, allowRetryOnTransient, localBindIpv4, 2000, null);
        }

        public static ExitProbeResult CheckOnInterface(ExitPolicy policy, int timeoutMs, bool allowRetryOnTransient,
            string localBindIpv4, int interfaceIndex, string interfaceId)
        {
            if (interfaceIndex <= 0 || String.IsNullOrWhiteSpace(interfaceId) || ParseOptionalIpv4(localBindIpv4) == null)
                throw new InvalidOperationException("The verified VPN interface identity is required.");
            return CheckWithPolicyCore(policy, timeoutMs, allowRetryOnTransient, localBindIpv4, 2000, null, interfaceIndex, interfaceId);
        }

        // Runtime connection setup and authentication always have at most six seconds.
        // An authenticated response can spend part of its own retry delay. The next
        // attempt cannot move later as a result. No credit on the last attempt,
        // on supplemental checks, or outside an independently timed live round.
        internal const int MonitorAttemptMs = 6000;
        // Split the existing proof window between the pending independent lookup
        // and the last confirmation. Do not give a slow TLS peer extra time.
        internal const int IndependentLookupReserveMs = 3000;
        internal static int ConfirmationWindow(bool independent)
        {
            return MonitorAttemptMs + (independent ? IndependentLookupReserveMs : 0);
        }

        internal static int ConfirmationBudget(bool independent, int lookupMs)
        {
            if (!independent || lookupMs <= 1000) return MonitorAttemptMs;
            return MonitorAttemptMs + Math.Min(IndependentLookupReserveMs, lookupMs - 1000);
        }
        private const int MonitorRetryMs = 500;
        internal const int PendingTlsMs = 2000;

        internal delegate ExitProbeResult MonitorTransport(string host, int timeoutMs, IPAddress bindIp,
            int interfaceIndex, string interfaceId, HashSet<IPAddress> triedAddresses, CancellationToken budget,
            Progress progress, IPAddress fixedRemoteIp, Action<IPAddress, Task> onHandshake);

        internal static bool RecoverableTls(ExitProbeResult result)
        {
            return result != null && !result.Ok && result.TransientFailure && result.FailureStage == "TLS" &&
                (result.FailureReason == "Timeout" || result.FailureReason == "Transport" || result.FailureReason == "Reset");
        }

        // This selects an idle status refresh only. A history is never exit proof.
        // Reject incomplete histories, partial labels and any mixed-in verdict.
        internal static bool IsTlsLossHistory(string history, int count)
        {
            if (count < 1 || count > 5 || String.IsNullOrEmpty(history) ||
                history.Length > count * ("TLS.Transport".Length + 1) - 1) return false;
            string[] entries = history.Split(',');
            if (entries.Length != count) return false;
            foreach (string entry in entries)
                if (entry != "TLS.Transport" && entry != "TLS.Timeout" && entry != "TLS.Reset")
                    return false;
            return true;
        }

        // Only failures that carry no substantive verdict can be recovered.
        // Never treat a binding, certificate, parse or policy rejection as an outage.
        internal static bool RecoverableProofLoss(ExitProbeResult result)
        {
            if (result == null || result.Ok || !result.TransientFailure) return false;
            if (result.FailureStage == "DNS" || result.FailureStage == "TCP")
                return result.FailureReason == "Timeout" || result.FailureReason == "Transport" ||
                    result.FailureReason == "Reset";
            return RecoverableTls(result) || (result.FailureStage == "HTTP" &&
                (result.FailureReason == "Timeout" || result.FailureReason == "Unavailable" ||
                (result.EmptyResponseRead && !result.ReplyObserved &&
                (result.FailureReason == "Transport" || result.FailureReason == "Reset"))));
        }

        internal static bool NoReply(ExitProbeResult result)
        {
            return RecoverableProofLoss(result) && !result.ReplyObserved &&
                result.FailureReason != "Unavailable";
        }

        internal const int RecoveryAttempts = 12;

        internal sealed class PendingTls
        {
            internal long Started, AttemptStarted;
            internal Task Handshake;
            internal Func<CancellationToken, long, bool, ExitProbeResult> Probe;
        }

        // The deadline thread never waits for a probe lock. Each checkpoint is
        // immutable after publication and deliberately contains no endpoint or IP.
        internal sealed class Progress
        {
            internal sealed class Frame
            {
                internal long Start;
                internal int Number;
                internal string Stage, History, Timings;
                internal string Token(long at)
                {
                    if (Start <= 0 || at < Start) return "";
                    long age = Math.Min(999999L, (at - Start) * 1000 / Stopwatch.Frequency);
                    return String.Format(CultureInfo.InvariantCulture, "{0}/{1}/{2}", Number, Stage, age);
                }
            }
            internal volatile Frame Current;
            internal volatile PendingTls Pending;
            internal bool CompanionScheduled = false;
            internal bool AllowIndependent, IndependentDispatched;
            internal bool Recovery;
            internal Func<bool> BeforeRecoveryAttempt;
            internal long NetworkAtQueue = -1;
            internal long ReplyDeadline;
            internal int TransportLosses, Unanswered;
            internal long RecoveryDeadline;

            // One serial worker owns the complete retry round. Never start two
            // requests together, even if a delayed worker missed a planned slot.
            // The old proof, not this worker, owns the absolute expiry.
            internal bool WaitForRecovery(long started, long finished, CancellationToken stop)
            {
                long hz = Stopwatch.Frequency;
                long cadence = Number == 1 ? 6L : 8L;
                long next = Math.Max(started + cadence * hz, finished + hz);
                if (next >= RecoveryDeadline)
                {
                    next = RecoveryDeadline - 2L * hz;
                    if (next < finished + hz) return false;
                }
                for (;;)
                {
                    stop.ThrowIfCancellationRequested();
                    long stamp = Clock();
                    if (stamp < finished || stamp >= RecoveryDeadline) return false;
                    if (stamp >= next) return true;
                    int wait = (int)Math.Min(100L, Math.Max(1L, (next - stamp) * 1000 / hz));
                    if (stop.WaitHandle.WaitOne(wait)) stop.ThrowIfCancellationRequested();
                }
            }
            internal long IndependentAttempt;
            internal volatile Func<CancellationToken, long, ExitProbeResult> Independent;
            internal readonly Func<long> Clock;
            internal Progress() : this(Stopwatch.GetTimestamp) { }
            internal Progress(Func<long> clock) { Clock = clock; }
            internal int Number;
            internal string History = "", Timings = "";

            // These fields belong exclusively to the synchronous transport owner.
            // The watchdog only consumes the immutable progress frames above.
            internal Func<ExitProbeResult, bool> MatchesSession;
            private CancellationTokenSource responseTimer;
            private long responseOrigin;
            private int retryReserve, responseCredit;
            internal void BeginAttempt(CancellationTokenSource timer, long started, int reserveMs)
            {
                responseTimer = timer;
                responseOrigin = started;
                retryReserve = Math.Max(0, Math.Min(MonitorRetryMs, reserveMs));
                responseCredit = 0;
            }

            // Every individual read and timer arm uses the same absolute start.
            // Only the owner adjusts the read timeout, not the watchdog clock.
            internal int Remaining(int requestedMs)
            {
                if (responseTimer == null) return requestedMs;
                if (requestedMs <= 0 || responseTimer.IsCancellationRequested) return 0;
                long elapsed = Clock() - responseOrigin;
                long limit = Stopwatch.Frequency * (MonitorAttemptMs + responseCredit) / 1000;
                if (elapsed < 0 || elapsed >= limit) return 0;
                return Math.Min(requestedMs, (int)((limit - elapsed) * 1000 / Stopwatch.Frequency));
            }

            internal int RequireTime(int requestedMs)
            {
                int left = Remaining(requestedMs);
                if (left <= 0) throw new TimeoutException("Exit response budget exhausted.");
                return left;
            }

            // Called only after authentication. Recheck the setup cutoff just
            // before arming, then check the resulting slot before each I/O.
            internal int OpenResponse(int remainingMs)
            {
                if (responseTimer == null || retryReserve == 0 || Current == null ||
                    Current.Stage != "HTTP" || responseCredit != 0) return remainingMs;
                int reserve = retryReserve;
                retryReserve = 0;
                int left = Remaining(remainingMs);
                if (left <= 0 || left >= 3000) return left;
                int credit = Math.Max(0, Math.Min(reserve, 1500 - left));
                // Only an authenticated primary request may borrow unused time
                // inside the current proof. Leave all other primary attempts,
                // their intervening wait and at least one final check intact.
                // The extra recovery window must never fund this calculation.
                if (!Recovery && ReplyDeadline > 0 && (Number == 1 || Number == 2))
                {
                    long room = ReplyDeadline - Clock();
                    int laterAttempts = 3 - Number;
                    int tail = laterAttempts * MonitorAttemptMs +
                        (laterAttempts - 1) * MonitorRetryMs + 2100;
                    if (room > 0)
                    {
                        long spare = room * 1000 / Stopwatch.Frequency - tail - left;
                        credit = (int)Math.Max((long)credit, Math.Min(3000L - left, spare));
                    }
                }
                if (credit == 0) return left;
                int beforeArm = Remaining(left);
                if (beforeArm <= 0) return 0;
                responseTimer.CancelAfter(beforeArm + credit);
                if (responseTimer.IsCancellationRequested) return 0;
                responseCredit = credit;
                ProbeTrace.RecordWindow(beforeArm, credit);
                return Remaining(beforeArm + credit);
            }

            internal int EndAttempt()
            {
                int granted = responseCredit;
                responseTimer = null;
                responseOrigin = 0;
                retryReserve = responseCredit = 0;
                return granted;
            }

            internal void Enter(string stage)
            {
                // The handshake stops being eligible for concurrent work after
                // TLS. Keep its pinned target for the final result of this same
                // attempt. A new attempt must publish its own target.
                if (stage == "Start" || stage == "Retry" || stage == "Queue") Pending = null;
                Current = new Frame { Start = Clock(), Number = Number,
                    Stage = stage, History = History, Timings = Timings };
            }
        }

        // The shared run log owns the bounded queue and drains it at process exit.
        private sealed class ProbeTrace
        {
            [ThreadStatic] internal static ProbeTrace Active;
            internal static void RecordWindow(int left, int credit)
            {
                var trace = Active;
                if (trace == null || !GuardRunLog.Recording) return;
                try
                {
                    GuardRunLog.Write("ExitProbe.ResponseWindow", String.Format(CultureInfo.InvariantCulture,
                        "probe={0} attempt={1} remainingMs={2} reassignedMs={3} replyMs={4}",
                        trace.id, trace.Attempt, left, credit, left + credit));
                }
                catch (Exception) { }
            }

            // Keep transport evidence before a cancellation wrapper replaces it.
            // Record only timing, error classes and numeric codes. Exception text
            // may contain a target, a route or a local path and is never logged.
            internal static void RecordFailure(Exception error, string stage, int elapsed,
                int budget, bool cancelled, bool certificateRejected)
            {
                var trace = Active;
                if (trace == null || !GuardRunLog.Recording) return;
                try
                {
                    var fields = new StringBuilder(200);
                    fields.AppendFormat(CultureInfo.InvariantCulture,
                        "probe={0} parent={1} attempt={2} stage={3} elapsedMs={4} budgetMs={5} cancelled={6} certificateRejected={7}",
                        trace.id, trace.parent, trace.Attempt, stage, elapsed, budget, cancelled, certificateRejected);
                    for (int depth = 0; error != null && depth < 6; depth++, error = error.InnerException)
                    {
                        fields.AppendFormat(CultureInfo.InvariantCulture, " error{0}={1}/{2:X8}",
                            depth, error.GetType().Name, error.HResult);
                        var socket = error as SocketException;
                        if (socket != null) fields.AppendFormat(CultureInfo.InvariantCulture, "/{0}", socket.NativeErrorCode);
                    }
                    GuardRunLog.Write("ExitProbe.TransportFailure", fields.ToString());
                }
                catch (Exception) { }
            }
            private static long nextId;
            private readonly long id = Interlocked.Increment(ref nextId);
            private readonly long parent;
            private readonly long began = Stopwatch.GetTimestamp();
            private GuardRunLog.ExitStage latest;
            internal int Attempt;

            internal ProbeTrace(string source, ProbeTrace origin = null)
            {
                parent = origin == null ? 0 : origin.id;
                Mark(0, source);
            }

            internal void Mark(int attempt, string stage)
            {
                GuardRunLog.RecordExitStage(id, parent, attempt, stage, began, ref latest);
            }

            internal static void Stage(string stage)
            {
                var trace = Active;
                if (trace != null) trace.Mark(trace.Attempt, stage);
            }

            internal ExitProbeResult Run(Func<ExitProbeResult> operation, CancellationToken stop)
            {
                var previous = Active;
                Active = this;
                using (stop.Register(() => Mark(Volatile.Read(ref Attempt), "CancelRequested")))
                {
                    try
                    {
                        Mark(0, "Running");
                        var result = operation();
                        Mark(Attempt, result == null || !result.Ok ? "Failed" : result.PolicyAllowed ? "Verified" : "Rejected");
                        return result;
                    }
                    catch (OperationCanceledException) { Mark(Attempt, "Cancelled"); throw; }
                    catch { Mark(Attempt, "Faulted"); throw; }
                    finally { Active = previous; }
                }
            }
        }

        // The independent deadline must run even if a platform call stalls.
        public static Task<ExitProbeResult> CheckMonitorAsync(ExitPolicy policy, string localBindIpv4,
            int interfaceIndex, string interfaceId, CancellationToken cancellationToken)
        {
            return StartTrackedMonitor(policy, localBindIpv4, interfaceIndex, interfaceId, cancellationToken, null);
        }

        internal static Task<ExitProbeResult> StartTrackedMonitor(ExitPolicy policy, string localBindIpv4,
            int interfaceIndex, string interfaceId, CancellationToken cancellationToken, Progress progress,
            MonitorTransport transport = null)
        {
            Guid guid;
            if (interfaceIndex <= 0 || !Guid.TryParse(interfaceId, out guid) || guid == Guid.Empty ||
                ParseOptionalIpv4(localBindIpv4) == null)
                throw new InvalidOperationException("The verified VPN interface identity is required.");
            if (policy == null || !policy.Enabled)
                throw new InvalidOperationException("An enabled exit policy is required for monitoring.");
            ExitPolicy snapshot = ExitPolicyStore.NormalizeAndValidate(policy);
            // Do not occupy a shared pool worker while waiting for DNS, socket
            // completions, or TLS. Those completions may themselves need the pool.
            var trace = transport == null ? new ProbeTrace(progress == null ? "MonitorQueued" :
                progress.Recovery ? "RecoveryMonitorQueued" : "TrackedMonitorQueued") : null;
            Func<ExitProbeResult> run = () => CheckWithProgress(snapshot, MonitorAttemptMs, true, localBindIpv4,
                MonitorRetryMs, null, interfaceIndex, guid.ToString("D"), true, cancellationToken, progress, transport);
            var task = Task.Factory.StartNew(() => trace == null ? run() : trace.Run(run, cancellationToken),
                cancellationToken, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            if (trace != null)
                task.ContinueWith(done => trace.Mark(Volatile.Read(ref trace.Attempt), "TaskCancelled"),
                    CancellationToken.None, TaskContinuationOptions.OnlyOnCanceled | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            return task;
        }

        public static ExitProbeResult CheckWithProbe(
            ExitPolicy policy,
            bool allowRetryOnTransient,
            int retryDelayMs,
            Func<int, ExitProbeResult> probeAttempt)
        {
            if (probeAttempt == null)
                throw new ArgumentNullException("probeAttempt");
            return CheckWithPolicyCore(policy, 6000, allowRetryOnTransient, null, retryDelayMs, probeAttempt);
        }

        private static ExitProbeResult CheckWithPolicyCore(
            ExitPolicy policy,
            int timeoutMs,
            bool allowRetryOnTransient,
            string localBindIpv4,
            int retryDelayMs,
            Func<int, ExitProbeResult> customProbe, int interfaceIndex = 0, string interfaceId = null,
            bool monitor = false, CancellationToken cancellationToken = default(CancellationToken))
        {
            Func<ExitProbeResult> run = () => CheckWithProgress(policy, timeoutMs, allowRetryOnTransient, localBindIpv4,
                retryDelayMs, customProbe, interfaceIndex, interfaceId, monitor, cancellationToken, null);
            return customProbe != null ? run() : new ProbeTrace("Initial", ProbeTrace.Active).Run(run, cancellationToken);
        }

        private static ExitProbeResult CheckWithProgress(ExitPolicy policy, int timeoutMs, bool allowRetryOnTransient,
            string localBindIpv4, int retryDelayMs, Func<int, ExitProbeResult> customProbe, int interfaceIndex,
            string interfaceId, bool monitor, CancellationToken cancellationToken, Progress progress,
            MonitorTransport transport = null)
        {
            ExitPolicy clean = policy == null ? ExitPolicy.CreateDefault() : ExitPolicyStore.NormalizeAndValidate(policy);
            IPAddress bindIp = ParseOptionalIpv4(localBindIpv4);
            int maxAttempts = allowRetryOnTransient ? clean.TransientFailureTolerance : 1;
            bool recovery = monitor && progress != null && progress.Recovery;
            if (monitor) maxAttempts = recovery && allowRetryOnTransient ?
                RecoveryAttempts : Math.Min(3, maxAttempts);
            if (maxAttempts < 1)
                maxAttempts = 1;
            if (retryDelayMs < 0)
                retryDelayMs = 0;

            var triedAddresses = new HashSet<IPAddress>();
            var history = new List<string>(maxAttempts);
            var timings = new List<string>(maxAttempts);
            ExitProbeResult last = null;
            int missingProofs = 0;
            Func<long> clock = progress == null ? (Func<long>)Stopwatch.GetTimestamp : progress.Clock;
            MonitorTransport runProbe = transport ?? (MonitorTransport)ProbeAddressOnInterface;
            for (int attempt = 1; attempt <= maxAttempts; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (progress != null && progress.Recovery &&
                    (progress.BeforeRecoveryAttempt == null || !progress.BeforeRecoveryAttempt()))
                    throw new OperationCanceledException("Exit retry is no longer authorized.");
                long attemptStarted = clock();
                var trace = ProbeTrace.Active;
                if (trace != null) { Volatile.Write(ref trace.Attempt, attempt); trace.Mark(attempt, "AttemptStart"); }
                if (progress != null) { progress.Number = attempt; progress.Enter("Start"); }
                int attemptMs = timeoutMs;
                int responseCredit = 0;
                bool attemptCancelled = false;
                ExitProbeResult sample;
                if (customProbe != null)
                    sample = customProbe(attempt);
                else if (monitor)
                {
                    using (var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, CancellationToken.None))
                    {
                        budget.CancelAfter(attemptMs);
                        Action<IPAddress, Task> onHandshake = null;
                        // After two transient transport losses, retain the actual
                        // third target even if authentication completed inline.
                        // The watchdog owns dispatch and the evidence deadline.
                        if (!recovery && attempt == 3 && progress != null && missingProofs == 2)
                        {
                            // Publish separately from the third handshake. A name lookup or
                            // connect failure may never publish a peer socket.
                            if (progress.AllowIndependent &&
                                !String.Equals(clean.TargetHost, IndependentExit.Host, StringComparison.OrdinalIgnoreCase))
                            {
                                MonitorTransport independent = transport ?? (MonitorTransport)ProbeIndependent;
                                progress.IndependentAttempt = attemptStarted;
                                progress.Independent = delegate(CancellationToken token, long due) {
                                    Func<ExitProbeResult> check = () => ProbeCompanion(independent, clean, bindIp,
                                        interfaceIndex, interfaceId, null, clock, token, due, true);
                                    if (trace == null) return check();
                                    var other = new ProbeTrace("IndependentExit", trace) { Attempt = 1 };
                                    return other.Run(check, token);
                                };
                            }
                            onHandshake = delegate(IPAddress remote, Task handshake) {
                                if (remote == null || remote.AddressFamily != AddressFamily.InterNetwork || handshake == null)
                                    return;
                                progress.Pending = new PendingTls {
                                    Started = clock(), AttemptStarted = attemptStarted, Handshake = handshake,
                                    Probe = (token, due, final) => {
                                        Func<ExitProbeResult> companion = () => ProbeCompanion(runProbe, clean, bindIp, interfaceIndex,
                                            interfaceId, remote, clock, token, due);
                                        if (trace == null) return companion();
                                        var other = new ProbeTrace(final ? "FinalConfirmation" : "Companion", trace) { Attempt = 1 };
                                        return other.Run(companion, token);
                                    }
                                };
                            };
                        }
                        if (progress != null)
                            progress.BeginAttempt(budget, attemptStarted, attempt < maxAttempts ? retryDelayMs : 0);
                        try
                        {
                            sample = runProbe(clean.TargetHost, attemptMs, bindIp, interfaceIndex,
                                interfaceId, triedAddresses, budget.Token, progress, null, onHandshake);
                        }
                        finally
                        {
                            attemptCancelled = budget.IsCancellationRequested;
                            if (progress != null) responseCredit = progress.EndAttempt();
                        }
                        attemptMs += responseCredit;
                    }
                }
                else
                    sample = ProbeOnInterface(clean.TargetHost, timeoutMs, bindIp, interfaceIndex, interfaceId, triedAddresses);
                cancellationToken.ThrowIfCancellationRequested();
                if (sample != null && !String.IsNullOrEmpty(sample.AttemptTiming))
                    timings.Add(sample.AttemptTiming);
                ProbeTrace.Stage("Evaluate");
                last = Evaluate(sample, clean);
                long finished = clock();
                // Never accept a late success. Preserve a completed mismatch as terminal.
                if (monitor && last.Ok && last.PolicyAllowed &&
                    (progress == null || progress.MatchesSession == null || progress.MatchesSession(last)) &&
                    (attemptCancelled || last.LatencyMs >= attemptMs ||
                     finished - attemptStarted >= Stopwatch.Frequency * attemptMs / 1000))
                {
                    last = ProbeFailure(new TimeoutException("Exit proof arrived too late."), false,
                        "HTTP", clean.TargetHost, last.LatencyMs, last.AttemptTiming);
                    last.ReplyObserved = true;
                }
                // A reply that missed its own slot is a timeout, never a proof.
                // Use the final classification when planning subsequent attempts.
                if (RecoverableProofLoss(last)) ++missingProofs;
                if (progress != null)
                {
                    progress.TransportLosses = missingProofs;
                    if (NoReply(last)) ++progress.Unanswered;
                }
                last.AttemptStartedTicks = attemptStarted;
                last.AttemptFinishedTicks = finished;
                last.Attempts = attempt;
                if (trace != null) trace.Mark(attempt, last.Ok ? (last.PolicyAllowed ? "AttemptVerified" : "AttemptRejected") : "AttemptFailed");
                history.Add(DescribeAttempt(last, clean.Enabled));
                last.AttemptHistory = String.Join(",", history.ToArray());
                last.AttemptTiming = String.Join(",", timings.ToArray());
                if (progress != null)
                {
                    progress.History = last.AttemptHistory;
                    progress.Timings = last.AttemptTiming;
                    progress.Enter(!last.Ok && last.TransientFailure && attempt < maxAttempts ? "Retry" : "Result");
                }

                // Never retry explicit policy verdicts, certificate failures or lost source bindings.
                if (last.Ok || !last.TransientFailure ||
                    (recovery && !NoReply(last)))
                    return last;

                if (attempt < maxAttempts && retryDelayMs > 0)
                {
                    if (recovery)
                    {
                        ProbeTrace.Stage("RetryWait");
                        if (!progress.WaitForRecovery(attemptStarted, finished, cancellationToken))
                            return last;
                        continue;
                    }
                    int wait = retryDelayMs;
                    if (responseCredit > 0)
                    {
                        long slot = (timeoutMs + retryDelayMs) * Stopwatch.Frequency / 1000;
                        long left = slot - (clock() - attemptStarted);
                        wait = (int)Math.Max(0L, Math.Min((long)wait, left * 1000 / Stopwatch.Frequency));
                    }
                    if (wait == 0) continue;
                    ProbeTrace.Stage("RetryWait");
                    if (cancellationToken.CanBeCanceled)
                    {
                        if (cancellationToken.WaitHandle.WaitOne(wait))
                            cancellationToken.ThrowIfCancellationRequested();
                    }
                    else Thread.Sleep(wait);
                }
            }

            if (last != null && maxAttempts > 1 && !String.IsNullOrEmpty(last.Message))
                last.Message = last.Message + " (confirmed after " + maxAttempts + " attempts)";
            return last;
        }

        private static ExitProbeResult ProbeCompanion(MonitorTransport transport, ExitPolicy policy,
            IPAddress bindIp, int index, string id, IPAddress remote, Func<long> clock, CancellationToken stop,
            long due, bool independent = false)
        {
            stop.ThrowIfCancellationRequested();
            long started = clock();
            // Dispatch delay, provider work and parsing all spend the original window.
            int ceiling = ConfirmationWindow(independent);
            int remaining = (int)Math.Min(ceiling, (due - started) * 1000L / Stopwatch.Frequency);
            if (remaining < 1000) return null;
            using (var budget = CancellationTokenSource.CreateLinkedTokenSource(stop, CancellationToken.None))
            {
                budget.CancelAfter(remaining);
                string host = independent ? IndependentExit.Host : policy.TargetHost;
                ExitProbeResult result = Evaluate(transport(host, remaining,
                    bindIp, index, id, new HashSet<IPAddress>(), budget.Token, null, remote, null), policy);
                if (independent && result.Ok && (!String.Equals(result.Host, IndependentExit.Host, StringComparison.Ordinal) ||
                    !IndependentExit.CountryKnown(result.Country) || !ExitPolicyStore.IsApprovedSessionExit(policy, result)))
                {
                    result.PolicyAllowed = false;
                    result.TransientFailure = false;
                    result.FailureStage = "Policy";
                }
                result.AttemptStartedTicks = started;
                result.AttemptFinishedTicks = clock();
                if (!independent) result.IndependentLookupMs = 0;
                int requestedMs = remaining;
                remaining = Math.Min(remaining, ConfirmationBudget(independent, result.IndependentLookupMs));
                result.AttemptBudgetCanceled = budget.IsCancellationRequested || result.LatencyMs >= remaining ||
                    result.AttemptFinishedTicks >= due ||
                    result.AttemptFinishedTicks - started >= Stopwatch.Frequency * remaining / 1000;
                if (ProbeTrace.Active != null)
                    GuardRunLog.Write("ExitProbe.Supplement", String.Format(CultureInfo.InvariantCulture,
                        "independent={0} windowMs={1} allowedMs={2} lookupMs={3} elapsedMs={4} late={5} ok={6}",
                        independent, requestedMs, remaining, result.IndependentLookupMs,
                        (result.AttemptFinishedTicks - started) * 1000L / Stopwatch.Frequency,
                        result.AttemptBudgetCanceled, result.Ok && result.PolicyAllowed));
                result.Attempts = 1;
                result.AttemptHistory = DescribeAttempt(result, policy.Enabled);
                return result;
            }
        }

        internal static bool ValidCompanionTiming(ExitProbeResult result)
        {
            if (result == null || result.IndependentLookupMs < 0 ||
                result.IndependentLookupMs > result.LatencyMs) return false;
            int limit = ConfirmationBudget(result.IndependentLookupMs > 0, result.IndependentLookupMs);
            return !result.AttemptBudgetCanceled && result.LatencyMs >= 0 && result.LatencyMs < limit &&
                result.AttemptFinishedTicks >= result.AttemptStartedTicks &&
                result.AttemptFinishedTicks - result.AttemptStartedTicks < Stopwatch.Frequency * limit / 1000;
        }

        private static string DescribeAttempt(ExitProbeResult sample, bool policyEnabled)
        {
            if (sample.Ok && sample.PolicyAllowed)
                return policyEnabled ? "Policy.Verified" : "Trace.Verified";
            if (sample.FailureStage == "Policy")
                return "Policy.Rejected";
            string stage = String.IsNullOrEmpty(sample.FailureStage) ? "Trace" : sample.FailureStage;
            string reason = sample.FailureReason;
            if (String.IsNullOrEmpty(reason))
                reason = sample.FailureStage == "Trace" ? "Invalid" : "Other";
            return stage + "." + reason;
        }

        public static ExitProbeResult Probe(string host, int timeoutMs)
        {
            return Probe(host, timeoutMs, null);
        }

        public static ExitProbeResult Probe(string host, int timeoutMs, IPAddress localBindIpv4)
        {
            long started = Stopwatch.GetTimestamp();
            ExitProbeResult sample = ProbeOnInterface(host, timeoutMs, localBindIpv4, 0, null, new HashSet<IPAddress>());
            sample.AttemptStartedTicks = started;
            return sample;
        }

        private sealed class ProbeTiming
        {
            internal string Stage = "";
            internal Progress Observer;
            internal int Ordinal;
            internal int Count;
            internal int TlsTimeout = -1;
            private long started;
            private int dns = -1;
            private int tcp = -1;
            private int tls = -1;
            private int http = -1;

            internal void Enter(string stage, long elapsed)
            {
                int duration = Bound(elapsed - started);
                switch (Stage)
                {
                    case "DNS": dns = duration; break;
                    case "TCP": tcp = duration; break;
                    case "TLS": tls = duration; break;
                    case "HTTP": http = duration; break;
                }
                Stage = stage;
                if (!String.IsNullOrEmpty(stage)) ProbeTrace.Stage(stage);
                if (Observer != null && !String.IsNullOrEmpty(stage)) Observer.Enter(stage);
                started = elapsed;
            }

            internal string Finish(long elapsed)
            {
                Enter("", elapsed);
                return String.Format(CultureInfo.InvariantCulture, "{0}/{1}:{2}/{3}/{4}/{5}/{6}/{7}",
                    Bound(Ordinal), Bound(Count), dns, tcp, tls, http, TlsTimeout, Bound(elapsed));
            }

            private static int Bound(long value) { return (int)Math.Min(value, 999999); }
        }

        private static ExitProbeResult ProbeOnInterface(string host, int timeoutMs, IPAddress localBindIpv4,
            int interfaceIndex, string interfaceId, HashSet<IPAddress> triedAddresses,
            CancellationToken budget = default(CancellationToken), Progress observer = null)
        {
            return ProbeAddressOnInterface(host, timeoutMs, localBindIpv4, interfaceIndex, interfaceId,
                triedAddresses, budget, observer, null, null);
        }

        // No payload inspection. Record when the first transport read returns
        // bytes or EOF, even if SslStream later reports only an IOException.
        private sealed class TimedNetworkStream : NetworkStream
        {
            private readonly ProbeTrace trace;
            private readonly int attempt;
            private int received, end;
            internal TimedNetworkStream(Socket socket) : base(socket, false)
            {
                trace = ProbeTrace.Active;
                attempt = trace == null ? 0 : trace.Attempt;
            }
            private int Observed(int count)
            {
                if (trace != null)
                {
                    if (count > 0 && Interlocked.Exchange(ref received, 1) == 0)
                        trace.Mark(attempt, "PeerFirstByte");
                    if (count == 0 && Interlocked.Exchange(ref end, 1) == 0)
                        trace.Mark(attempt, "PeerEnd");
                }
                return count;
            }
            public override int Read(byte[] buffer, int offset, int count)
            {
                int n = base.Read(buffer, offset, count);
                return count == 0 ? n : Observed(n);
            }
            public override int EndRead(IAsyncResult asyncResult)
            {
                return Observed(base.EndRead(asyncResult));
            }
        }

        internal static ExitProbeResult ProbeAddressOnInterface(string host, int timeoutMs, IPAddress localBindIpv4,
            int interfaceIndex, string interfaceId, HashSet<IPAddress> triedAddresses, CancellationToken budget,
            Progress observer, IPAddress fixedRemoteIp, Action<IPAddress, Task> onHandshake)
        {
            return ProbeEndpoint(host, timeoutMs, localBindIpv4, interfaceIndex, interfaceId, triedAddresses,
                budget, observer, fixedRemoteIp, onHandshake, false);
        }

        private static ExitProbeResult ProbeIndependent(string host, int timeoutMs, IPAddress localBindIpv4,
            int interfaceIndex, string interfaceId, HashSet<IPAddress> triedAddresses, CancellationToken budget,
            Progress observer, IPAddress fixedRemoteIp, Action<IPAddress, Task> onHandshake)
        {
            Guid guid;
            if (host != IndependentExit.Host || localBindIpv4 == null || interfaceIndex <= 0 ||
                !Guid.TryParse(interfaceId, out guid) || guid == Guid.Empty ||
                fixedRemoteIp != null || observer != null || onHandshake != null || timeoutMs < 1000 ||
                timeoutMs > ConfirmationWindow(true) || !budget.CanBeCanceled)
                throw new InvalidOperationException("Invalid independent exit request.");
            return ProbeEndpoint(IndependentExit.Host, timeoutMs, localBindIpv4, interfaceIndex, interfaceId,
                triedAddresses, budget, null, null, null, true);
        }

        private static ExitProbeResult ProbeEndpoint(string host, int timeoutMs, IPAddress localBindIpv4,
            int interfaceIndex, string interfaceId, HashSet<IPAddress> triedAddresses, CancellationToken budget,
            Progress observer, IPAddress fixedRemoteIp, Action<IPAddress, Task> onHandshake, bool independent)
        {
            string targetHost;
            try { targetHost = ExitPolicyStore.NormalizeHost(host); }
            catch (Exception error)
            {
                return new ExitProbeResult
                {
                    Ok = false,
                    PolicyAllowed = false,
                    TransientFailure = false,
                    FailureStage = "Configuration",
                    Host = host ?? "",
                    CheckedUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    Message = error.Message
                };
            }

            if (timeoutMs < 1000)
                timeoutMs = 1000;
            if (timeoutMs > 15000)
                timeoutMs = 15000;

            var sw = Stopwatch.StartNew();
            var timing = new ProbeTiming { Observer = observer };
            int independentLookupMs = 0;
            int rejectedCertificate = 0;
            bool replyObserved = false, readingResponse = false;
            try
            {
                if (localBindIpv4 != null)
                {
                    timing.Enter("Bind", sw.ElapsedMilliseconds);
                    FindSourceInterface(localBindIpv4, interfaceIndex, interfaceId);
                }
                timing.Enter("DNS", sw.ElapsedMilliseconds);
                budget.ThrowIfCancellationRequested();
                IPAddress remoteIp = fixedRemoteIp;
                if (remoteIp == null)
                    {
                    long lookupStarted = sw.ElapsedMilliseconds;
                    int dnsBudget = independent ? Math.Min(timeoutMs, MonitorAttemptMs) : timeoutMs;
                    remoteIp = ResolveIpv4(targetHost, dnsBudget, triedAddresses, out timing.Ordinal, out timing.Count, budget);
                    if (independent)
                    {
                        independentLookupMs = (int) Math.Max(0L, sw.ElapsedMilliseconds - lookupStarted);
                        timeoutMs = Math.Min(timeoutMs, ConfirmationBudget(true, independentLookupMs));
                        if (ProbeTrace.Active != null)
                            GuardRunLog.Write("ExitProbe.LookupWindow",
                                "lookupMs=" + independentLookupMs + " allowedMs=" + timeoutMs);
                    }
                }
                else
                    timing.Ordinal = timing.Count = 1;
                budget.ThrowIfCancellationRequested();
                int remaining = timeoutMs - (int)sw.ElapsedMilliseconds;
                if (remaining < 500)
                    throw new TimeoutException("Exit probe timed out during IPv4 name resolution.");

                timing.Enter("TCP", sw.ElapsedMilliseconds);
                using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                using (budget.Register(delegate { socket.Close(0); }))
                {
                    budget.ThrowIfCancellationRequested();
                    socket.ReceiveTimeout = remaining;
                    socket.SendTimeout = remaining;
                    if (localBindIpv4 != null && localBindIpv4.AddressFamily == AddressFamily.InterNetwork)
                    {
                        timing.Enter("Bind", sw.ElapsedMilliseconds);
                        BindToInterface(socket, localBindIpv4, interfaceIndex, interfaceId);
                        timing.Enter("TCP", sw.ElapsedMilliseconds);
                    }

                    budget.ThrowIfCancellationRequested();
                    Task connect = Task.Factory.FromAsync(
                        (callback, state) => socket.BeginConnect(remoteIp, 443, callback, state),
                        socket.EndConnect, null);
                    WaitForNetwork(connect, remaining, budget, "Exit probe timed out connecting over IPv4 to " + targetHost + ".");

                    timing.Enter("TLS", sw.ElapsedMilliseconds);
                    int handshakeMs = timeoutMs - (int)sw.ElapsedMilliseconds;
                    if (handshakeMs <= 0) throw new TimeoutException("The TLS budget was exhausted before connection.");
                    var network = new TimedNetworkStream(socket);
                    SslStream tls = null;
                    Task handshake = null;
                    try
                    {
                        var trace = ProbeTrace.Active;
                        int attempt = trace == null ? 0 : trace.Attempt;
                        tls = new SslStream(network, false, delegate(object sender, X509Certificate certificate,
                            X509Chain chain, SslPolicyErrors errors) {
                                if (errors != SslPolicyErrors.None) Interlocked.Exchange(ref rejectedCertificate, 1);
                                if (trace != null) trace.Mark(attempt, errors == SslPolicyErrors.None ?
                                    "CertificateVerified" : "CertificateRejected");
                                return errors == SslPolicyErrors.None;
                            });
                        tls.ReadTimeout = handshakeMs;
                        timing.TlsTimeout = tls.ReadTimeout;
                        tls.WriteTimeout = timing.TlsTimeout;
                        // A socket timeout cannot interrupt Windows certificate work.
                        // This task can only authenticate. Only the waiting caller may
                        // ever send HTTP or accept evidence, and only before the cutoff.
                        if (trace != null) trace.Mark(attempt, "TLSQueued");
                        handshake = Task.Run(delegate {
                            if (trace != null) trace.Mark(attempt, "TLSAuthenticate");
                            return tls.AuthenticateAsClientAsync(targetHost, null, SslProtocols.Tls12, true);
                        }, budget);
                        // Publish the queued handshake, not a later callback on
                        // a worker that may still be waiting for CPU time.
                        if (onHandshake != null) onHandshake(remoteIp, handshake);
                        WaitForNetwork(handshake, handshakeMs, budget, "TLS authentication took too long.");
                        if (Volatile.Read(ref rejectedCertificate) != 0 || !tls.IsAuthenticated || !tls.IsEncrypted)
                            throw new AuthenticationException("The exit server could not be verified.");
                        int httpMs = timeoutMs - (int)sw.ElapsedMilliseconds;
                        if (observer != null) httpMs = observer.Remaining(httpMs);
                        budget.ThrowIfCancellationRequested();
                        if (httpMs <= 0) throw new TimeoutException("TLS authentication finished too late.");
                        timing.Enter("HTTP", sw.ElapsedMilliseconds);
                        if (observer != null)
                        {
                            int adjusted = observer.OpenResponse(httpMs);
                            if (adjusted <= 0) throw new TimeoutException("No remaining response budget.");
                            timeoutMs += Math.Max(0, adjusted - httpMs);
                            httpMs = adjusted;
                        }
                        tls.ReadTimeout = tls.WriteTimeout = httpMs;
                        budget.ThrowIfCancellationRequested();
                        string request = independent ? IndependentExit.Request : "GET /cdn-cgi/trace HTTP/1.1\r\n" +
                            "Host: " + targetHost + "\r\n" +
                            "User-Agent: ClaudeGuardNative/2.1.36\r\n" +
                            "Accept: text/plain\r\n" +
                            "Connection: close\r\n\r\n";
                        byte[] payload = Encoding.ASCII.GetBytes(request);
                        ProbeTrace.Stage("HTTPWrite");
                        if (observer != null) tls.WriteTimeout = observer.RequireTime(httpMs);
                        tls.Write(payload, 0, payload.Length);
                        tls.Flush();

                        ProbeTrace.Stage("HTTPRead");
                        readingResponse = true;
                        byte[] wire = ReadTrackedBytes(tls, independent ? IndependentExit.MaxBytes + 1 : MaxResponseBytes,
                            observer, httpMs, delegate { replyObserved = true; });
                        ProbeTrace.Stage("HTTPParse");
                        ExitProbeResult result;
                        if (independent)
                        {
                            timing.Enter("IndependentResponse", sw.ElapsedMilliseconds);
                            result = IndependentExit.Parse(wire, DateTime.UtcNow, (int)sw.ElapsedMilliseconds);
                    result.IndependentLookupMs = independentLookupMs;
                            timing.Enter("Bind", sw.ElapsedMilliseconds);
                            FindSourceInterface(localBindIpv4, interfaceIndex, interfaceId);
                        }
                        else
                        {
                            string body = ExtractHttp200Body(Encoding.UTF8.GetString(wire));
                            timing.Enter("Trace", sw.ElapsedMilliseconds);
                            result = ParseTrace(targetHost, body, (int)sw.ElapsedMilliseconds);
                        }
                        sw.Stop();
                        result.Attempts = 1;
                        result.AttemptTiming = timing.Finish(sw.ElapsedMilliseconds);
                        return result;
                    }
                    finally
                    {
                        if (handshake != null && !handshake.IsCompleted)
                        {
                            // Close transport now. Disposing a stream in the middle
                            // of a provider callback may wait for that callback.
                            try { socket.Close(0); } catch { }
                            handshake.ContinueWith(delegate(Task completed) {
                                if (completed.IsFaulted) GC.KeepAlive(completed.Exception);
                                try { tls.Dispose(); } catch { }
                                try { network.Dispose(); } catch { }
                            }, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
                        }
                        else
                        {
                            try { if (tls != null) tls.Dispose(); }
                            finally { network.Dispose(); }
                        }
                    }
                }
            }
            catch (Exception error)
            {
                sw.Stop();
                bool certificateRejected = Volatile.Read(ref rejectedCertificate) != 0;
                ProbeTrace.RecordFailure(error, timing.Stage, (int)sw.ElapsedMilliseconds,
                    timeoutMs, budget.IsCancellationRequested, certificateRejected);
                if (budget.IsCancellationRequested) ProbeTrace.Stage("NetworkBudgetCancelled");
                if (budget.IsCancellationRequested && timing.Stage != "Bind" &&
                    !certificateRejected && ClassifyProbeError(error, false) != "Authentication")
                    error = new TimeoutException("Exit probe exceeded its monitoring budget.", error);
                var failed = ProbeFailure(error, certificateRejected, timing.Stage, targetHost,
                    (int)sw.ElapsedMilliseconds, timing.Finish(sw.ElapsedMilliseconds));
                failed.IndependentLookupMs = independentLookupMs;
                failed.ReplyObserved = replyObserved;
                // A generic HTTP exception may also mean 401, 403 or invalid
                // syntax. Silence must be observed by the live stream itself.
                failed.EmptyResponseRead = readingResponse && !replyObserved && timing.Stage == "HTTP";
                return failed;
            }
        }

        private static ExitProbeResult ProbeFailure(Exception error, bool certificateRejected, string stage,
            string targetHost, int elapsedMs, string attemptTiming)
        {
            string reason = ClassifyProbeError(error, certificateRejected);
            switch (reason)
            {
                case "Certificate": ProbeTrace.Stage("Failure.Certificate"); break;
                case "Authentication": ProbeTrace.Stage("Failure.Authentication"); break;
                case "Timeout": ProbeTrace.Stage("Failure.Timeout"); break;
                case "Reset": ProbeTrace.Stage("Failure.Reset"); break;
                case "Transport": ProbeTrace.Stage("Failure.Transport"); break;
                default: ProbeTrace.Stage("Failure.Other"); break;
            }
            bool authenticationFailed = reason == "Authentication" || reason == "Certificate";
            return new ExitProbeResult
            {
                Ok = false,
                PolicyAllowed = false,
                // A lost source interface invalidates the checked route immediately.
                TransientFailure = stage != "Bind" && !authenticationFailed,
                FailureStage = stage,
                FailureReason = reason,
                AttemptTiming = attemptTiming,
                Attempts = 1,
                Host = targetHost,
                LatencyMs = elapsedMs,
                CheckedUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                Message = (authenticationFailed ? "Exit probe TLS verification failed: " :
                    "Exit probe failed for " + targetHost + ": ") + error.Message
            };
        }

        private static IPAddress ParseOptionalIpv4(string text)
        {
            if (String.IsNullOrWhiteSpace(text))
                return null;
            IPAddress ip;
            if (IPAddress.TryParse(text.Trim(), out ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                return ip;
            throw new InvalidOperationException("Invalid IPv4 source binding; an unbound fallback is not allowed.");
        }

        private static IPAddress ResolveIpv4(string host, int timeoutMs, HashSet<IPAddress> triedAddresses,
            out int ordinal, out int count, CancellationToken budget)
        {
            IPAddress literal;
            if (IPAddress.TryParse(host, out literal))
            {
                if (literal.AddressFamily != AddressFamily.InterNetwork)
                    throw new InvalidOperationException("Only IPv4 hosts are supported for exit probing.");
                ordinal = count = 1;
                return literal;
            }

            // The Windows resolver may outlive the wait. No continuation starts
            // a connection after cancellation or after the DNS budget expires.
            Task<IPAddress[]> lookup = Dns.GetHostAddressesAsync(host);
            WaitForNetwork(lookup, timeoutMs, budget, "DNS lookup timed out for " + host + ".");
            return SelectProbeAddress(lookup.Result, triedAddresses, out ordinal, out count);
        }

        private static void WaitForNetwork(Task operation, int timeoutMs, CancellationToken budget, string message)
        {
            try
            {
                if (!operation.Wait(timeoutMs, budget))
                    throw new TimeoutException(message);
            }
            catch (AggregateException)
            {
                // Unwrap the original socket error for the attempt history.
                operation.GetAwaiter().GetResult();
                throw;
            }
            catch
            {
                // Observe late OS errors without waiting for them or starting another request.
                operation.ContinueWith(t => { var ignored = t.Exception; },
                    CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
                throw;
            }
        }

        private static IPAddress SelectProbeAddress(IPAddress[] addresses, HashSet<IPAddress> triedAddresses,
            out int ordinal, out int count)
        {
            IPAddress first = null;
            IPAddress selected = null;
            var distinct = new HashSet<IPAddress>();
            ordinal = count = 0;
            foreach (IPAddress address in addresses)
            {
                if (address.AddressFamily != AddressFamily.InterNetwork || !distinct.Add(address))
                    continue;
                count++;
                if (first == null)
                    first = address;
                if (selected == null && triedAddresses.Add(address))
                {
                    selected = address;
                    ordinal = count;
                }
            }
            if (selected != null)
                return selected;
            if (first == null)
                throw new InvalidOperationException("No IPv4 address resolved for the exit probe.");
            triedAddresses.Clear();
            triedAddresses.Add(first);
            ordinal = 1;
            return first;
        }

        private sealed class ServiceUnavailable : IOException { }

        private static string ClassifyProbeError(Exception error, bool certificateRejected)
        {
            if (certificateRejected)
                return "Certificate";
            if (error is ServiceUnavailable) return "Unavailable";
            // SslStream can wrap interrupted transport in an authentication exception.
            // Only an explicit timeout or reset below that wrapper warrants another
            // fully verified handshake. A rejected certificate always wins above.
            bool authenticationFailed = false;
            for (Exception cause = error; cause != null; cause = cause.InnerException)
            {
                if (cause is AuthenticationException)
                    authenticationFailed = true;
                if (cause is TimeoutException)
                    return "Timeout";
                var socket = cause as SocketException;
                if (socket == null)
                    continue;
                if (socket.SocketErrorCode == SocketError.TimedOut)
                    return "Timeout";
                if (socket.SocketErrorCode == SocketError.ConnectionReset)
                    return "Reset";
            }
            if (authenticationFailed)
                return "Authentication";
            return error is IOException || error is SocketException ? "Transport" : "Other";
        }

        private static byte[] ReadBoundedBytes(Stream stream, int maxBytes, Progress observer, int httpMs)
        {
            return ReadTrackedBytes(stream, maxBytes, observer, httpMs, null);
        }

        private static byte[] ReadTrackedBytes(Stream stream, int maxBytes, Progress observer, int httpMs, Action firstByte)
        {
            using (var memory = new MemoryStream())
            {
                var buffer = new byte[2048];
                while (memory.Length < maxBytes)
                {
                    if (observer != null) stream.ReadTimeout = observer.RequireTime(httpMs);
                    int toRead = Math.Min(buffer.Length, maxBytes - (int)memory.Length);
                    int count = stream.Read(buffer, 0, toRead);
                    if (count <= 0)
                        break;
                    if (memory.Length == 0)
                    {
                        if (firstByte != null) firstByte();
                        ProbeTrace.Stage("HTTPFirstByte");
                    }
                    memory.Write(buffer, 0, count);
                }
                return memory.ToArray();
            }
        }

        public static string ExtractHttp200Body(string rawHttp)
        {
            if (String.IsNullOrEmpty(rawHttp))
                throw new IOException("Empty HTTP response.");
            int separator = rawHttp.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (separator < 0)
                throw new IOException("Incomplete HTTP response headers.");

            string headerBlock = rawHttp.Substring(0, separator);
            string body = rawHttp.Substring(separator + 4);
            string[] headerLines = headerBlock.Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (headerLines.Length == 0 ||
                !(headerLines[0].StartsWith("HTTP/1.1 200", StringComparison.OrdinalIgnoreCase) ||
                  headerLines[0].StartsWith("HTTP/1.0 200", StringComparison.OrdinalIgnoreCase)))
            {
                string status = headerLines.Length > 0 ? headerLines[0] : "unknown";
                if (Regex.IsMatch(status, @"^HTTP/1\.[01] (429|500|502|503|504)( |$)"))
                    throw new ServiceUnavailable();
                throw new IOException("Unexpected HTTP status: " + status);
            }

            bool chunked = false;
            for (int i = 1; i < headerLines.Length; i++)
            {
                if (headerLines[i].StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase) &&
                    headerLines[i].IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    chunked = true;
                    break;
                }
            }
            return chunked ? DecodeChunkedBody(body) : body;
        }

        private static string DecodeChunkedBody(string encoded)
        {
            var sb = new StringBuilder();
            int pos = 0;
            while (pos < encoded.Length)
            {
                int crlf = encoded.IndexOf("\r\n", pos, StringComparison.Ordinal);
                if (crlf < 0)
                    break;
                string sizeHex = encoded.Substring(pos, crlf - pos).Trim();
                int semi = sizeHex.IndexOf(';');
                if (semi >= 0)
                    sizeHex = sizeHex.Substring(0, semi).Trim();
                int size;
                if (!Int32.TryParse(sizeHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out size) || size < 0)
                    throw new IOException("Malformed chunked response.");
                if (size == 0)
                    break;
                pos = crlf + 2;
                if (pos + size > encoded.Length)
                    throw new IOException("Truncated chunked response.");
                sb.Append(encoded, pos, size);
                pos += size + 2;
            }
            return sb.ToString();
        }

        private static string BuildSummaryMessage(ExitProbeResult sample, string prefix)
        {
            var sb = new StringBuilder(prefix);
            sb.Append(": ");
            sb.Append(sample.MaskedIp);
            if (!String.IsNullOrEmpty(sample.Country))
                sb.Append(" (").Append(sample.Country).Append(String.IsNullOrEmpty(sample.Colo) ? ")" : "/" + sample.Colo + ")");
            else if (!String.IsNullOrEmpty(sample.Colo))
                sb.Append(" (").Append(sample.Colo).Append(")");
            sb.Append(" via ").Append(sample.Host);
            return sb.ToString();
        }
    }
}
