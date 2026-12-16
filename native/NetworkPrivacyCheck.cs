using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using System.Text;

namespace ClaudeGuardNative
{
    internal sealed class NetworkPrivacyCheck
    {
        // Optional local diagnostic. No configuration file is bundled or uploaded.
        private const int MaxBytes = 256 * 1024;
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

        internal string Code { get; private set; }
        internal string SummaryEn { get; private set; }
        internal string SummaryZh { get; private set; }
        internal string DetailEn { get; private set; }
        internal string DetailZh { get; private set; }

        private NetworkPrivacyCheck(string code, string summaryEn, string summaryZh, string detailEn, string detailZh)
        {
            Code = code;
            SummaryEn = summaryEn;
            SummaryZh = summaryZh;
            DetailEn = detailEn;
            DetailZh = detailZh;
        }

        internal static NetworkPrivacyCheck Read()
        {
            string local = Environment.GetEnvironmentVariable("CLAUDE_GUARD_FLCLASH_CONFIG");
            if (String.IsNullOrWhiteSpace(local) || local.Length < 4 || local[1] != ':' ||
                local[2] != Path.DirectorySeparatorChar || local.IndexOf(':', 2) >= 0 ||
                !(local[0] >= 'A' && local[0] <= 'Z' || local[0] >= 'a' && local[0] <= 'z'))
                return Unavailable();
            try
            {
                if (!String.Equals(Path.GetFullPath(local), local, StringComparison.OrdinalIgnoreCase) ||
                    !Program.LocalDriveDirectory(Path.GetDirectoryName(local))) return Unavailable();
                return ReadFile(local);
            }
            catch (IOException) { return Unavailable(); }
            catch (UnauthorizedAccessException) { return Unavailable(); }
            catch (SecurityException) { return Unavailable(); }
            catch (ArgumentException) { return Unavailable(); }
            catch (NotSupportedException) { return Unavailable(); }
        }

        private static NetworkPrivacyCheck ReadFile(string path)
        {
            try
            {
                string root = Path.GetPathRoot(path);
                if (new DriveInfo(root).DriveType != DriveType.Fixed)
                    return Unavailable();

                // Decline filesystem redirects so the background read stays on a local drive.
                string component = root;
                foreach (string part in path.Substring(root.Length).Split(Path.DirectorySeparatorChar))
                {
                    component = Path.Combine(component, part);
                    FileAttributes attributes = File.GetAttributes(component);
                    if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0)
                        return Unavailable();
                }

                using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long length = file.Length;
                    if (length == 0 || length > MaxBytes)
                        return Unavailable();

                    var bytes = new byte[(int)length];
                    int offset = 0;
                    while (offset < bytes.Length)
                    {
                        int count = file.Read(bytes, offset, bytes.Length - offset);
                        if (count == 0)
                            return Unavailable();
                        offset += count;
                    }
                    if (file.Length != length)
                        return Unavailable();

                    string text = Utf8.GetString(bytes);
                    return Inspect(text.TrimStart('\uFEFF'));
                }
            }
            catch (IOException) { return Unavailable(); }
            catch (UnauthorizedAccessException) { return Unavailable(); }
            catch (SecurityException) { return Unavailable(); }
            catch (ArgumentException) { return Unavailable(); }
        }

        private static NetworkPrivacyCheck Unavailable()
        {
            return new NetworkPrivacyCheck("Unavailable", "FlClash configuration unavailable", "无法读取 FlClash 配置",
                "The generated configuration could not be read in a supported local format. DNS, IPv6 and LAN settings are unverified.",
                "无法以受支持的本地格式读取生成配置。DNS、IPv6 和局域网设置尚未核实。");
        }

        private static NetworkPrivacyCheck Inspect(string text)
        {
            try
            {
                var root = ReadMap(ReadLines(text));
                var tun = ReadSection(root, "tun");
                var dns = ReadSection(root, "dns");
                if (tun.Count == 0 && dns.Count == 0)
                    return Unavailable();

                var english = new List<string>();
                var chinese = new List<string>();
                bool review = false;
                bool tunnelReady = On(tun, "enable") && On(tun, "auto-route") && On(tun, "strict-route");
                if (!tunnelReady)
                {
                    review = true;
                    english.Add("TUN, automatic routing and strict routing are not all explicitly enabled.");
                    chinese.Add("TUN、自动路由和严格路由并未全部明确开启。");
                }

                string mode = Scalar(tun, "dns-mode");
                var hijack = ReadValues(Find(tun, "dns-hijack"), false);
                bool udp = hijack.Contains("any:53") || hijack.Contains("udp://any:53");
                bool tcp = hijack.Contains("tcp://any:53");
                if (!udp || !tcp || mode.Length > 0 && mode != "hijack")
                {
                    review = true;
                    if (mode.Length > 0 && mode != "hijack")
                    {
                        english.Add("The generated TUN DNS mode does not request interception on other interfaces.");
                        chinese.Add("生成配置中的 TUN DNS 模式没有要求拦截其他网卡上的 DNS 请求。");
                    }
                    if (!udp || !tcp)
                    {
                        english.Add(!udp && !tcp ? "Explicit UDP and TCP port 53 interception entries are absent."
                            : tcp ? "The explicit UDP port 53 interception entry is absent."
                            : "The explicit TCP port 53 interception entry is absent.");
                        chinese.Add(!udp && !tcp ? "配置没有明确列出 UDP 和 TCP 53 端口的拦截规则。"
                            : tcp ? "配置没有明确列出 UDP 53 端口的拦截规则。"
                            : "配置没有明确列出 TCP 53 端口的拦截规则。");
                    }
                }

                var main = ReadValues(Find(dns, "nameserver"), false);
                if (!On(dns, "enable") || main.Count == 0)
                {
                    review = true;
                    english.Add("Internal DNS is not explicitly enabled with a main resolver list.");
                    chinese.Add("内部 DNS 未明确启用，或缺少主解析器列表。");
                }

                var resolverPaths = new List<string>(main);
                foreach (string key in new[] { "fallback", "direct-nameserver", "default-nameserver", "proxy-server-nameserver" })
                    resolverPaths.AddRange(ReadValues(Find(dns, key), false));
                foreach (string key in new[] { "nameserver-policy", "proxy-server-nameserver-policy" })
                {
                    foreach (Entry entry in ReadSection(dns, key).Values)
                        resolverPaths.AddRange(ReadValues(entry, true));
                }

                bool separate = false;
                bool untagged = false;
                bool otherTransport = false;
                foreach (string resolver in resolverPaths)
                {
                    string selector = ResolverSelector(resolver);
                    separate |= selector.Length > 0 && selector != "GLOBAL";
                    untagged |= selector.Length == 0;
                    otherTransport |= !resolver.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                        && !resolver.StartsWith("tls://", StringComparison.OrdinalIgnoreCase)
                        && !resolver.StartsWith("quic://", StringComparison.OrdinalIgnoreCase);
                }
                if (separate || untagged)
                {
                    review = true;
                    if (separate)
                    {
                        english.Add("At least one DNS resolver explicitly selects a node, group, interface or rule path other than GLOBAL. Its path can differ after a GLOBAL selection change.");
                        chinese.Add("至少一个 DNS 解析器明确指定了 GLOBAL 以外的节点、组、网卡或规则路径。切换 GLOBAL 节点后，两者仍可能走不同路径。");
                    }
                    if (untagged)
                    {
                        english.Add("At least one DNS resolver has no explicit GLOBAL selector. This can be intentional for startup or direct lookups.");
                        chinese.Add("至少一个 DNS 解析器未明确指定 GLOBAL。这可能是启动解析或直连解析的预期配置。");
                    }
                }
                if (otherTransport)
                {
                    review = true;
                    english.Add("At least one DNS entry uses a transport other than HTTPS, TLS or QUIC.");
                    chinese.Add("至少一个 DNS 条目使用了 HTTPS、TLS 或 QUIC 以外的方式。");
                }

                bool tunIpv6 = ReadValues(Find(tun, "inet6-address"), true).Count > 0;
                if (On(root, "ipv6") || On(dns, "ipv6") || tunIpv6)
                {
                    review = true;
                    english.Add("IPv6 is enabled or an IPv6 TUN address is listed in the configuration.");
                    chinese.Add("配置启用了 IPv6，或列出了 TUN 的 IPv6 地址。");
                }
                else if (!Off(root, "ipv6") || !Off(dns, "ipv6"))
                {
                    review = true;
                    english.Add("The configuration does not explicitly turn off both core and DNS IPv6 settings.");
                    chinese.Add("配置没有同时明确关闭核心和 DNS 的 IPv6 设置。");
                }

                if (!Off(root, "allow-lan"))
                {
                    review = true;
                    english.Add(On(root, "allow-lan") ? "The configuration allows LAN access. Actual listening addresses were not inspected."
                        : "The LAN access setting was not explicit. Actual listening addresses were not inspected.");
                    chinese.Add(On(root, "allow-lan") ? "配置允许局域网访问。此检查没有查看实际监听地址。"
                        : "配置未明确指定是否允许局域网访问。此检查没有查看实际监听地址。");
                }

                if (!review)
                {
                    english.Add("The generated configuration lists strict automatic TUN routing, UDP and TCP port 53 interception, GLOBAL resolver selectors, and IPv6 and LAN access off.");
                    chinese.Add("生成配置列出了严格的 TUN 自动路由、UDP 和 TCP 53 端口拦截以及 GLOBAL DNS 选择项，并关闭了 IPv6 和局域网访问。");
                }
                english.Add("This reads the generated file only. Live routing, DNS leaks and listening addresses require separate evidence.");
                chinese.Add("此检查仅读取生成配置。实际路由、DNS 是否泄漏和实际监听地址需要另外核实。");
                return new NetworkPrivacyCheck(review ? "Review" : "Observed",
                    review ? "Review FlClash DNS and privacy settings" : "FlClash DNS and privacy settings observed",
                    review ? "请核对 FlClash 的 DNS 和隐私设置" : "已查看 FlClash 的 DNS 和隐私设置",
                    String.Join("\n", english), String.Join("\n", chinese));
            }
            catch (InvalidDataException) { return Unavailable(); }
            catch (UriFormatException) { return Unavailable(); }
        }

        private sealed class Line
        {
            internal int Indent;
            internal string Text;
        }

        private sealed class Entry
        {
            internal string Value;
            internal readonly List<Line> Children = new List<Line>();
        }

        private static List<Line> ReadLines(string text)
        {
            if (String.IsNullOrEmpty(text) || text.Length > MaxBytes || text.IndexOf('\0') >= 0)
                throw new InvalidDataException();

            var lines = new List<Line>();
            using (var reader = new StringReader(text))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    int indent = 0;
                    while (indent < line.Length && line[indent] == ' ')
                        indent++;
                    if (indent == line.Length || line[indent] == '#')
                        continue;
                    if (line[indent] == '\t')
                        throw new InvalidDataException();
                    lines.Add(new Line { Indent = indent, Text = line.Substring(indent) });
                }
            }
            if (lines.Count == 0 || lines[0].Indent != 0)
                throw new InvalidDataException();
            return lines;
        }

        private static Dictionary<string, Entry> ReadMap(List<Line> lines)
        {
            var entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
            if (lines.Count == 0)
                return entries;
            int indent = lines[0].Indent;
            Entry current = null;
            foreach (Line line in lines)
            {
                if (line.Indent < indent)
                    throw new InvalidDataException();
                if (line.Indent > indent || line.Text.StartsWith("- ", StringComparison.Ordinal))
                {
                    if (current == null)
                        throw new InvalidDataException();
                    current.Children.Add(line);
                    continue;
                }

                string content = StripComment(line.Text);
                int colon = FindOutsideQuotes(content, ':', 0, false);
                if (colon < 1)
                    throw new InvalidDataException();
                string key = Unquote(content.Substring(0, colon).Trim());
                if (key.Length == 0 || key == "<<" || entries.ContainsKey(key))
                    throw new InvalidDataException();
                current = new Entry { Value = content.Substring(colon + 1).Trim() };
                entries.Add(key, current);
            }
            return entries;
        }

        private static Entry Find(Dictionary<string, Entry> map, string name)
        {
            Entry entry;
            return map.TryGetValue(name, out entry) ? entry : null;
        }

        private static Dictionary<string, Entry> ReadSection(Dictionary<string, Entry> map, string name)
        {
            Entry entry = Find(map, name);
            if (entry == null || entry.Value == "{}" && entry.Children.Count == 0)
                return new Dictionary<string, Entry>();
            if (entry.Value.Length > 0)
                throw new InvalidDataException();
            return ReadMap(entry.Children);
        }

        private static string Scalar(Dictionary<string, Entry> map, string name)
        {
            Entry entry = Find(map, name);
            if (entry == null)
                return String.Empty;
            if (entry.Children.Count != 0)
                throw new InvalidDataException();
            return ReadScalar(entry.Value);
        }

        private static bool On(Dictionary<string, Entry> map, string name)
        {
            return String.Equals(Scalar(map, name), "true", StringComparison.OrdinalIgnoreCase);
        }

        private static bool Off(Dictionary<string, Entry> map, string name)
        {
            return String.Equals(Scalar(map, name), "false", StringComparison.OrdinalIgnoreCase);
        }

        private static List<string> ReadValues(Entry entry, bool allowSingle)
        {
            var values = new List<string>();
            if (entry == null)
                return values;
            if (entry.Value.Length == 0)
            {
                foreach (Line line in entry.Children)
                {
                    if (!line.Text.StartsWith("- ", StringComparison.Ordinal))
                        throw new InvalidDataException();
                    AddValue(values, StripComment(line.Text.Substring(2)));
                }
            }
            else if (entry.Children.Count != 0)
                throw new InvalidDataException();
            else if (entry.Value.StartsWith("[", StringComparison.Ordinal) && entry.Value.EndsWith("]", StringComparison.Ordinal))
            {
                string items = entry.Value.Substring(1, entry.Value.Length - 2);
                int start = 0;
                while (start < items.Length)
                {
                    int comma = FindOutsideQuotes(items, ',', start, false);
                    int end = comma < 0 ? items.Length : comma;
                    AddValue(values, items.Substring(start, end - start));
                    start = end + 1;
                }
            }
            else if (allowSingle)
                AddValue(values, entry.Value);
            else
                throw new InvalidDataException();
            return values;
        }

        private static void AddValue(List<string> items, string value)
        {
            string scalar = ReadScalar(value.Trim());
            if (scalar.Length > 0)
                items.Add(scalar);
        }

        private static string ReadScalar(string value)
        {
            if (value.Length > 0 && "*&!>|{}[]".IndexOf(value[0]) >= 0)
                throw new InvalidDataException();
            return Unquote(value);
        }

        private static string Unquote(string value)
        {
            if (value.Length == 0 || value[0] != '\'' && value[0] != '"')
                return value;
            if (value.Length < 2 || value[value.Length - 1] != value[0])
                throw new InvalidDataException();
            return value.Substring(1, value.Length - 2);
        }

        private static string StripComment(string value)
        {
            int comment = FindOutsideQuotes(value, '#', 0, true);
            return comment < 0 ? value : value.Substring(0, comment).TrimEnd();
        }

        private static int FindOutsideQuotes(string text, char target, int start, bool commentOnly)
        {
            char quote = '\0';
            for (int index = start; index < text.Length; index++)
            {
                char current = text[index];
                if (quote == '"' && current == '\\')
                    index++;
                else if (quote != '\0' && current == quote)
                    quote = '\0';
                else if (quote == '\0' && (current == '\'' || current == '"'))
                    quote = current;
                else if (quote == '\0' && current == target
                    && (!commentOnly || index == 0 || Char.IsWhiteSpace(text[index - 1])))
                    return index;
            }
            return -1;
        }

        private static string ResolverSelector(string resolver)
        {
            int hash = resolver.IndexOf('#');
            if (hash < 0)
                return String.Empty;
            string selector = String.Empty;
            string fragment = Uri.UnescapeDataString(resolver.Substring(hash + 1));
            foreach (string part in fragment.Split('&'))
            {
                if (part.IndexOf('=') < 0)
                    selector = part;
            }
            return selector;
        }
    }
}
