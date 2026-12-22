using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Xml;

namespace ClaudeGuardNative
{
    // No subject address, query, login, product identifier or saved policy is sent.
    // The independent service sees the source of this new, VPN-bound connection.
    internal static class IndependentExit
    {
        internal const string Host = "api.ip2location.io";
        internal const string Request = "GET / HTTP/1.1\r\nHost: " + Host +
            "\r\nAccept: application/json\r\nAccept-Encoding: identity\r\n" +
            "Cache-Control: no-cache, no-store\r\nPragma: no-cache\r\nConnection: close\r\n\r\n";
        internal const int MaxBytes = 16384;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        internal static bool CountryKnown(string s)
        {
            return s != null && s.Length == 2 && s != "XX" && s != "ZZ" &&
                s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z';
        }

        private static void Require(bool valid)
        {
            if (!valid) throw new InvalidDataException("Invalid independent exit response.");
        }

        // Keep wire offsets in bytes, including across multi-byte text in unrelated fields.
        private static byte[] Body(byte[] raw, DateTime utc)
        {
            Require(raw != null && raw.Length > 0 && raw.Length <= MaxBytes);
            string wire = Encoding.GetEncoding(28591).GetString(raw);
            int split = wire.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            Require(split > 0 && split <= 8192);
            string[] lines = wire.Substring(0, split).Split(new[] { "\r\n" }, StringSplitOptions.None);
            Require(lines[0].StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal) ||
                    lines[0].StartsWith("HTTP/1.0 200 ", StringComparison.Ordinal));
            var headers = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 1; i < lines.Length; ++i)
            {
                int pos = lines[i].IndexOf(':');
                Require(pos > 0);
                string name = lines[i].Substring(0, pos);
                foreach (char ch in name)
                    Require((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                            (ch >= '0' && ch <= '9') || ch == '-' || ch == '_');
                switch (name.ToLowerInvariant())
                {
                    case "date": case "age": case "content-type": case "content-length":
                    case "content-encoding": case "transfer-encoding":
                        Require(!headers.ContainsKey(name));
                        headers.Add(name, lines[i].Substring(pos + 1).Trim());
                        break;
                    case "location": case "content-range": throw new InvalidDataException("Unexpected partial response or redirect.");
                }
            }
            string value;
            Require(headers.TryGetValue("Content-Type", out value) &&
                String.Equals(value.Split(';')[0].Trim(), "application/json", StringComparison.OrdinalIgnoreCase));
            Require(!headers.TryGetValue("Content-Encoding", out value) ||
                String.Equals(value, "identity", StringComparison.OrdinalIgnoreCase));
            Require(!headers.TryGetValue("Age", out value) || value == "0");
            DateTime issued;
            Require(headers.TryGetValue("Date", out value) && DateTime.TryParseExact(value, "R",
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out issued) && Math.Abs((utc - issued).TotalSeconds) < 30);
            int at = split + 4;
            if (headers.TryGetValue("Transfer-Encoding", out value))
            {
                Require(!headers.ContainsKey("Content-Length") &&
                    String.Equals(value, "chunked", StringComparison.OrdinalIgnoreCase));
                using (var content = new MemoryStream())
                {
                    for (;;)
                    {
                        int end = wire.IndexOf("\r\n", at, StringComparison.Ordinal);
                        Require(end > at && end - at <= 8);
                        int length;
                        Require(Int32.TryParse(wire.Substring(at, end - at), NumberStyles.AllowHexSpecifier,
                            CultureInfo.InvariantCulture, out length));
                        at = end + 2;
                        Require(length >= 0 && length <= raw.Length - at - 2 &&
                            raw[at + length] == 13 && raw[at + length + 1] == 10);
                        if (length == 0)
                        {
                            Require(at + 2 == raw.Length && content.Length > 0);
                            return content.ToArray();
                        }
                        content.Write(raw, at, length);
                        at += length + 2;
                    }
                }
            }
            int size;
            Require(headers.TryGetValue("Content-Length", out value) &&
                Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out size) &&
                size > 0 && size == raw.Length - at);
            byte[] body = new byte[raw.Length - at];
            Buffer.BlockCopy(raw, at, body, 0, body.Length);
            return body;
        }

        internal static ExitProbeResult Parse(byte[] response, DateTime utc, int elapsed)
        {
            byte[] json = Body(response, utc);
            Utf8.GetCharCount(json);
            string ip = null, country = null;
            var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var limits = new XmlDictionaryReaderQuotas { MaxDepth = 10, MaxStringContentLength = 4096,
                MaxNameTableCharCount = 4096, MaxBytesPerRead = 4096, MaxArrayLength = MaxBytes };
            using (var reader = JsonReaderWriterFactory.CreateJsonReader(json, 0, json.Length, Utf8, limits, null))
            {
                Require(reader.MoveToContent() == XmlNodeType.Element && reader.LocalName == "root" &&
                    reader.GetAttribute("type") == "object" && !reader.IsEmptyElement);
                reader.ReadStartElement();
                while (reader.MoveToContent() == XmlNodeType.Element)
                {
                    string key = reader.LocalName;
                    Require(reader.Depth == 1 && reader.NamespaceURI.Length == 0 && keys.Add(key) &&
                        !String.Equals(key, "error", StringComparison.OrdinalIgnoreCase));
                    if (key == "ip" || key == "country_code")
                    {
                        Require(reader.GetAttribute("type") == "string");
                        string text = reader.ReadElementContentAsString();
                        if (key == "ip") ip = text;
                        else country = text;
                    }
                    else reader.Skip();
                }
                reader.ReadEndElement();
                Require(reader.MoveToContent() == XmlNodeType.None);
            }
            IPAddress parsed;
            Require(CountryKnown(country) && IPAddress.TryParse(ip, out parsed) &&
                parsed.AddressFamily == AddressFamily.InterNetwork &&
                String.Equals(parsed.ToString(), ip, StringComparison.Ordinal));
            return new ExitProbeResult {
                Host = Host, Ok = true, Ip = ip, MaskedIp = ExitPolicyStore.MaskIpv4(ip),
                Country = country, LatencyMs = Math.Max(0, elapsed), CheckedUtc = utc.ToString("O", CultureInfo.InvariantCulture)
            };
        }
    }
}
