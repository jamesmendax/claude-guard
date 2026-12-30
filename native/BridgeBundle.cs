using System;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ClaudeGuardNative
{
    // This is the payload compiled into the same application as the switch.
    // Its manifest comes from the loaded image, never from a mutable selector.
    internal static class BridgeBundle
    {
        internal const string Version = "2.7.5+local.13";
        internal static readonly string[] Helpers = {
            "BridgePipeInfo.exe", "BridgeReceiptAccess.exe", "BridgeRuntimeInfo.exe",
            "BridgeHost.py", "desktop_resident.py", "guard_identity.py", "native_discovery.py", "assistant_queue.py", "assistant_session.py"
        };
        internal static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        internal static void Require(bool value)
        {
            if (!value) throw new InvalidDataException("The Bridge files could not be verified.");
        }
        internal static string Hash(Stream input)
        {
            using (var digest = SHA256.Create()) return BitConverter.ToString(digest.ComputeHash(input)).Replace("-", "").ToLowerInvariant();
        }
        internal static string Hash(byte[] data) { using (var stream = new MemoryStream(data,false)) return Hash(stream); }

        internal static byte[] Resource(string name)
        {
            using (var input = typeof(BridgeBundle).Assembly.GetManifestResourceStream(name))
            using (var output = new MemoryStream())
            {
                Require(input != null && input.Length > 0 && input.Length <= 16777216);
                input.CopyTo(output);
                return output.ToArray();
            }
        }
        internal static Dictionary<string, byte[]> Payload(out string hash)
        {
            var files = new Dictionary<string,byte[]>(StringComparer.OrdinalIgnoreCase);
            byte[] raw = Resource("GuardBridge.zip");
            hash = Hash(raw);
            long total = 0;
            using (var archive = new ZipArchive(new MemoryStream(raw,false),ZipArchiveMode.Read))
            {
                foreach (var entry in archive.Entries)
                {
                    var relative = entry.FullName;
                    Require(files.Count < 300 && entry.Length > 0 && entry.Length <= 4194304 &&
                        (total += entry.Length) <= 16777216 && !relative.Contains("..") &&
                        Regex.IsMatch(relative,@"\A(?:src/|vendor/)?[A-Za-z][A-Za-z0-9_.-]{0,95}\z") &&
                        relative != "binding.json");
                    using (var input = entry.Open())
                    using (var data = new MemoryStream())
                    {
                        input.CopyTo(data);
                        Require(data.Length == entry.Length);
                        files.Add(relative.Replace('/',Path.DirectorySeparatorChar),data.ToArray());
                    }
                }
            }
            foreach (string required in Helpers) Require(files.ContainsKey(Path.Combine("src",required)));
            foreach (var required in new [] { "BridgePort.mjs", "LICENSE", "package.json", @"vendor\runtime.mjs",
                @"vendor\THIRD-PARTY-NOTICES.txt", @"src\gate-tools.json", @"src\guard-service.mjs", @"src\public-binding.mjs", @"src\index.mjs",
                @"src\antigravity-sidecar.mjs", @"src\antigravity-outbound-bridge.mjs", @"src\antigravity-bridge.mjs",
                @"src\claude-bridge.mjs", @"src\native-relay-companion.mjs" }) Require(files.ContainsKey(required));
            return files;
        }
    }
}
