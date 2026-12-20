using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace ClaudeGuardNative
{
    internal sealed class GuardIncident
    {
        internal string Time, Title, Summary;
        internal bool Legacy;
    }

    internal static partial class GuardDiagnostics
    {
        private static readonly Regex RunFile = new Regex(
            @"\ARun-[0-9]{8}-[0-9]{6}-[0-9]{7}-[0-9]+-[a-f0-9]{8}-[0-9]{6,}\.jsonl\z",
            RegexOptions.CultureInvariant);

        internal static GuardIncident[] RecentIncidents()
        {
            var rows = new List<GuardIncident>();
            if (!SafeLogs(false)) return rows.ToArray();
            // Only read the requested part. An older process can still have
            // the newest observations, so order by writes, not process start.
            var files = new List<FileInfo>();
            foreach (var file in new DirectoryInfo(LogFolder).EnumerateFiles())
            {
                if (!RunFile.IsMatch(file.Name) || (file.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                if (file.Length > 0 && file.Length <= 4L * 1024 * 1024) files.Add(file);
            }
            files.Sort(delegate(FileInfo left, FileInfo right)
            {
                int byTime = right.LastWriteTimeUtc.CompareTo(left.LastWriteTimeUtc);
                return byTime == 0 ? StringComparer.Ordinal.Compare(right.Name, left.Name) : byTime;
            });
            foreach (var file in files)
            {
                rows.Add(new GuardIncident { Title = file.Name,
                    Time = file.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) });
                if (rows.Count == 128) break;
            }
            foreach (string name in new [] { "events.log", "events.previous.log" })
            {
                var file = new FileInfo(Path.Combine(LogFolder, name));
                if (file.Exists && file.Length > 0 && (file.Attributes & FileAttributes.ReparsePoint) == 0)
                    rows.Add(new GuardIncident { Title = name, Legacy = true,
                        Time = file.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) });
            }
            if (rows.Count > 0) rows[0].Summary = ReadPart(rows[0].Title);
            return rows.ToArray();
        }

        internal static string ReadPart(string name)
        {
            try
            {
                if (!SafeLogs(false) ||
                    !(RunFile.IsMatch(name) || name == "events.log" || name == "events.previous.log")) return null;
                string path = Path.Combine(LogFolder, name);
                var file = new FileInfo(path);
                if (!file.Exists || file.Length < 1 || file.Length > 4L * 1024 * 1024 ||
                    (file.Attributes & FileAttributes.ReparsePoint) != 0) return null;
                string content;
                using (var reader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    // Read a bounded snapshot of this part, without waiting for another writer.
                    long length = reader.Length;
                    if (length < 1 || length > 4L * 1024 * 1024) return null;
                    byte[] data = new byte[(int)length];
                    int used = 0;
                    while (used < data.Length)
                    {
                        int size = reader.Read(data, used, data.Length - used);
                        if (size == 0) break;
                        used += size;
                    }
                    content = Encoding.UTF8.GetString(data, 0, used);
                }
                return content;
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }
    }
}
