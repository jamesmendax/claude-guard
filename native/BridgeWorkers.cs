using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace ClaudeGuardNative
{
    // One boundary check at start/stop. Never enumerate conversations, inspect
    // a Claude command line, keep a process list, or terminate another host.
    internal static class BridgeWorkers
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int id);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr value);
        [DllImport("kernel32.dll")]
        private static extern uint WaitForSingleObject(IntPtr value, uint milliseconds);
        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(IntPtr value, int kind, IntPtr buffer, int capacity, out int used);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CommandLineToArgvW(string commandLine, out int length);
        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr value);

        internal static bool IsEntry(string script, bool includeHosts = true)
        {
            if (String.IsNullOrEmpty(script)) return false;
            script = script.Replace('/', '\\');
            if (String.Equals(script, BridgeInstall.Host, StringComparison.OrdinalIgnoreCase)) return includeHosts;
            // Recognize only our versioned profile, never another application's
            // script with the same name. A parked current host cannot dispatch.
            var folder = Path.GetDirectoryName(BridgeInstall.Root);
            if (String.IsNullOrEmpty(folder) ||
                !script.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase)) return false;
            var relative = script.Substring(folder.Length + 1);
            return System.Text.RegularExpressions.Regex.IsMatch(relative,
                @"\A[0-9]+\.[0-9]+\.[0-9]+\\Runtime\\(?:BridgePort\.mjs|src\\(?:desktop_resident|assistant_session|connection_gate|BridgeHost)\.py)\z",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant) ||
                String.Equals(script, BridgeInstall.Port, StringComparison.OrdinalIgnoreCase) ||
                String.Equals(script, BridgeInstall.Controller, StringComparison.OrdinalIgnoreCase) ||
                String.Equals(script, Path.Combine(BridgeInstall.Package,@"src\assistant_session.py"),StringComparison.OrdinalIgnoreCase);
        }
        internal static bool Matches(string command, bool includeHosts = true)
        {
            int length;
            var args = CommandLineToArgvW(command, out length);
            if (args == IntPtr.Zero) throw new InvalidDataException();
            try
            {
                for (int at = 1; at < length; at++)
                {
                    string item = Marshal.PtrToStringUni(Marshal.ReadIntPtr(args, IntPtr.Size * at));
                    if (item == "-e" || item == "--eval" || item == "-c" || item == "-m" || item == "-") return false;
                    if (item == "-X") { at++; continue; }
                    if (item.StartsWith("-", StringComparison.Ordinal)) continue;
                    return IsEntry(item, includeHosts);
                }
                return false;
            }
            finally { LocalFree(args); }
        }

        // Limited query rights. An unreadable or racing observation never
        // becomes a fabricated zero. Nothing from this buffer goes to a log.
        private static bool Present(Process process, int session, bool includeHosts)
        {
            if (process.SessionId != session) return false;
            IntPtr handle = OpenProcess(0x101000, false, process.Id);
            if (handle == IntPtr.Zero)
            {
                if (Marshal.GetLastWin32Error() == 87) return false;
                throw new InvalidDataException();
            }
            try
            {
                if (WaitForSingleObject(handle, 0) == 0) return false;
                const int size = 65536 + 64;
                var mem = Marshal.AllocHGlobal(size);
                try
                {
                    int used;
                    int result = NtQueryInformationProcess(handle, 60, mem, size, out used);
                    if (WaitForSingleObject(handle, 0) == 0) return false;
                    if (result != 0 || used < IntPtr.Size * 2 || used > size) throw new InvalidDataException();
                    int length = (ushort)Marshal.ReadInt16(mem);
                    IntPtr start = Marshal.ReadIntPtr(mem, IntPtr.Size);
                    long offset = start.ToInt64() - mem.ToInt64();
                    if (length < 2 || (length & 1) != 0 || offset < IntPtr.Size * 2 || offset > used - length)
                        throw new InvalidDataException();
                    return Matches(Marshal.PtrToStringUni(start, length / 2), includeHosts);
                }
                finally { Marshal.FreeHGlobal(mem); }
            }
            finally { CloseHandle(handle); }
        }
        private static bool Empty(bool includeHosts)
        {
            int session;
            using (var own = Process.GetCurrentProcess()) session = own.SessionId;
            foreach (string name in new[] { "node", "python", "pythonw" })
            {
                var processes = Process.GetProcessesByName(name);
                try
                {
                    foreach (var process in processes)
                        if (Present(process, session, includeHosts)) return false;
                }
                finally { foreach (var process in processes) process.Dispose(); }
            }
            return true;
        }
        internal static string Check(bool includeHosts = true)
        {
            // A parked application can need one more preference check to
            // observe Off. Allow a finite grace period, then return to idle.
            int attempts = includeHosts ? 7 : 3;
            for (int i = 0; i < attempts; i++)
            {
                if (i > 0) Thread.Sleep(includeHosts ? 250 * i : 350);
                try
                {
                    if (Empty(includeHosts)) return "ok";
                    if (i == attempts - 1) return "legacy";
                }
                catch (Exception) { }
            }
            return "unconfirmed";
        }
        internal static bool RoomToStart(ResourceSnapshot sample)
        {
            const long reserve = 1024L * 1024 * 1024;
            return !sample.Pressure && sample.AvailablePhysical > reserve && sample.Commit >= 0 &&
                sample.CommitLimit > reserve && sample.Commit < sample.CommitLimit - reserve;
        }
    }
}
