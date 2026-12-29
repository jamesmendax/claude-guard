using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ClaudeGuardNative
{
    // Diagnostic data only. Called on the existing below-normal sampler, never on
    // a reader, a protection clock or a client launch path. No handles are opened.
    internal sealed class ResourceSnapshot
    {
        internal long TotalPhysical = -1, AvailablePhysical = -1, Commit = -1, CommitLimit = -1;
        internal long Cpu = -1, WorkingSet = -1, PrivateBytes = -1, PageFaults = -1;
        internal long MemoryTicks, ProcessTicks;
        internal int Handles = -1, Threads = -1;
        internal bool Pressure;
        internal long[] OtherWorkingSetFloorMiB;
        internal string[] OtherWorkingSetCategories;

        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryStatus
        {
            internal uint length, load;
            internal ulong totalPhysical, freePhysical, totalPageFile, freePageFile;
            internal ulong totalVirtual, freeVirtual, extendedVirtual;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PerformanceInfo
        {
            internal uint size;
            internal UIntPtr commit, limit, peak, total, free, cache, kernel, paged, nonpaged, pageSize;
            internal uint handles, processes, threads;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessCounters
        {
            internal uint size, faults;
            internal UIntPtr peakWorking, working, peakPaged, paged, peakNonpaged, nonpaged;
            internal UIntPtr pageFile, peakPageFile, privateUsage;
        }

        [DllImport("kernel32.dll")]
        private static extern bool GlobalMemoryStatusEx(ref MemoryStatus memory);
        [DllImport("kernel32.dll")]
        private static extern bool K32GetPerformanceInfo(out PerformanceInfo info, uint size);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited,
            out long kernel, out long user);
        [DllImport("kernel32.dll")]
        private static extern bool K32GetProcessMemoryInfo(IntPtr process, out ProcessCounters info, uint size);
        [DllImport("kernel32.dll")]
        private static extern bool GetProcessHandleCount(IntPtr process, out uint count);
        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(int category, IntPtr buffer, int size, out int returned);

        internal static long Bytes(ulong pages, ulong size)
        {
            return size == 0 || pages > (ulong)long.MaxValue / size ? -1 : (long)(pages * size);
        }

        private const long MiB = 1024 * 1024;
        internal static bool UnderPressure(long total, long free, long commit, long limit)
        {
            // Attribution only. These conditions do not affect any Guard decision.
            return (free >= 0 && (free <= 512 * MiB || (total > 0 && free <= Math.Min(total / 20, 1024 * MiB)))) ||
                (commit >= 0 && limit > 0 && limit - commit <= 512 * MiB);
        }

        internal static ResourceSnapshot Capture(int ownId)
        {
            var sample = new ResourceSnapshot();
            uint processes = 0, threads = 0;
            try
            {
                var memory = new MemoryStatus { length = (uint)Marshal.SizeOf(typeof(MemoryStatus)) };
                if (GlobalMemoryStatusEx(ref memory))
                {
                    sample.TotalPhysical = (long)memory.totalPhysical;
                    sample.AvailablePhysical = (long)memory.freePhysical;
                }
            }
            catch (Exception) { }
            try
            {
                PerformanceInfo performance;
                if (K32GetPerformanceInfo(out performance, (uint)Marshal.SizeOf(typeof(PerformanceInfo))))
                {
                    ulong size = performance.pageSize.ToUInt64();
                    sample.Commit = Bytes(performance.commit.ToUInt64(), size);
                    sample.CommitLimit = Bytes(performance.limit.ToUInt64(), size);
                    if (sample.TotalPhysical < 0) sample.TotalPhysical = Bytes(performance.total.ToUInt64(), size);
                    if (sample.AvailablePhysical < 0) sample.AvailablePhysical = Bytes(performance.free.ToUInt64(), size);
                    processes = performance.processes;
                    threads = performance.threads;
                }
            }
            catch (Exception) { }
            sample.MemoryTicks = Stopwatch.GetTimestamp();
            sample.Pressure = UnderPressure(sample.TotalPhysical, sample.AvailablePhysical, sample.Commit, sample.CommitLimit);
            try
            {
                IntPtr self = GetCurrentProcess(); // A pseudo-handle, never close it.
                long created, exited, kernel, user;
                if (GetProcessTimes(self, out created, out exited, out kernel, out user)) sample.Cpu = kernel + user;
                uint handles;
                if (GetProcessHandleCount(self, out handles)) sample.Handles = (int)handles;
                ProcessCounters counters;
                if (K32GetProcessMemoryInfo(self, out counters, (uint)Marshal.SizeOf(typeof(ProcessCounters))))
                {
                    sample.WorkingSet = (long)counters.working.ToUInt64();
                    sample.PrivateBytes = (long)counters.privateUsage.ToUInt64();
                    sample.PageFaults = counters.faults;
                }
            }
            catch (Exception) { }
            sample.ProcessTicks = Stopwatch.GetTimestamp();
            try { sample.ReadThreadCount(ownId, processes, threads); }
            catch (Exception) { }
            return sample;
        }

        // Process.Threads.Count on .NET Framework materializes a managed
        // process/thread graph. Use a short-lived native buffer instead.
        // Unavailable or inconsistent layouts yield -1.
        private const int MaxBytes = 2 * 1024 * 1024;
        private const int Header = 256, ThreadBytes = 80;
        private void ReadThreadCount(int ownId, uint processes, uint threads)
        {
            if (IntPtr.Size != 8 || ownId <= 0) return;
            const int informationClass = 5, lengthMismatch = unchecked((int)0xC0000004);
            long estimate = 65536L + 512L * processes + 96L * threads;
            int size = (int)Math.Min(MaxBytes, Math.Max(262144L, estimate));
            for (int attempt = 0; attempt < 2; attempt++)
            {
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    int used;
                    int status = NtQuerySystemInformation(informationClass, buffer, size, out used);
                    if (status == lengthMismatch && used > size && used <= MaxBytes)
                    {
                        size = Math.Min(MaxBytes, used + 65536);
                        continue;
                    }
                    if (status == 0 && used >= Header && used <= size)
                    {
                        int count;
                        long[] top;
                        string[] categories;
                        if (ReadRows(buffer, used, ownId, Pressure, out count, out top, out categories))
                        {
                            Threads = count;
                            OtherWorkingSetFloorMiB = top;
                            OtherWorkingSetCategories = categories;
                        }
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }

        // Diagnostic hints only. A basename does not prove identity or ownership.
        // Each row starts with the only label that may reach the log.
        private static readonly string[][] Categories = {
            new[] { "Guard", "claudeguardnative-" + GuardEngine.VersionText + "-x64.exe",
                "claudeguardnativeconsole-" + GuardEngine.VersionText + "-x64.exe" },
            new[] { "Claude", "claude.exe", "claude-code.exe", "claude-desktop.exe",
                "claude-helper.exe", "cowork-svc.exe" },
            new[] { "Browser", "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "vivaldi.exe", "opera.exe" },
            new[] { "Development", "code.exe", "devenv.exe", "codex.exe", "cursor.exe", "node.exe",
                "python.exe", "pythonw.exe", "dotnet.exe", "pwsh.exe", "powershell.exe", "csc.exe" },
            new[] { "Windows", "system", "memory compression", "registry", "svchost.exe", "dwm.exe",
                "explorer.exe", "msmpeng.exe", "searchindexer.exe", "wmiprvse.exe" },
            new[] { "Proxy", "flclash.exe", "flclashcore.exe", "flclash-core.exe", "mihomo.exe" }
        };

        private static string Category(IntPtr buffer, int bytes, int row)
        {
            // The caller already validated this row and its thread array. Require
            // the entire UNICODE_STRING to lie after both and inside this row.
            int next = Marshal.ReadInt32(buffer, row);
            int end = next == 0 ? bytes : row + next;
            int first = row + Header + Marshal.ReadInt32(buffer, row + 4) * ThreadBytes;
            int length = (ushort)Marshal.ReadInt16(buffer, row + 56);
            int maximum = (ushort)Marshal.ReadInt16(buffer, row + 58);
            long address = Marshal.ReadInt64(buffer, row + 64);
            long start = buffer.ToInt64();
            if (length == 0 || length > 128 || (length & 1) != 0 || maximum < length ||
                (maximum & 1) != 0 || (address & 1) != 0 ||
                address < start + first || address > start + end - maximum) return "Unclassified";
            int at = (int)(address - start);
            // Never dereference a supplied pointer or create a string from it.
            foreach (string[] group in Categories)
            {
                for (int i = 1; i < group.Length; i++)
                {
                    string name = group[i];
                    if (name.Length * 2 != length) continue;
                    int k = 0;
                    for (; k < name.Length; k++)
                    {
                        int ch = Marshal.ReadInt16(buffer, at + k * 2);
                        if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
                        if (ch != name[k]) break;
                    }
                    if (k == name.Length) return group[0];
                }
            }
            return "Unclassified";
        }

        // SYSTEM_PROCESS_INFORMATION, Windows x64. No attribution outside pressure.
        // Rank by bytes before rounding, excluding self and idle. Shared pages make
        // these working sets non-additive. Only the four winners need classification.
        internal static bool ReadRows(IntPtr buffer, int bytes, int ownId, bool pressure,
            out int count, out long[] top, out string[] categories)
        {
            count = -1;
            top = null;
            categories = null;
            if (buffer == IntPtr.Zero || bytes < Header || bytes > MaxBytes || ownId <= 0) return false;
            int offset = 0, ownThreads = -1;
            long[] ranks = pressure ? new long[4] : null;
            int[] rows = pressure ? new int[4] : null;
            for (;;)
            {
                int next = Marshal.ReadInt32(buffer, offset);
                if (next != 0 && (next < Header || (next & 7) != 0 || next > bytes - offset - Header)) return false;
                int length = next == 0 ? bytes - offset : next;
                int threads = Marshal.ReadInt32(buffer, offset + 4);
                if (threads < 0 || threads > (length - Header) / ThreadBytes) return false;
                long id = Marshal.ReadInt64(buffer, offset + 80);
                if (id == ownId)
                {
                    if (ownThreads >= 0 || threads == 0) return false;
                    ownThreads = threads;
                    if (!pressure) break;
                }
                else if (pressure && id > 0)
                {
                    long bytesInUse = Marshal.ReadInt64(buffer, offset + 144);
                    if (bytesInUse < 0) return false;
                    int row = offset;
                    for (int i = 0; i < ranks.Length && bytesInUse > 0; i++)
                    {
                        if (bytesInUse <= ranks[i]) continue;
                        long smaller = ranks[i];
                        ranks[i] = bytesInUse;
                        bytesInUse = smaller;
                        int prior = rows[i];
                        rows[i] = row;
                        row = prior;
                    }
                }
                if (next == 0) break;
                offset += next;
            }
            if (ownThreads < 0) return false;
            if (pressure)
            {
                categories = new string[ranks.Length];
                for (int i = 0; i < ranks.Length; i++)
                {
                    if (ranks[i] > 0) categories[i] = Category(buffer, bytes, rows[i]);
                    ranks[i] = ranks[i] / (64 * MiB) * 64;
                }
            }
            count = ownThreads;
            top = ranks;
            return true;
        }
    }
}
