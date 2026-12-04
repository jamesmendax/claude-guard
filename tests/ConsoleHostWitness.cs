using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Independent, read-only Windows observations. Only return console hosts directly
// parented by a process in the private test fixture. No dependency on WMI or its service.
public static class ConsoleHostWitness
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry
    {
        public uint Size, Usage, Id;
        public UIntPtr HeapId;
        public uint ModuleId, Threads, Parent;
        public int Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string Name;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, uint processId);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32FirstW(SafeFileHandle snapshot, ref ProcessEntry entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32NextW(SafeFileHandle snapshot, ref ProcessEntry entry);

    public static List<Process> Capture(int[] parentIds)
    {
        var parents = new HashSet<int>(parentIds);
        var result = new List<Process>();
        try
        {
            using (var snapshot = CreateToolhelp32Snapshot(2, 0)) // TH32CS_SNAPPROCESS
            {
                if (snapshot.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                var entry = new ProcessEntry { Size = (uint)Marshal.SizeOf(typeof(ProcessEntry)) };
                if (!Process32FirstW(snapshot, ref entry)) throw new Win32Exception(Marshal.GetLastWin32Error());
                do
                {
                    if (!parents.Contains((int)entry.Parent) || !String.Equals(entry.Name, "conhost.exe", StringComparison.OrdinalIgnoreCase)) continue;
                    var process = Process.GetProcessById((int)entry.Id);
                    result.Add(process);
                    if (process.Handle == IntPtr.Zero || process.HasExited)
                        throw new InvalidOperationException("The fixture console host changed before observation.");
                } while (Process32NextW(snapshot, ref entry));
                int error = Marshal.GetLastWin32Error();
                if (error != 18) throw new Win32Exception(error); // ERROR_NO_MORE_FILES
            }
            return result;
        }
        catch
        {
            foreach (var process in result) process.Dispose();
            throw;
        }
    }
}
