using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace ClaudeGuardNative
{
    // Read only the two service registrations that can belong to this product.
    // The caller still verifies account, executable, signature, package and PID.
    public sealed class ServiceInventory
    {
        public string Name { get; private set; }
        public string PathName { get; private set; }
        public string StartName { get; private set; }
        public uint ProcessId { get; private set; }
        public string State { get; private set; }

        [StructLayout(LayoutKind.Sequential)]
        private struct Configuration
        {
            internal uint Type, Start, Control;
            internal IntPtr Image, Group;
            internal uint Tag;
            internal IntPtr Dependencies, Account, Display;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct Status
        {
            internal uint Type, Current, Accepted, Error, Specific, CheckPoint, Hint, Pid, Flags;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManager(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryServiceConfig(IntPtr service, IntPtr buffer, int length, out int required);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatusEx(IntPtr service, int kind, out Status result, int length, out int required);
        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);

        private static ServiceInventory ReadOne(IntPtr manager, string name)
        {
            IntPtr handle = OpenService(manager, name, 0x0001 | 0x0004);
            if (handle == IntPtr.Zero)
            {
                int code = Marshal.GetLastWin32Error();
                if (code == 1060) return null; // ERROR_SERVICE_DOES_NOT_EXIST
                throw new Win32Exception(code);
            }
            try
            {
                const int capacity = 8192;
                IntPtr buffer = Marshal.AllocHGlobal(capacity);
                try
                {
                    int required;
                    Status status;
                    if (!QueryServiceConfig(handle, buffer, capacity, out required) ||
                        !QueryServiceStatusEx(handle, 0, out status, Marshal.SizeOf(typeof(Status)), out required))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    Configuration config = (Configuration)Marshal.PtrToStructure(buffer, typeof(Configuration));
                    string image = Marshal.PtrToStringUni(config.Image);
                    string account = Marshal.PtrToStringUni(config.Account);
                    if (String.IsNullOrWhiteSpace(image) || String.IsNullOrWhiteSpace(account) ||
                        (status.Current == 4 && status.Pid == 0))
                        throw new InvalidOperationException("Incomplete service registration.");
                    return new ServiceInventory
                    {
                        Name = name, PathName = image, StartName = account,
                        State = status.Current == 4 ? "Running" : "Inactive",
                        ProcessId = status.Current == 4 ? status.Pid : 0
                    };
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseServiceHandle(handle); }
        }

        public static ServiceInventory[] Read()
        {
            IntPtr manager = OpenSCManager(null, null, 1); // SC_MANAGER_CONNECT
            if (manager == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var rows = new List<ServiceInventory>(2);
                foreach (string name in new string[] { "CoworkVMServiceStore", "CoworkVMService" })
                {
                    ServiceInventory row = ReadOne(manager, name);
                    if (row != null) rows.Add(row);
                }
                return rows.ToArray();
            }
            finally { CloseServiceHandle(manager); }
        }
    }
}
