using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // The policy container is created in memory only. The existing parent must be
    // present. Never convert, edit or delete a persistent vendor or admin policy.
    internal static class DesktopUpdatePolicy
    {
        private const string Parent = @"SOFTWARE\Policies";
        private const string Path = Parent + @"\Claude";
        private const string Value = "disableAutoUpdates";
        private const int Volatile = 1, NewKey = 1, ReadWrite = 0x2001f;
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int size, out int length);
        private static string Instance
        {
            get
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    const int TokenLogonSid = 28;
                    int bytes;
                    GetTokenInformation(id.Token, TokenLogonSid, IntPtr.Zero, 0, out bytes);
                    if (bytes <= IntPtr.Size * 2 || bytes > 4096) throw new InvalidOperationException("No logon identity.");
                    IntPtr buffer = Marshal.AllocHGlobal(bytes);
                    try
                    {
                        if (!GetTokenInformation(id.Token, TokenLogonSid, buffer, bytes, out bytes) ||
                            Marshal.ReadInt32(buffer) != 1) throw new InvalidOperationException("Missing Windows logon identity.");
                        string group = new SecurityIdentifier(Marshal.ReadIntPtr(buffer, IntPtr.Size)).Value;
                        if (!group.StartsWith("S-1-5-5-", StringComparison.Ordinal)) throw new InvalidOperationException("Unexpected identity.");
                        return "Guard.Volatile.Update.V1." + group;
                    }
                    finally { Marshal.FreeHGlobal(buffer); }
                }
            }
        }
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegCreateKeyEx(SafeRegistryHandle parent, string name, int reserved,
            string keyClass, int options, int access, IntPtr attributes, out SafeRegistryHandle key, out int disposition);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKey(SafeRegistryHandle key, StringBuilder text, ref int count,
            IntPtr reserved, IntPtr subKeys, IntPtr longestKey, IntPtr longestClass, IntPtr values,
            IntPtr longestName, IntPtr longestValue, IntPtr security, IntPtr timestamp);

        private static bool Own(RegistryKey key)
        {
            int n = 240;
            StringBuilder tag = new StringBuilder(n);
            int error = RegQueryInfoKey(key.Handle, tag, ref n, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (error != 0) throw new Win32Exception(error);
            return tag.ToString() == Instance && key.SubKeyCount == 0 &&
                (key.ValueCount == 0 || (key.ValueCount == 1 && key.GetValueNames()[0] == Value));
        }

        private static int Read(RegistryKey key)
        {
            object value = key.GetValue(Value, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return value is int && ((int)value == 1 || (int)value == 0) ? (int)value : -1;
        }

        internal static string Inspect()
        {
            using (RegistryKey machine = Registry.LocalMachine.OpenSubKey(Path))
            {
                if (machine != null && machine.ValueCount != 0)
                    return Read(machine) == 1 ? "managed-off" : "machine-policy";
            }
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(Path))
            {
                if (key == null) return "absent";
                int value = Read(key);
                if (Own(key)) return value == 1 ? "guard-off" : value == 0 ? "manual" : "empty";
                return value == 1 ? "managed-off" : "user-policy";
            }
        }

        internal static bool Matches(string state, bool manual)
        {
            return manual ? (state == "manual" || state == "absent") :
                (state == "guard-off" || state == "managed-off");
        }

        // Called only by the pinned installer or installed admin helper.
        internal static void Apply(bool manual)
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Administrator confirmation required.");
            string before = Inspect();
            if (Matches(before, manual)) return;
            if (before != "guard-off" && before != "manual" && before != "absent" && before != "empty")
                throw new InvalidOperationException("A pre-existing Claude policy takes precedence. It was left intact.");
            using (RegistryKey parent = Registry.CurrentUser.OpenSubKey(Parent, true))
            {
                if (parent == null) throw new InvalidOperationException("The Windows policy parent is absent.");
                int disposition;
                SafeRegistryHandle handle;
                int result = RegCreateKeyEx(parent.Handle, "Claude", 0, Instance, Volatile,
                    ReadWrite, IntPtr.Zero, out handle, out disposition);
                if (result != 0) throw new Win32Exception(result);
                using (handle)
                using (RegistryKey key = RegistryKey.FromHandle(handle))
                {
                    if (!Own(key) || (disposition != NewKey && before == "absent"))
                        throw new InvalidOperationException("Policy changed during approval. No value written.");
                    key.SetValue(Value, manual ? 0 : 1, RegistryValueKind.DWord);
                }
            }
            if (!Matches(Inspect(), manual)) throw new InvalidOperationException("Update policy readback failed.");
        }

        internal static string CheckIdentity() { return Instance.Length > 28 ? "available" : "unavailable"; }
    }
}
