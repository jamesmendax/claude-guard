using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // Only an explicit --protect-updates may create this persistent per-user key.
    // The registry class distinguishes it from vendor and administrator policy.
    internal static class DesktopUpdatePolicy
    {
        private const string Parent = @"SOFTWARE\Policies";
        private const string Path = Parent + @"\Claude";
        private const string Value = "disableAutoUpdates";
        private const string Tag = "Guard.Persistent.Update.V1";
        private const int NonVolatile = 0, NewKey = 1, ReadWrite = 0x2001f;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegCreateKeyEx(SafeRegistryHandle parent, string name, int reserved,
            string keyClass, int options, int access, IntPtr attributes, out SafeRegistryHandle key, out int disposition);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKey(SafeRegistryHandle key, StringBuilder text, ref int count,
            IntPtr reserved, IntPtr subKeys, IntPtr longestKey, IntPtr longestClass, IntPtr values,
            IntPtr longestName, IntPtr longestValue, IntPtr security, IntPtr timestamp);

        private static bool Tagged(RegistryKey key)
        {
            int n = 240;
            StringBuilder tag = new StringBuilder(n);
            int error = RegQueryInfoKey(key.Handle, tag, ref n, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (error != 0) throw new Win32Exception(error);
            return tag.ToString() == Tag;
        }

        private static int Read(RegistryKey key)
        {
            object value = key.GetValue(Value, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return value is int && ((int)value == 1 || (int)value == 0) ? (int)value : -1;
        }

        private static string State(RegistryKey key)
        {
            if (key == null) return "absent";
            int value = Read(key);
            if (!Tagged(key)) return value == 1 ? "managed-off" : "user-policy";
            if (key.SubKeyCount != 0) return "guard-conflict";
            if (key.ValueCount == 0) return "empty";
            if (key.ValueCount != 1 || key.GetValueNames()[0] != Value ||
                key.GetValueKind(Value) != RegistryValueKind.DWord) return "guard-conflict";
            return value == 1 ? "guard-off" : value == 0 ? "manual" : "guard-conflict";
        }

        internal static string Inspect()
        {
            string user;
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(Path)) user = State(key);
            using (RegistryKey machine = Registry.LocalMachine.OpenSubKey(Path))
            {
                if (machine != null && (machine.ValueCount != 0 || machine.SubKeyCount != 0))
                {
                    if (Enrolled(user)) return "guard-conflict";
                    return Read(machine) == 1 ? "managed-off" : "machine-policy";
                }
            }
            return user;
        }

        // The optional public policy is managed only after explicit enrolment.
        internal static bool? ReadAutomatic()
        {
            string state = Inspect();
            if (state == "manual") return true;
            if (state == "guard-off") return false;
            return null;
        }
        internal static void SetAutomatic(bool enabled)
        {
            if (!ReadAutomatic().HasValue)
                throw new InvalidOperationException("No Guard-owned Desktop update setting.");
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(Path, true))
            {
                string before = State(key);
                if ((before != "manual" && before != "guard-off") || before != Inspect())
                    throw new InvalidOperationException("The existing policy changed.");
                key.SetValue(Value, enabled ? 0 : 1, RegistryValueKind.DWord);
            }
            if (ReadAutomatic() != enabled)
                throw new InvalidOperationException("The setting could not be verified.");
        }

        internal static bool Enrolled(string state)
        {
            return state == "guard-off" || state == "manual" || state == "empty" || state == "guard-conflict";
        }

        internal static bool Matches(string state, bool manual)
        {
            return manual ? state == "manual" : state == "guard-off" || state == "managed-off";
        }

        // Called only by the installed admin helper. Do not convert an old
        // volatile key by deleting it. Windows must clear that key at logoff.
        internal static void Apply(bool manual)
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Administrator confirmation required.");
            string before = Inspect();
            if (before == (manual ? "manual" : "guard-off")) return;
            if (manual ? before != "guard-off" : (before != "absent" && before != "manual" && before != "empty"))
                throw new InvalidOperationException("Existing Claude policy was left intact.");
            using (RegistryKey parent = Registry.CurrentUser.CreateSubKey(Parent))
            {
                if (parent == null) throw new InvalidOperationException("The Windows policy parent is unavailable.");
                int disposition;
                SafeRegistryHandle handle;
                int result = RegCreateKeyEx(parent.Handle, "Claude", 0, Tag, NonVolatile,
                    ReadWrite, IntPtr.Zero, out handle, out disposition);
                if (result != 0) throw new Win32Exception(result);
                using (handle)
                using (RegistryKey key = RegistryKey.FromHandle(handle))
                {
                    string expected = before == "absent" ? "empty" : before;
                    if ((disposition == NewKey) != (before == "absent") ||
                        State(key) != expected || Inspect() != expected)
                        throw new InvalidOperationException("Policy changed during approval. No value written.");
                    key.SetValue(Value, manual ? 0 : 1, RegistryValueKind.DWord);
                }
            }
            if (Inspect() != (manual ? "manual" : "guard-off"))
                throw new InvalidOperationException("Update policy readback failed.");
        }

        internal static bool CanRestore(string state)
        {
            return state == "manual" || state == "guard-off" || state == "empty";
        }

        internal static void Restore()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Administrator confirmation required.");
            using (RegistryKey parent = Registry.CurrentUser.OpenSubKey(Parent, true))
            {
                string before = Inspect();
                if (parent == null || !CanRestore(before))
                    throw new InvalidOperationException("Only Guard's own update policy can be removed.");
                using (RegistryKey key = parent.OpenSubKey("Claude"))
                {
                    if (State(key) != before || Inspect() != before)
                        throw new InvalidOperationException("Policy changed during approval. Nothing was removed.");
                    // The tagged key contains at most the one Guard setting and no subkeys.
                    parent.DeleteSubKey("Claude", true);
                }
            }
            if (Inspect() != "absent") throw new InvalidOperationException("Removal could not be verified.");
        }

        internal static string CheckIdentity()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return id.User != null && id.IsAuthenticated ? "available" : "unavailable";
        }
    }
}
