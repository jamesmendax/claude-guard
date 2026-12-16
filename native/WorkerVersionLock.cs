using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // Only the version root and existing version directories receive a local
    // CreateDirectories deny entry for their owner. Never edit file ACLs, user
    // content, the alias, parent directories, children by inheritance or links.
    internal sealed class WorkerVersionLock : IDisposable
    {
        // Keep these names in sync with Get-GuardDesktopCodeRoot and the
        // signed package inventory. Never search arbitrary user directories.
        private static readonly string[] Families = {
            "AnthropicPBC.Claude_fnn82j28hfe8t", "Claude_pzs8sxrjxfjjc"
        };
        internal bool HasFolders { get { return folders.Count != 0; } }
        private readonly List<SafeFileHandle> pins = new List<SafeFileHandle>();
        private readonly List<string> folders = new List<string>();
        private readonly SecurityIdentifier user;
        private readonly FileSystemAccessRule rule;
        internal int Workers { get; private set; }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int GetPackagesByPackageFamily(string family, ref uint count, IntPtr names,
            ref uint length, IntPtr buffer);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint QueryDosDevice(string name, StringBuilder target, int capacity);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle file, uint code, IntPtr input, uint inputSize,
            [Out] byte[] output, uint outputSize, out uint bytes, IntPtr overlapped);

        private WorkerVersionLock()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
            {
                if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new InvalidOperationException("Worker folder operations require the ordinary signed-in user.");
                user = id.User;
            }
            rule = new FileSystemAccessRule(user, FileSystemRights.CreateDirectories,
                InheritanceFlags.None, PropagationFlags.None, AccessControlType.Deny);
        }

        private void Pin(string path, bool directory)
        {
            var a = File.GetAttributes(path);
            if ((a & FileAttributes.ReparsePoint) != 0 || directory != ((a & FileAttributes.Directory) != 0))
                throw new IOException("Unexpected redirection or item type in Desktop Code storage.");
            SafeFileHandle pin = CreateFile(path, directory ? 0x80u : 0x80000000u, directory ? 3u : 1u,
                IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            if (pin.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "Desktop Code storage is busy or unavailable.");
            pins.Add(pin);
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Desktop Code storage changed during inspection.");
        }

        private void InspectFolder(string path)
        {
            DirectorySecurity acl = Directory.GetAccessControl(path);
            if (!user.Equals(acl.GetOwner(typeof(SecurityIdentifier))) || !acl.AreAccessRulesCanonical)
                throw new IOException("Unexpected update folder owner or permissions.");
            foreach (FileSystemAccessRule entry in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                if (!IsOurRule(entry))
                    throw new IOException("An unrelated explicit folder rule exists. No permissions were replaced.");
            folders.Add(path);
        }
        private bool IsOurRule(FileSystemAccessRule entry)
        {
            return !entry.IsInherited && user.Equals(entry.IdentityReference) &&
                entry.AccessControlType == AccessControlType.Deny &&
                entry.FileSystemRights == rule.FileSystemRights &&
                entry.InheritanceFlags == InheritanceFlags.None && entry.PropagationFlags == PropagationFlags.None;
        }

        private static bool Registered(string family)
        {
            uint count = 0, size = 0;
            int result = GetPackagesByPackageFamily(family, ref count, IntPtr.Zero, ref size, IntPtr.Zero);
            if (result == 0 && count == 0) return false;
            if (result == 122 && count > 0 && size > 0) return true;
            throw new Win32Exception(result, "Cannot determine registered Desktop packages.");
        }

        private static string FinalPath(string path)
        {
            using (SafeFileHandle h = CreateFile(path, 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
            {
                var name = new StringBuilder(32768);
                uint n = h.IsInvalid ? 0 : GetFinalPathNameByHandle(h, name, (uint)name.Capacity, 0);
                if (n == 0 || n >= name.Capacity || !name.ToString().StartsWith(@"\\?\", StringComparison.Ordinal))
                    throw new IOException("Could not verify Desktop Code storage.");
                return name.ToString(4, (int)n - 4);
            }
        }

        private void PinDirectPath(string directory)
        {
            if (!Regex.IsMatch(directory, @"\A[A-Za-z]:\\[^:/<>|?*""\x00-\x1f]+\z") ||
                !String.Equals(Path.GetFullPath(directory), directory, StringComparison.OrdinalIgnoreCase))
                throw new IOException("A direct local worker path is required.");
            string drive = Path.GetPathRoot(directory);
            var target = new StringBuilder(32768);
            if (QueryDosDevice(drive.Substring(0, 2), target, target.Capacity) == 0 ||
                !target.ToString().StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) ||
                new DriveInfo(drive).DriveType != DriveType.Fixed)
                throw new IOException("A local fixed drive is required.");
            var stack = new Stack<string>();
            for (DirectoryInfo d = new DirectoryInfo(directory); d.Parent != null; d = d.Parent)
                stack.Push(d.FullName);
            while (stack.Count > 0) Pin(stack.Pop(), true);
            if (!String.Equals(FinalPath(directory), directory, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Desktop Code storage resolved outside its expected location.");
        }

        // Read the actual mount point target, not the displayed link name.
        // Keep both the link and the complete local target pinned while in use.
        private string PinJunction(string path)
        {
            SafeFileHandle link = CreateFile(path, 0x80, 1, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            if (link.IsInvalid) throw new IOException("Could not pin the Desktop Code junction.");
            pins.Add(link);
            var data = new byte[16384];
            uint size;
            if (!DeviceIoControl(link, 0x000900A8, IntPtr.Zero, 0, data, (uint)data.Length, out size, IntPtr.Zero) ||
                size < 16 || BitConverter.ToUInt32(data, 0) != 0xA0000003)
                throw new IOException("Only a local directory junction is supported.");
            int start = 16 + BitConverter.ToUInt16(data, 8);
            int length = BitConverter.ToUInt16(data, 10);
            if ((start & 1) != 0 || (length & 1) != 0 || start + length > size)
                throw new IOException("Invalid Desktop Code junction.");
            string target = Encoding.Unicode.GetString(data, start, length);
            if (!target.StartsWith(@"\??\", StringComparison.Ordinal))
                throw new IOException("Invalid junction destination.");
            target = target.Substring(4).TrimEnd('\\');
            PinDirectPath(target);
            if (!String.Equals(FinalPath(path), target, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The Desktop Code junction changed during inspection.");
            return target;
        }

        private void Discover(string family)
        {
            string alias = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (String.IsNullOrEmpty(alias)) throw new IOException("Local application data is unavailable.");
            string directory = FinalPath(alias);
            PinDirectPath(directory);
            bool redirected = false;
            foreach (string part in new[] { "Claude-Data", family, "claude-code" })
            {
                alias = Path.Combine(alias, part);
                directory = Path.Combine(directory, part);
                FileAttributes attributes;
                try { attributes = File.GetAttributes(directory); }
                catch (FileNotFoundException) { return; }
                catch (DirectoryNotFoundException) { return; }
                if ((attributes & FileAttributes.Directory) == 0)
                    throw new IOException("The Desktop Code data path is not a folder.");
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    if (redirected) throw new IOException("Multiple Desktop Code redirections were found.");
                    directory = PinJunction(directory);
                    redirected = true;
                }
                else Pin(directory, true);
            }
            if (!String.Equals(FinalPath(alias), directory, StringComparison.OrdinalIgnoreCase) ||
                !String.Equals(Path.GetFileName(directory), "claude-code", StringComparison.OrdinalIgnoreCase))
                throw new IOException("Unexpected Desktop Code version root.");
            if (!folders.Exists(p => String.Equals(p, directory, StringComparison.OrdinalIgnoreCase)))
                InspectVersions(directory);
        }

        internal static WorkerVersionLock Open(bool requireExisting)
        {
            var held = new WorkerVersionLock();
            try
            {
                foreach (string family in Families)
                    if (Registered(family)) held.Discover(family);
                if (requireExisting && held.Workers == 0) throw new IOException("No local Desktop Code version was found.");
                return held;
            }
            catch { held.Dispose(); throw; }
        }

        private void InspectVersions(string directory)
        {
            InspectFolder(directory);
            foreach (string version in Directory.GetDirectories(directory))
            {
                if (!Regex.IsMatch(Path.GetFileName(version), @"\A[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?\z"))
                    throw new IOException("An update directory is incomplete. Review it before opening a client.");
                Pin(version, true);
                InspectFolder(version);
                foreach (string revision in Directory.GetDirectories(version))
                {
                    if (!Regex.IsMatch(Path.GetFileName(revision), @"\A[0-9a-fA-F]{12,64}\z"))
                        throw new IOException("Unexpected Desktop Code revision directory.");
                    Pin(revision, true);
                    string exe = Path.Combine(revision, "claude.exe");
                    try { File.GetAttributes(exe); }
                    catch (FileNotFoundException) { continue; }
                    Pin(exe, false);
                    Workers++;
                }
            }
        }

        private bool HasGate(string dir)
        {
            foreach (FileSystemAccessRule entry in Directory.GetAccessControl(dir)
                .GetAccessRules(true, false, typeof(SecurityIdentifier)))
                if (IsOurRule(entry)) return true;
            return false;
        }

        private static bool CanAdd(string dir)
        {
            using (SafeFileHandle h = CreateFile(dir, 4, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
            {
                if (!h.IsInvalid) return true;
                int error = Marshal.GetLastWin32Error();
                if (error == 5) return false;
                throw new Win32Exception(error);
            }
        }

        internal bool AnyGate
        {
            get { return folders.Exists(HasGate); }
        }

        internal bool Locked
        {
            get
            {
                if (!HasFolders) return false;
                foreach (string dir in folders)
                    if (!HasGate(dir) || CanAdd(dir)) return false;
                return true;
            }
        }

        private void Change(string path, bool protect)
        {
            DirectorySecurity acl = Directory.GetAccessControl(path);
            if (protect) acl.AddAccessRule(rule);
            else acl.RemoveAccessRuleSpecific(rule);
            Directory.SetAccessControl(path, acl);
        }

        internal void Set(bool protect)
        {
            List<string> changed = new List<string>();
            try
            {
                foreach (string dir in folders)
                {
                    if (HasGate(dir) == protect) continue;
                    Change(dir, protect);
                    changed.Add(dir);
                }
                foreach (string dir in folders)
                    if (HasGate(dir) != protect || CanAdd(dir) == protect)
                        throw new IOException("Could not verify Desktop Code update permissions.");
            }
            catch
            {
                changed.Reverse();
                bool recovered = true;
                foreach (string dir in changed)
                {
                    try { Change(dir, !protect); }
                    catch { recovered = false; }
                }
                if (!recovered) throw new IOException("Permission rollback incomplete. Run the Guard update check.");
                throw;
            }
        }

        public void Dispose()
        {
            for (int i = pins.Count - 1; i >= 0; --i) pins[i].Dispose();
            pins.Clear();
        }

#if UPDATE_FIXTURE
        internal static WorkerVersionLock Fixture(string path)
        {
            var held = new WorkerVersionLock();
            try
            {
                held.PinDirectPath(path);
                held.InspectVersions(path);
                if (held.Workers == 0) throw new IOException("No worker fixture found.");
                return held;
            }
            catch { held.Dispose(); throw; }
        }
#endif
    }
}
