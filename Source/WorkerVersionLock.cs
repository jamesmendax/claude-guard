using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // Only the version root and existing version directories receive a local
    // CreateDirectories deny entry for their owner. Never edit file ACLs, user
    // content, the alias, parent directories, children by inheritance or links.
    internal sealed class WorkerVersionLock : IDisposable
    {
        internal const string Root = @"D:\GuardLab\Clients\claude-code";
        private readonly List<SafeFileHandle> pins = new List<SafeFileHandle>();
        private readonly List<string> folders = new List<string>();
        private readonly SecurityIdentifier user;
        private readonly FileSystemAccessRule rule;
        internal int Workers { get; private set; }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);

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

        internal static WorkerVersionLock Open(bool requireExisting)
        {
            return OpenPath(Root, requireExisting);
        }

        private static WorkerVersionLock OpenPath(string directory, bool requireExisting)
        {
            var held = new WorkerVersionLock();
            try
            {
                if (!string.Equals(Path.GetFullPath(directory), directory, StringComparison.OrdinalIgnoreCase) ||
                    !directory.StartsWith(@"D:\", StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Direct D drive path required.");
                var stack = new Stack<string>();
                for (DirectoryInfo d = new DirectoryInfo(directory); d.Parent != null; d = d.Parent)
                    stack.Push(d.FullName);
                while (stack.Count > 0) held.Pin(stack.Pop(), true);
                held.InspectFolder(directory);
                foreach (string version in Directory.GetDirectories(directory))
                {
                    if (!Regex.IsMatch(Path.GetFileName(version), @"\A[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?\z"))
                        throw new IOException("An update directory is incomplete. Review it before opening a client.");
                    held.Pin(version, true);
                    held.InspectFolder(version);
                    foreach (string revision in Directory.GetDirectories(version))
                    {
                        if (!Regex.IsMatch(Path.GetFileName(revision), @"\A[0-9a-fA-F]{12,64}\z"))
                            throw new IOException("Unexpected Desktop Code revision directory.");
                        held.Pin(revision, true);
                        string exe = Path.Combine(revision, "claude.exe");
                        if (File.Exists(exe))
                        {
                            held.Pin(exe, false);
                            held.Workers++;
                        }
                    }
                }
                if (requireExisting && held.Workers == 0) throw new IOException("No local Desktop Code version was found.");
                return held;
            }
            catch { held.Dispose(); throw; }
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

        internal bool Locked
        {
            get
            {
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
            return OpenPath(path, true);
        }
#endif
    }
}
