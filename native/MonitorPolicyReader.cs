using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // One object per private monitor runspace. No provider results, clocks or
    // network observations live here. A hit saves only parsing and projection.
    public sealed class MonitorPolicyReader
    {
        public sealed class Adapter
        {
            public string Guid { get; private set; }
            public string Alias { get; private set; }

            internal Adapter(string guid, string name)
            {
                Guid = guid;
                Alias = name;
            }
        }

        public sealed class Snapshot
        {
            private readonly string[] rules;
            private readonly Adapter[] adapters;
            public int Version { get { return 1; } }
            public string OwnerSid { get; private set; }
            public string VpnGuid { get; private set; }
            public string[] Rules { get { return (string[])rules.Clone(); } }
            public Adapter[] Adapters { get { return (Adapter[])adapters.Clone(); } }

            internal Snapshot(string owner, string vpn, string[] names, string[] ids, string[] aliases)
            {
                if (names == null || names.Length == 0 || ids == null || aliases == null ||
                    ids.Length != aliases.Length) throw new InvalidDataException("Incomplete policy projection.");
                OwnerSid = owner;
                VpnGuid = vpn;
                rules = (string[])names.Clone();
                adapters = new Adapter[ids.Length];
                for (int i = 0; i < adapters.Length; ++i) adapters[i] = new Adapter(ids[i], aliases[i]);
            }
        }

        private const int MaxBytes = 1024 * 1024;
        private const uint DirectoryBit = 0x10, ReparseBit = 0x400;
        private const uint ReadControl = 0x20000, FileReadAttributes = 0x80;
        private const uint OpenReparse = 0x00200000, BackupSemantics = 0x02000000;
        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);
        private readonly string folder;
        private readonly string path;
        private byte[] acceptedBytes, pendingBytes;
        private Snapshot selected;
        private int group, pass;
        private bool final;
        private long started, last;

        [StructLayout(LayoutKind.Sequential)]
        private struct Info
        {
            internal uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh;
            internal uint WriteLow, WriteHigh, Volume, High, Low, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info info);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityInfo(SafeFileHandle file, int type, int parts, IntPtr owner,
            IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr sd);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        public MonitorPolicyReader()
        {
            folder = GuardStateFile.DirectoryPath;
            path = Path.Combine(folder, "firewall.json");
        }

        public static bool Supports(string directory, string file)
        {
            return String.Equals(directory, GuardStateFile.DirectoryPath, StringComparison.OrdinalIgnoreCase) &&
                String.Equals(file, Path.Combine(GuardStateFile.DirectoryPath, "firewall.json"), StringComparison.OrdinalIgnoreCase);
        }

        private void Mark(string stage)
        {
            if (!GuardRunLog.Recording) return;
            long t = Stopwatch.GetTimestamp();
            GuardRunLog.Write("Policy.Step", String.Format(CultureInfo.InvariantCulture,
                "group={0} pass={1} final={2} stage={3} at={4} previousTicks={5} totalTicks={6}",
                group, pass, final ? 1 : 0, stage, t, t - last, t - started));
            last = t;
        }

        private static Info Check(SafeFileHandle h, bool directory)
        {
            Info info;
            if (h.IsInvalid || !GetFileInformationByHandle(h, out info) ||
                (info.Attributes & ReparseBit) != 0 || ((info.Attributes & DirectoryBit) != 0) != directory ||
                (!directory && (info.High != 0 || info.Low == 0 || info.Low > MaxBytes || info.Links != 1)))
                throw new InvalidDataException("Untrusted local firewall state.");
            return info;
        }

        internal static void VerifyDirectory(DirectorySecurity acl)
        {
            var sid = typeof(SecurityIdentifier);
            const string admin = "S-1-5-32-544", system = "S-1-5-18", users = "S-1-5-32-545";
            var owner = acl.GetOwner(sid);
            if (!acl.AreAccessRulesProtected || owner == null || (owner.Value != admin && owner.Value != system))
                throw new UnauthorizedAccessException("Firewall policy directory is not administrator protected.");
            var expected = new Dictionary<string, FileSystemRights>(StringComparer.Ordinal) {
                {admin, FileSystemRights.FullControl}, {system, FileSystemRights.FullControl},
                {users, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize}
            };
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, sid))
            {
                FileSystemRights rights;
                if (!expected.TryGetValue(rule.IdentityReference.Value, out rights) ||
                    rule.AccessControlType != AccessControlType.Allow || rule.FileSystemRights != rights ||
                    rule.InheritanceFlags != (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit) ||
                    rule.PropagationFlags != PropagationFlags.None || rule.IsInherited)
                    throw new UnauthorizedAccessException("Unexpected firewall directory permissions.");
                expected.Remove(rule.IdentityReference.Value);
            }
            if (expected.Count != 0) throw new UnauthorizedAccessException("Incomplete firewall directory permissions.");
        }

        private static void CheckAccess(SafeFileHandle h)
        {
            // Inspect owner and DACL on the locked directory itself, without
            // resolving the path again or asking for write or audit access.
            IntPtr ptr;
            var status = GetSecurityInfo(h, 1, 5, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ptr);
            if (status != 0 || ptr == IntPtr.Zero)
                throw new UnauthorizedAccessException("Unable to read firewall directory permissions.");
            try
            {
                uint count = GetSecurityDescriptorLength(ptr);
                if (count == 0 || count > MaxBytes) throw new InvalidDataException("Invalid policy security descriptor.");
                byte[] copy = new byte[count];
                Marshal.Copy(ptr, copy, 0, copy.Length);
                var acl = new DirectorySecurity();
                acl.SetSecurityDescriptorBinaryForm(copy, AccessControlSections.Owner | AccessControlSections.Access);
                VerifyDirectory(acl);
            }
            finally { LocalFree(ptr); }
        }

        private byte[] ReadFresh()
        {
            using (var dir = CreateFileW(folder, ReadControl | FileReadAttributes, 3, IntPtr.Zero,
                3, BackupSemantics | OpenReparse, IntPtr.Zero))
            {
                Check(dir, true);
                Mark("DirectoryAcl");
                CheckAccess(dir);
                Mark("FileMetadata");
                using (var h = CreateFileW(path, 0x80000000, 1, IntPtr.Zero, 3, OpenReparse, IntPtr.Zero))
                {
                    var info = Check(h, false);
                    Mark("FileBytes");
                    using (var stream = new FileStream(h, FileAccess.Read, 16384, false))
                    {
                        byte[] bytes = new byte[info.Low];
                        int offset = 0;
                        while (offset < bytes.Length)
                        {
                            int n = stream.Read(bytes, offset, bytes.Length - offset);
                            if (n <= 0) throw new EndOfStreamException("Incomplete firewall policy.");
                            offset += n;
                        }
                        if (stream.ReadByte() != -1 || Check(h, false).Low != info.Low)
                            throw new InvalidDataException("Firewall policy size changed.");
                        return bytes;
                    }
                }
            }
        }

        internal static bool SameBytes(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length || a.Length == 0) return false;
            for (int i = 0; i < a.Length; ++i) if (a[i] != b[i]) return false;
            return true;
        }

        private void VerifyOwner(Snapshot value)
        {
            Mark("Owner");
            if (!String.IsNullOrEmpty(value.OwnerSid))
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    if (identity.User == null || !String.Equals(value.OwnerSid, identity.User.Value, StringComparison.Ordinal))
                        throw new UnauthorizedAccessException("Firewall policy belongs to another user.");
                }
            }
        }

        public Snapshot Read(int lane, bool recheck)
        {
            if (lane < 0 || lane > 2) throw new ArgumentOutOfRangeException("lane");
            group = lane;
            final = recheck;
            ++pass;
            pendingBytes = null;
            started = last = Stopwatch.GetTimestamp();
            Mark("Directory");
            try
            {
                byte[] fresh = ReadFresh();
                Mark("Compare");
                if (selected != null && SameBytes(acceptedBytes, fresh))
                {
                    VerifyOwner(selected);
                    Mark("ReusedParse");
                    return selected;
                }
                selected = null;
                acceptedBytes = null;
                pendingBytes = fresh;
                Mark("Decode");
                return null;
            }
            catch
            {
                selected = null;
                acceptedBytes = pendingBytes = null;
                Mark("ReadFailed");
                throw;
            }
        }

        public string Decode()
        {
            if (pendingBytes == null) throw new InvalidOperationException("No new firewall policy.");
            return StrictUtf8.GetString(pendingBytes).TrimStart('\ufeff');
        }

        public void Parsed()
        {
            if (pendingBytes == null) throw new InvalidOperationException("No policy to validate.");
            Mark("Validate");
        }

        // Only called after the original PowerShell parser and strict schema,
        // membership, uniqueness, owner and adapter projection have succeeded.
        public Snapshot Accept(string owner, string vpn, string[] names, string[] ids, string[] aliases)
        {
            if (pendingBytes == null) throw new InvalidOperationException("Missing fresh policy bytes.");
            var snapshot = new Snapshot(owner, vpn, names, ids, aliases);
            VerifyOwner(snapshot);
            acceptedBytes = pendingBytes;
            pendingBytes = null;
            selected = snapshot;
            Mark("ParsedFresh");
            return snapshot;
        }
    }
}
