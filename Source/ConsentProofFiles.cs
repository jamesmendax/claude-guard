using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    internal enum ConsentProofKind { Lease, Proof }

    internal static class ConsentProofFiles
    {
        internal const int MaxProofBytes = 1024 * 1024 - 1;
        private const int MaxLeaseBytes = 1024;
        private const uint ReadControl = 0x00020000;
        private const uint ReadAttributes = 0x00000080;
        private const uint GenericRead = 0x80000000;
        private const uint OpenExisting = 3;
        private const uint OpenReparsePoint = 0x00200000;
        private const uint BackupSemantics = 0x02000000;
        private const uint FileObject = 1;
        private const uint OwnerAndDacl = 1 | 4;
        private const int FileNotFound = 2;
        private const int PathNotFound = 3;

        private static readonly SecurityIdentifier Administrators =
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier SystemUser =
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        internal static string Read(string scopeKey, ConsentProofKind kind)
        {
            string path = Path.Combine(GuardStateFile.DirectoryPath, FileName(scopeKey, kind));
            using (SafeFileHandle directory = OpenTrusted(GuardStateFile.DirectoryPath, true))
            {
                if (directory == null) return null;
                using (SafeFileHandle file = OpenTrusted(path, false))
                {
                    if (file == null) return null;
                    using (var stream = new FileStream(file, FileAccess.Read))
                    {
                        long length = stream.Length;
                        if (length <= 0 || length > MaximumBytes(kind))
                            throw new InvalidDataException("The saved firewall consent record has an invalid length.");
                        byte[] data = new byte[(int)length];
                        int offset = 0;
                        while (offset < data.Length)
                        {
                            int count = stream.Read(data, offset, data.Length - offset);
                            if (count == 0) throw new EndOfStreamException("The firewall consent record ended early.");
                            offset += count;
                        }
                        return Utf8.GetString(data);
                    }
                }
            }
        }

        internal static void Write(string scopeKey, ConsentProofKind kind, string value)
        {
            RequireElevated();
            string name = FileName(scopeKey, kind);
            int length = Utf8.GetByteCount(value);
            if (length == 0 || length > MaximumBytes(kind))
                throw new InvalidDataException("The firewall consent record has an invalid length.");
            byte[] data = Utf8.GetBytes(value);
            using (SafeFileHandle directory = OpenTrusted(GuardStateFile.DirectoryPath, true))
            {
                if (directory == null) throw new DirectoryNotFoundException("Set up the protected Guard state directory first.");
                string path = Path.Combine(GuardStateFile.DirectoryPath, name);
                // Refuse to overwrite an unrelated or untrusted object already at the name.
                using (SafeFileHandle existing = OpenTrusted(path, false)) { }
                GuardStateFile.PublishAdministratorFile(name, data);
            }
        }

        internal static void Remove(string scopeKey, ConsentProofKind kind)
        {
            RequireElevated();
            string path = Path.Combine(GuardStateFile.DirectoryPath, FileName(scopeKey, kind));
            using (SafeFileHandle directory = OpenTrusted(GuardStateFile.DirectoryPath, true))
            {
                if (directory == null) return;
                using (SafeFileHandle existing = OpenTrusted(path, false))
                {
                    if (existing != null) File.Delete(path);
                }
            }
        }

        private static void RequireElevated()
        {
            if (!GuardEngine.IsElevated())
                throw new UnauthorizedAccessException("Firewall consent records can only be published or removed after Windows approval.");
        }

        private static int MaximumBytes(ConsentProofKind kind)
        {
            return kind == ConsentProofKind.Lease ? MaxLeaseBytes : MaxProofBytes;
        }

        private static string FileName(string scopeKey, ConsentProofKind kind)
        {
            if (scopeKey == null || scopeKey.Length != 64)
                throw new ArgumentException("The firewall consent scope is invalid.", "scopeKey");
            foreach (char digit in scopeKey)
            {
                if (!(digit >= '0' && digit <= '9') && !(digit >= 'a' && digit <= 'f') && !(digit >= 'A' && digit <= 'F'))
                    throw new ArgumentException("The firewall consent scope is invalid.", "scopeKey");
            }
            string suffix;
            switch (kind)
            {
                case ConsentProofKind.Lease: suffix = "-lease.txt"; break;
                case ConsentProofKind.Proof: suffix = "-proof.txt"; break;
                default: throw new ArgumentOutOfRangeException("kind");
            }
            return "consent-" + scopeKey.ToLowerInvariant() + suffix;
        }

        private static SafeFileHandle OpenTrusted(string path, bool directory)
        {
            // Pin the protected directory without delete sharing. Open the leaf
            // itself and share delete so a publisher can replace it atomically.
            uint access = directory ? ReadControl | ReadAttributes : GenericRead;
            FileShare share = directory ? FileShare.Read | FileShare.Write : FileShare.Read | FileShare.Delete;
            uint flags = OpenReparsePoint | (directory ? BackupSemantics : 0u);
            SafeFileHandle handle = CreateFile(path, access, share, IntPtr.Zero, OpenExisting, flags, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                if (error == FileNotFound || (directory && error == PathNotFound)) return null;
                throw new Win32Exception(error);
            }
            try
            {
                FileInformation information;
                if (!GetFileInformationByHandle(handle, out information))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if ((information.Attributes & FileAttributes.ReparsePoint) != 0 ||
                    ((information.Attributes & FileAttributes.Directory) != 0) != directory ||
                    (!directory && information.NumberOfLinks > 1))
                    throw new UnauthorizedAccessException("A saved firewall consent path is not an ordinary file or directory.");
                VerifySecurity(handle, directory);
                return handle;
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        private static void VerifySecurity(SafeFileHandle handle, bool directory)
        {
            IntPtr descriptor;
            uint error = GetSecurityInfo(handle, FileObject, OwnerAndDacl, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out descriptor);
            if (error != 0) throw new Win32Exception((int)error);
            try
            {
                int length = checked((int)GetSecurityDescriptorLength(descriptor));
                byte[] bytes = new byte[length];
                Marshal.Copy(descriptor, bytes, 0, length);
                VerifyAccess(new RawSecurityDescriptor(bytes, 0), directory);
            }
            finally { LocalFree(descriptor); }
        }

        private static void VerifyAccess(RawSecurityDescriptor security, bool directory)
        {
            if (!TrustedWriter(security.Owner) || security.DiscretionaryAcl == null ||
                (directory && (security.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0))
                throw new UnauthorizedAccessException("The firewall consent path is not protected by Windows administrators.");

            const int readRights = (int)(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize);
            foreach (GenericAce entry in security.DiscretionaryAcl)
            {
                var ace = entry as CommonAce;
                if (ace == null || ace.IsCallback)
                    throw new UnauthorizedAccessException("The firewall consent path has unexpected Windows permissions.");
                if (ace.AceQualifier == AceQualifier.AccessDenied) continue;
                if (ace.AceQualifier != AceQualifier.AccessAllowed ||
                    (!TrustedWriter(ace.SecurityIdentifier) && (ace.AccessMask & ~readRights) != 0))
                    throw new UnauthorizedAccessException("The firewall consent path allows non-administrator writes.");
            }
        }

        private static bool TrustedWriter(SecurityIdentifier sid)
        {
            return Administrators.Equals(sid) || SystemUser.Equals(sid);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal FileAttributes Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            internal System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            internal System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            internal uint VolumeSerialNumber;
            internal uint FileSizeHigh;
            internal uint FileSizeLow;
            internal uint NumberOfLinks;
            internal uint FileIndexHigh;
            internal uint FileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string name, uint access, FileShare share,
            IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation information);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint requested,
            IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);
    }
}
