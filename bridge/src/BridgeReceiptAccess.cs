using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

// Only two fixed objects are eligible. Handles request attributes and security
// information, never access to the signing key contents.
internal static class BridgeReceiptAccess
{
    private const string Authority = "bridge-native-creation-authority";
    private const uint OwnerAndDacl = 1 | 4;
    private const uint ProtectedDacl = 0x80000000;
    private const uint ReadControlAndAttributes = 0x20000 | 0x80;
    private const uint WriteDacl = 0x40000;
    private const uint OpenReparseAndDirectory = 0x200000 | 0x02000000;

    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectInfo
    {
        internal uint Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint rights, uint sharing,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder name, uint length, uint flags);
    [DllImport("kernel32.dll")]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out ObjectInfo info);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle file, int type, uint flags, out IntPtr owner,
        out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafeFileHandle file, int type, uint flags, byte[] owner,
        IntPtr group, byte[] dacl, IntPtr sacl);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    private static int failure;
    private static void Require(bool result, [System.Runtime.CompilerServices.CallerLineNumber] int check = 0)
    {
        if (!result) { failure = check; throw new InvalidOperationException(); }
    }

    private static ulong Identity(string input)
    {
        ulong value;
        Require(UInt64.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value > 0);
        return value;
    }

    private static void CheckRoot(string root)
    {
        Require(!String.IsNullOrEmpty(root) && Regex.IsMatch(root, @"\A[A-Za-z]:\\") &&
            Path.GetFullPath(root) == root && !root.Substring(2).Contains(":"));
        var drive = new DriveInfo(Path.GetPathRoot(root));
        Require(drive.DriveType == DriveType.Fixed && root.Length > drive.Name.Length);
        for (DirectoryInfo dir = new DirectoryInfo(root); dir != null; dir = dir.Parent)
            Require((dir.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) == FileAttributes.Directory);
    }

    private static string ReadBoundHome()
    {
        string pin = Environment.GetEnvironmentVariable("CLAUDE_GUARD_BRIDGE_BINDING_SHA256");
        Require(pin != null && Regex.IsMatch(pin, @"\A[0-9a-f]{64}\z"));
        string directory = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
        CheckRoot(directory);
        string file = Path.Combine(directory, "binding.json");
        using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            ObjectInfo info;
            var actual = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandleW(stream.SafeFileHandle, actual, (uint)actual.Capacity, 0);
            Require(length != 0 && length < actual.Capacity &&
                String.Equals(actual.ToString(), @"\\?\" + file, StringComparison.OrdinalIgnoreCase));
            Require((File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0 &&
                GetFileInformationByHandle(stream.SafeFileHandle, out info) && info.Links == 1 &&
                stream.Length > 0 && stream.Length <= 65536);
            byte[] bytes = new byte[stream.Length];
            int offset = 0;
            while (offset < bytes.Length)
            {
                int count = stream.Read(bytes, offset, bytes.Length - offset);
                Require(count > 0);
                offset += count;
            }
            using (var hash = SHA256.Create())
                Require(BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant() == pin);
            var json = new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 10 };
            var data = json.DeserializeObject(new UTF8Encoding(false, true).GetString(bytes)) as Dictionary<string, object>;
            object schema, version, home;
            Require(data != null && data.TryGetValue("schema", out schema) && schema is int && (int)schema == 1);
            Require(data.TryGetValue("version", out version) && version as string == "2.1.36");
            if (!data.TryGetValue("codexHome", out home) || !(home is string)) throw new InvalidOperationException();
            return (string)home;
        }
    }

    private static SafeFileHandle Open(string name, bool initialize)
    {
        // Exclude rename and deletion until the final ACL and identity checks finish.
        return CreateFileW(name, ReadControlAndAttributes | (initialize ? WriteDacl : 0),
            3, IntPtr.Zero, 3, OpenReparseAndDirectory, IntPtr.Zero);
    }

    private static void CheckObject(SafeFileHandle file, string name, ulong id, bool directory, bool initialize)
    {
        if (file.IsInvalid) { failure = 1000 + Marshal.GetLastWin32Error(); throw new InvalidOperationException(); }
        var actual = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandleW(file, actual, (uint)actual.Capacity, 0);
        Require(length > 0 && length < actual.Capacity &&
            String.Equals(actual.ToString(), @"\\?\" + name, StringComparison.OrdinalIgnoreCase));
        ObjectInfo info;
        Require(GetFileInformationByHandle(file, out info));
        Require((info.Attributes & (uint)FileAttributes.ReparsePoint) == 0 &&
            ((info.Attributes & (uint)FileAttributes.Directory) != 0) == directory);
        Require((((ulong)info.IndexHigh << 32) | info.IndexLow) == id);
        if (!directory) Require(info.Links == 1 && info.SizeHigh == 0 && info.SizeLow == (initialize ? 0 : 32));
    }

    private static RawSecurityDescriptor Read(SafeFileHandle file)
    {
        IntPtr owner, group, dacl, sacl, security;
        Require(GetSecurityInfo(file, 1, OwnerAndDacl, out owner, out group, out dacl, out sacl, out security) == 0);
        try
        {
            Require(security != IntPtr.Zero);
            uint size = GetSecurityDescriptorLength(security);
            Require(size > 0 && size <= 131072);
            var buffer = new byte[size];
            Marshal.Copy(security, buffer, 0, buffer.Length);
            return new RawSecurityDescriptor(buffer, 0);
        }
        finally { LocalFree(security); }
    }

    private static void Inspect(SafeFileHandle file, string name, ulong id, bool directory,
        bool initialize, WindowsIdentity current)
    {
        CheckObject(file, name, id, directory, initialize);
        SecurityIdentifier user = current.User;
        Require(user != null);
        AceFlags flags = directory ? AceFlags.ContainerInherit | AceFlags.ObjectInherit : AceFlags.None;
        if (initialize)
        {
            var before = Read(file);
            Require(user.Equals(before.Owner));
            if (directory) Require(Directory.GetFileSystemEntries(name).Length == 0);
            var acl = new RawAcl(GenericAcl.AclRevision, 1);
            acl.InsertAce(0, new CommonAce(flags, AceQualifier.AccessAllowed,
                (int)FileSystemRights.FullControl, user, false, null));
            var bytes = new byte[acl.BinaryLength];
            acl.GetBinaryForm(bytes, 0);
            uint status = SetSecurityInfo(file, 1, 4 | ProtectedDacl, null, IntPtr.Zero, bytes, IntPtr.Zero);
            if (status != 0) { failure = 2000 + (int)status; throw new InvalidOperationException(); }
        }
        var after = Read(file);
        Require(user.Equals(after.Owner) && (after.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0);
        var rules = after.DiscretionaryAcl;
        Require(rules != null && rules.Count == 1);
        var only = rules[0] as CommonAce;
        Require(only != null && only.AceType == AceType.AccessAllowed && only.AceFlags == flags &&
            user.Equals(only.SecurityIdentifier) && only.AccessMask == (int)FileSystemRights.FullControl);
        CheckObject(file, name, id, directory, initialize);
    }

    private static int Main(string[] args)
    {
        try
        {
            if ((args.Length != 3 && args.Length != 4) || (args[0] != "--initialize" && args[0] != "--verify")) return 2;
            bool initialize = args[0] == "--initialize", directory = args.Length == 3;
            string root = args[1];
            Require(String.Equals(root, ReadBoundHome(), StringComparison.OrdinalIgnoreCase));
            CheckRoot(root);
            string area = Path.Combine(root, Authority);
            using (var current = WindowsIdentity.GetCurrent())
            using (var parent = Open(area, directory && initialize))
            {
                Inspect(parent, area, Identity(args[2]), true, directory && initialize, current);
                if (!directory)
                {
                    string file = Path.Combine(area, "signing-key");
                    using (var key = Open(file, initialize))
                    {
                        Inspect(key, file, Identity(args[3]), false, initialize, current);
                    }
                }
            }
            Console.Write("verified");
            return 0;
        }
        catch (Exception) { return failure == 0 ? 1 : failure; }
    }
}
