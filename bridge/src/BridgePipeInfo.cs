using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

// Only the launching process may secure its own bridge pipe or inspect its
// own ancestors. No command line, environment, token data or SID is emitted.
internal static class BridgePipeInfo
{
    private const uint QueryAndSynchronize = 0x1000 | 0x100000;
    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
    private const string ExpectedBinding = "CLAUDE_GUARD_BRIDGE_BINDING_SHA256";
    private const string GuardVersion = "2.1.33";

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicInfo
    {
        internal IntPtr Reserved1, Peb, Reserved2, Reserved3, Pid, Parent;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoByHandle
    {
        internal uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh, WriteLow, WriteHigh,
            Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(SafeWaitHandle handle, int kind,
        out BasicInfo basic, int length, out int returned);
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentProcessId();
    [DllImport("kernel32.dll")]
    private static extern SafeWaitHandle OpenProcess(uint rights, bool inherit, uint pid);
    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);
    [DllImport("kernel32.dll")]
    private static extern bool GetProcessTimes(SafeWaitHandle handle, out long start,
        out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool QueryFullProcessImageNameW(SafeWaitHandle process, uint flags,
        StringBuilder name, ref uint length);
    [DllImport("advapi32.dll")]
    private static extern bool OpenProcessToken(SafeWaitHandle process, uint rights, out SafeWaitHandle token);
    [DllImport("kernel32.dll")]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverPid);
    [DllImport("kernel32.dll")]
    private static extern bool ProcessIdToSessionId(uint pid, out uint session);
    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
    private static extern int QueryCommand(SafeWaitHandle handle, int kind,
        IntPtr buffer, int size, out int used);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CommandLineToArgvW(string command, out int count);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr buffer);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool WaitNamedPipeW(string name, uint milliseconds);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, EntryPoint = "CreateFileW")]
    private static extern SafePipeHandle OpenPipe(string name, uint access, uint share,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafePipeHandle pipe, int type, int information,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path,
        uint capacity, uint flags);
    [DllImport("kernel32.dll")]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfoByHandle info);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();
    [DllImport("advapi32.dll")]
    private static extern bool ImpersonateAnonymousToken(IntPtr thread);
    [DllImport("advapi32.dll")]
    private static extern bool RevertToSelf();
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);

    private static void Require(bool valid)
    {
        if (!valid) throw new InvalidOperationException();
    }

    private static uint Number(string value)
    {
        uint result;
        Require(UInt32.TryParse(value, NumberStyles.None, Invariant, out result) &&
            result > 0 && result.ToString(Invariant) == value);
        return result;
    }

    private static long Started(SafeWaitHandle handle)
    {
        Require(!handle.IsInvalid && WaitForSingleObject(handle, 0) == 0x102);
        long start, exit, kernel, user;
        Require(GetProcessTimes(handle, out start, out exit, out kernel, out user) && start > 0 && exit == 0);
        return start;
    }

    private static uint Parent(SafeWaitHandle handle, uint pid)
    {
        BasicInfo info;
        int length = Marshal.SizeOf(typeof(BasicInfo)), returned;
        Require(NtQueryInformationProcess(handle, 0, out info, length, out returned) == 0 &&
            returned == length && info.Pid.ToInt64() == pid);
        return checked((uint)info.Parent.ToInt64());
    }

    private static string Chain(uint first, int limit, long childStart, bool images)
    {
        Require(limit >= 1 && limit <= 8);
        var handles = new Dictionary<uint, SafeWaitHandle>();
        var result = new StringBuilder();
        try
        {
            uint id = first;
            while (id != 0 && handles.Count < limit)
            {
                Require(!handles.ContainsKey(id));
                var handle = OpenProcess(QueryAndSynchronize, false, id);
                if (handle.IsInvalid) { handle.Dispose(); break; }
                handles.Add(id, handle);
                long start = Started(handle);
                Require(start <= childStart);
                uint parent = Parent(handle, id);
                Require(!handles.ContainsKey(parent));
                if (result.Length != 0) result.Append('\n');
                result.Append(id.ToString(Invariant)).Append(':').Append(parent.ToString(Invariant))
                    .Append(':').Append(start.ToString(Invariant));
                if (images)
                {
                    var name = new StringBuilder(32768);
                    uint count = (uint)name.Capacity;
                    Require(QueryFullProcessImageNameW(handle, 0, name, ref count) && count > 0 && count == name.Length);
                    result.Append(':').Append(Convert.ToBase64String(Utf8.GetBytes(name.ToString())));
                }
                childStart = start;
                id = parent;
            }
            foreach (var h in handles.Values) Require(WaitForSingleObject(h, 0) == 0x102);
            return result.ToString();
        }
        finally { foreach (var h in handles.Values) h.Dispose(); }
    }

    private static int AnonymousError(string name, uint access)
    {
        Require(ImpersonateAnonymousToken(GetCurrentThread()));
        try
        {
            using (var handle = CreateFileW(name, access, 0, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                return handle.IsInvalid ? error : 0;
            }
        }
        finally { if (!RevertToSelf()) Environment.Exit(1); }
    }

    private static string Protect(string name, uint expected, SafeWaitHandle server)
    {
        Require(name.Length <= 240 && Regex.IsMatch(name,
            @"\ALOCAL\\(?:(?:codex-native-relay|codex-bridge|cc-msg)-[A-Za-z0-9_.-]+|minhspark-agent-relay-[a-f0-9]{24})\z",
            RegexOptions.CultureInvariant));
        using (var pipe = new NamedPipeClientStream(".", name, PipeAccessRights.FullControl, PipeOptions.None,
            TokenImpersonationLevel.Identification, HandleInheritability.None))
        using (var self = WindowsIdentity.GetCurrent())
        {
            pipe.Connect(3000);
            uint actual;
            Require(GetNamedPipeServerProcessId(pipe.SafePipeHandle, out actual) && actual == expected);
            SafeWaitHandle token;
            Require(OpenProcessToken(server, 8, out token));
            var sid = self.User;
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
            {
                Require(sid != null && sid.Equals(identity.User));
                var owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier));
                Require(sid.Equals(owner) || owner.Equals(identity.Owner));
            }
            var acl = new PipeSecurity();
            acl.SetOwner(sid);
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new PipeAccessRule(sid, PipeAccessRights.FullControl, AccessControlType.Allow));
            pipe.SetAccessControl(acl);
            Require(GetNamedPipeServerProcessId(pipe.SafePipeHandle, out actual) && actual == expected);
            var after = pipe.GetAccessControl();
            var rules = after.GetAccessRules(true, true, typeof(SecurityIdentifier));
            Require(sid.Equals(after.GetOwner(typeof(SecurityIdentifier))) && after.AreAccessRulesProtected && rules.Count == 1);
            var rule = (PipeAccessRule)rules[0];
            Require(!rule.IsInherited && sid.Equals(rule.IdentityReference) &&
                rule.AccessControlType == AccessControlType.Allow && rule.PipeAccessRights == PipeAccessRights.FullControl);
            int read = AnonymousError(@"\\.\pipe\" + name, 0x80000000);
            int duplex = AnonymousError(@"\\.\pipe\" + name, 0xc0000000);
            Require(read == 5 && duplex == 5);
            return "{\"serverMatches\":true,\"serverUserMatches\":true,\"ownerMatches\":true,\"protected\":true," +
                "\"aceCount\":1,\"rights\":" + ((int)rule.PipeAccessRights).ToString(Invariant) +
                ",\"anonymousDenied\":true,\"readError\":5,\"duplexError\":5}";
        }
    }

    private static bool SamePath(string first, string second)
    {
        return String.Equals(first, second, StringComparison.OrdinalIgnoreCase);
    }

    private static string Image(SafeWaitHandle process)
    {
        var name = new StringBuilder(32768);
        uint length = (uint)name.Capacity;
        Require(QueryFullProcessImageNameW(process, 0, name, ref length) && length > 0 && length == name.Length);
        return name.ToString();
    }

    private static string[] Arguments(SafeWaitHandle process)
    {
        const int size = 65536 + 64;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            int used;
            Require(QueryCommand(process, 60, buffer, size, out used) == 0 &&
                used >= IntPtr.Size * 2 && used <= size);
            int bytes = (ushort)Marshal.ReadInt16(buffer);
            IntPtr chars = Marshal.ReadIntPtr(buffer, IntPtr.Size);
            long offset = chars.ToInt64() - buffer.ToInt64();
            Require(bytes >= 2 && (bytes & 1) == 0 && offset >= IntPtr.Size * 2 && offset <= used - bytes);
            string command = Marshal.PtrToStringUni(chars, bytes / 2);
            Require(command.IndexOf('\0') < 0);
            int count;
            IntPtr argv = CommandLineToArgvW(command, out count);
            Require(argv != IntPtr.Zero);
            try
            {
                Require(count >= 1 && count <= 8);
                var result = new string[count];
                for (int i = 0; i < count; i++)
                    result[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, IntPtr.Size * i));
                return result;
            }
            finally { LocalFree(argv); }
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static bool HexDigest(string value)
    {
        return value != null && Regex.IsMatch(value, @"\A[a-f0-9]{64}\z", RegexOptions.CultureInvariant);
    }

    private static string Digest(Stream file)
    {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "").ToLowerInvariant();
    }

    private static void DirectFile(FileStream stream, string path)
    {
        var final = new StringBuilder(32768);
        uint size = GetFinalPathNameByHandleW(stream.SafeFileHandle, final, (uint)final.Capacity, 0);
        FileInfoByHandle info;
        Require(size > 0 && size < final.Capacity && SamePath(final.ToString(), @"\\?\" + path) &&
            GetFileInformationByHandle(stream.SafeFileHandle, out info) && info.Links == 1 &&
            (info.Attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0);
    }

    private static FileStream Hold(string path, List<FileStream> held)
    {
        Require(path != null && Regex.IsMatch(path, @"\A[a-zA-Z]:\\", RegexOptions.CultureInvariant) &&
            path.IndexOf(':', 2) < 0 && SamePath(Path.GetFullPath(path), path) &&
            new DriveInfo(Path.GetPathRoot(path)).DriveType == DriveType.Fixed);
        for (var parent = new DirectoryInfo(Path.GetDirectoryName(path)); parent != null; parent = parent.Parent)
            Require(parent.Exists && (parent.Attributes & FileAttributes.ReparsePoint) == 0);
        var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        held.Add(file);
        DirectFile(file, path);
        return file;
    }

    private static void VerifyFile(string path, string digest, List<FileStream> held)
    {
        Require(HexDigest(digest));
        var file = Hold(path, held);
        Require(Digest(file) == digest);
        DirectFile(file, path);
    }

    private static string Text(Dictionary<string, object> item, string key)
    {
        object value;
        Require(item.TryGetValue(key, out value) && value is string);
        return (string)value;
    }

    private static Dictionary<string, object> Binding(string path, string channel, List<FileStream> held)
    {
        string expected = Environment.GetEnvironmentVariable(ExpectedBinding);
        Require(HexDigest(expected));
        var file = Hold(path, held);
        Require(file.Length > 0 && file.Length <= 65536);
        var bytes = new byte[(int)file.Length];
        int length = 0;
        while (length < bytes.Length)
        {
            int count = file.Read(bytes, length, bytes.Length - length);
            Require(count > 0);
            length += count;
        }
        using (var exact = new MemoryStream(bytes, false)) Require(Digest(exact) == expected);
        DirectFile(file, path);
        var parser = new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 8 };
        var binding = parser.DeserializeObject(Utf8.GetString(bytes)) as Dictionary<string, object>;
        object schema;
        Require(binding != null && binding.TryGetValue("schema", out schema) && schema is int && (int)schema == 1 &&
            Text(binding, "version") == GuardVersion && Text(binding, "channel") == channel &&
            HexDigest(Text(binding, "bundleSha256")));
        return binding;
    }

    private static void SameUser(SafeWaitHandle process, SecurityIdentifier user, out SecurityIdentifier owner)
    {
        SafeWaitHandle token;
        Require(OpenProcessToken(process, 8, out token));
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            Require(user != null && user.Equals(identity.User));
            owner = identity.Owner;
        }
    }

    private static uint Session(uint pid)
    {
        uint session;
        Require(ProcessIdToSessionId(pid, out session) && session > 0);
        return session;
    }

    private static void CheckPipe(SafePipeHandle pipe, uint server, SecurityIdentifier user, SecurityIdentifier owner)
    {
        uint actual;
        Require(!pipe.IsInvalid && GetNamedPipeServerProcessId(pipe, out actual) && actual == server);
        IntPtr sid, group, dacl, sacl, descriptor;
        uint result = GetSecurityInfo(pipe, 6, 1, out sid, out group, out dacl, out sacl, out descriptor);
        try
        {
            Require(result == 0 && sid != IntPtr.Zero);
            var pipeOwner = new SecurityIdentifier(sid);
            Require(pipeOwner.Equals(user) || pipeOwner.Equals(owner));
        }
        finally { if (descriptor != IntPtr.Zero) LocalFree(descriptor); }
    }

    private static string Dispatcher(string channel, uint serverId, SafeWaitHandle self, uint selfId,
        SafeWaitHandle worker, uint workerId, long workerStart)
    {
        Require(Regex.IsMatch(channel, @"\AClaudeGuardBridge-[a-f0-9]{32}\z", RegexOptions.CultureInvariant));
        string helper = Image(self);
        string source = Path.GetDirectoryName(helper), root = Path.GetDirectoryName(source);
        Require(SamePath(Path.GetFileName(helper), "BridgePipeInfo.exe") && SamePath(Path.GetFileName(source), "src"));
        string port = Path.Combine(root, "BridgePort.mjs");
        string resident = Path.Combine(source, "desktop_resident.py");
        var held = new List<FileStream>();
        try
        {
            var binding = Binding(Path.Combine(root, "binding.json"), channel, held);
            string node = Text(binding, "node"), python = Text(binding, "python"), gui = Text(binding, "desktop");
            object entries;
            Require(binding.TryGetValue("helperHashes", out entries) && entries is Dictionary<string, object>);
            var helpers = (Dictionary<string, object>)entries;
            string[] workerArgs = Arguments(worker);
            Require(SamePath(Image(worker), node) && workerArgs.Length == 3 && SamePath(workerArgs[0], node) &&
                SamePath(workerArgs[1], port) && Regex.IsMatch(workerArgs[2],
                @"\A(?:index|claude-bridge|native-relay-companion|antigravity-bridge|antigravity-outbound-bridge|antigravity-sidecar)\.mjs\z",
                RegexOptions.CultureInvariant));
            using (var server = OpenProcess(QueryAndSynchronize, false, serverId))
            using (var identity = WindowsIdentity.GetCurrent())
            {
                long serverStart = Started(server);
                uint guardId = Parent(server, serverId), session = Session(selfId);
                Require(serverId != workerId && guardId != selfId && guardId != workerId &&
                    Session(workerId) == session && Session(serverId) == session && Session(guardId) == session);
                using (var guard = OpenProcess(QueryAndSynchronize, false, guardId))
                {
                    long guardStart = Started(guard);
                    SecurityIdentifier ignored, owner;
                    SameUser(worker, identity.User, out ignored);
                    SameUser(guard, identity.User, out ignored);
                    SameUser(server, identity.User, out owner);
                    string[] dispatcherArgs = Arguments(server);
                    Require(guardStart < serverStart && serverStart < Started(self) && SamePath(Image(guard), gui) &&
                        SamePath(Image(server), python) && dispatcherArgs.Length == 8 &&
                        SamePath(dispatcherArgs[0], python) && dispatcherArgs[1] == "-I" && dispatcherArgs[2] == "-B" &&
                        dispatcherArgs[3] == "-S" && dispatcherArgs[4] == "-X" && dispatcherArgs[5] == "utf8" &&
                        SamePath(dispatcherArgs[6], resident) && dispatcherArgs[7] == "--managed");
                    VerifyFile(node, Text(binding, "nodeSha256"), held);
                    VerifyFile(python, Text(binding, "pythonSha256"), held);
                    VerifyFile(gui, Text(binding, "desktopSha256"), held);
                    VerifyFile(port, Text(binding, "portSha256"), held);
                    VerifyFile(resident, Text(helpers, "desktop_resident.py"), held);
                    VerifyFile(helper, Text(helpers, "BridgePipeInfo.exe"), held);
                    string endpoint = @"\\.\pipe\LOCAL\" + channel;
                    Require(WaitNamedPipeW(endpoint, 1500));
                    // READ_CONTROL is sufficient for server PID and owner. No protocol bytes are sent.
                    using (var pipe = OpenPipe(endpoint, 0x20000, 0, IntPtr.Zero, 3, 0x00110000, IntPtr.Zero))
                    {
                        CheckPipe(pipe, serverId, identity.User, owner);
                        Require(Parent(self, selfId) == workerId && Parent(server, serverId) == guardId &&
                            Started(worker) == workerStart && Started(guard) == guardStart && Started(server) == serverStart);
                        uint actual;
                        Require(GetNamedPipeServerProcessId(pipe, out actual) && actual == serverId);
                    }
                }
            }
            return "OK";
        }
        finally { foreach (var file in held) file.Dispose(); }
    }

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length != 3) return 2;
            uint expected = Number(args[1]), selfId = GetCurrentProcessId();
            string result;
            using (var self = OpenProcess(QueryAndSynchronize, false, selfId))
            {
                uint callerId = Parent(self, selfId);
                using (var caller = OpenProcess(QueryAndSynchronize, false, callerId))
                {
                    long birth = Started(caller);
                    Require(birth <= Started(self));
                    if (args[0] == "--protect")
                    {
                        Require(callerId == expected);
                        result = Protect(args[2], expected, caller);
                    }
                    else if (args[0] == "--dispatcher")
                        result = Dispatcher(args[2], expected, self, selfId, caller, callerId, birth);
                    else
                    {
                        Require((args[0] == "--parents" || args[0] == "--images") && expected == Parent(caller, callerId));
                        result = Chain(expected, checked((int)Number(args[2])), birth, args[0] == "--images");
                    }
                    Require(Started(caller) == birth);
                }
            }
            byte[] data = Utf8.GetBytes(result);
            using (var output = Console.OpenStandardOutput()) output.Write(data, 0, data.Length);
            return 0;
        }
        catch (Exception) { return 1; }
    }
}
