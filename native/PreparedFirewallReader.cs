using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // The ordinary user's worker only reads current Windows firewall state. It never owns a session.
    public static class PreparedFirewallReader
    {
        private const byte Ping = 1, Profiles = 2, Coverage = 3, Shutdown = 4;
        private const int MaxBytes = 1024 * 1024, MaxRows = 16384;
        private const int RequestMs = 90000, TransferMs = 3000;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly Lazy<byte[]> Stamp = new Lazy<byte[]>(ReadStamp);
        private static int starting;

        private static byte[] ReadStamp()
        {
            using (Stream stream = typeof(PreparedFirewallReader).Assembly.GetManifestResourceStream("GuardConsentBuild"))
            {
                if (stream == null || stream.Length != 32) throw new InvalidDataException();
                using (var reader = new BinaryReader(stream)) return reader.ReadBytes(32);
            }
        }

        private static string Installed(string leaf)
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Claude Guard Native", GuardEngine.VersionText, leaf);
        }

        private sealed class Scope
        {
            internal readonly SecurityIdentifier User;
            internal readonly int Session;
            internal readonly string Pipe;

            internal Scope(bool worker, bool maintenance = false)
            {
                using (var process = Process.GetCurrentProcess())
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    Session = process.SessionId;
                    User = identity.User;
                    bool high;
                    if (Session == 0 || User == null || !AllowedToken(identity.Token, maintenance, out high) ||
                        !ImageMatches(process.SafeHandle, worker))
                        throw new UnauthorizedAccessException();
                }
                Pipe = "ClaudeGuard.PreparedFirewall." + User.Value + "." + Session + "." +
                    BitConverter.ToString(Stamp.Value).Replace("-", "");
            }

            internal SafeProcessHandle Peer(PipeStream pipe, bool server, bool allowMaintenance, out bool high)
            {
                uint pid;
                bool found = server ? GetNamedPipeServerProcessId(pipe.SafePipeHandle, out pid) :
                    GetNamedPipeClientProcessId(pipe.SafePipeHandle, out pid);
                if (!found) throw new UnauthorizedAccessException();
                // Medium Windows processes can query the identity of a high-integrity maintenance client
                // without requesting memory access, termination, or PROCESS_ALL_ACCESS.
                SafeProcessHandle process = OpenProcess(0x00101000, false, pid); // SYNCHRONIZE | QUERY_LIMITED_INFORMATION
                try
                {
                    IntPtr token;
                    if (process.IsInvalid || !OpenProcessToken(process, 8, out token)) throw new UnauthorizedAccessException();
                    try
                    {
                        using (var identity = new WindowsIdentity(token))
                            if (!User.Equals(identity.User) || !AllowedToken(token, allowMaintenance, out high) ||
                                ReadTokenInt(token, 12) != Session || !ImageMatches(process, server) ||
                                WaitForSingleObject(process, 0) != 258) throw new UnauthorizedAccessException();
                    }
                    finally { CloseHandle(token); }
                    return process;
                }
                catch { process.Dispose(); throw; }
            }
        }

        private static bool ImageMatches(SafeProcessHandle process, bool consoleOnly)
        {
            var image = new StringBuilder(32768);
            int length = image.Capacity;
            if (!QueryFullProcessImageName(process, 0, image, ref length)) return false;
            string path = Path.GetFullPath(image.ToString());
            if (!String.Equals(path, Installed("ClaudeGuardNativeConsole.exe"), StringComparison.OrdinalIgnoreCase) &&
                (consoleOnly || !String.Equals(path, Installed("ClaudeGuardNative.exe"), StringComparison.OrdinalIgnoreCase)))
                return false;
            return ProtectedInstall(path);
        }

        private static bool ProtectedInstall(string path)
        {
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            FileSystemInfo item = new FileInfo(path);
            while (item != null)
            {
                if ((item.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                var file = item as FileInfo;
                bool systemRoot = String.Equals(item.FullName, programFiles, StringComparison.OrdinalIgnoreCase);
                FileSystemSecurity acl = file != null ? (FileSystemSecurity)file.GetAccessControl() :
                    ((DirectoryInfo)item).GetAccessControl();
                var descriptor = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
                if (!TrustedOwner(descriptor.Owner, systemRoot) || descriptor.DiscretionaryAcl == null) return false;
                foreach (GenericAce raw in descriptor.DiscretionaryAcl)
                {
                    if ((raw.AceFlags & AceFlags.InheritOnly) != 0) continue;
                    var ace = raw as QualifiedAce;
                    if (ace == null) return false;
                    if (ace.AceQualifier == AceQualifier.AccessDenied) continue;
                    if (ace.AceQualifier != AceQualifier.AccessAllowed) return false;
                    const int readOnly = (int)(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize);
                    if (!TrustedOwner(ace.SecurityIdentifier, systemRoot) && (ace.AccessMask & ~readOnly) != 0) return false;
                }
                if (systemRoot) return true;
                item = file != null ? file.Directory : ((DirectoryInfo)item).Parent;
            }
            return false;
        }

        private static bool TrustedOwner(SecurityIdentifier sid, bool systemRoot)
        {
            return sid != null && (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || (systemRoot &&
                sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
        }

        private static int ReadTokenInt(IntPtr token, int kind)
        {
            int result, length;
            if (!GetTokenInteger(token, kind, out result, sizeof(int), out length) || length != sizeof(int)) return -1;
            return result;
        }

        private static bool AllowedToken(IntPtr token, bool allowMaintenance, out bool high)
        {
            high = false;
            int size;
            GetTokenInformation(token, 25, IntPtr.Zero, 0, out size);
            if (size < IntPtr.Size || size > 1024) return false;
            IntPtr data = Marshal.AllocHGlobal(size);
            try
            {
                if (!GetTokenInformation(token, 25, data, size, out size)) return false;
                string integrity = new SecurityIdentifier(Marshal.ReadIntPtr(data)).Value;
                if (integrity == "S-1-16-8192") return true;
                if (!allowMaintenance || integrity != "S-1-16-12288" || ReadTokenInt(token, 20) != 1) return false;
                using (var identity = new WindowsIdentity(token))
                    high = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                return high;
            }
            finally { Marshal.FreeHGlobal(data); }
        }

        public static void Start()
        {
            if (Interlocked.CompareExchange(ref starting, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { StartAndDispatch(); }
                finally { Interlocked.Exchange(ref starting, 0); }
            });
        }

        // The short-lived --prewarm launcher returns only after CreateProcessW has dispatched the child.
        public static void StartAndDispatch()
        {
            try
            {
                var scope = new Scope(false);
                Mutex existing;
                if (Mutex.TryOpenExisting(@"Local\" + scope.Pipe, out existing)) { existing.Dispose(); return; }
                SpawnWorker();
            }
            catch (Exception) { /* All launch paths retain their ordinary local checks. */ }
        }

        public static bool Ready() { return Request(Ping, null); }
        public static bool Stop()
        {
            try
            {
                var scope = new Scope(false, true);
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    if (InstanceAbsent(scope)) return true;
                    if (Request(Shutdown, null)) return InstanceAbsent(scope);
                    Thread.Sleep(80);
                }
                return InstanceAbsent(scope);
            }
            catch (Exception) { return false; }
        }

        private static bool InstanceAbsent(Scope scope)
        {
            using (SafeWaitHandle marker = OpenMutexW(0x00100000, false, @"Local\" + scope.Pipe))
            {
                int error = Marshal.GetLastWin32Error();
                // Only ERROR_FILE_NOT_FOUND proves absence. Denial and wrong-type objects cannot.
                return marker.IsInvalid && error == 2;
            }
        }
        public static bool TryProfiles() { return Request(Profiles, null); }

        public static bool TryCoverage(string[] names, string[] aliases, string[] programs, string[] packages,
            string[] remotes, bool[] enforced)
        {
            return TryCoverage(names, aliases, programs, packages, remotes, enforced, null);
        }

        public static bool TryCoverage(string[] names, string[] aliases, string[] programs, string[] packages,
            string[] remotes, bool[] enforced, Func<bool> monitorStopRequested)
        {
            try { return Request(Coverage, Pack(names, aliases, programs, packages, remotes, enforced), monitorStopRequested); }
            catch (Exception) { return false; }
        }

        internal static byte[] Pack(string[] names, string[] aliases, string[] programs, string[] packages,
            string[] remotes, bool[] enforced)
        {
            if (names == null || aliases == null || programs == null || packages == null || remotes == null ||
                enforced == null || names.Length == 0 || names.Length > MaxRows || aliases.Length == 0 ||
                aliases.Length > MaxRows || programs.Length != aliases.Length || packages.Length != aliases.Length ||
                remotes.Length != aliases.Length || enforced.Length != aliases.Length) throw new InvalidDataException();
            using (var data = new MemoryStream())
            using (var writer = new BinaryWriter(data, Utf8))
            {
                writer.Write(names.Length);
                foreach (string name in names) WriteValue(writer, name, 128);
                writer.Write(aliases.Length);
                for (int i = 0; i < aliases.Length; i++)
                {
                    WriteValue(writer, aliases[i], 512);
                    WriteValue(writer, programs[i], 32767);
                    WriteValue(writer, packages[i], 256);
                    WriteValue(writer, remotes[i], 256);
                    writer.Write(enforced[i]);
                }
                if (data.Length > MaxBytes) throw new InvalidDataException();
                return data.ToArray();
            }
        }

        private static void WriteValue(BinaryWriter writer, string value, int maximum)
        {
            value = value ?? "";
            if (value.Length > maximum || value.IndexOf('\0') >= 0 || writer.BaseStream.Length > MaxBytes)
                throw new InvalidDataException();
            writer.Write(value);
        }

        private static string ReadValue(BinaryReader reader, int maximum)
        {
            string value = reader.ReadString();
            if (value.Length > maximum || value.IndexOf('\0') >= 0) throw new InvalidDataException();
            return value;
        }

        internal static void Unpack(byte[] payload, out string[] names, out PSObject[] specs)
        {
            if (payload == null || payload.Length > MaxBytes) throw new InvalidDataException();
            using (var reader = new BinaryReader(new MemoryStream(payload, false), Utf8))
            {
                int count = reader.ReadInt32();
                if (count <= 0 || count > MaxRows) throw new InvalidDataException();
                names = new string[count];
                for (int i = 0; i < count; i++) names[i] = ReadValue(reader, 128);
                count = reader.ReadInt32();
                if (count <= 0 || count > MaxRows) throw new InvalidDataException();
                specs = new PSObject[count];
                for (int i = 0; i < count; i++)
                {
                    var row = new PSObject();
                    row.Properties.Add(new PSNoteProperty("Alias", ReadValue(reader, 512)));
                    row.Properties.Add(new PSNoteProperty("Program", ReadValue(reader, 32767)));
                    row.Properties.Add(new PSNoteProperty("Package", ReadValue(reader, 256)));
                    row.Properties.Add(new PSNoteProperty("RemoteAddress", ReadValue(reader, 256)));
                    byte enforced = reader.ReadByte();
                    if (enforced > 1) throw new InvalidDataException();
                    row.Properties.Add(new PSNoteProperty("RequireEnforced", enforced == 1));
                    specs[i] = row;
                }
                if (reader.BaseStream.Position != reader.BaseStream.Length) throw new InvalidDataException();
            }
        }

        private static bool Request(byte op, byte[] payload, Func<bool> monitorStopRequested = null)
        {
            try
            {
                var scope = new Scope(false, op == Shutdown);
                bool control = op == Ping || op == Shutdown;
                using (var pipe = new NamedPipeClientStream(".", scope.Pipe + (control ? ".Control" : ""), PipeDirection.InOut,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
                {
                    pipe.Connect(control ? 25 : 0);
                    bool high;
                    using (SafeProcessHandle process = scope.Peer(pipe, true, false, out high))
                    {
                        var clock = Stopwatch.StartNew();
                        int budget = op == Ping || op == Shutdown ? 200 : RequestMs;
                        byte[] nonce = Guid.NewGuid().ToByteArray();
                        byte[] header = new byte[53];
                        header[0] = op;
                        Buffer.BlockCopy(Stamp.Value, 0, header, 1, 32);
                        Buffer.BlockCopy(nonce, 0, header, 33, 16);
                        Buffer.BlockCopy(BitConverter.GetBytes(payload == null ? 0 : payload.Length), 0, header, 49, 4);
                        Transfer(pipe, header, true, clock, budget);
                        if (payload != null) Transfer(pipe, payload, true, clock, budget);
                        byte[] reply = new byte[49];
                        Transfer(pipe, reply, false, clock, budget, monitorStopRequested);
                        bool verified = reply[0] == 1 && Matches(reply, 1, Stamp.Value) && Matches(reply, 33, nonce);
                        Transfer(pipe, new byte[] { 1 }, true, clock, budget);
                        if (op == Shutdown) return verified && WaitForSingleObject(process, 2500) == 0;
                        return verified && WaitForSingleObject(process, 0) == 258;
                    }
                }
            }
            catch (Exception) { return false; }
        }

        private static bool Matches(byte[] bytes, int start, byte[] expected)
        {
            for (int i = 0; i < expected.Length; i++) if (bytes[start + i] != expected[i]) return false;
            return true;
        }

        private static void Transfer(PipeStream pipe, byte[] data, bool write, Stopwatch clock, int budget,
            Func<bool> monitorStopRequested = null)
        {
            int offset = 0;
            while (offset < data.Length)
            {
                int remaining = budget - (int)clock.ElapsedMilliseconds;
                if (remaining <= 0) throw new TimeoutException();
                IAsyncResult operation = write ? pipe.BeginWrite(data, offset, data.Length - offset, null, null) :
                    pipe.BeginRead(data, offset, data.Length - offset, null, null);
                using (WaitHandle done = operation.AsyncWaitHandle)
                {
                    try
                    {
                        while (!done.WaitOne(monitorStopRequested == null ? remaining : Math.Min(200, remaining)))
                        {
                            remaining = budget - (int)clock.ElapsedMilliseconds;
                            if (remaining <= 0) throw new TimeoutException();
                            if (monitorStopRequested != null && monitorStopRequested()) throw new OperationCanceledException();
                        }
                    }
                    catch
                    {
                        // The pipe has one pending transfer. Join its completion before releasing the
                        // event that the Framework I/O completion callback still needs to signal.
                        if (!CancelIoEx(pipe.SafePipeHandle, IntPtr.Zero) && Marshal.GetLastWin32Error() != 1168)
                            pipe.Dispose();
                        done.WaitOne();
                        try { if (write) pipe.EndWrite(operation); else pipe.EndRead(operation); }
                        catch (IOException) { }
                        catch (ObjectDisposedException) { }
                        throw;
                    }
                    if (write) { pipe.EndWrite(operation); return; }
                    int read = pipe.EndRead(operation);
                    if (read <= 0) throw new EndOfStreamException();
                    offset += read;
                }
            }
        }

        private static bool Verify(Runspace session, byte op, byte[] payload)
        {
            using (var shell = PowerShell.Create())
            {
                shell.Runspace = session;
                shell.AddCommand("Assert-GuardProfiles");
                GuardEngine.Invoke(shell);
                if (op == Coverage)
                {
                    string[] names;
                    PSObject[] specs;
                    Unpack(payload, out names, out specs);
                    shell.Commands.Clear();
                    shell.AddCommand("Assert-GuardCoverage").AddParameter("Specifications", specs).AddParameter("RuleNames", names);
                    GuardEngine.Invoke(shell);
                }
                return true;
            }
        }

        public static int RunWorker()
        {
            try
            {
                var scope = new Scope(true);
                bool created;
                using (var lifetime = new Mutex(true, @"Local\" + scope.Pipe, out created))
                {
                    if (!created) return 0;
                    var acl = new PipeSecurity();
                    acl.SetAccessRuleProtection(true, false);
                    acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                        PipeAccessRights.FullControl, AccessControlType.Deny));
                    acl.AddAccessRule(new PipeAccessRule(scope.User, PipeAccessRights.ReadWrite |
                        PipeAccessRights.CreateNewInstance | PipeAccessRights.Synchronize, AccessControlType.Allow));
                    var initialized = new ManualResetEvent(false);
                    var controls = new Thread(delegate()
                    {
                        try { Serve(scope, acl, null, initialized); }
                        catch (Exception) { Environment.Exit(1); }
                    });
                    controls.IsBackground = true;
                    controls.Start();
                    using (Runspace session = RunspaceFactory.CreateRunspace(GuardEngine.CreateSessionState("CimCmdlets", "NetSecurity")))
                    {
                        session.Open();
                        using (var shell = PowerShell.Create())
                        {
                            shell.Runspace = session;
                            shell.AddScript(GuardEngine.ReadResource("NetworkCore.ps1"), false);
                            GuardEngine.Invoke(shell);
                        }
                        initialized.Set();
                        Serve(scope, acl, session, initialized);
                        return 0;
                    }
                }
            }
            catch (Exception) { return 1; }
        }

        private static void Serve(Scope scope, PipeSecurity acl, Runspace session, ManualResetEvent initialized)
        {
            bool control = session == null;
            using (var pipe = new NamedPipeServerStream(scope.Pipe + (control ? ".Control" : ""), PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, acl))
            {
                while (true)
                {
                    pipe.WaitForConnection();
                    try { if (Handle(scope, pipe, session, initialized)) Environment.Exit(0); }
                    catch (Exception) { /* A failed client never produces affirmative evidence. */ }
                    finally { pipe.Disconnect(); }
                }
            }
        }

        private static bool Handle(Scope scope, NamedPipeServerStream pipe, Runspace session, ManualResetEvent initialized)
        {
            bool high;
            using (SafeProcessHandle peer = scope.Peer(pipe, false, session == null, out high))
            {
                var clock = Stopwatch.StartNew();
                var header = new byte[53];
                Transfer(pipe, header, false, clock, TransferMs);
                byte op = header[0];
                int length = BitConverter.ToInt32(header, 49);
                if (!Matches(header, 1, Stamp.Value) || op < Ping || op > Shutdown || length < 0 || length > MaxBytes ||
                    (op == Coverage) != (length > 0) || (session == null) != (op == Shutdown || op == Ping) ||
                    (high && op != Shutdown))
                    throw new InvalidDataException();
                byte[] payload = new byte[length];
                Transfer(pipe, payload, false, clock, TransferMs);
                bool ok = WaitForSingleObject(peer, 0) == 258 && (op == Shutdown || initialized.WaitOne(0));
                if (ok && (op == Coverage || op == Profiles))
                {
                    try { ok = Verify(session, op, payload); }
                    catch (Exception) { ok = false; }
                }
                byte[] reply = new byte[49];
                reply[0] = (byte)(ok && WaitForSingleObject(peer, 0) == 258 ? 1 : 0);
                Buffer.BlockCopy(Stamp.Value, 0, reply, 1, 32);
                Buffer.BlockCopy(header, 33, reply, 33, 16);
                Transfer(pipe, reply, true, Stopwatch.StartNew(), TransferMs);
                // Disconnect discards unread Windows pipe data. Keep this instance until the client has the reply.
                byte[] received = new byte[1];
                Transfer(pipe, received, false, Stopwatch.StartNew(), TransferMs);
                return op == Shutdown && reply[0] == 1 && received[0] == 1;
            }
        }

        // Start with an explicit environment and no inherited handles, including the Studio stdio pipes.
        private static void SpawnWorker()
        {
            string exe = Installed("ClaudeGuardNativeConsole.exe");
            if (!ProtectedInstall(exe)) return;
            Dispatch(exe);
        }

        private static void Dispatch(string exe)
        {
            string system = Environment.SystemDirectory;
            string windows = Directory.GetParent(system).FullName;
            var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            env["SystemRoot"] = env["windir"] = windows;
            env["SystemDrive"] = Path.GetPathRoot(windows).TrimEnd('\\');
            env["PATH"] = system + ";" + windows + ";" + Path.Combine(system, "WindowsPowerShell", "v1.0");
            env["PSModulePath"] = Path.Combine(system, "WindowsPowerShell", "v1.0", "Modules");
            env["ProgramFiles"] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            env["ProgramData"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            env["USERPROFILE"] = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            env["APPDATA"] = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            env["LOCALAPPDATA"] = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            env["TEMP"] = env["TMP"] = env["TMPDIR"] = Path.GetTempPath();
            var block = new StringBuilder();
            foreach (var pair in env) block.Append(pair.Key).Append('=').Append(pair.Value).Append('\0');
            block.Append('\0');
            IntPtr environment = Marshal.StringToHGlobalUni(block.ToString());
            try
            {
                var startup = new StartupInfo();
                startup.size = Marshal.SizeOf(typeof(StartupInfo));
                ProcessInfo child;
                if (!CreateProcessW(exe, new StringBuilder("\"" + exe + "\" --prewarm-worker"), IntPtr.Zero, IntPtr.Zero,
                    false, 0x08000400, environment, Path.GetDirectoryName(exe), ref startup, out child)) return;
                CloseHandle(child.thread);
                CloseHandle(child.process);
            }
            finally { Marshal.FreeHGlobal(environment); }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StartupInfo
        {
            public int size;
            public IntPtr reserved, desktop, title;
            public int x, y, width, height, cols, rows, fill, flags;
            public short show, reservedSize;
            public IntPtr reservedData, input, output, error;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInfo { public IntPtr process, thread; public int processId, threadId; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern bool CreateProcessW(string app, StringBuilder command, IntPtr processSecurity,
            IntPtr threadSecurity, bool inheritHandles, uint flags, IntPtr environment, string directory,
            ref StartupInfo startup, out ProcessInfo child);
        [DllImport("kernel32.dll")] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
        [DllImport("kernel32.dll")] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CancelIoEx(SafePipeHandle pipe, IntPtr overlapped);
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeWaitHandle OpenMutexW(uint access, bool inherit, string name);
        [DllImport("kernel32.dll")] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(SafeProcessHandle handle, int milliseconds);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool QueryFullProcessImageName(
            SafeProcessHandle process, uint flags, StringBuilder path, ref int length);
        [DllImport("advapi32.dll")] private static extern bool OpenProcessToken(SafeProcessHandle process, int access, out IntPtr token);
        [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation")] private static extern bool GetTokenInteger(
            IntPtr token, int kind, out int value, int size, out int length);
        [DllImport("advapi32.dll")] private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int size, out int length);
    }
}
