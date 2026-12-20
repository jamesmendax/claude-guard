using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // The ordinary user's worker only reads current Windows firewall state. It never owns a session.
    public static class PreparedFirewallReader
    {
        private const byte Ping = 1, Profiles = 2, Coverage = 3, Shutdown = 4;
        private const byte CoverageFirst = 5, CoverageSecond = 6, RebuildCoverage = 7;
        private const int MaxBytes = 1024 * 1024, MaxRows = 16384;
        private const int RequestMs = 90000, TransferMs = 3000, SegmentRequestMs = 15000;
        private const int DataPipeInstances = 8, StandardReplyBytes = 49, SegmentReplyBytes = 57;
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
                "Claude Guard Native", GuardEngine.DisplayVersion, leaf);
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

        public static PendingCoverage BeginCoverage(string[] names, string[] aliases, string[] programs,
            string[] packages, string[] remotes, bool[] enforced, Func<bool> monitorStopRequested)
        {
            return BeginCoverage(names, aliases, programs, packages, remotes, enforced, monitorStopRequested, 0);
        }

        public static PendingCoverage BeginCoverage(string[] names, string[] aliases, string[] programs,
            string[] packages, string[] remotes, bool[] enforced, Func<bool> monitorStopRequested, int segment)
        {
            if (segment < 0 || segment > 2) return null;
            try
            {
                if (monitorStopRequested != null && monitorStopRequested()) return null;
                return new PendingCoverage(Pack(names, aliases, programs, packages, remotes, enforced), segment);
            }
            catch (Exception) { return null; }
        }

        public sealed class PendingCoverage
        {
            private const int LifetimeMs = SegmentRequestMs;
            private int completeWaitMs;
            private long liveDeadline = -1;
            public int Segment { get; private set; }
            public string Outcome { get; private set; }
            public int ElapsedMs { get { return (int)Math.Min(999999L, age.ElapsedMilliseconds); } }
            public int BudgetMs { get { return completeWaitMs; } }
            public void ReserveFallback(int budgetMs)
            {
                // The live budget starts here, not when Complete starts polling.
                // Time already spent in the queue counts against the original lifetime.
                long elapsed = age.ElapsedMilliseconds;
                long due = Math.Min(LifetimeMs, elapsed + Math.Max(0, budgetMs));
                liveDeadline = liveDeadline < 0 ? due : Math.Min(liveDeadline, due);
                completeWaitMs = (int)Math.Max(0L, liveDeadline - elapsed);
            }
            private bool Reject(string reason) { Outcome = reason; return false; }
            private const int StopPollMs = 100;

            private readonly byte[] snapshot;
            private readonly Stopwatch age;
            private readonly Task<bool> response;
            private int consumed;
            private int startupClaimed;

            internal bool ClaimStartup()
            {
                return Outcome == "Verified" && Interlocked.CompareExchange(ref startupClaimed, 1, 0) == 0;
            }
            private long responseStart;
            private volatile bool policyRejected;
            private long verifiedStart;

            public long VerifiedStart { get { return Interlocked.Read(ref verifiedStart); } }

            internal PendingCoverage(byte[] snapshot) : this(snapshot, 0) { }

            internal PendingCoverage(byte[] snapshot, int segment)
            {
                byte op;
                switch (segment)
                {
                    case 0: op = RebuildCoverage; break;
                    case 1: op = CoverageFirst; break;
                    case 2: op = CoverageSecond; break;
                    default: throw new ArgumentOutOfRangeException("segment");
                }
                this.snapshot = snapshot;
                Segment = segment;
                Outcome = "Pending";
                // Do not duplicate a slow in-flight segment with an immediate full scan.
                completeWaitMs = segment == 0 ? 6000 : 12000;
                age = Stopwatch.StartNew();
                response = Task.Factory.StartNew(() =>
                {
                    long remaining = LifetimeMs - age.ElapsedMilliseconds;
                    if (remaining <= 0) return false;
                    long workerStarted;
                    if (!Request(op, snapshot, out workerStarted, requestBudgetMs: (int)remaining,
                        onRejected: delegate { policyRejected = true; })) return false;
                    if (workerStarted <= 0) return false;
                    responseStart = workerStarted;
                    return true;
                }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);
            }

            public bool Complete(string[] names, string[] aliases, string[] programs, string[] packages,
                string[] remotes, bool[] enforced, Func<bool> monitorStopRequested)
            {
                if (Interlocked.Exchange(ref consumed, 1) != 0) return false;

                var wait = Stopwatch.StartNew();
                try
                {
                    if (monitorStopRequested != null && monitorStopRequested()) return Reject("Stopped");
                    byte[] independent = Pack(names, aliases, programs, packages, remotes, enforced);
                    if (independent.Length != snapshot.Length || !Matches(independent, 0, snapshot)) return Reject("Changed");
                    long due = liveDeadline < 0 ? LifetimeMs : liveDeadline;

                    while (!response.IsCompleted)
                    {
                        if (monitorStopRequested != null && monitorStopRequested()) return Reject("Stopped");
                        if (policyRejected) return Reject("Rejected");
                        long remaining = Math.Min(completeWaitMs - wait.ElapsedMilliseconds, due - age.ElapsedMilliseconds);
                        if (remaining <= 0) return Reject("Timeout");
                        response.Wait((int)Math.Min(StopPollMs, remaining));
                    }

                    if (monitorStopRequested != null && monitorStopRequested()) return Reject("Stopped");
                    if (policyRejected) return Reject("Rejected");
                    if (wait.ElapsedMilliseconds >= completeWaitMs || age.ElapsedMilliseconds >= due) return Reject("Timeout");
                    if (response.Status != TaskStatus.RanToCompletion || !response.Result) return Reject("Unavailable");
                    if (!Fresh(responseStart, LifetimeMs)) return Reject("Timeout");
                    Interlocked.Exchange(ref verifiedStart, responseStart);
                    Outcome = "Verified";
                    return true;
                }
                catch (Exception) { return Reject("Unavailable"); }
            }
        }

        // Bind the local worker to the exact same ordered rule and enforcement
        // requirements as the cross-process reader. A digest is never a verdict.
        public static string ScopeDigest(string[] names, string[] aliases, string[] programs, string[] packages,
            string[] remotes, bool[] enforced)
        {
            using (var hash = SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(Pack(names, aliases, programs, packages, remotes, enforced))).Replace("-", "");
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
                // A provider can reorder rows without changing the rule contract.
                // Keep duplicates and exact column values. Never sort columns separately.
                string[] ids = (string[])names.Clone();
                Array.Sort(ids, StringComparer.Ordinal);
                foreach (string name in ids) WriteValue(writer, name, 128);
                writer.Write(aliases.Length);
                int[] indices = new int[aliases.Length];
                for (int j = 0; j < indices.Length; j++) indices[j] = j;
                Array.Sort(indices, delegate(int a, int b)
                {
                    int order = String.CompareOrdinal(aliases[a], aliases[b]);
                    if (order == 0) order = String.CompareOrdinal(programs[a], programs[b]);
                    if (order == 0) order = String.CompareOrdinal(packages[a], packages[b]);
                    if (order == 0) order = String.CompareOrdinal(remotes[a], remotes[b]);
                    return order == 0 ? enforced[a].CompareTo(enforced[b]) : order;
                });
                foreach (int i in indices)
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
            long unusedStart;
            return Request(op, payload, out unusedStart, monitorStopRequested);
        }

        private static bool Request(byte op, byte[] payload, out long verifiedStart,
            Func<bool> monitorStopRequested = null, int requestBudgetMs = RequestMs, Action onRejected = null)
        {
            verifiedStart = 0;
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
                        int budget = op == Ping || op == Shutdown ? 200 : requestBudgetMs;
                        byte[] nonce = Guid.NewGuid().ToByteArray();
                        byte[] header = new byte[53];
                        header[0] = op;
                        Buffer.BlockCopy(Stamp.Value, 0, header, 1, 32);
                        Buffer.BlockCopy(nonce, 0, header, 33, 16);
                        Buffer.BlockCopy(BitConverter.GetBytes(payload == null ? 0 : payload.Length), 0, header, 49, 4);
                        Transfer(pipe, header, true, clock, budget);
                        if (payload != null) Transfer(pipe, payload, true, clock, budget);
                        bool timedCoverage = IsCoverageOperation(op);
                        byte[] reply = new byte[timedCoverage ? SegmentReplyBytes : StandardReplyBytes];
                        Transfer(pipe, reply, false, clock, budget, monitorStopRequested);
                        bool bound = Matches(reply, 1, Stamp.Value) && Matches(reply, 33, nonce);
                        bool verified = reply[0] == 1 && bound;
                        if (bound && timedCoverage && reply[0] == 2 && onRejected != null) onRejected();
                        Transfer(pipe, new byte[] { 1 }, true, clock, budget);
                        if (op == Shutdown) return verified && WaitForSingleObject(process, 2500) == 0;
                        if (!verified || WaitForSingleObject(process, 0) != 258) return false;
                        if (timedCoverage)
                        {
                            long started = BitConverter.ToInt64(reply, StandardReplyBytes);
                            if (started <= 0 || started > Stopwatch.GetTimestamp()) return false;
                            verifiedStart = started;
                        }
                        return true;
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

        private static bool Fresh(long started, int limitMs)
        {
            long now = Stopwatch.GetTimestamp();
            return started > 0 && started <= now &&
                (now - started) * 1000.0 / Stopwatch.Frequency < limitMs;
        }

        private static bool IsSegmentOperation(byte op)
        {
            return op == CoverageFirst || op == CoverageSecond;
        }

        private static bool IsCoverageOperation(byte op)
        {
            return op == Coverage || op == RebuildCoverage || IsSegmentOperation(op);
        }

        private static bool Verify(Runspace session, byte op, byte[] payload)
        {
            using (var shell = PowerShell.Create())
            {
                shell.Runspace = session;
                shell.AddCommand("Assert-GuardProfiles");
                GuardEngine.Invoke(shell);
                if (IsCoverageOperation(op))
                {
                    string[] names;
                    PSObject[] specs;
                    Unpack(payload, out names, out specs);
                    int segment = op == CoverageFirst ? 1 : op == CoverageSecond ? 2 : 0;
                    string contract;
                    using (var sha = SHA256.Create())
                        contract = BitConverter.ToString(sha.ComputeHash(payload)).Replace("-", "");
                    shell.Commands.Clear();
                    shell.AddCommand("Assert-GuardCoverage").AddParameter("Specifications", specs)
                        .AddParameter("RuleNames", names).AddParameter("Segment", segment).AddParameter("Contract", contract);
                    GuardEngine.Invoke(shell);
                }
                return true;
            }
        }

        // Pipe handling is concurrent, but all verification and its runspace stay on one worker thread.
        private sealed class CoverageQueue
        {
            private const int SegmentIdleMs = 150;
            private const int RecentSegmentMs = 2000;
            private readonly object gate = new object();
            private readonly LinkedList<Read> pending = new LinkedList<Read>();
            private Read running;
            private long segmentFinished;
            private byte[] recentSegmentDigest;

            private sealed class Read
            {
                internal byte Operation;
                internal readonly byte[] Payload;
                internal int Waiters;
                internal int LiveWaiters;
                internal long Started;
                internal bool Finished;
                internal bool Passed;
                internal bool Rejected;

                internal Read(byte operation, byte[] payload)
                {
                    Operation = operation;
                    Payload = payload;
                }

                internal bool MatchesRequest(byte op, byte[] payload)
                {
                    return (Operation == op || (IsFull(Operation) && IsFull(op))) && SamePayload(payload);
                }

                internal bool SamePayload(byte[] payload)
                {
                    return Payload.Length == payload.Length && Matches(Payload, 0, payload);
                }
            }

            private static long SinceMilliseconds(long timestamp)
            {
                return (long)((Stopwatch.GetTimestamp() - timestamp) * 1000.0 / Stopwatch.Frequency);
            }

            private static bool IsFull(byte op)
            {
                return op == Coverage || op == RebuildCoverage;
            }

            private static bool IsLive(byte op)
            {
                return op == RebuildCoverage || IsSegmentOperation(op);
            }

            private void Enqueue(Read item)
            {
                // Both live segments and live rebuilds take their place at the
                // end of the same FIFO. Only background jobs can be overtaken.
                LinkedListNode<Read> next = pending.First;
                if (item.LiveWaiters > 0)
                    while (next != null && next.Value.LiveWaiters > 0) next = next.Next;
                if (item.LiveWaiters > 0 && next != null) pending.AddBefore(next, item);
                else pending.AddLast(item);
                Monitor.PulseAll(gate);
            }

            private Read Join(byte operation, byte[] payload)
            {
                return JoinRequest(operation, payload, IsLive(operation));
            }

            private Read JoinRequest(byte operation, byte[] payload, bool live)
            {
                if (running != null && running.MatchesRequest(operation, payload))
                {
                    if (live) running.LiveWaiters++;
                    running.Waiters++;
                    return running;
                }

                for (var node = pending.First; node != null; node = node.Next)
                {
                    var item = node.Value;
                    if (!item.MatchesRequest(operation, payload)) continue;
                    // A split status check only gains priority when a live owner joins.
                    if (live && ++item.LiveWaiters == 1)
                    {
                        pending.Remove(node);
                        if (operation == RebuildCoverage) item.Operation = RebuildCoverage;
                        Enqueue(item);
                    }
                    item.Waiters++;
                    return item;
                }

                var added = new Read(operation, payload);
                added.Waiters = 1;
                added.LiveWaiters = live ? 1 : 0;
                Enqueue(added);
                return added;
            }

            private long DispatchDelay(Read next)
            {
                if (next.LiveWaiters > 0 || segmentFinished == 0) return 0;
                return Math.Max(0L, SegmentIdleMs - SinceMilliseconds(segmentFinished));
            }

            internal bool Check(byte op, byte[] payload, out long started, out bool rejected)
            {
                started = 0;
                rejected = false;
                int budget = IsLive(op) ? SegmentRequestMs : RequestMs;
                var deadline = Stopwatch.StartNew();
                lock (gate)
                {
                    Read first, second = null;
                    if (op == Coverage && ShouldSplitFullRead(payload))
                    {
                        // Each half must be queued, running or new. Never reuse a completed verdict.
                        first = JoinRequest(CoverageFirst, payload, false);
                        second = JoinRequest(CoverageSecond, payload, false);
                    }
                    else first = Join(op, payload);

                    try
                    {
                        while (!first.Finished || (second != null && !second.Finished))
                        {
                            if (first.Rejected || (second != null && second.Rejected)) { rejected = true; return false; }
                            long remaining = budget - deadline.ElapsedMilliseconds;
                            // A live owner may join a slower status job. Do not spend
                            // a fresh waiting budget on a result already too old to use.
                            // The request owner retains its own deadline. An observed
                            // rejection above still wins over an expired timestamp.
                            if (first.Started > 0)
                                remaining = Math.Min(remaining, (second == null ? budget : SegmentRequestMs)
                                    - SinceMilliseconds(first.Started));
                            if (second != null && second.Started > 0)
                                remaining = Math.Min(remaining, SegmentRequestMs - SinceMilliseconds(second.Started));
                            if (remaining <= 0) return false;
                            Monitor.Wait(gate, (int)remaining);
                        }

                        rejected = first.Rejected || (second != null && second.Rejected);
                        if (rejected || deadline.ElapsedMilliseconds >= budget || !first.Passed ||
                            (second != null && !second.Passed)) return false;
                        // A join cannot restart a proof clock. A stale rejection still applies.
                        int maxAge = second != null ? SegmentRequestMs : budget;
                        if (!Fresh(first.Started, maxAge) || (second != null && !Fresh(second.Started, maxAge)))
                            return false;
                        started = second == null ? first.Started : Math.Min(first.Started, second.Started);
                        return true;
                    }
                    finally
                    {
                        if (IsLive(op) && --first.LiveWaiters == 0 && first.Waiters > 1 &&
                            first != running && !first.Finished)
                        {
                            // An abandoned live waiter cannot lend priority to a status job.
                            pending.Remove(first);
                            if (first.Operation == RebuildCoverage) first.Operation = Coverage;
                            Enqueue(first);
                        }
                        Release(first);
                        if (second != null) Release(second);
                    }
                }
            }

            private bool ShouldSplitFullRead(byte[] payload)
            {
                // Prefer a single identical full check, even when a matching
                // segment is also present. A live rebuild never takes this path.
                if (running != null && running.MatchesRequest(Coverage, payload)) return false;
                bool matchingSegment = running != null && IsSegmentOperation(running.Operation) &&
                    running.SamePayload(payload);
                foreach (var item in pending)
                {
                    if (item.MatchesRequest(Coverage, payload)) return false;
                    if (IsSegmentOperation(item.Operation) && item.SamePayload(payload)) matchingSegment = true;
                }
                if (matchingSegment) return true;

                // This digest is only a scheduling hint. It contains no completed verdict.
                if (recentSegmentDigest == null || SinceMilliseconds(segmentFinished) >= RecentSegmentMs)
                    return false;
                using (var sha = SHA256.Create())
                    return Matches(recentSegmentDigest, 0, sha.ComputeHash(payload));
            }

            private void Release(Read item)
            {
                if (--item.Waiters == 0 && item != running && !item.Finished)
                    pending.Remove(item);
            }

            private Read Dispatch()
            {
                running = pending.First.Value;
                pending.RemoveFirst();
                running.Started = Stopwatch.GetTimestamp();
                Monitor.PulseAll(gate);
                return running;
            }

            internal void Run(Runspace session)
            {
                while (true)
                {
                    Read item;
                    lock (gate)
                    {
                        while (true)
                        {
                            if (pending.Count == 0)
                            {
                                Monitor.Wait(gate);
                                continue;
                            }

                            long idle = DispatchDelay(pending.First.Value);
                            if (idle <= 0) break;
                            Monitor.Wait(gate, (int)idle);
                        }
                        item = Dispatch();
                    }

                    bool passed = false, rejected = false;
                    byte[] digest = null;
                    try
                    {
                        passed = Verify(session, item.Operation, item.Payload);
                        if (passed && IsSegmentOperation(item.Operation))
                            using (var sha = SHA256.Create()) digest = sha.ComputeHash(item.Payload);
                    }
                    catch (RuntimeException ex)
                    {
                        // Explicit policy failures are distinct from provider or transport failure.
                        rejected = IsPolicyRejection(ex);
                        passed = false;
                    }
                    catch (Exception) { passed = false; }
                    finally
                    {
                        lock (gate)
                        {
                            if (IsSegmentOperation(item.Operation))
                            {
                                recentSegmentDigest = digest;
                                segmentFinished = Stopwatch.GetTimestamp();
                            }
                            item.Passed = passed;
                            item.Rejected = rejected;
                            item.Finished = true;
                            running = null;
                            Monitor.PulseAll(gate);
                        }
                    }
                }
            }
        }

        private static bool IsPolicyRejection(RuntimeException failure)
        {
            return failure.InnerException is InvalidDataException ||
                (failure.ErrorRecord != null && failure.ErrorRecord.Exception is InvalidDataException);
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
                        var queue = new CoverageQueue();
                        for (int i = 0; i < DataPipeInstances; ++i)
                        {
                            var data = new Thread(delegate()
                            {
                                try { Serve(scope, acl, queue, initialized); }
                                catch (Exception) { Environment.Exit(1); }
                            });
                            data.IsBackground = true;
                            data.Start();
                        }
                        initialized.Set();
                        queue.Run(session);
                        return 0;
                    }
                }
            }
            catch (Exception) { return 1; }
        }

        private static void Serve(Scope scope, PipeSecurity acl, CoverageQueue queue, ManualResetEvent initialized)
        {
            bool control = queue == null;
            using (var pipe = new NamedPipeServerStream(scope.Pipe + (control ? ".Control" : ""), PipeDirection.InOut,
                control ? 1 : DataPipeInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, acl))
            {
                while (true)
                {
                    pipe.WaitForConnection();
                    try { if (Handle(scope, pipe, queue, initialized)) Environment.Exit(0); }
                    catch (Exception) { /* A failed client never produces affirmative evidence. */ }
                    finally { pipe.Disconnect(); }
                }
            }
        }

        private static bool Handle(Scope scope, NamedPipeServerStream pipe, CoverageQueue queue, ManualResetEvent initialized)
        {
            bool high;
            using (SafeProcessHandle peer = scope.Peer(pipe, false, queue == null, out high))
            {
                var clock = Stopwatch.StartNew();
                var header = new byte[53];
                Transfer(pipe, header, false, clock, TransferMs);
                byte op = header[0];
                int length = BitConverter.ToInt32(header, 49);
                bool coverage = IsCoverageOperation(op);
                bool control = op == Shutdown || op == Ping;
                if (!Matches(header, 1, Stamp.Value) || !(coverage || control || op == Profiles) || length < 0 || length > MaxBytes ||
                    coverage != (length > 0) || (queue == null) != control ||
                    (high && op != Shutdown))
                    throw new InvalidDataException();
                byte[] payload = new byte[length];
                Transfer(pipe, payload, false, clock, TransferMs);
                bool ok = WaitForSingleObject(peer, 0) == 258 && (op == Shutdown || initialized.WaitOne(0));
                long started = 0;
                bool rejected = false;
                if (ok && (coverage || op == Profiles))
                    ok = queue.Check(op, payload, out started, out rejected);

                bool timedCoverage = IsCoverageOperation(op);
                byte[] reply = new byte[timedCoverage ? SegmentReplyBytes : StandardReplyBytes];
                reply[0] = (byte)(ok && WaitForSingleObject(peer, 0) == 258 ? 1 : rejected ? 2 : 0);
                Buffer.BlockCopy(Stamp.Value, 0, reply, 1, 32);
                Buffer.BlockCopy(header, 33, reply, 33, 16);
                if (timedCoverage && reply[0] == 1)
                    Buffer.BlockCopy(BitConverter.GetBytes(started), 0, reply, StandardReplyBytes, sizeof(long));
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
            env["PSModuleAnalysisCachePath"] = "NUL";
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
