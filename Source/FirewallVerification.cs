using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    public static class FirewallVerification
    {
        private const string Protocol = "ClaudeGuardFirewallRead-v6";
        private const string RequestName = "Request";
        private const int AccessDenied = 5;
        private const int FileNotFound = 2;
        private const int PathNotFound = 3;
        private const int InvalidParameter = 87;
        private const int MoreData = 234;
        private const int ConsentCancelled = 1223;
        private const int VerifyTimeout = 45000;
        private const int MessageTimeout = 3500;
        private const int QueueTimeout = VerifyTimeout + 4 * MessageTimeout;
        private const int PublishTimeout = 12000;
        private const int IdleTimeout = 90000;
        private const int ApprovalTimeout = 90000;
        private const int PollInterval = 125;
        private const int HexNonceLength = 32;
        private const int RequestLength = 2 * HexNonceLength + 1;
        private const int DigestLength = 64;
        private const int ScopeHashBytes = 32;
        private const int ScopeRowBytes = ScopeHashBytes + 1;
        private const int ScopeRowBase64Length = ScopeRowBytes / 3 * 4;
        // Even the shortest valid rule name needs 61 bytes in the existing
        // 1 MiB JSON policy, including string quotes and its separator.
        private const int MaxScopes = 1024 * 1024 / 61;
        private const int OpenRegistryLink = 8;
        private const int QueryRegistryValue = 1;
        private const int SetRegistryValue = 2;
        private const string InvalidPolicy = "rejected";
        internal const string NewProgramNeedsCoverage = "new-program-needs-coverage";
        private static readonly IntPtr HkeyUsers = new IntPtr(unchecked((int)0x80000003));
        private static readonly SecurityIdentifier Administrators =
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier LocalSystem =
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        private static readonly Lazy<string> BuildIdentity = new Lazy<string>(GetBuildIdentity);
        private static int lastReaderPid;

        // Diagnostic only. Set after a fresh matching proof from the protected mailbox.
        public static int LastApprovedReaderProcessId
        {
            get { return Interlocked.CompareExchange(ref lastReaderPid, 0, 0); }
        }

        public static bool TryCheck(string expectedProof)
        {
            Interlocked.Exchange(ref lastReaderPid, 0);
            int pid = RequestApproved(expectedProof, null);
            if (pid == 0) return false;
            Interlocked.Exchange(ref lastReaderPid, pid);
            return true;
        }

        // A previous ordinary read already required Windows approval. Submit a
        // fresh nonce now, while the caller independently rebuilds its inventory.
        // RequestApproved never opens a consent dialog or creates a reader.
        public static PendingCheck BeginCheck(string expectedProof)
        {
            return new PendingCheck(expectedProof, Stopwatch.GetTimestamp,
                item => RequestApproved(expectedProof, item));
        }

        public sealed class PendingCheck
        {
            private readonly string expected;
            private readonly long started;
            private readonly Func<long> clock;
            private readonly Task<int> response;
            private int consumed;
            private long verifiedStart;
            internal Lease Reader;
            internal Mailbox Transport;
            public long VerifiedStart { get { return Interlocked.Read(ref verifiedStart); } }

            internal PendingCheck(string proof, Func<long> now, Func<PendingCheck, int> request)
            {
                expected = proof;
                clock = now;
                started = clock();
                response = Task.Run(() => request(this));
            }

            internal int Remaining()
            {
                long elapsed = clock() - started;
                // A single live reader has up to 20 seconds. The owner verifies
                // freshness independently at admission and throughout the session.
                const int requestMs = 20000;
                if (started <= 0 || elapsed < 0 || elapsed >= Stopwatch.Frequency * requestMs / 1000)
                    throw new TimeoutException("The approved firewall verification is stale.");
                return requestMs - (int)(elapsed * 1000 / Stopwatch.Frequency);
            }

            public int CompleteApproved(string currentProof, Func<bool> stopRequested)
            {
                if (Interlocked.Exchange(ref consumed, 1) != 0)
                    throw new InvalidOperationException("The approved firewall reply was already consumed.");
                if (!String.Equals(expected, currentProof, StringComparison.Ordinal))
                    throw new InvalidOperationException("The firewall requirements changed while verification was in progress.");
                for (;;)
                {
                    if (stopRequested != null && stopRequested())
                        throw new OperationCanceledException("The guarded session was cancelled.");
                    int remaining = Remaining();
                    if (response.IsCompleted) break;
                    try { response.Wait(Math.Min(75, remaining)); }
                    catch (AggregateException) { } // Unwrap the original failure below.
                }
                int pid = response.GetAwaiter().GetResult();
                if (pid == 0) return 0;
                if (Reader == null || Reader.Pid != pid || !Reader.SameReader(ReadLiveLease(Transport)))
                    throw new InvalidOperationException("The approved firewall reader changed before its result was used.");
                Remaining();
                Interlocked.Exchange(ref verifiedStart, started);
                return pid;
            }
        }

        private static int RequestApproved(string expectedProof, PendingCheck pending)
        {
            Scope scope = GetScope();
            if (scope.Elevated)
                throw new InvalidOperationException("Use the ordinary signed-in session to request a firewall proof.");
            Mailbox mailbox = OpenMailbox(scope);

            using (var gate = new Mutex(false, scope.ClientMutex))
            {
                bool joined;
                if (!TakeGate(gate, pending == null ? QueueTimeout : pending.Remaining(), out joined))
                    throw new TimeoutException("Another firewall verification request is still pending.");
                try
                {
                    if (pending != null)
                    {
                        pending.Reader = ReadLiveLease(mailbox);
                        if (pending.Reader == null) return 0;
                        pending.Transport = mailbox;
                    }
                    return CheckThrough(scope.Key, mailbox, expectedProof,
                        pending == null ? VerifyTimeout + MessageTimeout : pending.Remaining());
                }
                finally { gate.ReleaseMutex(); }
            }
        }

        public static void EnsureApprovedReader()
        {
            Scope scope = GetScope();
            if (scope.Elevated)
                throw new InvalidOperationException("Request firewall read consent from the ordinary signed-in Windows session.");

            // A pending ShellExecute retains the gate even when its caller stops
            // waiting. A concurrent caller may join the result without prompting again.
            Task worker = Task.Factory.StartNew(() => EnsureReaderInWorker(scope), CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                if (!worker.Wait(ApprovalTimeout))
                    throw new TimeoutException("Windows firewall read consent did not complete in time.");
            }
            catch (AggregateException failure)
            {
                var cancelled = failure.InnerException as Win32Exception;
                if (cancelled != null && cancelled.NativeErrorCode == ConsentCancelled)
                    throw cancelled;
                throw new InvalidOperationException("Windows firewall read consent was not established.", failure.InnerException);
            }
        }

        public static int RunApprovedReader(string sid, Func<string> verify)
        {
            try
            {
                Scope scope = GetScope();
                if (!scope.Elevated || verify == null || !String.Equals(sid, scope.Sid.Value, StringComparison.Ordinal))
                    return 1;

                var security = new MutexSecurity();
                security.SetOwner(Administrators);
                security.SetAccessRuleProtection(true, false);
                security.AddAccessRule(new MutexAccessRule(Administrators, MutexRights.FullControl, AccessControlType.Allow));
                security.AddAccessRule(new MutexAccessRule(LocalSystem, MutexRights.FullControl, AccessControlType.Allow));
                bool created;
                using (var soleWorker = new Mutex(true, scope.WorkerMutex, out created, security))
                {
                    // Never trust or wait on an existing named object. An approved
                    // worker already owns it, or the scope cannot safely be acquired.
                    if (!created)
                        return 1;
                    try
                    {
                        using (Process current = Process.GetCurrentProcess())
                            return ServeReader(scope.Key, OpenMailbox(scope),
                                new Lease(NewNonce(), current.Id, ProcessBirth(current.Handle), 0), verify);
                    }
                    finally { soleWorker.ReleaseMutex(); }
                }
            }
            catch (Exception)
            {
                return 1;
            }
        }

        private static void EnsureReaderInWorker(Scope scope)
        {
            Mailbox mailbox = OpenMailbox(scope);
            if (ReadLiveLease(mailbox) != null)
                return;

            using (var gate = new Mutex(false, scope.ClientMutex))
            {
                bool joined;
                if (!TakeGate(gate, ApprovalTimeout, out joined))
                    throw new TimeoutException("Another firewall read consent request is still pending.");
                try
                {
                    if (ReadLiveLease(mailbox) != null)
                        return;
                    if (joined)
                        throw new InvalidOperationException("The concurrent firewall read consent request did not start a reader.");

                    string executable;
                    using (Process current = Process.GetCurrentProcess())
                        executable = current.MainModule.FileName;
                    var start = new ProcessStartInfo(executable, "--verify-firewall-admin " + scope.Sid.Value)
                    {
                        UseShellExecute = true,
                        Verb = "runas",
                        WorkingDirectory = Environment.SystemDirectory
                    };
                    using (Process worker = Process.Start(start))
                    {
                        if (worker == null)
                            throw new InvalidOperationException("Windows did not start the approved firewall reader.");
                        var publication = Stopwatch.StartNew();
                        do
                        {
                            Lease lease = ReadLiveLease(mailbox);
                            if (lease != null && lease.Pid == worker.Id)
                                return;
                            // Accessing an elevated child's process information can be
                            // restricted. Its exact protected lease is the readiness gate.
                            Thread.Sleep(PollInterval);
                        } while (publication.ElapsedMilliseconds < PublishTimeout);
                    }
                    throw new InvalidOperationException("The approved firewall reader did not publish its protected local endpoint.");
                }
                finally { gate.ReleaseMutex(); }
            }
        }

        private static bool TakeGate(Mutex gate, int timeout, out bool joined)
        {
            joined = false;
            try
            {
                if (gate.WaitOne(0))
                    return true;
                joined = true;
                return gate.WaitOne(timeout);
            }
            catch (AbandonedMutexException)
            {
                joined = true;
                return true;
            }
        }

        internal static int CheckThrough(string scopeKey, Mailbox mailbox, string expectedProof, int deadlineMilliseconds)
        {
            ProofBody expected;
            if (!ProofBody.TryParse(expectedProof, out expected))
                throw new ArgumentException("The requested firewall verification scopes are invalid.");
            Lease lease = ReadLiveLease(mailbox);
            if (lease == null)
                return 0;

            string request = lease.Instance + "/" + NewNonce();
            string commitment = Commit(scopeKey, request);
            var deadline = Stopwatch.StartNew();
            mailbox.WriteRequest(request);
            do
            {
                Lease current = ReadLiveLease(mailbox);
                if (!lease.SameReader(current))
                    throw new InvalidOperationException("The approved firewall reader changed before returning fresh evidence.");

                string proof = mailbox.Read(ConsentProofKind.Proof);
                if (proof != null)
                {
                    if (proof.Length > ConsentProofFiles.MaxProofBytes)
                        throw new InvalidDataException("The protected firewall proof is invalid.");
                    string[] parts = proof.Split(new[] { '/' }, 4);
                    int pid;
                    if (parts.Length != 4 || !IsLowerHex(parts[0], HexNonceLength) ||
                        !ReadPid(parts[1], out pid) || !IsLowerHex(parts[2], DigestLength))
                        throw new InvalidDataException("The protected firewall proof is invalid.");
                    if (parts[0] == lease.Instance && pid == lease.Pid && parts[2] == commitment)
                    {
                        if (parts[3] == NewProgramNeedsCoverage)
                        {
                            var missing = new InvalidOperationException("The approved firewall reader found a new Claude program without required rules.");
                            missing.Data["NewProgramCoverageMissing"] = true;
                            throw missing;
                        }
                        if (parts[3] == InvalidPolicy)
                            throw new InvalidOperationException("The approved firewall reader could not verify the current Windows firewall.");
                        ProofBody actual;
                        if (!ProofBody.TryParse(parts[3], out actual))
                            throw new InvalidDataException("The protected firewall proof is invalid.");
                        if (actual.Topology != expected.Topology)
                            throw new InvalidOperationException("The firewall policy changed or the approved reader did not verify the requested topology.");
                        if (!actual.Covers(expected))
                            throw new InvalidOperationException("The approved reader did not verify every requested firewall scope.");
                        if (deadline.ElapsedMilliseconds >= deadlineMilliseconds ||
                            !lease.SameReader(ReadLiveLease(mailbox)))
                            throw new InvalidOperationException("The approved firewall reader's proof expired before it could be used.");
                        return pid;
                    }
                }
                Thread.Sleep(PollInterval);
            } while (deadline.ElapsedMilliseconds < deadlineMilliseconds);

            throw new TimeoutException("The approved firewall reader did not return fresh evidence in time.");
        }

        private static int ServeReader(string scopeKey, Mailbox mailbox, Lease reader, Func<string> verify)
        {
            string lastRequest = null;
            ulong idleUntil = mailbox.Now() + IdleTimeout;
            PublishLease(mailbox, reader, idleUntil);
            try
            {
                while (mailbox.Now() < idleUntil)
                {
                    string request = mailbox.ReadRequest();
                    if (!IsCurrentRequest(request, reader.Instance) || request == lastRequest)
                    {
                        Thread.Sleep(PollInterval);
                        continue;
                    }

                    lastRequest = request;
                    PublishLease(mailbox, reader, mailbox.Now() + VerifyTimeout + IdleTimeout);
                    if (!VerifyRequest(scopeKey, mailbox, reader, request, verify, VerifyTimeout))
                    {
                        // Let the ordinary client consume the explicit rejection, then
                        // retire the reader rather than running overlapping proofs.
                        Thread.Sleep(MessageTimeout);
                        return 1;
                    }
                    idleUntil = mailbox.Now() + IdleTimeout;
                    PublishLease(mailbox, reader, idleUntil);
                }
                return 0;
            }
            finally
            {
                Lease published = ReadLease(mailbox);
                if (reader.SameReader(published))
                {
                    try { mailbox.Remove(ConsentProofKind.Proof); }
                    finally { mailbox.Remove(ConsentProofKind.Lease); }
                }
            }
        }

        internal static bool IsCurrentRequest(string request, string instance)
        {
            return request != null && request.Length == RequestLength && request[HexNonceLength] == '/' &&
                request.StartsWith(instance, StringComparison.Ordinal) &&
                IsLowerHex(request.Substring(HexNonceLength + 1), HexNonceLength);
        }

        internal static bool VerifyRequest(string scopeKey, Mailbox mailbox, Lease reader, string request,
            Func<string> verify, int verifyMilliseconds)
        {
            var check = Task.Factory.StartNew(verify, CancellationToken.None, TaskCreationOptions.None, TaskScheduler.Default);
            bool finished = true;
            string proof = InvalidPolicy;
            try
            {
                finished = check.Wait(verifyMilliseconds);
                ProofBody actual;
                if (finished && (check.Result == NewProgramNeedsCoverage || ProofBody.TryParse(check.Result, out actual)))
                    proof = check.Result;
            }
            catch (AggregateException) { }

            mailbox.Write(ConsentProofKind.Proof, reader.Instance + "/" +
                reader.Pid.ToString(CultureInfo.InvariantCulture) + "/" + Commit(scopeKey, request) + "/" + proof);
            return finished;
        }

        private static Lease ReadLiveLease(Mailbox mailbox)
        {
            Lease lease = ReadLease(mailbox);
            ulong now = mailbox.Now();
            return lease != null && now < lease.Expires && lease.Expires - now <= VerifyTimeout + IdleTimeout &&
                mailbox.CanStillBeRunning(lease) ? lease : null;
        }

        private static Lease ReadLease(Mailbox mailbox)
        {
            string value = mailbox.Read(ConsentProofKind.Lease);
            if (value == null)
                return null;
            string[] parts = value.Split('/');
            int pid;
            long born;
            ulong expires;
            if (parts.Length != 4 || !IsLowerHex(parts[0], HexNonceLength) || !ReadPid(parts[1], out pid) ||
                !Int64.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out born) || born <= 0 ||
                !UInt64.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out expires) || expires == 0)
                throw new InvalidDataException("The protected firewall reader lease is invalid.");
            return new Lease(parts[0], pid, born, expires);
        }

        private static bool ReadPid(string value, out int pid)
        {
            return Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out pid) &&
                pid > 0 && value == pid.ToString(CultureInfo.InvariantCulture);
        }

        private static void PublishLease(Mailbox mailbox, Lease reader, ulong deadline)
        {
            mailbox.Write(ConsentProofKind.Lease, reader.Instance + "/" + reader.Pid.ToString(CultureInfo.InvariantCulture) +
                "/" + reader.Born.ToString(CultureInfo.InvariantCulture) + "/" + deadline.ToString(CultureInfo.InvariantCulture));
        }

        private static Mailbox OpenMailbox(Scope scope)
        {
            return new Mailbox
            {
                ReadRequest = () => ReadRegistryRequest(scope),
                WriteRequest = request => WriteRegistryRequest(scope, request),
                Read = kind => ConsentProofFiles.Read(scope.Key, kind),
                Write = (kind, value) => ConsentProofFiles.Write(scope.Key, kind, value),
                Remove = kind => ConsentProofFiles.Remove(scope.Key, kind),
                Now = GetTickCount64,
                CanStillBeRunning = lease => CanStillBeRunning(scope.Session, lease)
            };
        }

        private static string ReadRegistryRequest(Scope scope)
        {
            SafeRegistryHandle key;
            // A single leaf below the real user hive leaves no user-created
            // intermediate path to traverse. Open the leaf itself if it is a link.
            int error = RegOpenKeyEx(HkeyUsers, scope.Sid.Value + "\\" + scope.RegistryLeaf,
                OpenRegistryLink, QueryRegistryValue, out key);
            if (error == FileNotFound || error == PathNotFound)
                return null;
            if (error != 0)
                throw new Win32Exception(error);
            using (key)
            {
                var bytes = new byte[2 * (RequestLength + 1)];
                int size = bytes.Length;
                int type;
                error = RegQueryValueEx(key, RequestName, IntPtr.Zero, out type, bytes, ref size);
                if (error == FileNotFound || error == MoreData)
                    return null;
                if (error != 0)
                    throw new Win32Exception(error);
                if (type != (int)RegistryValueKind.String || size != bytes.Length ||
                    bytes[size - 1] != 0 || bytes[size - 2] != 0)
                    return null;
                return Encoding.Unicode.GetString(bytes, 0, size - 2);
            }
        }

        private static void WriteRegistryRequest(Scope scope, string request)
        {
            if (scope.Elevated)
                throw new InvalidOperationException("The approved reader cannot write to the user's registry.");

            SafeRegistryHandle key;
            string path = scope.Sid.Value + "\\" + scope.RegistryLeaf;
            int error = RegOpenKeyEx(HkeyUsers, path, OpenRegistryLink, SetRegistryValue, out key);
            if (error == FileNotFound || error == PathNotFound)
            {
                // Create the empty key if this build has never checked. Reopen
                // the exact key for the data write, without following a link.
                using (RegistryKey created = Registry.CurrentUser.CreateSubKey(scope.RegistryLeaf,
                    RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryOptions.Volatile)) { }
                error = RegOpenKeyEx(HkeyUsers, path, OpenRegistryLink, SetRegistryValue, out key);
            }
            if (error != 0)
                throw new Win32Exception(error);
            using (key)
            {
                byte[] data = Encoding.Unicode.GetBytes(request + "\0");
                error = RegSetValueEx(key, RequestName, 0, (int)RegistryValueKind.String, data, data.Length);
                if (error != 0)
                    throw new Win32Exception(error);
            }
        }

        private static bool CanStillBeRunning(int session, Lease lease)
        {
            int currentSession;
            if (!ProcessIdToSessionId(lease.Pid, out currentSession))
                return Marshal.GetLastWin32Error() == AccessDenied;
            if (currentSession != session)
                return false;

            using (SafeWaitHandle process = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, lease.Pid))
            {
                if (process.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == InvalidParameter)
                        return false;
                    if (error == AccessDenied)
                        return true; // The fixed protected lease and fresh commitment are still required.
                    throw new Win32Exception(error);
                }
                int exitCode;
                if (!GetExitCodeProcess(process, out exitCode))
                    throw new Win32Exception();
                return exitCode == 259 /* STILL_ACTIVE */ && ProcessBirth(process.DangerousGetHandle()) == lease.Born;
            }
        }

        private static long ProcessBirth(IntPtr process)
        {
            long created, exited, kernel, user;
            if (!GetProcessTimes(process, out created, out exited, out kernel, out user))
                throw new Win32Exception();
            return created;
        }

        private static Scope GetScope()
        {
            using (WindowsIdentity current = WindowsIdentity.GetCurrent())
            using (Process process = Process.GetCurrentProcess())
            {
                SecurityIdentifier sid = current.User;
                if (process.SessionId <= 0 || sid == null || LocalSystem.Equals(sid) || Administrators.Equals(sid))
                    throw new InvalidOperationException("Firewall read consent requires an interactive Windows user.");
                int tokenSession = ReadTokenInteger(current.Token, 12);
                if (tokenSession != process.SessionId)
                    throw new InvalidOperationException("Firewall read consent requires the process's Windows session.");
                return new Scope(sid, tokenSession, ReadTokenInteger(current.Token, 20) == 1);
            }
        }

        private static string GetBuildIdentity()
        {
            Assembly assembly = Assembly.GetExecutingAssembly();
            using (var stamp = assembly.GetManifestResourceStream("GuardConsentBuild"))
            using (var shared = assembly.GetManifestResourceStream("NetworkCore.ps1"))
            using (var native = assembly.GetManifestResourceStream("NativeGuard.ps1"))
            using (var hash = SHA256.Create())
            {
                if (stamp == null || stamp.Length != 32 || shared == null || native == null)
                    throw new InvalidOperationException("The firewall reader build identity is missing.");
                return ToHex(hash.ComputeHash(stamp)) + ToHex(hash.ComputeHash(shared)) + ToHex(hash.ComputeHash(native));
            }
        }

        private static string Commit(string scopeKey, string request)
        {
            using (var hash = SHA256.Create())
                return ToHex(hash.ComputeHash(Encoding.ASCII.GetBytes(Protocol + "/" + scopeKey + "/" + request)));
        }

        private static string NewNonce()
        {
            var bytes = new byte[HexNonceLength / 2];
            using (var random = new RNGCryptoServiceProvider())
                random.GetBytes(bytes);
            return ToHex(bytes);
        }

        private static string ToHex(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        }

        private static bool IsLowerHex(string text, int length)
        {
            if (text == null || text.Length != length)
                return false;
            foreach (char value in text)
                if ((value < '0' || value > '9') && (value < 'a' || value > 'f'))
                    return false;
            return true;
        }

        private sealed class ProofBody
        {
            public readonly string Topology;
            private readonly byte[] rows;

            private ProofBody(string topology, byte[] rows)
            {
                Topology = topology;
                this.rows = rows;
            }

            public static bool TryParse(string body, out ProofBody proof)
            {
                proof = null;
                if (body == null || body.Length < DigestLength + 1 + ScopeRowBase64Length ||
                    body.Length > DigestLength + 1 + MaxScopes * ScopeRowBase64Length || body[DigestLength] != '.')
                    return false;
                string topology = body.Substring(0, DigestLength);
                int encodedLength = body.Length - DigestLength - 1;
                if (!IsLowerHex(topology, DigestLength) || encodedLength % ScopeRowBase64Length != 0)
                    return false;

                byte[] decoded;
                try { decoded = Convert.FromBase64String(body.Substring(DigestLength + 1)); }
                catch (FormatException) { return false; }
                // Each 33-byte row uses exactly 44 standard Base64 characters.
                // This equality also rejects whitespace and padding.
                if (decoded.Length != encodedLength / ScopeRowBase64Length * ScopeRowBytes)
                    return false;

                for (int index = 0; index < decoded.Length; index += ScopeRowBytes)
                {
                    if (decoded[index + ScopeHashBytes] > 1 || IsEmptyKey(decoded, index) ||
                        (index != 0 && CompareKeys(decoded, index - ScopeRowBytes, decoded, index) >= 0))
                        return false;
                }
                proof = new ProofBody(topology, decoded);
                return true;
            }

            public bool Covers(ProofBody expected)
            {
                // Advance through two sorted sets. Each normal scope must appear
                // in the freshly verified set at its required enforcement level.
                int index = 0;
                for (int wanted = 0; wanted < expected.rows.Length; wanted += ScopeRowBytes)
                {
                    while (index < rows.Length && CompareKeys(rows, index, expected.rows, wanted) < 0)
                        index += ScopeRowBytes;
                    if (index == rows.Length || CompareKeys(rows, index, expected.rows, wanted) != 0 ||
                        rows[index + ScopeHashBytes] < expected.rows[wanted + ScopeHashBytes])
                        return false;
                    index += ScopeRowBytes;
                }
                return true;
            }

            private static int CompareKeys(byte[] left, int leftOffset, byte[] right, int rightOffset)
            {
                for (int index = 0; index < ScopeHashBytes; ++index)
                {
                    int order = left[leftOffset + index] - right[rightOffset + index];
                    if (order != 0)
                        return order;
                }
                return 0;
            }

            private static bool IsEmptyKey(byte[] value, int offset)
            {
                for (int index = 0; index < ScopeHashBytes; ++index)
                    if (value[offset + index] != 0)
                        return false;
                return true;
            }
        }

        private static int ReadTokenInteger(IntPtr token, int informationClass)
        {
            int value, length;
            if (!GetTokenInformation(token, informationClass, out value, sizeof(int), out length) || length != sizeof(int))
                throw new Win32Exception();
            return value;
        }

        private sealed class Scope
        {
            public readonly SecurityIdentifier Sid;
            public readonly int Session;
            public readonly bool Elevated;
            public readonly string Key;
            public readonly string RegistryLeaf;
            public readonly string ClientMutex;
            public readonly string WorkerMutex;

            public Scope(SecurityIdentifier sid, int session, bool elevated)
            {
                Sid = sid;
                Session = session;
                Elevated = elevated;
                Key = Commit(BuildIdentity.Value, session.ToString(CultureInfo.InvariantCulture) + "/" + sid.Value);
                RegistryLeaf = Protocol + "-" + Key;
                ClientMutex = @"Local\" + RegistryLeaf + "-client";
                WorkerMutex = @"Local\" + RegistryLeaf + "-worker";
            }
        }

        // These adapters are bound to the fixed scope in production. Tests can
        // substitute an in-memory mailbox without touching the Windows registry.
        internal sealed class Mailbox
        {
            public Func<string> ReadRequest;
            public Action<string> WriteRequest;
            public Func<ConsentProofKind, string> Read;
            public Action<ConsentProofKind, string> Write;
            public Action<ConsentProofKind> Remove;
            public Func<ulong> Now;
            public Func<Lease, bool> CanStillBeRunning;
        }

        internal sealed class Lease
        {
            public readonly string Instance;
            public readonly int Pid;
            public readonly long Born;
            public readonly ulong Expires;

            public Lease(string instance, int pid, long born, ulong expires)
            {
                Instance = instance;
                Pid = pid;
                Born = born;
                Expires = expires;
            }

            public bool SameReader(Lease other)
            {
                return other != null && Instance == other.Instance && Pid == other.Pid && Born == other.Born;
            }
        }

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(int pid, out int sessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeWaitHandle OpenProcess(int access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(SafeWaitHandle process, out int exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int informationClass, out int value,
            int bufferLength, out int returnLength);

        [DllImport("advapi32.dll", EntryPoint = "RegOpenKeyExW", CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyEx(IntPtr root, string path, int options, int access, out SafeRegistryHandle key);

        [DllImport("advapi32.dll", EntryPoint = "RegQueryValueExW", CharSet = CharSet.Unicode)]
        private static extern int RegQueryValueEx(SafeRegistryHandle key, string value, IntPtr reserved,
            out int type, [Out] byte[] buffer, ref int size);

        [DllImport("advapi32.dll", EntryPoint = "RegSetValueExW", CharSet = CharSet.Unicode)]
        private static extern int RegSetValueEx(SafeRegistryHandle key, string value, int reserved,
            int type, byte[] buffer, int size);
    }
}
