using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
namespace ClaudeGuardNative {
    // Membership oracle only. No launch, stop, path, commands, argv or handle transfer on this pipe.
    public sealed class ParallelRun : IDisposable {
#if GUARD_PARALLEL_TEST
        static readonly string TestNamespace = new Guid(Environment.GetEnvironmentVariable("GUARD_REVIEW_NAMESPACE")).ToString("N");
        static readonly string MarkerPrefix = @"Local\GuardReviewLease_" + TestNamespace + "_";
        static readonly string BrokerPrefix = "GuardReviewPipe_" + TestNamespace + "_";
#else
        const string MarkerPrefix = @"Global\ClaudeGuardNative_Parallel4_";
        const string BrokerPrefix = "ClaudeGuardNative_Parallel4_";
#endif
        internal static string GroupIdentity { get { return Group.Value; } }
        internal static string MarkerName(string role) { return MarkerPrefix + GroupIdentity + "_" + role; }
        static string BrokerName(string role) { return BrokerPrefix + GroupIdentity + "_" + role; }
        public const int CliSlotCount = 32;
        const string DesktopRole = "Desktop";
        const string StudioRole = "Studio";
        static readonly string[] Roles = CreateRoles();

        public static string CliRole(int index) {
            if (index < 0 || index >= CliSlotCount) throw new ArgumentOutOfRangeException("index");
            return index == 0 ? StudioRole : StudioRole + index.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        static string[] CreateRoles() {
            var roles = new string[CliSlotCount + 1];
            roles[0] = DesktopRole;
            for (int i = 0; i < CliSlotCount; ++i) roles[i + 1] = CliRole(i);
            return roles;
        }

        static byte RoleId(string role) {
            int index = Array.IndexOf(Roles, role);
            if (index < 0) throw new ArgumentException("Unknown Guard role.", "role");
            return (byte)(index + 1);
        }

        string policy;
        readonly string role;
        public string Role { get { return role; } }
        readonly byte roleId;
        readonly object gate = new object();
        readonly EventWaitHandle started = new ManualResetEvent(false);
        readonly SecurityIdentifier user = WindowsIdentity.GetCurrent().User;
        EventWaitHandle alive, lease;
        NamedPipeServerStream current;
        Thread worker;
        bool closed;
        Exception startupError;
        CliProcessJob job;
        private ParallelRun() {} // Query, never publish a marker or claim a slot.
        public static bool StudioPresentForUi() {
            try {
                for (int i = 1; i < Roles.Length; ++i)
                    if (Active(Roles[i])) return true;
                return false;
            } catch (UnauthorizedAccessException) { return true; }
        }
        public static bool ConfirmStudioMember(int id, long birth) {
            using (var reader = new ParallelRun()) return reader.PeerOwns(id, birth, true);
        }
        public static bool ConfirmDesktopMember(int id, long birth) {
            if (id <= 0 || birth <= 0) return false;
            using (var reader = new ParallelRun()) return reader.ObserveRole(DesktopRole, IdentityRow(id, birth))[0] == 1;
        }
        public static bool DesktopPresentForUi(){try{return Active(DesktopRole);}catch(UnauthorizedAccessException){return true;}}

        internal static bool HasVerifiedGroupOwner() {
            using (Process self = Process.GetCurrentProcess())
            using (var reader = new ParallelRun()) {
                int selfId = self.Id;
                byte[] row = IdentityRow(selfId, self.StartTime.ToUniversalTime().ToFileTimeUtc());
                foreach (string role in Roles) {
                    try {
                        if (!Active(role)) continue;
                        // A startup owner may have no policy lease or job yet. A valid empty
                        // membership reply still authenticates its live pipe server.
                        byte[] reply = reader.Query(role, -1, 1, 1, row, selfId);
                        if (reply[ResponseHeaderBytes] <= 1 && Active(role)) return true;
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    catch (ArgumentException) { }
                    catch (InvalidOperationException) { }
                    catch (Win32Exception) { }
                    catch (TimeoutException) { }
                }
            }
            return false;
        }

        const int MaxObservedProcesses = 512;
        const int BuildStampBytes = 32;
        const int ResponseHeaderBytes = 1 + BuildStampBytes;
        static readonly Lazy<byte[]> BuildStamp = new Lazy<byte[]>(ReadBuildStamp);
        static readonly Lazy<string> InstallationDirectory = new Lazy<string>(ReadInstallationDirectory);
        static readonly Lazy<string> Group = new Lazy<string>(ReadGroupIdentity);

        static byte[] ReadBuildStamp() {
            using (var stream = typeof(ParallelRun).Assembly.GetManifestResourceStream("GuardConsentBuild")) {
                if (stream == null || stream.Length != BuildStampBytes) throw new IOException("Missing Guard build identity.");
                using (var bytes = new BinaryReader(stream)) return bytes.ReadBytes(BuildStampBytes);
            }
        }

        static string ReadInstallationDirectory() {
            using (Process process = Process.GetCurrentProcess()) {
                string name;
                return CanonicalImageDirectory(process.Handle, out name);
            }
        }

        static string ReadGroupIdentity() {
            byte[] directory = Encoding.UTF8.GetBytes(InstallationDirectory.Value.ToUpperInvariant() + "\0");
            var identity = new byte[directory.Length + BuildStampBytes];
            Buffer.BlockCopy(directory, 0, identity, 0, directory.Length);
            Buffer.BlockCopy(BuildStamp.Value, 0, identity, directory.Length, BuildStampBytes);
            using (SHA256 hash = SHA256.Create()) return BitConverter.ToString(hash.ComputeHash(identity)).Replace("-", "");
        }

        static string CanonicalImageDirectory(IntPtr process, out string name) {
            var path = new StringBuilder(32768);
            int size = path.Capacity;
            if (!QueryFullProcessImageName(process, 0, path, ref size)) throw new Win32Exception();
            // Resolve the loaded image to its long path on the physical volume, independent of how it was invoked.
            using (SafeFileHandle image = CreateFile(path.ToString(), 0x80, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
                if (image.IsInvalid) throw new Win32Exception();
                path.Clear();
                uint length = GetFinalPathNameByHandle(image, path, (uint)path.Capacity, 1 /* VOLUME_NAME_GUID */);
                if (length == 0) throw new Win32Exception();
                if (length >= path.Capacity) throw new PathTooLongException();
                string canonical = path.ToString();
                int separator = canonical.LastIndexOf('\\');
                if (separator < 0) throw new IOException("Windows did not resolve the Guard image directory.");
                name = canonical.Substring(separator + 1);
                return canonical.Substring(0, separator);
            }
        }

        sealed class UnverifiedPeerException : IOException {
            internal UnverifiedPeerException(string message) : base(message) { }
        }

        // A marker can trigger a check. Only the authenticated same-build owners can attest membership.
        public static string ObserveSessionsForUi(int[] ids, long[] births) {
            byte[] roles = ObserveSessionRoles(ids, births, null);
            if (roles == null) return "Unknown";
            return Array.IndexOf(roles, RoleId(DesktopRole)) >= 0 ? DesktopRole : StudioRole;
        }

        internal static bool DesktopLeasePresentForOverview() {
            try { return Active(DesktopRole + "Policy"); }
            catch (UnauthorizedAccessException) { return false; }
        }

        internal static bool[] ObserveOverviewDesktopMembership(int[] ids, long[] births) {
            byte[] roles = ObserveSessionRoles(ids, births, Stopwatch.StartNew());
            if (roles == null) return null;
            byte desktop = RoleId(DesktopRole);
            return Array.ConvertAll(roles, role => role == desktop);
        }

        static byte[] ObserveSessionRoles(int[] ids, long[] births, Stopwatch overviewClock) {
            if (ids == null || births == null || ids.Length == 0 || ids.Length != births.Length ||
                ids.Length > MaxObservedProcesses) return null;
            byte[] rows = new byte[ids.Length * 12];
            for (int i = 0; i < ids.Length; ++i) {
                if (ids[i] <= 0 || births[i] <= 0) return null;
                WriteIdentityRow(rows, i, ids[i], births[i]);
            }
            try {
                using (var reader = new ParallelRun()) {
                    var owners = new byte[ids.Length];
                    foreach (string target in Roles) {
                        if (overviewClock != null) MembershipWaitMilliseconds(overviewClock);
                        byte[] members = reader.ObserveRole(target, rows, overviewClock);
                        byte role = RoleId(target);
                        for (int i = 0; i < ids.Length; ++i) {
                            if (members[i] == 0) continue;
                            if (owners[i] != 0) return null;
                            owners[i] = role;
                        }
                    }
                    if (overviewClock != null) MembershipWaitMilliseconds(overviewClock);
                    return Array.IndexOf(owners, (byte)0) < 0 ? owners : null;
                }
            } catch (IOException) {} catch (UnauthorizedAccessException) {} catch (ArgumentException) {}
              catch (InvalidOperationException) {} catch (System.ComponentModel.Win32Exception) {} catch (TimeoutException) {}
            return null;
        }

        byte[] ObserveRole(string target, byte[] rows, Stopwatch overviewClock = null) {
            int count = rows.Length / 12;
            byte[] members = new byte[count];
            // Admission creates the marker before a slot has any authority to run a process.
            string policyMarker = target + "Policy";
            byte[] result;
            try {
                if (!Active(policyMarker)) return members;
                result = Query(target, -1, count, count, rows, overviewClock: overviewClock);
                if (!Active(policyMarker)) return members;
            }
            catch (UnverifiedPeerException) { return members; }
            catch (UnauthorizedAccessException) { return members; }
            catch (Exception error) {
                // A known peer that leaves cannot attest ownership. Its absence does not
                // invalidate proofs from other jobs for the same process inventory.
                if ((error is IOException || error is TimeoutException || error is ArgumentException ||
                    error is InvalidOperationException || error is System.ComponentModel.Win32Exception) &&
                    !Active(policyMarker)) return members;
                throw;
            }
            Buffer.BlockCopy(result, ResponseHeaderBytes, members, 0, count);
            for (int i = 0; i < count; ++i) if (members[i] > 1) throw new IOException("Invalid Guard membership.");
            return members;
        }
        public ParallelRun(string role) {
            roleId = RoleId(role);
            this.role = role;
            worker=new Thread(Serve);worker.IsBackground=true;worker.Start();
            try {
                if(!started.WaitOne(2400)||startupError!=null)throw new IOException("Guard membership channel not ready.",startupError);
                bool fresh;
                alive=new EventWaitHandle(true,EventResetMode.ManualReset,MarkerName(role),out fresh);
                if(!fresh)throw new IOException("Guard ownership marker is already in use.");
            } catch {Dispose(); throw;}
        }
        public void JoinPolicyLease(string fingerprint) {
            if (fingerprint == null || fingerprint.Length != 64) throw new ArgumentException("Invalid policy fingerprint.");
            lock (gate) {
                if (closed || lease != null) throw new InvalidOperationException("Guard policy lease is unavailable.");
                bool fresh;
                var marker = new EventWaitHandle(true, EventResetMode.ManualReset, MarkerName(Role + "Policy"), out fresh);
                if (!fresh) {
                    marker.Dispose();
                    throw new IOException("Policy lease collision.");
                }
                lease = marker;
                policy = fingerprint;
            }
        }
        public bool PeerSharesPolicy { get { return AnyPeer("Policy"); } }
        public void LeavePolicyLease() {
            lock (gate) {
                if (lease != null) lease.Dispose();
                lease = null;
                policy = null;
            }
        }
        public bool HasPeer { get { return AnyPeer(""); } }
        bool AnyPeer(string suffix) {
            foreach (string target in Roles)
                if (target != Role && Active(target + suffix)) return true;
            return false;
        }
        public static bool Active(string r) {
            try {using(var state=EventWaitHandle.OpenExisting(MarkerName(r),EventWaitHandleRights.Synchronize)){return true;}}
            catch(WaitHandleCannotBeOpenedException){return false;}
        }
        public void SetJob(CliProcessJob owned) {lock(gate){if(closed||job!=null)throw new InvalidOperationException("Guard job already set.");job=owned;}}
        // Mine borrows the reference while holding gate. Clearing under that same lock waits
        // for an in-flight kernel membership query before the caller closes its job handle.
        public void ClearJob() { lock(gate) { job = null; } }

        // The target root was created suspended in our private job. Neither file name nor
        // on-disk MSIX registration proves that this *process* actually has package identity.
        public static bool MatchesPackagedProcess(Process process, string expectedAumid, string expectedPackageFullName) {
            if(process==null || String.IsNullOrWhiteSpace(expectedAumid) || String.IsNullOrWhiteSpace(expectedPackageFullName)) return false;
            SafeProcessHandle handle=process.SafeHandle;
            uint appLength=0, packageLength=0;
            if(GetApplicationUserModelId(handle,ref appLength,null)!=122 || appLength<2 || appLength>1024) return false;
            if(GetPackageFullName(handle,ref packageLength,null)!=122 || packageLength<2 || packageLength>1024) return false;
            var appId=new StringBuilder((int)appLength);
            var packageName=new StringBuilder((int)packageLength);
            return GetApplicationUserModelId(handle,ref appLength,appId)==0
                && GetPackageFullName(handle,ref packageLength,packageName)==0
                && String.Equals(appId.ToString(),expectedAumid,StringComparison.Ordinal)
                && String.Equals(packageName.ToString(),expectedPackageFullName,StringComparison.Ordinal)
                && !process.HasExited;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern int GetApplicationUserModelId(SafeProcessHandle process,ref uint length,[Out] StringBuilder value);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern int GetPackageFullName(SafeProcessHandle process,ref uint length,[Out] StringBuilder value);
        public bool Mine(int id,long created){lock(gate){return !closed&&job!=null&&job.ContainsObserved(id,created);}}
        public bool PolicyMatches(string fingerprint) {
            bool verified = false;
            foreach (string target in Roles) {
                if (target == Role || !Active(target + "Policy")) continue;
                byte[] result = Query(target, 0, 0, 64, null);
                if (!Active(target + "Policy") || !String.Equals(fingerprint,
                    Encoding.ASCII.GetString(result, ResponseHeaderBytes, 64), StringComparison.Ordinal)) return false;
                verified = true;
            }
            return verified;
        }
        public bool PeerOwns(int id, long created) { return PeerOwns(id, created, false); }
        bool PeerOwns(int id, long created, bool cliOnly) {
            if (id <= 0 || created <= 0) throw new IOException("Missing process identity for Guard ownership check.");
            return MatchPeerRows(IdentityRow(id, created), cliOnly)[0];
        }

        public bool[] PeersOwn(int[] ids, long[] births) {
            if (ids == null || births == null || ids.Length != births.Length)
                throw new ArgumentException("Guard ownership requires matching process and creation-time arrays.");
            bool[] owned = new bool[ids.Length];
            for (int offset = 0; offset < ids.Length;) {
                int count = Math.Min(MaxObservedProcesses, ids.Length - offset);
                byte[] rows = new byte[count * 12];
                for (int i = 0; i < count; ++i) {
                    int id = ids[offset + i];
                    long birth = births[offset + i];
                    if (id <= 0 || birth <= 0) throw new IOException("Missing process identity for Guard ownership check.");
                    WriteIdentityRow(rows, i, id, birth);
                }
                Array.Copy(MatchPeerRows(rows, false), 0, owned, offset, count);
                offset += count;
            }
            return owned;
        }

        bool[] MatchPeerRows(byte[] rows, bool cliOnly) {
            bool[] found = new bool[rows.Length / 12];
            for (int i = cliOnly ? 1 : 0; i < Roles.Length; ++i) {
                if (Roles[i] == Role) continue;
                byte[] members = ObserveRole(Roles[i], rows);
                for (int row = 0; row < found.Length; ++row) {
                    if (members[row] == 0) continue;
                    if (found[row]) throw new IOException("Multiple Guard owners attested the same process.");
                    found[row] = true;
                }
            }
            return found;
        }
        static byte[] IdentityRow(int id, long birth) {
            byte[] row = new byte[12];
            WriteIdentityRow(row, 0, id, birth);
            return row;
        }
        static void WriteIdentityRow(byte[] rows, int index, int id, long birth) {
            Buffer.BlockCopy(BitConverter.GetBytes(id), 0, rows, index * 12, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(birth), 0, rows, index * 12 + 4, 8);
        }
        byte[] Query(string target,int id,long created,int length,byte[] rows,int excludedPid=0,Stopwatch overviewClock=null) {
            using(var c=new NamedPipeClientStream(".",BrokerName(target),PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)) {
                c.Connect(MembershipWaitMilliseconds(overviewClock)); uint pid;
                if(!GetNamedPipeServerProcessId(c.SafePipeHandle,out pid))throw new UnverifiedPeerException("Cannot verify Guard peer.");
                if (pid == (uint)excludedPid) throw new UnverifiedPeerException("The calling Guard cannot verify itself as a peer.");
                using(var peer=VerifiedPeer(pid)){
                    byte[] req=new byte[12];Array.Copy(BitConverter.GetBytes(id),req,4);Array.Copy(BitConverter.GetBytes(created),0,req,4,8);
                    Transfer(c,req,true,overviewClock);
                    Transfer(c,BuildStamp.Value,true,overviewClock);
                    if(rows!=null)Transfer(c,rows,true,overviewClock);
                    byte[] a=new byte[ResponseHeaderBytes + length];Transfer(c,a,false,overviewClock);
                    if(peer.HasExited)throw new IOException("Guard peer cannot verify ownership.");
                    if (a[0] != RoleId(target)) throw new UnverifiedPeerException("Guard owner role mismatch.");
                    AssertBuildStamp(a, 1);
                    return a;
                }
            }
        }
        static void AssertBuildStamp(byte[] response, int offset) {
            byte[] stamp = BuildStamp.Value;
            for (int i = 0; i < stamp.Length; ++i)
                if (response[offset + i] != stamp[i]) throw new UnverifiedPeerException("Guard owner build mismatch.");
        }

        byte[] CreateResponse(int length) {
            byte[] result = new byte[ResponseHeaderBytes + length];
            result[0] = roleId;
            Buffer.BlockCopy(BuildStamp.Value, 0, result, 1, BuildStampBytes);
            return result;
        }
        static int MembershipWaitMilliseconds(Stopwatch overviewClock) {
            if (overviewClock == null) return 1200;
            const int budgetMilliseconds = 160;
            long remaining = budgetMilliseconds - overviewClock.ElapsedMilliseconds;
            if (remaining <= 0) throw new TimeoutException("Overview membership read expired.");
            return (int)remaining;
        }

        static void Transfer(PipeStream s, byte[] b,bool write,Stopwatch overviewClock=null) {
            int i=0;while(i<b.Length){
                int wait = MembershipWaitMilliseconds(overviewClock);
                var ar=write?s.BeginWrite(b,i,b.Length-i,null,null):s.BeginRead(b,i,b.Length-i,null,null);
                using(var w=ar.AsyncWaitHandle){
                    if(!w.WaitOne(wait))throw new IOException("Guard membership response timed out.");
                    if(write){s.EndWrite(ar);return;}int n=s.EndRead(ar);if(n==0)throw new EndOfStreamException();i+=n;
                }
            }
        }
        Process VerifiedPeer(uint id){
            var p=Process.GetProcessById(checked((int)id));
            try {
                IntPtr h=p.Handle; // Pins the process object and its identity.
                using(var mine=Process.GetCurrentProcess())if(p.SessionId!=mine.SessionId||p.SessionId==0)throw new UnverifiedPeerException("Guard peer Windows session mismatch.");
                IntPtr tok;if(!OpenProcessToken(h,8,out tok))throw new UnverifiedPeerException("Cannot check Guard peer user.");
                try{using(var wi=new WindowsIdentity(tok)){if(!user.Equals(wi.User))throw new UnverifiedPeerException("Guard peer user mismatch.");}}finally{CloseHandle(tok);}
                string name;
                string directory = CanonicalImageDirectory(h, out name);
                string version = GuardEngine.VersionText;
                if (!String.Equals(directory, InstallationDirectory.Value, StringComparison.OrdinalIgnoreCase) ||
                    !(String.Equals(name, "ClaudeGuardNative.exe", StringComparison.OrdinalIgnoreCase) ||
                      String.Equals(name, "ClaudeGuardNativeConsole.exe", StringComparison.OrdinalIgnoreCase) ||
                      String.Equals(name, "ClaudeGuardNative-" + version + "-x64.exe", StringComparison.OrdinalIgnoreCase) ||
                      String.Equals(name, "ClaudeGuardNativeConsole-" + version + "-x64.exe", StringComparison.OrdinalIgnoreCase)) || p.HasExited)
                    throw new UnverifiedPeerException("Membership peer is not the sibling Guard executable.");
                return p;
            }catch(Win32Exception error){p.Dispose();throw new UnverifiedPeerException("Cannot inspect Guard peer: " + error.Message);
            }catch{p.Dispose();throw;}
        }
        void Serve(){
            try{
                var acl=new PipeSecurity();
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
                acl.AddAccessRule(new PipeAccessRule(user,PipeAccessRights.FullControl,AccessControlType.Allow));
                while(true){
                    using(var s=new NamedPipeServerStream(BrokerName(Role),PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,32,32,acl)){
                        lock(gate){if(closed)return;current=s;}started.Set();
                        try{s.WaitForConnection(); uint id;if(!GetNamedPipeClientProcessId(s.SafePipeHandle,out id))throw new IOException();
                            using(var p=VerifiedPeer(id)){
                                byte[] req=new byte[12];Transfer(s,req,false);
                                int process=BitConverter.ToInt32(req,0);long created=BitConverter.ToInt64(req,4);
                                byte[] stamp = new byte[BuildStampBytes];
                                Transfer(s, stamp, false);
                                AssertBuildStamp(stamp, 0);
                                if(process==0&&created==0){
                                    string f;
                                    lock(gate){f=closed || lease==null ? null : policy;}
                                    if(f==null)throw new IOException("Peer policy not ready.");
                                    byte[] result = CreateResponse(64);
                                    Buffer.BlockCopy(Encoding.ASCII.GetBytes(f), 0, result, ResponseHeaderBytes, 64);
                                    Transfer(s, result, true);
                                }else if(process == -1 && created > 0 && created <= MaxObservedProcesses) {
                                    int count = (int)created;
                                    byte[] rows = new byte[count * 12];
                                    Transfer(s, rows, false);
                                    byte[] result = CreateResponse(count);
                                    lock(gate) {
                                        if (!closed && lease != null && job != null) {
                                            for(int i = 0; i < count; ++i)
                                                result[ResponseHeaderBytes + i] = job.ContainsObserved(BitConverter.ToInt32(rows,i*12),
                                                    BitConverter.ToInt64(rows,i*12+4)) ? (byte)1 : (byte)0;
                                        }
                                    }
                                    Transfer(s, result, true);
                                }
                            }
                        } catch(IOException){} catch(UnauthorizedAccessException){} catch(ArgumentException){} catch(InvalidOperationException){} catch(System.ComponentModel.Win32Exception){}
                        finally{lock(gate){if(current==s)current=null;}}
                    }
                }
            }catch(Exception ex){startupError=ex;try{started.Set();}catch(ObjectDisposedException){}}
        }
        public void Dispose(){lock(gate){if(closed)return;closed=true;LeavePolicyLease();if(alive!=null)alive.Dispose();if(current!=null)current.Dispose();job=null;}
            if(worker==null||worker.Join(1500))started.Dispose();
        }
        [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(SafePipeHandle p,out uint pid);
        [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeClientProcessId(SafePipeHandle p,out uint pid);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref int size);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint size, uint flags);
        [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr p,uint access,out IntPtr tok);
        [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
    }
}
