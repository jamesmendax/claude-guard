using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
namespace ClaudeGuardNative {
    // Membership oracle only. No launch, stop, path, commands, argv or handle transfer on this pipe.
    public sealed class ParallelRun : IDisposable {
#if GUARD_PARALLEL_TEST
        static readonly string TestNamespace = new Guid(Environment.GetEnvironmentVariable("GUARD_REVIEW_NAMESPACE")).ToString("N");
        static readonly string Marker=@"Local\GuardReviewLease_"+TestNamespace;
        static readonly string Broker="GuardReviewPipe_"+TestNamespace;
#else
        const string Marker = @"Global\ClaudeGuardNative_Parallel3_";
        const string Broker = "ClaudeGuardNative_Parallel3_";
#endif
        string policy;
        readonly string role, other;
        readonly object gate = new object();
        readonly EventWaitHandle started = new ManualResetEvent(false);
        readonly SecurityIdentifier user = WindowsIdentity.GetCurrent().User;
        EventWaitHandle alive, lease;
        NamedPipeServerStream current;
        Thread worker;
        bool closed;
        Exception startupError;
        CliProcessJob job;
        private ParallelRun(){role="Desktop";other="Studio";} // Query, never publish a marker or claim a slot.
        public static bool StudioPresentForUi(){try{return Active("Studio");}catch(UnauthorizedAccessException){return true;}}
        public static bool ConfirmStudioMember(int id,long birth){
            using(var reader=new ParallelRun())return reader.PeerOwns(id,birth);
        }
        public static bool DesktopPresentForUi(){try{return Active("Desktop");}catch(UnauthorizedAccessException){return true;}}

        const int MaxObservedProcesses = 512;
        const int BuildStampBytes = 32;
        static byte[] ObserverBuildStamp() {
            using (var stream = typeof(ParallelRun).Assembly.GetManifestResourceStream("GuardConsentBuild")) {
                if (stream == null || stream.Length != BuildStampBytes) throw new IOException("Missing Guard build identity.");
                using (var bytes = new BinaryReader(stream)) return bytes.ReadBytes(BuildStampBytes);
            }
        }

        // A marker can trigger a check. Only the authenticated same-build owners can attest membership.
        public static string ObserveSessionsForUi(int[] ids, long[] births) {
            if (ids == null || births == null || ids.Length == 0 || ids.Length != births.Length ||
                ids.Length > MaxObservedProcesses) return "Unknown";
            byte[] rows = new byte[ids.Length * 12];
            for (int i = 0; i < ids.Length; ++i) {
                if (ids[i] <= 0 || births[i] <= 0) return "Unknown";
                Buffer.BlockCopy(BitConverter.GetBytes(ids[i]), 0, rows, i * 12, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(births[i]), 0, rows, i * 12 + 4, 8);
            }
            try {
                using (var reader = new ParallelRun()) {
                    byte[] desktop = reader.ObserveRole("Desktop", rows);
                    byte[] studio = reader.ObserveRole("Studio", rows);
                    bool anyDesktop = false;
                    for (int i = 0; i < ids.Length; ++i) {
                        if (desktop[i] + studio[i] != 1) return "Unknown";
                        anyDesktop |= desktop[i] == 1;
                    }
                    return anyDesktop ? "Desktop" : "Studio";
                }
            } catch (IOException) {} catch (UnauthorizedAccessException) {} catch (ArgumentException) {}
              catch (InvalidOperationException) {} catch (System.ComponentModel.Win32Exception) {} catch (TimeoutException) {}
            return "Unknown";
        }

        byte[] ObserveRole(string target, byte[] rows) {
            int count = rows.Length / 12;
            byte[] members = new byte[count];
            if (!Active(target)) return members;
            byte[] stamp = ObserverBuildStamp();
            byte[] result = Query(target, -1, count, 1 + BuildStampBytes + count, rows);
            if (result[0] != (target == "Desktop" ? 1 : 2)) throw new IOException("Guard owner role mismatch.");
            for (int i = 0; i < stamp.Length; ++i)
                if (result[i + 1] != stamp[i]) throw new IOException("Guard owner build mismatch.");
            Buffer.BlockCopy(result, 1 + BuildStampBytes, members, 0, count);
            for (int i = 0; i < count; ++i) if (members[i] > 1) throw new IOException("Invalid Guard membership.");
            return members;
        }
        public ParallelRun(string role) {
            if(role!="Desktop" && role!="Studio")throw new ArgumentException("Unknown Guard role.");
            this.role=role; other=role=="Desktop"?"Studio":"Desktop";
            worker=new Thread(Serve);worker.IsBackground=true;worker.Start();
            try {
                if(!started.WaitOne(2400)||startupError!=null)throw new IOException("Guard membership channel not ready.",startupError);
                bool fresh;
                alive=new EventWaitHandle(true,EventResetMode.ManualReset,Marker+role,out fresh);
                if(!fresh)throw new IOException("Guard ownership marker is already in use.");
            } catch {Dispose(); throw;}
        }
        public void JoinPolicyLease(string fingerprint) {
            if(fingerprint==null || fingerprint.Length!=64)throw new ArgumentException("Invalid policy fingerprint.");
            lock(gate){policy=fingerprint;} bool fresh; lease=new EventWaitHandle(true,EventResetMode.ManualReset,Marker+role+"Policy",out fresh); if(!fresh)throw new IOException("Policy lease collision."); }
        public bool PeerSharesPolicy { get {return Active(other+"Policy");} }
        public void LeavePolicyLease(){if(lease!=null){lease.Dispose();lease=null;}}
        public bool HasPeer { get { return Active(other); } }
        public static bool Active(string r) {
            try {using(var state=EventWaitHandle.OpenExisting(Marker+r,EventWaitHandleRights.Synchronize)){return true;}}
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
        public bool Mine(int id,long created){lock(gate){return job!=null&&job.ContainsObserved(id,created);}}
        public bool PolicyMatches(string fingerprint){return String.Equals(fingerprint,System.Text.Encoding.ASCII.GetString(Query(0,0,64)),StringComparison.Ordinal);}
        public bool PeerOwns(int id,long created) {
            if(id<=0||created<=0)throw new IOException("Missing process identity for Guard ownership check.");
            byte answer=Query(id,created,1)[0]; if(answer>1)throw new IOException("Invalid Guard peer membership response.");return answer==1;
        }
        byte[] Query(int id,long created,int length) {
            return Query(other, id, created, length, null);
        }
        byte[] Query(string target,int id,long created,int length,byte[] rows) {
            using(var c=new NamedPipeClientStream(".",Broker+target,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)) {
                c.Connect(1200); uint pid;
                if(!GetNamedPipeServerProcessId(c.SafePipeHandle,out pid))throw new IOException("Cannot verify Guard peer.");
                using(var peer=VerifiedPeer(pid)){
                    byte[] req=new byte[12];Array.Copy(BitConverter.GetBytes(id),req,4);Array.Copy(BitConverter.GetBytes(created),0,req,4,8);
                    Transfer(c,req,true);
                    if(rows!=null)Transfer(c,rows,true);
                    byte[] a=new byte[length];Transfer(c,a,false);
                    if(peer.HasExited)throw new IOException("Guard peer cannot verify ownership.");
                    return a;
                }
            }
        }
        static void Transfer(PipeStream s, byte[] b,bool write) {
            int i=0;while(i<b.Length){
                var ar=write?s.BeginWrite(b,i,b.Length-i,null,null):s.BeginRead(b,i,b.Length-i,null,null);
                using(var w=ar.AsyncWaitHandle){
                    if(!w.WaitOne(1200))throw new IOException("Guard membership response timed out.");
                    if(write){s.EndWrite(ar);return;}int n=s.EndRead(ar);if(n==0)throw new EndOfStreamException();i+=n;
                }
            }
        }
        Process VerifiedPeer(uint id){
            var p=Process.GetProcessById(checked((int)id));
            try {
                IntPtr h=p.Handle; // Pins the process object and its identity.
                using(var mine=Process.GetCurrentProcess())if(p.SessionId!=mine.SessionId||p.SessionId==0)throw new IOException("Guard peer Windows session mismatch.");
                IntPtr tok;if(!OpenProcessToken(h,8,out tok))throw new IOException("Cannot check Guard peer user.");
                try{using(var wi=new WindowsIdentity(tok)){if(!user.Equals(wi.User))throw new IOException("Guard peer user mismatch.");}}finally{CloseHandle(tok);}
                string path=Path.GetFullPath(p.MainModule.FileName);
                string dir=Path.GetDirectoryName(path), here=Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd('\\');
                string n=Path.GetFileNameWithoutExtension(path),v=GuardEngine.VersionText;
                if(!dir.Equals(here,StringComparison.OrdinalIgnoreCase)||
                    !(String.Equals(n,"ClaudeGuardNative",StringComparison.OrdinalIgnoreCase)||String.Equals(n,"ClaudeGuardNativeConsole",StringComparison.OrdinalIgnoreCase)||
                    String.Equals(n,"ClaudeGuardNative-"+v+"-x64",StringComparison.OrdinalIgnoreCase)||String.Equals(n,"ClaudeGuardNativeConsole-"+v+"-x64",StringComparison.OrdinalIgnoreCase))||p.HasExited)
                    throw new IOException("Membership peer is not the sibling Guard executable.");
                return p;
            }catch{p.Dispose();throw;}
        }
        void Serve(){
            try{
                var acl=new PipeSecurity();
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
                acl.AddAccessRule(new PipeAccessRule(user,PipeAccessRights.FullControl,AccessControlType.Allow));
                while(true){
                    using(var s=new NamedPipeServerStream(Broker+role,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,32,32,acl)){
                        lock(gate){if(closed)return;current=s;}started.Set();
                        try{s.WaitForConnection(); uint id;if(!GetNamedPipeClientProcessId(s.SafePipeHandle,out id))throw new IOException();
                            using(var p=VerifiedPeer(id)){
                                byte[] req=new byte[12];Transfer(s,req,false);
                                int process=BitConverter.ToInt32(req,0);long created=BitConverter.ToInt64(req,4);
                                if(process==0&&created==0){ string f;lock(gate){f=policy;} if(f==null)throw new IOException("Peer policy not ready.");
                                    Transfer(s,System.Text.Encoding.ASCII.GetBytes(f),true);
                                }else if(process == -1 && created > 0 && created <= MaxObservedProcesses) {
                                    int count = (int)created;
                                    byte[] rows = new byte[count * 12];
                                    Transfer(s, rows, false);
                                    byte[] result = new byte[1 + BuildStampBytes + count];
                                    result[0] = role == "Desktop" ? (byte)1 : (byte)2;
                                    Buffer.BlockCopy(ObserverBuildStamp(), 0, result, 1, BuildStampBytes);
                                    lock(gate) {
                                        if(job == null || closed) throw new IOException("Guard owner is unavailable.");
                                        for(int i = 0; i < count; ++i)
                                            result[1 + BuildStampBytes + i] = job.ContainsObserved(BitConverter.ToInt32(rows,i*12),
                                                BitConverter.ToInt64(rows,i*12+4)) ? (byte)1 : (byte)0;
                                    }
                                    Transfer(s, result, true);
                                }else{
                                    bool owns=Mine(process,created);Transfer(s,new byte[]{owns?(byte)1:(byte)0},true);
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
        [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr p,uint access,out IntPtr tok);
        [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
    }
}
