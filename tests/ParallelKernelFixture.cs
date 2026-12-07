using System;
using System.IO;
using System.Diagnostics;
using System.Management.Automation;
using System.Threading;
namespace ClaudeGuardNative {
    // Compiled only as an inert test binary with GUARD_PARALLEL_TEST. Never calls GuardEngine or changes Windows settings.
    static class GuardEngine {internal const string VersionText="fixture";}
    class ParallelKernelFixture {
        static string D,Exe;
        static string F(string s){return Path.Combine(D,s);}
        static void Wait(string s){var t=Stopwatch.StartNew();while(!File.Exists(F(s))){if(t.ElapsedMilliseconds>24000)throw new Exception("Fixture timed out: "+s);Thread.Sleep(20);}}
        static void Put(string s,string v){File.WriteAllText(F(s+".stage"),v);File.Move(F(s+".stage"),F(s));}
        static Process Start(string args){return StartFrom(Exe,args);}
        static Process StartFrom(string image, string args){
            var si=new ProcessStartInfo(image,args){UseShellExecute=false,CreateNoWindow=true}; return Process.Start(si);
        }
        static long Born(Process p){return p.StartTime.ToUniversalTime().ToFileTimeUtc();}
        static string Quote(string s){return "\""+s+"\"";}
        static string ID(Process p){return p.Id+":"+Born(p);}
        static string Observe(params Process[] processes){
            return ParallelRun.ObserveSessionsForUi(Array.ConvertAll(processes,p=>p.Id),
                Array.ConvertAll(processes,p=>Born(p)));
        }
        static void Require(bool b,string msg){if(!b)throw new Exception(msg);}
        static Process Pin(string name){Wait(name);var f=File.ReadAllText(F(name)).Split(':');var p=Process.GetProcessById(int.Parse(f[0]));var h=p.Handle;
            Require(Born(p)==long.Parse(f[1]),"birth mismatch "+name);return p;}
        static void Mark(string n){Put(n,"ok");}
        const string MatchingPolicy = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const string DifferentPolicy = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        static CliProcessJob StartJob(ParallelRun owner, string role) {
            string arguments = "member " + role + " " + Quote(D);
            if (role == "Studio31") {
                string launch;
                using (var script = new StreamReader(typeof(ParallelKernelFixture).Assembly.GetManifestResourceStream("GuardCliLaunch")))
                    launch = script.ReadToEnd();
                using (var shell = PowerShell.Create()) {
                    shell.AddScript(@"
param($ParallelOwner, $Exe, $Arguments, $BeforeIdentity)
$ErrorActionPreference = 'Stop'
$script:GuardShutdownConfirmSeconds = 5
function Get-GuardNativeCliCommandLine([string[]]$Arguments) { $Arguments[0] }
function Get-GuardStartedProcessIdentity($Process, $Path) {
    $BeforeIdentity.Invoke($Process)
    $true
}
" + launch + "\nStart-GuardNativeCli -Path $Exe -Arguments @($Arguments)");
                    shell.AddParameter("ParallelOwner", owner).AddParameter("Exe", Exe).AddParameter("Arguments", arguments);
                    shell.AddParameter("BeforeIdentity", (Action<Process>)(process => {
                        Put(role + ".suspended", ID(process));
                        Wait(role + ".resume");
                    }));
                    var result = shell.Invoke();
                    Require(result.Count == 1 && result[0].BaseObject is CliProcessJob,
                        "production CLI startup did not return its job");
                    return (CliProcessJob)result[0].BaseObject;
                }
            }
            var job = new CliProcessJob();
            try {
                owner.SetJob(job);
                job.StartSuspended(Exe, arguments, D, false);
                job.Resume();
                return job;
            } catch {
                owner.ClearJob();
                job.Dispose();
                throw;
            }
        }
        static void Owner(string role){
            string other = role == "Desktop" ? "Studio31" : role == "Studio" ? "Desktop" :
                role == "Studio1" ? "Studio" : "Studio1";
            using(var g=new ParallelRun(role)) {
                Require(g.Role == role, "incorrect owner role");
                g.JoinPolicyLease(MatchingPolicy);
                using (var j = StartJob(g, role)) try {
                Put(role+".root",ID(j.Root));Wait(role+".child");
                if (role == "Desktop") {
                    using (var pending = Pin("Studio31.suspended")) {
                        var owned = g.PeersOwn(new[] { pending.Id, j.Root.Id }, new[] { Born(pending), Born(j.Root) });
                        Require(owned[0] && !owned[1] && !pending.HasExited, "live Desktop could not identify the suspended peer CLI");
                    }
                    Mark("Desktop.suspended-checked");
                }
                Wait(other+".root");Wait(other+".child");Wait("ask");
                using(var p=Pin(other+".root"))using(var c=Pin(other+".child"))using(var mine=Pin(role+".child")){
                    Require(g.HasPeer && g.PeerSharesPolicy && g.PolicyMatches(MatchingPolicy) &&
                        !g.PolicyMatches(DifferentPolicy), "policy fingerprint");
                    Require(g.PeerOwns(p.Id,Born(p))&&g.PeerOwns(c.Id,Born(c)),"cross-process job proof");
                    Require(!g.PeerOwns(c.Id,Born(c)-10000000L),"wrong birth accepted");
                    Require(!g.PeerOwns(mine.Id,Born(mine))&&g.Mine(mine.Id,Born(mine)),"cross-owned process");
                    var observed = g.PeersOwn(new[] { p.Id, mine.Id, c.Id, c.Id },
                        new[] { Born(p), Born(mine), Born(c)-10000000L, Born(c) });
                    Require(observed[0] && !observed[1] && !observed[2] && observed[3], "batch proof differed from single-process checks");
                    Mark(role+".checked");
                    Wait("check-mismatched-policy");
                    Require(!g.PolicyMatches(MatchingPolicy), "unmatched late-slot policy accepted");
                    Require(g.PeerOwns(c.Id,Born(c)), "a policy-only slot invalidated a peer job");
                    Mark(role+".checked-mismatched-policy");
                }
                // Separate, bounded acknowledgments. A worker crash must not synthesize a stop receipt.
                Wait(role+".stop");j.StopAndConfirm(5000);Mark(role+".confirmed");
                g.LeavePolicyLease();
                } finally { g.ClearJob(); }
            }
        }
        static void Waiter(string role) {
            using (var g = new ParallelRun(role)) {
                Mark(role + ".waiting");
                Wait(role + ".join-policy");
                g.JoinPolicyLease(DifferentPolicy);
                Mark(role + ".policy-ready");
                Wait(role + ".stop");
            }
        }
        static void VerifyGroupOwner() {
            Require(!ParallelRun.HasVerifiedGroupOwner(), "empty group reported an owner");
            using (var current = new ParallelRun("Studio28"))
                Require(!ParallelRun.HasVerifiedGroupOwner(), "a Guard authenticated its own pipe as another owner");

            string marker = ParallelRun.MarkerName("Desktop");
            using (var hint = new EventWaitHandle(true, EventResetMode.ManualReset, marker))
            using (var me = Process.GetCurrentProcess()) {
                Require(ParallelRun.DesktopPresentForUi() && Observe(me) == "Unknown" &&
                    !ParallelRun.HasVerifiedGroupOwner(), "marker without authenticated owner accepted");
                using (var waiter = Start("waiter Studio28 " + Quote(D))) try {
                    Wait("Studio28.waiting");
                    Require(ParallelRun.HasVerifiedGroupOwner(), "failed role hid a verified startup owner without a lease");
                    using (var retained = EventWaitHandle.OpenExisting(ParallelRun.MarkerName("Studio28"))) {
                        KillOwner(waiter);
                        Require(ParallelRun.Active("Studio28") && !ParallelRun.HasVerifiedGroupOwner(),
                            "retained marker authenticated a dead owner");
                    }
                } finally { KillOwner(waiter); }
            }
        }
        static void ForeignOwner(string tag) {
            using (var guard = new ParallelRun("Desktop")) {
                guard.JoinPolicyLease(DifferentPolicy);
                using (var job = StartJob(guard, tag)) try {
                    Put(tag + ".root", ID(job.Root));
                    Put(tag + ".group", ParallelRun.GroupIdentity);
                    Wait(tag + ".stop");
                    job.StopAndConfirm(5000);
                } finally { guard.ClearJob(); }
            }
        }
        static void VerifyForeignCandidates(Process desktop, Process cli) {
            string install = Path.GetDirectoryName(Exe);
            using (var sibling = StartFrom(Path.Combine(install, "ClaudeGuardNative.exe"), "sibling Desktop " + Quote(D)))
                Require(sibling.WaitForExit(8000) && sibling.ExitCode == 0, "same-build Desktop/CLI sibling identity differed");
            using (var build = StartFrom(Path.Combine(install, "ClaudeGuardNative-fixture-x64.exe"), "foreign build " + Quote(D)))
            using (var directory = StartFrom(Path.Combine(install, "foreign-install", "ClaudeGuardNativeConsole.exe"), "foreign directory " + Quote(D)))
            try {
                Wait("build.group");
                Wait("directory.group");
                string buildGroup = File.ReadAllText(F("build.group"));
                string directoryGroup = File.ReadAllText(F("directory.group"));
                Require(buildGroup != ParallelRun.GroupIdentity && directoryGroup != ParallelRun.GroupIdentity &&
                    buildGroup != directoryGroup, "build and install directory must both affect the peer group");
                using (var foreignBuild = Pin("build.root"))
                using (var foreignDirectory = Pin("directory.root")) {
                    Require(Observe(desktop, cli) == "Desktop", "foreign active owners contaminated a valid local batch");
                    Require(Observe(desktop, foreignBuild) == "Unknown" && Observe(desktop, foreignDirectory) == "Unknown",
                        "foreign active jobs were accepted as local members");
                }
                Mark("build.stop");
                Mark("directory.stop");
                Require(build.WaitForExit(8000) && build.ExitCode == 0 && directory.WaitForExit(8000) && directory.ExitCode == 0,
                    "foreign fixture did not finish cleanly");
            } finally { KillOwner(directory); KillOwner(build); }
        }
        static void StopOwner(string role, Process guard, Process root, Process child) {
            Mark(role + ".stop");
            Wait(role + ".confirmed");
            Require(root.WaitForExit(5000) && child.WaitForExit(5000), role + " tree still alive");
            Require(guard.WaitForExit(5000) && guard.ExitCode == 0, role + " guard exit");
        }
        static void KillOwner(Process p) {
            if (!p.HasExited) p.Kill();
            p.WaitForExit(5000);
        }
        static int Main(string[] a){
            try{
                Exe=Process.GetCurrentProcess().MainModule.FileName;
                if(a.Length<3)throw new ArgumentException("mode role folder");
                string mode=a[0],role=a[1];D=a[2];Directory.CreateDirectory(D);
                if(mode=="child"){using(var c=Process.GetCurrentProcess())Put(role+".child",ID(c));Thread.Sleep(50000);return 0;}
                if(mode=="member"){using(var c=Start("child "+role+" "+Quote(D)))c.WaitForExit(49000);return 0;}
                if(mode=="owner"){Owner(role);return 0;}
                if(mode=="waiter"){Waiter(role);return 0;}
                if(mode=="reclaim"){using(var g=new ParallelRun(role))Require(ParallelRun.Active(role),"slot not reopened");return 0;}
                if(mode=="foreign"){ForeignOwner(role);return 0;}
                if(mode=="sibling"){
                    using(var root=Pin("Desktop.root"))Require(Observe(root)=="Desktop","same-install sibling could not verify Desktop");
                    return 0;
                }
                if(mode!="drive")throw new ArgumentException("unknown fixture mode");
                Require(ParallelRun.CliSlotCount == 32 && ParallelRun.CliRole(0) == "Studio" &&
                    ParallelRun.CliRole(31) == "Studio31", "CLI slot names");
                VerifyGroupOwner();
                using(var desktop=Start("owner Desktop "+Quote(D)))
                using(var studio=Start("owner Studio "+Quote(D)))
                using(var next=Start("owner Studio1 "+Quote(D)))
                using(var last=Start("owner Studio31 "+Quote(D)))
                using(var waiter=Start("waiter Studio30 "+Quote(D)))
                try{
                    using (var pending = Pin("Studio31.suspended")) {
                        Require(ParallelRun.ConfirmStudioMember(pending.Id, Born(pending)) &&
                            !File.Exists(F("Studio31.child")), "the production CLI root was exposed before its job was published");
                        Wait("Desktop.suspended-checked");
                    }
                    Mark("Studio31.resume");
                    using(var d=Pin("Desktop.root"))using(var dc=Pin("Desktop.child"))
                    using(var s=Pin("Studio.root"))using(var sc=Pin("Studio.child"))
                    using(var n=Pin("Studio1.root"))using(var nc=Pin("Studio1.child"))
                    using(var l=Pin("Studio31.root"))using(var lc=Pin("Studio31.child")){
                        Wait("Studio30.waiting");
                        string[] roles = { "Desktop", "Studio", "Studio1", "Studio31" };
                        Mark("ask");
                        foreach (string ready in roles) Wait(ready + ".checked");
                        using(var me=Process.GetCurrentProcess()){
                            Require(Observe(d,dc)=="Desktop" && Observe(s,sc)=="Studio","single-role observation");
                            Require(Observe(d,s,dc,sc,n,nc,l,lc)=="Desktop","mixed guarded roles not recognized");
                            Require(Observe(n,nc,l,lc)=="Studio","later CLI slots not recognized");
                            Require(Observe(d,me)=="Unknown","unowned process accepted");
                            Require(ParallelRun.ObserveSessionsForUi(new[]{d.Id},new[]{Born(d)-10000000L})=="Unknown","stale identity accepted");
                        }
                        Require(ParallelRun.ConfirmDesktopMember(dc.Id, Born(dc)) &&
                            !ParallelRun.ConfirmDesktopMember(lc.Id, Born(lc)) &&
                            !ParallelRun.ConfirmDesktopMember(dc.Id, Born(dc)-10000000L), "Desktop-specific membership");
                        Require(ParallelRun.ConfirmStudioMember(lc.Id, Born(lc)) &&
                            !ParallelRun.ConfirmStudioMember(dc.Id, Born(dc)), "CLI-specific membership");
                        VerifyForeignCandidates(d, lc);
                        Mark("Studio30.join-policy");Wait("Studio30.policy-ready");Mark("check-mismatched-policy");
                        foreach (string ready in roles) Wait(ready + ".checked-mismatched-policy");
                        Mark("Studio30.stop");Require(waiter.WaitForExit(5000)&&waiter.ExitCode==0,"empty owner exit");
                        if(role=="crash"){studio.Kill();Require(studio.WaitForExit(5000),"owner did not exit");}
                        else StopOwner("Studio",studio,s,sc);
                        Require(s.WaitForExit(5000)&&sc.WaitForExit(5000),"Studio root or grandchild still alive");
                        Require(!d.HasExited && !dc.HasExited && !n.HasExited && !nc.HasExited &&
                            !l.HasExited && !lc.HasExited,"another job affected by an independent CLI stop");
                        if(role=="crash")Require(!File.Exists(F("Studio.confirmed")),"fabricated shutdown receipt");
                        Require(Observe(s,sc)=="Unknown" && Observe(n,nc,l,lc)=="Studio","departed owner observation");
                        using (var reopened=Start("reclaim Studio "+Quote(D)))
                            Require(reopened.WaitForExit(5000)&&reopened.ExitCode==0,"retired CLI slot could not be reclaimed");
                        StopOwner("Studio1",next,n,nc);
                        StopOwner("Desktop",desktop,d,dc);
                        Require(!ParallelRun.DesktopPresentForUi() && ParallelRun.StudioPresentForUi() &&
                            Observe(l,lc)=="Studio","last live CLI slot lost after earlier owners left");
                        StopOwner("Studio31",last,l,lc);
                        Require(!ParallelRun.StudioPresentForUi(),"sibling CLI marker leaked");
                        Console.WriteLine("PASS "+role+" with Desktop and three independent CLI jobs, isolated build/install groups, verified startup owners, crash markers, and released slot reuse");
                    }
                }finally{KillOwner(waiter);KillOwner(last);KillOwner(next);KillOwner(studio);KillOwner(desktop);}
                return 0;
            }catch(Exception e){if(D!=null&&a.Length>=2)File.WriteAllText(Path.Combine(D,a[0]+"-"+a[1]+".error"),e.ToString());Console.Error.WriteLine(e);return 1;}
        }
    }
}
