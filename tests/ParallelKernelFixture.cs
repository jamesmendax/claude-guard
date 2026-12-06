using System;
using System.IO;
using System.Diagnostics;
using System.Threading;
using System.Collections.Generic;
namespace ClaudeGuardNative {
    // Compiled only as an inert test binary with GUARD_PARALLEL_TEST. Never calls GuardEngine or changes Windows settings.
    static class GuardEngine {internal const string VersionText="fixture";}
    class ParallelKernelFixture {
        static string D,Exe;
        static string F(string s){return Path.Combine(D,s);}
        static void Wait(string s){var t=Stopwatch.StartNew();while(!File.Exists(F(s))){if(t.ElapsedMilliseconds>24000)throw new Exception("Fixture timed out: "+s);Thread.Sleep(20);}}
        static void Put(string s,string v){File.WriteAllText(F(s+".stage"),v);File.Move(F(s+".stage"),F(s));}
        static Process Start(string args){var si=new ProcessStartInfo(Exe,args){UseShellExecute=false,CreateNoWindow=true}; return Process.Start(si);}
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
        static void Owner(string role){
            string other=role=="Studio"?"Desktop":"Studio", fp=new String('A',64);
            using(var g=new ParallelRun(role))using(var j=new CliProcessJob()){
                g.JoinPolicyLease(fp);g.SetJob(j);
                j.StartSuspended(Exe,"member "+role+" "+Quote(D),D,false);j.Resume();
                Put(role+".root",ID(j.Root));Wait(role+".child");
                Wait(other+".root");Wait(other+".child");Wait("ask");
                using(var p=Pin(other+".root"))using(var c=Pin(other+".child"))using(var mine=Pin(role+".child")){
                    Require(g.PeerSharesPolicy && g.PolicyMatches(fp) && !g.PolicyMatches(new String('B',64)),"policy fingerprint");
                    Require(g.PeerOwns(p.Id,Born(p))&&g.PeerOwns(c.Id,Born(c)),"cross-process job proof");
                    Require(!g.PeerOwns(c.Id,Born(c)-10000000L),"wrong birth accepted");
                    Require(!g.PeerOwns(mine.Id,Born(mine))&&g.Mine(mine.Id,Born(mine)),"cross-owned process");
                    Mark(role+".checked");
                }
                // Separate, bounded acknowledgments. A worker crash must not synthesize a stop receipt.
                Wait(role+".stop");j.StopAndConfirm(5000);Mark(role+".confirmed");
                g.LeavePolicyLease();
            }
        }
        static int Main(string[] a){
            try{
                Exe=Process.GetCurrentProcess().MainModule.FileName;
                if(a.Length<3)throw new ArgumentException("mode role folder");
                string mode=a[0],role=a[1];D=a[2];Directory.CreateDirectory(D);
                if(mode=="child"){using(var c=Process.GetCurrentProcess())Put(role+".child",ID(c));Thread.Sleep(50000);return 0;}
                if(mode=="member"){using(var c=Start("child "+role+" "+Quote(D)))c.WaitForExit(49000);return 0;}
                if(mode=="owner"){Owner(role);return 0;}
                if(mode=="wrong-build"){
                    using(var root=Pin("Desktop.root"))Require(Observe(root)=="Unknown","different build accepted");
                    return 0;
                }
                if(mode!="drive")throw new ArgumentException("unknown fixture mode");
                string marker=@"Local\GuardReviewLease_"+new Guid(Environment.GetEnvironmentVariable("GUARD_REVIEW_NAMESPACE")).ToString("N")+"Desktop";
                using(var hint=new EventWaitHandle(true,EventResetMode.ManualReset,marker))
                using(var me=Process.GetCurrentProcess())
                    Require(ParallelRun.DesktopPresentForUi() && Observe(me)=="Unknown","marker without authenticated owner accepted");
                using(var desktop=Start("owner Desktop "+Quote(D)))using(var studio=Start("owner Studio "+Quote(D)))
                try{
                    using(var d=Pin("Desktop.root"))using(var dc=Pin("Desktop.child"))using(var s=Pin("Studio.root"))using(var sc=Pin("Studio.child")){
                        Mark("ask");Wait("Desktop.checked");Wait("Studio.checked");
                        using(var me=Process.GetCurrentProcess()){
                            Require(Observe(d,dc)=="Desktop" && Observe(s,sc)=="Studio","single-role observation");
                            Require(Observe(d,s,dc,sc)=="Desktop","mixed guarded roles not recognized");
                            Require(Observe(d,me)=="Unknown","unowned process accepted");
                            Require(ParallelRun.ObserveSessionsForUi(new[]{d.Id},new[]{Born(d)-10000000L})=="Unknown","stale identity accepted");
                        }
                        var wrongInfo=new ProcessStartInfo(Path.Combine(Path.GetDirectoryName(Exe),"ClaudeGuardNative.exe"),
                            "wrong-build Desktop "+Quote(D)){UseShellExecute=false,CreateNoWindow=true};
                        using(var wrong=Process.Start(wrongInfo))Require(wrong.WaitForExit(8000)&&wrong.ExitCode==0,"wrong-build observer");
                        if(role=="crash"){studio.Kill();Require(studio.WaitForExit(5000),"owner did not exit");}
                        else{Mark("Studio.stop");Wait("Studio.confirmed");}
                        Require(s.WaitForExit(5000)&&sc.WaitForExit(5000),"Studio root or grandchild still alive");
                        Require(!d.HasExited && !dc.HasExited,"Desktop affected by independent Studio stop");
                        if(role=="crash")Require(!File.Exists(F("Studio.confirmed")),"fabricated shutdown receipt");
                        Mark("Desktop.stop");Wait("Desktop.confirmed");Require(d.WaitForExit(5000)&&dc.WaitForExit(5000),"Desktop tree still alive");
                        Require(desktop.WaitForExit(5000)&&desktop.ExitCode==0,"Desktop guard exit");if(role!="crash")Require(studio.WaitForExit(5000)&&studio.ExitCode==0,"Studio guard exit");
                        Console.WriteLine("PASS "+role+" authenticated membership, both descendants, stale birth rejection, policy mismatch, separate close; independently pinned process handles signaled");
                    }
                }finally{if(!studio.HasExited)studio.Kill();if(!desktop.HasExited)desktop.Kill();}
                return 0;
            }catch(Exception e){if(D!=null&&a.Length>=2)File.WriteAllText(Path.Combine(D,a[0]+"-"+a[1]+".error"),e.ToString());Console.Error.WriteLine(e);return 1;}
        }
    }
}
