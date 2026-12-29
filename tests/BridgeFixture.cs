// Isolated release fixture. Compile with the same Bridge classes and resources.
// It has no Guard launch code, cannot perform a client launch and never uses
// the installed profile. The caller supplies isolated absolute data folders.
using System;
using System.IO;
using System.Threading;
using System.Reflection;
using System.Diagnostics;
namespace ClaudeGuardNative
{
    internal static class BridgePaths
    {
        internal static string Profile { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Sample Profile"); } }
    }
    internal static class GuardEngine { internal const string VersionText="2.1.33"; }
    internal static class BridgeFixture
    {
        private static void Verify(bool ok) { if(!ok)throw new InvalidOperationException(); }
        private static void Notify(BridgeView v)
        {
            Console.WriteLine("STATE {0} {1} {2} {3} {4} {5} {6} {7} {8}",v.State,v.Reason,v.Clients,
                v.Processes,v.Active,v.Codex,v.Claude,v.Antigravity,v.PrivateBytes);
        }
        private static int Main(string[] args)
        {
            string stage="arguments";
            try
            {
                if(args.Length!=3 || args[0]!="--offline-fixture")return 2;
                var dir=AppDomain.CurrentDomain.BaseDirectory;
                string home=Path.Combine(dir,"Empty Codex");
                Verify(Directory.Exists(home)&&Directory.GetFileSystemEntries(home).Length==0);
                Verify(!Directory.Exists(BridgePaths.Profile));
                stage="limits";
                Verify(!BridgeWorkers.RoomToStart(new ResourceSnapshot {Pressure=true,AvailablePhysical=8096000000,Commit=1,CommitLimit=8192000000}));
                Verify(!BridgeWorkers.RoomToStart(new ResourceSnapshot {AvailablePhysical=1024,Commit=1,CommitLimit=8192000000}));
                Verify(!BridgeWorkers.RoomToStart(new ResourceSnapshot {AvailablePhysical=8096000000,Commit=8191999999,CommitLimit=8192000000}));
                Verify(BridgeWorkers.RoomToStart(new ResourceSnapshot {AvailablePhysical=8096000000,Commit=1,CommitLimit=8192000000}));
                stage="settings";
                Verify(!BridgeInstall.PreferenceEnabled());
                var value=new BridgeOptions {Node=args[1],Python=args[2],CodexHome=home,Cli="",Blocked=new string[]{Path.Combine(dir,"Hidden")}};
                BridgeInstall.Configure(value);
                stage="registration";
                for(int i=0;i<4;i++){
                    var entry=BridgeRegistration.Get(i);
                    Verify(entry.Contains("BridgePort.mjs")&&entry.Contains("node.exe"));
                }
                stage="controller";
                using(var control=new BridgeController(Notify)){
                    Console.WriteLine("READY");
                    string line;
                    while((line=Console.ReadLine())!=null){
                        if(line=="start")control.Set(true);
                        else if(line=="stop")control.Set(false);
                        else if(line=="refresh")control.Refresh();
                        else if(line=="finish"){
                            Verify(!BridgeInstall.PreferenceEnabled());
                            Verify(BridgeWorkers.Check()=="ok");
                            Console.WriteLine("EMPTY");return 0;
                        } else return 3;
                    }
                }
                return 4;
            }
            catch(Exception ex)
            {
                Console.Error.WriteLine("Fixture error in "+stage+" ("+ex.GetType().Name+")");
                Console.Error.WriteLine(ex.StackTrace);
                return 5;
            }
        }
    }
}
