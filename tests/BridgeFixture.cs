// Isolated release fixture. Compile with the same Bridge classes and resources.
// It has no Guard launch code, cannot perform a client launch and never uses
// the installed profile. The caller supplies isolated absolute data folders.
using System;
using System.IO;
using System.Threading;
using System.Web.Script.Serialization;
using System.Collections.Generic;
namespace ClaudeGuardNative
{
    internal static class BridgePaths
    {
        internal static string Profile { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Sample Profile"); } }
    }
    internal static class GuardEngine { internal const string VersionText="2.1.36"; }
    internal static class BridgeFixture
    {
        private static void Verify(bool ok) { if(!ok)throw new InvalidOperationException(); }
        private static void Notify(BridgeView v)
        {
            Console.WriteLine("STATE {0} {1} {2} {3} {4} {5} {6} {7} {8}",v.State,v.Reason,v.Clients,
                v.Processes,v.Active,v.Codex,v.Claude,v.Antigravity,v.PrivateBytes);
        }
        private static void Registration(int index,string entry,string node,string python,string pin)
        {
            const string key="CLAUDE_GUARD_BRIDGE_BINDING_SHA256";
            if(index==0)
            {
                Verify(entry.StartsWith("[mcp_servers.mcp-bridge]\r\n") &&
                    entry.Contains(python.Replace("\\","\\\\")) && entry.Contains(BridgeInstall.Host.Replace("\\","\\\\")) &&
                    entry.Contains("\"codex\"]") && entry.Contains(key+" = \""+pin+"\"") && !entry.Contains("BridgePort.mjs"));
                return;
            }
            var json=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(entry);
            if(index!=3)
            {
                var servers=(Dictionary<string,object>)json["mcpServers"];
                if(index==1)
                {
                    Verify(servers.Count==2 && servers.ContainsKey("codex-bridge") && servers.ContainsKey("antigravity-bridge"));
                    foreach(var row in servers)
                    {
                        var value=(Dictionary<string,object>)row.Value;
                        var inputs=(System.Collections.IList)value["args"];
                        Verify((string)value["command"]==node && inputs.Count==2 && (string)inputs[0]==BridgeInstall.Port &&
                            (string)inputs[1]==(row.Key=="codex-bridge"?"index.mjs":"antigravity-bridge.mjs"));
                        Verify((string)((Dictionary<string,object>)value["env"])[key]==pin);
                    }
                    return;
                }
                Verify(servers.Count==1);
                json=(Dictionary<string,object>)servers["agent-bridge"];
                Verify((string)((Dictionary<string,object>)json["env"])[key]==pin);
            }
            else Verify((string)json["restart_policy"]=="on-failure" && !json.ContainsKey("env"));
            var args=(System.Collections.IList)json["args"];
            string[] expected={"-I","-B","-S","-X","utf8",BridgeInstall.Host,index==2?"antigravity":"receiver"};
            Verify((string)json["command"]==python && args.Count==expected.Length);
            for(int i=0;i<args.Count;i++)Verify((string)args[i]==expected[i]);
        }
        private static void ControllerCheck()
        {
            Verify(!Directory.Exists(BridgePaths.Profile) && !BridgeInstall.Configured && !BridgeInstall.PreferenceEnabled());
            const string live="BRIDGE4 on 2 4 0 1000 0 0 2 ok 900 1 1 60 1 1";
            const string off="BRIDGE4 off 0 0 0 0 0 0 0 ok 0 0 0 60 0 0";
            var ready=BridgeView.Parse(live);
            var gate=BridgeView.Parse(live.Replace("60 1 1","60 1 0"));
            var receiver=BridgeView.Parse(live.Replace("60 1 1","60 0 1"));
            Verify(ready.AntigravityReady && !ready.Partial && gate.Partial && receiver.Partial);
            Verify(!ready.SameDisplay(gate) && !receiver.SameDisplay(gate));
            foreach(var invalid in new[]{live.Replace("60 1 1","60 1 2"), live.Replace("60 1 1","60 2 1"),
                off.Replace("60 0 0","60 0 1"),live.Replace("BRIDGE4","BRIDGE3"),live+" "})
            {
                try { BridgeView.Parse(invalid); throw new InvalidOperationException(); }
                catch(FormatException) { }
            }
            Verify(BridgeController.RetrySeconds(0)==1 && BridgeController.RetrySeconds(100)==32);
            var lifecycle=new BridgeLifecycle(0);
            lifecycle.Read(live,1);lifecycle.RequestStop();lifecycle.Read(off,2);
            Verify(lifecycle.Finish(0,true,false).State=="off" && lifecycle.Finish(0,false,false).State=="attention");
            Verify(BridgeWorkers.IsEntry(BridgeInstall.Host) && !BridgeWorkers.IsEntry(BridgeInstall.Host,false));
            Verify(BridgeWorkers.IsEntry(BridgeInstall.Port,false) && BridgeWorkers.IsEntry(BridgeInstall.Controller,false));
            var profile=BridgePaths.Profile;
            string node=Path.Combine(profile,"node.exe"),python=Path.Combine(profile,"python.exe"),pin=new string('a',64);
            for(int i=0;i<4;i++)Registration(i,BridgeRegistration.Format(i,node,python,pin),node,python,pin);
            using(var eventOff=new ManualResetEventSlim())
            using(var control=new BridgeController(v=>{if(v.State=="off")eventOff.Set();}))
            {
                control.Restore();
                Verify(eventOff.Wait(4000));
                control.Set(true);
                Verify(!BridgeInstall.PreferenceEnabled() && !Directory.Exists(profile));
            }
        }
        private static int Main(string[] args)
        {
            string stage="arguments";
            try
            {
                stage="dry";
                ControllerCheck();
                if(args.Length==1 && args[0]=="--controller-check"){Console.WriteLine("CONTROLLER OK");return 0;}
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
                string pin;
                using(var input=File.OpenRead(BridgeInstall.Binding))pin=BridgeBundle.Hash(input);
                for(int i=0;i<4;i++)Registration(i,BridgeRegistration.Get(i),args[1],args[2],pin);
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
