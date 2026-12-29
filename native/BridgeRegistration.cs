using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace ClaudeGuardNative
{
    // Produce a fragment for an existing client. Never edit the client's file.
    internal static class BridgeRegistration
    {
        private const string PinKey="CLAUDE_GUARD_BRIDGE_BINDING_SHA256";
        private static string Quote(string s)
        {
            if (String.IsNullOrEmpty(s) || s.IndexOfAny(new [] {'\r','\n','\0','"'})>=0)
                throw new InvalidDataException();
            return "\""+s.Replace("\\","\\\\")+"\"";
        }
        private static string Toml(string key,string node,string role,string pin,string caller)
        {
            string name="mcp_servers."+key;
            return "["+name+"]\r\ncommand = "+Quote(node)+"\r\nargs = ["+
                Quote(BridgeInstall.Port)+", "+Quote(role)+"]\r\n["+name+".env]\r\n"+
                PinKey+" = "+Quote(pin)+"\r\n"+(caller==null?"":"ANTIGRAVITY_BRIDGE_CALLER = "+Quote(caller)+"\r\n");
        }
        private static object Entry(string node,string role,string pin,string caller=null)
        {
            var env=new Dictionary<string,string> { {PinKey,pin} };
            if (caller!=null) env.Add("ANTIGRAVITY_BRIDGE_CALLER",caller);
            return new {command=node,args=new[]{BridgeInstall.Port,role},env=env};
        }
        internal static string Format(int index,string node,string pin)
        {
            if (index==0) return Toml("claude-bridge",node,"claude-bridge.mjs",pin,null)+"\r\n"+
                Toml("codex-native-relay",node,"native-relay-companion.mjs",pin,null)+"\r\n"+
                Toml("antigravity-bridge",node,"antigravity-bridge.mjs",pin,"codex");
            var serializer=new JavaScriptSerializer();
            if(index==3)return serializer.Serialize(new {command=node,
                args=new[]{BridgeInstall.Port,"antigravity-sidecar.mjs"},restart_policy="on-failure",display_name="Claude Guard Bridge"});
            var servers=new Dictionary<string,object>();
            if(index==1) {
                servers.Add("codex-bridge",Entry(node,"index.mjs",pin));
                servers.Add("antigravity-bridge",Entry(node,"antigravity-bridge.mjs",pin,"claude"));
            } else if(index==2) servers.Add("agent-bridge",Entry(node,"antigravity-outbound-bridge.mjs",pin));
            else throw new ArgumentOutOfRangeException("index");
            return serializer.Serialize(new {mcpServers=servers});
        }
        internal static string Get(int index)
        {
            if(!BridgeInstall.Configured)throw new InvalidOperationException();
            string pin;
            using(var input=new FileStream(BridgeInstall.Binding,FileMode.Open,FileAccess.Read,FileShare.Read))
            {
                if(input.Length<=0 || input.Length>65536)throw new InvalidDataException();
                pin=BridgeBundle.Hash(input);
            }
            var options=BridgeInstall.Load();
            return Format(index,options.Node,pin);
        }
    }
}
