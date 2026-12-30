using System;
using System.Collections.Generic;
using System.IO;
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
        private static string[] HostArguments(string role)
        {
            return new[] {"-I","-B","-S","-X","utf8",BridgeInstall.Host,role};
        }
        private static string Codex(string python,string pin)
        {
            const string name = "mcp_servers.mcp-bridge";
            return "["+name+"]\r\ncommand = "+Quote(python)+"\r\nargs = ["+
                String.Join(", ",Array.ConvertAll(HostArguments("codex"),Quote))+"]\r\n["+
                name+".env]\r\n"+PinKey+" = "+Quote(pin)+"\r\n";
        }
        private static object Entry(string node,string role,string pin,string caller=null)
        {
            var env=new Dictionary<string,string> { {PinKey,pin} };
            if (caller!=null) env.Add("ANTIGRAVITY_BRIDGE_CALLER",caller);
            return new {command=node,args=new[]{BridgeInstall.Port,role},env=env};
        }
        internal static string Format(int index,string node,string pin)
        {
            return Format(index,node,BridgeInstall.Load().Python,pin);
        }
        internal static string Format(int index,string node,string python,string pin)
        {
            if (index<0 || index>3) throw new ArgumentOutOfRangeException("index");
            if (String.IsNullOrEmpty(pin) ||
                !System.Text.RegularExpressions.Regex.IsMatch(pin,@"\A[0-9a-f]{64}\z"))
                throw new InvalidDataException();
            if (index == 0) return Codex(python,pin);
            var serializer = new JavaScriptSerializer();
            if (index != 1 && String.IsNullOrEmpty(python)) throw new InvalidDataException();
            // Antigravity supplies the native environment only to its own sidecar.
            if (index == 3) return serializer.Serialize(new {command=python,
                args=HostArguments("receiver"), restart_policy="on-failure", display_name="Claude Guard Bridge"});
            var servers = new Dictionary<string,object>();
            if (index == 1)
            {
                if (String.IsNullOrEmpty(node)) throw new InvalidDataException();
                servers.Add("codex-bridge",Entry(node,"index.mjs",pin));
                servers.Add("antigravity-bridge",Entry(node,"antigravity-bridge.mjs",pin,"claude"));
            }
            else
            {
                servers.Add("agent-bridge",new { command=python,args=HostArguments("antigravity"),
                    env=new Dictionary<string,string> { {PinKey,pin} } });
            }
            return serializer.Serialize(new {mcpServers=servers});
        }
        internal static string Get(int index)
        {
            string pin;
            var options = BridgeInstall.Registration(out pin);
            return Format(index,options.Node,options.Python,pin);
        }
    }
}
