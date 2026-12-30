using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    internal sealed class BridgeOptions
    {
        public string Node { get; set; }
        public string Python { get; set; }
        public string Cli { get; set; }
        public string CodexHome { get; set; }
        public string[] Blocked { get; set; }
        public string NodeHash { get; set; }
        public string PythonHash { get; set; }
        public string CliHash { get; set; }
        public string Channel { get; set; }

        internal static BridgeOptions Defaults()
        {
            return new BridgeOptions {
                Node = "", Python = "", Cli = "", Blocked = new string[0],
                CodexHome = Environment.GetEnvironmentVariable("CODEX_HOME") ??
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".codex")
            };
        }
    }

    internal sealed class BridgeInstall : IDisposable
    {
        internal static string Root { get { return BridgePaths.Profile; } }
        internal static string Package { get { return Path.Combine(Root,"Runtime"); } }
        internal static string Controller { get { return Path.Combine(Package,@"src\desktop_resident.py"); } }
        internal static string Host { get { return Path.Combine(Package,@"src\BridgeHost.py"); } }
        internal static string Port { get { return Path.Combine(Package,"BridgePort.mjs"); } }
        internal static string Temp { get { return Path.Combine(Root,"State"); } }
        private static string Preference { get { return Path.Combine(Root,"Enabled"); } }
        private static string Configuration { get { return Path.Combine(Root,"Settings.json"); } }
        internal static string Binding { get { return Path.Combine(Package,"binding.json"); } }
        private readonly List<FileStream> locks = new List<FileStream>();
        private static readonly object configure = new object();
        private BridgeOptions current;
        private string digest;
        // A missing Windows profile must not prevent Guard from opening.
        // Never fall back to a relative path or infer consent to use another folder.
        internal static bool Configured
        {
            get
            {
                try { return File.Exists(Configuration); }
                catch (IOException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
                catch (System.Security.SecurityException) { return false; }
                catch (ArgumentException) { return false; }
            }
        }
        internal string BindingHash { get { return digest; } }
        [StructLayout(LayoutKind.Sequential)]
        private struct Meta
        {
            internal uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh, WriteLow, WriteHigh,
                Device, BytesHigh, BytesLow, Links, IndexHigh, IndexLow;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out Meta data);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder target, uint count, uint flags);

        private static void Require(bool ok)
        {
            if (!ok) throw new InvalidDataException("MCP Bridge installation check failed.");
        }

        private static void CleanName(string path)
        {
            Require(!String.IsNullOrEmpty(path) && Path.IsPathRooted(path) && path.Length >= 3 && path[1] == ':' &&
                path[2] == '\\' && path == Path.GetFullPath(path) && path.IndexOf(':',2) == -1 &&
                path.IndexOfAny(new [] {';', '"','\r','\n','\0'}) < 0 &&
                new DriveInfo(Path.GetPathRoot(path)).DriveType == DriveType.Fixed);
            foreach (var part in path.Substring(3).Split('\\'))
                Require(!part.EndsWith(".") && !part.EndsWith(" "));
        }
        private static void DirectoryOnly(string path)
        {
            CleanName(path);
            for (var d = new DirectoryInfo(path); d != null; d = d.Parent)
                Require(d.Exists && (d.Attributes & FileAttributes.ReparsePoint) == 0);
        }
        private static void Prepare(string target)
        {
            CleanName(target);
            Require(target == Root || target.StartsWith(Root + "\\", StringComparison.OrdinalIgnoreCase));
            var missing = new Stack<string>();
            var d = new DirectoryInfo(target);
            while (!d.Exists) { missing.Push(d.FullName); d=d.Parent; Require(d!=null); }
            DirectoryOnly(d.FullName);
            while (missing.Count>0)
            {
                string next=missing.Pop();
                Directory.CreateDirectory(next);
                DirectoryOnly(next);
            }
        }
        private static void SameFile(FileStream stream, string path)
        {
            Meta info;
            var resolved = new StringBuilder(1024);
            uint length = GetFinalPathNameByHandle(stream.SafeFileHandle, resolved, (uint)resolved.Capacity, 0);
            Require(length != 0 && length < resolved.Capacity &&
                String.Equals(resolved.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase));
            Require(GetFileInformationByHandle(stream.SafeFileHandle, out info) && info.Links == 1 &&
                (info.Attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0);
        }

        private static FileStream OpenRead(string path)
        {
            CleanName(path);DirectoryOnly(Path.GetDirectoryName(path));
            Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0);
            var stream = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            try { SameFile(stream,path); return stream; }
            catch { stream.Dispose(); throw; }
        }
        private FileStream Hold(string path)
        {
            var file = OpenRead(path); locks.Add(file); return file;
        }
        private static byte[] Bytes(Stream file)
        {
            Require(file.Length > 0 && file.Length <= 65536);
            using (var result=new MemoryStream()) { file.CopyTo(result); return result.ToArray(); }
        }
        private static void WriteNew(string target,byte[] data)
        {
            CleanName(target);
            DirectoryOnly(Path.GetDirectoryName(target));
            using (var file = new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {
                SameFile(file,target); file.Write(data,0,data.Length); file.Flush(true); SameFile(file,target);
            }
        }
        private static void Save(string target, byte[] data)
        {
            Require(target==Configuration || target==Binding);
            Require(data.Length>0&&data.Length<=65536);
            lock(configure)
            {
                Prepare(Path.GetDirectoryName(target));
                if (File.Exists(target)) using (var prior = OpenRead(target))
                {
                    Require(prior.Length<=65536);
                    if (prior.Length == data.Length && BridgeBundle.Hash(prior)==BridgeBundle.Hash(data)) return;
                }
                string stage=Path.Combine(Root,"Save-"+Guid.NewGuid().ToString("N")+".tmp");
                WriteNew(stage,data);
                try {
                    if (File.Exists(target)) File.Replace(stage,target,null);
                    else File.Move(stage,target);
                    using (var saved=OpenRead(target)) Require(BridgeBundle.Hash(saved)==BridgeBundle.Hash(data));
                }
                finally { if (File.Exists(stage)) File.Delete(stage); }
            }
        }
        // The app transports briefly sample this byte. Give a reader a chance
        // to release its handle without a timer, a sleep or a queued late write.
        private static FileStream OpenPreference(bool write, bool savingOff)
        {
            const int sharing = unchecked((int)0x80070020), locked = unchecked((int)0x80070021);
            for (int attempt = 0; ; attempt++)
            {
                DirectoryOnly(Path.GetDirectoryName(Preference));
                if (File.Exists(Preference)) Require((File.GetAttributes(Preference) & FileAttributes.ReparsePoint) == 0);
                try
                {
                    return write
                        ? File.Open(Preference, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)
                        : File.Open(Preference, FileMode.Open, FileAccess.Read, FileShare.Read);
                }
                catch (IOException error)
                {
                    if (!savingOff || attempt >= 5 || (error.HResult != sharing && error.HResult != locked))
                        throw;
                    System.Threading.Thread.Yield();
                }
            }
        }
        private static bool ReadPreference(bool savingOff)
        {
            using (var file = OpenPreference(false, savingOff))
            {
                SameFile(file, Preference);
                Require(file.Length == 1);
                int value = file.ReadByte();
                Require(value == '0' || value == '1');
                return value == '1';
            }
        }
        internal static bool PreferenceEnabled()
        {
            if (!Configured) return false;
            try { return ReadPreference(false); }
            catch (FileNotFoundException) { return false; }
        }
        internal static void SavePreference(bool enabled)
        {
            if (enabled) Require(Configured);
            using (var file = OpenPreference(true, !enabled))
            {
                SameFile(file, Preference);
                Require(file.Length <= 1);
                if (file.Length != 0)
                {
                    int old = file.ReadByte();
                    Require(old == '0' || old == '1');
                    file.Position = 0;
                }
                file.WriteByte((byte)(enabled ? '1' : '0'));
                file.Flush(true);
                SameFile(file, Preference);
            }
            // Never replay a write or flush. Read back the actual persisted byte.
            Require(ReadPreference(!enabled) == enabled);
        }
        private static JavaScriptSerializer Json() { return new JavaScriptSerializer { MaxJsonLength=65536,RecursionLimit=12 }; }
        internal static BridgeOptions Load()
        {
            if (!Configured) return BridgeOptions.Defaults();
            using (var file=OpenRead(Configuration)) return Json().Deserialize<BridgeOptions>(BridgeBundle.Utf8.GetString(Bytes(file)));
        }
        internal static BridgeOptions Registration(out string pin)
        {
            Require(Configured);
            using (var settings = OpenRead(Configuration))
            using (var input = OpenRead(Binding))
            {
                var options = Json().Deserialize<BridgeOptions>(BridgeBundle.Utf8.GetString(Bytes(settings)));
                byte[] raw = Bytes(input);
                var receipt = Json().Deserialize<Dictionary<string,object>>(BridgeBundle.Utf8.GetString(raw));
                Require(options != null && (string)receipt["version"] == GuardEngine.VersionText &&
                    (string)receipt["node"] == options.Node && (string)receipt["python"] == options.Python &&
                    (string)receipt["nodeSha256"] == options.NodeHash && (string)receipt["pythonSha256"] == options.PythonHash &&
                    (string)receipt["channel"] == options.Channel && (string)receipt["codexHome"] == options.CodexHome);
                CleanName(options.Node);
                CleanName(options.Python);
                pin = BridgeBundle.Hash(raw);
                return options;
            }
        }
        private string Executable(string path,string expected)
        {
            Require(String.Equals(Path.GetFileName(path),expected,StringComparison.OrdinalIgnoreCase));
            var stream=Hold(path);
            Require(stream.Length>=512 && stream.Length<=536870912);
            var reader = new BinaryReader(stream,Encoding.ASCII,true);
            Require(reader.ReadUInt16()==0x5a4d);
            stream.Position=60;
            int off=reader.ReadInt32();Require(off>0 && off<stream.Length-6);
            stream.Position=off;
            Require(reader.ReadUInt32()==0x4550 && reader.ReadUInt16()==0x8664);
            stream.Position=0;
            return BridgeBundle.Hash(stream);
        }
        private void CheckOptions(BridgeOptions options,bool enrolling)
        {
            Require(options!=null && options.Blocked!=null && options.Blocked.Length<=64);
            DirectoryOnly(options.CodexHome);
            Require(options.CodexHome.Length>3);
            foreach(string folder in options.Blocked){DirectoryOnly(folder);Require(folder.Length>3);}
            string node=Executable(options.Node,"node.exe"),python=Executable(options.Python,"python.exe");
            string cli=String.IsNullOrEmpty(options.Cli)?"":Executable(options.Cli,"claude.exe");
            if(enrolling)
            {
                var n=FileVersionInfo.GetVersionInfo(options.Node);
                var py=FileVersionInfo.GetVersionInfo(options.Python);
                Require((n.FileMajorPart>22 || (n.FileMajorPart==22 && n.FileMinorPart>=13)) &&
                    py.FileMajorPart==3 && py.FileMinorPart>=11);
                options.NodeHash=node;options.PythonHash=python;options.CliHash=cli;
                options.Channel="ClaudeGuardBridge-"+Guid.NewGuid().ToString("N");
            }
            Require(options.NodeHash==node && options.PythonHash==python && options.CliHash==cli &&
                System.Text.RegularExpressions.Regex.IsMatch(options.Channel,@"\AClaudeGuardBridge-[a-f0-9]{32}\z"));
        }
        internal static void Configure(BridgeOptions options)
        {
            lock(configure)
            {
                Require(!PreferenceEnabled());
                using(var install=new BridgeInstall())
                {
                    install.CheckOptions(options,true);
                    install.Materialize(options);
                    // A replacement profile cannot inherit a stale opt-in.
                    SavePreference(false);
                    Save(Configuration,BridgeBundle.Utf8.GetBytes(Json().Serialize(options)));
                }
            }
        }
        private void Materialize(BridgeOptions options)
        {
            Prepare(Package);Prepare(Temp);
            string gui=typeof(BridgeInstall).Assembly.Location;
            bool portable=String.Equals(Path.GetFileName(gui),"ClaudeGuardNative-"+GuardEngine.VersionText+"-x64.exe",StringComparison.OrdinalIgnoreCase);
            string console=Path.Combine(Path.GetDirectoryName(gui),portable?
                "ClaudeGuardNativeConsole-"+GuardEngine.VersionText+"-x64.exe":"ClaudeGuardNativeConsole.exe");
            string desktopHash=BridgeBundle.Hash(Hold(gui)),consoleHash=BridgeBundle.Hash(Hold(console));
            Require(BridgeBundle.Utf8.GetString(BridgeBundle.Resource("GuardBridgeConsole.sha256"))==consoleHash);
            string bundleHash;
            var payload=BridgeBundle.Payload(out bundleHash);
            var helpers=new Dictionary<string,string>(StringComparer.Ordinal);
            foreach(string name in BridgeBundle.Helpers)helpers.Add(name,BridgeBundle.Hash(payload[Path.Combine("src",name)]));
            foreach(var item in payload)
            {
                string path=Path.Combine(Package,item.Key);
                Prepare(Path.GetDirectoryName(path));
                if(!File.Exists(path))WriteNew(path,item.Value);
                var file=Hold(path);
                Require(file.Length==item.Value.Length&&BridgeBundle.Hash(file)==BridgeBundle.Hash(item.Value));
            }
            foreach(string folder in new[]{Package,Path.Combine(Package,"src"),Path.Combine(Package,"vendor")})
            {
                DirectoryOnly(folder);
                foreach(var path in Directory.EnumerateFileSystemEntries(folder))
                {
                    string key=path.Substring(Package.Length+1);
                    if (key=="src"||key=="vendor") {DirectoryOnly(path);continue;}
                    Require(path==Binding || payload.ContainsKey(key));
                }
            }
            var receipt=new {
                schema=1, version=GuardEngine.VersionText, desktop=gui, desktopSha256=desktopHash,
                console=console, consoleSha256=consoleHash, python=options.Python,pythonSha256=options.PythonHash,
                node=options.Node,nodeSha256=options.NodeHash,cli=options.Cli??"",cliSha256=options.CliHash,
                channel=options.Channel, excludedProjects=options.Blocked, codexHome=options.CodexHome,state=Temp,
                helperHashes=helpers,bundleSha256=bundleHash,portSha256=BridgeBundle.Hash(payload["BridgePort.mjs"])
            };
            byte[] encoded=BridgeBundle.Utf8.GetBytes(Json().Serialize(receipt));
            Save(Binding,encoded);
            digest=BridgeBundle.Hash(Hold(Binding));
            Require(digest==BridgeBundle.Hash(encoded));current=options;
        }
        internal void Verify()
        {
            lock(configure)
            {
                var options=Json().Deserialize<BridgeOptions>(BridgeBundle.Utf8.GetString(Bytes(Hold(Configuration))));
                CheckOptions(options,false);
                Materialize(options);
            }
        }
        internal ProcessStartInfo StartInfo()
        {
            Require(current!=null && !String.IsNullOrEmpty(digest));
            var spec = new ProcessStartInfo(current.Python,"-I -B -S -X utf8 \""+Controller+"\" --managed");
            spec.WorkingDirectory=Package;
            spec.UseShellExecute=false;spec.CreateNoWindow=true;
            spec.RedirectStandardInput=spec.RedirectStandardOutput=spec.RedirectStandardError=true;
            var env=spec.EnvironmentVariables;
            env.Clear();
            env["SystemRoot"]=env["WINDIR"]=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            env["PATH"]=Path.GetDirectoryName(current.Python)+";"+Environment.SystemDirectory;
            env["TEMP"]=env["TMP"]=env["TMPDIR"]=env["XDG_CACHE_HOME"]=Temp;
            env["LOCALAPPDATA"]=env["APPDATA"]=env["HOME"]=env["USERPROFILE"]=Temp;
            env["NODE_DISABLE_COMPILE_CACHE"]=env["PYTHONDONTWRITEBYTECODE"]="1";
            env["CLAUDE_GUARD_BRIDGE_BINDING_SHA256"]=digest;
            return spec;
        }
        public void Dispose(){foreach(var file in locks)file.Dispose();locks.Clear();}
    }
}
