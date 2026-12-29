using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    internal sealed class StudioCliRun : IDisposable
    {
        private const string RunDirectoryVariable = "CLAUDE_GUARD_STUDIO_RUN_DIR";
        private const string DirectoryPrefix = "studio-claude-guard-";
        private const string OutcomeName = "outcome.json";
        private readonly DirectoryInfo directory;
        private readonly SafeFileHandle directoryHandle;
        internal bool IsAssistant { get; private set; }

        private StudioCliRun(DirectoryInfo directory, SafeFileHandle directoryHandle)
        {
            this.directory = directory;
            this.directoryHandle = directoryHandle;
        }

        internal static StudioCliRun FromEnvironment()
        {
            string path = Environment.GetEnvironmentVariable(RunDirectoryVariable);
            bool assistant = Environment.GetEnvironmentVariable("CLAUDE_GUARD_ASSISTANT") == "1";
            Environment.SetEnvironmentVariable("CLAUDE_GUARD_ASSISTANT", null);
            if (path == null) return null;
            Environment.SetEnvironmentVariable(RunDirectoryVariable, null);

            // Match Node's Windows temp-directory selection. Require an absolute, fixed drive path.
            string tempPath = Environment.GetEnvironmentVariable("TEMP");
            if (String.IsNullOrEmpty(tempPath)) tempPath = Environment.GetEnvironmentVariable("TMP");
            if (String.IsNullOrEmpty(tempPath)) tempPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
            string temp = GetLocalPath(tempPath).TrimEnd(Path.DirectorySeparatorChar);
            var directory = new DirectoryInfo(GetLocalPath(path));
            if (directory.Parent == null ||
                !String.Equals(directory.Parent.FullName.TrimEnd(Path.DirectorySeparatorChar), temp, StringComparison.OrdinalIgnoreCase) ||
                !directory.Name.StartsWith(DirectoryPrefix, StringComparison.Ordinal) || directory.Name.Length == DirectoryPrefix.Length)
                throw new IOException("Studio must supply a new run directory directly inside the Windows temporary directory.");

            // Hold the validated directory without delete sharing until the outcome has been published.
            SafeFileHandle handle = OpenDirectory(directory.FullName, 0, FileShare.Read | FileShare.Write,
                IntPtr.Zero, FileMode.Open, 0x02200000 /* BACKUP_SEMANTICS | OPEN_REPARSE_POINT */, IntPtr.Zero);
            try
            {
                if (handle.IsInvalid) throw new IOException("Guard could not hold the Studio run directory open.");
                ValidateDirectories(directory);
                if (ReadEntryAttributes(Path.Combine(directory.FullName, OutcomeName)).HasValue)
                    throw new IOException("The Studio run already has an outcome.");
                using (File.Open(Path.Combine(directory.FullName, "guard.claim"), FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
                return new StudioCliRun(directory, handle) { IsAssistant = assistant };
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        internal bool StopRequested()
        {
            ValidateDirectories(directory);
            FileAttributes? attributes = ReadEntryAttributes(Path.Combine(directory.FullName, "stop.request"));
            if (!attributes.HasValue) return false;
            if ((attributes.Value & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
                throw new IOException("The Studio stop request is not an ordinary file.");
            return true;
        }

        internal bool TryPublish(bool ok, string shutdown, int exitCode){return TryPublishReason(ok,shutdown,exitCode,null);}
        internal bool TryPublishReason(bool ok, string shutdown, int exitCode, string reason)
        {
            if (shutdown != "Confirmed" && shutdown != "NotAttempted") shutdown = "Unconfirmed";
            string json = String.Format(CultureInfo.InvariantCulture,
                "{{\"schema\":1,\"ok\":{0},\"shutdown\":\"{1}\",\"exitCode\":{2}}}", ok ? "true" : "false", shutdown, exitCode);
            if(!ok && shutdown=="NotAttempted"){
                if(reason!="capacity" && reason!="policy" && reason!="ownership")reason="unavailable";
                json=String.Format(CultureInfo.InvariantCulture,
                    "{{\"schema\":2,\"ok\":false,\"shutdown\":\"{0}\",\"exitCode\":{1},\"reason\":\"{2}\"}}",shutdown,exitCode,reason);
            }
            // Only the managed pre-resume RAM hold has this reason. Do not
            // turn a missing shutdown confirmation into an admission receipt.
            if (!ok && IsAssistant && shutdown == "Confirmed" && exitCode == 1 &&
                reason == "assistant-capacity")
                json = "{\"schema\":2,\"ok\":false,\"shutdown\":\"Confirmed\",\"exitCode\":1,\"reason\":\"assistant-capacity\"}";
            string stage = Path.Combine(directory.FullName, "outcome-" + Guid.NewGuid().ToString("N") + ".tmp");
            bool staged = false;
            try
            {
                ValidateDirectories(directory);
                using (FileStream stream = File.Open(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    staged = true;
                    byte[] data = Encoding.UTF8.GetBytes(json);
                    stream.Write(data, 0, data.Length);
                    stream.Flush(true);
                }
                File.Move(stage, Path.Combine(directory.FullName, OutcomeName));
                staged = false;
                return true;
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            finally
            {
                if (staged)
                {
                    try { File.Delete(stage); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }

        public void Dispose()
        {
            directoryHandle.Dispose();
        }

        private static string GetLocalPath(string path)
        {
            if (path.Length < 3 || !Char.IsLetter(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
                throw new IOException("The Studio run directory must use an absolute Windows drive path.");
            string fullPath = Path.GetFullPath(path);
            if (new DriveInfo(Path.GetPathRoot(fullPath)).DriveType != DriveType.Fixed)
                throw new IOException("The Studio run directory must be on a fixed local drive.");
            return fullPath;
        }

        private static void ValidateDirectories(DirectoryInfo directory)
        {
            for (DirectoryInfo current = directory; current != null; current = current.Parent)
            {
                FileAttributes attributes = File.GetAttributes(current.FullName);
                if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                    throw new IOException("The Studio run directory path must use ordinary Windows directories.");
            }
        }

        private static FileAttributes? ReadEntryAttributes(string path)
        {
            try { return File.GetAttributes(path); }
            catch (FileNotFoundException) { return null; }
        }

        [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle OpenDirectory(string path, uint access, FileShare share,
            IntPtr attributes, FileMode mode, uint flags, IntPtr template);
    }
}
