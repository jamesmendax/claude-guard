using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace GuardInstall
{
    public static class InstallHost
    {
        private const string Release = @"D:\GuardLab\Projects\Workspace\Guard-2.1.2.18";
        private const string Deployment = Release + @"\Deployment";
        private const string HostPath = Deployment + @"\InstallHost.exe";
        private const string InstallerPath = Deployment + @"\Switch-GuardBuild.ps1";
        private const string InstallerDigest = "286C78B8F8EF7033A15EF1F1A1D8C24E684BD47455C96CCFB13BB0F24179C44A";
        private const string WorkDirectory = @"D:\Program Files";
        private const string TempDirectory = @"D:\GuardLab\Projects\temp";
        private const int VerificationFailure = 21;
        private static string hostDigest;
        private static string userSid;
        private static int session;
        private static bool ordinaryLauncher;
        private static bool verifyOnly, finishUpgrade, readinessOnly;
        private static bool approvalRequested;

        private static int Main(string[] args)
        {
            try
            {
                ConfigureEnvironment();
                if (!Environment.Is64BitProcess || !IsHex(InstallerDigest, 64))
                    throw new InvalidOperationException("The x64 host or installer pin is missing.");

                bool worker = args.Length == 5 && (args[0] == "--worker" || args[0] == "--finish-worker");
                bool launcher = args.Length == 2 && (args[0] == "--launch" || args[0] == "--finish");
                finishUpgrade = args.Length > 0 && (args[0] == "--finish" || args[0] == "--finish-worker");
                readinessOnly = args.Length == 2 && args[0] == "--check";
                verifyOnly = args.Length == 2 && args[0] == "--verify";
                if ((!worker && !launcher && !verifyOnly && !readinessOnly) || !IsHex(args[1], 64))
                    throw new InvalidOperationException("Run this installer from Install-Guard.cmd.");

                hostDigest = args[1];
                using (Process current = Process.GetCurrentProcess())
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    session = current.SessionId;
                    userSid = identity.User.Value;
                    bool isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                    if (session <= 0 || isAdmin != worker ||
                        !string.Equals(current.MainModule.FileName, HostPath, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Unexpected user context or installer location.");

                    int expectedSession;
                    if (worker && (!string.Equals(args[2], userSid, StringComparison.Ordinal) ||
                        !int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out expectedSession) ||
                        expectedSession != session || !IsHex(args[4], 32)))
                        throw new InvalidOperationException("Approval must use the same signed-in Windows account.");
                }

                using (SafeFileHandle drive = LockDirectory(@"D:\"))
                using (SafeFileHandle appData = LockDirectory(@"D:\GuardLab"))
                using (SafeFileHandle codex = LockDirectory(@"D:\GuardLab\Projects"))
                using (SafeFileHandle workspace = LockDirectory(@"D:\GuardLab\Projects\Workspace"))
                using (SafeFileHandle release = LockDirectory(Release))
                using (SafeFileHandle deployment = LockDirectory(Deployment))
                using (SafeFileHandle temp = LockDirectory(TempDirectory))
                using (SafeFileHandle work = LockDirectory(WorkDirectory))
                using (FileStream hostFile = OpenLocalFile(HostPath))
                using (FileStream scriptFile = OpenLocalFile(InstallerPath))
                {
                    Directory.SetCurrentDirectory(WorkDirectory);
                    if (!string.Equals(Digest(hostFile), hostDigest, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("The installer host does not match the launcher pin.");
                    if (scriptFile.Length < 1 || scriptFile.Length > 128 * 1024 ||
                        !string.Equals(Digest(scriptFile), InstallerDigest, StringComparison.Ordinal))
                        throw new InvalidOperationException("The installation script does not match the host pin.");

                    scriptFile.Position = 0;
                    byte[] contents = new byte[(int)scriptFile.Length];
                    int offset = 0;
                    while (offset < contents.Length)
                    {
                        int read = scriptFile.Read(contents, offset, contents.Length - offset);
                        if (read == 0) throw new EndOfStreamException("The pinned script could not be read.");
                        offset += read;
                    }
                    ordinaryLauncher = launcher;
                    return RunInstaller(Encoding.ASCII.GetString(contents), worker, worker ? args[4] : null);
                }
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error.Message);
                return VerificationFailure;
            }
        }

        private const string Parent = @"SOFTWARE\Policies";
        private const string FullKey = Parent + @"\Claude";
        private const string Setting = "disableAutoUpdates";
        private const string Tag = "Guard.Persistent.Update.V1";

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKey(SafeRegistryHandle key, StringBuilder text, ref int count,
            IntPtr reserved, IntPtr subKeys, IntPtr longestKey, IntPtr longestClass, IntPtr values,
            IntPtr longestName, IntPtr longestValue, IntPtr security, IntPtr timestamp);

        private static string ClassOf(RegistryKey key)
        {
            int length = 256;
            var value = new StringBuilder(length);
            int error = RegQueryInfoKey(key.Handle, value, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (error != 0) throw new Win32Exception(error);
            return value.ToString();
        }

        private static void CheckMachine()
        {
            using (RegistryKey other = Registry.LocalMachine.OpenSubKey(FullKey))
                if (other != null && other.ValueCount != 0)
                    throw new InvalidOperationException("Machine policy takes precedence. No machine changes allowed.");
        }

        private static bool Exact(RegistryKey key)
        {
            return key != null && key.ValueCount == 1 && key.SubKeyCount == 0 &&
                key.GetValueNames()[0] == Setting && key.GetValueKind(Setting) == RegistryValueKind.DWord &&
                Object.Equals(key.GetValue(Setting), 1);
        }

        // This installer can verify the permanent user policy, never create
        // it, remove it, or substitute a temporary switch.
        public static void VerifyDesktopUpdates()
        {
            CheckMachine();
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(FullKey))
            {
                if (!Exact(key) || ClassOf(key) != Tag)
                    throw new InvalidOperationException("The existing permanent Desktop policy could not be verified.");
            }
        }

        public static void VerifyVersionFolders(string expectedDigest)
        {
            if ((!verifyOnly && (!ordinaryLauncher || (!approvalRequested && !finishUpgrade))) || !IsHex(expectedDigest, 64))
                throw new InvalidOperationException("Unexpected update verification context.");
            VerifyDesktopUpdates();
            var start = new ProcessStartInfo
            {
                FileName = @"D:\Program Files\Claude Guard Native\2.1.2.18\ClaudeGuardNativeConsole.exe",
                Arguments = "--update-state",
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = WorkDirectory
            };
            using (FileStream image = OpenLocalFile(start.FileName))
            {
                if (!String.Equals(Digest(image), expectedDigest, StringComparison.Ordinal))
                    throw new InvalidOperationException("The installed console digest changed before verification.");
                using (Process worker = Process.Start(start))
                {
                    if (worker == null || !worker.WaitForExit(30000) || worker.ExitCode != 0)
                        throw new InvalidOperationException("Existing worker version protection could not be verified.");
                }
            }
            VerifyDesktopUpdates();
        }

        // Called only by the pinned script in the ordinary process.
        public static int RequestApproval(string requestId)
        {
            if (!ordinaryLauncher || approvalRequested || !IsHex(requestId, 32))
                return VerificationFailure;

            approvalRequested = true;
            var start = new ProcessStartInfo
            {
                FileName = HostPath,
                Arguments = (finishUpgrade ? "--finish-worker " : "--worker ") + hostDigest + " " + userSid + " " +
                    session.ToString(CultureInfo.InvariantCulture) + " " + requestId,
                WorkingDirectory = WorkDirectory,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            try
            {
                using (Process worker = Process.Start(start))
                {
                    if (worker == null) return VerificationFailure;
                    worker.WaitForExit();
                    return worker.ExitCode;
                }
            }
            catch (Win32Exception error)
            {
                return error.NativeErrorCode == 1223 ? 20 : VerificationFailure;
            }
        }

        private static void ConfigureEnvironment()
        {
            Environment.SetEnvironmentVariable("TEMP", TempDirectory);
            Environment.SetEnvironmentVariable("TMP", TempDirectory);
            Environment.SetEnvironmentVariable("TMPDIR", TempDirectory);
            Environment.SetEnvironmentVariable("DOTNET_CLI_HOME", TempDirectory);
            Environment.SetEnvironmentVariable("PSModuleAnalysisCachePath", "NUL");
            Environment.SetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT", "1");
            Environment.SetEnvironmentVariable("PSModulePath",
                Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules"));
        }

        // Initialize the automation engine after setting its process environment.
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunInstaller(string script, bool worker, string requestId)
        {
            using (Runspace runspace = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2()))
            using (PowerShell shell = PowerShell.Create())
            {
                runspace.Open();
                shell.Runspace = runspace;
                shell.Streams.Information.DataAdded += (sender, eventArgs) =>
                    Console.WriteLine(shell.Streams.Information[eventArgs.Index].MessageData);
                shell.Streams.Warning.DataAdded += (sender, eventArgs) =>
                    Console.Error.WriteLine(shell.Streams.Warning[eventArgs.Index].Message);

                shell.AddScript(script).AddParameter("ExpectedScriptHash", InstallerDigest);
                if (verifyOnly) shell.AddParameter("VerifyOnly");
                if (finishUpgrade) shell.AddParameter("FinishUpgrade");
                if (readinessOnly) shell.AddParameter("ReadinessOnly");
                if (worker)
                {
                    shell.AddParameter("ElevatedStep").AddParameter("ExpectedSid", userSid)
                        .AddParameter("ExpectedSession", session).AddParameter("RequestId", requestId);
                }
                Collection<PSObject> result = shell.Invoke();
                if (shell.HadErrors)
                {
                    foreach (ErrorRecord error in shell.Streams.Error)
                        Console.Error.WriteLine(error.Exception.Message);
                    return VerificationFailure;
                }
                if (result.Count != 1 || !(result[0].BaseObject is int))
                    return VerificationFailure;
                return (int)result[0].BaseObject;
            }
        }

        private static FileStream OpenLocalFile(string path)
        {
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new InvalidOperationException("A release file is a directory or link.");
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        }

        private static SafeFileHandle LockDirectory(string path)
        {
            const uint readAttributes = 0x00000080;
            const uint shareReadAndWrite = 0x00000003;
            const uint openExisting = 3;
            const uint directoryAndNoFollow = 0x02200000;
            SafeFileHandle handle = CreateFile(path, readAttributes, shareReadAndWrite, IntPtr.Zero,
                openExisting, directoryAndNoFollow, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                handle.Dispose();
                throw new InvalidOperationException("Could not lock a required D: directory.");
            }
            try
            {
                FileAttributes attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.Directory) == 0 ||
                    (attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("A required D: directory is a link or has the wrong type.");
                return handle;
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        private static string Digest(Stream stream)
        {
            using (SHA256 sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
        }

        private static bool IsHex(string value, int length)
        {
            if (value == null || value.Length != length) return false;
            foreach (char character in value)
            {
                if (!(character >= '0' && character <= '9') &&
                    !(character >= 'A' && character <= 'F') &&
                    !(character >= 'a' && character <= 'f'))
                    return false;
            }
            return true;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint shareMode,
            IntPtr securityAttributes, uint disposition, uint flags, IntPtr template);
    }
}
