using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

[assembly: AssemblyTitle("Claude Guard Native Setup")]
[assembly: AssemblyProduct("Claude Guard Native")]
[assembly: AssemblyVersion("2.1.24.0")]
[assembly: AssemblyFileVersion("2.1.24.0")]

namespace ClaudeGuardSetup
{
    internal static class Installer
    {
        private const string VersionText = "2.1.24";
        private const string Title = "Claude Guard Native " + VersionText;
        private const string Gui = "ClaudeGuardNative-" + VersionText + "-x64.exe";
        private const string ConsoleFile = "ClaudeGuardNativeConsole-" + VersionText + "-x64.exe";
        private const string Checksums = "SHA256SUMS.txt";
        private static readonly string[] Files = { Gui, ConsoleFile, Checksums };

        private static void Require(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }

        private static string Digest(Stream stream)
        {
            using (SHA256 h = SHA256.Create())
                return BitConverter.ToString(h.ComputeHash(stream)).Replace("-", "");
        }

        private static string Digest(byte[] data)
        {
            using (var stream = new MemoryStream(data, false)) return Digest(stream);
        }

        // The embedded checksums verify package integrity. Compare the whole
        // setup file against the release hash before trusting its origin.
        private static Dictionary<string, byte[]> ReadPackage()
        {
            var assembly = Assembly.GetExecutingAssembly();
            Require(assembly.GetManifestResourceNames().Length == Files.Length, "Unexpected setup resources.");
            var bytes = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (string name in Files)
            {
                using (Stream source = assembly.GetManifestResourceStream(name))
                {
                    int limit = name == Checksums ? 1024 : 64 * 1024 * 1024;
                    Require(source != null && source.Length > 0 && source.Length <= limit, "Missing or invalid setup data.");
                    using (var buffer = new MemoryStream((int)source.Length))
                    {
                        source.CopyTo(buffer);
                        Require(buffer.Length == source.Length, "Incomplete setup data.");
                        bytes.Add(name, buffer.ToArray());
                    }
                }
            }
            var seen = new HashSet<string>(StringComparer.Ordinal);
            using (var reader = new StringReader(new UTF8Encoding(false, true).GetString(bytes[Checksums])))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    Match pair = Regex.Match(line, @"\A([A-Fa-f0-9]{64})[ \t]+\*?([a-zA-Z0-9_.-]+)\z");
                    string name = pair.Groups[2].Value;
                    Require(pair.Success && (name == Gui || name == ConsoleFile) && seen.Add(name),
                        "Invalid checksum entry.");
                    Require(String.Equals(Digest(bytes[name]), pair.Groups[1].Value, StringComparison.OrdinalIgnoreCase),
                        "The embedded application checksum does not match.");
                }
            }
            Require(seen.Count == 2, "Both executable hashes are required.");
            foreach (string name in seen)
            {
                byte[] image = bytes[name];
                Require(image.Length >= 256 && BitConverter.ToUInt16(image, 0) == 0x5a4d, "Missing executable header.");
                int offset = BitConverter.ToInt32(image, 60);
                Require(offset >= 64 && offset <= image.Length - 96 &&
                    BitConverter.ToUInt32(image, offset) == 0x4550 &&
                    BitConverter.ToUInt16(image, offset + 4) == 0x8664 &&
                    BitConverter.ToUInt16(image, offset + 24) == 0x20b &&
                    BitConverter.ToUInt16(image, offset + 92) == (name == Gui ? 2 : 3), "Invalid x64 application type.");
                AssemblyName identity = Assembly.ReflectionOnlyLoad(image).GetName();
                Require(identity.Name == Path.GetFileNameWithoutExtension(name) &&
                    identity.Version.ToString() == VersionText + ".0", "Application identity or version mismatch.");
            }
            return bytes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int Size;
            public IntPtr Descriptor;
            public int InheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern bool CreateDirectoryW(string path, ref SecurityAttributes security);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint sharing, IntPtr security,
            uint creation, uint flags, IntPtr template);

        private static SafeFileHandle PinDirectory(string path)
        {
            const uint readAttributes = 0x80, shareReadWrite = 3, openExisting = 3;
            const uint backupSemantics = 0x02000000, openReparsePoint = 0x00200000;
            SafeFileHandle handle = CreateFileW(path, readAttributes, shareReadWrite, IntPtr.Zero,
                openExisting, backupSemantics | openReparsePoint, IntPtr.Zero);
            try
            {
                Require(!handle.IsInvalid &&
                    (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory,
                    "Setup requires direct local directories.");
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }

        private static void CheckFolder(string folder, bool programFiles)
        {
            DirectorySecurity acl = Directory.GetAccessControl(folder);
            var trusted = new HashSet<string>(StringComparer.Ordinal)
            {
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value
            };
            if (programFiles)
                trusted.Add(new NTAccount("NT SERVICE", "TrustedInstaller").Translate(typeof(SecurityIdentifier)).Value);
            Require(trusted.Contains(acl.GetOwner(typeof(SecurityIdentifier)).Value) &&
                (programFiles || acl.AreAccessRulesProtected), "Setup directory ownership could not be verified.");
            const FileSystemRights read = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow ||
                    (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0 ||
                    trusted.Contains(rule.IdentityReference.Value)) continue;
                Require(programFiles && (rule.FileSystemRights & ~read) == 0, "Unsafe setup directory permissions.");
            }
        }

        private static void CreateStage(string folder)
        {
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
            var pinned = GCHandle.Alloc(security.GetSecurityDescriptorBinaryForm(), GCHandleType.Pinned);
            try
            {
                var sa = new SecurityAttributes
                {
                    Size = Marshal.SizeOf(typeof(SecurityAttributes)),
                    Descriptor = pinned.AddrOfPinnedObject(),
                    InheritHandle = 0
                };
                // Unlike Directory.CreateDirectory, fail if the path already exists.
                if (!CreateDirectoryW(folder, ref sa)) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            finally { pinned.Free(); }
        }

        private static void CheckIdle()
        {
            foreach (string name in new[] { "Claude", "ClaudeCode", "ClaudeDesktop", "Claude-Desktop", "claude-code" })
                foreach (Process process in Process.GetProcessesByName(name))
                    using (process)
                        Require(process.HasExited, "Save your work and exit every Claude session, then start setup again.");
        }

        private static Mutex TakeGate(string name)
        {
            Mutex gate = null;
            try
            {
                gate = new Mutex(false, @"Global\ClaudeGuardNative" + name);
                if (gate.WaitOne(0)) return gate;
            }
            catch (AbandonedMutexException) { if (gate != null) gate.ReleaseMutex(); }
            catch (WaitHandleCannotBeOpenedException) { }
            catch (UnauthorizedAccessException) { }
            if (gate != null) gate.Dispose();
            throw new InvalidOperationException("Guard is busy. Exit all sessions before installing.");
        }

        private static void InvokeConsole(string folder, string options)
        {
            var start = new ProcessStartInfo(Path.Combine(folder, ConsoleFile), options)
            {
                WorkingDirectory = folder,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (string name in new[] { "TMP", "TEMP", "TMPDIR" }) start.EnvironmentVariables[name] = folder;
            start.EnvironmentVariables["PSModuleAnalysisCachePath"] = "NUL";
            start.EnvironmentVariables["POWERSHELL_TELEMETRY_OPTOUT"] = "1";
            start.EnvironmentVariables["PSModulePath"] = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules");
            using (Process process = Process.Start(start))
            {
                if (process == null) throw new InvalidOperationException("The verified console could not start.");
                var output = process.StandardOutput.ReadToEndAsync();
                var error = process.StandardError.ReadToEndAsync();
                process.WaitForExit();
                output.Wait();
                error.Wait();
                if (process.ExitCode != 0)
                {
                    string detail = error.Result.Trim();
                    if (detail.Length > 650) detail = detail.Substring(0, 650) + "...";
                    throw new InvalidOperationException("Guard could not confirm " +
                        (options == "--verify-package" ? "package verification." : "installation. Some files may already be installed.") +
                        (detail.Length == 0 ? "" : Environment.NewLine + detail));
                }
            }
        }

        private static void ExtractAndInstall(string root, Dictionary<string, byte[]> package, bool refresh)
        {
            string folder = Path.Combine(root, ".GuardSetup-" + Guid.NewGuid().ToString("N"));
            var owned = new List<string>();
            var files = new List<FileStream>();
            CreateStage(folder);
            try
            {
                using (PinDirectory(folder))
                {
                    CheckFolder(folder, false);
                    try
                    {
                        var security = new FileSecurity();
                        security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");
                        foreach (string name in Files)
                        {
                            string path = Path.Combine(folder, name);
                            using (var target = new FileStream(path, FileMode.CreateNew, FileSystemRights.FullControl,
                                FileShare.None, 4096, FileOptions.WriteThrough, security))
                            {
                                owned.Add(path);
                                target.Write(package[name], 0, package[name].Length);
                                target.Flush(true);
                            }
                            Require((File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0, "Staged file is redirected.");
                            var input = File.OpenRead(path);
                            files.Add(input);
                            Require(Digest(input) == Digest(package[name]), "Staged file failed verification.");
                        }
                        InvokeConsole(folder, "--verify-package");
                        CheckIdle();
                        InvokeConsole(folder, refresh ? "--install --enable-refresh" : "--install");
                        string installed = Path.Combine(root, "Claude Guard Native", VersionText);
                        foreach (string name in new[] { Gui, ConsoleFile })
                        {
                            string target = Path.Combine(installed, name == Gui ? "ClaudeGuardNative.exe" : "ClaudeGuardNativeConsole.exe");
                            Require((File.GetAttributes(target) & FileAttributes.ReparsePoint) == 0, "Installed file is redirected.");
                            using (var input = File.OpenRead(target))
                                Require(Digest(input) == Digest(package[name]), "Installed file failed verification.");
                        }
                    }
                    finally
                    {
                        foreach (var input in files) input.Dispose();
                        foreach (var path in owned)
                        {
                            Require((File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0, "Staged file changed during setup.");
                            File.Delete(path);
                        }
                    }
                }
            }
            finally
            {
                Require((File.GetAttributes(folder) & FileAttributes.ReparsePoint) == 0, "Staging path was redirected.");
                CheckFolder(folder, false);
                // Never remove unknown files or follow links to clean up.
                Directory.Delete(folder, false);
            }
        }

        private static void Install(string root, Dictionary<string, byte[]> package, bool refresh)
        {
            var handles = new Stack<SafeFileHandle>();
            var gates = new Stack<Mutex>();
            try
            {
                var parents = new Stack<string>();
                for (DirectoryInfo d = new DirectoryInfo(root); d != null; d = d.Parent)
                    parents.Push(d.FullName);
                while (parents.Count != 0) handles.Push(PinDirectory(parents.Pop()));
                CheckFolder(root, true);
                foreach (string name in new[] { "FirewallSetup", "Session", "Session-Studio" })
                    gates.Push(TakeGate(name));
                CheckIdle();
                ExtractAndInstall(root, package, refresh);
            }
            finally
            {
                while (gates.Count != 0)
                {
                    using (Mutex gate = gates.Pop()) gate.ReleaseMutex();
                }
                while (handles.Count != 0) handles.Pop().Dispose();
            }
        }

        private static bool Confirm(string destination, out bool refresh)
        {
            using (var dialog = new Form())
            {
                dialog.Text = Title + " Setup";
                dialog.StartPosition = FormStartPosition.CenterScreen;
                dialog.FormBorderStyle = FormBorderStyle.FixedDialog;
                dialog.AutoScaleMode = AutoScaleMode.Font;
                dialog.Font = SystemFonts.MessageBoxFont;
                dialog.MaximizeBox = false;
                dialog.MinimizeBox = false;
                dialog.AutoSize = true;
                dialog.AutoSizeMode = AutoSizeMode.GrowAndShrink;
                var box = new TableLayoutPanel
                {
                    AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    Padding = new Padding(18), ColumnCount = 1
                };
                dialog.Controls.Add(box);
                box.Controls.Add(new Label
                {
                    Text = "Install " + Title + " for Windows x64?",
                    AutoSize = true, Margin = new Padding(4, 4, 4, 12)
                });
                box.Controls.Add(new Label
                {
                    Text = "Save your work and close all Claude sessions. Setup will not stop them.\r\n\r\n" +
                        "Install location\r\n" + destination + "\r\n\r\n" +
                        "Setup registers the Guard prewarm reader at sign-in for this Windows account. Your tray preference is preserved. " +
                        "The reader does not open Claude. Configure and verify your VPN and firewall rules in Guard before use.",
                    UseMnemonic = false, AutoSize = true, MaximumSize = new Size(470, 0)
                });
                var option = new CheckBox
                {
                    AutoSize = true, Checked = false, MaximumSize = new Size(470, 0),
                    Text = "Enable an elevated task to refresh Guard firewall rules at sign-in and every five minutes",
                    Margin = new Padding(4, 16, 4, 4)
                };
                box.Controls.Add(option);
                box.Controls.Add(new Label
                {
                    AutoSize = true, MaximumSize = new Size(470, 0),
                    Text = "Leave unchecked to keep any existing task unchanged."
                });
                var row = new FlowLayoutPanel
                {
                    AutoSize = true, Anchor = AnchorStyles.Right, Margin = new Padding(0, 16, 0, 0)
                };
                var install = new Button { Text = "Install", AutoSize = true, DialogResult = DialogResult.OK };
                var cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
                row.Controls.Add(install);
                row.Controls.Add(cancel);
                box.Controls.Add(row);
                dialog.AcceptButton = install;
                dialog.CancelButton = cancel;
                DialogResult answer = dialog.ShowDialog();
                refresh = option.Checked;
                return answer == DialogResult.OK;
            }
        }

        private static int Interactive(string[] args, Dictionary<string, byte[]> package)
        {
            Require(Environment.UserInteractive && Environment.Is64BitProcess, "Use a signed-in account on 64-bit Windows.");
            string root = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            Require(!String.IsNullOrEmpty(root) && Path.IsPathRooted(root) &&
                String.Equals(Path.GetFullPath(root), root, StringComparison.OrdinalIgnoreCase) &&
                new DriveInfo(Path.GetPathRoot(root)).DriveType == DriveType.Fixed, "Local Program Files is required.");
            using (var process = Process.GetCurrentProcess())
            using (var user = WindowsIdentity.GetCurrent())
            {
                Require(process.SessionId > 0 && user.User != null, "A Windows desktop session is required.");
                bool admin = new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator);
                string session = process.SessionId.ToString(CultureInfo.InvariantCulture);
                string path = process.MainModule.FileName;
                using (var self = File.OpenRead(path))
                {
                    string digest = Digest(self);
                    if (args.Length != 0)
                    {
                        Require(args.Length == 4 && args[0] == "--elevated" && admin &&
                            user.User.Value == args[1] && args[2] == session && digest == args[3],
                            "Start the original setup file and approve it using the same Windows account.");
                    }
                    if (!admin)
                    {
                        CheckIdle();
                        var start = new ProcessStartInfo(path, "--elevated " + user.User.Value + " " + session + " " + digest)
                        {
                            WorkingDirectory = root, UseShellExecute = true, Verb = "runas"
                        };
                        using (Process child = Process.Start(start))
                        {
                            if (child == null) throw new InvalidOperationException("Windows did not start setup.");
                            child.WaitForExit();
                            return child.ExitCode;
                        }
                    }
                }
            }
            string destination = Path.Combine(root, "Claude Guard Native", VersionText);
            bool refresh;
            if (!Confirm(destination, out refresh)) return 2;
            Install(root, package, refresh);
            MessageBox.Show("The installed files passed verification.\r\n\r\nOpen Guard normally from\r\n" +
                Path.Combine(destination, "ClaudeGuardNative.exe"), Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }

        [STAThread]
        private static int Main(string[] args)
        {
            bool verifyOnly = args.Length == 1 && args[0] == "--verify-only";
            try
            {
                var package = ReadPackage();
                if (verifyOnly) return 0;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                return Interactive(args, package);
            }
            catch (Exception e)
            {
                if (verifyOnly) return 1;
                var native = e as Win32Exception;
                if (native != null && native.NativeErrorCode == 1223) return 2;
                MessageBox.Show(e.Message, Title + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }
    }
}
