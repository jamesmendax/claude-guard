using System;
using System.IO;
using System.Security.AccessControl;
using System.Text;
namespace ClaudeGuardNative
{
    internal static class UpdateTest
    {
        private static void Check(bool ok, string message)
        {
            if (!ok) throw new Exception(message);
            Console.WriteLine("PASS " + message);
        }

        private static string Acl(string directory)
        {
            return Directory.GetAccessControl(directory).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        }

        private static void ExpectRefused(Action operation, string message)
        {
            try { operation(); }
            catch (UnauthorizedAccessException) { Check(true, message); return; }
            catch (IOException) { Check(true, message); return; }
            throw new Exception(message + " succeeded unexpectedly");
        }

        internal static int Main(string[] args)
        {
            try
            {
                Check(DesktopUpdatePolicy.CheckIdentity() == "available", "Logon identity");
                Check(DesktopUpdatePolicy.Matches("managed-off",false) &&
                      !DesktopUpdatePolicy.Matches("managed-off",true) &&
                      !DesktopUpdatePolicy.Matches("machine-policy",false) &&
                      !DesktopUpdatePolicy.Matches("user-policy",true) &&
                      !DesktopUpdatePolicy.Matches("absent",false) &&
                      DesktopUpdatePolicy.Matches("guard-off",false) &&
                      !DesktopUpdatePolicy.Matches("manual",false), "Existing policy precedence");
                if (args.Length != 0) return 3;
                string home = Path.GetTempPath();
                for (DirectoryInfo d = new DirectoryInfo(home); d != null; d = d.Parent)
                    if (!d.Exists || (d.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
                string root = Path.Combine(home, "MockWorkers" + Guid.NewGuid().ToString("N"));
                string version = Path.Combine(root, "1.0.0");
                string revision = Path.Combine(version, "aaaaaaaaaaaa");
                string exe = Path.Combine(revision, "claude.exe");
                string staged = root + "Staged";
                string newer = Path.Combine(root, "1.1.0");
                string other = Path.Combine(version, "bbbbbbbbbbbb");
                Directory.CreateDirectory(revision);
                Directory.CreateDirectory(staged);
                File.WriteAllText(exe, "inert fixture", Encoding.ASCII);
                string before = Acl(root), nested = Acl(version), child = Acl(revision), parent = Acl(home);
                using (var first = WorkerVersionLock.Fixture(root))
                {
                    Check(!first.Locked, "Original state");
                    first.Set(true);
                    try
                    {
                        Check(first.Locked, "Read back actual access");
                        first.Set(true);
                        using (var another = WorkerVersionLock.Fixture(root)) Check(another.Locked, "Concurrent session");
                        ExpectRefused(delegate { Directory.CreateDirectory(newer); }, "New version refused");
                        ExpectRefused(delegate { Directory.CreateDirectory(other); }, "New revision refused");
                        ExpectRefused(delegate { Directory.Move(staged,newer); }, "Atomic directory replacement refused");
                        ExpectRefused(delegate { Directory.Move(root,root + "Swapped"); }, "Root replacement refused");
                        ExpectRefused(delegate { File.Delete(exe); }, "Existing worker deletion refused");
                        ExpectRefused(delegate { File.WriteAllText(exe,"replacement"); }, "Existing worker replacement refused");
                        Check(File.ReadAllText(exe) == "inert fixture" && Acl(home)==parent && Acl(revision)==child, "Read access and adjacent permissions");
                    }
                    finally { first.Set(false); }
                }
                Check(before==Acl(root) && nested==Acl(version), "Original ACLs restored exactly");
                Directory.Move(staged,newer);
                Directory.CreateDirectory(other);
                using (var after = WorkerVersionLock.Fixture(root))
                {
                    after.Set(true);
                    Check(after.Locked,"Manual update followed by new lock");
                    after.Set(false);
                }
                File.Delete(exe);
                foreach (string d in new[]{revision,other,version,newer,root}) Directory.Delete(d,false);
                return 0;
            }
            catch(Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
        }
    }
}
