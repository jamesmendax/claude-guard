using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace ClaudeGuardNative
{
    public static class GuardStateFile
    {
        public static void Save(string json)
        {
            if (!GuardEngine.IsElevated())
                throw new UnauthorizedAccessException("Firewall state updates require administrator approval.");

            PublishAdministratorFile("firewall.json", new UTF8Encoding(false).GetBytes(json));
        }

        internal static readonly string DirectoryPath =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeGuardNative");

        internal static void PublishAdministratorFile(string name, byte[] data)
        {
            string destination = Path.Combine(DirectoryPath, name);
            bool consentRecord = name != "firewall.json";
            string prefix = consentRecord ? "consent-" : "state-";
            string staging = Path.Combine(DirectoryPath, prefix + Guid.NewGuid().ToString("N") + ".tmp");
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var acl = new FileSecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.SetOwner(administrators);
            acl.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, AccessControlType.Allow));

            bool created = false;
            try
            {
                using (var file = new FileStream(staging, FileMode.CreateNew,
                    FileSystemRights.Write | FileSystemRights.Synchronize, FileShare.None, 4096, FileOptions.WriteThrough, acl))
                {
                    created = true;
                    file.Write(data, 0, data.Length);
                }
                ReplaceStagedFile(staging, destination, consentRecord);
            }
            finally
            {
                if (created) File.Delete(staging);
            }
        }

        private static void ReplaceStagedFile(string staging, string destination, bool consentRecord)
        {
            const int replaceExisting = 1;
            const int writeThrough = 8;
            const int accessDenied = 5;
            const int sharingViolation = 32;
            const int retries = 12;
            const int delayMilliseconds = 25;

            // File.Replace can retain the previous DACL. A same-directory rename
            // retains the owner and permissions set on the staged file.
            for (int attempt = 0; ; attempt++)
            {
                if (MoveFileEx(staging, destination, replaceExisting | writeThrough)) return;
                int error = Marshal.GetLastWin32Error();
                if (!consentRecord || attempt == retries || (error != sharingViolation && error != accessDenied))
                    throw new Win32Exception(error);
                // An ordinary consent reader closes its small snapshot immediately.
                Thread.Sleep(delayMilliseconds);
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileEx(string existingFileName, string newFileName, int flags);
    }
}
