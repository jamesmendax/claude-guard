using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ClaudeGuardNative
{
    internal static class CliWorkspace
    {
        private const int Cancelled = unchecked((int)0x800704C7);

        internal static string ResolveLocalDirectory(string path)
        {
            if (String.IsNullOrWhiteSpace(path) || path.Length < 3 ||
                !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) ||
                path[1] != ':' || (path[2] != '\\' && path[2] != '/') || path.IndexOf(':', 2) >= 0)
                throw new ArgumentException("Select an absolute folder path on a local drive.", "path");

            string fullPath = Path.GetFullPath(path);
            string drive = Path.GetPathRoot(fullPath);
            var devicePath = new StringBuilder(32768);
            if (QueryDosDevice(drive.Substring(0, 2), devicePath, devicePath.Capacity) == 0 ||
                !devicePath.ToString().StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                throw new IOException("The selected drive is unavailable or redirects to another path.");

            DriveType type = new DriveInfo(drive).DriveType;
            if (type != DriveType.Fixed && type != DriveType.Removable &&
                type != DriveType.Ram && type != DriveType.CDRom)
                throw new IOException("The selected folder is not on a local drive.");

            // Inspect each prefix before following it. A local drive can contain a redirect to a share.
            string prefix = drive;
            FileAttributes rootAttributes = File.GetAttributes(prefix);
            if ((rootAttributes & FileAttributes.Directory) == 0 ||
                (rootAttributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The selected drive is unavailable or redirected.");
            foreach (string part in fullPath.Substring(drive.Length).Split(
                new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar },
                StringSplitOptions.RemoveEmptyEntries))
            {
                prefix = Path.Combine(prefix, part);
                FileAttributes attributes = File.GetAttributes(prefix);
                if ((attributes & FileAttributes.Directory) == 0 ||
                    (attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Select an ordinary folder without a path redirect.");
            }

            return fullPath;
        }

        internal const string DefaultPermissionMode = "bypassPermissions";

        // Apply the interactive default only to a plain terminal launch or session
        // recovery. Explicit flags, tools and automation keep their own permissions.
        internal static string[] InteractiveArguments(string[] args)
        {
            bool resume = (args.Length == 1 || args.Length == 2) &&
                (args[0] == "--resume" || args[0] == "-r") &&
                (args.Length == 1 || !args[1].StartsWith("-", StringComparison.Ordinal));
            bool continuation = args.Length == 1 &&
                (args[0] == "--continue" || args[0] == "-c" ||
                 args[0].StartsWith("--resume=", StringComparison.Ordinal));
            if (args.Length != 0 && !resume && !continuation) return args;

            var launch = new string[args.Length + 2];
            launch[0] = "--permission-mode";
            launch[1] = DefaultPermissionMode;
            Array.Copy(args, 0, launch, 2, args.Length);
            return launch;
        }

        internal static string BuildLaunchArguments(string directory, string zone)
        {
            if (directory == null)
                return null;

            string workspace = ResolveLocalDirectory(directory);
            return "--cli" + (String.IsNullOrEmpty(zone) ? "" : " --time-zone " + QuoteArgument(zone)) +
                " --workspace " + QuoteArgument(workspace) +
                " -- --permission-mode " + DefaultPermissionMode;
        }

        internal static string QuoteArgument(string argument)
        {
            // Windows argv parsing doubles trailing backslashes and those immediately before a quote.
            var command = new StringBuilder("\"");
            int slashes = 0;
            foreach (char character in argument)
            {
                if (character == '\\')
                {
                    ++slashes;
                    continue;
                }

                command.Append('\\', character == '"' ? 2 * slashes + 1 : slashes);
                command.Append(character);
                slashes = 0;
            }
            return command.Append('\\', 2 * slashes).Append('"').ToString();
        }

        internal static string ChooseDirectory(IntPtr owner, string lastDirectory, string title, string acceptLabel)
        {
            var dialog = (IFileOpenDialog)new FileOpenDialog();
            IShellItem start = null;
            IShellItem result = null;
            bool hasPrivateDialogState = false;
            try
            {
                Guid session = Guid.NewGuid();
                dialog.SetClientGuid(ref session);
                hasPrivateDialogState = true;
                uint options;
                dialog.GetOptions(out options);
                const uint noChangeDirectory = 0x00000008;
                const uint pickFolders = 0x00000020;
                const uint forceFileSystem = 0x00000040;
                const uint pathMustExist = 0x00000800;
                const uint hideRecentLocations = 0x00020000;
                const uint noDereferenceLinks = 0x00100000;
                const uint doNotAddToRecent = 0x02000000;
                dialog.SetOptions(options | noChangeDirectory | pickFolders | forceFileSystem | pathMustExist |
                    hideRecentLocations | noDereferenceLinks | doNotAddToRecent);
                dialog.SetTitle(title);
                dialog.SetOkButtonLabel(acceptLabel);

                string initial = AvailableDirectory(lastDirectory) ?? PreferredDrive() ??
                    AvailableDirectory(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ??
                    ResolveLocalDirectory(AppDomain.CurrentDomain.BaseDirectory);
                Guid shellItem = typeof(IShellItem).GUID;
                Marshal.ThrowExceptionForHR(SHCreateItemFromParsingName(initial, IntPtr.Zero, ref shellItem, out start));
                dialog.SetFolder(start);

                int response = dialog.Show(owner);
                if (response == Cancelled)
                    return null;
                Marshal.ThrowExceptionForHR(response);

                dialog.GetResult(out result);
                IntPtr displayName;
                const uint fileSystemPath = 0x80058000;
                result.GetDisplayName(fileSystemPath, out displayName);
                try { return ResolveLocalDirectory(Marshal.PtrToStringUni(displayName)); }
                finally { Marshal.FreeCoTaskMem(displayName); }
            }
            finally
            {
                try
                {
                    if (hasPrivateDialogState) dialog.ClearClientData();
                }
                finally
                {
                    if (result != null) Marshal.ReleaseComObject(result);
                    if (start != null) Marshal.ReleaseComObject(start);
                    Marshal.ReleaseComObject(dialog);
                }
            }
        }

        private static string PreferredDrive()
        {
            // An existing, local data drive is the starting view only. Never override the returned selection.
            try
            {
                const string data = @"D:\";
                if (new DriveInfo(data).DriveType == DriveType.Fixed) return AvailableDirectory(data);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return null;
        }

        private static string AvailableDirectory(string path)
        {
            if (String.IsNullOrEmpty(path)) return null;
            try { return ResolveLocalDirectory(path); }
            catch (ArgumentException) { return null; }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int QueryDosDevice(string deviceName, StringBuilder targetPath, int capacity);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int SHCreateItemFromParsingName(string path, IntPtr context,
            ref Guid interfaceId, [MarshalAs(UnmanagedType.Interface)] out IShellItem item);

        [ComImport, Guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7")]
        private class FileOpenDialog { }

        // Declare the native vtable prefix through ClearClientData in its original order.
        [ComImport, Guid("D57C7288-D4AD-4768-BE02-9D969532D960"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IFileOpenDialog
        {
            [PreserveSig] int Show(IntPtr owner);
            void SetFileTypes(uint count, IntPtr filters);
            void SetFileTypeIndex(uint index);
            void GetFileTypeIndex(out uint index);
            void Advise(IntPtr events, out uint cookie);
            void Unadvise(uint cookie);
            void SetOptions(uint options);
            void GetOptions(out uint options);
            void SetDefaultFolder(IShellItem folder);
            void SetFolder(IShellItem folder);
            void GetFolder(out IShellItem folder);
            void GetCurrentSelection(out IShellItem item);
            void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string value);
            void GetFileName(out IntPtr value);
            void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string value);
            void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string value);
            void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string value);
            void GetResult(out IShellItem item);
            void AddPlace(IShellItem item, uint alignment);
            void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string value);
            void Close(int error);
            void SetClientGuid(ref Guid clientId);
            // Cleanup has no bearing on a validated path or a user's cancellation.
            // Return the HRESULT directly so a missing history entry cannot replace either result.
            [PreserveSig] int ClearClientData();
        }

        [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IShellItem
        {
            void BindToHandler(IntPtr context, ref Guid handler, ref Guid interfaceId, out IntPtr result);
            void GetParent(out IShellItem parent);
            void GetDisplayName(uint name, out IntPtr displayName);
        }
    }
}
