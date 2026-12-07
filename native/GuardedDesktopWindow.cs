using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    internal static class GuardedDesktopWindow
    {
        private const uint QueryLimitedInformation = 0x1000;
        private const uint Synchronize = 0x100000;
        private const uint WaitTimeout = 258;
        private const uint OwnerWindow = 4;
        private const int RestoreWindow = 9;

        // The signed app owns its tabs and conversations. Bring its existing window back
        // without activating another package instance or sending input to the foreground app.
        internal static void Focus(string[] verifiedDesktopPaths)
        {
            if (verifiedDesktopPaths == null || verifiedDesktopPaths.Length == 0)
                throw new InvalidOperationException("Guard did not verify any Claude Desktop executable paths.");
            var desktopPaths = new HashSet<string>(verifiedDesktopPaths, StringComparer.OrdinalIgnoreCase);
            uint session;
            if (!ProcessIdToSessionId(GetCurrentProcessId(), out session)) throw new Win32Exception();

            var windows = new List<IntPtr>();
            if (!EnumWindows((window, ignored) =>
            {
                if (IsWindowVisible(window) && GetWindow(window, OwnerWindow) == IntPtr.Zero)
                    windows.Add(window);
                return true;
            }, IntPtr.Zero)) throw new Win32Exception();

            bool foundDesktopWindow = false;
            var imagePath = new StringBuilder(32768);
            foreach (IntPtr window in windows)
            {
                uint id, windowSession;
                if (GetWindowThreadProcessId(window, out id) == 0 || id > Int32.MaxValue ||
                    !ProcessIdToSessionId(id, out windowSession) || windowSession != session) continue;

                using (SafeWaitHandle process = OpenProcess(QueryLimitedInformation | Synchronize, false, id))
                {
                    if (process.IsInvalid || WaitForSingleObject(process, 0) != WaitTimeout) continue;
                    int length = imagePath.Capacity;
                    imagePath.Clear();
                    if (!QueryFullProcessImageName(process, 0, imagePath, ref length)) continue;
                    string path = imagePath.ToString();
                    if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) path = path.Substring(4);
                    if (!desktopPaths.Contains(path)) continue;

                    long created, exited, kernel, user;
                    if (!GetProcessTimes(process, out created, out exited, out kernel, out user) ||
                        !ParallelRun.ConfirmDesktopMember((int)id, created) ||
                        !StillOwnsWindow(process, id, window)) continue;

                    foundDesktopWindow = true;
                    if (IsIconic(window)) ShowWindowAsync(window, RestoreWindow);
                    if (StillOwnsWindow(process, id, window) &&
                        (GetForegroundWindow() == window || SetForegroundWindow(window))) return;
                }
            }
            if (foundDesktopWindow)
                throw new InvalidOperationException("Windows kept the current window in front. Select Claude Desktop on the taskbar.");
            throw new InvalidOperationException("No visible window of the verified Claude Desktop session was found.");
        }

        private static bool StillOwnsWindow(SafeWaitHandle process, uint id, IntPtr window)
        {
            uint windowProcess;
            return WaitForSingleObject(process, 0) == WaitTimeout && IsWindowVisible(window) &&
                GetWindowThreadProcessId(window, out windowProcess) != 0 && id == windowProcess;
        }

        private delegate bool WindowCallback(IntPtr window, IntPtr param);
        [DllImport("user32.dll", SetLastError = true)] private static extern bool EnumWindows(WindowCallback callback, IntPtr param);
        [DllImport("user32.dll")] private static extern IntPtr GetWindow(IntPtr window, uint command);
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr window);
        [DllImport("user32.dll")] private static extern bool ShowWindowAsync(IntPtr window, int command);
        [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr window);
        [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint id);
        [DllImport("kernel32.dll")] private static extern uint GetCurrentProcessId();
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ProcessIdToSessionId(uint id, out uint session);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeWaitHandle OpenProcess(uint access, bool inherit, uint id);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(SafeWaitHandle process, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetProcessTimes(SafeWaitHandle process,
            out long created, out long exited, out long kernel, out long user);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(SafeWaitHandle process, uint flags, StringBuilder path, ref int size);
    }
}
