using System;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;

namespace ClaudeGuardNative
{
    internal sealed partial class GuardMainWindow
    {
        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegisterWindowMessageW")]
        private static extern uint RegisterShellMessage(string value);
        [DllImport("user32.dll", EntryPoint = "SetClassLongPtrW", SetLastError = true)]
        private static extern IntPtr SetClassIcon(IntPtr window, int index, IntPtr value);
        [DllImport("user32.dll", EntryPoint = "GetClassLongPtrW", SetLastError = true)]
        private static extern IntPtr ReadClassIcon(IntPtr window, int index);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SetCurrentProcessExplicitAppUserModelID(string value);

        private const int BigClassIcon = -14, SmallClassIcon = -34;
        private readonly uint buttonReadyMessage = RegisterShellMessage("TaskbarButtonCreated");
        private readonly uint shellReadyMessage = RegisterShellMessage("TaskbarCreated");
        private bool classIconsSaved, shellUpdateQueued, trayReattach, disposingIcons, settingIcons;
        private IntPtr previousClassIcon, previousSmallClassIcon;

        internal static void IdentifyDashboard()
        {
            try
            {
                int code = SetCurrentProcessExplicitAppUserModelID("ClaudeGuard.Native.Dashboard");
                GuardRunLog.Write("SetCurrentProcessExplicitAppUserModelID", code.ToString());
            }
            catch (Exception error) { GuardRunLog.Error("Dashboard.Identity", error); }
        }

        private void SaveClassIcons(IntPtr hwnd)
        {
            if (!classIconsSaved)
            {
                previousClassIcon = ReadClassIcon(hwnd, BigClassIcon);
                previousSmallClassIcon = ReadClassIcon(hwnd, SmallClassIcon);
                classIconsSaved = true;
            }
        }

        // The taskbar, window frame and notification icon use the same frame.
        internal static bool PublishShield(IntPtr hwnd, IntPtr big, IntPtr small)
        {
            const uint setIcon = 0x80, getIcon = 0x7F;
            if (hwnd == IntPtr.Zero || big == IntPtr.Zero || small == IntPtr.Zero) return false;
            SetClassIcon(hwnd, BigClassIcon, big);
            SetClassIcon(hwnd, SmallClassIcon, small);
            SendIconMessage(hwnd, setIcon, new IntPtr(1), big);
            SendIconMessage(hwnd, setIcon, IntPtr.Zero, small);
            return SendIconMessage(hwnd, getIcon, IntPtr.Zero, IntPtr.Zero) == small &&
                   SendIconMessage(hwnd, getIcon, new IntPtr(1), IntPtr.Zero) == big &&
                   ReadClassIcon(hwnd, BigClassIcon) == big &&
                   ReadClassIcon(hwnd, SmallClassIcon) == small;
        }

        private void ReleaseClassIcons(IntPtr hwnd)
        {
            disposingIcons = true;
            if (classIconsSaved && hwnd != IntPtr.Zero)
            {
                SetClassIcon(hwnd, BigClassIcon, previousClassIcon);
                SetClassIcon(hwnd, SmallClassIcon, previousSmallClassIcon);
            }
            classIconsSaved = false;
        }

        private IntPtr OnShellMessage(IntPtr hwnd, int msg, IntPtr argument, IntPtr data, ref bool handled)
        {
            if (msg == 2) { ReleaseClassIcons(hwnd); return IntPtr.Zero; }
            if (disposingIcons || msg == 0) return IntPtr.Zero;
            if (msg == shellReadyMessage) trayReattach = true;
            if (msg == shellReadyMessage || msg == buttonReadyMessage || msg == 0x02E0 ||
                msg == 0x007E || msg == 0x031A || (msg == 5 && argument == IntPtr.Zero) ||
                (msg == 0x80 && !settingIcons && data != IntPtr.Zero))
                QueueShellUpdate();
            return IntPtr.Zero;
        }

        private void QueueShellUpdate()
        {
            if (shellUpdateQueued || disposingIcons || Dispatcher.HasShutdownStarted) return;
            shellUpdateQueued = true;
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                shellUpdateQueued = false;
                if (disposingIcons || sizingSource == null || sizingSource.IsDisposed) return;
                if (trayReattach && IsLoaded)
                {
                    trayReattach = false;
                    tray.Visible = false;
                    tray.Visible = true;
                }
                // Always read the current state, even if an older update scheduled this callback.
                SetNativeIcons();
            }));
        }

        private void SetNativeIcons()
        {
            if (settingIcons || disposingIcons) return;
            nativeIconsCurrent = false;
            settingIcons = true;
            try
            {
                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                if (hwnd == IntPtr.Zero) return;
                IntPtr small = smallIcons[(int)displayedIcon].Handle;
                IntPtr big = tray.Icon.Handle;
                // Keep the complete shield in the running button, including after Explorer
                // reconstructs it or WPF supplies a stock icon at a new display scale.
                SaveClassIcons(hwnd);
                nativeIconsCurrent = PublishShield(hwnd, big, small);
                GuardRunLog.Write("WM_SETICON", displayedIcon + " handlesMatched=" + nativeIconsCurrent);
            }
            catch (Exception error) { GuardRunLog.Error("WM_SETICON", error); }
            finally { settingIcons = false; }
        }
    }
}
