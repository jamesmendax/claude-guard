using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Shell;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace ClaudeGuardNative
{
    // A single finite-width viewport for the form; keep commands outside it.
    // Do not wrap the existing maintenance scroller in another ScrollViewer.
    internal static class PageLayout
    {
        internal static TextBlock Number(int value)
        {
            var text = new TextBlock
            {
                Text = value.ToString("00", System.Globalization.CultureInfo.InvariantCulture),
                FontFamily = new FontFamily("Consolas, Cascadia Mono"),
                FontSize = 12,
                MinWidth = 33,
                VerticalAlignment = VerticalAlignment.Center
            };
            text.SetResourceReference(TextBlock.ForegroundProperty, "Ink3Brush");
            return text;
        }

        internal static StackPanel CreateBody(Grid page)
        {
            page.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var body = new StackPanel { Margin = new Thickness(3, 3, 6, 8) };
            var scroller = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Content = body,
                IsTabStop = false
            };
            page.Children.Add(scroller);
            return body;
        }
    }


    internal sealed partial class GuardMainWindow : Window
    {
        private const int DwmwaWindowCornerPreference = 33;
        private const int DwmwcpRound = 2;

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        private readonly ImageSource[] logoSources = new ImageSource[4];
        private readonly System.Drawing.Icon[] smallIcons = new System.Drawing.Icon[4];
        private static volatile GuardMainWindow alertTarget;
        private GuardIconState displayedIcon = GuardIconState.Warning;
        private int tripVersion, actionVersion, resultVersion, acknowledgedVersion;
        private int? manualCheckVersion;
        private bool hardFailure;
        private Forms.Form activeDialog;

        [DllImport("user32.dll", EntryPoint = "SendMessageW")]
        private static extern IntPtr SendIconMessage(IntPtr window, uint message, IntPtr kind, IntPtr icon);

        private readonly TextBlock railRefreshCaption = new TextBlock();
        private readonly TextBlock railRefreshValue = new TextBlock();

        private readonly ContentControl pageHost = new ContentControl();
        private readonly OverviewPage overviewPage;
        private readonly ExitPolicyPage exitPolicyPage;
        private readonly DesktopHygienePage hygienePage;
        private readonly SystemMaintenancePage systemPage;
        private readonly Action<string> selectLanguage;
        private readonly Func<string> locateConsole;

        private readonly Forms.NotifyIcon tray;
        private readonly OrbitTrayMenu trayMenu = new OrbitTrayMenu();
        private readonly Forms.ToolStripMenuItem trayShowItem = new Forms.ToolStripMenuItem { Name = "trayShowItem" };
        private readonly Forms.ToolStripMenuItem trayCheckItem = new Forms.ToolStripMenuItem { Name = "trayCheckItem" };
        private readonly Forms.ToolStripMenuItem trayTripLogItem = new Forms.ToolStripMenuItem { Name = "trayTripLogItem" };
        private readonly Forms.ToolStripMenuItem trayHistoryItem = new Forms.ToolStripMenuItem { Name = "trayHistoryItem" };
        private readonly Forms.ToolStripMenuItem trayOpenDesktopItem = new Forms.ToolStripMenuItem { Name = "trayOpenDesktopItem" };
        private readonly Forms.ToolStripMenuItem trayOpenCliItem = new Forms.ToolStripMenuItem { Name = "trayOpenCliItem" };
        private readonly Forms.ToolStripMenuItem trayStopClaudeItem = new Forms.ToolStripMenuItem { Name = "trayStopClaudeItem" };
        private readonly Forms.ToolStripMenuItem trayHygieneItem = new Forms.ToolStripMenuItem { Name = "trayHygieneItem" };
        private readonly Forms.ToolStripMenuItem trayExitItem = new Forms.ToolStripMenuItem { Name = "trayExitItem" };

        private System.Drawing.Icon trayIconOk;
        private System.Drawing.Icon trayIconWarn;
        private System.Drawing.Icon trayIconBlocked;
        private System.Drawing.Icon trayIconProtected;
        private long monitoringSample;
        private int notificationSequence;
        private string orbitWorkspace;
        private bool orbitContinue;
        private string orbitPermission = "default";
        private string activeMode;
        private string sessionZone;
        private GuardResult lastResult;
        private DateTime? lastCheckUtc;
        private DateTime? lastReadyCheckUtc;
        private bool pendingAutoLaunch;
        private bool desktopFocusPending;
        private bool exitRequested;
        private bool hiddenByUser;
        private bool trayHintShown;
        private HwndSource sizingSource;
        private readonly DispatcherTimer sessionPoll = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        private readonly DispatcherTimer monitorExpiry = new DispatcherTimer(DispatcherPriority.Send);
        private bool nativeIconsCurrent;
        private string observedClients;
        private bool peerHintPresent;
        private DateTime lastIdleCheckUtc;
        private string attemptedClients;
        private string attemptedPolicyFiles;
        private DateTime lastAdoptionAttemptUtc;

        internal GuardMainWindow(bool autoLaunchDesktop)
            : this(autoLaunchDesktop, null, null, UiStrings.SetPreference, GuardEngine.FindSiblingConsole)
        {
        }

        internal GuardMainWindow(bool autoLaunchDesktop, ExitPolicyPage policy, DesktopHygienePage hygiene,
            Action<string> selectLanguage, Func<string> locateConsole)
        {
            pendingAutoLaunch = autoLaunchDesktop;
            this.selectLanguage = selectLanguage;
            this.locateConsole = locateConsole;

            LoadThemeDictionary();

            Title = "Claude Guard " + GuardEngine.DisplayVersion;
            Rect workArea = SystemParameters.WorkArea;
            MinWidth = Math.Min(720, workArea.Width);
            MinHeight = Math.Min(480, workArea.Height);
            Width = Math.Max(MinWidth, Math.Min(1200, workArea.Width - 32));
            Height = Math.Max(MinHeight, Math.Min(800, workArea.Height - 32));
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            WindowStyle = WindowStyle.None;
            ResizeMode = ResizeMode.CanResize;
            Background = BrushFrom("#FDFDFC");
            FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI");
            UseLayoutRounding = true;
            SnapsToDevicePixels = true;
            TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
            foreach (GuardIconState state in Enum.GetValues(typeof(GuardIconState)))
            {
                logoSources[(int)state] = AppIcons.CreateWindowIconSource(state);
                smallIcons[(int)state] = AppIcons.CreateTrayIcon(state, 16);
            }
            Icon = logoSources[(int)displayedIcon];

            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 40,
                ResizeBorderThickness = new Thickness(6),
                GlassFrameThickness = new Thickness(1),
                CornerRadius = new CornerRadius(0)
            });

            // Initialize modular pages
            overviewPage = new OverviewPage();
            exitPolicyPage = policy ?? new ExitPolicyPage();
            hygienePage = hygiene ?? new DesktopHygienePage();
            systemPage = new SystemMaintenancePage();

            overviewPage.AttachRefreshStatus(railRefreshCaption, railRefreshValue);
            WirePageEvents();

            Content = BuildOrbitShell();
            trayIconProtected = AppIcons.CreateTrayIcon(GuardIconState.Protected, 32);
            trayIconOk = AppIcons.CreateTrayIcon(GuardIconState.Ready);
            trayIconWarn = AppIcons.CreateTrayIcon(GuardIconState.Warning);
            trayIconBlocked = AppIcons.CreateTrayIcon(GuardIconState.Blocked);

            trayShowItem.Click += delegate { RestoreWindow(); };
            trayCheckItem.Click += delegate { RequestManualCheck(); };
            trayTripLogItem.Click += delegate
            {
                RestoreWindow();
                OrbitShow(OrbitPage.Activity);
            };
            trayHistoryItem.Click += delegate { OpenIncidentDrawer(); };
            trayOpenDesktopItem.Click += delegate { StartGuardedDesktopLaunch(); };
            trayOpenCliItem.Click += delegate { LaunchGuardedCliTerminal(); };
            trayStopClaudeItem.Click += delegate { ConfirmStopClaude(); };
            trayHygieneItem.Click += delegate { RestoreWindow(); SelectTab(2); };
            trayExitItem.Click += delegate { ExitFromTray(); };

            trayMenu.Items.AddRange(new Forms.ToolStripItem[]
            {
                trayShowItem, trayCheckItem, trayTripLogItem, trayHistoryItem, trayOpenDesktopItem, trayOpenCliItem, trayStopClaudeItem,
                new Forms.ToolStripSeparator(), trayHygieneItem,
                new Forms.ToolStripSeparator(), trayExitItem
            });

            trayMenu.Opening += delegate { trayExitItem.Enabled = CanExitFromTray(); };
            tray = new Forms.NotifyIcon
            {
                Icon = trayIconWarn,
                ContextMenuStrip = trayMenu
            };
            tray.DoubleClick += delegate { RestoreWindow(); };
            tray.MouseClick += delegate(object sender, Forms.MouseEventArgs args)
            {
                if (args.Button == Forms.MouseButtons.Left) RestoreWindow();
            };

            SourceInitialized += OnSourceInitialized;
            IsVisibleChanged += delegate { if (IsVisible) { SetNativeIcons(); QueueShellUpdate(); } };
            Loaded += delegate
            {
                tray.Visible = true;
                QueueShellUpdate();
                GuardRunLog.Write("Dashboard.Loaded", "Tray.Visible=True");
                TriggerStatusCheck();
                sessionPoll.Start();
            };
            monitorExpiry.Tick += MonitorExpired;
            sessionPoll.Tick += delegate
            {
                if (!nativeIconsCurrent) SetNativeIcons();
                if (displayedIcon == GuardIconState.Protected && !FreshMonitor()) SyncVisualState();
                CheckCurrentSession(false);
            };
            Closing += OnWindowClosing;
            Closed += OnWindowClosed;

            ApplyLocalization();
        }

        private void LoadThemeDictionary()
        {
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Theme.xaml"))
            {
                if (stream == null)
                    throw new InvalidOperationException("Embedded WPF Theme.xaml resource is missing.");
                var dict = (ResourceDictionary)XamlReader.Load(stream);
                Resources.MergedDictionaries.Add(dict);
            }
        }

        private void OnSourceInitialized(object sender, EventArgs e)
        {
            alertTarget = this;
            sizingSource = PresentationSource.FromVisual(this) as HwndSource;
            if (sizingSource != null)
            {
                sizingSource.AddHook(SizeForWorkArea);
                sizingSource.AddHook(OnShellMessage);
                FitWorkArea(true);
            }
            SetNativeIcons();
            try
            {
                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                int preference = DwmwcpRound;
                DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref preference, sizeof(int));
            }
            catch (Exception)
            {
                // Older Windows 10 builds ignore DWMWA_WINDOW_CORNER_PREFERENCE safely.
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ScreenBounds
        {
            public int Left, Top, Right, Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ScreenInfo
        {
            public int Size;
            public ScreenBounds Screen, Work;
            public uint Flags;
        }

        [DllImport("user32.dll")]
        private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);

        [DllImport("user32.dll", EntryPoint = "GetMonitorInfoW")]
        private static extern bool ReadScreenInfo(IntPtr monitor, ref ScreenInfo info);

        private static bool ScreenForWindow(IntPtr hwnd, out ScreenInfo info)
        {
            info = new ScreenInfo { Size = Marshal.SizeOf(typeof(ScreenInfo)) };
            IntPtr monitor = MonitorFromWindow(hwnd, 2);
            return monitor != IntPtr.Zero && ReadScreenInfo(monitor, ref info) &&
                info.Work.Right > info.Work.Left && info.Work.Bottom > info.Work.Top;
        }

        private void FitWorkArea(bool initial)
        {
            ScreenInfo screen;
            if (sizingSource == null || sizingSource.IsDisposed || sizingSource.CompositionTarget == null ||
                !ScreenForWindow(sizingSource.Handle, out screen)) return;
            // WPF already scales the content. Convert only the physical work area.
            Matrix transform = sizingSource.CompositionTarget.TransformFromDevice;
            double w = (screen.Work.Right - screen.Work.Left) * transform.M11;
            double h = (screen.Work.Bottom - screen.Work.Top) * transform.M22;
            if (w <= 0 || h <= 0) return;
            MinWidth = Math.Min(720, w);
            MinHeight = Math.Min(480, h);
            if (WindowState != WindowState.Normal) return;
            Width = Math.Max(MinWidth, Math.Min(initial ? 1200 : Width, initial ? w - 32 : w));
            Height = Math.Max(MinHeight, Math.Min(initial ? 800 : Height, initial ? h - 32 : h));
        }

        private IntPtr SizeForWorkArea(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (message == 0x02E0 || message == 0x007E || (message == 0x001A && wParam.ToInt64() == 47))
            {
                // Let WPF process the suggested DPI rectangle before applying bounds.
                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate { FitWorkArea(false); }));
            }
            else if (message == 0x0024 && lParam != IntPtr.Zero)
            {
                ScreenInfo info;
                if (ScreenForWindow(hwnd, out info))
                {
                    // WM_GETMINMAXINFO expresses maximized bounds in monitor-relative pixels.
                    // Leave both tracking limits intact so normal resizing remains available.
                    Marshal.WriteInt32(lParam, 8, info.Work.Right - info.Work.Left);
                    Marshal.WriteInt32(lParam, 12, info.Work.Bottom - info.Work.Top);
                    Marshal.WriteInt32(lParam, 16, info.Work.Left - info.Screen.Left);
                    Marshal.WriteInt32(lParam, 20, info.Work.Top - info.Screen.Top);
                    handled = true;
                }
            }
            return IntPtr.Zero;
        }

        protected override void OnPreviewKeyDown(KeyEventArgs e)
        {
            base.OnPreviewKeyDown(e);
            if (incidentOverlay != null) return;
            if (e.Handled) return;
            var mods = Keyboard.Modifiers;
            int index;
            if (e.Key == Key.Tab && (mods == ModifierKeys.Control || mods == (ModifierKeys.Control | ModifierKeys.Shift)))
                index = ((int)OrbitSection(orbitPage) + ((mods & ModifierKeys.Shift) != 0 ? 6 : 1)) % 7;
            else if (e.Key >= Key.D1 && e.Key <= Key.D7 && mods == ModifierKeys.Control)
                index = (int)e.Key - (int)Key.D1;
            else return;
            var page = (OrbitPage)index;
            OrbitShow(page);
            if (orbitLinks.ContainsKey(page)) orbitLinks[page].Focus();
            e.Handled = true;
        }

        private void SelectTab(int tabIndex) { NavigateOrbit(tabIndex); }

        private void WirePageEvents()
        {
            // Overview page
            overviewPage.CheckRequested += RequestManualCheck;
            overviewPage.StopClaudeRequested += ConfirmStopClaude;
            overviewPage.ConfigureFirewallRequested += ConfirmConfiguration;
            overviewPage.LaunchCliRequested += LaunchGuardedCliTerminal;
            overviewPage.LaunchDesktopRequested += StartGuardedDesktopLaunch;
            overviewPage.OpenProxySettingsRequested += OpenWindowsProxySettings;
            overviewPage.OpenTimeZoneSettingsRequested += delegate { OpenWindowsSettings("ms-settings:dateandtime"); };
            overviewPage.NavigateToTabRequested += SelectTab;
            overviewPage.ShowFullIpChanged += delegate(bool show) { exitPolicyPage.ShowFullIp = show; };

            // Exit Policy page
            exitPolicyPage.ShowFullIpChanged += delegate(bool show) { overviewPage.ShowFullIp = show; };
            exitPolicyPage.PolicySaved += delegate
            {
                if (activeMode == null)
                    TriggerStatusCheck();
            };

            // Desktop Hygiene page
            hygienePage.HygieneChanged += delegate
            {
                if (activeMode == null)
                    TriggerStatusCheck();
            };

            // System & Maintenance page
            systemPage.RefreshFirewallRequested += ConfirmConfiguration;
            systemPage.RemoveFirewallRulesRequested += delegate
            {
                RunGuiMaintenance("--remove-rules",
                    UiStrings.T("Remove Native Guard Windows Firewall rules? Ensure Claude is closed first.",
                        "确定移除 Native Guard 的 Windows 防火墙规则？请先关闭 Claude。"));
            };
            systemPage.CreateShortcutRequested += CreateDesktopShortcut;
            systemPage.InstallRefreshTaskRequested += delegate
            {
                RunGuiMaintenance("--install --enable-refresh",
                    UiStrings.T("Install Native Guard " + GuardEngine.VersionText + " to Program Files and enable 5-minute background firewall refresh?",
                        "确定将 Native Guard " + GuardEngine.VersionText + " 安装到 Program Files 并启用 5 分钟后台自动刷新计划任务？"));
            };
            systemPage.DisableRefreshTaskRequested += delegate
            {
                RunGuiMaintenance("--disable-refresh",
                    UiStrings.T("Disable the Native Guard auto-refresh scheduled task?",
                        "确定关闭 Native Guard 后台自动刷新计划任务？"));
            };
            systemPage.SessionTimeZoneChanged += delegate(string tz)
            {
                sessionZone = tz;
                SyncVisualState();
            };
            systemPage.OpenRegionalRequested += OpenRegionalSettings;
            systemPage.OpenDnsRequested += OpenDnsSettings;
            systemPage.VerifyPackageRequested += VerifyPackage;
            systemPage.OpenLogsFolderRequested += OpenLogsFolder;
            systemPage.ExportDiagnosticsRequested += ExportDiagnostics;
            systemPage.UninstallRequested += delegate
            {
                RunGuiMaintenance("--uninstall --remove-rules",
                    UiStrings.T("Uninstall Native Guard " + GuardEngine.VersionText + " from Program Files and remove its firewall rules?",
                        "确定从 Program Files 卸载 Native Guard " + GuardEngine.VersionText + " 并同时移除其防火墙规则？"));
            };
            systemPage.ShowLimitationsRequested += ShowLimitations;
        }

        private void SwitchLanguage(string lang)
        {
            selectLanguage(lang);
            ApplyLocalization();
        }

        private void ApplyLocalization()
        {
            railRefreshCaption.Text = UiStrings.T("Auto refresh", "后台自动刷新");
            trayShowItem.Text = UiStrings.T("Show Claude Guard", "显示主窗口");
            trayHistoryItem.Text = UiStrings.T("Run log", "运行记录");
            trayCheckItem.Text = UiStrings.T("Check protection", "重新检查状态");
            trayStopClaudeItem.Text = UiStrings.T("Stop Claude processes", "停止 Claude 进程树");
            trayHygieneItem.Text = UiStrings.T("Desktop cleanup", "桌面端清理");
            trayExitItem.Text = UiStrings.T("Exit Guard", "\u9000\u51fa Guard");

            overviewPage.ApplyLocalization();
            exitPolicyPage.ApplyLocalization();
            hygienePage.ApplyLocalization();
            systemPage.ApplyLocalization();

            SyncVisualState();
        }

        private void RequestManualCheck()
        {
            // Capture before discovery so a cutoff during the check still wins.
            manualCheckVersion = System.Threading.Volatile.Read(ref tripVersion);
            try { TriggerStatusCheck(); }
            finally { manualCheckVersion = null; }
        }

        private void TriggerStatusCheck()
        {
            CheckCurrentSession(true);
        }

        private void CheckCurrentSession(bool requested)
        {
            if (activeMode != null)
                return;
            int count;
            string clients = ReadClientProcessSignature(out count);
            bool changed = !String.Equals(clients, observedClients, StringComparison.Ordinal);
            observedClients = clients;
            string stateFile = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "ClaudeGuardNative", "firewall.json");
            string policies = ReadFileSignature(stateFile) + "|" + ReadFileSignature(ExitPolicyStore.DefaultPath);
            bool policyChanged = !String.Equals(policies, attemptedPolicyFiles, StringComparison.Ordinal);
            DateTime now = DateTime.UtcNow;
            bool peerHint = count > 0 && (ParallelRun.DesktopPresentForUi() || ParallelRun.StudioPresentForUi());
            bool peerChanged = peerHint != peerHintPresent;
            peerHintPresent = peerHint;
            bool checkDue = requested || changed || policyChanged || peerChanged || (now - lastIdleCheckUtc).TotalMinutes >= 5;
            bool peerVerified = lastResult != null && (lastResult.VerifiedDesktopSession || lastResult.VerifiedStudioOnly);
            if (count == 0 || (peerHint && (checkDue || peerVerified)))
            {
                attemptedClients = null;
                if (checkDue)
                {
                    lastIdleCheckUtc = now;
                    attemptedPolicyFiles = policies;
                    StartAction("Status");
                }
                return;
            }

            double secondsSinceAttempt = (now - lastAdoptionAttemptUtc).TotalSeconds;
            if (requested || attemptedClients == null || policyChanged ||
                secondsSinceAttempt >= 60 ||
                (secondsSinceAttempt >= 8 && !String.Equals(clients, attemptedClients, StringComparison.Ordinal)))
            {
                attemptedClients = clients;
                attemptedPolicyFiles = policies;
                lastAdoptionAttemptUtc = now;
                StartAction("Adopt");
            }
        }

        private static string ReadFileSignature(string path)
        {
            try
            {
                var file = new FileInfo(path);
                return file.Exists ? file.LastWriteTimeUtc.Ticks + ":" + file.Length : "";
            }
            catch (IOException) { return ""; }
            catch (UnauthorizedAccessException) { return ""; }
        }

        private static string ReadClientProcessSignature(out int count)
        {
            var clients = new List<string>();
            Process[] candidates;
            try { candidates = Process.GetProcessesByName("claude"); }
            catch (Win32Exception) { count = 0; return ""; }
            using (Process current = Process.GetCurrentProcess())
            {
                int sessionId = current.SessionId;
                foreach (Process candidate in candidates)
                using (candidate)
                {
                    try
                    {
                        if (!candidate.HasExited && candidate.SessionId == sessionId)
                            clients.Add(candidate.Id + ":" + candidate.StartTime.ToUniversalTime().Ticks);
                    }
                    catch (InvalidOperationException) { }
                    catch (Win32Exception) { }
                }
            }
            clients.Sort(StringComparer.Ordinal);
            count = clients.Count;
            return String.Join(",", clients);
        }

        private int GetActionVersion()
        {
            // Only an explicit check can acknowledge a new cutoff. Automatic polls,
            // policy refreshes and launches inherit the last confirmed recovery.
            return manualCheckVersion ?? acknowledgedVersion;
        }

        private void StartAction(string mode)
        {
            if (activeMode != null)
                return;
            actionVersion = GetActionVersion();
            int ticket = ++notificationSequence;
            monitoringSample = 0;
            activeMode = mode;
            string requestedZone = mode == "Launch" ? sessionZone : null;
            Action<GuardResult> onMonitoringUpdate = null;
            if (mode == "Launch" || mode == "Adopt")
                onMonitoringUpdate = value =>
                {
                    long captured = Stopwatch.GetTimestamp();
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (notificationSequence != ticket || activeMode != mode) return;
                        monitoringSample = captured;
                        MonitoringUpdated(mode, value);
                    }));
                };
            SyncVisualState();

            Task.Factory.StartNew(delegate
            {
                GuardResult result;
                try
                {
                    if (mode == "ApproveFirewallCheck")
                        result = GuardEngine.RequestFirewallVerification();
                    else if (mode == "Configure" || mode == "Repair")
                        result = GuardEngine.RequestConfiguration("StatusOverview", repair: mode == "Repair");
                    else
                        result = GuardEngine.Run(mode == "Status" ? "StatusOverview" : mode, requestedZone, null, onMonitoringUpdate);
                }
                catch (Exception ex)
                {
                    result = GuardResult.Failure(ex.Message);
                }

                DateTime completedUtc = DateTime.UtcNow;
                Dispatcher.BeginInvoke(new Action(delegate { ActionCompleted(mode, result, completedUtc); }));
            });
        }

        // An indicator can expire independently of the slower process survey.
        // Always check the original monotonic timestamp again when the UI wakes.
        private static int MonitorRemainingMs(long sample, long now)
        {
            if (sample <= 0 || now < sample) return 0;
            long age = now - sample;
            long lifetime = Stopwatch.Frequency * SessionProtection.LocalEvidenceMilliseconds / 1000L;
            if (age >= lifetime) return 0;
            return (int)(((lifetime - age) * 1000L + Stopwatch.Frequency - 1) / Stopwatch.Frequency);
        }

        private bool FreshMonitor()
        {
            return MonitorRemainingMs(monitoringSample, Stopwatch.GetTimestamp()) > 0 &&
                resultVersion == System.Threading.Volatile.Read(ref tripVersion);
        }

        private void ScheduleMonitorExpiry()
        {
            monitorExpiry.Stop();
            if (displayedIcon != GuardIconState.Protected || Dispatcher.HasShutdownStarted) return;
            int delay = MonitorRemainingMs(monitoringSample, Stopwatch.GetTimestamp());
            monitorExpiry.Interval = TimeSpan.FromMilliseconds(Math.Max(1, delay));
            monitorExpiry.Start();
        }

        private void MonitorExpired(object sender, EventArgs args)
        {
            monitorExpiry.Stop();
            if (displayedIcon != GuardIconState.Protected || Dispatcher.HasShutdownStarted) return;
            if (FreshMonitor()) { ScheduleMonitorExpiry(); return; }
            if (resultVersion != System.Threading.Volatile.Read(ref tripVersion))
            {
                ShowProtectionAlert();
                return;
            }
            ApplyIcon(GuardIconState.Warning);
            SyncVisualState();
        }

        private void MonitoringUpdated(string mode, GuardResult result)
        {
            if (!IsLoaded || activeMode != mode)
                return;
            bool first = lastResult == null || !lastResult.SessionMonitored;
            if (lastResult != null)
            {
                if (result.RefreshTaskState == "Not checked")
                    result.RefreshTaskState = lastResult.RefreshTaskState;
                if (!result.DesktopAutoStartChecked && !result.DesktopAutoStart)
                {
                    result.DesktopAutoStartChecked = lastResult.DesktopAutoStartChecked;
                    result.DesktopAutoStart = lastResult.DesktopAutoStart;
                }
            }
            resultVersion = actionVersion;
            hardFailure = false;
            lastResult = result;
            SyncVisualState();

            if (first && mode == "Launch" && result.SessionMonitored)
            {
                if (UiStrings.AutoMinimizeToTray && IsVisible)
                    Hide();
                if (!IsVisible)
                    tray.ShowBalloonTip(3000,
                        UiStrings.T("Guarding Claude Desktop", "正在守卫 Claude Desktop"),
                        UiStrings.T("Double-click the tray icon to restore.", "双击托盘图标可恢复主窗口。"),
                        Forms.ToolTipIcon.Info);
            }
            TryPendingDesktopLaunch(false);
        }

        private void RecordCheckCompletion(string finishedMode, GuardResult result, DateTime completedUtc)
        {
            if (finishedMode != "Status")
                return;
            lastCheckUtc = completedUtc;
            if (result != null && result.Ready)
                lastReadyCheckUtc = completedUtc;
        }

        private void ActionCompleted(string finishedMode, GuardResult result, DateTime completedUtc)
        {
            if (!IsLoaded)
                return;
            RecordCheckCompletion(finishedMode, result, completedUtc);
            bool monitored = (lastResult != null && lastResult.SessionMonitored) ||
                (result != null && result.AdoptedSession);
            activeMode = null;

            if (finishedMode == "Adopt" && result != null && !result.Ready && !result.Ok)
            {
                int remaining;
                ReadClientProcessSignature(out remaining);
                result.RunningClaudeCount = monitored ? remaining : Math.Max(result.RunningClaudeCount, remaining);
                if (monitored && remaining == 0)
                    result.Claude = "Not checked";
            }
            resultVersion = actionVersion;
            hardFailure = (finishedMode == "Launch" || (finishedMode == "Adopt" && monitored)) &&
                (result == null || (!result.Ok && result.GuardReason != "capacity" &&
                    result.GuardReason != "firewall-read-denied"));
            lastResult = result;
            SyncVisualState();
            if ((finishedMode == "Repair" || finishedMode == "ApproveFirewallCheck") && result != null && result.Ok)
            {
                TriggerStatusCheck();
                return;
            }

            if (finishedMode == "Launch" || (finishedMode == "Adopt" && monitored))
            {
                if (result == null || !result.Ok)
                {
                    RestoreWindow();
                    tray.ShowBalloonTip(5000,
                        monitored
                            ? UiStrings.T("Claude Guard Protection Triggered", "Claude Guard 已触发熔断保护")
                            : UiStrings.T("Could not start guarded Claude", "未能启动受保护的 Claude"),
                        UiStrings.MaskAddresses(DescribeGuardFailure(result)),
                        Forms.ToolTipIcon.Warning);
                }
                else if (!IsVisible && !hiddenByUser)
                {
                    RestoreWindow();
                }
            }

            if (RequiresCoverageRecheck(finishedMode, result))
            {
                TriggerStatusCheck();
                return;
            }
            if (finishedMode == "Status" || finishedMode == "Adopt")
                TryPendingDesktopLaunch(true);
        }

        internal static bool RequiresCoverageRecheck(string mode, GuardResult result)
        {
            return mode == "Launch" && result != null && !result.Ok && result.ShutdownStatus == "Confirmed" &&
                result.GuardReason == "firewall-coverage" && result.Firewall == "Effective blocks verified";
        }

        internal static string DescribeGuardFailure(GuardResult result)
        {
            if (result == null)
                return UiStrings.T("Guard session ended.", "守卫会话已中断。");
            if (result.GuardReason == "capacity")
                return UiStrings.T("Guard could not reserve a session. Check again when the current session or firewall refresh finishes.",
                    "Guard 没能取得启动所需的会话锁。请在当前守护会话或后台刷新结束后重试。");
            string reason = GuardDiagnostics.LiveTripDescription(result, UiStrings.IsChinese);
            string[] attempts = (result.ExitAttemptHistory ?? "").Split(',');
            if (result.ExitStatus == "Probe failed" && attempts.Length == result.ExitProbeAttempts &&
                Array.TrueForAll(attempts, attempt => attempt == "TLS.Timeout") &&
                (reason.Length == 0 || result.GuardReason == "exit-unverified"))
                reason = UiStrings.T(
                "The secure connection to the exit-check site timed out. Guard could not verify the exit IP after " + attempts.Length + (attempts.Length == 1 ? " attempt." : " attempts."),
                "与出口检查网站建立安全连接超时，共尝试 " + attempts.Length + " 次。Guard 未能核实出口 IP。");
            if (reason.Length == 0) return result.Message;
            if (result.ShutdownStatus == "Confirmed")
                return reason + UiStrings.T(" Windows confirmed that the guarded processes exited.", "Windows 已确认受守护的进程全部退出。");
            if (result.ShutdownStatus == "Unconfirmed")
                return reason + UiStrings.T(" Guard requested shutdown. Windows has not confirmed that every process exited.", "Guard 已请求关闭 Claude，Windows 尚未确认所有进程都已退出。");
            return reason;
        }

        // Called after the emergency cutoff, possibly on a worker thread. Queue the
        // icon change without waiting for cleanup, PowerShell or a new status poll.
        internal static void SignalProtectionTrip()
        {
            GuardMainWindow window = alertTarget;
            if (window == null || window.Dispatcher.HasShutdownStarted) return;
            int version = System.Threading.Interlocked.Increment(ref window.tripVersion);
            window.Dispatcher.BeginInvoke(DispatcherPriority.Send, new Action(delegate {
                if (alertTarget == window && window.resultVersion < version)
                    window.ShowProtectionAlert();
            }));
        }

        private void ShowProtectionAlert()
        {
            ApplyIcon(GuardIconState.Blocked);
            trayOpenDesktopItem.Enabled = trayOpenCliItem.Enabled = false;
            SyncOrbit(displayedIcon);
            overviewPage.SetTripAlert(System.Threading.Volatile.Read(ref tripVersion));
            trayTripLogItem.Text = UiStrings.T("View trip log", "\u67e5\u770b\u7194\u65ad\u8bb0\u5f55");
            SetTrayText(UiStrings.T("Claude Guard · Protection triggered", "Claude Guard · 防护已触发"));
        }

        private void ApplyIcon(GuardIconState state)
        {
            if (displayedIcon == state)
            {
                if (!nativeIconsCurrent) SetNativeIcons();
                return;
            }
            displayedIcon = state;
            Icon = logoSources[(int)state];
            tray.Icon = state == GuardIconState.Ready ? trayIconOk :
                state == GuardIconState.Protected ? trayIconProtected :
                state == GuardIconState.Warning ? trayIconWarn : trayIconBlocked;
            if (activeDialog != null && !activeDialog.IsDisposed) activeDialog.Icon = tray.Icon;
            SetNativeIcons();
            QueueShellUpdate();
        }

        private void UpdateProtectionIcon(bool checking)
        {
            // A result from a check started before the trip cannot prove recovery.
            if (resultVersion != System.Threading.Volatile.Read(ref tripVersion))
            {
                ShowProtectionAlert();
                return;
            }
            GuardResult r = lastResult;
            if (checking)
            {
                if (displayedIcon != GuardIconState.Blocked) ApplyIcon(GuardIconState.Warning);
                return;
            }
            if (hardFailure) { ApplyIcon(GuardIconState.Blocked); return; }
            if (r == null || r.GuardReason == "capacity")
            {
                if (displayedIcon != GuardIconState.Blocked) ApplyIcon(GuardIconState.Warning);
                return;
            }
            bool unsafeResult = GuardDiagnostics.LiveTrip(r) || r.ProcessIdentityFailure || r.ShutdownStatus == "Unconfirmed" ||
                r.FirewallSetupReason == "AdapterChanged" || r.ExitStatus == "Policy mismatch" ||
                r.ExitFailureStage == "Bind" || r.ExitFailureStage == "Deadline" ||
                r.Route == "Disconnected" || r.Route == "Unverified" ||
                r.RegionalStatus == "Blocked" || r.TimeZoneStatus == "Mismatch" ||
                (!String.IsNullOrEmpty(r.ProxyIssue) && r.ProxyIssue != "None");
            if (unsafeResult || overviewPage.StatusTone == NodeTone.Danger)
            {
                ApplyIcon(GuardIconState.Blocked);
                return;
            }
            bool verified = r.Ok && (r.Ready || r.VerifiedDesktopSession || OverviewSignals.IsMonitoring(r, activeMode)) &&
                r.Route == "VPN route verified" && r.Firewall == "Effective blocks verified" &&
                r.ExitStatus == "Verified" && (r.TimeZoneStatus == "Matched" || r.AdoptedSession);
            if (verified && (overviewPage.StatusTone == NodeTone.Ok || overviewPage.StatusTone == NodeTone.Warn))
                acknowledgedVersion = resultVersion;
            if (acknowledgedVersion != resultVersion)
            {
                ShowProtectionAlert();
                return;
            }
            // The inactive, unchecked and transitional Overview states carry no verdict.
            bool warning = overviewPage.StatusTone == NodeTone.Warn &&
                (verified || r.CanRepair || r.Firewall == "Setup required" || r.Firewall == "Repair required" ||
                 r.RunningClaudeCount > 0 || r.ExitStatus == "Disabled" || r.ExitStatus == "Not configured" ||
                 GuardEngine.NeedsFirewallApproval(r));
            if (verified && r.SessionMonitored && r.RunningClaudeCount > 0 &&
                (activeMode == "Launch" || activeMode == "Adopt") && FreshMonitor() && !warning)
                ApplyIcon(GuardIconState.Protected);
            else if (verified && !warning && !r.SessionMonitored && r.RunningClaudeCount == 0 && r.Ready)
                ApplyIcon(GuardIconState.Ready);
            else if (verified || displayedIcon != GuardIconState.Blocked)
                ApplyIcon(GuardIconState.Warning);
        }

        private void SyncVisualState()
        {
            bool hasConsole = locateConsole() != null;
            overviewPage.UpdateState(lastResult, activeMode, sessionZone, hasConsole, lastCheckUtc, lastReadyCheckUtc, desktopFocusPending, FreshMonitor());
            bool checking = activeMode != null && !OverviewSignals.IsMonitoring(lastResult, activeMode);
            systemPage.UpdateStatus(checking ? null : lastResult);
            systemPage.SetBusy(activeMode != null);
            string taskState = lastResult == null || checking ? null : lastResult.RefreshTaskState;
            bool taskRunning = !String.IsNullOrEmpty(taskState) &&
                (taskState.StartsWith("Ready", StringComparison.OrdinalIgnoreCase) ||
                 taskState.StartsWith("Running", StringComparison.OrdinalIgnoreCase));
            if (taskRunning)
            {
                railRefreshValue.Text = taskState.StartsWith("Running", StringComparison.OrdinalIgnoreCase)
                    ? UiStrings.T("Running", "运行中") : UiStrings.T("Enabled", "已启用");
                railRefreshValue.SetResourceReference(TextBlock.ForegroundProperty, "Ink2Brush");
            }
            else if (taskState != null && taskState.StartsWith("Refresh failed (", StringComparison.Ordinal))
            {
                railRefreshValue.Text = UiStrings.T("Last run failed", "上次刷新失败");
                railRefreshValue.Foreground = BrushFrom("#C92C1A");
            }
            else if (String.Equals(taskState, "Not installed", StringComparison.OrdinalIgnoreCase))
            {
                railRefreshValue.Text = UiStrings.T("Not set", "未安装");
                railRefreshValue.Foreground = BrushFrom("#5E6363");
            }
            else
            {
                railRefreshValue.Text = UiStrings.TranslateStatus(taskState ?? "Not checked");
                railRefreshValue.Foreground = BrushFrom("#5E6363");
            }

            UpdateProtectionIcon(checking);
            ScheduleMonitorExpiry();
            if (acknowledgedVersion != System.Threading.Volatile.Read(ref tripVersion))
                ShowProtectionAlert();
            else
            {
                overviewPage.SetTripAlert(0);
                trayTripLogItem.Text = UiStrings.T("Trip log", "\u7194\u65ad\u8bb0\u5f55");
                SetTrayText("Claude Guard · " + overviewPage.TraySummary);
            }

            // Tray menu item enablement
            bool idle = activeMode == null;
            trayCheckItem.Enabled = idle;
            trayExitItem.Enabled = CanExitFromTray();
            trayOpenDesktopItem.Enabled = !desktopFocusPending && CanOpenDesktop(lastResult, sessionZone, activeMode);
            trayOpenCliItem.Enabled = hasConsole && CanOpenCli(lastResult, sessionZone, activeMode);
            trayOpenDesktopItem.Text = ClientActionLabel(checking ? null : lastResult, true, trayOpenDesktopItem.Enabled);
            trayOpenCliItem.Text = ClientActionLabel(checking ? null : lastResult, false, trayOpenCliItem.Enabled);
            trayStopClaudeItem.Enabled = overviewPage.CanStop;
            if (acknowledgedVersion != System.Threading.Volatile.Read(ref tripVersion))
                trayOpenDesktopItem.Enabled = trayOpenCliItem.Enabled = false;
            SyncOrbit(displayedIcon);
        }

        internal static string DesktopActionLabel(GuardResult result)
        {
            return ClientActionLabel(result, true, true);
        }

        internal static string ClientActionLabel(GuardResult result, bool desktop, bool enabled)
        {
            if (desktop && result != null && result.VerifiedDesktopSession)
                return UiStrings.T("Show Claude Desktop", "显示 Claude Desktop");
            if (enabled && result != null && (GuardEngine.NeedsFirewallApproval(result) ||
                (result.CanRepair && result.Firewall == "Repair required")))
                return desktop ? UiStrings.T("Check then launch Desktop", "核验后启动桌面端")
                    : UiStrings.T("Check then launch CLI", "核验后启动 CLI");
            return desktop ? UiStrings.T("Launch Claude Desktop", "启动 Claude Desktop")
                : UiStrings.T("Launch CLI", "启动 CLI");
        }

        internal static bool CanOpenDesktop(GuardResult result, string requestedZone, string mode)
        {
            return CanRequestClient(result, mode) && (result.VerifiedDesktopSession ||
                (result.DesktopReady && CanStartGuardedLaunch(result, requestedZone)));
        }

        internal static bool CanOpenCli(GuardResult result, string requestedZone, string mode)
        {
            return CanRequestClient(result, mode) && result.CliReady && CanStartGuardedLaunch(result, requestedZone);
        }

        private static bool CanRequestClient(GuardResult result, string mode)
        {
            if (result == null || result.ShutdownStatus == "Unconfirmed")
                return false;
            if (mode != null)
                return (mode == "Launch" || mode == "Adopt") && result.SessionMonitored && HasHealthyDesktopObserverResult(result);
            if (result.VerifiedDesktopSession)
                return HasHealthyDesktopObserverResult(result);
            if (result.VerifiedStudioOnly)
                return result.Ok && result.Ready && result.Firewall == "Effective blocks verified";
            return result.RunningClaudeCount == 0 && !String.Equals(result.Claude, "Already running", StringComparison.OrdinalIgnoreCase);
        }

        private static bool CanStartGuardedLaunch(GuardResult result, string requestedZone)
        {
            bool proxyConflict = !String.IsNullOrEmpty(result.ProxyIssue) &&
                !String.Equals(result.ProxyIssue, "None", StringComparison.OrdinalIgnoreCase);
            if (result.RegionalStatus == "Blocked" || result.RegionalStatus == "Unverified" ||
                result.ProcessIdentityFailure || proxyConflict || !String.Equals(result.Route, "VPN route verified", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(result.ExitStatus, "Policy mismatch", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(result.ExitStatus, "Probe failed", StringComparison.OrdinalIgnoreCase) ||
                !TimeZoneAllowsLaunch(result, requestedZone))
                return false;

            if (GuardEngine.NeedsFirewallApproval(result) ||
                (result.CanRepair && String.Equals(result.Firewall, "Repair required", StringComparison.OrdinalIgnoreCase)))
                return true;
            return String.Equals(result.Firewall, "Effective blocks verified", StringComparison.OrdinalIgnoreCase) &&
                (result.Ready || HasHealthyDesktopObserverResult(result) || result.TimeZoneStatus == "Mismatch");
        }

        internal static bool SessionTimeZoneConflicts(GuardResult result, string requestedZone)
        {
            return !String.IsNullOrEmpty(result.ExitTimeZone) && !String.IsNullOrEmpty(requestedZone) &&
                requestedZone != "Auto" && requestedZone != result.ExitTimeZone;
        }

        private static bool TimeZoneAllowsLaunch(GuardResult result, string requestedZone)
        {
            if (result.TimeZoneStatus == "Unknown" || result.TimeZoneStatus == "ExitVerificationRequired" ||
                result.TimeZoneStatus == "ExitPolicyMissing" || SessionTimeZoneConflicts(result, requestedZone))
                return false;
            if (result.TimeZoneStatus != "Mismatch")
                return true;
            return !String.IsNullOrEmpty(result.ExitTimeZone) &&
                (requestedZone == "Auto" || requestedZone == result.ExitTimeZone) &&
                result.Route == "VPN route verified" && result.Firewall == "Effective blocks verified" &&
                result.ExitStatus == "Verified";
        }

        internal static bool HasHealthyDesktopObserverResult(GuardResult result)
        {
            return result != null && result.VerifiedDesktopSession && result.Ok && !result.ProcessIdentityFailure &&
                result.ShutdownStatus != "Unconfirmed" &&
                result.Route == "VPN route verified" && result.Firewall == "Effective blocks verified" &&
                (String.IsNullOrEmpty(result.ProxyIssue) || result.ProxyIssue == "None") &&
                result.ExitStatus == "Verified" && result.TimeZoneStatus == "Matched";
        }

        private void StartGuardedDesktopLaunch()
        {
            OpenDesktop(false);
        }

        private void TryPendingDesktopLaunch(bool checkCompleted)
        {
            if (!pendingAutoLaunch)
                return;
            if (!desktopFocusPending && CanOpenDesktop(lastResult, sessionZone, activeMode))
            {
                pendingAutoLaunch = false;
                OpenDesktop(true);
            }
            else if (checkCompleted)
                pendingAutoLaunch = false;
        }

        private void OpenDesktop(bool fromShortcut)
        {
            if (desktopFocusPending || !CanOpenDesktop(lastResult, sessionZone, activeMode))
                return;
            if (lastResult.VerifiedDesktopSession)
            {
                StartDesktopFocus(fromShortcut && activeMode == null);
                return;
            }
            StartAction("Launch");
            if (!IsVisible)
                RestoreWindow();
        }

        private void StartDesktopFocus(bool closeAfterFocus)
        {
            desktopFocusPending = true;
            SyncVisualState();
            Task.Factory.StartNew(delegate
            {
                GuardResult result;
                try { result = GuardEngine.Run("FocusDesktop"); }
                catch (Exception error) { result = GuardResult.Failure(error.Message); }
                Dispatcher.BeginInvoke(new Action(() => DesktopFocusCompleted(result, closeAfterFocus)));
            });
        }

        private void DesktopFocusCompleted(GuardResult result, bool closeAfterFocus)
        {
            if (!IsLoaded)
                return;
            desktopFocusPending = false;
            SyncVisualState();
            if (result == null || !result.Ok)
            {
                RestoreWindow();
                tray.ShowBalloonTip(5000, UiStrings.T("Could not show Claude Desktop", "未能显示 Claude Desktop"),
                    UiStrings.MaskAddresses(DescribeGuardFailure(result)), Forms.ToolTipIcon.Warning);
            }
            else if (closeAfterFocus && activeMode == null)
                Hide();
        }

        private void ConfirmConfiguration()
        {
            if (activeMode != null)
                return;
            if (GuardEngine.NeedsFirewallApproval(lastResult))
            {
                StartAction("ApproveFirewallCheck");
                return;
            }
            bool repair = lastResult != null && lastResult.CanRepair && lastResult.RunningClaudeCount > 0;
            string description = repair
                ? UiStrings.T("Add missing Windows Firewall rules for the saved VPN? Windows will ask for administrator permission.",
                    "要为已保存的 VPN 补齐缺少的 Windows 防火墙规则吗？Windows 将请求管理员权限。")
                : UiStrings.T(
                    "Apply Windows Firewall rules that lock Claude to the verified VPN/TUN adapter? Windows will ask for administrator permission.",
                    "确定应用 Windows 防火墙规则，将 Claude 锁定在已核验的 VPN/TUN 网卡上？Windows 将请求管理员权限。");
            if (!repair && lastResult != null && lastResult.Firewall == "Setup required" &&
                lastResult.FirewallSetupReason == "AdapterChanged")
            {
                if (!lastResult.CanConfigure) return;
                description = UiStrings.T(
                    "The VPN adapter ID changed. Apply Windows Firewall rules for the current adapter (" +
                    lastResult.VpnName + ")? Windows will ask for administrator permission.",
                    "当前 VPN 网卡的标识与原记录不同。确定为当前网卡（" + lastResult.VpnName +
                    "）配置 Windows 防火墙规则吗？Windows 将请求管理员权限。");
            }
            MessageBoxResult choice = OrbitDialog.Show(this, description,
                "Claude Guard",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question,
                MessageBoxResult.No);
            if (choice == MessageBoxResult.Yes)
                StartAction(repair ? "Repair" : "Configure");
        }

        private void ConfirmStopClaude()
        {
            if (activeMode != null)
                return;
            MessageBoxResult choice = OrbitDialog.Show(this,
                UiStrings.T(
                    "Stop all running Claude Desktop / CLI processes and their child processes (preserving system services)?",
                    "确定安全结束当前运行的全部 Claude Desktop / CLI 进程及其子进程（不会影响无关程序和系统服务）？"),
                UiStrings.T("Stop Claude", "停止 Claude"),
                MessageBoxButton.YesNo,
                MessageBoxImage.Question,
                MessageBoxResult.No);
            if (choice == MessageBoxResult.Yes)
                StartAction("StopClaude");
        }

        private string lastCliDirectory;
        private bool cliFolderDialogOpen;

        private string ChooseCliDirectory(IntPtr owner)
        {
            string title = UiStrings.T("Choose a workspace for Claude Code", "为 Claude Code 选择工作文件夹");
            string accept = UiStrings.T("Select folder", "选择文件夹");
            try { return CliWorkspace.ChooseDirectory(owner, lastCliDirectory, title, accept); }
            catch (COMException)
            {
                // This fallback only collects a path. The normal validation and launch gates still run.
                string supplied = OrbitDialog.AskWorkspace(this, lastCliDirectory);
                return supplied == null ? null : CliWorkspace.ResolveLocalDirectory(supplied);

            }
        }

        private bool ChooseOrbitWorkspace()
        {
            if (cliFolderDialogOpen || GuardEngine.IsElevated()) return false;
            cliFolderDialogOpen = true;
            try
            {
                string folder = ChooseCliDirectory(IsVisible ? new WindowInteropHelper(this).Handle : IntPtr.Zero);
                if (folder == null) return false;
                folder = CliWorkspace.ResolveLocalDirectory(folder);
                if (!String.Equals(folder, orbitWorkspace, StringComparison.OrdinalIgnoreCase))
                {
                    orbitPermission = "default";
                    orbitContinue = false;
                }
                lastCliDirectory = orbitWorkspace = folder;
                return true;
            }
            catch (Exception error)
            {
                OrbitDialog.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }
            finally { cliFolderDialogOpen = false; }
        }

        private void LaunchGuardedCliTerminal()
        {
            if (cliFolderDialogOpen || !CanOpenCli(lastResult, sessionZone, activeMode))
                return;
            if (GuardEngine.IsElevated())
            {
                OrbitDialog.Show(this,
                    UiStrings.T(
                        "Open Claude Guard without administrator privileges to start CLI in a project folder.",
                        "\u8bf7\u4ee5\u666e\u901a\u7528\u6237\u8eab\u4efd\u6253\u5f00 Claude Guard\uff0c\u7136\u540e\u5728\u9879\u76ee\u6587\u4ef6\u5939\u4e2d\u542f\u52a8 CLI\u3002"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            string console = locateConsole();
            if (console == null)
            {
                OrbitDialog.Show(this,
                    UiStrings.T(
                        "Could not find ClaudeGuardNativeConsole executable beside this app.",
                        "\u672a\u5728\u540c\u76ee\u5f55\u627e\u5230 ClaudeGuardNativeConsole \u53ef\u6267\u884c\u6587\u4ef6\uff0c\u65e0\u6cd5\u4ece\u7a97\u53e3\u62c9\u8d77 CLI\u3002"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            if (String.IsNullOrWhiteSpace(orbitWorkspace) && !ChooseOrbitWorkspace()) return;
            cliFolderDialogOpen = true;
            try
            {
                if (orbitPermission == "bypassPermissions" &&
                    OrbitDialog.Show(this, UiStrings.T(
                        "Allow local tools to act without asking for each edit in this workspace? Network protection stays on.",
                        "允许工具在这个工作文件夹里直接修改文件，无需逐次确认吗？网络防护会继续运行。"),
                        "Claude Guard", MessageBoxButton.YesNo, MessageBoxImage.Warning,
                        MessageBoxResult.No) != MessageBoxResult.Yes) return;
                string directory = CliWorkspace.ResolveLocalDirectory(orbitWorkspace);
                if (!String.Equals(console, locateConsole(), StringComparison.OrdinalIgnoreCase) ||
                    acknowledgedVersion != System.Threading.Volatile.Read(ref tripVersion)) return;
                if (!CanOpenCli(lastResult, sessionZone, activeMode))
                {
                    OrbitDialog.Show(this, UiStrings.T(
                        "The Guard state changed while you chose a folder. Recheck before starting CLI.",
                        "\u9009\u76ee\u5f55\u671f\u95f4\u5b88\u536b\u72b6\u6001\u53d1\u751f\u53d8\u5316\u3002\u8bf7\u91cd\u65b0\u68c0\u67e5\u540e\u518d\u542f\u52a8 CLI\u3002"),
                        "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                string args = CliWorkspace.BuildOrbitArguments(directory, sessionZone, orbitPermission, orbitContinue);
                using (Process process = Process.Start(new ProcessStartInfo(console, args)
                {
                    UseShellExecute = true,
                    WorkingDirectory = System.IO.Path.GetDirectoryName(console)
                }))
                {
                }
            }
            catch (Exception error)
            {
                OrbitDialog.Show(this,
                    UiStrings.T("Could not open a guarded CLI in the selected folder.",
                        "\u65e0\u6cd5\u5728\u9009\u5b9a\u6587\u4ef6\u5939\u4e2d\u542f\u52a8\u53d7\u5b88\u536b\u4fdd\u62a4\u7684 CLI\u3002") +
                    Environment.NewLine + error.Message,
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            finally
            {
                cliFolderDialogOpen = false;
                orbitPermission = "default";
                SyncOrbit(displayedIcon);
            }
        }
        private void OpenWindowsProxySettings()
        {
            OpenWindowsSettings("ms-settings:network-proxy");
        }

        private void OpenWindowsSettings(string uri)
        {
            try
            {
                using (Process process = Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true }))
                {
                }
            }
            catch (Exception error)
            {
                OrbitDialog.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void CreateDesktopShortcut()
        {
            try
            {
                string path = DesktopHygiene.CreateGuardedDesktopShortcut(Forms.Application.ExecutablePath);
                OrbitDialog.Show(this,
                    UiStrings.T(
                        "Created guarded shortcut:\n" + path + "\n\nDouble-clicking it verifies your VPN/exit policy and launches Claude Desktop automatically.",
                        "已创建桌面受保护快捷方式：\n" + path + "\n\n以后直接双击该图标，即可自动核验 VPN/出口策略并拉起 Claude Desktop。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception error)
            {
                OrbitDialog.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void RunGuiMaintenance(string consoleArguments, string confirmText)
        {
            if (activeMode != null)
                return;
            if (OrbitDialog.Show(this, confirmText, "Claude Guard", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            string console = GuardEngine.FindSiblingConsole();
            if (console == null)
            {
                OrbitDialog.Show(this,
                    UiStrings.T(
                        "Could not find ClaudeGuardNativeConsole beside this app.",
                        "未在同目录找到配套的控制台程序（ClaudeGuardNativeConsole），无法执行维护操作。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            string statusMsg = GuardEngine.RunElevatedConsoleMaintenance(console, consoleArguments);
            OrbitDialog.Show(this, statusMsg, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
            TriggerStatusCheck();
        }

        private void VerifyPackage()
        {
            string console = GuardEngine.FindSiblingConsole();
            if (console == null)
            {
                OrbitDialog.Show(this,
                    UiStrings.T("No portable console executable was found beside this app.", "未在同目录找到便携控制台程序。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            string output = GuardEngine.RunConsoleReadOnly(console, "--verify-package");
            OrbitDialog.Show(this, output, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void OpenLogsFolder()
        {
            try
            {
                if (!GuardDiagnostics.SafeLogs(false))
                    throw new DirectoryNotFoundException(UiStrings.T("The log folder is unavailable.", "目前无法打开日志文件夹。"));
                using (Process p = Process.Start(new ProcessStartInfo(GuardDiagnostics.LogFolder) { UseShellExecute = true }))
                {
                }
            }
            catch (Exception error)
            {
                OrbitDialog.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void ExportDiagnostics()
        {
            var picker = new SaveFileDialog
            {
                InitialDirectory = GuardDiagnostics.LogFolder,
                FileName = "ClaudeGuardNative-diagnostics.txt",
                Filter = "Text report (*.txt)|*.txt",
                AddExtension = true
            };
            if (picker.ShowDialog(this) != true)
                return;
            try
            {
                if (!Program.LocalDriveDirectory(System.IO.Path.GetDirectoryName(picker.FileName)) ||
                    (System.IO.File.Exists(picker.FileName) &&
                    (System.IO.File.GetAttributes(picker.FileName) & FileAttributes.ReparsePoint) != 0))
                    throw new IOException("Choose a regular folder on a local fixed drive.");
                GuardDiagnostics.Export(picker.FileName, lastResult);
                OrbitDialog.Show(this,
                    UiStrings.T("The local diagnostic report was saved (IPv4 masked).", "本地诊断报告已保存（公网 IPv4 已默认脱敏）。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception error)
            {
                OrbitDialog.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void OpenRegionalSettings()
        {
            using (var win = new RegionalSettingsWindow())
            {
                activeDialog = win;
                win.Icon = tray.Icon;
                try { win.ShowDialog(); }
                finally { activeDialog = null; }
            }
        }

        private void OpenDnsSettings()
        {
            using (var win = new DnsSettingsWindow())
            {
                activeDialog = win;
                win.Icon = tray.Icon;
                try { win.ShowDialog(); }
                finally { activeDialog = null; }
            }
        }

        private void ShowLimitations()
        {
            string body = UiStrings.T(
                "Scope and known limitations:\n\n" +
                "1. Local guard tools do not change Anthropic's Supported Regions policy and cannot guarantee against account restrictions.\n" +
                "2. Native Guard enforces Windows full-tunnel VPN / TUN routing and blocks non-VPN interfaces + IPv6 for discovered Anthropic-signed apps and Store packages.\n" +
                "3. Enable Exit Verification (Exit Policy tab) if your Wintun client (e.g., Bettbox / Clash TUN) splits domains in user space.\n" +
                "4. Generic child tools (git, node, curl) and Hyper-V NAT guest traffic are outside per-app firewall scope.\n" +
                "5. See native/LIMITATIONS.md for full details.",
                "范围与已知边界：\n\n" +
                "1. 本工具仅做本机路由、防火墙、出口与桌面卫生核验，不能改变 Anthropic 地区政策，也不保证账号不被限制。\n" +
                "2. Native Guard 校验 Windows 全隧道 VPN / TUN 路由，并为已识别的 Anthropic 签名程序及 Store 包阻断非 VPN 网卡与 IPv6。\n" +
                "3. 若使用支持用户态分流的 Wintun 客户端（如 Bettbox / Clash TUN），请务必在「出口策略」页锁定独享出口 IPv4 或国家。\n" +
                "4. 通用子进程（git/node/curl 等）与 Hyper-V NAT 流量不在按程序防火墙覆盖范围内。\n" +
                "5. 完整说明请查看仓库中的 native/LIMITATIONS.md。");
            OrbitDialog.Show(this, body, UiStrings.T("Known scope and limitations", "已知边界与限制"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }

        internal void ReceiveShortcut(bool launchDesktop)
        {
            if (exitRequested || !IsLoaded || Dispatcher.HasShutdownStarted) return;
            RestoreWindow();
            if (!launchDesktop || pendingAutoLaunch || desktopFocusPending || cliFolderDialogOpen ||
                activeDialog != null || !IsEnabled ||
                acknowledgedVersion != System.Threading.Volatile.Read(ref tripVersion)) return;
            // Reuse the normal fresh status or adoption path and all launch checks.
            if (activeMode == null || activeMode == "Status")
            {
                pendingAutoLaunch = true;
                if (activeMode == null) TriggerStatusCheck();
            }
            else if ((activeMode == "Launch" || activeMode == "Adopt") && FreshMonitor())
                StartGuardedDesktopLaunch();
        }

        private void RestoreWindow()
        {
            hiddenByUser = false;
            GuardRunLog.Write("Dashboard.Restore", "Show");
            Show();
            if (WindowState == WindowState.Minimized)
                WindowState = WindowState.Normal;
            Activate();
        }

        private void SetTrayText(string text)
        {
            if (String.IsNullOrEmpty(text))
                text = "Claude Guard";
            text = text.Replace("Claude Guard", "Guard " + GuardEngine.DisplayVersion);
            tray.Text = text.Length <= 63 ? text : text.Substring(0, 60) + "...";
        }

        private bool CanExitFromTray()
        {
            return activeMode == null && !pendingAutoLaunch && !desktopFocusPending &&
                !cliFolderDialogOpen && activeDialog == null && IsEnabled &&
                (lastResult == null || (lastResult.RunningClaudeCount == 0 &&
                 lastResult.ShutdownStatus != "Pending" && lastResult.ShutdownStatus != "Unconfirmed"));
        }

        private static bool ClientsAbsentForExit()
        {
            try
            {
                using (Process current = Process.GetCurrentProcess())
                {
                    int session = current.SessionId;
                    foreach (string name in new[] { "Claude", "ClaudeCode", "Claude-Desktop", "ClaudeDesktop", "claude-code", "cowork-svc" })
                    {
                        Process[] processes = Process.GetProcessesByName(name);
                        try
                        {
                            foreach (Process process in processes)
                                if (process.SessionId == session) return false;
                        }
                        finally { foreach (Process process in processes) process.Dispose(); }
                    }
                }
                return true;
            }
            catch (Win32Exception) { return false; }
            catch (InvalidOperationException) { return false; }
        }

        private void ExitFromTray()
        {
            if (!CanExitFromTray()) return;
            if (!ClientsAbsentForExit())
            {
                RestoreWindow();
                return;
            }
            exitRequested = true;
            try { Close(); }
            finally { if (IsLoaded) exitRequested = false; }
        }

        private void OnWindowClosing(object sender, CancelEventArgs e)
        {
            if (exitRequested || !IsLoaded || Dispatcher.HasShutdownStarted) return;
            e.Cancel = true;
            hiddenByUser = true;
            CloseIncidentDrawer();
            GuardRunLog.Write("Dashboard.Close", "Hide to tray");
            tray.Visible = true;
            Hide();
            if (!trayHintShown)
            {
                trayHintShown = true;
                tray.ShowBalloonTip(3000,
                    "Claude Guard",
                    UiStrings.T("Claude Guard is still open in the system tray. Double-click the tray icon to restore.",
                        "Claude Guard 仍在系统托盘中运行，双击托盘图标可恢复主窗口。"),
                    Forms.ToolTipIcon.Info);
            }
        }

        private void OnWindowClosed(object sender, EventArgs e)
        {
            CloseIncidentDrawer();
            GuardRunLog.Write("Dashboard.Closed", "Dispose tray");
            if (sizingSource != null && !sizingSource.IsDisposed)
            {
                ReleaseClassIcons(sizingSource.Handle);
                sizingSource.RemoveHook(OnShellMessage);
            }
            disposingIcons = true;
            if (sizingSource != null && !sizingSource.IsDisposed)
                sizingSource.RemoveHook(SizeForWorkArea);
            sizingSource = null;
            if (alertTarget == this) alertTarget = null;
            sessionPoll.Stop();
            monitorExpiry.Stop();
            monitorExpiry.Tick -= MonitorExpired;
            tray.Visible = false;
            trayMenu.Dispose();
            tray.Dispose();
            foreach (System.Drawing.Icon small in smallIcons) if (small != null) small.Dispose();
            if (trayIconProtected != null) trayIconProtected.Dispose();
            if (trayIconOk != null) trayIconOk.Dispose();
            if (trayIconWarn != null) trayIconWarn.Dispose();
            if (trayIconBlocked != null) trayIconBlocked.Dispose();
        }

        private static SolidColorBrush BrushFrom(string hex)
        {
            return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
        }
    }
}
