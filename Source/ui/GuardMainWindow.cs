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


    internal sealed class GuardMainWindow : Window
    {
        private const int DwmwaWindowCornerPreference = 33;
        private const int DwmwcpRound = 2;

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        private readonly Image titleMark = new Image { Width = 22, Height = 22, Margin = new Thickness(0, 0, 9, 0) };
        private readonly ImageSource[] logoSources = new ImageSource[3];
        private readonly System.Drawing.Icon[] smallIcons = new System.Drawing.Icon[3];
        private static volatile GuardMainWindow alertTarget;
        private GuardIconState displayedIcon = GuardIconState.Ready;
        private int tripVersion, actionVersion, resultVersion, acknowledgedVersion;
        private int? manualCheckVersion;
        private bool hardFailure;
        private Forms.Form activeDialog;

        [DllImport("user32.dll", EntryPoint = "SendMessageW")]
        private static extern IntPtr SendIconMessage(IntPtr window, uint message, IntPtr kind, IntPtr icon);

        private Button minBtn;
        private Button closeBtn;
        private readonly TextBlock navOverviewText = new TextBlock();
        private readonly TextBlock navExitText = new TextBlock();
        private readonly TextBlock navHygieneText = new TextBlock();
        private readonly TextBlock navSystemText = new TextBlock();

        private readonly RadioButton navOverviewBtn = new RadioButton();
        private readonly RadioButton navExitBtn = new RadioButton();
        private readonly RadioButton navHygieneBtn = new RadioButton();
        private readonly RadioButton navSystemBtn = new RadioButton();

        private readonly TextBlock railRefreshCaption = new TextBlock();
        private readonly TextBlock railRefreshValue = new TextBlock();
        private readonly RadioButton langZhBtn = new RadioButton();
        private readonly RadioButton langEnBtn = new RadioButton();

        private readonly ContentControl pageHost = new ContentControl();
        private readonly OverviewPage overviewPage;
        private readonly ExitPolicyPage exitPolicyPage;
        private readonly DesktopHygienePage hygienePage;
        private readonly SystemMaintenancePage systemPage;
        private readonly Action<string> selectLanguage;
        private readonly Func<string> locateConsole;

        private readonly Forms.NotifyIcon tray;
        private readonly Forms.ContextMenuStrip trayMenu = new Forms.ContextMenuStrip();
        private readonly Forms.ToolStripMenuItem trayShowItem = new Forms.ToolStripMenuItem();
        private readonly Forms.ToolStripMenuItem trayCheckItem = new Forms.ToolStripMenuItem();
        private readonly Forms.ToolStripMenuItem trayTripLogItem = new Forms.ToolStripMenuItem();
        private readonly Forms.ToolStripMenuItem trayOpenDesktopItem = new Forms.ToolStripMenuItem();
        private readonly Forms.ToolStripMenuItem trayOpenCliItem = new Forms.ToolStripMenuItem();
        private readonly Forms.ToolStripMenuItem trayStopClaudeItem = new Forms.ToolStripMenuItem();
        private readonly Forms.ToolStripMenuItem trayHygieneItem = new Forms.ToolStripMenuItem();
        private readonly Forms.ToolStripMenuItem trayExitItem = new Forms.ToolStripMenuItem();

        private System.Drawing.Icon trayIconOk;
        private System.Drawing.Icon trayIconWarn;
        private System.Drawing.Icon trayIconBlocked;
        private bool suppressLangEvents;
        private string activeMode;
        private string sessionZone;
        private GuardResult lastResult;
        private DateTime? lastCheckUtc;
        private DateTime? lastReadyCheckUtc;
        private bool pendingAutoLaunch;
        private bool desktopFocusPending;
        private readonly DispatcherTimer sessionPoll = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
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

            Title = "Claude Guard " + GuardEngine.DisplayVersion + " (D:)";
            Rect workArea = SystemParameters.WorkArea;
            MinWidth = 800;
            MinHeight = 440;
            Width = Math.Max(MinWidth, Math.Min(1040, workArea.Width - 24));
            Height = Math.Max(MinHeight, Math.Min(684, workArea.Height - 24));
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
            titleMark.Source = Icon = logoSources[(int)displayedIcon];
            RenderOptions.SetBitmapScalingMode(titleMark, BitmapScalingMode.HighQuality);

            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 60,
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

            // Build shell visual tree
            var outer = new Border
            {
                Background = BrushFrom("#FDFDFC"),
                BorderBrush = BrushFrom("#B1B6B5"),
                BorderThickness = new Thickness(1)
            };

            var rootGrid = new Grid();
            rootGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(61) });
            rootGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            UIElement titleBar = BuildTitleBar();
            Grid.SetRow(titleBar, 0);
            rootGrid.Children.Add(titleBar);

            pageHost.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            pageHost.VerticalContentAlignment = VerticalAlignment.Stretch;
            pageHost.Content = overviewPage;
            Grid.SetRow(pageHost, 1);
            rootGrid.Children.Add(pageHost);

            outer.Child = rootGrid;
            Content = outer;

            // System tray setup (3-state Option A icons)
            trayIconOk = AppIcons.CreateTrayIcon(GuardIconState.Ready);
            trayIconWarn = AppIcons.CreateTrayIcon(GuardIconState.Warning);
            trayIconBlocked = AppIcons.CreateTrayIcon(GuardIconState.Blocked);

            trayShowItem.Click += delegate { RestoreWindow(); };
            trayCheckItem.Click += delegate { RequestManualCheck(); };
            trayTripLogItem.Click += delegate
            {
                RestoreWindow();
                SelectTab(0);
                overviewPage.OpenTripLog();
            };
            trayOpenDesktopItem.Click += delegate { StartGuardedDesktopLaunch(); };
            trayOpenCliItem.Click += delegate { LaunchGuardedCliTerminal(); };
            trayStopClaudeItem.Click += delegate { ConfirmStopClaude(); };
            trayHygieneItem.Click += delegate { RestoreWindow(); SelectTab(2); };
            trayExitItem.Click += delegate { Close(); };

            trayMenu.Items.AddRange(new Forms.ToolStripItem[]
            {
                trayShowItem, trayCheckItem, trayTripLogItem, trayOpenDesktopItem, trayOpenCliItem, trayStopClaudeItem,
                new Forms.ToolStripSeparator(), trayHygieneItem,
                new Forms.ToolStripSeparator(), trayExitItem
            });

            tray = new Forms.NotifyIcon
            {
                Icon = trayIconOk,
                ContextMenuStrip = trayMenu
            };
            tray.DoubleClick += delegate { RestoreWindow(); };

            UpdateTaskbarAlert();
            SourceInitialized += OnSourceInitialized;
            IsVisibleChanged += delegate { if (IsVisible) SetNativeIcons(); };
            Loaded += delegate
            {
                tray.Visible = true;
                TriggerStatusCheck();
                sessionPoll.Start();
            };
            sessionPoll.Tick += delegate { CheckCurrentSession(false); };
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

        private UIElement BuildTitleBar()
        {
            var bar = new Border
            {
                Background = BrushFrom("#FDFDFC"),
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = new Thickness(0, 0, 0, 1)
            };

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var left = new StackPanel
            {
                Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(28, 0, 20, 0)
            };

            left.Children.Add(titleMark);

            left.Children.Add(new TextBlock
            {
                Text = "Claude Guard",
                FontSize = 16,
                FontWeight = FontWeights.SemiBold,
                Foreground = BrushFrom("#171A1A"),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0)
            });

            left.ToolTip = "Claude Guard " + GuardEngine.DisplayVersion;
            Grid.SetColumn(left, 0);
            grid.Children.Add(left);

            var controls = new StackPanel { Orientation = Orientation.Horizontal };

            minBtn = new Button
            {
                Content = new Line
                {
                    X1 = 0, Y1 = 0, X2 = 10, Y2 = 0,
                    Stroke = BrushFrom("#343837"),
                    StrokeThickness = 1.2
                }
            };
            minBtn.VerticalAlignment = VerticalAlignment.Center;
            minBtn.SetResourceReference(StyleProperty, "TitleBarMinButtonStyle");
            WindowChrome.SetIsHitTestVisibleInChrome(minBtn, true);
            minBtn.Click += delegate { WindowState = WindowState.Minimized; };

            var closePath = new System.Windows.Shapes.Path
            {
                Data = Geometry.Parse("M 0,0 L 8.5,8.5 M 8.5,0 L 0,8.5"),
                StrokeThickness = 1.25
            };
            closePath.SetBinding(Shape.StrokeProperty, new System.Windows.Data.Binding("Foreground")
            {
                RelativeSource = new System.Windows.Data.RelativeSource(System.Windows.Data.RelativeSourceMode.FindAncestor, typeof(Button), 1)
            });
            closeBtn = new Button { Content = closePath };
            closeBtn.VerticalAlignment = VerticalAlignment.Center;
            closeBtn.SetResourceReference(StyleProperty, "TitleBarCloseButtonStyle");
            WindowChrome.SetIsHitTestVisibleInChrome(closeBtn, true);
            closeBtn.Click += delegate { Close(); };

            controls.Children.Add(minBtn);
            controls.Children.Add(closeBtn);
            var nav = BuildNavigation();
            Grid.SetColumn(nav, 1);
            grid.Children.Add(nav);
            Grid.SetColumn(controls, 2);
            grid.Children.Add(controls);

            bar.Child = grid;
            return bar;
        }

        private UIElement BuildNavigation()
        {
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var navStack = new StackPanel { Orientation = Orientation.Horizontal };
            WindowChrome.SetIsHitTestVisibleInChrome(navStack, true);
            navStack.HorizontalAlignment = HorizontalAlignment.Left;
            SetupNavButton(navOverviewBtn, navOverviewText, 0, true);
            SetupNavButton(navExitBtn, navExitText, 1, false);
            SetupNavButton(navHygieneBtn, navHygieneText, 2, false);
            SetupNavButton(navSystemBtn, navSystemText, 3, false);

            navStack.Children.Add(navOverviewBtn);
            navStack.Children.Add(navExitBtn);
            navStack.Children.Add(navHygieneBtn);
            navStack.Children.Add(navSystemBtn);
            grid.Children.Add(navStack);
            var segInner = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(6, 0, 15, 0)
            };
            WindowChrome.SetIsHitTestVisibleInChrome(segInner, true);
            langZhBtn.GroupName = "UiLang";
            langZhBtn.Content = "中";
            langZhBtn.SetResourceReference(StyleProperty, "SegLangRadioStyle");
            langZhBtn.Checked += delegate { if (!suppressLangEvents) SwitchLanguage("zh"); };

            langEnBtn.GroupName = "UiLang";
            langEnBtn.Content = "EN";
            langEnBtn.SetResourceReference(StyleProperty, "SegLangRadioStyle");
            langEnBtn.Checked += delegate { if (!suppressLangEvents) SwitchLanguage("en"); };

            segInner.Children.Add(langZhBtn);
            segInner.Children.Add(langEnBtn);
            Grid.SetColumn(segInner, 1);
            grid.Children.Add(segInner);
            return grid;
        }

        private void SetupNavButton(RadioButton btn, TextBlock label, int tabIndex, bool isDefault)
        {
            btn.GroupName = "MainNav";
            AutomationProperties.SetAcceleratorKey(btn, "Ctrl+" + (tabIndex + 1));
            btn.IsChecked = isDefault;
            btn.SetResourceReference(StyleProperty, "NavRadioButtonStyle");

            label.VerticalAlignment = VerticalAlignment.Center;
            btn.Content = label;
            btn.Checked += delegate { ShowPageIndex(tabIndex); };
        }

        protected override void OnPreviewKeyDown(KeyEventArgs e)
        {
            base.OnPreviewKeyDown(e);
            if (!e.Handled && NavigateByKey(e.Key, Keyboard.Modifiers))
                e.Handled = true;
        }

        private bool NavigateByKey(Key key, ModifierKeys modifiers)
        {
            if (modifiers != ModifierKeys.Control && modifiers != (ModifierKeys.Control | ModifierKeys.Shift))
                return false;
            RadioButton[] tabs = { navOverviewBtn, navExitBtn, navHygieneBtn, navSystemBtn };
            int index;
            if (key == Key.Tab)
            {
                int current = Array.FindIndex(tabs, tab => tab.IsChecked == true);
                int delta = (modifiers & ModifierKeys.Shift) == 0 ? 1 : -1;
                index = (current + delta + tabs.Length) % tabs.Length;
            }
            else if (key >= Key.D1 && key <= Key.D4 && modifiers == ModifierKeys.Control)
                index = (int)key - (int)Key.D1;
            else return false;
            SelectTab(index);
            tabs[index].Focus();
            return true;
        }

        private void SelectTab(int tabIndex)
        {
            switch (tabIndex)
            {
                case 1: navExitBtn.IsChecked = true; break;
                case 2: navHygieneBtn.IsChecked = true; break;
                case 3: navSystemBtn.IsChecked = true; break;
                default: navOverviewBtn.IsChecked = true; break;
            }
        }

        private void ShowPageIndex(int tabIndex)
        {
            switch (tabIndex)
            {
                case 1:
                    exitPolicyPage.LoadCurrentPolicy();
                    pageHost.Content = exitPolicyPage;
                    break;
                case 2:
                    hygienePage.RefreshScan();
                    pageHost.Content = hygienePage;
                    break;
                case 3:
                    pageHost.Content = systemPage;
                    break;
                default:
                    pageHost.Content = overviewPage;
                    break;
            }
        }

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
            suppressLangEvents = true;
            langZhBtn.IsChecked = UiStrings.IsChinese;
            langEnBtn.IsChecked = !UiStrings.IsChinese;
            suppressLangEvents = false;

            navOverviewText.Text = UiStrings.T("Overview", "守卫概览");
            navExitText.Text = UiStrings.T("Exit Policy", "出口策略");
            navHygieneText.Text = UiStrings.T("Desktop Cleanup", "桌面端清理");
            navSystemText.Text = UiStrings.T("System", "系统与维护");

            AutomationProperties.SetName(minBtn, UiStrings.T("Minimize", "最小化"));
            AutomationProperties.SetName(closeBtn, UiStrings.T("Close window", "关闭窗口"));
            AutomationProperties.SetName(langZhBtn, "简体中文");
            AutomationProperties.SetName(langEnBtn, "English");
            AutomationProperties.SetName(navOverviewBtn, navOverviewText.Text);
            AutomationProperties.SetName(navExitBtn, navExitText.Text);
            AutomationProperties.SetName(navHygieneBtn, navHygieneText.Text);
            AutomationProperties.SetName(navSystemBtn, navSystemText.Text);

            railRefreshCaption.Text = UiStrings.T("Auto refresh", "后台自动刷新");
            langZhBtn.ToolTip = langEnBtn.ToolTip = UiStrings.T("Language", "界面语言");

            trayShowItem.Text = UiStrings.T("Show Claude Guard", "显示主窗口");
            trayCheckItem.Text = UiStrings.T("Check protection", "重新检查状态");
            trayStopClaudeItem.Text = UiStrings.T("Stop Claude processes", "停止 Claude 进程树");
            trayHygieneItem.Text = UiStrings.T("Desktop cleanup", "桌面端清理");
            trayExitItem.Text = UiStrings.T("Exit", "退出");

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
            activeMode = mode;
            string requestedZone = mode == "Launch" ? sessionZone : null;
            Action<GuardResult> onMonitoringUpdate = null;
            if (mode == "Launch" || mode == "Adopt")
                onMonitoringUpdate = value => Dispatcher.BeginInvoke(new Action(() => MonitoringUpdated(mode, value)));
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
                else if (!IsVisible)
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
            if (result.ExitStatus != "Probe failed" || result.ExitProbeAttempts < 1 || String.IsNullOrEmpty(result.ExitAttemptHistory))
                return result.Message;
            string[] attempts = result.ExitAttemptHistory.Split(',');
            if (attempts.Length != result.ExitProbeAttempts || Array.Exists(attempts, attempt => attempt != "TLS.Timeout"))
                return result.Message;

            string reason = UiStrings.T(
                "The secure connection to the exit-check site timed out. Guard could not verify the exit IP after " + attempts.Length + (attempts.Length == 1 ? " attempt." : " attempts."),
                "与出口检查网站建立安全连接超时，共尝试 " + attempts.Length + " 次。Guard 未能核实出口 IP。");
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
            overviewPage.SetTripAlert(System.Threading.Volatile.Read(ref tripVersion));
            trayTripLogItem.Text = UiStrings.T("View trip log", "\u67e5\u770b\u7194\u65ad\u8bb0\u5f55");
            SetTrayText(UiStrings.T("Claude Guard · Protection triggered", "Claude Guard · 防护已触发"));
        }

        private void UpdateTaskbarAlert()
        {
            try
            {
                // Explorer may retain a shortcut's base icon despite WM_SETICON.
                // Reattach both indicators when the running button is recreated.
                TaskbarItemInfo = new TaskbarItemInfo
                {
                    Overlay = AppIcons.CreateTaskbarOverlay(displayedIcon),
                    ProgressValue = displayedIcon == GuardIconState.Ready ? 0 : 1,
                    ProgressState = displayedIcon == GuardIconState.Blocked ? TaskbarItemProgressState.Error :
                        displayedIcon == GuardIconState.Warning ? TaskbarItemProgressState.Paused :
                        TaskbarItemProgressState.None
                };
            }
            catch (Exception)
            {
                // Shell integration is advisory. The tray and window remain independent.
            }
        }

        private void SetNativeIcons()
        {
            UpdateTaskbarAlert();
            try
            {
                const uint wmSetIcon = 0x80;
                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                if (hwnd == IntPtr.Zero) return;
                // WM_SETICON borrows both handles. Keep them alive until Closed.
                SendIconMessage(hwnd, wmSetIcon, IntPtr.Zero, smallIcons[(int)displayedIcon].Handle);
                SendIconMessage(hwnd, wmSetIcon, new IntPtr(1), tray.Icon.Handle);
            }
            catch (Exception)
            {
                // Losing the native window during shutdown cannot affect protection.
            }
        }

        private void ApplyIcon(GuardIconState state)
        {
            if (displayedIcon == state) return;
            displayedIcon = state;
            titleMark.Source = Icon = logoSources[(int)state];
            tray.Icon = state == GuardIconState.Ready ? trayIconOk :
                state == GuardIconState.Warning ? trayIconWarn : trayIconBlocked;
            if (activeDialog != null && !activeDialog.IsDisposed) activeDialog.Icon = tray.Icon;
            SetNativeIcons();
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
            if (checking) return;
            if (hardFailure) { ApplyIcon(GuardIconState.Blocked); return; }
            if (r == null || r.GuardReason == "capacity") return;
            bool unsafeResult = r.ProcessIdentityFailure || r.ShutdownStatus == "Unconfirmed" ||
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
            if (warning && (verified || displayedIcon != GuardIconState.Blocked))
                ApplyIcon(GuardIconState.Warning);
            else if (verified && overviewPage.StatusTone == NodeTone.Ok)
                ApplyIcon(GuardIconState.Ready);
        }

        private void SyncVisualState()
        {
            bool hasConsole = locateConsole() != null;
            overviewPage.UpdateState(lastResult, activeMode, sessionZone, hasConsole, lastCheckUtc, lastReadyCheckUtc, desktopFocusPending);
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
            trayOpenDesktopItem.Enabled = !desktopFocusPending && CanOpenDesktop(lastResult, sessionZone, activeMode);
            trayOpenCliItem.Enabled = hasConsole && CanOpenCli(lastResult, sessionZone, activeMode);
            trayOpenDesktopItem.Text = ClientActionLabel(checking ? null : lastResult, true, trayOpenDesktopItem.Enabled);
            trayOpenCliItem.Text = ClientActionLabel(checking ? null : lastResult, false, trayOpenCliItem.Enabled);
            trayStopClaudeItem.Enabled = overviewPage.CanStop;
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
                Close();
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
            MessageBoxResult choice = MessageBox.Show(this, description,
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
            MessageBoxResult choice = MessageBox.Show(this,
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
            string title = UiStrings.T("Choose a CLI folder · Bypass permissions", "选择 CLI 工作文件夹 · 默认跳过大部分操作确认");
            string accept = UiStrings.T("Launch CLI here", "\u5728\u6b64\u5904\u542f\u52a8 CLI");
            try { return CliWorkspace.ChooseDirectory(owner, lastCliDirectory, title, accept); }
            catch (COMException)
            {
                // This fallback only collects a path. The normal validation and launch gates still run.
                using (var prompt = new Forms.Form())
                {
                    prompt.Text = title;
                    prompt.FormBorderStyle = Forms.FormBorderStyle.FixedDialog;
                    prompt.StartPosition = Forms.FormStartPosition.CenterScreen;
                    prompt.AutoScaleMode = Forms.AutoScaleMode.Font;
                    prompt.Font = System.Drawing.SystemFonts.MessageBoxFont;
                    prompt.ClientSize = new System.Drawing.Size(536, 157);
                    prompt.MinimizeBox = prompt.MaximizeBox = false;
                    prompt.ShowInTaskbar = true;
                    var message = new Forms.Label {
                        Text = UiStrings.T("Windows could not return a folder. Paste the full path to a local folder.",
                            "Windows \u6ca1\u80fd\u8fd4\u56de\u6240\u9009\u6587\u4ef6\u5939\u3002\u8bf7\u7c98\u8d34\u672c\u673a\u6587\u4ef6\u5939\u7684\u5b8c\u6574\u8def\u5f84\u3002"),
                        Left = 18, Top = 14, Width = 500, Height = 42 };
                    var path = new Forms.TextBox { Left = 18, Top = 60, Width = 500, TabIndex = 0 };
                    var run = new Forms.Button { Text = accept, Left = 218, Top = 104, Width = 176, Height = 35,
                        TabIndex = 1, Enabled = false, DialogResult = Forms.DialogResult.OK };
                    var cancel = new Forms.Button { Text = UiStrings.T("Cancel", "\u53d6\u6d88"), Left = 404, Top = 104,
                        Width = 114, Height = 35, TabIndex = 2, DialogResult = Forms.DialogResult.Cancel };
                    path.TextChanged += delegate { run.Enabled = !String.IsNullOrWhiteSpace(path.Text); };
                    prompt.Controls.AddRange(new Forms.Control[] { message, path, run, cancel });
                    prompt.AcceptButton = run;
                    prompt.CancelButton = cancel;
                    if (prompt.ShowDialog() != Forms.DialogResult.OK) return null;
                    string supplied = path.Text.Trim();
                    if (supplied.Length >= 2 && supplied[0] == '"' && supplied[supplied.Length - 1] == '"')
                        supplied = supplied.Substring(1, supplied.Length - 2);
                    return CliWorkspace.ResolveLocalDirectory(supplied);
                }
            }
        }

        private void LaunchGuardedCliTerminal()
        {
            if (cliFolderDialogOpen || !CanOpenCli(lastResult, sessionZone, activeMode))
                return;
            if (GuardEngine.IsElevated())
            {
                MessageBox.Show(this,
                    UiStrings.T(
                        "Open Claude Guard without administrator privileges to start CLI in a project folder.",
                        "\u8bf7\u4ee5\u666e\u901a\u7528\u6237\u8eab\u4efd\u6253\u5f00 Claude Guard\uff0c\u7136\u540e\u5728\u9879\u76ee\u6587\u4ef6\u5939\u4e2d\u542f\u52a8 CLI\u3002"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            string console = locateConsole();
            if (console == null)
            {
                MessageBox.Show(this,
                    UiStrings.T(
                        "Could not find ClaudeGuardNativeConsole executable beside this app.",
                        "\u672a\u5728\u540c\u76ee\u5f55\u627e\u5230 ClaudeGuardNativeConsole \u53ef\u6267\u884c\u6587\u4ef6\uff0c\u65e0\u6cd5\u4ece\u7a97\u53e3\u62c9\u8d77 CLI\u3002"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            cliFolderDialogOpen = true;
            try
            {
                IntPtr owner = IsVisible ? new WindowInteropHelper(this).Handle : IntPtr.Zero;
                string directory = ChooseCliDirectory(owner);
                if (directory == null)
                    return;
                lastCliDirectory = directory;
                if (!CanOpenCli(lastResult, sessionZone, activeMode))
                {
                    MessageBox.Show(this, UiStrings.T(
                        "The Guard state changed while you chose a folder. Recheck before starting CLI.",
                        "\u9009\u76ee\u5f55\u671f\u95f4\u5b88\u536b\u72b6\u6001\u53d1\u751f\u53d8\u5316\u3002\u8bf7\u91cd\u65b0\u68c0\u67e5\u540e\u518d\u542f\u52a8 CLI\u3002"),
                        "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                string args = CliWorkspace.BuildLaunchArguments(directory, sessionZone);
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
                MessageBox.Show(this,
                    UiStrings.T("Could not open a guarded CLI in the selected folder.",
                        "\u65e0\u6cd5\u5728\u9009\u5b9a\u6587\u4ef6\u5939\u4e2d\u542f\u52a8\u53d7\u5b88\u536b\u4fdd\u62a4\u7684 CLI\u3002") +
                    Environment.NewLine + error.Message,
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            finally
            {
                cliFolderDialogOpen = false;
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
                MessageBox.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void CreateDesktopShortcut()
        {
            try
            {
                string path = DesktopHygiene.CreateGuardedDesktopShortcut(Forms.Application.ExecutablePath);
                MessageBox.Show(this,
                    UiStrings.T(
                        "Created guarded shortcut:\n" + path + "\n\nDouble-clicking it verifies your VPN/exit policy and launches Claude Desktop automatically.",
                        "已创建桌面受保护快捷方式：\n" + path + "\n\n以后直接双击该图标，即可自动核验 VPN/出口策略并拉起 Claude Desktop。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception error)
            {
                MessageBox.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void RunGuiMaintenance(string consoleArguments, string confirmText)
        {
            if (activeMode != null)
                return;
            if (MessageBox.Show(this, confirmText, "Claude Guard", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            string console = GuardEngine.FindSiblingConsole();
            if (console == null)
            {
                MessageBox.Show(this,
                    UiStrings.T(
                        "Could not find ClaudeGuardNativeConsole beside this app.",
                        "未在同目录找到配套的控制台程序（ClaudeGuardNativeConsole），无法执行维护操作。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            string statusMsg = GuardEngine.RunElevatedConsoleMaintenance(console, consoleArguments);
            MessageBox.Show(this, statusMsg, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
            TriggerStatusCheck();
        }

        private void VerifyPackage()
        {
            string console = GuardEngine.FindSiblingConsole();
            if (console == null)
            {
                MessageBox.Show(this,
                    UiStrings.T("No portable console executable was found beside this app.", "未在同目录找到便携控制台程序。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            string output = GuardEngine.RunConsoleReadOnly(console, "--verify-package");
            MessageBox.Show(this, output, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void OpenLogsFolder()
        {
            try
            {
                Directory.CreateDirectory(GuardDiagnostics.LogFolder);
                using (Process p = Process.Start(new ProcessStartInfo(GuardDiagnostics.LogFolder) { UseShellExecute = true }))
                {
                }
            }
            catch (Exception error)
            {
                MessageBox.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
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
                    throw new IOException("Choose a regular folder on drive D.");
                GuardDiagnostics.Export(picker.FileName, lastResult);
                MessageBox.Show(this,
                    UiStrings.T("The local diagnostic report was saved (IPv4 masked).", "本地诊断报告已保存（公网 IPv4 已默认脱敏）。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception error)
            {
                MessageBox.Show(this, error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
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
            MessageBox.Show(this, body, UiStrings.T("Known scope and limitations", "已知边界与限制"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void RestoreWindow()
        {
            Show();
            if (WindowState == WindowState.Minimized)
                WindowState = WindowState.Normal;
            Activate();
        }

        private void SetTrayText(string text)
        {
            if (String.IsNullOrEmpty(text))
                text = "Claude Guard";
            text = text.Replace("Claude Guard", "Guard " + GuardEngine.DisplayVersion + " (D:)");
            tray.Text = text.Length <= 63 ? text : text.Substring(0, 60) + "...";
        }

        private void OnWindowClosing(object sender, CancelEventArgs e)
        {
            if (activeMode == "Launch" || activeMode == "Adopt")
            {
                e.Cancel = true;
                Hide();
                tray.ShowBalloonTip(3000,
                    "Claude Guard",
                    UiStrings.T("Claude Guard is still open in the system tray. Double-click the tray icon to restore.",
                        "Claude Guard 仍在系统托盘中运行，双击托盘图标可恢复主窗口。"),
                    Forms.ToolTipIcon.Info);
            }
        }

        private void OnWindowClosed(object sender, EventArgs e)
        {
            if (alertTarget == this) alertTarget = null;
            sessionPoll.Stop();
            tray.Visible = false;
            trayMenu.Dispose();
            tray.Dispose();
            foreach (System.Drawing.Icon small in smallIcons) if (small != null) small.Dispose();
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
