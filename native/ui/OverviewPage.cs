using System;
using System.Globalization;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace ClaudeGuardNative
{
    // The window owns network checks and launch decisions. Overview can read the local
    // proxy configuration in the background to report supplementary observations.
    internal enum NodeTone { Ok, Warn, Danger, Idle }

    internal sealed class GuardReading
    {
        internal readonly string Label;
        internal readonly string Value;
        internal readonly NodeTone Tone;

        internal GuardReading(string label, string value, NodeTone tone)
        {
            Label = label;
            Value = value;
            Tone = tone;
        }
    }

    internal static class OverviewSignals
    {
        private static bool Is(string value, string expected)
        {
            return String.Equals(value, expected, StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsMonitoring(GuardResult result, string mode)
        {
            return (mode == "Launch" || mode == "Adopt") && result != null && result.Ok && result.SessionMonitored &&
                result.ShutdownStatus != "Unconfirmed" && !result.ProcessIdentityFailure &&
                Is(result.Route, "VPN route verified") && Is(result.Firewall, "Effective blocks verified") &&
                (Is(result.ExitStatus, "Verified") || Is(result.ExitStatus, "Disabled") || Is(result.ExitStatus, "Retrying")) &&
                (String.IsNullOrEmpty(result.ProxyIssue) || Is(result.ProxyIssue, "None"));
        }

        internal static bool IsVerifiedStudio(GuardResult r)
        {
            return r != null && r.VerifiedStudioOnly && r.Ok && r.Ready && !r.ProcessIdentityFailure &&
                r.ShutdownStatus != "Unconfirmed" && Is(r.Route, "VPN route verified") &&
                Is(r.Firewall, "Effective blocks verified") && Is(r.ExitStatus, "Verified") &&
                Is(r.TimeZoneStatus, "Matched") && (String.IsNullOrEmpty(r.ProxyIssue) || Is(r.ProxyIssue, "None"));
        }

        private static GuardReading Guard(GuardResult r, string mode, bool observer, bool verifiedCli)
        {
            string label = UiStrings.T("Guard session", "Guard 会话");
            if (Is(r.ShutdownStatus, "Unconfirmed"))
                return new GuardReading(label, UiStrings.T("Closure unconfirmed", "退出未确认"), NodeTone.Danger);
            if (r.ProcessIdentityFailure)
                return new GuardReading(label, UiStrings.T("Identity unverified", "身份未核实"), NodeTone.Danger);
            if (!r.Ok && (r.GuardReason == "capacity" || r.GuardReason == "unavailable"))
                return new GuardReading(label, UiStrings.T("Not launched", "未能启动"), NodeTone.Danger);
            if (IsMonitoring(r, mode))
                return new GuardReading(label, UiStrings.T("Monitoring", "正在守护"), NodeTone.Ok);
            if (observer || verifiedCli)
                return new GuardReading(label, observer ? UiStrings.T("Desktop guarded", "正在守护桌面端")
                    : UiStrings.T("CLI guarded", "正在守护 CLI"), NodeTone.Ok);
            if (r.RunningClaudeCount > 0 || Is(r.Claude, "Already running") ||
                r.VerifiedDesktopSession || r.VerifiedStudioOnly || r.SessionMonitored)
                return new GuardReading(label, UiStrings.T("Not confirmed", "监控未核验"), NodeTone.Warn);
            return new GuardReading(label, UiStrings.T("No active session", "无受保护会话"), NodeTone.Idle);
        }

        private static GuardReading Reachability(GuardResult r)
        {
            // There is no generic Internet test. A local route or adapter name is
            // not evidence of connectivity. A failed probe is not proof of an outage.
            string label = UiStrings.T("Exit connectivity", "出口连通性");
            if (Is(r.ExitStatus, "Retrying"))
                return new GuardReading(label, UiStrings.T("Retrying", "\u6b63\u5728\u91cd\u8bd5"), NodeTone.Warn);
            if (Is(r.ExitStatus, "Verified") || (Is(r.ExitStatus, "Policy mismatch") &&
                (!String.IsNullOrWhiteSpace(r.ExitMaskedIp) || !String.IsNullOrWhiteSpace(r.ExitIp))))
                return new GuardReading(label, UiStrings.T("Target reached", "目标可达"), NodeTone.Ok);
            if (Is(r.ExitStatus, "Probe failed"))
                return new GuardReading(label, UiStrings.T("Probe failed", "探测失败"), NodeTone.Danger);
            if (Is(r.ExitStatus, "Not checked"))
                return new GuardReading(label, UiStrings.T("Not checked", "未检查"), NodeTone.Idle);
            if (Is(r.ExitStatus, "Disabled") || Is(r.ExitStatus, "Not configured"))
                return new GuardReading(label, UiStrings.T("Not tested", "未探测"), NodeTone.Idle);
            return new GuardReading(label, UiStrings.T("Unknown", "未确认"), NodeTone.Idle);
        }

        private static GuardReading Policy(GuardResult r)
        {
            string label = UiStrings.T("Exit verification", "出口核验");
            if (Is(r.ExitStatus, "Retrying"))
                return new GuardReading(label, UiStrings.T("Awaiting proof", "\u7b49\u5019\u6838\u9a8c"), NodeTone.Warn);
            if (Is(r.ExitStatus, "Policy mismatch"))
                return new GuardReading(label, UiStrings.T("Mismatch", "策略不匹配"), NodeTone.Danger);
            if (Is(r.ExitStatus, "Probe failed"))
                return new GuardReading(label, UiStrings.T("Not verified", "未能核验"), NodeTone.Danger);
            if (Is(r.ExitStatus, "Not configured"))
                return new GuardReading(label, UiStrings.T("No saved policy", "未配置策略"), NodeTone.Warn);
            if (Is(r.ExitStatus, "Disabled"))
            {
                bool required = r.TimeZoneStatus == "ExitVerificationRequired" || r.TimeZoneStatus == "ExitPolicyMissing";
                return new GuardReading(label, UiStrings.T("Disabled", "已关闭"), required ? NodeTone.Warn : NodeTone.Idle);
            }
            if (Is(r.ExitStatus, "Verified"))
                return new GuardReading(label, UiStrings.T("Verified", "核验通过"), NodeTone.Ok);
            return new GuardReading(label, UiStrings.TranslateStatus(r.ExitStatus), NodeTone.Idle);
        }

        private static GuardReading Firewall(GuardResult r, bool approval)
        {
            string label = UiStrings.T("Firewall", "防火墙");
            if (approval)
                return new GuardReading(label, UiStrings.T("Approval needed", "待授权核验"), NodeTone.Warn);
            if (Is(r.Firewall, "Effective blocks verified"))
                return new GuardReading(label, UiStrings.T("Verified", "阻断已核验"), NodeTone.Ok);
            if (r.GuardReason == "firewall-coverage" && !r.CanRepair)
                return new GuardReading(label, UiStrings.T("Coverage incomplete", "规则覆盖不全"), NodeTone.Danger);
            if (Is(r.Firewall, "Repair required"))
                return new GuardReading(label, UiStrings.T("Repair needed", "待修复"), NodeTone.Warn);
            if (Is(r.Firewall, "Setup required"))
                return r.FirewallSetupReason == "AdapterChanged"
                    ? new GuardReading(label, UiStrings.T("Adapter changed", "网卡已变更"), NodeTone.Warn)
                    : new GuardReading(label, UiStrings.T("Setup needed", "待配置"), NodeTone.Warn);
            return new GuardReading(label, UiStrings.TranslateStatus(r.Firewall), NodeTone.Idle);
        }

        internal static GuardReading[] Resolve(GuardResult r, string mode, bool observer, bool verifiedCli, bool approval)
        {
            string tunnel = "VPN / TUN";
            string proxy = UiStrings.T("System proxy", "系统代理");
            bool busy = mode != null && !IsMonitoring(r, mode);
            if (r == null || busy)
            {
                string value = busy ? UiStrings.T("Checking…", "检查中…") : UiStrings.T("Unchecked", "未检查");
                return new GuardReading[]
                {
                    new GuardReading(UiStrings.T("Guard session", "Guard 会话"), value, NodeTone.Idle),
                    new GuardReading(UiStrings.T("Exit connectivity", "出口连通性"), value, NodeTone.Idle),
                    new GuardReading(UiStrings.T("Exit verification", "出口核验"), value, NodeTone.Idle),
                    new GuardReading(tunnel, value, NodeTone.Idle),
                    new GuardReading(proxy, value, NodeTone.Idle),
                    new GuardReading(UiStrings.T("Firewall", "防火墙"), value, NodeTone.Idle)
                };
            }

            bool routeOk = Is(r.Route, "VPN route verified");
            bool conflict = !String.IsNullOrWhiteSpace(r.ProxyIssue) && !Is(r.ProxyIssue, "None");
            // Failure() also supplies "None": show no conflict only with a verified route.
            bool clear = Is(r.ProxyIssue, "None") && routeOk;
            bool disconnected = Is(r.Route, "Disconnected");
            bool failed = Is(r.Route, "Unverified");
            string route = routeOk ? UiStrings.T("Full tunnel verified", "全隧道已核验") :
                disconnected ? UiStrings.T("Disconnected", "已断开") :
                failed ? UiStrings.T("Route unverified", "路由未能核验") :
                Is(r.Route, "Not checked") || String.IsNullOrWhiteSpace(r.Route)
                    ? UiStrings.T("Unchecked", "未检查") : UiStrings.TranslateStatus(r.Route);
            return new GuardReading[]
            {
                Guard(r, mode, observer, verifiedCli),
                Reachability(r),
                Policy(r),
                new GuardReading(tunnel, route, routeOk ? NodeTone.Ok :
                    disconnected ? NodeTone.Danger : failed ? NodeTone.Warn : NodeTone.Idle),
                new GuardReading(proxy, conflict ? UiStrings.T("Conflict", "存在冲突") :
                    (clear ? UiStrings.T("No conflict", "无冲突") : UiStrings.T("Unknown", "未确认")),
                    conflict ? NodeTone.Danger : clear ? NodeTone.Ok : NodeTone.Idle),
                Firewall(r, approval)
            };
        }
    }


    // The host owns scrolling. Both label and value have finite, wrapping
    // columns, including when Windows scales text independently of the window.
    internal sealed class ReadingCell : Border
    {
        private readonly TextBlock label = new TextBlock();
        private readonly TextBlock value = new TextBlock();
        private readonly TextBlock symbol = new TextBlock();

        internal ReadingCell(int index)
        {
            AutomationProperties.SetAutomationId(this, "ProtectionReading" + index);
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(25) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(46, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(54, GridUnitType.Star) });
            MinHeight = 45;
            BorderThickness = new Thickness(0, 1, 0, 0);
            BorderBrush = Brushes.AliceBlue;
            Padding = new Thickness(0, 7, 0, 7);
            label.FontSize = value.FontSize = 16;
            label.Margin = new Thickness(0, 0, 6, 0);
            label.SetResourceReference(TextBlock.ForegroundProperty, "Ink2Brush");
            value.FontWeight = FontWeights.SemiBold;
            value.TextWrapping = label.TextWrapping = TextWrapping.Wrap;
            value.TextAlignment = TextAlignment.Right;
            symbol.FontFamily = new FontFamily("Segoe UI Symbol, Segoe UI");
            symbol.FontWeight = FontWeights.SemiBold;
            symbol.FontSize = 18;
            value.VerticalAlignment = label.VerticalAlignment = symbol.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(label, 1);
            Grid.SetColumn(value, 2);
            row.Children.Add(symbol);
            row.Children.Add(label);
            row.Children.Add(value);
            Child = row;
        }

        internal void Present(GuardReading reading)
        {
            label.Text = reading.Label;
            value.Text = reading.Value;
            AutomationProperties.SetName(value, reading.Label + " - " + reading.Value);
            string tone = reading.Tone.ToString();
            symbol.Text = reading.Tone == NodeTone.Danger ? "\u00d7" :
                reading.Tone == NodeTone.Warn ? "!" : reading.Tone == NodeTone.Ok ? "\u2713" : "\u2013";
            symbol.SetResourceReference(TextBlock.ForegroundProperty, tone + "Brush");
            value.SetResourceReference(TextBlock.ForegroundProperty, tone + "Brush");
        }
    }

    internal sealed class OverviewPage : Grid
    {
        private readonly ReadingCell[] cells = new ReadingCell[6];
        private readonly TextBlock keyClient = new TextBlock();
        private readonly TextBlock valClientMain = new TextBlock();
        private readonly TextBlock valClientSub = new TextBlock();

        private readonly TextBlock headline = new TextBlock();
        private readonly TextBlock subtitle = new TextBlock();
        private readonly TextBlock regionalSummary = new TextBlock();
        private readonly TextBlock diagnosticText = new TextBlock();
        private readonly TextBlock privacySummary = new TextBlock();
        private readonly TextBlock exitProbeSummary = new TextBlock();
        private readonly Button detailsButton = new Button();
        private readonly Button tripLogButton = new Button();
        private readonly Border tripLogPanel = new Border { Visibility = Visibility.Collapsed };
        private readonly TextBlock tripLogTitle = new TextBlock();
        private readonly TextBox tripLogText = new TextBox
        {
            IsReadOnly = true, IsUndoEnabled = false, TextWrapping = TextWrapping.Wrap,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto, AcceptsReturn = true,
            FontSize = 14, Padding = new Thickness(10, 8, 10, 8), MaxHeight = 260, MinHeight = 60
        };
        private readonly Button refreshTripLog = new Button();
        private readonly Button copyTripLog = new Button();
        private readonly Button closeTripLog = new Button();
        private Func<bool, string> readTripLog = GuardDiagnostics.ReadTripLog;
        private Action<string> copyLogText = Clipboard.SetText;
        private int pendingTrip, logRequest;
        private readonly DispatcherTimer exitProbeClock = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        private bool detailsOpen;
        private NetworkPrivacyCheck privacyReading;
        private DateTime? privacyReadUtc;
        private bool privacyReadingPending;
        private Window privacyOwner;

        internal NodeTone StatusTone { get; private set; }
        internal string TraySummary { get { return statusChipText.Text + " · " + headline.Text; } }
        internal bool CanStop { get { return stopClaudeBtn.IsEnabled; } }
        private readonly Ellipse statusChipLed = new Ellipse();
        private readonly TextBlock statusChipText = new TextBlock();

        private readonly Button alertButton = new Button();
        private Action alertButtonHandler;

        private readonly TextBlock keyAdapter = new TextBlock();
        private readonly TextBlock valAdapterMain = new TextBlock();
        private readonly TextBlock valAdapterSub = new TextBlock();

        private readonly TextBlock keyExit = new TextBlock();
        private readonly TextBlock valExitMain = new TextBlock();
        private readonly TextBlock valExitSub = new TextBlock();

        private readonly TextBlock keyEvent = new TextBlock();
        private readonly TextBlock valEventMain = new TextBlock();
        private readonly TextBlock valEventSub = new TextBlock();

        private readonly TextBlock keyHygiene = new TextBlock();
        private readonly TextBlock valHygieneMain = new TextBlock();
        private readonly TextBlock valHygieneSub = new TextBlock();

        private readonly CheckBox autoMinimizeToggle = new CheckBox();
        private readonly CheckBox showFullIpToggle = new CheckBox();
        private readonly TextBlock lastCheckedText = new TextBlock();

        private readonly Button checkBtn = new Button();
        private readonly Button stopClaudeBtn = new Button();
        private readonly Button configureBtn = new Button();
        private readonly Button openCliBtn = new Button();
        private readonly Button openDesktopBtn = new Button();
        private readonly TextBlock cliHint = new TextBlock();

        private bool suppressToggleEvents;
        private DateTime? lastCheckedUtc;
        private DateTime? lastReadyCheckUtc;
        private GuardResult currentResult;
        private string currentActiveMode;
        private string currentSessionZone;
        private bool desktopFocusPending;
        private bool hasSiblingConsole;

        internal event Action CheckRequested;
        internal event Action StopClaudeRequested;
        internal event Action ConfigureFirewallRequested;
        internal event Action LaunchCliRequested;
        internal event Action LaunchDesktopRequested;
        internal event Action OpenProxySettingsRequested;
        internal event Action OpenTimeZoneSettingsRequested;
        internal event Action<int> NavigateToTabRequested;
        internal event Action<bool> ShowFullIpChanged;

        internal bool ShowFullIp
        {
            get { return showFullIpToggle.IsChecked == true; }
            set
            {
                suppressToggleEvents = true;
                showFullIpToggle.IsChecked = value;
                suppressToggleEvents = false;
                RenderState();
            }
        }

        private readonly StackPanel body = new StackPanel();
        private readonly WrapPanel preferences = new WrapPanel();
        private readonly WrapPanel leadActions = new WrapPanel();
        private readonly TextBlock badge = new TextBlock();
        private readonly TextBlock ledgerTitle = new TextBlock();
        private readonly TextBlock clockText = new TextBlock();
        private readonly TextBlock presenceText = new TextBlock();
        private readonly StackPanel reportBody = new StackPanel();
        private readonly Grid readingsGrid = new Grid();
        private readonly Grid metricsGrid = new Grid();
        private readonly StackPanel more = new StackPanel();
        private readonly TextBlock notes = new TextBlock();
        private readonly TextBlock diagnosticTitle = new TextBlock();
        private bool freshMonitor;

        private static Border Card(UIElement child, int inset)
        {
            return new Border
            {
                Background = Brushes.White, BorderBrush = BrushFrom("#DEEAF9"),
                CornerRadius = new CornerRadius(24), BorderThickness = new Thickness(1),
                Padding = new Thickness(22, inset, 22, inset), Margin = new Thickness(0, 0, 0, 14),
                Child = child
            };
        }

        private static void TextStyle(TextBlock block, double size, bool bold, string color)
        {
            block.FontSize = size;
            block.TextWrapping = TextWrapping.Wrap;
            block.Foreground = BrushFrom(color);
            block.FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal;
        }

        private static void ActionStyle(Button button, string style, string id)
        {
            button.SetResourceReference(StyleProperty, style);
            button.MinHeight = 42;
            button.FontSize = 16;
            button.Padding = new Thickness(15, 6, 15, 6);
            button.Margin = new Thickness(0, 2, 10, 2);
            var text = new FrameworkElementFactory(typeof(TextBlock));
            text.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding());
            text.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
            text.SetValue(TextBlock.TextAlignmentProperty, TextAlignment.Center);
            button.ContentTemplate = new DataTemplate { VisualTree = text };
            AutomationProperties.SetAutomationId(button, "Protection" + id);
        }

        private static void ArrangeCells(Grid table, int columns)
        {
            if (table.ColumnDefinitions.Count == columns) return;
            table.ColumnDefinitions.Clear();
            table.RowDefinitions.Clear();
            for (int i = 0; i < columns; i++)
                table.ColumnDefinitions.Add(new ColumnDefinition());
            for (int i = 0; i < table.Children.Count; i++)
            {
                if (i % columns == 0) table.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var cell = (FrameworkElement)table.Children[i];
                Grid.SetColumn(cell, i % columns);
                Grid.SetRow(cell, i / columns);
                double space = table.Children.Count == 6 ? 11 : 7;
                cell.Margin = new Thickness(i % columns == 0 ? 0 : space, 0,
                    i % columns == columns - 1 ? 0 : space, 0);
            }
        }

        private void Reflow(double width)
        {
            ArrangeCells(readingsGrid, width >= 640 ? 2 : 1);
            ArrangeCells(metricsGrid, width >= 700 ? 5 : width >= 534 ? 3 : width >= 350 ? 2 : 1);
            double cap = Math.Max(80, width - 60);
            foreach (var button in new[] { checkBtn, tripLogButton, alertButton, configureBtn,
                refreshTripLog, closeTripLog, copyTripLog, detailsButton, openDesktopBtn, openCliBtn, stopClaudeBtn })
                button.MaxWidth = cap;
            statusChipText.MaxWidth = Math.Max(80, cap - 156);
            tripLogTitle.MaxWidth = cap;
            lastCheckedText.MaxWidth = exitProbeSummary.MaxWidth = cap;
        }

        internal void AttachRefreshStatus(TextBlock label, TextBlock value)
        {
            TextStyle(label, 15, false, "#415D7C");
            TextStyle(value, 15, true, "#102544");
            label.Margin = new Thickness(0, 0, 6, 0);
            var refresh = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
            refresh.Children.Add(label);
            refresh.Children.Add(value);
            refresh.Children.Add(new TextBlock
            {
                Text = "Guard " + GuardEngine.DisplayVersion, FontSize = 15,
                Foreground = BrushFrom("#415D7C"), Margin = new Thickness(14, 0, 0, 0)
            });
            more.Children.Add(refresh);
        }

        internal OverviewPage()
        {
            HorizontalAlignment = HorizontalAlignment.Stretch;
            VerticalAlignment = VerticalAlignment.Top;
            Children.Add(body);
            BuildHeader();
            BuildTripLog();
            BuildReadings();
            BuildTelemetryCard();
            BuildActionDock();
            BuildDetails();
            BuildSwitchRow();
            Reflow(720);
            SizeChanged += delegate(object sender, SizeChangedEventArgs e)
            {
                if (e.WidthChanged) Reflow(e.NewSize.Width);
            };

            Loaded += delegate
            {
                privacyOwner = Window.GetWindow(this);
                if (privacyOwner != null)
                    privacyOwner.Activated += OnOverviewActivated;
                RequestPrivacyReading(false);
                RenderExitProbeSummary();
            };
            Unloaded += delegate
            {
                if (privacyOwner != null)
                    privacyOwner.Activated -= OnOverviewActivated;
                privacyOwner = null;
                exitProbeClock.Stop();
            };
            IsVisibleChanged += delegate
            {
                RequestPrivacyReading(false);
                RenderExitProbeSummary();
            };
            exitProbeClock.Tick += delegate { RenderExitProbeSummary(); };
            ApplyLocalization();
        }

        private void OnOverviewActivated(object sender, EventArgs e)
        {
            RequestPrivacyReading(false);
            RenderExitProbeSummary();
        }

        private void RequestPrivacyReading(bool refresh)
        {
            if (!IsLoaded || !IsVisible || privacyOwner == null || !privacyOwner.IsActive || privacyReadingPending)
                return;
            if (!refresh && privacyReadUtc.HasValue && DateTimeOffset.Now.UtcDateTime - privacyReadUtc.Value < TimeSpan.FromMinutes(1))
                return;

            privacyReadingPending = true;
            Dispatcher dispatcher = Dispatcher;
            ThreadPool.QueueUserWorkItem(delegate
            {
                NetworkPrivacyCheck reading = NetworkPrivacyCheck.Read();
                DateTime observedUtc = DateTimeOffset.Now.UtcDateTime;
                if (dispatcher.HasShutdownStarted)
                    return;
                dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(delegate
                {
                    privacyReadingPending = false;
                    PresentPrivacyReading(reading, observedUtc);
                }));
            });
        }

        private void PresentPrivacyReading(NetworkPrivacyCheck reading, DateTime observedUtc)
        {
            privacyReading = reading;
            privacyReadUtc = observedUtc;
            RenderDetails(CurrentDetailsResult());
        }

        private GuardResult CurrentDetailsResult()
        {
            return currentActiveMode == null || (freshMonitor && OverviewSignals.IsMonitoring(currentResult, currentActiveMode))
                ? currentResult : null;
        }

        private void BuildTripLog()
        {
            tripLogPanel.BorderBrush = BrushFrom("#DEEAF9");
            tripLogPanel.BorderThickness = new Thickness(1);
            tripLogPanel.CornerRadius = new CornerRadius(24);
            tripLogPanel.Background = Brushes.White;
            tripLogPanel.Margin = new Thickness(0, 0, 0, 14);
            tripLogPanel.Padding = new Thickness(22, 16, 22, 16);
            var content = new StackPanel();
            var header = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
            TextStyle(tripLogTitle, 19, true, "#102544");
            tripLogTitle.VerticalAlignment = VerticalAlignment.Center;
            tripLogTitle.Margin = new Thickness(0, 0, 14, 0);
            header.Children.Add(tripLogTitle);
            ActionStyle(refreshTripLog, "SecondaryButtonStyle", "RefreshLog");
            ActionStyle(copyTripLog, "SecondaryButtonStyle", "CopyLog");
            ActionStyle(closeTripLog, "SecondaryButtonStyle", "CloseLog");
            header.Children.Add(refreshTripLog);
            header.Children.Add(copyTripLog);
            header.Children.Add(closeTripLog);
            content.Children.Add(header);
            tripLogText.SetResourceReference(TextBox.BorderBrushProperty, "BorderBrush");
            tripLogText.SetResourceReference(TextBox.ForegroundProperty, "InkBrush");
            tripLogText.SetResourceReference(FocusVisualStyleProperty, "GuardFocus");
            content.Children.Add(tripLogText);
            tripLogPanel.Child = content;
            body.Children.Add(tripLogPanel);
            refreshTripLog.Click += delegate { OpenTripLog(); };
            copyTripLog.Click += delegate
            {
                try
                {
                    copyLogText(tripLogText.Text);
                    copyTripLog.Content = UiStrings.T("Copied", "\u5df2\u590d\u5236");
                }
                catch (Exception)
                {
                    copyTripLog.Content = UiStrings.T("Retry copy", "\u91cd\u65b0\u590d\u5236");
                }
            };
            closeTripLog.Click += delegate
            {
                ++logRequest;
                tripLogPanel.Visibility = Visibility.Collapsed;
                tripLogText.Clear();
                if (IsLoaded) tripLogButton.Focus();
            };
        }

        private void SetLogMessage(string message)
        {
            ++logRequest;
            tripLogText.Text = message;
            tripLogText.ScrollToHome();
            copyTripLog.IsEnabled = false;
            copyTripLog.Content = UiStrings.T("Copy", "\u590d\u5236");
            refreshTripLog.IsEnabled = true;
        }

        internal void OpenTripLog()
        {
            // A log read never runs on the protection or UI thread. Only a click
            // can start it. Ignore a delayed response after a trip, close or language change.
            tripLogPanel.Visibility = Visibility.Visible;
            SetLogMessage(UiStrings.T("Reading the local trip log…", "\u6b63\u5728\u8bfb\u53d6\u672c\u5730\u7194\u65ad\u8bb0\u5f55…"));
            if (IsLoaded)
            {
                tripLogText.Focus();
                tripLogPanel.BringIntoView();
            }
            refreshTripLog.IsEnabled = false;
            int request = logRequest;
            bool chinese = UiStrings.IsChinese;
            var read = readTripLog;
            Dispatcher dispatcher = Dispatcher;
            ThreadPool.QueueUserWorkItem(delegate
            {
                string text = null;
                try { text = UiStrings.MaskAddresses(read(chinese)); }
                catch (Exception) { /* Never expose raw file errors, account names or paths. */ }
                if (dispatcher.HasShutdownStarted) return;
                dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(delegate
                {
                    if (request != logRequest) return;
                    if (String.IsNullOrWhiteSpace(text))
                    {
                        SetLogMessage(UiStrings.T("Trip log unavailable. Try Refresh.", "\u6682\u65f6\u65e0\u6cd5\u8bfb\u53d6\u7194\u65ad\u8bb0\u5f55\uff0c\u8bf7\u70b9\u51fb“\u5237\u65b0”\u91cd\u8bd5\u3002"));
                        return;
                    }
                    tripLogText.Text = SafeSummary(text);
                    tripLogText.ScrollToHome();
                    refreshTripLog.IsEnabled = copyTripLog.IsEnabled = true;
                }));
            });
        }

        internal void SetTripAlert(int pendingVersion)
        {
            if (pendingTrip == pendingVersion) return;
            pendingTrip = pendingVersion;
            if (pendingVersion != 0 && tripLogPanel.Visibility == Visibility.Visible)
                SetLogMessage(UiStrings.T("A new trip occurred. Refresh to read the latest record.",
                    "\u521a\u521a\u53d1\u751f\u4e86\u65b0\u7684\u7194\u65ad\u3002\u8bf7\u70b9\u51fb“\u5237\u65b0”\u67e5\u770b\u6700\u65b0\u8bb0\u5f55\u3002"));
            RenderTripControls();
            RenderState();
        }

        private void RenderTripControls()
        {
            bool alert = pendingTrip != 0;
            tripLogButton.Content = alert ? UiStrings.T("View trip log", "\u67e5\u770b\u7194\u65ad\u8bb0\u5f55") : UiStrings.T("Trip log", "\u7194\u65ad\u8bb0\u5f55");
            tripLogButton.SetResourceReference(StyleProperty, alert ? "DangerOutlineButtonStyle" : "SecondaryButtonStyle");
            tripLogTitle.Text = alert ? UiStrings.T("Protection triggered · Trip log", "\u5df2\u89e6\u53d1\u4fdd\u62a4 · \u7194\u65ad\u8bb0\u5f55")
                : UiStrings.T("Trip log", "\u7194\u65ad\u8bb0\u5f55");
            tripLogTitle.SetResourceReference(TextBlock.ForegroundProperty, alert ? "DangerBrush" : "InkBrush");
            AutomationProperties.SetName(tripLogText, tripLogTitle.Text);
        }

        private void BuildHeader()
        {
            var title = new Grid();
            title.ColumnDefinitions.Add(new ColumnDefinition());
            title.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var summary = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            var marker = new Grid { Width = 25, Height = 25, Margin = new Thickness(0, 0, 9, 0) };
            marker.Children.Add(statusChipLed);
            badge.FontFamily = new FontFamily("Segoe UI Symbol, Segoe UI");
            badge.FontWeight = FontWeights.Bold;
            badge.FontSize = 16;
            badge.Foreground = Brushes.White;
            badge.HorizontalAlignment = HorizontalAlignment.Center;
            badge.VerticalAlignment = VerticalAlignment.Center;
            marker.Children.Add(badge);
            summary.Children.Add(marker);
            TextStyle(presenceText, 16, true, "#415D7C");
            presenceText.Margin = new Thickness(0, 0, 16, 0);
            presenceText.VerticalAlignment = VerticalAlignment.Center;
            summary.Children.Add(presenceText);
            TextStyle(statusChipText, 16, true, "#102544");
            statusChipText.VerticalAlignment = VerticalAlignment.Center;
            summary.Children.Add(statusChipText);
            title.Children.Add(summary);
            TextStyle(clockText, 15, false, "#415D7C");
            clockText.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(clockText, 1);
            title.Children.Add(clockText);
            reportBody.Children.Add(title);

            var intro = new Grid { Margin = new Thickness(0, 7, 0, 0) };
            intro.ColumnDefinitions.Add(new ColumnDefinition());
            intro.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            intro.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            intro.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            TextStyle(headline, 25, true, "#102544");
            headline.FontWeight = FontWeights.Bold;
            headline.VerticalAlignment = VerticalAlignment.Center;
            headline.Margin = new Thickness(0, 0, 12, 0);
            intro.Children.Add(headline);
            var tools = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            ActionStyle(checkBtn, "SecondaryButtonStyle", "Check");
            ActionStyle(tripLogButton, "SecondaryButtonStyle", "TripLog");
            tripLogButton.Margin = new Thickness(0, 2, 0, 2);
            tripLogButton.Click += delegate { OpenTripLog(); };
            tools.Children.Add(checkBtn);
            tools.Children.Add(tripLogButton);
            intro.Children.Add(tools);
            Action<bool> stackTools = delegate(bool stack)
            {
                Grid.SetColumnSpan(headline, stack ? 2 : 1);
                Grid.SetRow(tools, stack ? 1 : 0);
                Grid.SetColumn(tools, stack ? 0 : 1);
                Grid.SetColumnSpan(tools, stack ? 2 : 1);
            };
            stackTools(false);
            intro.SizeChanged += delegate(object sender, SizeChangedEventArgs args)
            {
                if (args.WidthChanged) stackTools(args.NewSize.Width < 610);
            };
            reportBody.Children.Add(intro);
            TextStyle(subtitle, 17, false, "#415D7C");
            subtitle.Margin = new Thickness(0, 4, 0, 4);
            reportBody.Children.Add(subtitle);

            TextStyle(privacySummary, 16, true, "#995100");
            privacySummary.Margin = new Thickness(0, 5, 0, 2);
            reportBody.Children.Add(privacySummary);
            ActionStyle(alertButton, "PrimaryButtonStyle", "Resolve");
            ActionStyle(configureBtn, "GhostButtonStyle", "Configure");
            alertButton.Click += delegate { if (alertButtonHandler != null) alertButtonHandler(); };
            leadActions.Children.Add(alertButton);
            leadActions.Children.Add(configureBtn);
            reportBody.Children.Add(leadActions);
            body.Children.Add(Card(reportBody, 16));
        }

        private void BuildReadings()
        {
            var timing = new WrapPanel { Margin = new Thickness(0, 11, 0, 7) };
            TextStyle(ledgerTitle, 19, true, "#102544");
            TextStyle(lastCheckedText, 15, false, "#415D7C");
            TextStyle(exitProbeSummary, 15, false, "#415D7C");
            lastCheckedText.Margin = ledgerTitle.Margin = new Thickness(0, 0, 14, 0);
            lastCheckedText.VerticalAlignment = exitProbeSummary.VerticalAlignment = VerticalAlignment.Center;
            timing.Children.Add(ledgerTitle);
            timing.Children.Add(lastCheckedText);
            timing.Children.Add(exitProbeSummary);
            reportBody.Children.Add(timing);
            for (int i = 0; i < cells.Length; i++)
            {
                cells[i] = new ReadingCell(i + 1);
                readingsGrid.Children.Add(cells[i]);
            }
            reportBody.Children.Add(readingsGrid);
        }

        private void BuildTelemetryCard()
        {
            AddMetric(metricsGrid, keyClient, valClientMain, valClientSub, false);
            AddMetric(metricsGrid, keyAdapter, valAdapterMain, valAdapterSub, false);
            AddMetric(metricsGrid, keyExit, valExitMain, valExitSub, true);
            AddMetric(metricsGrid, keyEvent, valEventMain, valEventSub, false);
            AddMetric(metricsGrid, keyHygiene, valHygieneMain, valHygieneSub, false);
            body.Children.Add(Card(metricsGrid, 12));
        }

        private static void AddMetric(Grid table, TextBlock key, TextBlock main, TextBlock sub, bool mono)
        {
            var item = new StackPanel { Margin = new Thickness(0, 4, 0, 4) };
            TextStyle(key, 14.5, false, "#415D7C");
            TextStyle(main, 17, true, "#102544");
            TextStyle(sub, 14.5, false, "#415D7C");
            main.Margin = new Thickness(0, 5, 0, 3);
            if (mono) main.FontFamily = new FontFamily("Consolas, Segoe UI");
            item.Children.Add(key);
            item.Children.Add(main);
            item.Children.Add(sub);
            table.Children.Add(new Border { Child = item });
        }

        private void BuildDetails()
        {
            TextStyle(diagnosticTitle, 19, true, "#102544");
            more.Children.Add(diagnosticTitle);
            TextStyle(regionalSummary, 16, false, "#415D7C");
            regionalSummary.Margin = new Thickness(0, 6, 0, 0);
            more.Children.Add(regionalSummary);
            TextStyle(diagnosticText, 16, false, "#102544");
            diagnosticText.Margin = new Thickness(0, 7, 0, 0);
            more.Children.Add(diagnosticText);
            TextStyle(notes, 15, false, "#415D7C");
            notes.Margin = new Thickness(0, 8, 0, 0);
            more.Children.Add(notes);
            more.Margin = new Thickness(0, 8, 0, 6);
            detailsButton.Click += delegate
            {
                detailsOpen = !detailsOpen;
                UpdateDetailsVisibility();
                if (detailsOpen) diagnosticTitle.BringIntoView();
            };
        }

        private void UpdateDetailsVisibility()
        {
            detailsButton.Content = detailsOpen ? UiStrings.T("Hide diagnostics", "收起诊断") :
                UiStrings.T("Diagnostics", "诊断资料");
            more.Visibility = detailsOpen ? Visibility.Visible : Visibility.Collapsed;
            SyncSubVisibility(regionalSummary);
            SyncSubVisibility(diagnosticText);
        }

        private void BuildSwitchRow()
        {
            var row = preferences;
            row.Margin = new Thickness(0, 12, 0, 4);
            autoMinimizeToggle.FontSize = showFullIpToggle.FontSize = 16;
            autoMinimizeToggle.MinHeight = showFullIpToggle.MinHeight = 28;
            autoMinimizeToggle.SetResourceReference(StyleProperty, "HardwareToggleStyle");
            autoMinimizeToggle.IsChecked = UiStrings.AutoMinimizeToTray;
            autoMinimizeToggle.Margin = new Thickness(0, 0, 26, 0);
            autoMinimizeToggle.Checked += delegate { if (!suppressToggleEvents) UiStrings.AutoMinimizeToTray = true; };
            autoMinimizeToggle.Unchecked += delegate { if (!suppressToggleEvents) UiStrings.AutoMinimizeToTray = false; };

            showFullIpToggle.SetResourceReference(StyleProperty, "HardwareToggleStyle");
            showFullIpToggle.Checked += delegate
            {
                if (!suppressToggleEvents)
                {
                    RenderState();
                    if (ShowFullIpChanged != null) ShowFullIpChanged(true);
                }
            };
            showFullIpToggle.Unchecked += delegate
            {
                if (!suppressToggleEvents)
                {
                    RenderState();
                    if (ShowFullIpChanged != null) ShowFullIpChanged(false);
                }
            };

            row.Children.Add(autoMinimizeToggle);
            row.Children.Add(showFullIpToggle);
            body.Children.Add(row);
            body.Children.Add(more);
        }

        private void BuildActionDock()
        {
            var actions = new WrapPanel();
            ActionStyle(detailsButton, "SecondaryButtonStyle", "Diagnostics");
            ActionStyle(stopClaudeBtn, "DangerOutlineButtonStyle", "Stop");
            ActionStyle(openCliBtn, "SecondaryButtonStyle", "LaunchCode");
            ActionStyle(openDesktopBtn, "PrimaryButtonStyle", "LaunchDesktop");
            foreach (var button in new[] { openDesktopBtn, openCliBtn, stopClaudeBtn, detailsButton })
            {
                button.MinHeight = 48;
                button.FontSize = 17;
                button.Padding = new Thickness(18, 7, 18, 7);
            }
            checkBtn.Click += delegate
            {
                RequestPrivacyReading(true);
                if (CheckRequested != null) CheckRequested();
            };
            stopClaudeBtn.Click += delegate { if (StopClaudeRequested != null) StopClaudeRequested(); };
            configureBtn.Click += delegate { if (ConfigureFirewallRequested != null) ConfigureFirewallRequested(); };
            openCliBtn.Click += delegate { if (LaunchCliRequested != null) LaunchCliRequested(); };
            openDesktopBtn.Click += delegate { if (LaunchDesktopRequested != null) LaunchDesktopRequested(); };
            actions.Children.Add(openDesktopBtn);
            actions.Children.Add(openCliBtn);
            actions.Children.Add(stopClaudeBtn);
            actions.Children.Add(detailsButton);
            body.Children.Add(actions);
            TextStyle(cliHint, 16, false, "#415D7C");
            cliHint.Margin = new Thickness(0, 5, 0, 3);
            body.Children.Add(cliHint);
        }

        internal void ApplyLocalization()
        {
            RenderTripControls();
            refreshTripLog.Content = UiStrings.T("Refresh", "\u5237\u65b0");
            copyTripLog.Content = UiStrings.T("Copy", "\u590d\u5236");
            closeTripLog.Content = UiStrings.T("Close", "\u5173\u95ed");
            if (tripLogPanel.Visibility == Visibility.Visible)
                SetLogMessage(UiStrings.T("Refresh to read the trip log in English.", "\u70b9\u51fb“\u5237\u65b0”\u5373\u53ef\u67e5\u770b\u4e2d\u6587\u7194\u65ad\u8bb0\u5f55\u3002"));
            ledgerTitle.Text = UiStrings.T("Checks", "检查结果");
            presenceText.Text = UiStrings.T("Guard is running", "Guard 正在运行");
            diagnosticTitle.Text = UiStrings.T("Local diagnostics", "本机诊断资料");
            notes.Text = UiStrings.T("Times use the Windows clock. DNS settings alone cannot verify the route a browser used.",
                "时间以 Windows 时钟为准。单凭 DNS 设置无法确认浏览器实际使用的网络路径。");
            keyClient.Text = UiStrings.T("Claude client", "Claude 客户端");
            keyAdapter.Text = UiStrings.T("VPN adapter", "VPN 网卡");
            keyExit.Text = UiStrings.T("Public IPv4 exit", "公网 IPv4 出口");
            keyEvent.Text = UiStrings.T("Session time zone", "会话时区");
            keyHygiene.Text = UiStrings.T("Claude Desktop", "Claude Desktop");

            autoMinimizeToggle.Content = UiStrings.T("Minimize Guard during protection", "防护时将 Guard 缩到托盘");
            showFullIpToggle.Content = UiStrings.T("Show full exit address", "显示完整出口地址");

            checkBtn.Content = UiStrings.T("Check again", "重新检查");

            RenderState();
        }

        private static string LocalTime(DateTime utc)
        {
            DateTime value = utc.ToLocalTime();
            return value.ToString(value.Date == DateTime.Today ? "HH:mm:ss" : "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture);
        }

        private bool WaitingForMonitor()
        {
            return !freshMonitor && OverviewSignals.IsMonitoring(currentResult, currentActiveMode);
        }

        private void RenderClock()
        {
            clockText.Text = UiStrings.T("Local time  ", "本地时间  ") +
                DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        }

        internal void UpdateState(GuardResult result, string activeMode, string sessionZone, bool siblingConsolePresent,
            DateTime? checkedUtc, DateTime? readyCheckUtc, bool focusPending, bool freshMonitor = false)
        {
            this.freshMonitor = freshMonitor;
            bool newCheck = checkedUtc.HasValue && checkedUtc != lastCheckedUtc;
            currentResult = result;
            currentActiveMode = activeMode;
            currentSessionZone = sessionZone;
            hasSiblingConsole = siblingConsolePresent;
            lastCheckedUtc = checkedUtc;
            lastReadyCheckUtc = readyCheckUtc;
            desktopFocusPending = focusPending;
            RenderState();
            if (newCheck)
                RequestPrivacyReading(false);
        }

        private void RenderState()
        {
            bool idle = currentActiveMode == null;
            GuardResult r = currentResult;
            bool stale = WaitingForMonitor();
            bool monitored = !stale && OverviewSignals.IsMonitoring(r, currentActiveMode);
            bool verifiedObserver = GuardMainWindow.HasHealthyDesktopObserverResult(r);
            bool verifiedCliSession = OverviewSignals.IsVerifiedStudio(r);
            alertButtonHandler = null;
            alertButton.Visibility = Visibility.Collapsed;
            alertButton.Content = null;
            bool checking = !idle && !monitored;
            RenderDetails(checking ? null : r);
            RenderExitProbeSummary();

            if (!idle)
                lastCheckedText.Text = stale ? UiStrings.T("Reading expired", "监测结果已过期") :
                    monitored ? UiStrings.T("Active session", "正在防护会话") : UiStrings.T("Checking…", "正在检查…");
            else if (lastCheckedUtc.HasValue)
            {
                lastCheckedText.Text = UiStrings.T("Checked ", "上次检查 ") + LocalTime(lastCheckedUtc.Value);
                if (lastReadyCheckUtc.HasValue && lastReadyCheckUtc != lastCheckedUtc)
                    lastCheckedText.Text += UiStrings.T("   Last ready ", "   上次就绪 ") + LocalTime(lastReadyCheckUtc.Value);
            }
            else lastCheckedText.Text = UiStrings.T("No status check yet", "尚未检查");

            // Stop button label + running count
            int runningCount = r != null && !checking ? r.RunningClaudeCount : 0;
            bool claudeRunning = r != null && (runningCount > 0 || String.Equals(r.Claude, "Already running", StringComparison.OrdinalIgnoreCase));
            stopClaudeBtn.Content = runningCount > 0
                ? UiStrings.T("Stop Claude (" + runningCount + ")", "停止 Claude (" + runningCount + ")")
                : UiStrings.T("Stop Claude", "停止 Claude");

            // Buttons enabled state
            checkBtn.IsEnabled = idle;
            stopClaudeBtn.IsEnabled = idle && claudeRunning;
            bool needsApproval = GuardEngine.NeedsFirewallApproval(r);
            bool adapterChanged = r != null && r.Firewall == "Setup required" && r.FirewallSetupReason == "AdapterChanged";
            configureBtn.IsEnabled = idle && r != null && (r.CanConfigure || needsApproval);
            configureBtn.Visibility = configureBtn.IsEnabled ? Visibility.Visible : Visibility.Collapsed;
            configureBtn.Content = needsApproval ? UiStrings.T("Approve firewall check", "授权核验防火墙")
                : adapterChanged ? UiStrings.T("Confirm VPN adapter…", "确认 VPN 网卡…")
                : UiStrings.T("Configure firewall", "配置防火墙");
            configureBtn.SetResourceReference(StyleProperty, configureBtn.IsEnabled && (needsApproval || r.Firewall == "Setup required")
                ? "PrimaryButtonStyle" : "GhostButtonStyle");
            openDesktopBtn.IsEnabled = !desktopFocusPending && GuardMainWindow.CanOpenDesktop(r, currentSessionZone, currentActiveMode);
            openDesktopBtn.Content = GuardMainWindow.ClientActionLabel(checking ? null : r, true, openDesktopBtn.IsEnabled);
            openDesktopBtn.SetResourceReference(StyleProperty, needsApproval ? "SecondaryButtonStyle" : "PrimaryButtonStyle");
            openDesktopBtn.ToolTip = verifiedObserver
                ? UiStrings.T("Use New chat in Claude Desktop for another conversation.", "在 Claude Desktop 里选择「新对话」可开启另一段对话。")
                : null;
            openCliBtn.IsEnabled = hasSiblingConsole && GuardMainWindow.CanOpenCli(r, currentSessionZone, currentActiveMode);
            openCliBtn.Content = GuardMainWindow.ClientActionLabel(checking ? null : r, false, openCliBtn.IsEnabled);
            openCliBtn.ToolTip = UiStrings.T(
                "Review the workspace and tool permissions on the Launch page. Guard checks the network before starting.",
                "请在启动页确认工作文件夹和工具权限。Guard 会在启动前检查网络。");
            string cliHelp = "";
            if (r != null && !checking && ((idle && !claudeRunning) || verifiedObserver || verifiedCliSession))
            {
                if (r.CliReady && !hasSiblingConsole)
                    cliHelp = UiStrings.T("Keep the Claude Guard console executable beside this app to launch the CLI.",
                        "请将 Claude Guard 控制台程序放在本程序同一目录，才能启动 CLI。");
                else if (r.CliDiscovery == "Missing")
                    cliHelp = UiStrings.T("The native Claude Code executable was not found on PATH. If you just installed it, reopen Guard and re-check.",
                        "在 PATH 中找不到原生 Claude Code 程序。如果刚完成安装，请重新打开 Guard 再检查。");
                else if (r.CliDiscovery == "Rejected")
                    cliHelp = UiStrings.T("The first claude.exe on PATH could not be verified. Check that PATH points to the official native Claude Code executable.",
                        "未能验证 PATH 中排在首位的 claude.exe。请检查 PATH 是否指向官方的原生 Claude Code 程序。");
            }
            cliHint.Text = cliHelp;
            cliHint.Visibility = cliHelp.Length == 0 ? Visibility.Collapsed : Visibility.Visible;

            GuardReading[] readings = OverviewSignals.Resolve(r, currentActiveMode, verifiedObserver,
                verifiedCliSession, needsApproval);
            if (stale || pendingTrip != 0)
            {
                readings[0] = new GuardReading(readings[0].Label,
                    pendingTrip != 0 ? UiStrings.T("Protection triggered", "已触发防护") :
                    UiStrings.T("Reading expired", "监测结果已过期"), pendingTrip != 0 ? NodeTone.Danger : NodeTone.Warn);
            }
            if (stale)
            {
                for (int i = 1; i < readings.Length; i++)
                    readings[i] = new GuardReading(readings[i].Label,
                        UiStrings.T("Awaiting update", "等候更新"), NodeTone.Idle);
            }
            for (int i = 0; i < cells.Length; i++) cells[i].Present(readings[i]);
            if (stale)
            {
                openDesktopBtn.IsEnabled = openCliBtn.IsEnabled = false;
                headline.Text = UiStrings.T("Waiting for a fresh monitoring result", "正在等候最新监测结果");
                subtitle.Text = UiStrings.T("Guard is running. The last update expired, so session protection cannot be confirmed.",
                    "Guard 仍在运行。上次监测结果已过期，暂时无法确认会话是否受到保护。");
                SetChip(NodeTone.Warn, UiStrings.T("Monitoring unconfirmed", "监测状态待确认"));
                RenderTelemetryFallback();
                return;
            }

            // Loading / Guarding state
            if (!idle)
            {
                if (monitored && r.ExitStatus == "Retrying")
                {
                    headline.Text = UiStrings.T("Rechecking the exit", "\u6b63\u5728\u91cd\u65b0\u6838\u9a8c\u51fa\u53e3");
                    subtitle.Text = UiStrings.T("The current session is still running. Guard needs a fresh reply within 90 seconds of the last verified sample.",
                        "\u5f53\u524d\u4f1a\u8bdd\u4ecd\u5728\u8fd0\u884c\u3002\u4ece\u4e0a\u6b21\u901a\u8fc7\u6838\u9a8c\u7684\u53d6\u6837\u65f6\u95f4\u8d77\uff0c90 \u79d2\u5185\u5fc5\u987b\u6536\u5230\u65b0\u7684\u6709\u6548\u56de\u4fe1\u3002");
                    SetChip(NodeTone.Warn, UiStrings.T("Retrying", "\u6b63\u5728\u91cd\u8bd5"));
                }
                else if (monitored)
                {
                    headline.Text = r.AdoptedSession
                        ? UiStrings.T("Guarding the existing Claude session", "正在守护已有的 Claude 会话")
                        : UiStrings.T("Guarding Claude Desktop", "正在守护 Claude Desktop");
                    if (r.AdoptedSession)
                    {
                        subtitle.Text = UiStrings.T("Guard monitors the Claude processes it identified in this existing session.",
                            "Guard 仅监控在此已有会话中已识别的 Claude 进程。");
                        if (String.Equals(r.ExitStatus, "Disabled", StringComparison.OrdinalIgnoreCase))
                            subtitle.Text += UiStrings.T(" Public exit verification is disabled.", " 公网出口核验已关闭。");
                    }
                    else
                        subtitle.Text = String.Equals(r.ExitStatus, "Disabled", StringComparison.OrdinalIgnoreCase)
                        ? UiStrings.T("VPN and firewall monitoring are active. Public exit verification is disabled.",
                            "VPN 和防火墙监控已启动。公网出口核验已关闭。")
                        : UiStrings.T("VPN, firewall, and public exit monitoring are active.",
                            "VPN、防火墙和公网出口监控已启动。");
                    SetChip(r.ExitStatus == "Disabled" ? NodeTone.Warn : NodeTone.Ok, UiStrings.T("Guarding", "正在守护"));
                }
                else
                {
                    if (currentActiveMode == "Launch")
                        headline.Text = UiStrings.T("Starting guarded Claude Desktop", "正在启动受保护的 Claude Desktop");
                    else if (currentActiveMode == "Adopt")
                        headline.Text = UiStrings.T("Checking the running Claude session", "正在核验已运行的 Claude 会话");
                    else if (currentActiveMode == "StopClaude")
                        headline.Text = UiStrings.T("Waiting for Claude to exit", "正在等待 Claude 退出");
                    else if (currentActiveMode == "Configure" || currentActiveMode == "Repair" || currentActiveMode == "ApproveFirewallCheck")
                        headline.Text = UiStrings.T("Checking firewall protection", "正在核验防火墙防护");
                    else
                        headline.Text = UiStrings.T("Checking launch requirements", "正在核验启动条件");
                    subtitle.Text = currentActiveMode == "Launch"
                        ? UiStrings.T("Guard waits for any firewall refresh to finish, then checks protection and opens Claude.", "如遇防火墙后台刷新，Guard 会自动等待，随后核验保护并打开 Claude。")
                        : UiStrings.T("Checking the VPN route, firewall rules, and Claude process identities.", "正在检查 VPN 路由、防火墙规则和 Claude 进程身份。");
                    SetChip(NodeTone.Idle, UiStrings.T("Checking...", "检查中..."));
                }
                if (!monitored)
                {
                    RenderTelemetryFallback();
                    return;
                }
            }

            if (r == null)
            {
                headline.Text = UiStrings.T("Waiting for protection check", "等待执行本地安全核验");
                subtitle.Text = UiStrings.T("Check the VPN route, firewall rules and exit policy before launching.", "点击「重新检查」验证 VPN 路由、防火墙锁定与出口策略");
                SetChip(NodeTone.Idle, UiStrings.T("Unchecked", "未检查"));
                RenderTelemetryFallback();
                return;
            }

            bool proxyConflict = !String.IsNullOrWhiteSpace(r.ProxyIssue) && !String.Equals(r.ProxyIssue, "None", StringComparison.OrdinalIgnoreCase);
            bool routeOk = String.Equals(r.Route, "VPN route verified", StringComparison.OrdinalIgnoreCase);
            bool processIdentityFailed = r.ProcessIdentityFailure;
            bool shutdownUnconfirmed = String.Equals(r.ShutdownStatus, "Unconfirmed", StringComparison.OrdinalIgnoreCase);
            bool sessionBusy = !r.Ok && r.GuardReason == "capacity";
            bool routeUnchecked = !routeOk && (String.IsNullOrWhiteSpace(r.Route) || r.Route == "Not checked");
            bool fwOk = String.Equals(r.Firewall, "Effective blocks verified", StringComparison.OrdinalIgnoreCase);
            bool fwNeedSetup = String.Equals(r.Firewall, "Setup required", StringComparison.OrdinalIgnoreCase);
            bool fwRepairable = r.CanRepair && String.Equals(r.Firewall, "Repair required", StringComparison.OrdinalIgnoreCase);
            bool coverageFailed = !r.Ready && r.GuardReason == "firewall-coverage";
            bool exitOk = String.Equals(r.ExitStatus, "Verified", StringComparison.OrdinalIgnoreCase);
            bool exitDisabled = String.Equals(r.ExitStatus, "Disabled", StringComparison.OrdinalIgnoreCase);
            bool exitProbeFailed = String.Equals(r.ExitStatus, "Probe failed", StringComparison.OrdinalIgnoreCase);
            bool regionalBlocked = r.RegionalStatus == "Blocked" || r.RegionalStatus == "Unverified";
            bool exitMissing = r.ExitStatus == "Not configured";
            bool exitRequired = !claudeRunning && (r.TimeZoneStatus == "ExitVerificationRequired" || r.TimeZoneStatus == "ExitPolicyMissing");
            bool exitFailed = exitProbeFailed || String.Equals(r.ExitStatus, "Policy mismatch", StringComparison.OrdinalIgnoreCase);
            bool zoneMismatch = r.TimeZoneStatus == "Mismatch";
            bool zoneUnknown = r.TimeZoneStatus == "Unknown";
            bool exitZoneKnown = !String.IsNullOrEmpty(r.ExitTimeZone);
            bool selectedZoneConflicts = r.TimeZoneStatus == "Matched" && GuardMainWindow.SessionTimeZoneConflicts(r, currentSessionZone);
            bool desktopFound = r.DesktopReady || String.Equals(r.Claude, "Desktop verified", StringComparison.OrdinalIgnoreCase);
            bool clientFound = desktopFound || r.CliReady || claudeRunning;

            string vpnLabel = String.IsNullOrWhiteSpace(r.VpnName) ? "VPN / TUN" : SafeSummary(r.VpnName);
            string shownIp = ShowFullIp ? r.ExitIp : String.IsNullOrWhiteSpace(r.ExitMaskedIp)
                ? ExitPolicyStore.MaskIpv4(r.ExitIp) : r.ExitMaskedIp;

            // --- Header & Chip ---
            if (idle)
            {
                if (processIdentityFailed)
                {
                    headline.Text = UiStrings.T("Claude process identity could not be verified", "Claude 进程身份未能核实");
                    subtitle.Text = shutdownUnconfirmed
                        ? UiStrings.T("Windows could not confirm whether every Claude process stopped.", "Windows 尚未确认所有 Claude 进程都已退出。")
                        : UiStrings.T("Windows could not verify the identity of a Claude process.", "Windows 无法核实一个 Claude 进程的身份。");
                    SetChip(NodeTone.Danger, shutdownUnconfirmed
                        ? UiStrings.T("Closure unconfirmed", "关闭未确认")
                        : UiStrings.T("Identity unverified", "身份未核实"));
                }
                else if (shutdownUnconfirmed)
                {
                    headline.Text = UiStrings.T("Claude may still be running", "Claude 可能仍在运行");
                    subtitle.Text = UiStrings.T("Windows could not confirm that all Claude processes exited. Check again before starting another session.",
                        "Windows 尚未确认所有 Claude 进程都已退出。请先重新检查，再启动新会话。");
                    SetChip(NodeTone.Danger, UiStrings.T("Closure unconfirmed", "退出未确认"));
                }
                else if (!r.Ok && !sessionBusy && r.GuardReason == "unavailable" &&
                    GuardDiagnostics.StartupLabel(r.StartupStage, false).Length != 0)
                {
                    headline.Text = UiStrings.T("Guard blocked startup", "Guard 已拦截启动");
                    subtitle.Text = UiStrings.T("Failed step    ", "未通过的环节    ") +
                        GuardDiagnostics.StartupLabel(r.StartupStage, UiStrings.IsChinese);
                    SetChip(NodeTone.Danger, UiStrings.T("Not launched", "未能启动"));
                }
                else if (!r.Ok && (r.GuardReason == "unavailable" || sessionBusy))
                {
                    headline.Text = sessionBusy
                        ? UiStrings.T("Guard could not start another session", "暂时无法启动新会话")
                        : UiStrings.T("Windows could not start the guarded application", "Windows 未能启动受保护的应用");
                    subtitle.Text = sessionBusy ? GuardMainWindow.DescribeGuardFailure(r) :
                        UiStrings.T("Review the local diagnostics and try again.", "请查看本机诊断资料，再重新检查。");
                    SetChip(NodeTone.Danger, UiStrings.T("Not launched", "未能启动"));
                }
                else if (verifiedObserver)
                {
                    headline.Text = UiStrings.T("Desktop protection verified at last check", "上次检查确认 Claude Desktop 受到保护");
                    subtitle.Text = regionalBlocked
                        ? UiStrings.T("You can show the existing Desktop window. The Windows language or region check blocks new sessions.",
                            "可以显示现有桌面窗口。Windows 语言或地区检查未通过，不能启动新会话。")
                        : UiStrings.T("Show the existing Desktop window to continue. This will not start another Desktop process.",
                            "点击「显示 Claude Desktop」即可返回现有窗口，不会重复启动进程。");
                    SetChip(regionalBlocked ? NodeTone.Warn : NodeTone.Ok, UiStrings.T("Guarding", "正在守护"));
                }
                else if (verifiedCliSession)
                {
                    headline.Text = UiStrings.T("Claude Code protection verified at last check", "上次检查确认 Claude Code 受到保护");
                    subtitle.Text = regionalBlocked
                        ? UiStrings.T("The existing CLI session is guarded. The language or region check blocks new sessions.",
                            "当前 CLI 会话受到保护。语言或地区检查未通过，不能启动新会话。")
                        : UiStrings.T("Guard verified the running CLI session. Desktop is not running.",
                            "已核验现有 CLI 会话的保护状态。桌面端尚未启动。");
                    SetChip(regionalBlocked ? NodeTone.Warn : NodeTone.Ok, UiStrings.T("Guarding", "正在守护"));
                }
                else if (regionalBlocked)
                {
                    headline.Text = r.RegionalStatus == "Blocked"
                        ? UiStrings.T("Launch blocked by Windows display language or region", "Windows 显示语言或地区触发拦截")
                        : UiStrings.T("Windows display language or region could not be verified", "无法核验 Windows 显示语言或地区，已阻止启动");
                    subtitle.Text = r.RegionalStatus == "Blocked"
                        ? UiStrings.T("Review the display language and home region in the check details.", "请在核验详情中查看 Windows 显示语言和地区。")
                        : UiStrings.T("Guard needs a confirmed Windows display language and home region. Re-check after any pending change is complete.",
                            "需要核实 Windows 显示语言和地区。若有尚未生效的更改，请待其生效后重新检查。");
                    SetChip(NodeTone.Danger, UiStrings.T("Launch blocked", "已阻止启动"));
                }
                else if (selectedZoneConflicts)
                {
                    headline.Text = UiStrings.T("Selected session time zone does not match the exit", "所选会话时区与出口不一致");
                    subtitle.Text = UiStrings.T("The exit requires " + r.ExitTimeZone + ".", "出口要求 " + r.ExitTimeZone + "。");
                    SetChip(NodeTone.Danger, UiStrings.T("Time zone mismatch", "时区不符"));
                }
                else if (r.Ok && r.Ready && fwOk && routeOk && exitOk && !proxyConflict && r.CliReady && !r.DesktopReady && !hasSiblingConsole)
                {
                    headline.Text = UiStrings.T("Guard console required", "需要 Guard 控制台程序");
                    subtitle.Text = UiStrings.T("Protection checks passed for Claude Code.", "Claude Code 已通过防护核验。");
                    SetChip(NodeTone.Warn, UiStrings.T("Action needed", "需处理"));
                }
                else if (r.Ok && r.Ready && fwOk && routeOk && exitOk && !proxyConflict &&
                    (openDesktopBtn.IsEnabled || openCliBtn.IsEnabled))
                {
                    headline.Text = r.DesktopReady
                        ? (r.CliReady && hasSiblingConsole
                            ? UiStrings.T("Ready to launch Desktop or CLI", "可以启动 Claude Desktop 或 CLI")
                            : UiStrings.T("Ready to launch Claude Desktop", "可以启动 Claude Desktop"))
                        : UiStrings.T("Ready to launch Claude Code", "可以启动 Claude Code");
                    subtitle.Text = UiStrings.T(
                        "Guard is ready. Session monitoring starts when you launch Claude through Guard.",
                        "Guard 已就绪。通过 Guard 启动 Claude 后，才会开始监测会话。");
                    SetChip(NodeTone.Ok, UiStrings.T("Checks passed", "核验通过"));
                }
                else if (proxyConflict)
                {
                    headline.Text = UiStrings.T("Windows system proxy conflict", "Windows 系统代理冲突");
                    subtitle.Text = UiStrings.T("Review the system proxy settings, then re-check the VPN route.",
                        "请检查 Windows 系统代理设置，处理冲突后重新核验 VPN 路由。");
                    SetChip(NodeTone.Danger, UiStrings.T("Launch blocked", "已阻止启动"));
                    OfferAction(UiStrings.T("Open proxy settings", "打开系统代理设置"), OpenProxySettingsRequested);
                }
                else if (zoneMismatch)
                {
                    bool canMatchAtLaunch = openDesktopBtn.IsEnabled || openCliBtn.IsEnabled;
                    headline.Text = canMatchAtLaunch
                        ? UiStrings.T("Time zone will be matched at launch", "启动时将匹配出口时区")
                        : UiStrings.T("Launch blocked by time-zone mismatch", "Windows 与出口时区不一致，已阻止启动");
                    subtitle.Text = UiStrings.T(
                        "Windows uses " + r.WindowsTimeZone + ". The exit requires " + r.ExitTimeZone + ".",
                        "Windows 当前为 " + r.WindowsTimeZone + "，出口要求 " + r.ExitTimeZone + "。");
                    SetChip(canMatchAtLaunch ? NodeTone.Warn : NodeTone.Danger,
                        canMatchAtLaunch ? UiStrings.T("Temporary match", "临时匹配") : UiStrings.T("Time zone mismatch", "时区不符"));
                    OfferAction(UiStrings.T("Open Date & time", "打开日期和时间设置"), OpenTimeZoneSettingsRequested);
                }
                else if (exitRequired)
                {
                    headline.Text = UiStrings.T("New launch requires exit verification", "新启动必须先核验公网出口");
                    subtitle.Text = exitMissing
                        ? UiStrings.T("No exit policy was saved for this Windows user. Configure and verify an exit first.", "未找到当前 Windows 用户的出口策略。请先在「出口策略」配置并核验出口。")
                        : UiStrings.T("The saved policy has exit verification disabled. Enable and verify a supported exit first.", "已保存的策略关闭了出口核验。请在「出口策略」启用并核验受支持的公网出口。");
                    SetChip(NodeTone.Warn, exitMissing ? UiStrings.T("Policy not found", "未找到策略")
                        : UiStrings.T("Exit verification disabled", "出口核验已关闭"));
                    OfferExitPolicy();
                }
                else if (zoneUnknown)
                {
                    headline.Text = UiStrings.T("Launch blocked until the time zone is verified", "时区尚无法核验，已阻止启动");
                    subtitle.Text = exitZoneKnown
                        ? UiStrings.T("Windows could not report its time zone. The exit requires " + r.ExitTimeZone + ".",
                            "无法读取 Windows 当前时区。出口要求 " + r.ExitTimeZone + "。")
                        : UiStrings.T("Guard needs a verified exit whose time zone is supported and installed in Windows.",
                            "Guard 需要先核验出口，并确认其对应的时区受支持且已在 Windows 中安装。");
                    SetChip(NodeTone.Danger, UiStrings.T("Time zone unverified", "时区未核验"));
                    if (exitZoneKnown) OfferAction(UiStrings.T("Open Date & time", "打开日期和时间设置"), OpenTimeZoneSettingsRequested);
                    else OfferExitPolicy();
                }
                else if (exitFailed)
                {
                    bool tls = r.ExitFailureStage == "TLS";
                    headline.Text = !exitProbeFailed ? UiStrings.T("Public exit policy mismatch", "公网出口与策略不符")
                        : tls ? UiStrings.T("Secure exit check failed", "出口安全连接失败")
                        : UiStrings.T("Public exit probe failed", "公网出口探测失败");
                    subtitle.Text = !exitProbeFailed
                        ? UiStrings.T("The observed exit did not match the saved allowlist. Review the exit policy.", "当前出口不符合已保存的白名单，请检查出口策略。")
                        : tls ? UiStrings.T("Guard could not establish a secure TLS connection to the check site. The exit is still unverified.",
                            "与检测网站的加密连接失败，出口未核验。请稍后重试。")
                        : UiStrings.T("Guard could not verify the public IPv4 exit. Check the details and try again.",
                            "尚无法核实公网 IPv4 出口。请查看详情并重新检查。");
                    SetChip(NodeTone.Danger, UiStrings.T("Launch blocked", "已阻止启动"));
                    if (!exitProbeFailed) OfferExitPolicy();
                }
                else if (needsApproval)
                {
                    headline.Text = UiStrings.T("Firewall check needs approval", "核验防火墙需要授权");
                    subtitle.Text = UiStrings.T("Approve the Windows prompt to let Guard read the rules. Claude starts with normal permissions only after all checks pass.",
                        "请授权 Guard 读取规则。全部核验通过后，Claude 才会以普通权限启动。");
                    SetChip(NodeTone.Warn, UiStrings.T("Waiting for approval", "等待 Windows 授权"));
                }
                else if (fwRepairable && routeOk)
                {
                    headline.Text = r.NewProgramCoverageMissing
                        ? UiStrings.T("New app needs firewall rules", "新程序缺少防火墙规则")
                        : UiStrings.T("Firewall coverage needs repair", "防火墙规则需要修复");
                    subtitle.Text = openDesktopBtn.IsEnabled || openCliBtn.IsEnabled
                        ? UiStrings.T("When you request a launch, Guard will repair the saved VPN rules and check again. Claude starts only if all checks pass.",
                            "点击启动后，Guard 会先补齐此 VPN 的防火墙规则，再重新核验。全部通过后才会启动 Claude。")
                        : UiStrings.T("Review the firewall rules for the saved VPN and re-check before starting a session.",
                            "请检查已保存 VPN 的防火墙规则并重新核验，再启动会话。");
                    SetChip(NodeTone.Warn, UiStrings.T("Repair required", "需要修复"));
                }
                else if (coverageFailed)
                {
                    bool repaired = fwOk && r.ShutdownStatus == "Confirmed";
                    headline.Text = repaired ? UiStrings.T("Firewall rules repaired", "防火墙规则已修复")
                        : UiStrings.T("Firewall coverage incomplete", "防火墙规则覆盖不全");
                    subtitle.Text = repaired
                        ? UiStrings.T("The session ended. Check protection again before starting a new session.", "原会话已结束。请重新核验防护状态，再启动新会话。")
                        : UiStrings.T("Guard could not verify rules for every required app and adapter. Review the details, then re-check.",
                            "未能确认防火墙规则已覆盖所有必要的程序和网卡。请查看详情并重新检查。");
                    SetChip(repaired ? NodeTone.Warn : NodeTone.Danger, repaired
                        ? UiStrings.T("Re-check required", "等待重新核验") : UiStrings.T("Launch blocked", "已阻止启动"));
                }
                else if (fwNeedSetup && routeOk)
                {
                    headline.Text = adapterChanged ? UiStrings.T("The VPN adapter changed", "VPN 网卡已变更")
                        : UiStrings.T("Set up the firewall", "需要配置防火墙");
                    subtitle.Text = adapterChanged
                        ? UiStrings.T("The active VPN adapter differs from the one Guard saved. ", "当前网卡的标识与 Guard 保存的不同。")
                        : UiStrings.T("The VPN route is verified. Guard needs firewall rules for this adapter. ", "VPN 路由已核验。需要为该网卡配置防火墙规则。");
                    subtitle.Text += r.CanConfigure
                        ? (adapterChanged ? UiStrings.T("Confirm the adapter you intend to use before launching.", "请核对后确认 VPN 网卡。")
                            : UiStrings.T("Choose Configure firewall to continue.", "请点击「配置防火墙」继续。"))
                        : UiStrings.T("Configuration is unavailable. Re-check when Claude is closed.", "暂时无法配置。请在 Claude 退出后重新检查。");
                    SetChip(NodeTone.Warn, UiStrings.T("Launch blocked", "已阻止启动"));
                }
                else if (!routeOk)
                {
                    bool disconnected = r.Route == "Disconnected";
                    headline.Text = disconnected ? UiStrings.T("VPN / TUN disconnected", "VPN / TUN 已断开")
                        : routeUnchecked ? UiStrings.T("Protection check incomplete", "防护核验尚未完成")
                        : UiStrings.T("VPN / TUN route could not be verified", "未能核验 VPN / TUN 路由");
                    subtitle.Text = routeUnchecked
                        ? UiStrings.T("The route was not checked. Review the details before checking again.", "本次尚未检查路由。请查看核验详情，再重新检查。")
                        : UiStrings.T("Check the full-tunnel VPN route, then re-check.", "请检查 VPN 全隧道路由，再点击「重新检查」。");
                    SetChip(disconnected ? NodeTone.Danger : NodeTone.Warn, UiStrings.T("Launch blocked", "已阻止启动"));
                }
                else if (claudeRunning)
                {
                    headline.Text = UiStrings.T("Claude is running with monitoring unverified", "Claude 正在运行，尚未核实保护状态");
                    subtitle.Text = UiStrings.T("Guard could not confirm who is monitoring these processes. Re-check before starting another session.",
                        "暂时无法确认这些进程由哪个会话守护。请先重新检查，再启动新会话。");
                    SetChip(NodeTone.Warn, UiStrings.T("Monitoring unverified", "监控未核验"));
                }
                else
                {
                    headline.Text = !clientFound
                        ? UiStrings.T("No verified Claude app found", "未找到通过验证的 Claude 程序")
                        : UiStrings.T("Launch blocked — review checks below", "已拦截启动 — 请查看下方核验详情");
                    subtitle.Text = !clientFound
                        ? UiStrings.T(
                            "Install the official Claude Desktop app or standalone Claude Code CLI, then re-check.",
                            "请安装官方的 Claude Desktop 或独立版 Claude Code CLI，然后重新检查。")
                        : UiStrings.T("Review the check details before trying again.", "请查看本次核验详情，再重新检查。");
                    SetChip(NodeTone.Warn, UiStrings.T("Action needed", "需处理"));
                }
            }

            // Keep app identity and process count separate from live monitoring.
            bool runningUnverified = claudeRunning && !monitored && !verifiedObserver && !verifiedCliSession;
            NodeTone clientTone = runningUnverified ? NodeTone.Warn : NodeTone.Idle;
            string clientDetail = claudeRunning
                ? UiStrings.T("Running (" + (runningCount > 0 ? runningCount.ToString() : "1") + ")", "运行中 (" + (runningCount > 0 ? runningCount.ToString() : "1") + ")")
                : (desktopFound
                    ? (r.CliReady ? UiStrings.T("Desktop + CLI signed", "桌面端 + CLI 已签名") : UiStrings.T("Signed Desktop ready", "官方签名已核验"))
                    : (r.CliReady ? UiStrings.T("Signed native CLI", "原生 CLI 签名已核验") : UiStrings.T("No verified app", "未找到通过验证的程序")));
            if (processIdentityFailed)
            {
                clientTone = NodeTone.Danger;
                clientDetail = UiStrings.T("Process identity unverified", "进程身份未核实");
            }
            else if (sessionBusy && !clientFound)
                clientDetail = UiStrings.T("Unchecked", "未检查");

            valClientMain.Text = r.CliReady && !desktopFound ? "Claude Code"
                : (desktopFound && !r.CliReady ? "Claude Desktop" : "Claude");
            valClientMain.SetResourceReference(TextBlock.ForegroundProperty, clientTone + "Brush");
            valClientSub.Text = clientDetail;
            valClientSub.SetResourceReference(TextBlock.ForegroundProperty,
                clientTone == NodeTone.Danger || clientTone == NodeTone.Warn ? clientTone + "Brush" : "Ink2Brush");

            if (idle && selectedZoneConflicts && !shutdownUnconfirmed && !processIdentityFailed && !regionalBlocked)
                OfferAction(UiStrings.T("Open System", "打开系统与维护"),
                    delegate { if (NavigateToTabRequested != null) NavigateToTabRequested(3); });

            // Show only evidence from the rendered result, even if a policy changed since the check.
            if (routeOk)
            {
                valAdapterMain.Text = vpnLabel;
                valAdapterMain.Foreground = BrushFrom("#171A1A");
                valAdapterSub.Text = fwOk && r.BlockedAdapterCount > 0
                    ? UiStrings.T(r.BlockedAdapterCount + " adapters + IPv6 blocked", "已阻断 " + r.BlockedAdapterCount + " 个网卡及 IPv6")
                    : readings[3].Value;
            }
            else
            {
                valAdapterMain.Text = readings[3].Value;
                valAdapterMain.SetResourceReference(TextBlock.ForegroundProperty, readings[3].Tone + "Brush");
                valAdapterSub.Text = "";
            }

            if (exitOk)
            {
                valExitMain.Text = String.IsNullOrWhiteSpace(shownIp) ? UiStrings.T("Verified", "已通过") : shownIp;
                valExitMain.Foreground = BrushFrom("#102544");
                valExitSub.Text = String.IsNullOrWhiteSpace(r.ExitCountry) ? "" :
                    r.ExitCountry + (String.IsNullOrWhiteSpace(r.ExitColo) ? "" : " / " + r.ExitColo);
            }
            else if (exitFailed)
            {
                valExitMain.Text = UiStrings.TranslateStatus(r.ExitStatus);
                valExitMain.Foreground = BrushFrom("#C92C1A");
                valExitSub.Text = String.IsNullOrWhiteSpace(shownIp) ? "" : shownIp;
            }
            else if (r.ExitStatus == "Retrying")
            {
                valExitMain.Text = UiStrings.T("Retrying", "\u6b63\u5728\u91cd\u8bd5");
                valExitMain.Foreground = BrushFrom("#B45309");
                valExitSub.Text = UiStrings.T("Waiting for a new reply", "\u7b49\u5019\u65b0\u7684\u56de\u4fe1");
            }
            else if (exitMissing)
            {
                valExitMain.Text = UiStrings.T("Policy not found", "未找到策略");
                valExitMain.Foreground = BrushFrom("#B45309");
                valExitSub.Text = UiStrings.T("No saved policy was found for this Windows user", "当前 Windows 用户找不到已保存策略");
            }
            else if (exitDisabled)
            {
                valExitMain.Text = UiStrings.T("Disabled", "未启用");
                valExitMain.Foreground = BrushFrom("#404545");
                valExitSub.Text = exitRequired ? UiStrings.T("Required before a new guarded launch", "新守卫会话启动前必须核验")
                    : UiStrings.T("Public exit verification is off", "公网出口核验已关闭");
            }
            else
            {
                valExitMain.Text = UiStrings.TranslateStatus(r.ExitStatus);
                valExitMain.Foreground = BrushFrom("#5E6363");
                valExitSub.Text = "";
            }

            valEventMain.Text = String.IsNullOrEmpty(currentSessionZone)
                ? UiStrings.T("Keep current", "保持当前")
                : currentSessionZone == "Auto" ? UiStrings.T("Match exit", "匹配出口") : currentSessionZone;
            valEventSub.Text = r.WindowsTimeZone ?? "";

            valHygieneMain.Text = r.DesktopAutoStart ? UiStrings.T("Auto-start on", "自动启动已开启")
                : !r.DesktopAutoStartChecked
                    ? UiStrings.T("Not checked", "未检查") : UiStrings.T("No auto-start found", "未检测到自动启动");
            valHygieneMain.SetResourceReference(TextBlock.ForegroundProperty, r.DesktopAutoStart ? "WarnBrush" : "InkBrush");
            valHygieneSub.Text = UiStrings.T("Windows sign-in", "登录 Windows 时");

            SyncSubVisibility(valAdapterSub);
            SyncSubVisibility(valExitSub);
            SyncSubVisibility(valEventSub);
            SyncSubVisibility(valHygieneSub);
        }

        private static void SyncSubVisibility(TextBlock tb)
        {
            tb.Visibility = String.IsNullOrEmpty(tb.Text) ? Visibility.Collapsed : Visibility.Visible;
        }

        private void RenderTelemetryFallback()
        {
            string dash = "—";
            valClientMain.Text = dash;
            valClientMain.SetResourceReference(TextBlock.ForegroundProperty, "IdleBrush");
            valClientSub.Text = "";
            valAdapterMain.Text = dash; valAdapterMain.Foreground = BrushFrom("#5E6363"); valAdapterSub.Text = "";
            valExitMain.Text = dash; valExitMain.Foreground = BrushFrom("#5E6363"); valExitSub.Text = "";
            valEventMain.Text = dash;
            valEventMain.Foreground = BrushFrom("#171A1A");
            valEventSub.Text = "";
            valHygieneMain.Text = dash; valHygieneMain.Foreground = BrushFrom("#5E6363"); valHygieneSub.Text = "";
            SyncSubVisibility(valAdapterSub);
            SyncSubVisibility(valExitSub);
            SyncSubVisibility(valEventSub);
            SyncSubVisibility(valHygieneSub);
        }

        private void OfferAction(string label, Action handler)
        {
            alertButton.Content = label;
            alertButtonHandler = handler;
            alertButton.Visibility = Visibility.Visible;
        }

        private void OfferExitPolicy()
        {
            OfferAction(UiStrings.T("Open exit policy", "查看出口策略"),
                delegate { if (NavigateToTabRequested != null) NavigateToTabRequested(1); });
        }

        private void SetChip(NodeTone tone, string text)
        {
            if (tone == NodeTone.Ok && currentResult != null && currentResult.DesktopAutoStart)
            {
                tone = NodeTone.Warn;
                text += UiStrings.T(" · Desktop starts at sign-in", " · 桌面端自启已开启");
                if (currentActiveMode == null)
                    OfferAction(UiStrings.T("Review Desktop startup", "查看桌面端自启"),
                        delegate { if (NavigateToTabRequested != null) NavigateToTabRequested(2); });
            }
            // Keep the actual check verdict for recovery decisions. A later
            // automatic success must not replace an unacknowledged cutoff.
            StatusTone = tone;
            if (pendingTrip != 0)
            {
                openDesktopBtn.IsEnabled = openCliBtn.IsEnabled = false;
                if (tone == NodeTone.Ok || tone == NodeTone.Idle || OverviewSignals.IsMonitoring(currentResult, currentActiveMode) ||
                    (currentResult != null && currentResult.Ready && currentResult.DesktopAutoStart))
                {
                    headline.Text = UiStrings.T("Protection triggered", "\u5df2\u89e6\u53d1\u7194\u65ad\u4fdd\u62a4");
                    subtitle.Text = UiStrings.T("View the trip log for the cause and shutdown result. Run a fresh check to clear the alert.",
                        "\u67e5\u770b\u7194\u65ad\u8bb0\u5f55\uff0c\u4e86\u89e3\u539f\u56e0\u548c\u8fdb\u7a0b\u9000\u51fa\u60c5\u51b5\u3002\u624b\u52a8\u91cd\u65b0\u68c0\u67e5\u901a\u8fc7\u540e\uff0c\u8b66\u793a\u5c06\u89e3\u9664\u3002");
                }
                tone = NodeTone.Danger;
                text = UiStrings.T("Protection trip", "\u5df2\u7194\u65ad");
            }
            statusChipText.Text = text;
            headline.Text = SafeSummary(headline.Text);
            subtitle.Text = SafeSummary(subtitle.Text);
            AutomationProperties.SetName(statusChipText, text);
            string key = tone.ToString();
            statusChipText.SetResourceReference(TextBlock.ForegroundProperty, key + "Brush");
            statusChipLed.SetResourceReference(Shape.FillProperty, key + "DotBrush");
            badge.Text = pendingTrip != 0 ? "!" : tone == NodeTone.Ok ? "✓" : tone == NodeTone.Warn ? "!" :
                tone == NodeTone.Idle && currentActiveMode != null ? "↻" : "−";
        }

        private static string DisplayLanguageName(string language)
        {
            return WindowsStartupRegion.IsMainlandSimplifiedChinese(language)
                ? UiStrings.T("Simplified Chinese (Windows resource)", "简体中文（Windows 系统资源）")
                : ValueOrDash(language);
        }

        private void RenderDetails(GuardResult result)
        {
            regionalSummary.Text = "";
            var lines = new System.Collections.Generic.List<string>();
            if (result != null)
            {
                bool allowed = result.RegionalStatus == "Allowed";
                bool singapore = allowed && (WindowsStartupRegion.IsMainlandSimplifiedChinese(result.WindowsDisplayLanguage) ||
                    WindowsStartupRegion.IsSingaporeSimplifiedChinese(result.WindowsDisplayLanguage));
                if (allowed)
                    regionalSummary.Text = singapore
                        ? UiStrings.T("Singapore Chinese is compatible with the active Windows resources.",
                            "新加坡简体中文与当前 Windows 界面资源兼容。")
                        : UiStrings.T("Windows language and region accepted.", "Windows 语言和地区已通过核验。");
                else if (result.RegionalStatus == "Blocked" || result.RegionalStatus == "Unverified")
                    regionalSummary.Text = UiStrings.T("Windows language and region", "Windows 语言和地区") + " · " +
                        (result.RegionalStatus == "Blocked" ? UiStrings.T("Blocked", "未通过") : UiStrings.T("Unverified", "未核验"));
                if (regionalSummary.Text.Length != 0)
                    regionalSummary.Text += "  " + UiStrings.T("Display ", "显示语言 ") + DisplayLanguageName(result.WindowsDisplayLanguage) +
                        UiStrings.T("   UI resource ", "   界面资源 ") + DisplayLanguageName(result.WindowsUiResourceLanguage) +
                        UiStrings.T("   Region ", "   地区 ") + ValueOrDash(result.WindowsHomeLocation);

                if (!String.IsNullOrWhiteSpace(result.Message)) lines.Add(result.Message);
                if (GuardDiagnostics.StartupLabel(result.StartupStage, false).Length > 0)
                    lines.Add(UiStrings.T("Startup step    ", "启动环节    ") + GuardDiagnostics.StartupLabel(result.StartupStage, UiStrings.IsChinese));
                if (!String.IsNullOrWhiteSpace(result.GuardReason)) lines.Add(UiStrings.T("Check · ", "核验项目 · ") + result.GuardReason);
                if (!String.IsNullOrWhiteSpace(result.ProxyIssue) && result.ProxyIssue != "None")
                    lines.Add(UiStrings.T("System proxy · ", "系统代理 · ") + result.ProxyIssue);
                if (!String.IsNullOrWhiteSpace(result.ExitFailureStage))
                    lines.Add(UiStrings.T("Exit check · ", "出口探测 · ") + result.ExitFailureStage + "  " + result.ExitAttemptHistory);
                if (!String.IsNullOrWhiteSpace(result.ShutdownStatus))
                    lines.Add(UiStrings.T("Shutdown · ", "退出状态 · ") + result.ShutdownStatus);
                if (!String.IsNullOrWhiteSpace(result.RegionalMessage) && result.RegionalMessage != result.Message)
                    lines.Add(result.RegionalMessage);
            }

            string message = String.Join(Environment.NewLine, lines.ToArray());
            diagnosticText.Text = message;
            privacySummary.Text = privacyReading != null && privacyReading.Code == "Review"
                ? UiStrings.T("Review FlClash DNS settings in Diagnostics.", "请在诊断资料里查看 FlClash 的 DNS 设置。") : "";
            SyncSubVisibility(privacySummary);
            if (privacyReading != null)
            {
                if (diagnosticText.Text.Length > 0)
                    diagnosticText.Text += Environment.NewLine + Environment.NewLine;
                diagnosticText.Text += UiStrings.T(privacyReading.SummaryEn, privacyReading.SummaryZh)
                    + " · " + LocalTime(privacyReadUtc.Value)
                    + Environment.NewLine + UiStrings.T(privacyReading.DetailEn, privacyReading.DetailZh);
            }
            diagnosticText.Text = SafeSummary(diagnosticText.Text);
            regionalSummary.Text = SafeSummary(regionalSummary.Text);
            UpdateDetailsVisibility();
        }

        private static string SafeSummary(string text)
        {
            if (String.IsNullOrWhiteSpace(text)) return "";
            // The explicit address switch applies to the exit field only.
            // A provider error may contain a path, credentials or a URL.
            string[] lines = UiStrings.MaskAddresses(text).Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].TrimEnd('\r');
                if (System.Text.RegularExpressions.Regex.IsMatch(line,
                    @"(?i)(?:[a-z]:[\\/]|\\\\|://|@|\b(?:password|bearer|authorization|token|secret|api[_ -]?key)\b|[0-9a-f]{24}|::|(?:[0-9a-f]{1,4}:){3})"))
                    line = UiStrings.T("Private details hidden", "已隐藏私人资料");
                lines[i] = line;
            }
            return String.Join(Environment.NewLine, lines);
        }

        private void RenderExitProbeSummary()
        {
            GuardResult result = CurrentDetailsResult();
            bool direct = currentActiveMode == "Launch" && freshMonitor && OverviewSignals.IsMonitoring(result, currentActiveMode)
                && !result.AdoptedSession && result.ExitStatus == "Verified";
            exitProbeSummary.Text = "";
            exitProbeSummary.ToolTip = null;
            exitProbeSummary.SetResourceReference(TextBlock.ForegroundProperty, "Ink2Brush");
            DateTimeOffset checkedUtc;
            if (result != null && DateTimeOffset.TryParse(result.ExitCheckedUtc, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out checkedUtc))
            {
                TimeSpan age = DateTimeOffset.Now - checkedUtc;
                if (age >= TimeSpan.FromSeconds(-1))
                {
                    exitProbeSummary.Text = UiStrings.T("Exit probe ", "出口探测 ") + LocalTime(checkedUtc.UtcDateTime);
                    if (result.ExitProbeAttempts > 0)
                    {
                        string attempts = result.ExitProbeAttempts.ToString(CultureInfo.CurrentCulture);
                        exitProbeSummary.Text += UiStrings.T(" · " + attempts + (result.ExitProbeAttempts == 1 ? " attempt" : " attempts"),
                            " · 尝试 " + attempts + " 次");
                    }
                    if (direct)
                    {
                        double seconds = Math.Max(0, Math.Floor(age.TotalSeconds));
                        exitProbeSummary.Text += UiStrings.T(" · " + seconds.ToString(CultureInfo.CurrentCulture) + " s ago",
                            " · " + seconds.ToString(CultureInfo.CurrentCulture) + " 秒前");
                        if (seconds >= 13)
                            exitProbeSummary.SetResourceReference(TextBlock.ForegroundProperty, "WarnBrush");
                    }
                }
            }
            if (direct && exitProbeSummary.Text.Length == 0)
                exitProbeSummary.Text = UiStrings.T("Exit probe time unavailable", "出口探测时间不可用");
            if (direct)
                exitProbeSummary.ToolTip = UiStrings.T(
                    "Guard normally checks the exit every four seconds. A confirmed change stops the session. Exit and local checks expire after " +
                        (SessionProtection.EvidenceMilliseconds / 1000) + " seconds. Firewall evidence has a separate limit of " +
                        (SessionProtection.FirewallEvidenceMilliseconds / 1000) + " seconds.",
                        "Guard 通常每四秒检查一次出口。确认出口发生变化后便会停止会话。出口和本机检查结果的有效期为 " +
                        (SessionProtection.EvidenceMilliseconds / 1000) + " 秒，防火墙检查结果的最长有效期为 " +
                        (SessionProtection.FirewallEvidenceMilliseconds / 1000) + " 秒。");

            SyncSubVisibility(exitProbeSummary);
            if (IsLoaded && IsVisible)
            {
                RenderClock();
                if (!exitProbeClock.IsEnabled)
                    exitProbeClock.Start();
            }
            else
                exitProbeClock.Stop();
        }

        private static string ValueOrDash(string text)
        {
            return String.IsNullOrWhiteSpace(text) ? "—" : text;
        }

        private static SolidColorBrush BrushFrom(string hex)
        {
            return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
        }
    }
}
