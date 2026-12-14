using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;
using System.Windows.Shapes;

namespace ClaudeGuardNative
{
    // Pure presentation. Never run a network check, read preferences, or grant launch
    // permission from a tile. The window owns observer/CLI/approval decisions.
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
                (Is(result.ExitStatus, "Verified") || Is(result.ExitStatus, "Disabled")) &&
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


    internal sealed class ReadingCell : Border
    {
        private readonly TextBlock label = new TextBlock();
        private readonly TextBlock value = new TextBlock();

        private readonly TextBlock symbol = new TextBlock();

        internal ReadingCell(int index)
        {
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(43, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(57, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
            row.Children.Add(PageLayout.Number(index));
            BorderThickness = new Thickness(0, 1, 0, 0);
            SetResourceReference(BorderBrushProperty, "BorderBrush");
            MinHeight = 41;
            Padding = new Thickness(0, 6, 0, 6);
            label.FontSize = value.FontSize = 13.5;
            value.FontWeight = FontWeights.SemiBold;
            value.TextWrapping = label.TextWrapping = TextWrapping.Wrap;
            value.TextAlignment = symbol.TextAlignment = TextAlignment.Right;
            symbol.FontFamily = new FontFamily("Segoe UI Symbol, Segoe UI");
            symbol.FontSize = 16;
            value.VerticalAlignment = label.VerticalAlignment = symbol.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(label, 1);
            Grid.SetColumn(value, 2);
            Grid.SetColumn(symbol, 3);
            row.Children.Add(label);
            row.Children.Add(value);
            row.Children.Add(symbol);
            Child = row;
        }

        internal void Present(GuardReading reading)
        {
            label.Text = reading.Label;
            value.Text = reading.Value;
            AutomationProperties.SetName(value, reading.Label + ": " + reading.Value);
            string tone = reading.Tone.ToString();
            symbol.Text = reading.Tone == NodeTone.Danger ? "×" :
                reading.Tone == NodeTone.Warn ? "!" : reading.Tone == NodeTone.Ok ? "✓" : "–";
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
        private readonly Button detailsButton = new Button();
        private bool detailsOpen;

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

        private readonly StackPanel body;
        private readonly WrapPanel preferences = new WrapPanel();
        private readonly WrapPanel leadActions = new WrapPanel();
        private readonly TextBlock badge = new TextBlock();
        private readonly TextBlock ledgerTitle = new TextBlock();
        private readonly Grid spread = new Grid();

        internal void AttachRefreshStatus(TextBlock label, TextBlock value)
        {
            label.SetResourceReference(TextBlock.ForegroundProperty, "Ink3Brush");
            label.Margin = new Thickness(24, 3, 5, 3);
            value.Margin = new Thickness(0, 3, 0, 3);
            label.FontSize = value.FontSize = 12;
            value.FontWeight = FontWeights.SemiBold;
            value.TextWrapping = TextWrapping.Wrap;
            var refresh = new StackPanel { Orientation = Orientation.Horizontal };
            refresh.Children.Add(label);
            refresh.Children.Add(value);
            preferences.Children.Add(refresh);
            preferences.Children.Add(new TextBlock
            {
                Text = "v" + GuardEngine.VersionText, FontFamily = new FontFamily("Consolas"),
                Margin = new Thickness(20, 4, 0, 3), FontSize = 12, Foreground = BrushFrom("#5E6363")
            });
        }

        internal OverviewPage()
        {
            Margin = new Thickness(32, 24, 30, 18);
            body = PageLayout.CreateBody(this);

            BuildHeader();
            BuildReadings();
            BuildTelemetryCard();
            BuildDetails();
            BuildSwitchRow();
            BuildActionDock();

            ApplyLocalization();
        }

        private void BuildHeader()
        {
            spread.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(50, GridUnitType.Star) });
            spread.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(50, GridUnitType.Star) });
            spread.Margin = new Thickness(0, 0, 0, 19);
            var lead = new StackPanel { Margin = new Thickness(0, 4, 32, 0) };
            var status = new DockPanel { Margin = new Thickness(0, 0, 0, 13) };
            var glyph = new Grid { Width = 42, Height = 42, Margin = new Thickness(0, 0, 13, 0) };
            glyph.Children.Add(statusChipLed);
            badge.FontSize = 25;
            badge.FontFamily = new FontFamily("Segoe UI Symbol, Segoe UI");
            badge.FontWeight = FontWeights.Bold;
            badge.Foreground = Brushes.White;
            badge.HorizontalAlignment = HorizontalAlignment.Center;
            badge.VerticalAlignment = VerticalAlignment.Center;
            glyph.Children.Add(badge);
            status.Children.Add(glyph);
            statusChipText.TextWrapping = TextWrapping.Wrap;
            statusChipText.FontWeight = FontWeights.SemiBold;
            statusChipText.FontSize = 16;
            statusChipText.VerticalAlignment = VerticalAlignment.Center;
            status.Children.Add(statusChipText);
            lead.Children.Add(status);

            headline.SetResourceReference(StyleProperty, "OverviewHeadlineStyle");
            lead.Children.Add(headline);
            subtitle.FontSize = 14;
            subtitle.LineHeight = 21;
            subtitle.SetResourceReference(TextBlock.ForegroundProperty, "Ink2Brush");
            subtitle.Margin = new Thickness(0, 9, 0, 0);
            subtitle.TextWrapping = TextWrapping.Wrap;
            lead.Children.Add(subtitle);

            leadActions.Margin = new Thickness(0, 18, 0, 0);
            alertButton.Margin = new Thickness(0, 0, 8, 4);
            alertButton.SetResourceReference(StyleProperty, "PrimaryButtonStyle");
            leadActions.Children.Add(alertButton);
            lead.Children.Add(leadActions);
            spread.Children.Add(lead);
            body.Children.Add(spread);
        }

        private void BuildReadings()
        {
            var stack = new StackPanel();
            var titleRow = new Grid { Margin = new Thickness(0, 3, 0, 12) };
            titleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            titleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ledgerTitle.FontSize = 15;
            ledgerTitle.FontWeight = FontWeights.Bold;
            titleRow.Children.Add(ledgerTitle);
            lastCheckedText.FontSize = 12;
            lastCheckedText.TextWrapping = TextWrapping.Wrap;
            lastCheckedText.TextAlignment = TextAlignment.Right;
            lastCheckedText.VerticalAlignment = VerticalAlignment.Center;
            lastCheckedText.Margin = new Thickness(10, 0, 0, 0);
            lastCheckedText.Foreground = BrushFrom("#5E6363");
            Grid.SetColumn(lastCheckedText, 1);
            titleRow.Children.Add(lastCheckedText);
            stack.Children.Add(titleRow);
            for (int i = 0; i < cells.Length; i++)
            {
                cells[i] = new ReadingCell(i + 1);
                stack.Children.Add(cells[i]);
            }
            Grid.SetColumn(stack, 1);
            spread.Children.Add(stack);
            alertButton.Click += delegate
            {
                if (alertButtonHandler != null)
                    alertButtonHandler();
            };
        }

        private void BuildTelemetryCard()
        {
            var row = new Grid { Margin = new Thickness(0, 17, 0, 18) };
            AddMetric(row, keyClient, valClientMain, valClientSub, false);
            AddMetric(row, keyAdapter, valAdapterMain, valAdapterSub, false);
            AddMetric(row, keyExit, valExitMain, valExitSub, true);
            AddMetric(row, keyEvent, valEventMain, valEventSub, false);
            AddMetric(row, keyHygiene, valHygieneMain, valHygieneSub, false);
            body.Children.Add(new Border
            {
                BorderThickness = new Thickness(0, 1, 0, 1),
                BorderBrush = BrushFrom("#D8DCDB"), Child = row
            });
        }

        private static void AddMetric(Grid row, TextBlock keyBlock, TextBlock mainVal, TextBlock subVal, bool mono)
        {
            int column = row.ColumnDefinitions.Count;
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var item = new StackPanel();
            keyBlock.FontSize = 12;
            keyBlock.Foreground = BrushFrom("#5E6363");
            keyBlock.TextWrapping = mainVal.TextWrapping = subVal.TextWrapping = TextWrapping.Wrap;
            mainVal.FontSize = 14;
            mainVal.FontWeight = FontWeights.SemiBold;
            mainVal.Margin = new Thickness(0, 5, 0, 2);
            if (mono) mainVal.FontFamily = new FontFamily("Consolas, Segoe UI");
            subVal.FontSize = 12;
            subVal.Foreground = BrushFrom("#5E6363");
            item.Children.Add(keyBlock);
            item.Children.Add(mainVal);
            item.Children.Add(subVal);
            var box = new Border
            {
                Padding = new Thickness(column == 0 ? 0 : 15, 0, 12, 0),
                BorderThickness = new Thickness(column == 0 ? 0 : 1, 0, 0, 0),
                BorderBrush = BrushFrom("#D8DCDB"), Child = item
            };
            Grid.SetColumn(box, column);
            row.Children.Add(box);
        }

        private void BuildDetails()
        {
            var row = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            regionalSummary.FontSize = 13;
            regionalSummary.SetResourceReference(TextBlock.ForegroundProperty, "Ink2Brush");
            regionalSummary.VerticalAlignment = VerticalAlignment.Center;
            regionalSummary.TextWrapping = TextWrapping.Wrap;
            regionalSummary.Margin = new Thickness(0, 4, 14, 4);
            row.Children.Add(regionalSummary);
            detailsButton.SetResourceReference(StyleProperty, "GhostButtonStyle");
            detailsButton.Click += delegate
            {
                detailsOpen = !detailsOpen;
                UpdateDetailsVisibility();
                if (detailsOpen)
                    diagnosticText.BringIntoView();
            };
            Grid.SetColumn(detailsButton, 1);
            row.Children.Add(detailsButton);
            body.Children.Add(row);
            diagnosticText.SetResourceReference(StyleProperty, "DiagnosticTextStyle");
            body.Children.Add(diagnosticText);
        }

        private void UpdateDetailsVisibility()
        {
            bool available = !String.IsNullOrWhiteSpace(diagnosticText.Text);
            detailsButton.Visibility = available ? Visibility.Visible : Visibility.Collapsed;
            detailsButton.Content = detailsOpen ? UiStrings.T("Hide details", "收起详情") : UiStrings.T("Check details", "查看核验详情");
            diagnosticText.Visibility = detailsOpen && available ? Visibility.Visible : Visibility.Collapsed;
        }

        private void BuildSwitchRow()
        {
            var row = preferences;
            row.Margin = new Thickness(0, 12, 0, 5);
            autoMinimizeToggle.SetResourceReference(StyleProperty, "HardwareToggleStyle");
            autoMinimizeToggle.IsChecked = UiStrings.AutoMinimizeToTray;
            autoMinimizeToggle.Margin = new Thickness(0, 0, 20, 0);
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
        }

        private void BuildActionDock()
        {
            var dock = new Border
            {
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(0, 10, 0, 0)
            };

            var dockGrid = new Grid();
            dockGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dockGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var grid = new WrapPanel { Orientation = Orientation.Horizontal };
            var launches = new StackPanel { Orientation = Orientation.Horizontal };
            Grid.SetColumn(launches, 1);
            dockGrid.Children.Add(grid);
            dockGrid.Children.Add(launches);
            checkBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            checkBtn.Click += delegate { if (CheckRequested != null) CheckRequested(); };

            stopClaudeBtn.SetResourceReference(StyleProperty, "DangerOutlineButtonStyle");
            stopClaudeBtn.Click += delegate { if (StopClaudeRequested != null) StopClaudeRequested(); };

            checkBtn.Margin = new Thickness(0, 0, 0, 4);
            leadActions.Children.Add(checkBtn);
            grid.Children.Add(stopClaudeBtn);

            configureBtn.SetResourceReference(StyleProperty, "GhostButtonStyle");
            configureBtn.Click += delegate { if (ConfigureFirewallRequested != null) ConfigureFirewallRequested(); };

            openCliBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            openCliBtn.Click += delegate { if (LaunchCliRequested != null) LaunchCliRequested(); };

            openDesktopBtn.SetResourceReference(StyleProperty, "PrimaryButtonStyle");
            openDesktopBtn.Click += delegate { if (LaunchDesktopRequested != null) LaunchDesktopRequested(); };

            grid.Children.Add(configureBtn);
            launches.Children.Add(openCliBtn);
            launches.Children.Add(openDesktopBtn);
            openCliBtn.Margin = new Thickness(0, 3, 9, 3);
            openDesktopBtn.Margin = new Thickness(0, 3, 0, 3);
            foreach (Button button in grid.Children)
                button.Margin = new Thickness(0, 3, 8, 3);

            cliHint.FontSize = 12;
            cliHint.Foreground = BrushFrom("#404545");
            cliHint.Margin = new Thickness(0, 6, 0, 0);
            cliHint.TextWrapping = TextWrapping.Wrap;
            var dockContents = new StackPanel();
            dockContents.Children.Add(dockGrid);
            dockContents.Children.Add(cliHint);
            dock.Child = dockContents;
            Grid.SetRow(dock, 1);
            Children.Add(dock);
        }

        internal void ApplyLocalization()
        {
            ledgerTitle.Text = UiStrings.T("Checks", "核验结果");
            keyClient.Text = UiStrings.T("Claude client", "Claude 客户端");
            keyAdapter.Text = UiStrings.T("VPN adapter", "VPN 网卡");
            keyExit.Text = UiStrings.T("Public IPv4 exit", "公网 IPv4 出口");
            keyEvent.Text = UiStrings.T("Session time zone", "会话时区");
            keyHygiene.Text = UiStrings.T("Desktop at sign-in", "桌面端登录自启");

            autoMinimizeToggle.Content = UiStrings.T("Minimize while guarding", "守护时最小化到托盘");
            showFullIpToggle.Content = UiStrings.T("Show full IPv4", "显示完整 IPv4");

            checkBtn.Content = UiStrings.T("Re-check", "重新检查");

            RenderState();
        }

        internal void UpdateState(GuardResult result, string activeMode, string sessionZone, bool siblingConsolePresent,
            DateTime? checkedUtc, DateTime? readyCheckUtc, bool focusPending)
        {
            currentResult = result;
            currentActiveMode = activeMode;
            currentSessionZone = sessionZone;
            hasSiblingConsole = siblingConsolePresent;
            lastCheckedUtc = checkedUtc;
            lastReadyCheckUtc = readyCheckUtc;
            desktopFocusPending = focusPending;
            RenderState();
        }

        private void RenderState()
        {
            bool idle = currentActiveMode == null;
            GuardResult r = currentResult;
            bool monitored = OverviewSignals.IsMonitoring(r, currentActiveMode);
            bool verifiedObserver = GuardMainWindow.HasHealthyDesktopObserverResult(r);
            bool verifiedCliSession = OverviewSignals.IsVerifiedStudio(r);
            alertButtonHandler = null;
            alertButton.Visibility = Visibility.Collapsed;
            alertButton.Content = null;
            bool checking = !idle && !monitored;
            RenderDetails(checking ? null : r);

            if (!idle)
            {
                lastCheckedText.Text = monitored
                    ? UiStrings.T("Active monitoring", "实时监控中")
                    : UiStrings.T("Checking...", "正在校验...");
            }
            else if (lastCheckedUtc.HasValue)
            {
                lastCheckedText.Text = UiStrings.T("Last check: ", "上次校验：") +
                    lastCheckedUtc.Value.ToLocalTime().ToString("HH:mm:ss");
                if (lastReadyCheckUtc.HasValue && lastReadyCheckUtc != lastCheckedUtc)
                    lastCheckedText.Text += UiStrings.T("  ·  Last ready: ", "  ·  上次就绪：") +
                        lastReadyCheckUtc.Value.ToLocalTime().ToString("HH:mm:ss");
            }
            else
            {
                lastCheckedText.Text = UiStrings.T("Not checked yet", "尚未校验");
            }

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
            for (int i = 0; i < cells.Length; i++) cells[i].Present(readings[i]);

            // Loading / Guarding state
            if (!idle)
            {
                if (monitored)
                {
                    headline.Text = r.AdoptedSession
                        ? UiStrings.T("Guarding the existing Claude session", "正在守护已有的 Claude 会话")
                        : UiStrings.T("Guarding Claude Desktop", "正在守护 Claude Desktop");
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
                subtitle.Text = UiStrings.T("Click Re-check to inspect VPN route, firewall lock, and exit policy.", "点击「重新检查」验证 VPN 路由、防火墙锁定与出口策略");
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

            string vpnLabel = String.IsNullOrWhiteSpace(r.VpnName) ? "VPN / TUN" : r.VpnName;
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
                else if (!r.Ok && (r.GuardReason == "unavailable" || sessionBusy))
                {
                    headline.Text = sessionBusy
                        ? UiStrings.T("Guard could not start another session", "暂时无法启动新会话")
                        : UiStrings.T("Windows could not start the guarded application", "Windows 未能启动受保护的应用");
                    subtitle.Text = sessionBusy ? GuardMainWindow.DescribeGuardFailure(r) :
                        UiStrings.T("Check the Windows error in the details, then try again.", "请查看详情中的 Windows 错误，再重新检查。");
                    SetChip(NodeTone.Danger, UiStrings.T("Not launched", "未能启动"));
                }
                else if (verifiedObserver)
                {
                    headline.Text = UiStrings.T("Claude Desktop is guarded by another Guard instance", "后台正在守护 Claude Desktop");
                    subtitle.Text = regionalBlocked
                        ? UiStrings.T("You can show the existing Desktop window. The Windows language or region check blocks new sessions.",
                            "可以显示现有桌面窗口。Windows 语言或地区检查未通过，不能启动新会话。")
                        : UiStrings.T("Show the existing Desktop window to continue. This will not start another Desktop process.",
                            "点击「显示 Claude Desktop」即可返回现有窗口，不会重复启动进程。");
                    SetChip(regionalBlocked ? NodeTone.Warn : NodeTone.Ok, UiStrings.T("Guarding", "正在守护"));
                }
                else if (verifiedCliSession)
                {
                    headline.Text = UiStrings.T("Claude Code is guarded", "正在守护 Claude Code");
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
                        "For verified Claude apps, IPv4 uses " + vpnLabel + " and IPv6 is blocked. Monitoring begins when you launch.",
                        "已核验的 Claude 程序将通过 " + vpnLabel + " 连接公网 IPv4，IPv6 已封锁。启动后才开始守护。");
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
                valExitMain.Foreground = BrushFrom("#171A1A");
                valExitSub.Text = String.IsNullOrWhiteSpace(r.ExitCountry) ? "" :
                    r.ExitCountry + (String.IsNullOrWhiteSpace(r.ExitColo) ? "" : " / " + r.ExitColo);
            }
            else if (exitFailed)
            {
                valExitMain.Text = UiStrings.TranslateStatus(r.ExitStatus);
                valExitMain.Foreground = BrushFrom("#C92C1A");
                valExitSub.Text = String.IsNullOrWhiteSpace(shownIp) ? "" : shownIp;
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

            valHygieneMain.Text = r.DesktopAutoStart ? UiStrings.T("Enabled", "已启用")
                : !r.DesktopAutoStartChecked
                    ? UiStrings.T("Not checked", "未检查") : UiStrings.T("Not detected", "未检测到");
            valHygieneMain.SetResourceReference(TextBlock.ForegroundProperty, r.DesktopAutoStart ? "WarnBrush" : "InkBrush");
            valHygieneSub.Text = "Claude Desktop";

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
            statusChipText.Text = text;
            AutomationProperties.SetName(statusChipText, text);
            string key = tone.ToString();
            StatusTone = tone;
            statusChipText.SetResourceReference(TextBlock.ForegroundProperty, key + "Brush");
            statusChipLed.SetResourceReference(Shape.FillProperty, key + "DotBrush");
            badge.Text = tone == NodeTone.Ok ? "✓" : tone == NodeTone.Warn ? "!" :
                tone == NodeTone.Idle && currentActiveMode != null ? "↻" : "−";
        }

        private void RenderDetails(GuardResult result)
        {
            regionalSummary.Text = "";
            diagnosticText.Text = "";
            if (result != null)
            {
                bool allowed = result.RegionalStatus == "Allowed";
                bool singapore = allowed && (String.Equals(result.WindowsDisplayLanguage, "zh-CN", StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(result.WindowsDisplayLanguage, "zh-Hans-CN", StringComparison.OrdinalIgnoreCase));
                if (allowed)
                    regionalSummary.Text = singapore
                        ? UiStrings.T("Singapore Chinese is compatible with the active Windows resources.",
                            "新加坡简体中文与当前 Windows 界面资源兼容。")
                        : UiStrings.T("Windows language and region accepted.", "Windows 语言和地区已通过核验。");
                else if (result.RegionalStatus == "Blocked" || result.RegionalStatus == "Unverified")
                    regionalSummary.Text = UiStrings.T("Windows language and region", "Windows 语言和地区") + " · " +
                        (result.RegionalStatus == "Blocked" ? UiStrings.T("Blocked", "未通过") : UiStrings.T("Unverified", "未核验"));
                if (regionalSummary.Text.Length != 0)
                    regionalSummary.Text += "  " + UiStrings.T("Display ", "显示语言 ") + ValueOrDash(result.WindowsDisplayLanguage) +
                        UiStrings.T("   UI resource ", "   界面资源 ") + ValueOrDash(result.WindowsUiResourceLanguage) +
                        UiStrings.T("   Region ", "   地区 ") + ValueOrDash(result.WindowsHomeLocation);

                var lines = new System.Collections.Generic.List<string>();
                if (!String.IsNullOrWhiteSpace(result.Message)) lines.Add(result.Message);
                if (!String.IsNullOrWhiteSpace(result.GuardReason)) lines.Add(UiStrings.T("Check · ", "核验项目 · ") + result.GuardReason);
                if (!String.IsNullOrWhiteSpace(result.ProxyIssue) && result.ProxyIssue != "None")
                    lines.Add(UiStrings.T("System proxy · ", "系统代理 · ") + result.ProxyIssue);
                if (!String.IsNullOrWhiteSpace(result.ExitFailureStage))
                    lines.Add(UiStrings.T("Exit check · ", "出口探测 · ") + result.ExitFailureStage + "  " + result.ExitAttemptHistory);
                if (!String.IsNullOrWhiteSpace(result.ShutdownStatus))
                    lines.Add(UiStrings.T("Shutdown · ", "退出状态 · ") + result.ShutdownStatus);
                if (!String.IsNullOrWhiteSpace(result.RegionalMessage) && result.RegionalMessage != result.Message)
                    lines.Add(result.RegionalMessage);
                string message = String.Join(Environment.NewLine, lines.ToArray());
                diagnosticText.Text = ShowFullIp ? message : UiStrings.MaskAddresses(message);
            }
            UpdateDetailsVisibility();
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
