using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace ClaudeGuardNative
{
    internal sealed class OverviewPage : Grid
    {
        private enum NodeTone { Ok, Warn, Danger, Idle }
        private enum RailKind { Ok, Warn, Broken, Muted }

        private sealed class SchematicColumn
        {
            internal Border Halo;
            internal Ellipse Led;
            internal Grid RailHost;
            internal TextBlock Title;
            internal TextBlock Sub;
        }

        private readonly TextBlock headline = new TextBlock();
        private readonly TextBlock subtitle = new TextBlock();
        private readonly Border statusChip = new Border();
        private readonly Ellipse statusChipLed = new Ellipse();
        private readonly TextBlock statusChipText = new TextBlock();

        private readonly SchematicColumn[] nodes = new SchematicColumn[4];

        private readonly Border alertStrip = new Border();
        private readonly TextBlock alertText = new TextBlock();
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

        internal OverviewPage()
        {
            Margin = new Thickness(24, 20, 24, 18);
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Header
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: Conduit Card
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Telemetry Table
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 3: Switches
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 4: Air
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 5: Action Dock

            BuildHeader();
            BuildConduitCard();
            BuildTelemetryCard();
            BuildSwitchRow();
            BuildActionDock();

            ApplyLocalization();
            RenderState();
        }

        private void BuildHeader()
        {
            var header = new Grid { Margin = new Thickness(0, 0, 0, 14) };
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var titleStack = new StackPanel();
            headline.FontSize = 17.5;
            headline.FontWeight = FontWeights.SemiBold;
            headline.Foreground = BrushFrom("#121418");
            headline.TextTrimming = TextTrimming.CharacterEllipsis;
            titleStack.Children.Add(headline);

            subtitle.FontSize = 12.5;
            subtitle.Foreground = BrushFrom("#7A8194");
            subtitle.Margin = new Thickness(0, 3, 0, 0);
            subtitle.TextTrimming = TextTrimming.CharacterEllipsis;
            titleStack.Children.Add(subtitle);
            Grid.SetColumn(titleStack, 0);
            header.Children.Add(titleStack);

            statusChip.CornerRadius = new CornerRadius(12);
            statusChip.BorderThickness = new Thickness(1);
            statusChip.Padding = new Thickness(10, 4, 10, 4);
            statusChip.VerticalAlignment = VerticalAlignment.Top;
            statusChip.Margin = new Thickness(12, 2, 0, 0);

            var chipInner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            statusChipLed.Width = 7;
            statusChipLed.Height = 7;
            statusChipLed.VerticalAlignment = VerticalAlignment.Center;
            statusChipLed.Margin = new Thickness(0, 0, 6, 0);
            statusChipText.FontSize = 12;
            statusChipText.FontWeight = FontWeights.SemiBold;
            statusChipText.VerticalAlignment = VerticalAlignment.Center;
            chipInner.Children.Add(statusChipLed);
            chipInner.Children.Add(statusChipText);
            statusChip.Child = chipInner;
            Grid.SetColumn(statusChip, 1);
            header.Children.Add(statusChip);

            Grid.SetRow(header, 0);
            Children.Add(header);
        }

        private void BuildConduitCard()
        {
            var card = new Border
            {
                Background = BrushFrom("#FFFFFF"),
                BorderBrush = BrushFrom("#E2E4E9"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(20, 18, 20, 16),
                Margin = new Thickness(0, 0, 0, 14)
            };

            var stack = new StackPanel();

            var schematic = new Grid();
            for (int i = 0; i < 4; i++)
                schematic.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            for (int i = 0; i < 4; i++)
            {
                var col = new StackPanel();

                var railRow = new Grid { Height = 22, Margin = new Thickness(0, 0, 0, 10) };
                railRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                railRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                var halo = new Border
                {
                    Width = 18,
                    Height = 18,
                    CornerRadius = new CornerRadius(9),
                    BorderThickness = new Thickness(1),
                    VerticalAlignment = VerticalAlignment.Center
                };
                var led = new Ellipse { Width = 7, Height = 7, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
                halo.Child = led;
                Grid.SetColumn(halo, 0);
                railRow.Children.Add(halo);

                Grid railHost = null;
                if (i < 3)
                {
                    railHost = new Grid { Margin = new Thickness(8, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center, Height = 18 };
                    Grid.SetColumn(railHost, 1);
                    railRow.Children.Add(railHost);
                }

                col.Children.Add(railRow);

                var title = new TextBlock
                {
                    FontSize = 12.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = BrushFrom("#121418"),
                    Margin = new Thickness(0, 0, 8, 0),
                    TextTrimming = TextTrimming.CharacterEllipsis
                };
                var sub = new TextBlock
                {
                    FontSize = 11.5,
                    Foreground = BrushFrom("#7A8194"),
                    Margin = new Thickness(0, 2, 8, 0),
                    TextTrimming = TextTrimming.CharacterEllipsis
                };
                if (i == 3)
                    sub.FontFamily = new FontFamily("Cascadia Mono, Consolas, Segoe UI");

                col.Children.Add(title);
                col.Children.Add(sub);

                Grid.SetColumn(col, i);
                schematic.Children.Add(col);

                nodes[i] = new SchematicColumn
                {
                    Halo = halo,
                    Led = led,
                    RailHost = railHost,
                    Title = title,
                    Sub = sub
                };
            }
            stack.Children.Add(schematic);

            // Inline recovery alert strip (shown dynamically on block/warning)
            alertStrip.Margin = new Thickness(0, 14, 0, 0);
            alertStrip.Padding = new Thickness(14, 10, 14, 10);
            alertStrip.CornerRadius = new CornerRadius(8);
            alertStrip.BorderThickness = new Thickness(1);
            alertStrip.Visibility = Visibility.Collapsed;

            var alertGrid = new Grid();
            alertGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            alertGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            alertText.FontSize = 12;
            alertText.TextWrapping = TextWrapping.Wrap;
            alertText.VerticalAlignment = VerticalAlignment.Center;
            alertText.LineHeight = 18;
            Grid.SetColumn(alertText, 0);
            alertGrid.Children.Add(alertText);

            alertButton.Margin = new Thickness(12, 0, 0, 0);
            alertButton.VerticalAlignment = VerticalAlignment.Center;
            alertButton.Click += delegate
            {
                if (alertButtonHandler != null)
                    alertButtonHandler();
            };
            Grid.SetColumn(alertButton, 1);
            alertGrid.Children.Add(alertButton);

            alertStrip.Child = alertGrid;
            stack.Children.Add(alertStrip);

            card.Child = stack;
            Grid.SetRow(card, 1);
            Children.Add(card);
        }

        private void BuildTelemetryCard()
        {
            var card = new Border
            {
                Background = BrushFrom("#FFFFFF"),
                BorderBrush = BrushFrom("#E2E4E9"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Margin = new Thickness(0, 0, 0, 14)
            };

            var stack = new StackPanel();
            stack.Children.Add(CreateSpecRow(keyAdapter, valAdapterMain, valAdapterSub, false, false));
            stack.Children.Add(CreateSpecRow(keyExit, valExitMain, valExitSub, true, false));
            stack.Children.Add(CreateSpecRow(keyEvent, valEventMain, valEventSub, false, false));
            stack.Children.Add(CreateSpecRow(keyHygiene, valHygieneMain, valHygieneSub, false, true));

            card.Child = stack;
            Grid.SetRow(card, 2);
            Children.Add(card);
        }

        private static Border CreateSpecRow(TextBlock keyBlock, TextBlock mainVal, TextBlock subVal, bool monoMain, bool isLast)
        {
            var border = new Border
            {
                Padding = new Thickness(16, 10, 16, 10),
                BorderBrush = BrushFrom("#EFF1F4"),
                BorderThickness = isLast ? new Thickness(0) : new Thickness(0, 0, 0, 1)
            };

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            keyBlock.FontSize = 12.5;
            keyBlock.Foreground = BrushFrom("#4B5162");
            keyBlock.VerticalAlignment = VerticalAlignment.Center;
            keyBlock.Margin = new Thickness(0, 0, 16, 0);
            Grid.SetColumn(keyBlock, 0);
            grid.Children.Add(keyBlock);

            var right = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            mainVal.FontSize = 12.5;
            mainVal.FontWeight = FontWeights.Medium;
            mainVal.Foreground = BrushFrom("#121418");
            if (monoMain)
                mainVal.FontFamily = new FontFamily("Cascadia Mono, Consolas, Segoe UI");
            subVal.FontSize = 12;
            subVal.Foreground = BrushFrom("#7A8194");
            subVal.Margin = new Thickness(7, 0, 0, 0);
            subVal.TextTrimming = TextTrimming.CharacterEllipsis;
            subVal.MaxWidth = 340;
            right.Children.Add(mainVal);
            right.Children.Add(subVal);

            Grid.SetColumn(right, 1);
            grid.Children.Add(right);

            border.Child = grid;
            return border;
        }

        private void BuildSwitchRow()
        {
            var row = new Grid { Margin = new Thickness(2, 0, 2, 0) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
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

            left.Children.Add(autoMinimizeToggle);
            left.Children.Add(showFullIpToggle);
            Grid.SetColumn(left, 0);
            row.Children.Add(left);

            lastCheckedText.FontSize = 12;
            lastCheckedText.Foreground = BrushFrom("#7A8194");
            lastCheckedText.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(lastCheckedText, 1);
            row.Children.Add(lastCheckedText);

            Grid.SetRow(row, 3);
            Children.Add(row);
        }

        private void BuildActionDock()
        {
            var dock = new Border
            {
                BorderBrush = BrushFrom("#E2E4E9"),
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(0, 12, 0, 0)
            };

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var leftBtns = new StackPanel { Orientation = Orientation.Horizontal };
            checkBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            checkBtn.Margin = new Thickness(0, 0, 8, 0);
            checkBtn.Click += delegate { if (CheckRequested != null) CheckRequested(); };

            stopClaudeBtn.SetResourceReference(StyleProperty, "DangerOutlineButtonStyle");
            stopClaudeBtn.Click += delegate { if (StopClaudeRequested != null) StopClaudeRequested(); };

            leftBtns.Children.Add(checkBtn);
            leftBtns.Children.Add(stopClaudeBtn);
            Grid.SetColumn(leftBtns, 0);
            grid.Children.Add(leftBtns);

            var rightBtns = new StackPanel { Orientation = Orientation.Horizontal };
            configureBtn.SetResourceReference(StyleProperty, "GhostButtonStyle");
            configureBtn.Margin = new Thickness(0, 0, 8, 0);
            configureBtn.Click += delegate { if (ConfigureFirewallRequested != null) ConfigureFirewallRequested(); };

            openCliBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            openCliBtn.Margin = new Thickness(0, 0, 8, 0);
            openCliBtn.Click += delegate { if (LaunchCliRequested != null) LaunchCliRequested(); };

            openDesktopBtn.SetResourceReference(StyleProperty, "PrimaryButtonStyle");
            openDesktopBtn.Click += delegate { if (LaunchDesktopRequested != null) LaunchDesktopRequested(); };

            rightBtns.Children.Add(configureBtn);
            rightBtns.Children.Add(openCliBtn);
            rightBtns.Children.Add(openDesktopBtn);
            Grid.SetColumn(rightBtns, 2);
            grid.Children.Add(rightBtns);

            cliHint.FontSize = 12;
            cliHint.Foreground = BrushFrom("#4B5162");
            cliHint.Margin = new Thickness(0, 6, 0, 0);
            cliHint.TextWrapping = TextWrapping.Wrap;
            var dockContents = new StackPanel();
            dockContents.Children.Add(grid);
            dockContents.Children.Add(cliHint);
            dock.Child = dockContents;
            Grid.SetRow(dock, 5);
            Children.Add(dock);
        }

        internal void ApplyLocalization()
        {
            keyAdapter.Text = UiStrings.T("Locked VPN adapter", "当前锁定网卡");
            keyExit.Text = UiStrings.T("Public exit allowlist", "出口白名单核验");
            keyEvent.Text = UiStrings.T("Event watcher & timezone", "事件监听与会话时区");
            keyHygiene.Text = UiStrings.T("Desktop hygiene status", "桌面端卫生状态");

            autoMinimizeToggle.Content = UiStrings.T("Minimize to tray while guarding", "启动后最小化到托盘静默守卫");
            showFullIpToggle.Content = UiStrings.T("Show full IPv4", "显示完整 IPv4");

            checkBtn.Content = UiStrings.T("Re-check", "重新检查");
            configureBtn.Content = UiStrings.T("Configure firewall", "配置防火墙");
            openCliBtn.Content = UiStrings.T("Launch CLI", "启动 CLI");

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
            bool monitored = r != null && r.SessionMonitored;
            bool verifiedObserver = GuardMainWindow.HasHealthyDesktopObserverResult(r);
            bool verifiedCliSession = r != null && r.VerifiedStudioOnly && r.Ok && r.Ready;
            bool singaporeCompatibility = r != null && r.RegionalStatus == "Allowed" &&
                WindowsStartupRegion.IsMainlandSimplifiedChinese(r.WindowsDisplayLanguage);
            subtitle.TextWrapping = r != null && (r.TimeZoneStatus == "Mismatch" || r.ProcessIdentityFailure ||
                r.TimeZoneStatus == "ExitVerificationRequired" || r.TimeZoneStatus == "ExitPolicyMissing" ||
                r.RegionalStatus == "Blocked" || r.RegionalStatus == "Unverified" ||
                singaporeCompatibility || (r.RegionalStatus == "Allowed" && r.WindowsDisplayLanguage != r.WindowsUiResourceLanguage))
                ? TextWrapping.Wrap : TextWrapping.NoWrap;

            if (!idle)
            {
                lastCheckedText.Text = monitored
                    ? UiStrings.T("Active monitoring", "实时守卫中")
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
            int runningCount = r != null ? r.RunningClaudeCount : 0;
            bool claudeRunning = r != null && (runningCount > 0 || String.Equals(r.Claude, "Already running", StringComparison.OrdinalIgnoreCase));
            stopClaudeBtn.Content = runningCount > 0
                ? UiStrings.T("Stop Claude (" + runningCount + ")", "停止 Claude (" + runningCount + ")")
                : UiStrings.T("Stop Claude", "停止 Claude");

            // Buttons enabled state
            checkBtn.IsEnabled = idle;
            stopClaudeBtn.IsEnabled = idle && claudeRunning;
            bool needsApproval = GuardEngine.NeedsFirewallApproval(r);
            configureBtn.IsEnabled = idle && r != null && (r.CanConfigure || needsApproval);
            configureBtn.Content = needsApproval
                ? UiStrings.T("Approve firewall check", "授权核验防火墙")
                : UiStrings.T("Configure firewall", "配置防火墙");
            configureBtn.SetResourceReference(StyleProperty,
                (r != null && r.CanConfigure && !r.Ready) ? "SecondaryButtonStyle" : "GhostButtonStyle");
            openDesktopBtn.Content = GuardMainWindow.DesktopActionLabel(r);
            openDesktopBtn.IsEnabled = !desktopFocusPending && GuardMainWindow.CanOpenDesktop(r, currentSessionZone, currentActiveMode);
            openDesktopBtn.ToolTip = verifiedObserver
                ? UiStrings.T("Use New chat in Claude Desktop for another conversation.", "在 Claude Desktop 里选择「新对话」可开启另一段对话。")
                : null;
            openCliBtn.IsEnabled = hasSiblingConsole && GuardMainWindow.CanOpenCli(r, currentSessionZone, currentActiveMode);
            string cliHelp = "";
            if (r != null && ((idle && !claudeRunning) || verifiedObserver || verifiedCliSession))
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

            // Loading / Guarding state
            if (!idle)
            {
                if (monitored)
                {
                    headline.Text = r.AdoptedSession
                        ? UiStrings.T("Guarding the existing Claude session", "正在守卫已运行的 Claude 会话")
                        : UiStrings.T("Guarding Claude Desktop", "正在守卫 Claude Desktop");
                    subtitle.Text = String.Equals(r.ExitStatus, "Disabled", StringComparison.OrdinalIgnoreCase)
                        ? UiStrings.T("VPN and firewall monitoring are active. Public exit verification is disabled.",
                            "VPN 和防火墙监控已启动。公网出口核验已关闭。")
                        : UiStrings.T("VPN, firewall, and public exit monitoring are active.",
                            "VPN、防火墙和公网出口监控已启动。");
                    SetChip(NodeTone.Ok, UiStrings.T("Guarding", "守卫运行中"));
                }
                else
                {
                    if (currentActiveMode == "Launch")
                        headline.Text = UiStrings.T("Starting guarded Claude Desktop", "正在启动受保护的 Claude Desktop");
                    else if (currentActiveMode == "Adopt")
                        headline.Text = UiStrings.T("Checking the running Claude session", "正在核验已运行的 Claude 会话");
                    else
                        headline.Text = UiStrings.T("Verifying local tunnel, firewall, and exit...", "正在核验本地隧道、防火墙与公网出口...");
                    subtitle.Text = currentActiveMode == "Launch"
                        ? UiStrings.T("Guard waits for any firewall refresh to finish, then checks protection and opens Claude.", "如遇防火墙后台刷新，Guard 会自动等待，随后核验保护并打开 Claude。")
                        : UiStrings.T("Checking the VPN route, firewall rules, and Claude process identities.", "正在检查 VPN 路由、防火墙规则和 Claude 进程身份。");
                    SetChip(NodeTone.Idle, UiStrings.T("Checking...", "检查中..."));
                }
                if (!monitored)
                {
                    SetNode(0, NodeTone.Idle, "Claude", UiStrings.T("Scanning...", "扫描中..."), RailKind.Muted, false);
                    SetNode(1, NodeTone.Idle, UiStrings.T("Firewall lock", "防火墙锁"), UiStrings.T("Checking...", "检查中..."), RailKind.Muted, false);
                    SetNode(2, NodeTone.Idle, "VPN / TUN", UiStrings.T("Checking...", "检查中..."), RailKind.Muted, false);
                    SetNode(3, NodeTone.Idle, UiStrings.T("Public exit", "独享 VPS 出口"), UiStrings.T("Waiting...", "等待核验"), RailKind.Muted, false);
                    alertStrip.Visibility = Visibility.Collapsed;
                    RenderTelemetryFallback();
                    return;
                }
            }

            if (r == null)
            {
                headline.Text = UiStrings.T("Waiting for protection check", "等待执行本地安全核验");
                subtitle.Text = UiStrings.T("Click Re-check to inspect VPN route, firewall lock, and exit policy.", "点击「重新检查」验证 VPN 路由、防火墙锁定与出口策略");
                SetChip(NodeTone.Idle, UiStrings.T("Unchecked", "未检查"));
                SetNode(0, NodeTone.Idle, "Claude", UiStrings.T("Unchecked", "未检查"), RailKind.Muted, false);
                SetNode(1, NodeTone.Idle, UiStrings.T("Firewall lock", "防火墙锁"), UiStrings.T("Unchecked", "未检查"), RailKind.Muted, false);
                SetNode(2, NodeTone.Idle, "VPN / TUN", UiStrings.T("Unchecked", "未检查"), RailKind.Muted, false);
                SetNode(3, NodeTone.Idle, UiStrings.T("Public exit", "独享 VPS 出口"), UiStrings.T("Unchecked", "未检查"), RailKind.Muted, false);
                alertStrip.Visibility = Visibility.Collapsed;
                RenderTelemetryFallback();
                return;
            }

            bool proxyConflict = !String.IsNullOrWhiteSpace(r.ProxyIssue) && !String.Equals(r.ProxyIssue, "None", StringComparison.OrdinalIgnoreCase);
            bool routeOk = String.Equals(r.Route, "VPN route verified", StringComparison.OrdinalIgnoreCase);
            bool processIdentityFailed = r.ProcessIdentityFailure;
            bool shutdownUnconfirmed = String.Equals(r.ShutdownStatus, "Unconfirmed", StringComparison.OrdinalIgnoreCase);
            bool sessionBusy = !r.Ok && r.GuardReason == "capacity";
            bool routeFailed = String.Equals(r.Route, "Unverified", StringComparison.OrdinalIgnoreCase);
            bool routeUnchecked = !routeOk && !proxyConflict && (!routeFailed || processIdentityFailed || sessionBusy);
            bool fwOk = String.Equals(r.Firewall, "Effective blocks verified", StringComparison.OrdinalIgnoreCase);
            bool fwCoverageFailed = !r.Ready && r.GuardReason == "firewall-coverage";
            bool fwNeedSetup = String.Equals(r.Firewall, "Setup required", StringComparison.OrdinalIgnoreCase);
            bool fwRepairable = r.CanRepair && String.Equals(r.Firewall, "Repair required", StringComparison.OrdinalIgnoreCase);
            bool fwNeedsConfiguration = !fwOk && (fwNeedSetup || r.CanConfigure);
            bool exitOk = String.Equals(r.ExitStatus, "Verified", StringComparison.OrdinalIgnoreCase);
            bool exitDisabled = String.Equals(r.ExitStatus, "Disabled", StringComparison.OrdinalIgnoreCase);
            bool exitProbeFailed = String.Equals(r.ExitStatus, "Probe failed", StringComparison.OrdinalIgnoreCase);
            bool regionalBlocked = r.RegionalStatus == "Blocked" || r.RegionalStatus == "Unverified";
            headline.ToolTip = String.IsNullOrEmpty(r.RegionalMessage) ? null : r.RegionalMessage;
            bool exitMissing = r.ExitStatus == "Not configured";
            bool exitRequired = !claudeRunning && (r.TimeZoneStatus == "ExitVerificationRequired" || r.TimeZoneStatus == "ExitPolicyMissing");
            bool exitFailed = exitProbeFailed || String.Equals(r.ExitStatus, "Policy mismatch", StringComparison.OrdinalIgnoreCase);
            string exitFailureMessage = exitFailed ? GuardMainWindow.DescribeGuardFailure(r) : null;
            bool zoneMismatch = r.TimeZoneStatus == "Mismatch";
            bool zoneUnknown = r.TimeZoneStatus == "Unknown";
            bool exitZoneKnown = !String.IsNullOrEmpty(r.ExitTimeZone);
            bool selectedZoneConflicts = r.TimeZoneStatus == "Matched" && GuardMainWindow.SessionTimeZoneConflicts(r, currentSessionZone);
            bool desktopFound = r.DesktopReady || String.Equals(r.Claude, "Desktop verified", StringComparison.OrdinalIgnoreCase);
            bool clientFound = desktopFound || r.CliReady || claudeRunning;

            string vpnLabel = String.IsNullOrWhiteSpace(r.VpnName) ? "VPN / TUN" : r.VpnName;
            string shownIp = ShowFullIp ? r.ExitIp : r.ExitMaskedIp;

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
                else if (!r.Ok && (r.GuardReason == "unavailable" || r.GuardReason == "capacity"))
                {
                    headline.Text = sessionBusy
                        ? UiStrings.T("Guard could not start another session", "Guard 暂时无法启动新会话")
                        : UiStrings.T("Windows could not start the guarded application", "Windows 未能启动受守护的应用");
                    subtitle.Text = sessionBusy ? GuardMainWindow.DescribeGuardFailure(r) : (String.IsNullOrWhiteSpace(r.Message)
                        ? UiStrings.T("See the Guard launch details below.", "请查看下方启动详情。") : r.Message);
                    SetChip(NodeTone.Danger, shutdownUnconfirmed
                        ? UiStrings.T("Closure unconfirmed", "关闭未确认")
                        : UiStrings.T("Not launched", "未启动"));
                }
                else if (verifiedObserver)
                {
                    headline.Text = UiStrings.T("Claude Desktop is guarded by another Guard instance", "后台 Guard 正在守护 Claude Desktop");
                    subtitle.Text = exitDisabled
                        ? UiStrings.T("This window verified the running session, VPN route and firewall. Public exit verification is disabled.", "本窗口已核实会话归属、VPN 路由和防火墙。公网出口核验已关闭。")
                        : UiStrings.T("This window verified the running session, VPN route, firewall and public exit.", "本窗口已核实会话归属、VPN 路由、防火墙和公网出口。");
                    SetChip(NodeTone.Ok, UiStrings.T("Guarding", "守卫运行中"));
                }
                else if (verifiedCliSession)
                {
                    headline.Text = UiStrings.T("Claude Code is guarded", "Claude Code 正在受守护");
                    subtitle.Text = UiStrings.T("This window verified the running session, VPN route, firewall and public exit.", "本窗口已核实会话归属、VPN 路由、防火墙和公网出口。");
                    SetChip(NodeTone.Ok, UiStrings.T("Guarding", "守卫运行中"));
                }
                else if (claudeRunning && !r.VerifiedDesktopSession && !r.VerifiedStudioOnly)
                {
                    headline.Text = UiStrings.T("Claude is running with monitoring unverified", "Claude 正在运行，守卫监控尚未核验");
                    subtitle.Text = String.IsNullOrWhiteSpace(r.Message)
                        ? UiStrings.T("Guard will retry verification while Claude is open.", "Claude 保持打开时，Guard 会重新核验。")
                        : r.Message;
                    SetChip(NodeTone.Warn, UiStrings.T("Monitoring unverified", "监控未核验"));
                }
                else if (regionalBlocked)
                {
                    headline.Text = r.RegionalStatus == "Blocked"
                        ? UiStrings.T("Launch blocked by Windows display language or region", "Windows 显示语言或地区触发拦截")
                        : UiStrings.T("Windows display language or region could not be verified", "无法核验 Windows 显示语言或地区，已阻止启动");
                    subtitle.Text = r.RegionalMessage;
                    SetChip(NodeTone.Danger, UiStrings.T("Blocked", "已阻止放行"));
                }
                else if (selectedZoneConflicts)
                {
                    headline.Text = UiStrings.T("Selected session time zone does not match the exit", "所选会话时区与出口不一致");
                    subtitle.Text = UiStrings.T("The exit requires " + r.ExitTimeZone + ".", "出口要求 " + r.ExitTimeZone + "。");
                    SetChip(NodeTone.Danger, UiStrings.T("Time zone mismatch", "时区不符"));
                }
                else if (r.Ready && r.CliReady && !r.DesktopReady && !hasSiblingConsole)
                {
                    headline.Text = UiStrings.T("Guard console required", "需要 Guard 控制台程序");
                    subtitle.Text = UiStrings.T("Protection checks passed for Claude Code.", "Claude Code 已通过防护核验。");
                    SetChip(NodeTone.Warn, UiStrings.T("Action needed", "需处理"));
                }
                else if (r.Ready)
                {
                    headline.Text = r.DesktopReady
                        ? (r.CliReady && hasSiblingConsole
                            ? UiStrings.T("Ready to launch Desktop or CLI", "可以启动 Claude Desktop 或 CLI")
                            : UiStrings.T("Ready to launch Claude Desktop", "可以启动 Claude Desktop"))
                        : UiStrings.T("Ready to launch Claude Code", "可以启动 Claude Code");
                    subtitle.Text = UiStrings.T(
                        "For verified Claude apps, public IPv4 uses " + vpnLabel + " and IPv6 is blocked.",
                        "已核验的 Claude 程序通过 " + vpnLabel + " 连接公网 IPv4，IPv6 已封锁。");
                    if (singaporeCompatibility && !String.IsNullOrWhiteSpace(r.RegionalMessage))
                        subtitle.Text += Environment.NewLine + r.RegionalMessage;
                    else if (r.WindowsDisplayLanguage != r.WindowsUiResourceLanguage && !String.IsNullOrEmpty(r.WindowsUiResourceLanguage))
                        subtitle.Text += Environment.NewLine + UiStrings.T(
                            "Windows display: " + r.WindowsDisplayLanguage + " · UI resources: " + r.WindowsUiResourceLanguage + " · Region: " + r.WindowsHomeLocation,
                            "Windows 设置语言：" + r.WindowsDisplayLanguage + " · 界面资源：" + r.WindowsUiResourceLanguage + " · 默认地区：" + r.WindowsHomeLocation);
                    SetChip(NodeTone.Ok, UiStrings.T("All checks passed", "全部核验通过"));
                }
                else if (proxyConflict)
                {
                    headline.Text = UiStrings.T("Launch blocked — Windows system proxy conflict", "已拦截启动 — 检测到 Windows 系统代理冲突");
                    subtitle.Text = UiStrings.T(
                        "Disable system proxy so traffic cannot loop back around adapter firewall rules.",
                        "为避免流量经回环端口绕过网卡防火墙，请先关闭代理软件中的系统代理开关");
                    SetChip(NodeTone.Danger, UiStrings.T("Blocked", "已阻止放行"));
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
                }
                else if (exitRequired)
                {
                    headline.Text = UiStrings.T("New launch requires exit verification", "新启动必须先核验公网出口");
                    subtitle.Text = exitMissing
                        ? UiStrings.T("No exit policy was saved for this Windows user. Configure and verify an exit first.", "未找到当前 Windows 用户的出口策略。请先在「出口策略」配置并核验出口。")
                        : UiStrings.T("The saved policy has exit verification disabled. Enable and verify a supported exit first.", "已保存的策略关闭了出口核验。请在「出口策略」启用并核验受支持的公网出口。");
                    SetChip(NodeTone.Warn, exitMissing ? UiStrings.T("Policy not found", "未找到策略")
                        : UiStrings.T("Exit verification disabled", "出口核验已关闭"));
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
                }
                else if (routeFailed)
                {
                    headline.Text = UiStrings.T("Launch blocked — VPN / TUN route could not be verified", "无法核验 VPN 全隧道路由，已阻止启动");
                    subtitle.Text = String.IsNullOrWhiteSpace(r.Message)
                        ? UiStrings.T("Check the full-tunnel route, then re-check.", "请检查全隧道路由后点击「重新检查」。")
                        : r.Message;
                    SetChip(NodeTone.Danger, UiStrings.T("Blocked", "已阻止放行"));
                }
                else if (needsApproval && !exitFailed)
                {
                    headline.Text = UiStrings.T("Windows approval needed to verify firewall rules", "核验防火墙规则需要 Windows 授权");
                    subtitle.Text = UiStrings.T("Start Guard or approve the check. Claude will run with your normal permissions.",
                        "启动守护或点击「授权核验防火墙」。Claude 将以普通权限运行。");
                    SetChip(NodeTone.Warn, UiStrings.T("Approval needed", "等待授权"));
                }
                else if (fwRepairable && !exitFailed)
                {
                    headline.Text = UiStrings.T("Firewall coverage needs repair", "防火墙规则需要修复");
                    subtitle.Text = UiStrings.T(
                        "Start a guarded launch to repair the rules for the saved VPN. Windows will ask for administrator permission.",
                        "点击启动，Windows 会请求管理员权限，修复已保存 VPN 的防火墙规则后再核验并启动。");
                    SetChip(NodeTone.Warn, UiStrings.T("Repair needed", "待修复防火墙"));
                }
                else if (fwCoverageFailed)
                {
                    headline.Text = UiStrings.T("Launch blocked — firewall coverage incomplete", "防火墙拦截规则覆盖不全，已阻止放行");
                    subtitle.Text = r.Message;
                    SetChip(NodeTone.Danger, shutdownUnconfirmed
                        ? UiStrings.T("Closure unconfirmed", "关闭未确认")
                        : UiStrings.T("Blocked", "已阻止放行"));
                }
                else if (fwNeedsConfiguration && !exitFailed)
                {
                    headline.Text = UiStrings.T("Firewall lock setup required", "待配置 Windows 防火墙出站锁定");
                    subtitle.Text = UiStrings.T(
                        "VPN route is verified; apply per-app outbound firewall rules to lock Claude to " + vpnLabel + ".",
                        "已检测到 " + vpnLabel + " 隧道；请应用出站防火墙规则以封锁非 VPN 网卡与 IPv6");
                    SetChip(NodeTone.Warn, UiStrings.T("Setup needed", "待配置防火墙"));
                }
                else if (exitFailed)
                {
                    headline.Text = exitProbeFailed
                        ? UiStrings.T("Launch blocked — public exit probe failed", "已拦截启动 — 公网出口探测失败")
                        : UiStrings.T("Launch blocked — public exit policy mismatch", "已拦截启动 — 公网出口未命中白名单");
                    subtitle.Text = !String.IsNullOrWhiteSpace(exitFailureMessage)
                        ? exitFailureMessage
                        : (exitProbeFailed
                            ? UiStrings.T("Guard could not verify the public IPv4 exit. Re-check once the connection recovers.", "Guard 暂时无法核验公网 IPv4 出口。连接恢复后请重新检查。")
                            : UiStrings.T("Public IPv4 exit did not match your configured allowlist.", "当前公网出口未命中你设定的独享 IPv4 或国家白名单"));
                    SetChip(NodeTone.Danger, UiStrings.T("Exit blocked", "出口已熔断"));
                }
                else if (routeUnchecked && !r.Ok)
                {
                    headline.Text = UiStrings.T("Launch blocked — protection check incomplete", "防护核验未完成，已阻止放行");
                    subtitle.Text = r.Message;
                    SetChip(NodeTone.Danger, UiStrings.T("Blocked", "已阻止放行"));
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
                        : (!String.IsNullOrWhiteSpace(r.Message)
                            ? r.Message
                            : UiStrings.T("Review the diagnostic details below.", "请查看下方详细核验状态"));
                    SetChip(NodeTone.Warn, UiStrings.T("Action needed", "需处理"));
                }
            }

            // --- 4-Node Connected-Rail Conduit Schematic ---
            bool runningUnverified = claudeRunning && !monitored && !verifiedObserver && !verifiedCliSession;
            NodeTone n0Tone = clientFound ? (runningUnverified ? NodeTone.Warn : NodeTone.Ok) : NodeTone.Idle;
            string n0Sub = claudeRunning
                ? UiStrings.T("Running (" + (runningCount > 0 ? runningCount.ToString() : "1") + ")", "运行中 (" + (runningCount > 0 ? runningCount.ToString() : "1") + ")")
                : (desktopFound
                    ? (r.CliReady ? UiStrings.T("Desktop + CLI signed", "桌面端 + CLI 已签名") : UiStrings.T("Signed Desktop ready", "官方签名已核验"))
                    : (r.CliReady ? UiStrings.T("Signed native CLI", "原生 CLI 签名已核验") : UiStrings.T("No verified app", "未找到通过验证的程序")));
            if (processIdentityFailed)
            {
                n0Tone = NodeTone.Danger;
                n0Sub = UiStrings.T("Process identity unverified", "进程身份未核实");
            }
            else if (sessionBusy && !clientFound)
                n0Sub = UiStrings.T("Unchecked", "未检查");

            NodeTone n1Tone;
            string n1Title;
            string n1Sub;
            RailKind r01;
            if (proxyConflict)
            {
                n1Tone = NodeTone.Danger;
                n1Title = UiStrings.T("System proxy conflict", "系统代理冲突");
                n1Sub = r.ProxyIssue + UiStrings.T(" active", " 已开启");
                r01 = RailKind.Broken;
            }
            else if (fwOk)
            {
                n1Tone = NodeTone.Ok;
                n1Title = UiStrings.T("Firewall lock", "防火墙锁");
                n1Sub = UiStrings.T(r.BlockedAdapterCount + " NICs + IPv6 blocked", "已封锁 " + r.BlockedAdapterCount + " 网卡 + IPv6");
                r01 = clientFound ? RailKind.Ok : RailKind.Muted;
            }
            else if (needsApproval)
            {
                n1Tone = NodeTone.Warn;
                n1Title = UiStrings.T("Firewall lock", "防火墙锁");
                n1Sub = UiStrings.T("Approval needed", "需要授权核验");
                r01 = RailKind.Warn;
            }
            else if (fwRepairable || (fwNeedsConfiguration && !fwCoverageFailed))
            {
                n1Tone = NodeTone.Warn;
                n1Title = UiStrings.T("Firewall lock", "防火墙待配置");
                n1Sub = fwRepairable ? UiStrings.T("Repair required", "需修复出站规则") : UiStrings.T("Setup required", "需应用出站规则");
                r01 = RailKind.Warn;
            }
            else if (processIdentityFailed || sessionBusy)
            {
                n1Tone = NodeTone.Idle;
                n1Title = UiStrings.T("Firewall lock", "防火墙锁");
                n1Sub = UiStrings.T("Unchecked", "未检查");
                r01 = RailKind.Muted;
            }
            else if (!fwCoverageFailed && !clientFound && String.Equals(r.Firewall, "Unverified", StringComparison.OrdinalIgnoreCase))
            {
                n1Tone = NodeTone.Idle;
                n1Title = UiStrings.T("Firewall lock", "防火墙锁");
                n1Sub = UiStrings.T("Waiting for a Claude app", "等待安装 Claude 程序");
                r01 = RailKind.Muted;
            }
            else
            {
                n1Tone = NodeTone.Danger;
                n1Title = UiStrings.T("Firewall lock", "防火墙锁");
                n1Sub = fwCoverageFailed ? UiStrings.T("Coverage incomplete", "拦截规则覆盖不全") : UiStrings.TranslateStatus(r.Firewall);
                r01 = RailKind.Broken;
            }

            NodeTone n2Tone = routeOk ? NodeTone.Ok : (proxyConflict && !String.IsNullOrWhiteSpace(r.VpnName) ? NodeTone.Ok : NodeTone.Danger);
            string n2Title = String.IsNullOrWhiteSpace(r.VpnName) ? "VPN / TUN" : r.VpnName + " TUN";
            string n2Sub = routeOk
                ? UiStrings.T("Full tunnel verified", "全隧道已核验")
                : (proxyConflict && !String.IsNullOrWhiteSpace(r.VpnName)
                    ? UiStrings.T("Online (blocked by proxy)", "已在线（被代理阻断）")
                    : UiStrings.T("Route unverified", "路由未核验"));
            if (routeUnchecked)
            {
                n2Tone = NodeTone.Idle;
                n2Sub = UiStrings.T("Unchecked", "未检查");
            }
            RailKind r12 = (r01 == RailKind.Ok && routeOk) ? RailKind.Ok : (routeOk || routeUnchecked ? RailKind.Muted : RailKind.Broken);

            NodeTone n3Tone;
            string n3Sub;
            RailKind r23;
            if (!routeOk || proxyConflict)
            {
                n3Tone = NodeTone.Idle;
                n3Sub = UiStrings.T("Waiting for route", "等待前序通过");
                r23 = RailKind.Muted;
            }
            else if (exitOk)
            {
                n3Tone = NodeTone.Ok;
                string geo = String.IsNullOrWhiteSpace(r.ExitCountry)
                    ? ""
                    : (" · " + r.ExitCountry + (String.IsNullOrWhiteSpace(r.ExitColo) ? "" : "/" + r.ExitColo));
                n3Sub = (String.IsNullOrWhiteSpace(shownIp) ? "Verified" : shownIp) + geo;
                r23 = (r12 == RailKind.Ok) ? RailKind.Ok : RailKind.Muted;
            }
            else if (exitFailed)
            {
                n3Tone = NodeTone.Danger;
                n3Sub = String.IsNullOrWhiteSpace(shownIp) ? UiStrings.TranslateStatus(r.ExitStatus) : shownIp + " ×";
                r23 = RailKind.Broken;
            }
            else if (exitMissing)
            {
                n3Tone = NodeTone.Warn;
                n3Sub = UiStrings.T("No saved policy", "未找到已保存策略");
                r23 = RailKind.Broken;
            }
            else if (exitDisabled)
            {
                n3Tone = exitRequired ? NodeTone.Warn : NodeTone.Idle;
                n3Sub = exitRequired ? UiStrings.T("Disabled · required to launch", "未启用 · 新启动必需")
                    : UiStrings.T("Exit verification disabled", "出口核验已关闭");
                r23 = exitRequired ? RailKind.Broken : (r12 == RailKind.Ok ? RailKind.Ok : RailKind.Muted);
            }
            else
            {
                n3Tone = NodeTone.Idle;
                n3Sub = UiStrings.TranslateStatus(r.ExitStatus);
                r23 = RailKind.Muted;
            }

            string clientTitle = r.CliReady && !desktopFound ? "Claude Code" : (desktopFound && !r.CliReady ? "Claude Desktop" : "Claude");
            SetNode(0, n0Tone, clientTitle, n0Sub, r01, processIdentityFailed);
            SetNode(1, n1Tone, n1Title, n1Sub, r12, proxyConflict || (fwCoverageFailed && !fwRepairable));
            SetNode(2, n2Tone, n2Title, n2Sub, r23, !routeOk && !proxyConflict && !routeUnchecked);
            SetNode(3, n3Tone, UiStrings.T("Public exit", "独享 VPS 出口"), n3Sub, RailKind.Muted, exitFailed);

            // --- Inline Contextual Recovery Alert Strip ---
            if (sessionBusy)
            {
                ShowAlert(false, GuardMainWindow.DescribeGuardFailure(r), UiStrings.T("Re-check", "重新检查"),
                    delegate { if (CheckRequested != null) CheckRequested(); });
            }
            else if (processIdentityFailed)
            {
                ShowAlert(true, String.IsNullOrWhiteSpace(r.Message) ? subtitle.Text : r.Message,
                    claudeRunning ? UiStrings.T("Stop Claude", "停止 Claude") : UiStrings.T("Re-check", "重新检查"),
                    delegate
                    {
                        if (claudeRunning) { if (StopClaudeRequested != null) StopClaudeRequested(); }
                        else { if (CheckRequested != null) CheckRequested(); }
                    });
            }
            else if (regionalBlocked && !claudeRunning)
            {
                ShowAlert(true, r.RegionalMessage, UiStrings.T("Re-check", "重新检查"),
                    delegate { if (CheckRequested != null) CheckRequested(); });
            }
            else if (proxyConflict)
            {
                ShowAlert(
                    true,
                    UiStrings.T(
                        "Fix: Your TUN adapter handles routing directly — Windows manual/PAC proxy (" + r.ProxyIssue + ") must be turned off so traffic cannot bypass firewall rules.",
                        "修复指引：已启用 TUN 虚拟网卡，无需同时开启 Windows 系统代理（" + r.ProxyIssue + "）。关闭后点击「重新检查」即可放行。"),
                    UiStrings.T("Open proxy settings", "打开系统代理设置"),
                    delegate { if (OpenProxySettingsRequested != null) OpenProxySettingsRequested(); });
            }
            else if (zoneMismatch)
            {
                bool canMatchAtLaunch = openDesktopBtn.IsEnabled || openCliBtn.IsEnabled;
                ShowAlert(!canMatchAtLaunch,
                    canMatchAtLaunch
                        ? UiStrings.T("Guard will temporarily match the exit time zone and restore your Windows setting when Claude closes.",
                            "Guard 将临时匹配出口时区，并在 Claude 结束后恢复 Windows 原时区。")
                        : UiStrings.T("Change the Windows time zone and re-check, or select Auto-match exit under System for this session.",
                            "可更改 Windows 时区后重新检查，或在「系统与维护」选择「自动匹配出口时区」。"),
                    UiStrings.T("Open Date & time", "打开日期和时间设置"),
                    delegate { if (OpenTimeZoneSettingsRequested != null) OpenTimeZoneSettingsRequested(); });
            }
            else if (exitRequired)
            {
                ShowAlert(true, subtitle.Text, UiStrings.T("Open exit policy", "打开出口策略"),
                    delegate { if (NavigateToTabRequested != null) NavigateToTabRequested(1); });
            }
            else if (zoneUnknown)
            {
                if (exitZoneKnown)
                {
                    ShowAlert(true,
                        UiStrings.T("Review the Windows time zone in Date & time, then re-check.", "请检查 Windows 的日期和时间设置，然后重新检查。"),
                        UiStrings.T("Open Date & time", "打开日期和时间设置"),
                        delegate { if (OpenTimeZoneSettingsRequested != null) OpenTimeZoneSettingsRequested(); });
                }
                else
                {
                    ShowAlert(true,
                        UiStrings.T("Enable exit verification, then verify an exit in JP, SG, KR, TW, HK, GB, DE, or FR.",
                            "开启出口核验后，请验证日本、新加坡、韩国、台湾、香港、英国、德国或法国的出口。"),
                        UiStrings.T("Open exit policy", "打开出口策略"),
                        delegate { if (NavigateToTabRequested != null) NavigateToTabRequested(1); });
                }
            }
            else if (selectedZoneConflicts)
            {
                ShowAlert(true,
                    UiStrings.T("Choose the exit time zone, Auto-match exit, or Keep current TZ in System.",
                        "请在「系统与维护」选择出口时区、「自动匹配出口时区」或「时区保持当前」。"),
                    UiStrings.T("Open System", "打开系统与维护"),
                    delegate { if (NavigateToTabRequested != null) NavigateToTabRequested(3); });
            }
            else if (!fwCoverageFailed && !fwRepairable && fwNeedsConfiguration && !exitFailed)
            {
                ShowAlert(
                    false,
                    UiStrings.T(
                        "Next step: Apply Windows Firewall rules to lock Claude to " + vpnLabel + " and block all non-VPN adapters + IPv6.",
                        "下一步：点击右侧按钮一键配置 Windows 防火墙规则，将 Claude 锁定在 " + vpnLabel + " 并封锁非 VPN 网卡与 IPv6。"),
                    UiStrings.T("Configure firewall", "立即配置防火墙"),
                    delegate { if (ConfigureFirewallRequested != null) ConfigureFirewallRequested(); });
            }
            else if (exitFailed)
            {
                ShowAlert(
                    true,
                    exitFailureMessage,
                    exitProbeFailed ? UiStrings.T("Re-check", "重新检查") : UiStrings.T("Open exit policy", "查看出口策略"),
                    delegate
                    {
                        if (exitProbeFailed) { if (CheckRequested != null) CheckRequested(); }
                        else if (NavigateToTabRequested != null) NavigateToTabRequested(1);
                    });
            }
            else if (r.DesktopAutoStart && !fwCoverageFailed)
            {
                ShowAlert(
                    false,
                    UiStrings.T(
                        "Auto-start risk: Claude Desktop is set to start at Windows logon and may connect before your VPN/TUN is up.",
                        "开机自启提醒：检测到 Claude Desktop 已启用 Windows 开机自启，可能在 Bettbox TUN 就绪前抢跑联网，建议关闭。"),
                    UiStrings.T("Open Desktop hygiene", "前往桌面卫生"),
                    delegate { if (NavigateToTabRequested != null) NavigateToTabRequested(2); });
            }
            else if (!verifiedObserver && !r.Ready && (clientFound || !routeOk || fwCoverageFailed) && !String.IsNullOrWhiteSpace(r.Message))
            {
                ShowAlert(
                    !routeOk || (fwCoverageFailed && !fwRepairable),
                    r.Message,
                    claudeRunning ? UiStrings.T("Stop Claude", "停止 Claude") : UiStrings.T("Re-check", "重新检查"),
                    delegate
                    {
                        if (claudeRunning) { if (StopClaudeRequested != null) StopClaudeRequested(); }
                        else { if (CheckRequested != null) CheckRequested(); }
                    });
            }
            else
            {
                alertStrip.Visibility = Visibility.Collapsed;
            }

            // --- 4-Row Hairline Telemetry Table ---
            if (proxyConflict)
            {
                valAdapterMain.Text = r.ProxyIssue;
                valAdapterMain.Foreground = BrushFrom("#B91C1C");
                valAdapterSub.Text = UiStrings.T("Windows system proxy conflict", "Windows 系统代理冲突（请关闭）");
            }
            else if (routeOk)
            {
                valAdapterMain.Text = vpnLabel;
                valAdapterMain.Foreground = BrushFrom("#121418");
                valAdapterSub.Text = UiStrings.T("(Full tunnel · No system proxy conflict)", "(全隧道已核验 · 无系统代理冲突)");
            }
            else
            {
                valAdapterMain.Text = routeUnchecked ? UiStrings.T("Unchecked", "未检查") : UiStrings.TranslateStatus(r.Route);
                valAdapterMain.Foreground = BrushFrom(routeUnchecked ? "#667085" : "#B91C1C");
                valAdapterSub.Text = "";
            }

            if (exitOk)
            {
                valExitMain.Text = String.IsNullOrWhiteSpace(shownIp) ? UiStrings.T("Verified", "已通过") : shownIp;
                valExitMain.Foreground = BrushFrom("#121418");
                ExitPolicy p = SafeLoadExitPolicy();
                string geo = String.IsNullOrWhiteSpace(r.ExitCountry) ? "" : (r.ExitCountry + (String.IsNullOrWhiteSpace(r.ExitColo) ? "" : "/" + r.ExitColo));
                valExitSub.Text = (String.IsNullOrEmpty(geo) ? "" : geo + " · ") + p.TargetHost +
                    UiStrings.T(" · retry " + p.TransientFailureTolerance + "x", " · 弱网容忍 " + p.TransientFailureTolerance + " 次");
            }
            else if (exitFailed)
            {
                valExitMain.Text = UiStrings.TranslateStatus(r.ExitStatus);
                valExitMain.Foreground = BrushFrom("#B91C1C");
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
                valExitMain.Foreground = BrushFrom("#4B5162");
                valExitSub.Text = exitRequired ? UiStrings.T("Required before a new guarded launch", "新守卫会话启动前必须核验")
                    : UiStrings.T("Public exit verification is off", "公网出口核验已关闭");
            }
            else
            {
                valExitMain.Text = UiStrings.TranslateStatus(r.ExitStatus);
                valExitMain.Foreground = BrushFrom("#7A8194");
                valExitSub.Text = "";
            }

            valEventMain.Text = UiStrings.T("Windows IP Helper active", "Windows IP Helper 实时唤醒");
            valEventMain.Foreground = BrushFrom("#121418");
            valEventSub.Text = String.IsNullOrEmpty(currentSessionZone)
                ? UiStrings.T("· Time zone: keep current", "· 时区保持当前")
                : currentSessionZone == "Auto"
                    ? UiStrings.T("· Session time zone: match verified exit", "· 会话时区：自动匹配已核验出口")
                    : UiStrings.T("· Session TZ: ", "· 会话时区：") + currentSessionZone;

            if (r.DesktopAutoStart)
            {
                valHygieneMain.Text = UiStrings.T("Claude Desktop auto-start detected", "检测到 Claude Desktop 开机自启");
                valHygieneMain.Foreground = BrushFrom("#B45309");
                valHygieneSub.Text = UiStrings.T("· Disable in Desktop Hygiene", "· 建议在「桌面卫生」中关闭");
            }
            else
            {
                valHygieneMain.Text = UiStrings.T("Claude Desktop auto-start not detected", "未检测到 Claude Desktop 开机自启");
                valHygieneMain.Foreground = BrushFrom("#121418");
                valHygieneSub.Text = UiStrings.T("· MCP config protected", "· MCP 配置受保护");
            }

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
            valAdapterMain.Text = dash; valAdapterMain.Foreground = BrushFrom("#7A8194"); valAdapterSub.Text = "";
            valExitMain.Text = dash; valExitMain.Foreground = BrushFrom("#7A8194"); valExitSub.Text = "";
            valEventMain.Text = UiStrings.T("Windows IP Helper ready", "Windows IP Helper 就绪");
            valEventMain.Foreground = BrushFrom("#121418");
            valEventSub.Text = "";
            valHygieneMain.Text = dash; valHygieneMain.Foreground = BrushFrom("#7A8194"); valHygieneSub.Text = "";
            SyncSubVisibility(valAdapterSub);
            SyncSubVisibility(valExitSub);
            SyncSubVisibility(valEventSub);
            SyncSubVisibility(valHygieneSub);
        }

        private void ShowAlert(bool danger, string text, string btnLabel, Action handler)
        {
            alertStrip.Visibility = Visibility.Visible;
            alertStrip.Background = BrushFrom(danger ? "#FEF2F2" : "#FFFBEB");
            alertStrip.BorderBrush = BrushFrom(danger ? "#FECACA" : "#FDE68A");
            alertText.Foreground = BrushFrom(danger ? "#7F1D1D" : "#92400E");
            alertText.Text = text;
            alertButton.Content = btnLabel;
            alertButton.SetResourceReference(StyleProperty, danger ? "SmallDangerOutlineButtonStyle" : "SmallSecondaryButtonStyle");
            alertButtonHandler = handler;
        }

        private void SetChip(NodeTone tone, string text)
        {
            statusChipText.Text = text;
            switch (tone)
            {
                case NodeTone.Ok:
                    statusChip.Background = BrushFrom("#ECFDF3");
                    statusChip.BorderBrush = BrushFrom("#BBF7D0");
                    statusChipLed.Fill = BrushFrom("#16A34A");
                    statusChipText.Foreground = BrushFrom("#15803D");
                    break;
                case NodeTone.Warn:
                    statusChip.Background = BrushFrom("#FFFBEB");
                    statusChip.BorderBrush = BrushFrom("#FDE68A");
                    statusChipLed.Fill = BrushFrom("#D97706");
                    statusChipText.Foreground = BrushFrom("#B45309");
                    break;
                case NodeTone.Danger:
                    statusChip.Background = BrushFrom("#FEF2F2");
                    statusChip.BorderBrush = BrushFrom("#FECACA");
                    statusChipLed.Fill = BrushFrom("#DC2626");
                    statusChipText.Foreground = BrushFrom("#B91C1C");
                    break;
                default:
                    statusChip.Background = BrushFrom("#F1F5F9");
                    statusChip.BorderBrush = BrushFrom("#E2E8F0");
                    statusChipLed.Fill = BrushFrom("#9CA3AF");
                    statusChipText.Foreground = BrushFrom("#4B5162");
                    break;
            }
        }

        private void SetNode(int index, NodeTone tone, string title, string sub, RailKind rail, bool dangerTitle)
        {
            SchematicColumn c = nodes[index];
            c.Title.Text = title;
            c.Title.Foreground = BrushFrom(dangerTitle ? "#B91C1C" : "#121418");
            c.Sub.Text = sub;
            c.Sub.Foreground = BrushFrom(dangerTitle ? "#B91C1C" : "#7A8194");

            switch (tone)
            {
                case NodeTone.Ok:
                    c.Halo.Background = BrushFrom("#DCFCE7");
                    c.Halo.BorderBrush = BrushFrom("#86EFAC");
                    c.Led.Fill = BrushFrom("#16A34A");
                    break;
                case NodeTone.Warn:
                    c.Halo.Background = BrushFrom("#FEF3C7");
                    c.Halo.BorderBrush = BrushFrom("#FCD34D");
                    c.Led.Fill = BrushFrom("#D97706");
                    break;
                case NodeTone.Danger:
                    c.Halo.Background = BrushFrom("#FEE2E2");
                    c.Halo.BorderBrush = BrushFrom("#FCA5A5");
                    c.Led.Fill = BrushFrom("#DC2626");
                    break;
                default:
                    c.Halo.Background = BrushFrom("#F1F5F9");
                    c.Halo.BorderBrush = BrushFrom("#CBD5E1");
                    c.Led.Fill = BrushFrom("#9CA3AF");
                    break;
            }

            if (c.RailHost == null)
                return;
            c.RailHost.Children.Clear();

            if (rail == RailKind.Ok)
            {
                var track = new Border
                {
                    Height = 2,
                    Background = BrushFrom("#22C55E"),
                    CornerRadius = new CornerRadius(1),
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 2, 0)
                };
                var arrow = new Path
                {
                    Data = Geometry.Parse("M 0,0 L 4.5,4 L 0,8"),
                    Stroke = BrushFrom("#16A34A"),
                    StrokeThickness = 1.8,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    StrokeLineJoin = PenLineJoin.Round,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    VerticalAlignment = VerticalAlignment.Center
                };
                c.RailHost.Children.Add(track);
                c.RailHost.Children.Add(arrow);
            }
            else if (rail == RailKind.Broken)
            {
                Line dash = CreateDashedRailLine(c.RailHost, "#DC2626");
                var badge = new Border
                {
                    Width = 18,
                    Height = 18,
                    CornerRadius = new CornerRadius(9),
                    Background = BrushFrom("#FEF2F2"),
                    BorderBrush = BrushFrom("#DC2626"),
                    BorderThickness = new Thickness(1.5),
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                badge.Child = new Path
                {
                    Data = Geometry.Parse("M 0,0 L 6,6 M 6,0 L 0,6"),
                    Stroke = BrushFrom("#DC2626"),
                    StrokeThickness = 1.6,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                c.RailHost.Children.Add(dash);
                c.RailHost.Children.Add(badge);
            }
            else if (rail == RailKind.Warn)
            {
                c.RailHost.Children.Add(CreateDashedRailLine(c.RailHost, "#D97706"));
            }
            else
            {
                c.RailHost.Children.Add(CreateDashedRailLine(c.RailHost, "#CBD5E1"));
            }
        }

        private static Line CreateDashedRailLine(Grid host, string hex)
        {
            var line = new Line
            {
                X1 = 0,
                Y1 = 9,
                Y2 = 9,
                Stroke = BrushFrom(hex),
                StrokeThickness = 1.8,
                StrokeDashArray = new DoubleCollection { 2.5, 2.2 },
                VerticalAlignment = VerticalAlignment.Center
            };
            line.SetBinding(Line.X2Property, new System.Windows.Data.Binding("ActualWidth") { Source = host });
            return line;
        }

        private static ExitPolicy SafeLoadExitPolicy()
        {
            try { return ExitPolicyStore.Load(); }
            catch (Exception) { return ExitPolicy.CreateDefault(); }
        }

        private static SolidColorBrush BrushFrom(string hex)
        {
            return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
        }
    }
}
