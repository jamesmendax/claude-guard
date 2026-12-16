using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;

namespace ClaudeGuardNative
{
    internal sealed class SystemMaintenancePage : Grid
    {
        private sealed class ZoneChoice
        {
            internal readonly string Id;
            private readonly string label;

            internal ZoneChoice(string id, string label)
            {
                Id = id;
                this.label = label;
            }

            public override string ToString()
            {
                return label;
            }
        }

        private readonly TextBlock titleText = new TextBlock();
        private readonly TextBlock subtitleText = new TextBlock();

        private readonly TextBlock fwTitle = new TextBlock();
        private readonly TextBlock fwSub = new TextBlock();
        private readonly Button fwRefreshBtn = new Button();
        private readonly Button fwRemoveBtn = new Button();

        private readonly TextBlock shortcutTitle = new TextBlock();
        private readonly TextBlock shortcutSub = new TextBlock();
        private readonly Button shortcutBtn = new Button();

        private readonly TextBlock taskTitle = new TextBlock();
        private readonly TextBlock taskSub = new TextBlock();
        private readonly Button taskInstallBtn = new Button();
        private readonly Button taskDisableBtn = new Button();

        private readonly TextBlock netTitle = new TextBlock();
        private readonly TextBlock netSub = new TextBlock();
        private readonly ComboBox zoneCombo = new ComboBox();
        private readonly Button regionBtn = new Button();
        private readonly Button dnsBtn = new Button();

        private readonly TextBlock diagTitle = new TextBlock();
        private readonly TextBlock diagSub = new TextBlock();
        private readonly Button verifyPkgBtn = new Button();
        private readonly Button openLogsBtn = new Button();
        private readonly Button exportDiagBtn = new Button();

        private readonly TextBlock footerMeta = new TextBlock();
        private readonly Button uninstallBtn = new Button();
        private readonly Button limitationsBtn = new Button();

        private bool suppressZoneEvent;
        private string selectedZoneId;
        private GuardResult lastResult;

        internal event Action RefreshFirewallRequested;
        internal event Action RemoveFirewallRulesRequested;
        internal event Action CreateShortcutRequested;
        internal event Action InstallRefreshTaskRequested;
        internal event Action DisableRefreshTaskRequested;
        internal event Action<string> SessionTimeZoneChanged;
        internal event Action OpenRegionalRequested;
        internal event Action OpenDnsRequested;
        internal event Action VerifyPackageRequested;
        internal event Action OpenLogsFolderRequested;
        internal event Action ExportDiagnosticsRequested;
        internal event Action UninstallRequested;
        internal event Action ShowLimitationsRequested;

        internal SystemMaintenancePage()
        {
            Margin = new Thickness(35, 27, 36, 18);
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Header
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 1: Spec Card
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Dock

            BuildHeader();
            BuildMaintenanceCard();
            BuildDock();

            ApplyLocalization();
        }

        private void BuildHeader()
        {
            var stack = new StackPanel { Margin = new Thickness(0, 0, 0, 14) };
            titleText.FontSize = 28;
            titleText.FontWeight = FontWeights.Bold;
            titleText.Foreground = BrushFrom("#171A1A");
            subtitleText.TextWrapping = TextWrapping.Wrap;
            subtitleText.FontSize = 13.5;
            subtitleText.Foreground = BrushFrom("#5E6363");
            subtitleText.Margin = new Thickness(0, 3, 0, 0);
            stack.Children.Add(titleText);
            stack.Children.Add(subtitleText);
            Grid.SetRow(stack, 0);
            Children.Add(stack);
        }

        private void BuildMaintenanceCard()
        {
            var card = new Border
            {
                Background = BrushFrom("#FFFFFF"),
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = new Thickness(0, 1, 0, 1),
                CornerRadius = new CornerRadius(0),
                VerticalAlignment = VerticalAlignment.Top
            };

            var stack = new StackPanel();

            // Row 1: Firewall rules
            var fwBtns = new WrapPanel();
            fwRefreshBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            fwRefreshBtn.Margin = new Thickness(0, 3, 8, 3);
            fwRefreshBtn.Click += delegate { if (RefreshFirewallRequested != null) RefreshFirewallRequested(); };
            fwRemoveBtn.SetResourceReference(StyleProperty, "SmallDangerOutlineButtonStyle");
            fwRemoveBtn.Margin = new Thickness(0, 3, 0, 3);
            fwRemoveBtn.Click += delegate { if (RemoveFirewallRulesRequested != null) RemoveFirewallRulesRequested(); };
            fwBtns.Children.Add(fwRefreshBtn);
            fwBtns.Children.Add(fwRemoveBtn);
            stack.Children.Add(BuildActionRow(1, fwTitle, fwSub, fwBtns, false));

            // Row 2: Guarded Desktop shortcut
            shortcutBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            shortcutBtn.Click += delegate { if (CreateShortcutRequested != null) CreateShortcutRequested(); };
            stack.Children.Add(BuildActionRow(2, shortcutTitle, shortcutSub, shortcutBtn, false));

            // Row 3: Scheduled refresh task
            var taskBtns = new WrapPanel();
            taskInstallBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            taskInstallBtn.Margin = new Thickness(0, 3, 8, 3);
            taskInstallBtn.Click += delegate { if (InstallRefreshTaskRequested != null) InstallRefreshTaskRequested(); };
            taskDisableBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            taskDisableBtn.Margin = new Thickness(0, 3, 0, 3);
            taskDisableBtn.Click += delegate { if (DisableRefreshTaskRequested != null) DisableRefreshTaskRequested(); };
            taskBtns.Children.Add(taskInstallBtn);
            taskBtns.Children.Add(taskDisableBtn);
            stack.Children.Add(BuildActionRow(3, taskTitle, taskSub, taskBtns, false));

            // Row 4: Session timezone + Region + Encrypted DNS
            var netControls = new WrapPanel();
            zoneCombo.SetResourceReference(StyleProperty, "CleanComboBoxStyle");
            zoneCombo.Width = 172;
            zoneCombo.Margin = new Thickness(0, 3, 8, 3);
            zoneCombo.SetBinding(ToolTipProperty, new System.Windows.Data.Binding("SelectedItem") { Source = zoneCombo });
            zoneCombo.SelectionChanged += delegate
            {
                if (suppressZoneEvent)
                    return;
                var choice = zoneCombo.SelectedItem as ZoneChoice;
                selectedZoneId = choice == null ? null : choice.Id;
                if (SessionTimeZoneChanged != null)
                    SessionTimeZoneChanged(selectedZoneId);
            };
            regionBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            regionBtn.Margin = new Thickness(0, 3, 8, 3);
            regionBtn.Click += delegate { if (OpenRegionalRequested != null) OpenRegionalRequested(); };
            dnsBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            dnsBtn.Margin = new Thickness(0, 3, 0, 3);
            dnsBtn.Click += delegate { if (OpenDnsRequested != null) OpenDnsRequested(); };
            netControls.Children.Add(zoneCombo);
            netControls.Children.Add(regionBtn);
            netControls.Children.Add(dnsBtn);
            stack.Children.Add(BuildActionRow(4, netTitle, netSub, netControls, false));

            // Row 5: Diagnostics & Package verification
            var diagBtns = new WrapPanel();
            verifyPkgBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            verifyPkgBtn.Margin = new Thickness(0, 3, 8, 3);
            verifyPkgBtn.Click += delegate { if (VerifyPackageRequested != null) VerifyPackageRequested(); };
            openLogsBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            openLogsBtn.Margin = new Thickness(0, 3, 8, 3);
            openLogsBtn.Click += delegate { if (OpenLogsFolderRequested != null) OpenLogsFolderRequested(); };
            exportDiagBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            exportDiagBtn.Margin = new Thickness(0, 3, 0, 3);
            exportDiagBtn.Click += delegate { if (ExportDiagnosticsRequested != null) ExportDiagnosticsRequested(); };
            diagBtns.Children.Add(verifyPkgBtn);
            diagBtns.Children.Add(openLogsBtn);
            diagBtns.Children.Add(exportDiagBtn);
            stack.Children.Add(BuildActionRow(5, diagTitle, diagSub, diagBtns, true));

            card.Child = stack;

            var scroller = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = card
            };
            Grid.SetRow(scroller, 1);
            Children.Add(scroller);
        }

        private static Border BuildActionRow(int index, TextBlock title, TextBlock sub, UIElement rightActions, bool isLast)
        {
            var border = new Border
            {
                Padding = new Thickness(0, 14, 0, 14),
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = isLast ? new Thickness(0) : new Thickness(0, 0, 0, 1)
            };
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(54, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(46, GridUnitType.Star) });

            grid.Children.Add(PageLayout.Number(index));
            var left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(33, 0, 14, 0) };
            title.FontSize = 14.5;
            title.FontWeight = FontWeights.SemiBold;
            title.Foreground = BrushFrom("#171A1A");
            sub.FontSize = 12;
            sub.Foreground = BrushFrom("#5E6363");
            sub.Margin = new Thickness(0, 2, 0, 0);
            title.TextWrapping = sub.TextWrapping = TextWrapping.Wrap;
            left.Children.Add(title);
            left.Children.Add(sub);
            Grid.SetColumn(left, 0);
            grid.Children.Add(left);

            var wrap = new ContentPresenter
            {
                Content = rightActions,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(wrap, 1);
            grid.Children.Add(wrap);

            border.Child = grid;
            return border;
        }

        private void BuildDock()
        {
            var dock = new Border
            {
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(0, 12, 0, 0)
            };
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            footerMeta.TextWrapping = TextWrapping.Wrap;
            footerMeta.FontSize = 12;
            footerMeta.Foreground = BrushFrom("#5E6363");
            footerMeta.VerticalAlignment = VerticalAlignment.Center;
            footerMeta.Margin = new Thickness(0, 0, 16, 0);
            Grid.SetColumn(footerMeta, 0);
            grid.Children.Add(footerMeta);

            var right = new StackPanel { Orientation = Orientation.Horizontal };
            uninstallBtn.SetResourceReference(StyleProperty, "GhostButtonStyle");
            uninstallBtn.Margin = new Thickness(0, 0, 6, 0);
            uninstallBtn.Click += delegate { if (UninstallRequested != null) UninstallRequested(); };

            limitationsBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            limitationsBtn.Click += delegate { if (ShowLimitationsRequested != null) ShowLimitationsRequested(); };

            right.Children.Add(uninstallBtn);
            right.Children.Add(limitationsBtn);
            Grid.SetColumn(right, 1);
            grid.Children.Add(right);

            dock.Child = grid;
            Grid.SetRow(dock, 2);
            Children.Add(dock);
        }

        private void PopulateTimeZones()
        {
            suppressZoneEvent = true;
            zoneCombo.Items.Clear();
            zoneCombo.Items.Add(new ZoneChoice(null, UiStrings.T("Keep current zone", "保持当前时区")));
            int autoIdx = zoneCombo.Items.Add(new ZoneChoice("Auto", UiStrings.T("Auto-match exit", "自动匹配出口时区")));
            int selectedIdx = selectedZoneId == "Auto" ? autoIdx : 0;
            foreach (TimeZoneInfo tz in TimeZoneInfo.GetSystemTimeZones())
            {
                int idx = zoneCombo.Items.Add(new ZoneChoice(tz.Id, tz.DisplayName));
                if (tz.Id == selectedZoneId)
                    selectedIdx = idx;
            }
            zoneCombo.SelectedIndex = selectedIdx;
            suppressZoneEvent = false;
        }

        internal void SetBusy(bool busy)
        {
            fwRefreshBtn.IsEnabled = !busy && (lastResult == null || lastResult.Firewall != "Setup required" ||
                lastResult.CanConfigure || GuardEngine.NeedsFirewallApproval(lastResult));
            bool portable = String.Equals(System.IO.Path.GetFileName(GuardEngine.FindSiblingConsole()),
                "ClaudeGuardNativeConsole-" + GuardEngine.VersionText + "-x64.exe", StringComparison.OrdinalIgnoreCase);
            fwRemoveBtn.IsEnabled = !busy;
            shortcutBtn.IsEnabled = !busy;
            taskInstallBtn.IsEnabled = !busy && portable;
            taskDisableBtn.IsEnabled = !busy;
            zoneCombo.IsEnabled = !busy;
            uninstallBtn.IsEnabled = !busy && portable;
        }

        internal void UpdateStatus(GuardResult result)
        {
            lastResult = result;
            RefreshDynamicSubtitles();
        }

        internal void ApplyLocalization()
        {
            titleText.Text = UiStrings.T("System and maintenance", "系统与维护");
            subtitleText.Text = UiStrings.T(
                "Manage firewall rules, startup and maintenance. Use the portable copy to install or uninstall.",
                "管理防火墙规则、启动项目和维护选项。请使用便携版安装或卸载。");

            fwTitle.Text = UiStrings.T("Windows Firewall outbound rules", "Windows 防火墙出站规则");
            fwRemoveBtn.Content = UiStrings.T("Remove rules…", "移除规则…");

            shortcutTitle.Text = UiStrings.T("Guarded Desktop shortcut", "Claude Desktop 受保护的启动捷径");
            shortcutSub.Text = UiStrings.T(
                "The shortcut checks the VPN route and exit before starting Claude Desktop.",
                "使用此快捷方式时，Guard 会先核验 VPN 路由和公网出口，再启动 Claude Desktop。");
            shortcutBtn.Content = UiStrings.T("Create shortcut", "建立捷径");

            taskTitle.Text = UiStrings.T("Scheduled background refresh", "后台定时刷新");
            taskInstallBtn.Content = UiStrings.T("Install & enable", "安装并启用");
            taskDisableBtn.Content = UiStrings.T("Disable task", "关闭任务");

            netTitle.Text = UiStrings.T("Session time zone & system network", "会话临时时区与系统网络");
            AutomationProperties.SetName(zoneCombo, UiStrings.T("Session time zone", "会话时区"));
            netSub.Text = UiStrings.T(
                "Auto-match uses the verified exit time zone while Claude runs, then restores your previous zone.",
                "自动匹配会在 Claude 运行时使用已核验的出口时区，并在会话结束后恢复原时区。");
            regionBtn.Content = UiStrings.T("Region", "区域语言");
            dnsBtn.Content = UiStrings.T("Encrypted DNS", "加密 DNS");

            diagTitle.Text = UiStrings.T("Package verification & sanitized report", "安装包校验与脱敏诊断报告");
            diagSub.Text = UiStrings.T(
                "Verify SHA-256 checksums, inspect local event logs, or export an IPv4-masked report.",
                "校验安装包 SHA-256，或导出已隐藏完整 IPv4 的环境与策略诊断快照");
            verifyPkgBtn.Content = UiStrings.T("Verify SHA-256", "校验安装包");
            openLogsBtn.Content = UiStrings.T("Logs folder", "日志目录");
            exportDiagBtn.Content = UiStrings.T("Export report", "导出诊断报告");

            footerMeta.Text = "Claude Guard Native " + GuardEngine.DisplayVersion;
            uninstallBtn.Content = UiStrings.T("Uninstall...", "卸载程序");
            limitationsBtn.Content = UiStrings.T("Known scope & limits", "查看安全边界说明");

            PopulateTimeZones();
            RefreshDynamicSubtitles();
        }

        private void RefreshDynamicSubtitles()
        {
            bool adapterChanged = lastResult != null && lastResult.Firewall == "Setup required" &&
                lastResult.FirewallSetupReason == "AdapterChanged";
            bool approval = GuardEngine.NeedsFirewallApproval(lastResult);
            fwRefreshBtn.Content = approval ? UiStrings.T("Approve check…", "授权核验…")
                : adapterChanged ? UiStrings.T("Confirm VPN adapter…", "确认 VPN 网卡…")
                : UiStrings.T("Apply / Refresh…", "配置或刷新…");
            if (lastResult == null)
            {
                fwSub.Text = UiStrings.T("Blocks non-VPN adapters and public IPv6 for signed Claude binaries.", "为官方签名 Claude 程序封锁非 VPN 网卡 IPv4 及全部公网 IPv6");
                taskSub.Text = UiStrings.T("Syncs adapter blocklists at sign-in and every five minutes.", "登录时及每五分钟自动同步网卡封锁列表。");
                return;
            }

            if (String.Equals(lastResult.Firewall, "Effective blocks verified", StringComparison.OrdinalIgnoreCase))
            {
                fwSub.Text = UiStrings.T(
                    "Active · covering " + lastResult.BlockedAdapterCount + " non-VPN adapters + IPv6 (" + lastResult.ProtectedTargetCount + " targets).",
                    "已生效 · 覆盖 " + lastResult.BlockedAdapterCount + " 个非 VPN 网卡 IPv4 及全部公网 IPv6（" + lastResult.ProtectedTargetCount + " 个目标）");
            }
            else if (adapterChanged)
                fwSub.Text = UiStrings.T("The active VPN adapter differs from the saved adapter.",
                    "当前 VPN 网卡与 Guard 保存的网卡标识不同。");
            else if (approval)
                fwSub.Text = UiStrings.T("Windows approval is needed to read the rules.", "需要 Windows 授权才能读取规则。");
            else
                fwSub.Text = UiStrings.TranslateStatus(lastResult.Firewall);

            string taskStatus = UiStrings.TranslateStatus(lastResult.RefreshTaskState);
            taskSub.Text = UiStrings.T(
                "Syncs adapter blocklists at sign-in and every five minutes (current: " + taskStatus + ").",
                "登录时及每五分钟自动同步网卡封锁列表（当前：" + taskStatus + "）。");
        }

        private static SolidColorBrush BrushFrom(string hex)
        {
            return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
        }
    }
}
