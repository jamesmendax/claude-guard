using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;

namespace ClaudeGuardNative
{
    // The Orbit host supplies navigation, the title and the single viewport.
    // Each sheet measures its own rows using the available width in DIPs.
    internal static class OrbitDetailLayout
    {
        internal static StackPanel Body(Grid page)
        {
            var body = new StackPanel();
            page.VerticalAlignment = VerticalAlignment.Top;
            page.HorizontalAlignment = HorizontalAlignment.Stretch;
            page.Children.Add(body);
            return body;
        }

        internal static Border Card(bool tinted)
        {
            var border = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(16),
                Margin = new Thickness(0, 0, 0, 10),
                Padding = new Thickness(16, 12, 16, 12),
                Background = tinted ? new SolidColorBrush(Color.FromRgb(242, 248, 255)) : Brushes.White,
                BorderBrush = new SolidColorBrush(Color.FromRgb(222, 234, 249))
            };
            return border;
        }

        internal static void Intro(TextBlock summary)
        {
            summary.FontSize = 14;
            summary.SetResourceReference(TextBlock.ForegroundProperty, "Ink2Brush");
            summary.TextWrapping = TextWrapping.Wrap;
            summary.VerticalAlignment = VerticalAlignment.Center;
            summary.Margin = new Thickness(0, 0, 0, 10);
        }

        internal static Grid Pair(FrameworkElement first, FrameworkElement second, double share, double threshold)
        {
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(share, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(100 - share, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.Children.Add(first);
            grid.Children.Add(second);
            Action<bool> arrange = delegate(bool stacked)
            {
                Grid.SetColumnSpan(first, stacked ? 2 : 1);
                first.Margin = stacked ? new Thickness(0, 0, 0, 5) : new Thickness(0, 0, 14, 0);
                Grid.SetColumn(second, stacked ? 0 : 1);
                Grid.SetRow(second, stacked ? 1 : 0);
                Grid.SetColumnSpan(second, stacked ? 2 : 1);
            };
            arrange(false);
            grid.SizeChanged += delegate(object sender, SizeChangedEventArgs e)
            {
                if (e.WidthChanged) arrange(e.NewSize.Width < threshold);
            };
            return grid;
        }

        private static DataTemplate WrappedText(bool centered)
        {
            var text = new FrameworkElementFactory(typeof(TextBlock));
            text.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding());
            text.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
            text.SetValue(TextBlock.TextAlignmentProperty, centered ? TextAlignment.Center : TextAlignment.Left);
            if (!centered) text.SetValue(FrameworkElement.MaxWidthProperty, 325.0);
            return new DataTemplate { VisualTree = text };
        }

        internal static void Choice(ComboBox combo)
        {
            combo.SetResourceReference(FrameworkElement.StyleProperty, "CleanComboBoxStyle");
            combo.ItemTemplate = WrappedText(false);
            combo.FontSize = 13;
            combo.MinHeight = 34;
            combo.VerticalAlignment = VerticalAlignment.Center;
        }

        internal static void ButtonStyle(Button button, string style, string id)
        {
            button.SetResourceReference(FrameworkElement.StyleProperty, style);
            button.ContentTemplate = WrappedText(true);
            button.FontSize = 13.5;
            button.MinHeight = 34;
            button.MaxWidth = 260;
            button.Padding = new Thickness(12, 5, 12, 5);
            button.Margin = new Thickness(0, 3, 8, 3);
            button.VerticalAlignment = VerticalAlignment.Center;
            AutomationProperties.SetAutomationId(button, "Detail" + id);
        }
    }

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

        private readonly StackPanel body;

        internal SystemMaintenancePage()
        {
            body = OrbitDetailLayout.Body(this);

            BuildHeader();
            BuildMaintenanceCard();
            BuildDock();

            ApplyLocalization();
        }

        private void BuildHeader()
        {
            OrbitDetailLayout.Intro(subtitleText);
            body.Children.Add(subtitleText);
        }

        private void BuildMaintenanceCard()
        {
            var card = OrbitDetailLayout.Card(false);
            card.Padding = new Thickness(16, 2, 16, 2);
            var stack = new StackPanel();

            // Row 1: Firewall rules
            var fwBtns = new WrapPanel();
            OrbitDetailLayout.ButtonStyle(fwRefreshBtn, "SmallSecondaryButtonStyle", "FwRefresh");
            fwRefreshBtn.Click += delegate { if (RefreshFirewallRequested != null) RefreshFirewallRequested(); };
            OrbitDetailLayout.ButtonStyle(fwRemoveBtn, "SmallDangerOutlineButtonStyle", "FwRemove");
            fwRemoveBtn.Click += delegate { if (RemoveFirewallRulesRequested != null) RemoveFirewallRulesRequested(); };
            fwBtns.Children.Add(fwRefreshBtn);
            fwBtns.Children.Add(fwRemoveBtn);
            stack.Children.Add(BuildActionRow(1, fwTitle, fwSub, fwBtns, false));

            // Row 2: Guarded Desktop shortcut
            OrbitDetailLayout.ButtonStyle(shortcutBtn, "SmallSecondaryButtonStyle", "Shortcut");
            shortcutBtn.Click += delegate { if (CreateShortcutRequested != null) CreateShortcutRequested(); };
            stack.Children.Add(BuildActionRow(2, shortcutTitle, shortcutSub, shortcutBtn, false));

            // Row 3: Scheduled refresh task
            var taskBtns = new WrapPanel();
            OrbitDetailLayout.ButtonStyle(taskInstallBtn, "SmallSecondaryButtonStyle", "TaskInstall");
            taskInstallBtn.Click += delegate { if (InstallRefreshTaskRequested != null) InstallRefreshTaskRequested(); };
            OrbitDetailLayout.ButtonStyle(taskDisableBtn, "SmallSecondaryButtonStyle", "TaskDisable");
            taskDisableBtn.Click += delegate { if (DisableRefreshTaskRequested != null) DisableRefreshTaskRequested(); };
            taskBtns.Children.Add(taskInstallBtn);
            taskBtns.Children.Add(taskDisableBtn);
            stack.Children.Add(BuildActionRow(3, taskTitle, taskSub, taskBtns, false));

            // Row 4: Session timezone + Region + Encrypted DNS
            var netControls = new WrapPanel();
            OrbitDetailLayout.Choice(zoneCombo);
            zoneCombo.MinWidth = 180;
            zoneCombo.MaxWidth = 260;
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
            OrbitDetailLayout.ButtonStyle(regionBtn, "SmallSecondaryButtonStyle", "Region");
            regionBtn.Click += delegate { if (OpenRegionalRequested != null) OpenRegionalRequested(); };
            OrbitDetailLayout.ButtonStyle(dnsBtn, "SmallSecondaryButtonStyle", "Dns");
            dnsBtn.Click += delegate { if (OpenDnsRequested != null) OpenDnsRequested(); };
            netControls.Children.Add(zoneCombo);
            netControls.Children.Add(regionBtn);
            netControls.Children.Add(dnsBtn);
            stack.Children.Add(BuildActionRow(4, netTitle, netSub, netControls, false));

            // Row 5: Diagnostics & Package verification
            var diagBtns = new WrapPanel();
            OrbitDetailLayout.ButtonStyle(verifyPkgBtn, "SmallSecondaryButtonStyle", "VerifyPkg");
            verifyPkgBtn.Click += delegate { if (VerifyPackageRequested != null) VerifyPackageRequested(); };
            OrbitDetailLayout.ButtonStyle(openLogsBtn, "SmallSecondaryButtonStyle", "OpenLogs");
            openLogsBtn.Click += delegate { if (OpenLogsFolderRequested != null) OpenLogsFolderRequested(); };
            OrbitDetailLayout.ButtonStyle(exportDiagBtn, "SmallSecondaryButtonStyle", "ExportDiag");
            exportDiagBtn.Click += delegate { if (ExportDiagnosticsRequested != null) ExportDiagnosticsRequested(); };
            diagBtns.Children.Add(verifyPkgBtn);
            diagBtns.Children.Add(openLogsBtn);
            diagBtns.Children.Add(exportDiagBtn);
            stack.Children.Add(BuildActionRow(5, diagTitle, diagSub, diagBtns, true));

            card.Child = stack;
            body.Children.Add(card);
        }

        private static Border BuildActionRow(int index, TextBlock title, TextBlock sub, FrameworkElement rightActions, bool isLast)
        {
            var left = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            title.FontSize = 14.5;
            title.FontWeight = FontWeights.SemiBold;
            title.Foreground = BrushFrom("#102544");
            sub.FontSize = 13;
            sub.Foreground = BrushFrom("#415D7C");
            sub.Margin = new Thickness(0, 2, 0, 0);
            title.TextWrapping = sub.TextWrapping = TextWrapping.Wrap;
            left.Children.Add(title);
            left.Children.Add(sub);
            rightActions.VerticalAlignment = VerticalAlignment.Center;
            rightActions.HorizontalAlignment = HorizontalAlignment.Right;
            var row = OrbitDetailLayout.Pair(left, rightActions, 40, 535);
            AutomationProperties.SetAutomationId(row, "MaintenanceRow" + index);
            return new Border
            {
                Padding = new Thickness(0, 9, 0, 9),
                BorderBrush = BrushFrom("#DEEAF9"),
                BorderThickness = isLast ? new Thickness(0) : new Thickness(0, 0, 0, 1),
                Child = row
            };
        }

        private void BuildDock()
        {
            footerMeta.TextWrapping = TextWrapping.Wrap;
            footerMeta.FontSize = 12;
            footerMeta.Foreground = BrushFrom("#415D7C");
            footerMeta.VerticalAlignment = VerticalAlignment.Center;
            var right = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
            OrbitDetailLayout.ButtonStyle(uninstallBtn, "GhostButtonStyle", "Uninstall");
            uninstallBtn.Click += delegate { if (UninstallRequested != null) UninstallRequested(); };

            OrbitDetailLayout.ButtonStyle(limitationsBtn, "SecondaryButtonStyle", "Limitations");
            limitationsBtn.Click += delegate { if (ShowLimitationsRequested != null) ShowLimitationsRequested(); };

            right.Children.Add(uninstallBtn);
            right.Children.Add(limitationsBtn);
            body.Children.Add(OrbitDetailLayout.Pair(footerMeta, right, 36, 495));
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
            subtitleText.Text = UiStrings.T(
                "Manage firewall rules, startup and maintenance. Use the portable copy to install or uninstall.",
                "管理防火墙规则、启动项目和维护选项。请使用便携版安装或卸载。");

            fwTitle.Text = UiStrings.T("Outbound firewall rules", "防火墙出站规则");
            fwRemoveBtn.Content = UiStrings.T("Remove rules…", "移除规则…");

            shortcutTitle.Text = UiStrings.T("Guarded Desktop shortcut", "Claude Desktop 受保护的启动捷径");
            shortcutSub.Text = UiStrings.T(
                "Guard checks the route and exit before opening Claude Desktop.",
                "Guard 会先检查网络路径和出口，再打开 Claude Desktop。");
            shortcutBtn.Content = UiStrings.T("Create shortcut", "建立捷径");

            taskTitle.Text = UiStrings.T("Scheduled rule refresh", "定时更新防火墙规则");
            taskInstallBtn.Content = UiStrings.T("Install & enable", "安装并启用");
            taskDisableBtn.Content = UiStrings.T("Disable task", "关闭任务");

            netTitle.Text = UiStrings.T("Time zone and network", "时区与网络");
            AutomationProperties.SetName(zoneCombo, UiStrings.T("Session time zone", "会话时区"));
            netSub.Text = UiStrings.T(
                "Auto-match uses the verified exit time zone while Claude runs, then restores your previous zone.",
                "自动匹配会在 Claude 运行时使用已核验的出口时区，并在会话结束后恢复原时区。");
            regionBtn.Content = UiStrings.T("Region", "区域语言");
            dnsBtn.Content = UiStrings.T("Encrypted DNS", "加密 DNS");

            diagTitle.Text = UiStrings.T("Verification and reports", "核验与报告");
            diagSub.Text = UiStrings.T(
                "Verify the package, open local logs or export a report with masked IPv4 addresses.",
                "核验安装包、打开本机日志，或导出已隐藏完整 IPv4 地址的报告。");
            verifyPkgBtn.Content = UiStrings.T("Verify SHA-256", "核对 SHA-256");
            openLogsBtn.Content = UiStrings.T("Open logs", "打开日志");
            exportDiagBtn.Content = UiStrings.T("Export report", "导出报告");

            footerMeta.Text = "Claude Guard Native " + GuardEngine.DisplayVersion;
            uninstallBtn.Content = UiStrings.T("Uninstall...", "卸载程序");
            limitationsBtn.Content = UiStrings.T("Protection limits", "防护范围");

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
                taskTitle.ToolTip = null;
                fwSub.Text = UiStrings.T("Blocks non-VPN adapters and public IPv6 for signed Claude binaries.", "为官方签名 Claude 程序封锁非 VPN 网卡 IPv4 及全部公网 IPv6");
                taskSub.Text = UiStrings.T("Schedule status has not been checked.", "尚未检查定时任务状态。");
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
            taskSub.Text = UiStrings.T("Status · ", "状态 · ") + taskStatus;
            taskTitle.ToolTip = UiStrings.T(
                "When enabled, Guard refreshes the rules at sign-in and every five minutes.",
                "启用后，Guard 会在登录时更新规则，随后每五分钟更新一次。");
        }

        private static SolidColorBrush BrushFrom(string hex)
        {
            return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
        }
    }
}
