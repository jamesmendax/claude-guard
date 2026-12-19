using System;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;

namespace ClaudeGuardNative
{
    internal sealed class DesktopHygienePage : Grid
    {
        private readonly TextBlock titleText = new TextBlock();
        private readonly TextBlock subtitleText = new TextBlock();

        private readonly TextBlock keyDataDir = new TextBlock();
        private readonly TextBlock valDataDirMain = new TextBlock();
        private readonly TextBlock valDataDirSub = new TextBlock();

        private readonly TextBlock keyMcp = new TextBlock();
        private readonly TextBlock valMcp = new TextBlock();

        private readonly TextBlock keyStartup = new TextBlock();
        private readonly TextBlock valStartup = new TextBlock();

        private readonly TextBlock keyBackup = new TextBlock();
        private readonly ComboBox backupCombo = new ComboBox();
        private readonly Button restoreBtn = new Button();

        private readonly TextBlock startupTipTitle = new TextBlock();
        private readonly TextBlock startupTipBody = new TextBlock();

        private readonly Button refreshBtn = new Button();
        private readonly Button startupBtn = new Button();
        private readonly Button openFolderBtn = new Button();
        private readonly Button quarantineBtn = new Button();

        private readonly Func<DesktopHygieneReport> scanReport;
        private DesktopHygieneReport currentReport;
        private string scanError;

        internal event Action HygieneChanged;

        private readonly StackPanel body;

        internal DesktopHygienePage()
            : this(DesktopHygiene.Scan)
        {
        }

        internal DesktopHygienePage(Func<DesktopHygieneReport> scanReport)
        {
            this.scanReport = scanReport;
            Margin = new Thickness(32, 24, 30, 18);
            body = PageLayout.CreateBody(this);

            BuildHeader();
            BuildSpecCard();
            BuildTipBox();
            BuildDock();

            ApplyLocalization();
            RefreshScan();
        }

        private void BuildHeader()
        {
            var header = new StackPanel { Margin = new Thickness(0, 0, 0, 14) };
            titleText.FontSize = 28;
            titleText.FontWeight = FontWeights.Bold;
            titleText.Foreground = BrushFrom("#171A1A");
            titleText.TextWrapping = TextWrapping.Wrap;
            subtitleText.FontSize = 13.5;
            subtitleText.Foreground = BrushFrom("#5E6363");
            subtitleText.Margin = new Thickness(0, 3, 0, 0);
            subtitleText.TextWrapping = TextWrapping.Wrap;
            header.Children.Add(titleText);
            header.Children.Add(subtitleText);
            body.Children.Add(header);
        }

        private void BuildSpecCard()
        {
            var card = new Border
            {
                Background = BrushFrom("#FFFFFF"),
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = new Thickness(0, 1, 0, 1),
                CornerRadius = new CornerRadius(0),
                Margin = new Thickness(0, 0, 0, 14)
            };

            var stack = new StackPanel();

            // Row 1: Data directories
            var r1Val = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            valDataDirMain.TextWrapping = valDataDirSub.TextWrapping = TextWrapping.Wrap;
            valDataDirMain.TextAlignment = valDataDirSub.TextAlignment = TextAlignment.Right;
            valMcp.TextWrapping = valStartup.TextWrapping = TextWrapping.Wrap;
            valDataDirMain.FontSize = 13.5;
            valDataDirMain.FontWeight = FontWeights.Medium;
            valDataDirMain.Foreground = BrushFrom("#171A1A");
            valDataDirSub.FontSize = 12;
            valDataDirSub.Foreground = BrushFrom("#5E6363");
            valDataDirSub.Margin = new Thickness(0, 2, 0, 0);
            r1Val.Children.Add(valDataDirMain);
            r1Val.Children.Add(valDataDirSub);
            stack.Children.Add(WrapRow(1, keyDataDir, r1Val, false));

            // Row 2: MCP config
            valMcp.FontSize = 13.5;
            valMcp.FontWeight = FontWeights.Medium;
            valMcp.TextAlignment = TextAlignment.Right;
            valMcp.HorizontalAlignment = HorizontalAlignment.Right;
            valMcp.VerticalAlignment = VerticalAlignment.Center;
            stack.Children.Add(WrapRow(2, keyMcp, valMcp, false));

            // Row 3: Startup check
            valStartup.FontSize = 13.5;
            valStartup.FontWeight = FontWeights.Medium;
            valStartup.TextAlignment = TextAlignment.Right;
            valStartup.HorizontalAlignment = HorizontalAlignment.Right;
            valStartup.VerticalAlignment = VerticalAlignment.Center;
            stack.Children.Add(WrapRow(3, keyStartup, valStartup, false));

            // Row 4: Restorable backup picker + Restore button
            var backupRight = new WrapPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
            backupCombo.SetResourceReference(StyleProperty, "CleanComboBoxStyle");
            AutomationProperties.SetLabeledBy(backupCombo, keyBackup);
            backupCombo.Width = 264;
            backupCombo.FontFamily = new FontFamily("Cascadia Mono, Consolas, Segoe UI");
            backupCombo.Margin = new Thickness(0, 0, 8, 0);
            backupCombo.SelectionChanged += delegate
            {
                var selection = backupCombo.SelectedItem as BackupDisplayItem;
                backupCombo.ToolTip = selection == null ? null : selection.FullPath;
            };

            restoreBtn.SetResourceReference(StyleProperty, "SmallSecondaryButtonStyle");
            restoreBtn.Click += delegate { RestoreSelected(); };

            backupRight.Children.Add(backupCombo);
            backupRight.Children.Add(restoreBtn);
            stack.Children.Add(WrapRow(4, keyBackup, backupRight, true));

            card.Child = stack;
            body.Children.Add(card);
        }

        private static Border WrapRow(int index, TextBlock keyBlock, UIElement rightElement, bool isLast)
        {
            var border = new Border
            {
                Padding = new Thickness(0, 14, 0, 14),
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = isLast ? new Thickness(0) : new Thickness(0, 0, 0, 1)
            };
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(274) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            keyBlock.FontSize = 13.5;
            keyBlock.Foreground = BrushFrom("#404545");
            keyBlock.VerticalAlignment = VerticalAlignment.Center;
            keyBlock.Margin = new Thickness(33, 0, 14, 0);
            keyBlock.TextWrapping = TextWrapping.Wrap;
            grid.Children.Add(PageLayout.Number(index));
            Grid.SetColumn(keyBlock, 0);
            grid.Children.Add(keyBlock);

            Grid.SetColumn(rightElement, 1);
            grid.Children.Add(rightElement);

            border.Child = grid;
            return border;
        }

        private void BuildTipBox()
        {
            var box = new Border
            {
                Background = BrushFrom("#F5F6F3"),
                BorderBrush = BrushFrom("#D8DCDB"),
                BorderThickness = new Thickness(0, 1, 0, 1),
                CornerRadius = new CornerRadius(0),
                Padding = new Thickness(14, 11, 14, 11)
            };
            var stack = new StackPanel();
            startupTipTitle.FontSize = 12;
            startupTipTitle.FontWeight = FontWeights.SemiBold;
            startupTipTitle.Foreground = BrushFrom("#171A1A");
            startupTipTitle.TextWrapping = TextWrapping.Wrap;
            startupTipBody.FontSize = 12;
            startupTipBody.Foreground = BrushFrom("#404545");
            startupTipBody.TextWrapping = TextWrapping.Wrap;
            startupTipBody.LineHeight = 18;
            startupTipBody.Margin = new Thickness(0, 3, 0, 0);
            stack.Children.Add(startupTipTitle);
            stack.Children.Add(startupTipBody);
            box.Child = stack;

            body.Children.Add(box);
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
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new WrapPanel { Orientation = Orientation.Horizontal };
            refreshBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            refreshBtn.Margin = new Thickness(0, 0, 8, 0);
            refreshBtn.Click += delegate { RefreshScan(); };

            startupBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            startupBtn.Margin = new Thickness(0, 0, 8, 0);
            startupBtn.Click += delegate { OpenTarget("ms-settings:startupapps"); };

            openFolderBtn.SetResourceReference(StyleProperty, "SecondaryButtonStyle");
            openFolderBtn.Click += delegate { OpenBackupFolder(); };

            left.Children.Add(refreshBtn);
            left.Children.Add(startupBtn);
            left.Children.Add(openFolderBtn);
            Grid.SetColumn(left, 0);
            grid.Children.Add(left);

            quarantineBtn.SetResourceReference(StyleProperty, "PrimaryButtonStyle");
            quarantineBtn.Click += delegate { RunQuarantine(); };
            Grid.SetColumn(quarantineBtn, 2);
            grid.Children.Add(quarantineBtn);

            dock.Child = grid;
            Grid.SetRow(dock, 1);
            Children.Add(dock);
        }

        internal void ApplyLocalization()
        {
            titleText.Text = UiStrings.T("Claude Desktop cleanup", "Claude Desktop 清理");
            subtitleText.Text = UiStrings.T(
                "Archive cookies, cache and session logs for later restore. Guard leaves the MCP configuration file in place.",
                "归档 Cookie、缓存和会话日志，之后可从备份还原。MCP 配置文件会保留在原处。");

            keyDataDir.Text = UiStrings.T("Desktop data folders", "桌面端数据目录");
            keyMcp.Text = "claude_desktop_config.json";
            keyStartup.Text = UiStrings.T("Start Claude Desktop at sign-in", "登录 Windows 时启动 Claude Desktop");
            keyBackup.Text = UiStrings.T("Available backups", "可还原的备份");

            restoreBtn.Content = UiStrings.T("Restore…", "还原…");
            startupTipTitle.Text = UiStrings.T("Which app starts at sign-in?", "登录时启动的是哪个程序？");
            startupTipBody.Text = UiStrings.T(
                "This check covers Claude Desktop. Starting Guard in the system tray does not start Claude Desktop or begin monitoring a session.",
                "这里只检查 Claude Desktop 的自启设置。Guard 随 Windows 启动并显示在托盘时，不会自动打开 Claude Desktop，也不代表已有会话受到保护。");

            refreshBtn.Content = UiStrings.T("Rescan", "刷新扫描");
            startupBtn.Content = UiStrings.T("Windows Startup apps", "Windows 启动应用");
            openFolderBtn.Content = UiStrings.T("Backup folder", "打开备份目录");
            quarantineBtn.Content = UiStrings.T("Archive data (keep MCP)…", "归档清理（保留 MCP）…");

            RenderReport();
        }

        internal void RefreshScan()
        {
            try
            {
                currentReport = scanReport();
                scanError = null;
                RenderReport();
            }
            catch (Exception error)
            {
                currentReport = null;
                scanError = error.Message;
                RenderReport();
            }
        }

        private void RenderReport()
        {
            if (currentReport == null)
            {
                string unavailable = UiStrings.T("Unavailable", "暂无结果");
                valDataDirMain.Text = scanError == null ? unavailable : UiStrings.T("Scan failed", "扫描失败");
                valDataDirMain.Foreground = BrushFrom(scanError == null ? "#5E6363" : "#C92C1A");
                valDataDirSub.Text = scanError ?? "";
                valMcp.Text = valStartup.Text = unavailable;
                valMcp.Foreground = valStartup.Foreground = BrushFrom("#5E6363");
                RenderBackups();
                quarantineBtn.IsEnabled = false;
                return;
            }

            int existingDirs = 0;
            int cleanableCount = 0;
            bool anyMcp = false;
            string dirKinds = "";
            foreach (DesktopDataLocation loc in currentReport.Locations)
            {
                if (loc.Exists)
                {
                    existingDirs++;
                    if (dirKinds.Length > 0) dirKinds += " + ";
                    dirKinds += loc.Kind;
                    cleanableCount += loc.CleanableItems.Length;
                    if (loc.HasMcpConfig) anyMcp = true;
                }
            }

            if (existingDirs == 0)
            {
                valDataDirMain.Text = UiStrings.T("Not detected", "未检测到安装目录");
                valDataDirMain.Foreground = BrushFrom("#5E6363");
                valDataDirSub.Text = UiStrings.T("(Classic & Store MSIX checked)", "(已扫描 Classic 与 Store MSIX)");
            }
            else if (cleanableCount == 0)
            {
                valDataDirMain.Text = UiStrings.T("Clean (0 items)", "已洁净（0 项残留）");
                valDataDirMain.Foreground = BrushFrom("#166149");
                valDataDirSub.Text = "(" + dirKinds + ")";
            }
            else
            {
                valDataDirMain.Text = UiStrings.T(cleanableCount + " cleanable items", cleanableCount + " 项可清理");
                valDataDirMain.Foreground = BrushFrom("#171A1A");
                valDataDirSub.Text = "(" + DesktopHygiene.FormatBytes(currentReport.TotalCleanableBytes) + " · " + dirKinds + ")";
            }

            if (anyMcp)
            {
                valMcp.Text = UiStrings.T("Detected · preserved during cleanup", "已检测到，清理时保留");
                valMcp.Foreground = BrushFrom("#166149");
            }
            else
            {
                valMcp.Text = UiStrings.T("Not found · excluded from cleanup", "未检测到，清理时始终跳过");
                valMcp.Foreground = BrushFrom("#5E6363");
            }

            if (currentReport.HasAutoStartEnabled)
            {
                valStartup.Text = UiStrings.T("Enabled. Review in Windows Startup apps.", "已启用。可在 Windows 启动应用中查看。");
                valStartup.Foreground = BrushFrom("#9C540C");
            }
            else
            {
                valStartup.Text = UiStrings.T("Disabled", "未启用");
                valStartup.Foreground = BrushFrom("#166149");
            }

            RenderBackups();
            quarantineBtn.IsEnabled = cleanableCount > 0;
        }

        private void RenderBackups()
        {
            var previous = backupCombo.SelectedItem as BackupDisplayItem;
            int selectedIndex = 0;
            backupCombo.Items.Clear();
            if (currentReport != null)
            {
                foreach (string backupPath in currentReport.Backups)
                {
                    if (previous != null && String.Equals(backupPath, previous.FullPath, StringComparison.OrdinalIgnoreCase))
                        selectedIndex = backupCombo.Items.Count;
                    backupCombo.Items.Add(new BackupDisplayItem(backupPath));
                }
            }

            if (backupCombo.Items.Count > 0)
            {
                backupCombo.FontFamily = new FontFamily("Cascadia Mono, Consolas, Segoe UI");
                backupCombo.SelectedIndex = selectedIndex;
                backupCombo.IsEnabled = true;
                restoreBtn.IsEnabled = true;
            }
            else
            {
                backupCombo.FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI");
                backupCombo.Items.Add(currentReport == null
                    ? UiStrings.T("Unavailable", "暂无结果")
                    : UiStrings.T("No backups yet", "暂无归档备份"));
                backupCombo.SelectedIndex = 0;
                backupCombo.IsEnabled = false;
                restoreBtn.IsEnabled = false;
            }
        }

        private void RunQuarantine()
        {
            if (currentReport == null)
                return;

            MessageBoxResult confirm = MessageBox.Show(
                UiStrings.T(
                    "Move Claude Desktop cache, cookies, sessions, and logs into a restorable quarantine backup?\n\n" +
                    "- Make sure Claude Desktop is fully closed first.\n" +
                    "- claude_desktop_config.json (MCP settings) will NOT be touched.",
                    "确定将 Claude Desktop 的缓存、Cookie、会话与日志移入可还原的备份区？\n\n" +
                    "- 请先确保 Claude Desktop 已完全关闭。\n" +
                    "- claude_desktop_config.json（MCP 配置）将强制保留，不会被修改或移动。"),
                "Claude Guard",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question,
                MessageBoxResult.No);
            if (confirm != MessageBoxResult.Yes)
                return;

            try
            {
                Process[] running = Process.GetProcessesByName("Claude");
                try
                {
                    if (running.Length > 0)
                    {
                        MessageBox.Show(
                            UiStrings.T(
                                "Claude Desktop appears to be running. Stop Claude Desktop first before quarantining data.",
                                "检测到 Claude 进程仍在运行，请先关闭 Claude Desktop（或在总览页点击「停止 Claude」）后再清理。"),
                            "Claude Guard",
                            MessageBoxButton.OK,
                            MessageBoxImage.Warning);
                        return;
                    }
                }
                finally
                {
                    foreach (Process p in running) p.Dispose();
                }

                QuarantineResult result = DesktopHygiene.Quarantine(currentReport);
                MessageBox.Show(result.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Information);
                RefreshScan();
                if (HygieneChanged != null) HygieneChanged();
            }
            catch (QuarantineInterruptedException error)
            {
                bool hasBackup = !String.IsNullOrEmpty(error.BackupDirectory);
                string message = hasBackup
                    ? UiStrings.T("Quarantine stopped. Items already saved are available in the restore list.",
                        "隔离已停止。已保存的项目仍可从恢复列表找回。")
                    : UiStrings.T("Quarantine stopped before any items were saved.", "隔离已停止，尚未保存任何项目。");
                RefreshScan();
                if (hasBackup && HygieneChanged != null) HygieneChanged();
                MessageBox.Show(message + "\n\n" + error.InnerException.Message,
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch (Exception error)
            {
                MessageBox.Show(error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                RefreshScan();
            }
        }

        private void RestoreSelected()
        {
            var item = backupCombo.SelectedItem as BackupDisplayItem;
            if (item == null)
                return;

            MessageBoxResult confirm = MessageBox.Show(
                UiStrings.T(
                    "Restore quarantined Claude Desktop items from this backup?\n" + item.FullPath + "\n\nClose Claude Desktop first. Restore stops if an item already exists.",
                    "确定从以下备份还原 Claude Desktop 缓存与会话？\n" + item.FullPath + "\n\n请先关闭 Claude Desktop。若目标位置已有同名文件或文件夹，还原会停止。"),
                "Claude Guard",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question,
                MessageBoxResult.No);
            if (confirm != MessageBoxResult.Yes)
                return;

            try
            {
                int count = DesktopHygiene.Restore(item.FullPath);
                MessageBox.Show(
                    UiStrings.T("Restored " + count + " item(s) cleanly.", "已成功还原 " + count + " 个文件/目录。"),
                    "Claude Guard",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                RefreshScan();
                if (HygieneChanged != null) HygieneChanged();
            }
            catch (RestoreConflictException error)
            {
                MessageBox.Show(
                    UiStrings.T(
                        error.Message + "\n\nMove the existing item to a safe location before retrying.",
                        "目标位置已有同名文件或文件夹，还原已停止。\n" + error.DestinationPath +
                        "\n本次已还原 " + error.RestoredCount + " 项。其余内容仍保存在备份中。" +
                        "\n\n请将现有项目移到安全的位置，再试一次。"),
                    "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                RefreshScan();
                if (error.RestoredCount > 0 && HygieneChanged != null) HygieneChanged();
            }
            catch (Exception error)
            {
                MessageBox.Show(error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
                RefreshScan();
            }
        }

        private static void OpenBackupFolder()
        {
            string root = DesktopHygiene.DefaultQuarantineRoot;
            try
            {
                Directory.CreateDirectory(root);
                OpenTarget(root);
            }
            catch (Exception error)
            {
                MessageBox.Show(error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private static void OpenTarget(string target)
        {
            try
            {
                using (Process p = Process.Start(new ProcessStartInfo(target) { UseShellExecute = true }))
                {
                }
            }
            catch (Exception error)
            {
                MessageBox.Show(error.Message, "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private sealed class BackupDisplayItem
        {
            internal readonly string FullPath;
            private readonly string displayName;

            internal BackupDisplayItem(string fullPath)
            {
                FullPath = fullPath;
                displayName = Path.GetFileName(fullPath);
            }

            public override string ToString()
            {
                return displayName;
            }
        }

        private static SolidColorBrush BrushFrom(string hex)
        {
            return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
        }
    }
}
