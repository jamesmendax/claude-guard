using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;
using System.Windows.Shapes;

namespace ClaudeGuardNative
{
    internal sealed class ExitPolicyPage : Grid
    {
        private enum ProbeNotice
        {
            None,
            PolicyMissing,
            PolicyDisabled,
            PolicyLoadFailed,
            PolicySaved,
            DraftChanged,
            InvalidDraft,
            Checking,
            CheckFailed
        }

        private readonly TextBlock subtitleText = new TextBlock();
        private readonly CheckBox enabledToggle = new CheckBox();

        private readonly TextBlock hostLabel = new TextBlock();
        private readonly TextBox hostBox = new TextBox();

        private readonly TextBlock countriesLabel = new TextBlock();
        private readonly TextBox countriesBox = new TextBox();

        private readonly TextBlock ipv4Label = new TextBlock();
        private readonly TextBox ipv4Box = new TextBox();
        private readonly TextBlock ipv4CountBadge = new TextBlock();

        private readonly TextBlock timingLabel = new TextBlock();
        private readonly TextBlock intervalPrefix = new TextBlock();
        private readonly TextBox intervalBox = new TextBox();
        private readonly TextBlock intervalHint = new TextBlock();

        private readonly TextBlock tolerancePrefix = new TextBlock();
        private readonly TextBox toleranceBox = new TextBox();
        private readonly TextBlock toleranceHint = new TextBlock();

        private readonly Ellipse probeLed = new Ellipse();
        private readonly TextBlock probeTitle = new TextBlock();
        private readonly TextBlock probeDetail = new TextBlock();
        private readonly Button addIpBtn = new Button();
        private readonly Button testBtn = new Button();

        private readonly CheckBox showFullIpToggle = new CheckBox();
        private readonly Button resetBtn = new Button();
        private readonly Button saveBtn = new Button();

        private readonly Func<ExitPolicyReadResult> readPolicy;
        private readonly Func<ExitPolicy, ExitProbeResult> probeExit;
        private readonly Action<ExitPolicy> savePolicy;
        private string rawIpv4Input = "";
        private bool ipv4FieldFocused;
        private bool suppressEvents;
        private bool draftEdited;
        private ExitPolicy savedPolicy;
        private bool testing;
        private bool editedDuringProbe;
        private ExitProbeResult lastProbe;
        private ProbeNotice probeNotice;
        private string probeNoticeDetail;

        internal event Action PolicySaved;
        internal event Action<bool> ShowFullIpChanged;

        internal bool ShowFullIp
        {
            get { return showFullIpToggle.IsChecked == true; }
            set
            {
                suppressEvents = true;
                showFullIpToggle.IsChecked = value;
                suppressEvents = false;
                SyncIpv4Display();
                RenderProbeBox();
            }
        }

        private readonly StackPanel body;

        internal ExitPolicyPage()
            : this(ExitPolicyStore.ReadWithPresence, GuardEngine.CheckExit, ExitPolicyStore.Save)
        {
        }

        internal ExitPolicyPage(Func<ExitPolicyReadResult> readPolicy, Func<ExitPolicy, ExitProbeResult> probeExit, Action<ExitPolicy> savePolicy)
        {
            this.readPolicy = readPolicy;
            this.probeExit = probeExit;
            this.savePolicy = savePolicy;
            body = OrbitDetailLayout.Body(this);

            BuildHeader();
            BuildFormCard();
            BuildProbeCard();
            BuildDock();

            hostBox.TextChanged += delegate { TrackDraftEdit(); };
            countriesBox.TextChanged += delegate { TrackDraftEdit(); };
            intervalBox.TextChanged += delegate { TrackDraftEdit(); };
            toleranceBox.TextChanged += delegate { TrackDraftEdit(); };
            LoadCurrentPolicy();
            ApplyLocalization();
        }

        private void BuildHeader()
        {
            OrbitDetailLayout.Intro(subtitleText);
            enabledToggle.SetResourceReference(StyleProperty, "HardwareToggleStyle");
            enabledToggle.FontWeight = FontWeights.SemiBold;
            enabledToggle.Foreground = BrushFrom("#102544");
            enabledToggle.VerticalAlignment = VerticalAlignment.Center;
            enabledToggle.HorizontalAlignment = HorizontalAlignment.Right;
            enabledToggle.Checked += delegate { TrackDraftEdit(); UpdateEnableLabel(); };
            enabledToggle.Unchecked += delegate { TrackDraftEdit(); UpdateEnableLabel(); };
            var header = OrbitDetailLayout.Pair(subtitleText, enabledToggle, 76, 490);
            header.Margin = new Thickness(0, 0, 0, 10);
            body.Children.Add(header);
        }

        private void BuildFormCard()
        {
            var card = OrbitDetailLayout.Card(false);

            AutomationProperties.SetLabeledBy(hostBox, hostLabel);
            AutomationProperties.SetLabeledBy(countriesBox, countriesLabel);
            AutomationProperties.SetLabeledBy(ipv4Box, ipv4Label);
            AutomationProperties.SetLabeledBy(intervalBox, intervalPrefix);
            AutomationProperties.SetLabeledBy(toleranceBox, tolerancePrefix);

            var mono = new FontFamily("Cascadia Mono, Consolas, Segoe UI");
            foreach (TextBox box in new[] { hostBox, countriesBox, ipv4Box })
            {
                box.Height = Double.NaN;
                box.MinHeight = 34;
                box.TextWrapping = TextWrapping.Wrap;
                box.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
            }
            var stack = new StackPanel();

            hostBox.SetResourceReference(StyleProperty, "CleanTextBoxStyle");
            hostBox.FontFamily = mono;
            stack.Children.Add(BuildFieldRow(1, hostLabel, hostBox, 11));

            countriesBox.SetResourceReference(StyleProperty, "CleanTextBoxStyle");
            countriesBox.FontFamily = mono;
            stack.Children.Add(BuildFieldRow(2, countriesLabel, countriesBox, 11));

            var ipv4Wrap = new Grid();
            ipv4Wrap.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ipv4Wrap.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            ipv4Box.SetResourceReference(StyleProperty, "CleanTextBoxStyle");
            ipv4Box.FontFamily = mono;
            ipv4Box.GotKeyboardFocus += delegate
            {
                ipv4FieldFocused = true;
                SyncIpv4Display();
            };
            ipv4Box.LostKeyboardFocus += delegate
            {
                ipv4FieldFocused = false;
                SyncIpv4Display();
            };
            ipv4Box.TextChanged += delegate
            {
                if (!suppressEvents && (ipv4FieldFocused || ShowFullIp))
                {
                    rawIpv4Input = ipv4Box.Text;
                    TrackDraftEdit();
                    UpdateIpv4CountBadge();
                }
            };
            ipv4CountBadge.FontSize = 12;
            ipv4CountBadge.Foreground = BrushFrom("#415D7C");
            ipv4CountBadge.HorizontalAlignment = HorizontalAlignment.Right;
            ipv4CountBadge.VerticalAlignment = VerticalAlignment.Center;
            ipv4CountBadge.Margin = new Thickness(10, 0, 0, 0);
            ipv4CountBadge.IsHitTestVisible = false;
            ipv4Wrap.Children.Add(ipv4Box);
            Grid.SetColumn(ipv4CountBadge, 1);
            ipv4Wrap.Children.Add(ipv4CountBadge);
            stack.Children.Add(BuildFieldRow(3, ipv4Label, ipv4Wrap, 11));

            // Keep the legacy interval in the saved format for rollback. A verified
            // session always uses the independent clock, never this older setting.
            var leftCell = BuildInlineMetricInput(intervalPrefix, intervalBox, intervalHint);
            intervalBox.IsReadOnly = true;
            intervalBox.IsTabStop = false;
            intervalBox.Visibility = Visibility.Collapsed;
            var rightCell = BuildInlineMetricInput(tolerancePrefix, toleranceBox, toleranceHint);
            var split = OrbitDetailLayout.Pair(leftCell, rightCell, 46, 418);
            stack.Children.Add(BuildFieldRow(4, timingLabel, split, 0));

            card.Child = stack;
            body.Children.Add(card);
        }

        private static Grid BuildFieldRow(int index, TextBlock label, FrameworkElement input, double bottomMargin)
        {
            label.TextWrapping = TextWrapping.Wrap;
            label.FontSize = 13.5;
            label.FontWeight = FontWeights.SemiBold;
            label.Foreground = BrushFrom("#102544");
            label.VerticalAlignment = VerticalAlignment.Center;
            var grid = OrbitDetailLayout.Pair(label, input, 28, 505);
            AutomationProperties.SetAutomationId(grid, "ExitField" + index);
            grid.Margin = new Thickness(0, 0, 0, bottomMargin);
            return grid;
        }

        private static Border BuildInlineMetricInput(TextBlock prefix, TextBox box, TextBlock hint)
        {
            var border = new Border
            {
                MinHeight = 35,
                Background = BrushFrom("#F2F8FF"),
                BorderBrush = BrushFrom("#DEEAF9"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(9, 4, 9, 4)
            };
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            prefix.FontSize = 12;
            prefix.Foreground = BrushFrom("#415D7C");
            prefix.VerticalAlignment = VerticalAlignment.Center;
            prefix.Margin = new Thickness(0, 0, 6, 0);
            Grid.SetColumn(prefix, 0);
            grid.Children.Add(prefix);

            box.SetResourceReference(StyleProperty, "CleanTextBoxStyle");
            box.SetResourceReference(FocusVisualStyleProperty, "GuardFocus");
            box.Height = Double.NaN;
            box.MinHeight = 30;
            box.Width = 44;
            box.Padding = new Thickness(4, 0, 4, 0);
            box.TextAlignment = TextAlignment.Center;
            box.Margin = new Thickness(0, 2, 5, 2);
            box.FontFamily = new FontFamily("Cascadia Mono, Consolas, Segoe UI");
            box.FontWeight = FontWeights.SemiBold;
            Grid.SetColumn(box, 1);
            grid.Children.Add(box);

            hint.TextWrapping = TextWrapping.Wrap;
            hint.FontSize = 12;
            hint.Foreground = BrushFrom("#415D7C");
            hint.HorizontalAlignment = HorizontalAlignment.Right;
            hint.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(hint, 2);
            grid.Children.Add(hint);

            border.Child = grid;
            return border;
        }

        private void BuildProbeCard()
        {
            var box = OrbitDetailLayout.Card(true);
            var left = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            var head = new DockPanel { VerticalAlignment = VerticalAlignment.Center };
            probeTitle.TextWrapping = TextWrapping.Wrap;
            probeLed.Width = 7;
            probeLed.Height = 7;
            probeLed.Margin = new Thickness(0, 0, 7, 0);
            probeLed.VerticalAlignment = VerticalAlignment.Center;
            probeTitle.FontSize = 13.5;
            probeTitle.FontWeight = FontWeights.SemiBold;
            probeTitle.VerticalAlignment = VerticalAlignment.Center;
            head.Children.Add(probeLed);
            head.Children.Add(probeTitle);

            probeDetail.FontSize = 12;
            probeDetail.Foreground = BrushFrom("#415D7C");
            probeDetail.Margin = new Thickness(0, 3, 12, 0);
            probeDetail.TextWrapping = TextWrapping.Wrap;

            left.Children.Add(head);
            left.Children.Add(probeDetail);
            var btns = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
            OrbitDetailLayout.ButtonStyle(addIpBtn, "SmallSecondaryButtonStyle", "AddIp");
            addIpBtn.IsEnabled = false;
            addIpBtn.Click += delegate { AddObservedIp(); };

            OrbitDetailLayout.ButtonStyle(testBtn, "SmallSecondaryButtonStyle", "Test");
            testBtn.Click += delegate { RunLiveProbe(); };

            btns.Children.Add(addIpBtn);
            btns.Children.Add(testBtn);
            box.Child = OrbitDetailLayout.Pair(left, btns, 57, 530);
            body.Children.Add(box);
        }

        private void BuildDock()
        {
            showFullIpToggle.SetResourceReference(StyleProperty, "HardwareToggleStyle");
            showFullIpToggle.VerticalAlignment = VerticalAlignment.Center;
            showFullIpToggle.Checked += delegate { PublishIpPreference(); };
            showFullIpToggle.Unchecked += delegate { PublishIpPreference(); };
            var right = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
            OrbitDetailLayout.ButtonStyle(resetBtn, "SecondaryButtonStyle", "Reset");
            resetBtn.Click += delegate { ResetToDefaults(); };

            OrbitDetailLayout.ButtonStyle(saveBtn, "PrimaryButtonStyle", "Save");
            saveBtn.Click += delegate { SavePolicy(); };

            right.Children.Add(resetBtn);
            right.Children.Add(saveBtn);
            body.Children.Add(OrbitDetailLayout.Pair(showFullIpToggle, right, 38, 485));
        }

        internal void ApplyLocalization()
        {
            subtitleText.Text = UiStrings.T(
                "An approved IPv4 address is required. Any country rules must also match. The TLS check bypasses the system proxy.",
                "启动前须核准 IPv4 出口地址。若指定了国家或地区，出口也须符合条件。TLS 检查不经过系统代理。");
            UpdateEnableLabel();

            hostLabel.Text = UiStrings.T("Probe target host", "探测目标域名");
            countriesLabel.Text = UiStrings.T("ISO country codes (optional)", "国家或地区的 ISO 代码（选填）");
            ipv4Label.Text = UiStrings.T("Approved IPv4 addresses", "获准的 IPv4 地址");
            timingLabel.Text = UiStrings.T("Session protection", "会话防护");

            intervalPrefix.Text = UiStrings.T("Every 4 s", "每 4 秒复查");
            intervalHint.Text = UiStrings.T("30 s / up to 90 s", "\u4e00\u822c 30 \u79d2\uff0c\u6700\u957f 90 \u79d2");
            intervalHint.ToolTip = UiStrings.T(
                "Only a previously verified session with no reply can retry for up to 90 seconds from its last verified sample. Local and firewall checks must stay current. An exit mismatch or a network change during this retry stops the session.",
                "\u5e73\u65f6\u6838\u9a8c\u6709\u6548\u671f\u4e3a 30 \u79d2\u3002\u53ea\u6709\u539f\u4f1a\u8bdd\u5df2\u901a\u8fc7\u6838\u9a8c\u3001\u6682\u65f6\u6ca1\u56de\u4fe1\uff0c\u672c\u673a\u548c\u9632\u706b\u5899\u53c8\u6301\u7eed\u6b63\u5e38\u65f6\uff0c\u624d\u4ece\u4e0a\u6b21\u6709\u6548\u53d6\u6837\u8d77\u6700\u591a\u7b49 90 \u79d2\u3002\u51fa\u53e3\u4e0d\u7b26\u6216\u91cd\u8bd5\u671f\u95f4\u7f51\u7edc\u6709\u53d8\uff0c\u7acb\u5373\u505c\u6b62\u3002");
            tolerancePrefix.Text = UiStrings.T("Attempts", "尝试次数");
            toleranceHint.Text = UiStrings.T("1-5 at launch, up to 3 before fallback", "\u542f\u52a8\u65f6 1 \u81f3 5 \u6b21\uff0c\u5e73\u65f6\u5148\u8bd5\u6700\u591a 3 \u6b21");
            AutomationProperties.SetName(intervalBox, UiStrings.T("Previous version interval", "旧版间隔"));
            AutomationProperties.SetName(toleranceBox, UiStrings.T("Total attempts for temporary errors", "短暂故障的总尝试次数"));

            addIpBtn.Content = UiStrings.T("Add to draft", "加入草稿");
            testBtn.Content = UiStrings.T("Probe now", "立即探测");
            showFullIpToggle.Content = UiStrings.T("Show full IPv4", "显示完整 IPv4");
            resetBtn.Content = UiStrings.T("Reset defaults", "恢复默认");
            saveBtn.Content = UiStrings.T("Save policy", "保存策略");

            UpdateIpv4CountBadge();
            RenderProbeBox();
        }

        private void UpdateEnableLabel()
        {
            AutomationProperties.SetName(enabledToggle, UiStrings.T("Exit verification", "公网出口核验"));
            enabledToggle.Content = enabledToggle.IsChecked == true
                ? UiStrings.T("Enabled", "已启用")
                : UiStrings.T("Disabled", "未启用");
        }

        internal void LoadCurrentPolicy()
        {
            if (draftEdited || testing)
                return;

            try
            {
                ExitPolicyReadResult read = readPolicy();
                ExitPolicy policy = read.Policy;
                if (!ShowsPolicy(policy) || !read.Found)
                {
                    lastProbe = null;
                    probeNotice = ProbeNotice.None;
                }
                savedPolicy = read.Found ? policy : null;
                PresentPolicy(policy);
                if (!read.Found)
                    ShowProbeNotice(ProbeNotice.PolicyMissing);
                else if (!policy.Enabled)
                    ShowProbeNotice(ProbeNotice.PolicyDisabled);
                else if (probeNotice == ProbeNotice.PolicyMissing || probeNotice == ProbeNotice.PolicyDisabled || probeNotice == ProbeNotice.PolicyLoadFailed)
                    ShowProbeNotice(ProbeNotice.None);
                else
                    RenderProbeBox();
            }
            catch (Exception error)
            {
                suppressEvents = false;
                lastProbe = null;
                ShowProbeNotice(ProbeNotice.PolicyLoadFailed, error.Message);
            }
        }

        private bool ShowsPolicy(ExitPolicy policy)
        {
            return policy != null && enabledToggle.IsChecked == policy.Enabled && hostBox.Text == policy.TargetHost &&
                countriesBox.Text == String.Join(", ", policy.AllowedCountries) &&
                rawIpv4Input == String.Join(", ", policy.AllowedIpv4s) &&
                intervalBox.Text == policy.MonitorIntervalSeconds.ToString() &&
                toleranceBox.Text == policy.TransientFailureTolerance.ToString();
        }

        private void PresentPolicy(ExitPolicy policy)
        {
            suppressEvents = true;
            try
            {
                enabledToggle.IsChecked = policy.Enabled;
                hostBox.Text = policy.TargetHost;
                countriesBox.Text = String.Join(", ", policy.AllowedCountries);
                rawIpv4Input = String.Join(", ", policy.AllowedIpv4s);
                intervalBox.Text = policy.MonitorIntervalSeconds.ToString();
                toleranceBox.Text = policy.TransientFailureTolerance.ToString();
            }
            finally { suppressEvents = false; }
            SyncIpv4Display();
            UpdateEnableLabel();
        }

        private void TrackDraftEdit()
        {
            if (suppressEvents)
                return;
            draftEdited = !ShowsPolicy(savedPolicy);
            lastProbe = null;
            if (testing) editedDuringProbe = true;
            ShowProbeNotice(draftEdited ? ProbeNotice.DraftChanged
                : savedPolicy.Enabled ? ProbeNotice.None : ProbeNotice.PolicyDisabled);
        }

        private void PublishIpPreference()
        {
            if (suppressEvents)
                return;

            SyncIpv4Display();
            RenderProbeBox();
            if (ShowFullIpChanged != null) ShowFullIpChanged(ShowFullIp);
        }

        private void SyncIpv4Display()
        {
            string display = rawIpv4Input;
            if (!ipv4FieldFocused && !ShowFullIp)
            {
                string[] tokens = ExitPolicyStore.ParseCsvTokens(rawIpv4Input);
                var masked = new List<string>();
                foreach (string token in tokens)
                    masked.Add(ExitPolicyStore.MaskIpv4(token));
                display = String.Join(", ", masked.ToArray());
            }

            if (!String.Equals(ipv4Box.Text, display, StringComparison.Ordinal))
            {
                suppressEvents = true;
                ipv4Box.Text = display;
                suppressEvents = false;
            }
            UpdateIpv4CountBadge();
        }

        private void UpdateIpv4CountBadge()
        {
            string[] tokens = ExitPolicyStore.ParseCsvTokens(rawIpv4Input);
            ipv4CountBadge.Text = tokens.Length == 0
                ? UiStrings.T("Required for launch", "启动前必须填写")
                : UiStrings.T(tokens.Length + " locked", "已锁定 " + tokens.Length + " 个地址");
        }

        private ExitPolicy BuildDraftPolicy()
        {
            int interval;
            if (!Int32.TryParse((intervalBox.Text ?? "").Trim(), out interval))
                throw new InvalidOperationException(UiStrings.T("Recheck interval must be a number between 15 and 300.", "复核间隔必须是 15 到 300 之间的整数。"));
            int tol;
            if (!Int32.TryParse((toleranceBox.Text ?? "").Trim(), out tol))
                throw new InvalidOperationException(UiStrings.T("Retry tolerance must be a number between 1 and 5.", "丢包重试次数必须是 1 到 5 之间的整数。"));

            var draft = new ExitPolicy
            {
                Version = 1,
                Enabled = enabledToggle.IsChecked == true,
                TargetHost = hostBox.Text,
                AllowedCountries = ExitPolicyStore.ParseCsvTokens(countriesBox.Text),
                AllowedIpv4s = ExitPolicyStore.ParseCsvTokens(rawIpv4Input),
                MonitorIntervalSeconds = interval,
                TransientFailureTolerance = tol
            };
            return ExitPolicyStore.NormalizeAndValidate(draft);
        }

        private void ResetToDefaults()
        {
            PresentPolicy(ExitPolicy.CreateDefault());
            TrackDraftEdit();
        }

        private void SavePolicy()
        {
            try
            {
                ExitPolicy clean = BuildDraftPolicy();
                if (clean.Enabled && clean.AllowedIpv4s.Length == 0)
                {
                    OrbitDialog.Show(
                        UiStrings.T(
                            "Approve at least one exact IPv4 address. A country alone can be used for diagnostics only.",
                            "请先确认至少一个完整的 IPv4 地址。只填国家代码可用于检查，不能启动应用。"),
                        "Claude Guard",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    return;
                }
                savePolicy(clean);
                savedPolicy = clean;
                draftEdited = false;
                lastProbe = null;
                PresentPolicy(clean);
                ShowProbeNotice(ProbeNotice.PolicySaved);
                if (PolicySaved != null)
                    PolicySaved();
            }
            catch (Exception error)
            {
                OrbitDialog.Show(FormatProbeText(error.Message), "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void RunLiveProbe()
        {
            if (testing)
                return;
            ExitPolicy draft;
            try { draft = BuildDraftPolicy(); }
            catch (Exception error)
            {
                ShowProbeNotice(ProbeNotice.InvalidDraft, error.Message);
                return;
            }

            testing = true;
            editedDuringProbe = false;
            lastProbe = null;
            testBtn.IsEnabled = false;
            saveBtn.IsEnabled = false;
            addIpBtn.IsEnabled = false;
            ShowProbeNotice(ProbeNotice.Checking, "https://" + draft.TargetHost + "/cdn-cgi/trace");

            Task.Factory.StartNew(delegate
            {
                ExitProbeResult probe = null;
                Exception error = null;
                try { probe = probeExit(draft); }
                catch (Exception ex) { error = ex; }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    testing = false;
                    testBtn.IsEnabled = true;
                    saveBtn.IsEnabled = true;
                    // The user can keep editing while the worker checks the earlier draft.
                    if (editedDuringProbe)
                        RenderProbeBox();
                    else if (error != null)
                    {
                        lastProbe = null;
                        ShowProbeNotice(ProbeNotice.CheckFailed, error.Message);
                    }
                    else
                    {
                        lastProbe = probe;
                        ShowProbeNotice(ProbeNotice.None);
                    }
                }));
            });
        }

        private void ShowProbeNotice(ProbeNotice notice, string detail = null)
        {
            probeNotice = notice;
            probeNoticeDetail = detail;
            RenderProbeBox();
        }

        private void RenderProbeBox()
        {
            addIpBtn.IsEnabled = !testing && lastProbe != null && lastProbe.Ok && !String.IsNullOrEmpty(lastProbe.Ip);
            switch (probeNotice)
            {
                case ProbeNotice.PolicyMissing:
                    SetProbeBanner("#B9620E", UiStrings.T("No saved exit policy", "未找到已保存的出口策略"),
                        UiStrings.T("The form shows unsaved defaults for this Windows user.", "表单显示当前 Windows 用户尚未保存的默认值。"));
                    return;
                case ProbeNotice.PolicyDisabled:
                    SetProbeBanner("#B9620E", UiStrings.T("Saved exit verification is off", "已保存的出口核验已关闭"),
                        UiStrings.T("New guarded launches require an enabled and verified exit.", "启动新的守卫会话前，需要启用出口核验并通过检查。"));
                    return;
                case ProbeNotice.PolicyLoadFailed:
                    SetProbeBanner("#E93821", UiStrings.T("Failed to load policy", "加载策略失败"), probeNoticeDetail);
                    return;
                case ProbeNotice.PolicySaved:
                    SetProbeBanner("#00765F", UiStrings.T("Policy saved", "出口策略已保存"),
                    UiStrings.T("Check the connection page for the latest result.", "请到连接页查看最新的出口检查结果。"));
                    return;
                case ProbeNotice.DraftChanged:
                    SetProbeBanner("#787F7E", UiStrings.T("Unsaved changes", "更改尚未保存"),
                        UiStrings.T("Probe this draft before saving to see whether the current exit matches.",
                            "可先点击「立即探测」，检查当前出口是否符合修改后的策略。"));
                    return;
                case ProbeNotice.InvalidDraft:
                    SetProbeBanner("#E93821", UiStrings.T("Invalid policy input", "策略参数格式有误"), probeNoticeDetail);
                    return;
                case ProbeNotice.Checking:
                    SetProbeBanner("#B9620E", UiStrings.T("Probing IPv4 TLS exit…", "正在通过 IPv4 TLS 直连探测出口…"), probeNoticeDetail);
                    return;
                case ProbeNotice.CheckFailed:
                    SetProbeBanner("#E93821", UiStrings.T("Probe failed", "出口探测失败"), probeNoticeDetail);
                    return;
            }

            if (lastProbe == null)
            {
                if (savedPolicy != null && savedPolicy.Enabled && savedPolicy.AllowedIpv4s.Length == 0)
                {
                    SetProbeBanner("#B9620E", UiStrings.T("IPv4 approval required", "请确认 IPv4 地址"),
                        UiStrings.T("The saved policy has no approved address. Check the exit and save an approved IPv4 address before launch.",
                            "已保存的规则没有获准的地址。请先核实出口，保存获准的 IPv4 地址后再启动。"));
                    return;
                }
                SetProbeBanner(
                    "#787F7E",
                UiStrings.T("Ready to check the exit", "可以检查出口"),
                UiStrings.T("The encrypted IPv4 check bypasses the system proxy. It does not save an approval.",
                    "加密的 IPv4 检查不经过系统代理。检查不会自动批准出口。"));
                return;
            }
            if (!lastProbe.Ok)
            {
                SetProbeBanner("#E93821", UiStrings.T("Probe failed", "出口探测失败"), lastProbe.Message);
                return;
            }

            string ipText = String.IsNullOrEmpty(lastProbe.Ip) ? lastProbe.MaskedIp : lastProbe.Ip;
            string geo = String.IsNullOrEmpty(lastProbe.Country)
                ? ""
                : (" (" + lastProbe.Country + (String.IsNullOrEmpty(lastProbe.Colo) ? ")" : " / " + lastProbe.Colo + ")"));
            if (lastProbe.PolicyAllowed && (draftEdited || !ExitPolicyStore.IsApprovedSessionExit(savedPolicy, lastProbe)))
            {
                SetProbeBanner("#B9620E", UiStrings.T("Diagnostic only · ", "仅供检查 · ") + ipText + geo,
                    UiStrings.T("This result does not approve an address. Review and save your IPv4 rules before launch.",
                        "这次检查不会批准任何地址。启动前请先核对并保存 IPv4 规则。"));
                return;
            }
            string head = (lastProbe.PolicyAllowed ? UiStrings.T("Passed · ", "实测通过 · ") : UiStrings.T("Blocked · ", "策略拦截 · ")) + ipText + geo;
            string detail = UiStrings.T("TLS 1.2 verified · ", "TLS 1.2 证书校验通过 · ") + lastProbe.LatencyMs + " ms · " + lastProbe.Message;
            SetProbeBanner(lastProbe.PolicyAllowed ? "#00765F" : "#E93821", head, detail);
        }

        private void AddObservedIp()
        {
            if (lastProbe == null || !lastProbe.Ok || String.IsNullOrEmpty(lastProbe.Ip))
                return;
            try
            {
                var list = new List<string>(ExitPolicyStore.NormalizeIpv4s(ExitPolicyStore.ParseCsvTokens(rawIpv4Input)));
                if (list.Contains(lastProbe.Ip)) return;
                list.Add(lastProbe.Ip);
                list.Sort(StringComparer.Ordinal);
                rawIpv4Input = String.Join(", ", list.ToArray());
                TrackDraftEdit();
                SyncIpv4Display();
            }
            catch (Exception error)
            {
                OrbitDialog.Show(FormatProbeText(error.Message), "Claude Guard", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void SetProbeBanner(string dotHex, string title, string detail)
        {
            probeLed.Fill = BrushFrom(dotHex);
            probeTitle.Text = FormatProbeText(title);
            probeTitle.Foreground = dotHex == "#00765F" ? BrushFrom("#00765F") : (dotHex == "#E93821" ? BrushFrom("#BC1839") : BrushFrom("#102544"));
            probeDetail.Text = FormatProbeText(detail);
        }

        private string FormatProbeText(string value)
        {
            return ShowFullIp ? value : UiStrings.MaskAddresses(value);
        }

        private static SolidColorBrush BrushFrom(string hex)
        {
            return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
        }
    }
}
