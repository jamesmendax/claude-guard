using System;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

namespace ClaudeGuardNative
{
    internal sealed partial class GuardMainWindow
    {
        private TextBlock bridgeRailStatus;
        private Action bridgeRender;

        private string BridgeStateLabel()
        {
            switch (bridgeSnapshot.State)
            {
                case "recovering": return OrbitT("Retrying", "\u91cd\u8fde\u4e2d");
                case "on": return bridgeSnapshot.Partial ? OrbitT("Partial", "\u90e8\u5206\u8fde\u63a5") : OrbitT("On", "\u5df2\u5f00\u542f");
                case "starting": return OrbitT("Starting", "\u6b63\u5728\u5f00\u542f");
                case "stopping": return OrbitT("Stopping", "\u6b63\u5728\u505c\u6b62");
                case "off": return OrbitT("Off", "\u5df2\u5173\u95ed");
                default: return OrbitT("Check", "\u5f85\u786e\u8ba4");
            }
        }

        private string BridgeHint()
        {
            if (!BridgeInstall.Configured && bridgeSnapshot.State == "off")
                return OrbitT("Set up local programs below before enabling Bridge.","\u8bf7\u5148\u5728\u4e0b\u65b9\u8bbe\u7f6e\u672c\u673a\u7a0b\u5e8f\uff0c\u518d\u5f00\u542f Bridge\u3002");
            switch (bridgeSnapshot.State)
            {
                case "off": return OrbitT("Guard still protects Claude. After turning Bridge back on, you may need to reconnect it in each app.",
                    "Guard \u7ee7\u7eed\u4fdd\u62a4 Claude\u3002\u91cd\u65b0\u5f00\u542f Bridge \u540e\uff0c\u4f60\u53ef\u80fd\u9700\u8981\u5728\u5404\u4e2a\u5e94\u7528\u91cc\u91cd\u65b0\u8fde\u63a5\u3002");
                case "starting": return OrbitT("Checking the installed Bridge and its connections.",
                    "\u6b63\u5728\u6838\u5bf9 Bridge \u7a0b\u5e8f\u548c\u8fde\u63a5\u3002");
                case "recovering":
                    return bridgeSnapshot.Reason == "memory" ?
                        OrbitT("Low memory. Bridge will retry automatically.", "\u53ef\u7528\u5185\u5b58\u4e0d\u8db3\uff0cBridge \u4f1a\u81ea\u52a8\u91cd\u8bd5\u3002") :
                        OrbitT("Reconnecting Bridge. Check delivery before resending.", "Bridge \u6b63\u5728\u91cd\u65b0\u8fde\u63a5\u3002\u91cd\u53d1\u524d\uff0c\u8bf7\u5148\u786e\u8ba4\u5bf9\u65b9\u662f\u5426\u5df2\u6536\u5230\u3002");
                case "on":
                    if (bridgeSnapshot.Partial)
                    {
                        if (bridgeSnapshot.AntigravityGates > 0)
                            return OrbitT("Antigravity receiver unavailable. Check its Bridge entry in Automations.",
                                "Antigravity \u63a5\u6536\u7a0b\u5e8f\u672a\u8fde\u63a5\u3002\u8bf7\u5230 Automations \u67e5\u770b Bridge\u3002");
                        return OrbitT("Antigravity outbound connection unavailable. Check the tool in the app.",
                            "Antigravity \u53d1\u9001\u7aef\u672a\u8fde\u63a5\u3002\u8bf7\u5728\u5e94\u7528\u91cc\u67e5\u770b\u5de5\u5177\u72b6\u6001\u3002");
                    }
                    return bridgeSnapshot.Clients == 0 ?
                    OrbitT("Waiting for apps. If you turned Bridge off and on, reconnect it in any app still offline.",
                        "\u6b63\u5728\u7b49\u5e94\u7528\u8fde\u63a5\u3002\u82e5\u521a\u91cd\u65b0\u5f00\u542f Bridge\uff0c\u8bf7\u5728\u4ecd\u79bb\u7ebf\u7684\u5e94\u7528\u91cc\u91cd\u65b0\u8fde\u63a5\u3002") :
                    OrbitT("Turning Bridge off leaves your Claude window open.",
                        "\u5173\u95ed Bridge \u4e0d\u4f1a\u5173\u6389\u4f60\u6b63\u5728\u7528\u7684 Claude \u7a97\u53e3\u3002");
                case "stopping": return OrbitT("New requests are blocked. Waiting for active work and the assistant to finish.",
                    "\u5df2\u505c\u6b62\u63a5\u6536\u65b0\u8bf7\u6c42\u3002\u6b63\u5728\u7b49\u624b\u4e0a\u7684\u5de5\u4f5c\u7ed3\u675f\u548c\u52a9\u624b\u9000\u51fa\u3002");
                default:
                    if (bridgeSnapshot.Reason == "memory") return OrbitT("Not enough memory to start Bridge. Free some memory and try again.",
                        "\u53ef\u7528\u5185\u5b58\u4e0d\u8db3\u3002\u8bf7\u817e\u51fa\u4e00\u4e9b\u5185\u5b58\u540e\u518d\u5f00\u542f Bridge\u3002");
                    if (bridgeSnapshot.Reason == "setup") return OrbitT("This Bridge installation needs checking. No connection was opened.",
                        "\u8bf7\u6838\u5bf9 Bridge \u5b89\u88c5\u6587\u4ef6\u3002\u6682\u65f6\u6ca1\u6709\u5f00\u653e\u8fde\u63a5\u3002");
                    if (bridgeSnapshot.Reason == "preference") return OrbitT("Guard could not save this setting. Check your local folder permissions.",
                        "\u8bbe\u7f6e\u4fdd\u5b58\u5931\u8d25\uff0c\u8bf7\u68c0\u67e5\u672c\u673a\u6587\u4ef6\u5939\u7684\u6743\u9650\u3002");
                    if (bridgeSnapshot.Reason == "legacy") return OrbitT("A previous Bridge is still running. Let its work finish and reconnect before starting.",
                        "\u65e7\u7248 Bridge \u4ecd\u5728\u8fd0\u884c\u3002\u8bf7\u7b49\u624b\u4e0a\u7684\u5de5\u4f5c\u5b8c\u6210\uff0c\u91cd\u65b0\u8fde\u63a5\u540e\u518d\u5f00\u542f\u3002");
                    return OrbitT("Guard could not confirm the final state. Check before resending any message.",
                        "\u6682\u65f6\u65e0\u6cd5\u786e\u8ba4\u540e\u53f0\u72b6\u6001\u3002\u91cd\u65b0\u53d1\u9001\u6d88\u606f\u524d\uff0c\u8bf7\u5148\u6838\u5bf9\u5bf9\u65b9\u662f\u5426\u5df2\u6536\u5230\u3002");
            }
        }

        private void PaintBridge()
        {
            if (bridgeRailStatus != null)
            {
                bool selected = orbitPage == OrbitPage.Bridge;
                bridgeRailStatus.Text = BridgeStateLabel();
                bridgeRailStatus.Foreground = selected ? Brushes.White :
                    BrushFrom(bridgeSnapshot.Partial || bridgeSnapshot.State == "recovering" ||
                        bridgeSnapshot.State == "attention" ? OrbitAmber :
                        bridgeSnapshot.State == "on" ? OrbitTeal : OrbitSlate);
                Button target;
                if (orbitLinks.TryGetValue(OrbitPage.Bridge, out target))
                    AutomationProperties.SetItemStatus(target, (selected ? OrbitT("Selected, ", "\u5df2\u9009\uff0c") : "") + BridgeStateLabel());
            }
            if (bridgeRender != null) bridgeRender();
        }

        private static TextBlock BridgeMetric(Grid table, int index, string label, string id,
            string detailLabel, string detailId, out TextBlock detail)
        {
            var column = new StackPanel { Margin = new Thickness(20, 0, 10, 0) };
            var caption = OrbitText(label, 16, OrbitSlate, false);
            var value = OrbitText("", 26, OrbitInk, true);
            value.Margin = new Thickness(0, 2, 0, 4);
            OrbitIdentify(value, id);
            AutomationProperties.SetLabeledBy(value, caption);
            column.Children.Add(caption);
            column.Children.Add(value);

            var line = OrbitColumns(-1, 0);
            var sub = OrbitText(detailLabel, 15, OrbitSlate, false);
            sub.Margin = new Thickness(0, 0, 7, 0);
            detail = OrbitText("", 15, OrbitSlate, true);
            OrbitIdentify(detail, detailId);
            AutomationProperties.SetLabeledBy(detail, sub);
            OrbitColumn(line, sub, 0);
            OrbitColumn(line, detail, 1);
            column.Children.Add(line);

            var edge = new Border { BorderThickness = new Thickness(index == 0 ? 0 : 1, 0, 0, 0),
                BorderBrush = BrushFrom(OrbitLine), Child = column };
            OrbitColumn(table, edge, index);
            return value;
        }

        private static void BridgeExplain(TextBlock value, string explanation)
        {
            value.ToolTip = explanation;
            ((TextBlock)AutomationProperties.GetLabeledBy(value)).ToolTip = explanation;
            AutomationProperties.SetHelpText(value, explanation);
        }

        private static void BridgeReading(TextBlock value, string text)
        {
            value.Text = text;
            var caption = (TextBlock)AutomationProperties.GetLabeledBy(value);
            AutomationProperties.SetName(value, caption.Text + " " + text);
        }

        private static string BridgeSize(long bytes)
        {
            // Keep small nonzero samples distinct from a verified stop.
            if (bytes > 0 && bytes < 104858) return "<0.1 MiB";
            return (bytes / 1048576.0).ToString("0.#", System.Globalization.CultureInfo.InvariantCulture) + " MiB";
        }

        private static TextBlock BridgeClient(StackPanel rows, string icon, string name, string sub)
        {
            OrbitDivide(rows);
            var number = OrbitText("", 16, OrbitSlate, true);
            number.MinWidth = 106;
            number.TextAlignment = TextAlignment.Right;
            OrbitIdentify(number, "Bridge" + name);
            var line = OrbitLineContents(icon, name, OrbitText(sub, 15, OrbitSlate, false), number, false);
            line.MinHeight = 50;
            line.Margin = new Thickness(21, 6, 20, 6);
            AutomationProperties.SetName(line, name);
            rows.Children.Add(line);
            return number;
        }

        private static void BridgeConnection(TextBlock number, string app, int count, bool unknown)
        {
            number.Text = unknown ? OrbitT("Unknown", "\u5f85\u786e\u8ba4") :
                count == 0 ? OrbitT("Not connected", "\u672a\u8fde\u63a5") :
                count.ToString() + OrbitT(count == 1 ? " connection" : " connections", " \u4e2a\u8fde\u63a5");
            number.Foreground = BrushFrom(unknown || count == 0 ? OrbitSlate : OrbitTeal);
            AutomationProperties.SetName(number, app + " " + number.Text);
        }

        private void OrbitBridge(StackPanel body)
        {
            OrbitHeader(body, OrbitPage.Bridge,
                OrbitT("Let Codex, Claude and Antigravity exchange messages on this computer.",
                    "\u8ba9 Codex\u3001Claude \u548c Antigravity \u5728\u8fd9\u53f0\u7535\u8111\u4e0a\u4e92\u4f20\u6d88\u606f\u3002"));
            var panel = OrbitGroup(body);
            var row = OrbitColumns(76, 94);
            row.Margin = new Thickness(23, 15, 21, 13);
            var tile = new Border { Width = 56, Height = 56, HorizontalAlignment = HorizontalAlignment.Left,
                CornerRadius = new CornerRadius(18), Background = BrushFrom("#E9F3FF"), Child = OrbitIcon("Bridge", 29, OrbitBlue) };
            OrbitColumn(row, tile, 0);
            var labels = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            var status = OrbitText("", 24, OrbitInk, true);
            var hint = OrbitText("", 16, OrbitSlate, false);
            hint.Margin = new Thickness(0, 5, 6, 0);
            OrbitIdentify(status, "BridgeStatus");
            labels.Children.Add(status);
            labels.Children.Add(hint);
            OrbitColumn(row, labels, 1);
            var toggle = new ToggleButton { Height = 48, Width = 82, VerticalAlignment = VerticalAlignment.Center,
                Cursor = System.Windows.Input.Cursors.Hand, FocusVisualStyle = null };
            OrbitIdentify(toggle, "BridgeSwitch");
            AutomationProperties.SetName(toggle, OrbitT("Enable MCP Bridge", "\u5f00\u542f MCP Bridge"));
            var edge = new FrameworkElementFactory(typeof(Border), "Frame");
            edge.SetValue(Border.BorderBrushProperty, Brushes.Transparent);
            edge.SetValue(Border.BorderThicknessProperty, new Thickness(2));
            edge.SetValue(Border.CornerRadiusProperty, new CornerRadius(24));
            edge.SetValue(Border.PaddingProperty, new Thickness(6, 4, 6, 4));
            var track = new FrameworkElementFactory(typeof(Border), "Track");
            track.SetValue(Border.CornerRadiusProperty, new CornerRadius(18));
            track.SetValue(Border.BackgroundProperty, BrushFrom("#617790"));
            track.SetValue(Border.PaddingProperty, new Thickness(4));
            var thumb = new FrameworkElementFactory(typeof(Border), "Thumb");
            thumb.SetValue(Border.BackgroundProperty, Brushes.White);
            thumb.SetValue(FrameworkElement.WidthProperty, 28.0);
            thumb.SetValue(Border.CornerRadiusProperty, new CornerRadius(14));
            thumb.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Left);
            track.AppendChild(thumb);
            edge.AppendChild(track);
            var template = new ControlTemplate(typeof(ToggleButton)) { VisualTree = edge };
            var on = new Trigger { Property = ToggleButton.IsCheckedProperty, Value = true };
            on.Setters.Add(new Setter(Border.BackgroundProperty, BrushFrom(OrbitBlue), "Track"));
            on.Setters.Add(new Setter(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Right, "Thumb"));
            template.Triggers.Add(on);
            var focus = new Trigger { Property = UIElement.IsKeyboardFocusedProperty, Value = true };
            focus.Setters.Add(new Setter(Border.BorderBrushProperty, BrushFrom(OrbitInk), "Frame"));
            template.Triggers.Add(focus);
            var over = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            over.Setters.Add(new Setter(Border.BackgroundProperty, BrushFrom("#D8E9FF"), "Frame"));
            template.Triggers.Add(over);
            toggle.Template = template;
            toggle.Click += delegate
            {
                bool wanted = toggle.IsChecked == true;
                toggle.IsChecked = bridgeSnapshot.Enabled;
                RequestBridgeChange(wanted);
            };
            OrbitColumn(row, toggle, 2);
            panel.Children.Add(row);
            panel.Children.Add(new Border { Margin = new Thickness(22, 0, 22, 0), Background = BrushFrom(OrbitLine), Height = 1 });
            var stats = new Grid { Margin = new Thickness(3, 12, 5, 0) };
            for (int i = 0; i < 3; ++i) stats.ColumnDefinitions.Add(new ColumnDefinition());
            TextBlock commit, workers, idle;
            var memory = BridgeMetric(stats, 0, OrbitT("Private RAM in use", "\u4e13\u7528\u7269\u7406\u5185\u5b58"), "BridgeMemory",
                OrbitT("Private commit", "\u5df2\u63d0\u4ea4\u7684\u4e13\u7528\u5185\u5b58"), "BridgeCommit", out commit);
            BridgeExplain(memory, OrbitT("RAM used exclusively by Bridge processes now. This excludes shared memory and the apps themselves.",
                "Bridge \u8fdb\u7a0b\u76ee\u524d\u72ec\u5360\u7684\u7269\u7406\u5185\u5b58\uff0c\u4e0d\u5305\u62ec\u5171\u4eab\u5185\u5b58\u548c\u5404\u5e94\u7528\u672c\u8eab\u7684\u7528\u91cf\u3002"));
            BridgeExplain(commit, OrbitT("Private memory Windows has committed to Bridge. Only part of it may be in RAM. Do not add the two figures.",
                "Windows \u5df2\u4e3a Bridge \u5206\u914d\u7684\u4e13\u7528\u5185\u5b58\uff0c\u53ef\u80fd\u53ea\u6709\u4e00\u90e8\u5206\u5728\u7269\u7406\u5185\u5b58\u91cc\u3002\u8fd9\u4e24\u4e2a\u6570\u5b57\u4e0d\u80fd\u76f8\u52a0\u3002"));
            var processes = BridgeMetric(stats, 1, OrbitT("Bridge processes", "Bridge \u8fdb\u7a0b"), "BridgeProcesses",
                OrbitT("Tool workers", "\u5de5\u5177\u8fdb\u7a0b"), "BridgeWorkers", out workers);
            BridgeExplain(workers, OrbitT("Bridge processes currently loaded to run tools. These are included in the process count above.",
                "\u76ee\u524d\u5df2\u542f\u52a8\u7684\u5de5\u5177\u8fdb\u7a0b\uff0c\u5df2\u7b97\u5728\u4e0a\u65b9\u7684 Bridge \u8fdb\u7a0b\u603b\u6570\u91cc\u3002"));
            var active = BridgeMetric(stats, 2, OrbitT("Active transfers", "\u6b63\u5728\u4f20\u9001"), "BridgeTransfers",
                OrbitT("Idle connections", "\u5f85\u547d\u8fde\u63a5"), "BridgeIdlePorts", out idle);
            BridgeExplain(idle, OrbitT("Tool connections waiting for work. They do not count as active transfers.",
                "\u7b49\u5f85\u8c03\u7528\u7684\u5de5\u5177\u8fde\u63a5\uff0c\u4e0d\u8ba1\u5165\u6b63\u5728\u4f20\u9001\u7684\u6570\u91cf\u3002"));
            panel.Children.Add(stats);
            var note = OrbitText("", 15, OrbitSlate, false);
            note.Margin = new Thickness(23, 12, 21, 15);
            OrbitIdentify(note, "BridgeIdlePolicy");
            panel.Children.Add(note);
            OrbitHeading(body, OrbitT("App connections", "\u5e94\u7528\u8fde\u63a5"),
                OrbitLink("BridgeRefresh", OrbitT("Check status", "\u67e5\u770b\u72b6\u6001"), "Check", RefreshBridgeStatus));
            var rows = OrbitGroup(body);
            var codex = BridgeClient(rows, "Code", "Codex", OrbitT("Send messages and receive replies", "\u53d1\u9001\u6d88\u606f\u548c\u63a5\u6536\u56de\u590d"));
            var claude = BridgeClient(rows, "Desktop", "Claude", OrbitT("Claude Desktop and protected Claude Code", "Claude \u684c\u9762\u7248\u548c\u53d7\u4fdd\u62a4\u7684 Claude Code"));
            var gravity = BridgeClient(rows, "Connection", "Antigravity", OrbitT("Outbound connection and native receiver", "\u53d1\u9001\u7aef\u548c\u539f\u751f\u63a5\u6536\u7a0b\u5e8f"));
            var footer = OrbitText(OrbitT("A single app may use several connections. Only Claude is blocked from your excluded folders and their subfolders.",
                "\u4e00\u4e2a\u5e94\u7528\u53ef\u6709\u591a\u4e2a\u8fde\u63a5\u3002\u4f60\u9009\u5b9a\u7684\u6587\u4ef6\u5939\u548c\u5b50\u76ee\u5f55\u53ea\u9650\u5236 Claude \u8bbf\u95ee\u3002"),15,OrbitSlate,false);
            footer.Margin = new Thickness(5, 14, 4, 0);
            body.Children.Add(footer);
            var showConfiguration = AddBridgeSettings(body);
            bridgeRender = delegate
            {
                BridgeView view = bridgeSnapshot;
                bool unknown = view.State == "attention" || view.State == "starting" || view.State == "recovering";
                bool transition = !BridgeSwitchAvailable();
                status.Text = BridgeStateLabel();
                status.Foreground = BrushFrom(view.Partial || view.State == "recovering" || view.State == "attention"
                    ? OrbitAmber : view.State == "on" ? OrbitTeal : OrbitInk);
                hint.Text = BridgeHint();
                toggle.IsChecked = view.Enabled;
                toggle.IsEnabled = !transition;
                showConfiguration();
                toggle.Opacity = transition ? .58 : 1.0;
                AutomationProperties.SetItemStatus(toggle, status.Text);
                AutomationProperties.SetHelpText(toggle, hint.Text);
                var missing = OrbitT("Unknown", "\u5f85\u786e\u8ba4");
                BridgeReading(memory, unknown || view.ResidentBytes < 0 ? missing : BridgeSize(view.ResidentBytes));
                BridgeReading(commit, unknown || view.PrivateBytes < 0 ? missing : BridgeSize(view.PrivateBytes));
                BridgeReading(processes, unknown ? missing : view.Processes.ToString());
                BridgeReading(workers, unknown || view.Workers < 0 ? missing : view.Workers.ToString());
                BridgeReading(active, unknown ? missing : view.Active.ToString());
                BridgeReading(idle, unknown || view.IdlePorts < 0 ? missing : view.IdlePorts.ToString());
                note.Text = String.Format(OrbitT("Bridge listens while on. Tool workers start as needed and exit after {0} idle seconds.",
                    "\u5de5\u5177\u8fdb\u7a0b\u6309\u9700\u542f\u52a8\uff0c\u95f2\u7f6e {0} \u79d2\u540e\u9000\u51fa\u3002\u53ea\u8981 Bridge \u5f00\u542f\uff0c\u63a5\u6536\u7a0b\u5e8f\u5c31\u4f1a\u4fdd\u6301\u5f85\u547d\u3002"), view.IdleSeconds);
                BridgeConnection(codex, "Codex", view.Codex, unknown);
                BridgeConnection(claude, "Claude", view.Claude, unknown);
                gravity.Text = view.State == "recovering" ? OrbitT("Retrying", "\u91cd\u8fde\u4e2d") :
                    unknown ? OrbitT("Unknown", "\u5f85\u786e\u8ba4") :
                    view.State == "stopping" ? OrbitT("Stopping", "\u6b63\u5728\u505c\u6b62") :
                    view.AntigravityReady ? OrbitT("Both connected", "\u4e24\u7aef\u5df2\u8fde\u63a5") :
                    view.AntigravityGates > 0 ? OrbitT("Gate only", "\u53ea\u8fde\u4e0a\u53d1\u9001\u7aef") :
                    view.AntigravityReceivers > 0 ? OrbitT("Receiver only", "\u53ea\u8fde\u4e0a\u63a5\u6536\u7aef") :
                    OrbitT("Unavailable", "\u672a\u8fde\u63a5");
                gravity.Foreground = BrushFrom(view.Partial ? OrbitAmber :
                    view.State == "on" && view.AntigravityReady ? OrbitTeal : OrbitSlate);
                AutomationProperties.SetName(gravity, "Antigravity " + gravity.Text);
            };
            PaintBridge();
        }
    }
}
