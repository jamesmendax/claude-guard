using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shell;

namespace ClaudeGuardNative
{
    internal sealed partial class GuardMainWindow
    {
        private RunLogDrawer incidentOverlay;
        private IInputElement incidentReturnFocus;

        private void OpenIncidentDrawer()
        {
            if (Dispatcher.HasShutdownStarted || !IsLoaded) return;
            RestoreWindow();
            ShowIncidentDrawer();
        }

        private void ShowIncidentDrawer()
        {
            if (orbitRoot == null || Dispatcher.HasShutdownStarted) return;
            if (incidentOverlay == null)
            {
                incidentReturnFocus = Keyboard.FocusedElement;
                incidentOverlay = new RunLogDrawer(this);
                Grid.SetColumnSpan(incidentOverlay, Math.Max(1, orbitRoot.ColumnDefinitions.Count));
                Grid.SetRowSpan(incidentOverlay, Math.Max(1, orbitRoot.RowDefinitions.Count));
                Panel.SetZIndex(incidentOverlay, 200);
                orbitRoot.Children.Add(incidentOverlay);
            }
            incidentOverlay.Reload();
        }

        private void CloseIncidentDrawer()
        {
            var drawer = incidentOverlay;
            if (drawer == null) return;
            incidentOverlay = null;
            var previous = incidentReturnFocus as UIElement;
            incidentReturnFocus = null;
            drawer.Detach();
            orbitRoot.Children.Remove(drawer);
            if (!IsVisible || Dispatcher.HasShutdownStarted) return;
            if (previous != null && previous.IsVisible && previous.IsEnabled && previous.Focusable)
                previous.Focus();
            else
                Focus();
        }

        // The log is an independent read-only snapshot. The live dashboard and
        // its guard callbacks stay mounted while the user browses the records.
        private sealed class RunLogDrawer : Grid
        {
            private readonly GuardMainWindow owner;
            private readonly Border sheet;
            private readonly Button close, refresh, selector, newer, older, copy, folder;
            private readonly TextBlock when, title, position, note, empty;
            private readonly TextBox text;
            private readonly ListBox picker;
            private GuardIncident[] records = new GuardIncident[0];
            private int selected = -1;
            private int revision;
            private bool detached;
            private const string Ink = "#172D4E";
            private const string Quiet = "#526986";
            private const string Blue = "#1261E7";

            internal RunLogDrawer(GuardMainWindow window)
            {
                owner = window;
                OrbitIdentify(this, "IncidentDrawer");
                AutomationProperties.SetName(this, OrbitT("Run log", "\u8fd0\u884c\u8bb0\u5f55"));
                WindowChrome.SetIsHitTestVisibleInChrome(this, true);
                KeyboardNavigation.SetTabNavigation(this, KeyboardNavigationMode.Cycle);
                KeyboardNavigation.SetControlTabNavigation(this, KeyboardNavigationMode.Cycle);
                KeyboardNavigation.SetDirectionalNavigation(this, KeyboardNavigationMode.Contained);
                ClipToBounds = true;
                var shade = new Border { Background = BrushFrom("#55132846") };
                shade.MouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    owner.CloseIncidentDrawer();
                };
                Children.Add(shade);

                var layout = new Grid();
                layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                layout.RowDefinitions.Add(new RowDefinition());
                layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                sheet = new Border
                {
                    HorizontalAlignment = HorizontalAlignment.Right,
                    BorderBrush = BrushFrom("#C9DCF5"),
                    BorderThickness = new Thickness(1, 0, 0, 0),
                    Background = OrbitGradient("#F0F6FF", "#FBFDFF", 82),
                    Child = layout
                };
                Children.Add(sheet);

                var top = new DockPanel { LastChildFill = true, Margin = new Thickness(0, 0, 0, 14) };
                close = IconButton("Close", OrbitT("Close run log", "\u5173\u95ed\u8fd0\u884c\u8bb0\u5f55"),
                    "Close", owner.CloseIncidentDrawer);
                refresh = IconButton("Refresh", OrbitT("Refresh", "\u5237\u65b0"), "Check", Reload);
                close.Margin = new Thickness(8, 0, 0, 0);
                DockPanel.SetDock(close, Dock.Right);
                DockPanel.SetDock(refresh, Dock.Right);
                top.Children.Add(close);
                top.Children.Add(refresh);
                var clock = new Border
                {
                    Background = BrushFrom("#DFEDFF"), Width = 36, Height = 36,
                    CornerRadius = new CornerRadius(12), Child = OrbitIcon("Activity", 20, Blue),
                    Margin = new Thickness(0, 0, 11, 0)
                };
                top.Children.Add(clock);
                top.Children.Add(OrbitText(OrbitT("Run log", "\u8fd0\u884c\u8bb0\u5f55"), 22, Ink, true));
                layout.Children.Add(top);

                var navigation = new Grid { Margin = new Thickness(0, 0, 0, 12) };
                navigation.ColumnDefinitions.Add(new ColumnDefinition());
                navigation.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                selector = OrbitButton("IncidentSelect", OrbitT("Choose a run", "\u9009\u62e9\u8fd0\u884c\u8bb0\u5f55"),
                    TogglePicker, 14);
                selector.Background = Brushes.White;
                selector.Padding = new Thickness(12, 7, 10, 7);
                selector.ToolTip = OrbitT("Choose a run", "\u9009\u62e9\u8fd0\u884c\u8bb0\u5f55");
                var summary = new DockPanel();
                var arrow = OrbitIcon("Next", 15, Blue);
                arrow.LayoutTransform = new RotateTransform(90);
                arrow.Margin = new Thickness(10, 0, 0, 0);
                DockPanel.SetDock(arrow, Dock.Right);
                summary.Children.Add(arrow);
                var details = new StackPanel();
                title = ShortLabel(15, Ink, true);
                when = ShortLabel(12, Quiet, false);
                when.Margin = new Thickness(0, 3, 0, 0);
                details.Children.Add(title);
                details.Children.Add(when);
                summary.Children.Add(details);
                selector.Content = summary;
                navigation.Children.Add(selector);
                var moves = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    Margin = new Thickness(10, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center
                };
                newer = IconButton("Newer", OrbitT("Newer run", "\u8f83\u65b0\u7684\u8bb0\u5f55"), "Back",
                    delegate { Select(selected - 1); });
                older = IconButton("Older", OrbitT("Older run", "\u8f83\u65e9\u7684\u8bb0\u5f55"), "Next",
                    delegate { Select(selected + 1); });
                position = OrbitText("", 13, Quiet, true);
                position.Margin = new Thickness(9, 0, 9, 0);
                moves.Children.Add(newer);
                moves.Children.Add(position);
                moves.Children.Add(older);
                Grid.SetColumn(moves, 1);
                navigation.Children.Add(moves);
                Grid.SetRow(navigation, 1);
                layout.Children.Add(navigation);

                var viewer = new Grid();
                text = new TextBox
                {
                    IsReadOnly = true, IsUndoEnabled = false, AcceptsReturn = true,
                    IsReadOnlyCaretVisible = true, TextWrapping = TextWrapping.Wrap,
                    FontFamily = new FontFamily("Consolas, Cascadia Mono, Microsoft YaHei UI"),
                    FontSize = 14, Foreground = BrushFrom(Ink), Background = Brushes.Transparent,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    VerticalContentAlignment = VerticalAlignment.Top, HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    BorderThickness = new Thickness(0), Padding = new Thickness(8, 7, 6, 8)
                };
                OrbitIdentify(text, "IncidentText");
                AutomationProperties.SetName(text, OrbitT("Recorded output", "\u539f\u59cb\u8bb0\u5f55"));
                TextOptions.SetTextFormattingMode(text, TextFormattingMode.Display);
                viewer.Children.Add(text);
                empty = OrbitText("", 15, Quiet, false);
                empty.Margin = new Thickness(22);
                empty.TextAlignment = TextAlignment.Center;
                empty.IsHitTestVisible = false;
                viewer.Children.Add(empty);

                picker = new ListBox
                {
                    Background = Brushes.White, BorderThickness = new Thickness(0),
                    HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    FontSize = 14, Visibility = Visibility.Collapsed,
                    SelectionMode = SelectionMode.Single
                };
                OrbitIdentify(picker, "IncidentList");
                AutomationProperties.SetName(picker, OrbitT("Recent runs", "\u6700\u8fd1\u7684\u8fd0\u884c\u8bb0\u5f55"));
                VirtualizingStackPanel.SetIsVirtualizing(picker, true);
                ScrollViewer.SetHorizontalScrollBarVisibility(picker, ScrollBarVisibility.Disabled);
                var row = new FrameworkElementFactory(typeof(TextBlock));
                row.SetBinding(TextBlock.TextProperty, new Binding());
                row.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
                row.SetValue(FrameworkElement.MarginProperty, new Thickness(10, 9, 10, 9));
                picker.ItemTemplate = new DataTemplate { VisualTree = row };
                if (!SystemParameters.HighContrast)
                {
                    picker.Resources[SystemColors.HighlightBrushKey] = BrushFrom("#E5F0FF");
                    picker.Resources[SystemColors.HighlightTextBrushKey] = BrushFrom("#104FB8");
                }
                picker.MouseLeftButtonUp += delegate(object sender, MouseButtonEventArgs e)
                {
                    var source = e.OriginalSource as DependencyObject;
                    if (source == null || ItemsControl.ContainerFromElement(picker, source) == null) return;
                    Select(picker.SelectedIndex);
                    e.Handled = true;
                };
                viewer.Children.Add(picker);
                var box = new Border
                {
                    Background = Brushes.White, BorderBrush = BrushFrom("#DCE7F6"),
                    BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(16),
                    Padding = new Thickness(6), Child = viewer
                };
                box.IsKeyboardFocusWithinChanged += delegate
                {
                    box.BorderBrush = BrushFrom(box.IsKeyboardFocusWithin ? "#4B8DF5" : "#DCE7F6");
                };
                Grid.SetRow(box, 2);
                layout.Children.Add(box);

                var bottom = new Grid { Margin = new Thickness(0, 9, 0, 0) };
                bottom.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                bottom.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                note = OrbitText("", 12, Quiet, false);
                note.Margin = new Thickness(3, 0, 3, 10);
                OrbitIdentify(note, "IncidentNote");
                bottom.Children.Add(note);
                var tools = new DockPanel();
                folder = OrbitButton("IncidentFolder", "", owner.OpenLogsFolder, 12);
                folder.Padding = new Thickness(10, 9, 10, 9);
                folder.HorizontalAlignment = HorizontalAlignment.Left;
                copy = OrbitButton("IncidentCopy", "", CopyAll, 12);
                copy.Background = OrbitPrimaryBrush();
                copy.Padding = new Thickness(18, 9, 18, 9);
                DockPanel.SetDock(copy, Dock.Right);
                tools.Children.Add(copy);
                tools.Children.Add(folder);
                Grid.SetRow(tools, 1);
                bottom.Children.Add(tools);
                Grid.SetRow(bottom, 3);
                layout.Children.Add(bottom);
                Fit(window.ActualWidth, window.ActualHeight);
                SizeChanged += delegate { Fit(ActualWidth, ActualHeight); };
                Loaded += delegate { if (!detached) close.Focus(); };
            }

            private static Button IconButton(string id, string label, string glyph, Action action)
            {
                var b = OrbitButton("Incident" + id, label, action, 11);
                b.Width = b.Height = 36;
                b.Content = OrbitIcon(glyph, 17, Blue);
                b.Background = Brushes.White;
                b.ToolTip = label;
                return b;
            }

            private static TextBlock ShortLabel(double size, string ink, bool bold)
            {
                var block = OrbitText("", size, ink, bold);
                block.TextWrapping = TextWrapping.NoWrap;
                block.TextTrimming = TextTrimming.CharacterEllipsis;
                return block;
            }

            private void Fit(double width, double height)
            {
                if (width <= 0 || height <= 0) return;
                double available = width <= 660 ? width : Math.Min(780, Math.Max(600, width * .73));
                sheet.Width = available;
                bool compact = available < 450;
                sheet.Padding = compact || height < 520 ? new Thickness(12) : new Thickness(24, 22, 24, 20);
                OrbitSetLabel(folder, compact ? OrbitT("Folder", "\u6587\u4ef6\u5939") :
                    OrbitT("Open log folder", "\u6253\u5f00\u65e5\u5fd7\u6587\u4ef6\u5939"), "Folder", Blue, 14);
                OrbitSetLabel(copy, compact ? OrbitT("Copy all", "\u590d\u5236\u5168\u90e8") :
                    OrbitT("Copy this file", "复制这份记录"), null, "#FFFFFF", 14);
            }

            internal async void Reload()
            {
                if (detached) return;
                int current = ++revision;
                if (IsVisible) close.Focus();
                refresh.IsEnabled = false;
                ShowEmpty(OrbitT("Reading the run log...", "\u6b63\u5728\u8bfb\u53d6\u8fd0\u884c\u8bb0\u5f55..."));
                GuardIncident[] result;
                try
                {
                    result = await Task.Run(() => GuardDiagnostics.RecentIncidents());
                }
                catch (Exception)
                {
                    // Do not display exceptions, paths, or unprocessed log content.
                    result = null;
                }
                if (detached || current != revision || Dispatcher.HasShutdownStarted) return;
                refresh.IsEnabled = true;
                if (result == null)
                {
                    ShowEmpty(OrbitT("The run log could not be read. Refresh or open the log folder.",
                        "\u65e0\u6cd5\u8bfb\u53d6\u8fd0\u884c\u8bb0\u5f55\u3002\u8bf7\u5237\u65b0\u6216\u6253\u5f00\u65e5\u5fd7\u6587\u4ef6\u5939\u3002"));
                    return;
                }
                if (result.Length == 0)
                {
                    ShowEmpty(OrbitT("No run records are available.", "\u6682\u65f6\u6ca1\u6709\u53ef\u67e5\u770b\u7684\u8fd0\u884c\u8bb0\u5f55\u3002"));
                    return;
                }
                PresentRecords(result);
            }

            private static string PartLabel(GuardIncident file)
            {
                if (file.Legacy) return file.Title;
                string[] fields = System.IO.Path.GetFileNameWithoutExtension(file.Title).Split('-');
                int part;
                if (fields.Length != 7 || !Int32.TryParse(fields[6], out part)) return file.Title;
                return OrbitT("Process ", "进程 ") + fields[4] + OrbitT("   ·   Part ", "   ·   第 ") +
                    part.ToString() + OrbitT("", " 份");
            }

            internal void PresentRecords(GuardIncident[] result)
            {
                records = result;
                var labels = new string[records.Length];
                for (int i = 0; i < records.Length; i++)
                    labels[i] = records[i].Time + "   " + PartLabel(records[i]);
                picker.ItemsSource = labels;
                Select(0);
            }

            private void ShowEmpty(string message)
            {
                records = new GuardIncident[0];
                selected = -1;
                picker.Visibility = Visibility.Collapsed;
                picker.ItemsSource = null;
                newer.IsEnabled = older.IsEnabled = selector.IsEnabled = copy.IsEnabled = false;
                position.Text = title.Text = when.Text = text.Text = note.Text = "";
                title.Text = OrbitT("Recent runs", "\u6700\u8fd1\u7684\u8fd0\u884c\u8bb0\u5f55");
                if (GuardRunLog.Unavailable)
                    note.Text = OrbitT("Some records could not be saved.", "部分运行记录未能保存。");
                selector.ToolTip = null;
                AutomationProperties.SetName(selector, title.Text);
                text.Visibility = Visibility.Collapsed;
                empty.Text = message;
                empty.Visibility = Visibility.Visible;
            }

            private async void Select(int index)
            {
                if (index < 0 || index >= records.Length) return;
                bool fromList = picker.IsVisible;
                picker.Visibility = Visibility.Collapsed;
                var run = records[index];
                if (selected >= 0 && selected < records.Length && selected != index)
                    records[selected].Summary = null;
                selected = index;
                int current = ++revision;
                if (run.Summary == null)
                {
                    copy.IsEnabled = false;
                    text.Text = "";
                    text.Visibility = Visibility.Collapsed;
                    empty.Visibility = Visibility.Visible;
                    empty.Text = OrbitT("Reading file...", "正在读取文件…");
                    string content;
                    try { content = await Task.Run(() => GuardDiagnostics.ReadPart(run.Title)); }
                    catch (Exception) { content = null; }
                    if (detached || current != revision || Dispatcher.HasShutdownStarted) return;
                    run.Summary = content;
                }
                bool hasText = !String.IsNullOrEmpty(run.Summary);
                title.Text = PartLabel(run);
                when.Text = run.Time;
                position.Text = (index + 1).ToString() + " / " + records.Length.ToString();
                selector.IsEnabled = records.Length > 1;
                selector.ToolTip = run.Title + "   " + run.Time;
                AutomationProperties.SetName(selector, OrbitT("Choose a run", "\u9009\u62e9\u8fd0\u884c\u8bb0\u5f55") +
                    "   " + run.Time + "   " + run.Title);
                newer.IsEnabled = index > 0;
                older.IsEnabled = index + 1 < records.Length;
                copy.IsEnabled = hasText;
                // Preserve the exact sequence and line breaks supplied by Guard.
                // A legacy run has no inferred stages or replacement outcome.
                text.Text = run.Summary ?? "";
                text.Select(text.Text.Length, 0);
                text.Visibility = hasText ? Visibility.Visible : Visibility.Collapsed;
                if (hasText)
                {
                    text.ScrollToEnd();
                    ScheduleScroll(current, index);
                }
                empty.Visibility = hasText ? Visibility.Collapsed : Visibility.Visible;
                empty.Text = hasText ? "" : OrbitT("This run has no recorded output.",
                    "\u8fd9\u6b21\u8fd0\u884c\u6ca1\u6709\u7559\u4e0b\u8bb0\u5f55\u3002");
                note.Foreground = BrushFrom(GuardRunLog.Unavailable ? "#A64300" : Quiet);
                if (GuardRunLog.Unavailable)
                    note.Text = OrbitT("Some records could not be saved. The log may be incomplete.",
                        "有些记录未能保存，日志可能不完整。");
                else if (run.Legacy)
                    note.Text = OrbitT("Earlier summary log. No additional steps were recorded here.",
                        "这是旧版的摘要，文件里没有更详细的操作记录。");
                else note.Text = hasText ? OrbitT("The latest entry is at the bottom. Older files are in the log folder.",
                    "最新一条在最下方。更早的文件可在日志文件夹里查看。") : "";
                if (fromList || !IsKeyboardFocusWithin)
                {
                    if (hasText) text.Focus();
                    else close.Focus();
                }
            }

            private void ScheduleScroll(int current, int index)
            {
                Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, new Action(delegate
                {
                    if (!detached && revision == current && selected == index && text.SelectionLength == 0)
                        text.ScrollToEnd();
                }));
            }

            private void TogglePicker()
            {
                if (picker.IsVisible)
                {
                    picker.Visibility = Visibility.Collapsed;
                    bool hasText = selected >= 0 && !String.IsNullOrEmpty(records[selected].Summary);
                    text.Visibility = hasText ? Visibility.Visible : Visibility.Collapsed;
                    empty.Visibility = hasText ? Visibility.Collapsed : Visibility.Visible;
                    copy.IsEnabled = hasText;
                    selector.Focus();
                    return;
                }
                if (selected < 0 || records.Length < 2) return;
                copy.IsEnabled = false;
                text.Visibility = empty.Visibility = Visibility.Collapsed;
                picker.SelectedIndex = selected;
                picker.Visibility = Visibility.Visible;
                picker.ScrollIntoView(picker.SelectedItem);
                picker.Focus();
                var row = picker.ItemContainerGenerator.ContainerFromIndex(selected) as ListBoxItem;
                if (row != null) row.Focus();
            }

            private void CopyAll()
            {
                if (selected < 0 || !copy.IsEnabled) return;
                try
                {
                    Clipboard.SetText(records[selected].Summary);
                    note.Text = OrbitT("Run log copied.", "\u5df2\u590d\u5236\u8fd0\u884c\u8bb0\u5f55\u3002");
                    return;
                }
                catch (ExternalException) { }
                catch (InvalidOperationException) { }
                catch (System.Security.SecurityException) { }
                note.Text = OrbitT("Copy failed. Select the text and try again.",
                    "\u65e0\u6cd5\u590d\u5236\u3002\u8bf7\u9009\u53d6\u6587\u5b57\u540e\u518d\u8bd5\u3002");
            }

            protected override void OnPreviewKeyDown(KeyEventArgs e)
            {
                base.OnPreviewKeyDown(e);
                if (e.Handled) return;
                if (e.Key == Key.Escape)
                {
                    if (picker.IsVisible) TogglePicker();
                    else owner.CloseIncidentDrawer();
                }
                else if (picker.IsKeyboardFocusWithin && e.Key == Key.Enter)
                    Select(picker.SelectedIndex);
                else if (Keyboard.Modifiers == ModifierKeys.Control && (e.Key == Key.PageUp || e.Key == Key.PageDown))
                    Select(selected + (e.Key == Key.PageUp ? -1 : 1));
                else return;
                e.Handled = true;
            }

            internal void Detach()
            {
                detached = true;
                revision++;
                records = new GuardIncident[0];
                picker.ItemsSource = null;
                text.Clear();
            }
        }
    }
}
