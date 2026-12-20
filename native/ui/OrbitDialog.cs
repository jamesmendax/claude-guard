using System;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace ClaudeGuardNative
{
    internal static class OrbitDialog
    {
        internal static MessageBoxResult Show(string message, string title, MessageBoxButton buttons,
            MessageBoxImage icon, MessageBoxResult defaultResult = MessageBoxResult.None)
        {
            return Show(null, message, title, buttons, icon, defaultResult);
        }

        internal static MessageBoxResult Show(Window owner, string message, string title,
            MessageBoxButton buttons, MessageBoxImage icon, MessageBoxResult defaultResult = MessageBoxResult.None)
        {
            return Present(owner, message, title, buttons, icon, defaultResult, null);
        }

        internal static string AskWorkspace(Window owner, string initial)
        {
            var input = new TextBox
            {
                TabIndex = 0, Text = initial ?? String.Empty, AcceptsReturn = false, TextWrapping = TextWrapping.Wrap,
                FontSize = 15, Padding = new Thickness(10, 7, 10, 7), Margin = new Thickness(0, 12, 0, 2)
            };
            AutomationProperties.SetName(input, UiStrings.T("Local folder path", "\u672c\u673a\u6587\u4ef6\u5939\u8def\u5f84"));
            AutomationProperties.SetAutomationId(input, "OrbitWorkspacePath");
            var result = Present(owner,
                UiStrings.T("Windows could not return a folder. Paste the full path to a local folder.",
                    "Windows \u6ca1\u80fd\u8fd4\u56de\u6240\u9009\u6587\u4ef6\u5939\u3002\u8bf7\u7c98\u8d34\u672c\u673a\u6587\u4ef6\u5939\u7684\u5b8c\u6574\u8def\u5f84\u3002"),
                UiStrings.T("Choose a workspace for Claude Code", "\u4e3a Claude Code \u9009\u62e9\u5de5\u4f5c\u6587\u4ef6\u5939"),
                MessageBoxButton.OKCancel, MessageBoxImage.Information, MessageBoxResult.Cancel, input);
            return result == MessageBoxResult.OK ? FolderText(input.Text) : null;
        }

        // Only collect text. The caller still validates the local directory before use.
        private static string FolderText(string value)
        {
            string path = value.Trim();
            if (path.Length >= 2 && path[0] == '"' && path[path.Length - 1] == '"')
                path = path.Substring(1, path.Length - 2);
            return String.IsNullOrWhiteSpace(path) ? null : path;
        }

        private static Brush Ink(string colour)
        {
            return (Brush)new BrushConverter().ConvertFromInvariantString(colour);
        }

        private static void Apply(Window source, Control control, string key)
        {
            var style = source == null ? null : source.TryFindResource(key) as Style;
            if (style != null) control.Style = style;
        }

        private static Button ActionButton(Window source, string text, string key, string id)
        {
            var button = new Button
            {
                Content = text, MinWidth = 78, Padding = new Thickness(13, 6, 13, 6),
                Margin = new Thickness(4), MinHeight = 38, FontSize = 14
            };
            Apply(source, button, key);
            AutomationProperties.SetAutomationId(button, "OrbitDialog" + id);
            return button;
        }

        private static Border Badge(MessageBoxImage icon)
        {
            bool warning = icon == MessageBoxImage.Warning;
            bool error = icon == MessageBoxImage.Error;
            return new Border
            {
                Width = 34, Height = 34, CornerRadius = new CornerRadius(12),
                Background = Ink(error ? "#FFF0F4" : warning ? "#FFF7EC" : "#DBEAFF"),
                Margin = new Thickness(0, 0, 12, 0),
                Child = new TextBlock
                {
                    Text = error || warning ? "!" : icon == MessageBoxImage.Question ? "?" : "i",
                    FontWeight = FontWeights.Bold, FontSize = 20,
                    Foreground = Ink(error ? "#BC1839" : warning ? "#995100" : "#1556CF"),
                    HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center
                }
            };
        }

        private static MessageBoxResult Present(Window owner, string message, string title,
            MessageBoxButton buttons, MessageBoxImage icon, MessageBoxResult defaultResult, TextBox input)
        {
            Func<MessageBoxResult> answer;
            var dialog = Create(owner, message, title, buttons, icon, defaultResult, input, out answer);
            dialog.ShowDialog();
            return answer();
        }

        internal static Window Create(Window owner, string message, string title,
            MessageBoxButton buttons, MessageBoxImage icon, MessageBoxResult defaultResult, TextBox input,
            out Func<MessageBoxResult> answer)
        {
            if (buttons != MessageBoxButton.OK && buttons != MessageBoxButton.OKCancel &&
                buttons != MessageBoxButton.YesNo && buttons != MessageBoxButton.YesNoCancel)
                throw new ArgumentOutOfRangeException("buttons");
            var app = Application.Current;
            if (owner == null && app != null && app.CheckAccess())
            {
                foreach (Window window in app.Windows)
                    if (window.IsActive) { owner = window; break; }
                if (owner == null) owner = app.MainWindow;
            }
            bool owned = owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized;
            Size area = SystemParameters.WorkArea.Size;
            var source = owned ? PresentationSource.FromVisual(owner) : null;
            if (source != null && source.CompositionTarget != null)
            {
                var handle = new System.Windows.Interop.WindowInteropHelper(owner).Handle;
                var screen = System.Windows.Forms.Screen.FromHandle(handle).WorkingArea;
                var size = source.CompositionTarget.TransformFromDevice.Transform(new Vector(screen.Width, screen.Height));
                area = new Size(size.X, size.Y);
            }
            double width = Math.Min(input == null ? 500 : 550, area.Width - 24);
            if (owned && owner.ActualWidth > 320) width = Math.Min(width, owner.ActualWidth - 24);
            var dialog = new Window
            {
                Title = String.IsNullOrWhiteSpace(title) ? "Claude Guard" : title,
                WindowStartupLocation = owned ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
                WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize,
                AllowsTransparency = true, Background = Brushes.Transparent, ShowInTaskbar = !owned,
                Width = Math.Max(1, width), MaxHeight = Math.Max(1, Math.Min(640, area.Height - 32)),
                SizeToContent = SizeToContent.Height, UseLayoutRounding = true, SnapsToDevicePixels = true,
                FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI")
            };
            if (owned) dialog.Owner = owner;
            AutomationProperties.SetAutomationId(dialog, input == null ? "OrbitDialog" : "OrbitWorkspaceDialog");
            var layout = new DockPanel();
            dialog.Content = new Border
            {
                CornerRadius = new CornerRadius(18), Background = Ink("#F1F6FF"),
                BorderBrush = Ink("#ADC8E9"), BorderThickness = new Thickness(1),
                Padding = new Thickness(14, 10, 14, 10), Child = layout
            };

            // The dismiss result is fixed before showing the window. Closing it never grants consent.
            bool yesNo = buttons == MessageBoxButton.YesNo || buttons == MessageBoxButton.YesNoCancel;
            bool cancel = buttons == MessageBoxButton.OKCancel || buttons == MessageBoxButton.YesNoCancel;
            MessageBoxResult result = cancel ? MessageBoxResult.Cancel :
                yesNo ? MessageBoxResult.No : MessageBoxResult.OK;
            MessageBoxResult safe = yesNo && defaultResult == MessageBoxResult.No ? MessageBoxResult.No : result;

            var header = new DockPanel { Background = Brushes.Transparent, Margin = new Thickness(4, 0, 0, 10) };
            DockPanel.SetDock(header, Dock.Top);
            layout.Children.Add(header);
            var dismiss = ActionButton(owner, "\u00d7", "GhostButtonStyle", "Close");
            dismiss.TabIndex = 4;
            dismiss.MinWidth = 36;
            dismiss.Padding = new Thickness(0);
            dismiss.FontSize = 21;
            dismiss.ToolTip = UiStrings.T("Close", "\u5173\u95ed");
            AutomationProperties.SetName(dismiss, (string)dismiss.ToolTip);
            dismiss.Click += delegate { dialog.Close(); };
            DockPanel.SetDock(dismiss, Dock.Right);
            header.Children.Add(dismiss);
            if (icon != MessageBoxImage.None) header.Children.Add(Badge(icon));
            header.Children.Add(new TextBlock
            {
                Text = dialog.Title, TextWrapping = TextWrapping.Wrap, FontSize = 19,
                Foreground = Ink("#102544"), FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            header.MouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
            {
                if (!dismiss.IsMouseOver && e.LeftButton == MouseButtonState.Pressed) dialog.DragMove();
            };

            var actions = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
            DockPanel.SetDock(actions, Dock.Bottom);
            layout.Children.Add(actions);
            Button initialFocus = null;
            Button selectFolder = null;
            Action<string, MessageBoxResult> add = delegate(string caption, MessageBoxResult choice)
            {
                bool primary = choice == safe;
                var control = ActionButton(owner, caption, primary ? "PrimaryButtonStyle" : "SecondaryButtonStyle", choice.ToString());
                control.TabIndex = actions.Children.Count + 1;
                if (primary) { initialFocus = control; control.IsDefault = input == null; }
                if (input != null && choice == MessageBoxResult.OK)
                {
                    selectFolder = control;
                    control.IsEnabled = FolderText(input.Text) != null;
                    input.TextChanged += delegate { control.IsEnabled = FolderText(input.Text) != null; };
                }
                control.Click += delegate
                {
                    if (input != null && choice == MessageBoxResult.OK && FolderText(input.Text) == null) return;
                    result = choice;
                    dialog.Close();
                };
                actions.Children.Add(control);
            };
            if (yesNo)
            {
                add(UiStrings.T("Yes", "\u662f"), MessageBoxResult.Yes);
                add(UiStrings.T("No", "\u5426"), MessageBoxResult.No);
            }
            else add(input == null ? UiStrings.T("OK", "\u786e\u5b9a") :
                UiStrings.T("Select folder", "\u9009\u62e9\u6587\u4ef6\u5939"), MessageBoxResult.OK);
            if (cancel) add(UiStrings.T("Cancel", "\u53d6\u6d88"), MessageBoxResult.Cancel);

            var content = new StackPanel { Margin = new Thickness(16, 14, 16, 14) };
            content.Children.Add(new TextBlock
            {
                Text = message ?? String.Empty, TextWrapping = TextWrapping.Wrap, FontSize = 15,
                LineHeight = 23, Foreground = Ink("#243F60")
            });
            if (input != null)
            {
                Apply(owner, input, "CleanTextBoxStyle");
                content.Children.Add(input);
            }
            var scroll = new ScrollViewer
            {
                Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = true
            };
            layout.Children.Add(new Border
            {
                Child = scroll, Background = Brushes.White, CornerRadius = new CornerRadius(12),
                BorderThickness = new Thickness(1), BorderBrush = Ink("#DEEAFA"), Padding = new Thickness(0, 3, 3, 3)
            });
            dialog.PreviewKeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.Key == Key.Escape) { e.Handled = true; dialog.Close(); }
                else if (e.Key == Key.Enter && input != null && input.IsKeyboardFocused)
                {
                    // Pasting a path and pressing Enter must not start a client.
                    e.Handled = true;
                    if (!e.IsRepeat && selectFolder.IsEnabled) selectFolder.Focus();
                }
                else if (e.IsRepeat && (e.Key == Key.Enter || (e.Key == Key.Space && e.OriginalSource is Button)))
                    e.Handled = true;
                else if (e.Key == Key.PageDown) { scroll.PageDown(); e.Handled = true; }
                else if (e.Key == Key.PageUp) { scroll.PageUp(); e.Handled = true; }
            };
            dialog.ContentRendered += delegate
            {
                if (input != null) { input.Focus(); input.SelectAll(); }
                else if (initialFocus != null) initialFocus.Focus();
            };
            answer = delegate { return result; };
            return dialog;
        }
    }
}
