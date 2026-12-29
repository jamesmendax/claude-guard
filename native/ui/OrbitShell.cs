using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using System.Windows.Shell;

namespace ClaudeGuardNative
{
    // Presentation only. The existing owner, tray and console decide what can run.
    internal sealed partial class GuardMainWindow
    {
        private enum OrbitPage { Home, Launch, Connection, Privacy, Activity, Bridge, Icons, Settings, Policy, Cleanup, System, Details }
        private enum OrbitIssue
        {
            None, Pending, Stale, StopUnknown, Stopped, Identity, Busy, Proxy, Adapter, Route, ExitMismatch,
            ExitExpired, LocalExpired, RuleExpired, LocalProof, ChangedPolicy, ProbeInterrupted, Monitor,
            ExitTimeout, LaunchDeadline, ExitMissing, Firewall, Approval, Region, Zone, Client, Startup, Missing, Other, Retrying
        }

        private sealed class OrbitEntry
        {
            internal DateTime Seen;
            internal GuardIconState State;
            internal OrbitIssue Issue;
            internal bool Session;
        }

        private const string OrbitInk = "#102544";
        private const string OrbitSlate = "#415D7C";
        private const string OrbitBlue = "#0064E0";
        private const string OrbitTeal = "#00765F";
        private const string OrbitRed = "#BC1839";
        private const string OrbitAmber = "#995100";
        private const string OrbitLine = "#DEEAF9";

        private readonly List<OrbitEntry> orbitEntries = new List<OrbitEntry>();
        private readonly List<Action> orbitBindings = new List<Action>();
        private readonly Dictionary<GuardIconState, ImageSource> orbitArt = new Dictionary<GuardIconState, ImageSource>();
        private readonly Dictionary<OrbitPage, Button> orbitLinks = new Dictionary<OrbitPage, Button>();
        private readonly ScaleTransform orbitScale = new ScaleTransform();
        private readonly ScaleTransform orbitRailScale = new ScaleTransform();
        private readonly Image orbitLogo = new Image { Width = 44, Height = 44 };
        private readonly TextBlock orbitClient = new TextBlock();
        private readonly TextBlock orbitStateText = new TextBlock();
        private readonly ScrollViewer orbitScroll = new ScrollViewer();
        private readonly StackPanel orbitDetail = new StackPanel();
        private readonly DockPanel orbitTools = new DockPanel { LastChildFill = true };
        private readonly StackPanel orbitRailTop = new StackPanel();
        private readonly Grid orbitPanel = new Grid();
        private readonly Button orbitLanguage = new Button();
        private OrbitPage orbitPage;
        private OrbitPage orbitReturn;
        private GuardResult orbitPrevious;
        private GuardIconState orbitState = GuardIconState.Warning;
        private bool orbitDesktop;
        private bool orbitChoiceMade;
        private bool orbitChinese;
        private bool orbitCompact;
        private bool orbitBuilt;
        private double orbitArtHeight;
        private Viewbox orbitHero;
        private int orbitFilter;

        private static string OrbitT(string en, string sg) { return UiStrings.T(en, sg); }

        private static LinearGradientBrush OrbitGradient(string first, string last, double angle)
        {
            return new LinearGradientBrush(BrushFrom(first).Color, BrushFrom(last).Color, angle);
        }

        private static Brush OrbitPrimaryBrush()
        {
            return OrbitGradient("#0878F4", "#184EDB", 14);
        }

        private static TextBlock OrbitText(string value, double size, string ink, bool bold)
        {
            return new TextBlock
            {
                Text = value, Foreground = BrushFrom(ink), FontSize = size,
                FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
                TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center
            };
        }

        private static void OrbitIdentify(DependencyObject control, string id)
        {
            AutomationProperties.SetAutomationId(control, "Orbit" + id);
        }

        private static void OrbitPosition(Panel panel, UIElement item, double x, double y)
        {
            Canvas.SetLeft(item, x);
            Canvas.SetTop(item, y);
            panel.Children.Add(item);
        }

        private static string OrbitGlyph(string key)
        {
            switch (key)
            {
                case "Home": return "M3,10 L12,3 L21,10 V21 H15 V14 H9 V21 H3 Z";
                case "Launch": return "M22,12 A10,10 0 1 0 2,12 A10,10 0 1 0 22,12 M7,12 H17 M12,7 V17";
                case "Connection": return "M22,12 A10,10 0 1 0 2,12 A10,10 0 1 0 22,12 M2,12 H22 M12,2 C6,6 6,18 12,22 C18,18 18,6 12,2";
                case "Privacy": return "M4,10 H20 V21 H4 Z M7,10 V7 A5,5 0 0 1 17,7 V10 M12,14 V17";
                case "Activity": return "M22,12 A10,10 0 1 0 2,12 A10,10 0 1 0 22,12 M12,6 V12 L16,15";
                case "Bridge": return "M2,9 H17 L12,4 M22,15 H7 L12,20 M17,9 L16,8 M7,15 L8,16";
                case "Icons": return "M2,4 H22 V17 H2 Z M12,17 V21 M8,21 H16 M8,10 L11,13 16,8";
                case "Settings": return "M10,2 H14 L15,5 17,6 20,5 22,9 20,11 V13 L22,15 20,19 17,18 15,19 14,22 H10 L9,19 7,18 4,19 2,15 4,13 V11 L2,9 4,5 7,6 9,5 Z M16,12 A4,4 0 1 0 8,12 A4,4 0 1 0 16,12";
                case "Code": return "M2,4 H22 V20 H2 Z M6,9 L9,12 6,15 M12,15 H17";
                case "Desktop": return "M2,4 H22 V17 H2 Z M12,17 V21 M8,21 H16";
                case "Play": return "M6,4 L20,12 6,20 Z";
                case "Check": return "M3,4 V10 H9 M3,10 A9,9 0 0 1 20,8 M21,20 V14 H15 M21,14 A9,9 0 0 1 4,16";
                case "Wall": return "M2,4 H22 V20 H2 Z M2,9 H22 M2,15 H22 M8,4 V9 M15,9 V15 M9,15 V20";
                case "Next": return "M9,5 L16,12 9,19";
                case "Back": return "M15,5 L8,12 15,19";
                case "Open": return "M5,19 L19,5 M6,5 H19 V18";
                case "Good": return "M22,12 A10,10 0 1 0 2,12 A10,10 0 1 0 22,12 M7,12 L11,16 17,9";
                case "Stop": return "M5,5 H19 V19 H5 Z";
                case "Folder": return "M2,5 H10 L13,8 H22 V20 H2 Z M2,11 H22";
                case "Cleanup": return "M4,6 H20 M9,6 V3 H15 V6 M6,6 L7,21 H17 L18,6 M10,10 V17 M14,10 V17";
                case "Minimize": return "M4,12 H20";
                case "Maximize": return "M5,5 H19 V19 H5 Z";
                case "Close": return "M5,5 L19,19 M19,5 L5,19";
                default: return "M22,12 A10,10 0 1 0 2,12 A10,10 0 1 0 22,12 M12,6 V13 M12,17 V17.2";
            }
        }

        private static Viewbox OrbitIcon(string key, double size, string ink)
        {
            var canvas = new Canvas { Width = 24, Height = 24 };
            canvas.Children.Add(new Path
            {
                Data = Geometry.Parse(OrbitGlyph(key)), Stroke = BrushFrom(ink), StrokeThickness = 1.85,
                StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round
            });
            return new Viewbox { Width = size, Height = size, Child = canvas, VerticalAlignment = VerticalAlignment.Center };
        }

        private static Grid OrbitColumns(double left, double right)
        {
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = left < 0 ? GridLength.Auto : new GridLength(left) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = right < 0 ? GridLength.Auto : new GridLength(right) });
            return grid;
        }

        private static void OrbitColumn(Grid g, UIElement c, int index)
        {
            Grid.SetColumn(c, index);
            g.Children.Add(c);
        }

        private static void OrbitStyleButton(Button button, double radius)
        {
            // A self-contained template avoids changing the existing settings page resources.
            var edge = new FrameworkElementFactory(typeof(Border), "Edge");
            edge.SetValue(Border.CornerRadiusProperty, new CornerRadius(radius));
            edge.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            edge.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            edge.SetValue(Border.BorderBrushProperty, Brushes.Transparent);
            edge.SetValue(Border.BorderThicknessProperty, new Thickness(2));
            var content = new FrameworkElementFactory(typeof(ContentPresenter));
            content.SetValue(ContentPresenter.ContentProperty, new TemplateBindingExtension(ContentControl.ContentProperty));
            content.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            content.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Stretch);
            edge.AppendChild(content);
            var template = new ControlTemplate(typeof(Button)) { VisualTree = edge };
            var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushFrom("#648ABFFB"), "Edge"));
            template.Triggers.Add(hover);
            var focus = new Trigger { Property = UIElement.IsKeyboardFocusedProperty, Value = true };
            focus.Setters.Add(new Setter(Border.BorderBrushProperty, BrushFrom("#4387E8"), "Edge"));
            template.Triggers.Add(focus);
            var press = new Trigger { Property = Button.IsPressedProperty, Value = true };
            press.Setters.Add(new Setter(UIElement.OpacityProperty, 0.72, "Edge"));
            template.Triggers.Add(press);
            var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            disabled.Setters.Add(new Setter(UIElement.OpacityProperty, 0.51, "Edge"));
            template.Triggers.Add(disabled);
            button.Template = template;
            button.BorderThickness = new Thickness(0);
            button.Padding = new Thickness(0);
            button.Background = Brushes.Transparent;
            button.Cursor = Cursors.Hand;
            button.FocusVisualStyle = null;
        }

        private static Button OrbitButton(string id, string label, Action action, double radius)
        {
            var b = new Button();
            OrbitStyleButton(b, radius);
            OrbitIdentify(b, id);
            AutomationProperties.SetName(b, label);
            b.Click += delegate { action(); };
            return b;
        }

        private static UIElement OrbitButtonLabel(string label, string glyph, string ink, double size)
        {
            var stack = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
            if (glyph != null)
            {
                var image = OrbitIcon(glyph, size + 2, ink);
                image.Margin = new Thickness(0, 0, 10, 0);
                stack.Children.Add(image);
            }
            stack.Children.Add(OrbitText(label, size, ink, true));
            return stack;
        }

        private static void OrbitSetLabel(Button button, string label, string glyph, string ink, double size)
        {
            string key = label + "|" + glyph + "|" + ink;
            if (String.Equals(button.Tag as string, key, StringComparison.Ordinal)) return;
            button.Tag = key;
            button.Content = OrbitButtonLabel(label, glyph, ink, size);
            AutomationProperties.SetName(button, label);
        }

        private static Button OrbitPill(string id, string label, string glyph, bool primary, Action action)
        {
            var b = OrbitButton(id, label, action, 30);
            b.MinHeight = 55;
            b.Padding = new Thickness(26, 6, 26, 6);
            b.Background = primary ? OrbitPrimaryBrush() : (Brush)Brushes.White;
            b.Effect = new DropShadowEffect { BlurRadius = 13, ShadowDepth = 5, Direction = 270, Opacity = 0.13, Color = BrushFrom("#235093").Color };
            OrbitSetLabel(b, label, glyph, primary ? "#FFFFFF" : OrbitInk, 18);
            return b;
        }

        private static Button OrbitLink(string id, string label, string icon, Action action)
        {
            var b = OrbitButton(id, label, action, 13);
            b.Padding = new Thickness(8, 6, 8, 6);
            OrbitSetLabel(b, label, icon, OrbitBlue, 16);
            return b;
        }

        private ImageSource OrbitPicture(GuardIconState state)
        {
            ImageSource source;
            if (!orbitArt.TryGetValue(state, out source))
            {
                source = AppIcons.CreateWindowIconSource(state);
                orbitArt.Add(state, source);
            }
            return source;
        }

        private static Image OrbitImage(ImageSource source, double size)
        {
            var image = new Image { Source = source, Width = size, Height = size, Stretch = Stretch.Uniform };
            RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.HighQuality);
            return image;
        }

        private static Border OrbitCard(UIElement inner)
        {
            return new Border
            {
                Background = Brushes.White, CornerRadius = new CornerRadius(26), Child = inner,
                Effect = new DropShadowEffect { BlurRadius = 17, ShadowDepth = 6, Direction = 270,
                    Opacity = 0.065, Color = BrushFrom("#1F5594").Color }
            };
        }

        private static string OrbitPageName(OrbitPage page)
        {
            switch (page)
            {
                case OrbitPage.Home: return OrbitT("Home", "\u9996\u9875");
                case OrbitPage.Launch: return OrbitT("Launch Claude", "\u542f\u52a8 Claude");
                case OrbitPage.Connection: return OrbitT("Connection", "\u8fde\u63a5");
                case OrbitPage.Privacy: return OrbitT("Privacy", "\u9690\u79c1");
                case OrbitPage.Activity: return OrbitT("Activity", "\u6d3b\u52a8\u8bb0\u5f55");
                case OrbitPage.Bridge: return "MCP Bridge";
                case OrbitPage.Icons: return OrbitT("Status icons", "\u72b6\u6001\u56fe\u6807");
                case OrbitPage.Settings: return OrbitT("Settings", "\u8bbe\u7f6e");
                case OrbitPage.Policy: return OrbitT("Exit policy", "\u51fa\u53e3\u89c4\u5219");
                case OrbitPage.Cleanup: return OrbitT("Desktop cleanup", "\u684c\u9762\u6e05\u7406");
                case OrbitPage.System: return OrbitT("System and maintenance", "\u7cfb\u7edf\u4e0e\u7ef4\u62a4");
                default: return OrbitT("Protection details", "\u9632\u62a4\u8be6\u60c5");
            }
        }

        private static OrbitPage OrbitSection(OrbitPage page)
        {
            if (page == OrbitPage.Policy || page == OrbitPage.Details) return OrbitPage.Connection;
            if (page == OrbitPage.System || page == OrbitPage.Cleanup) return OrbitPage.Settings;
            return page;
        }

        private Grid orbitRoot;

        private UIElement BuildOrbitShell()
        {
            var root = new Grid { ClipToBounds = true };
            orbitRoot = root;
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            root.ColumnDefinitions.Add(new ColumnDefinition());
            var wash = new LinearGradientBrush { StartPoint = new Point(.20, 0), EndPoint = new Point(.95, 1) };
            wash.GradientStops.Add(new GradientStop(BrushFrom("#F0F0FF").Color, 0));
            wash.GradientStops.Add(new GradientStop(BrushFrom("#EAF5FF").Color, .44));
            wash.GradientStops.Add(new GradientStop(BrushFrom("#EAFAF6").Color, 1));
            root.Background = wash;
            var glow = new RadialGradientBrush(Colors.White, Colors.Transparent)
            {
                Center = new Point(.53, -.02), GradientOrigin = new Point(.53, -.02),
                RadiusX = .61, RadiusY = .89, Opacity = .71
            };
            OrbitColumn(root, new Border { Background = glow, IsHitTestVisible = false }, 1);
            OrbitColumn(root, OrbitRail(), 0);
            var content = new Grid();
            content.RowDefinitions.Add(new RowDefinition { Height = new GridLength(40) });
            content.RowDefinitions.Add(new RowDefinition());
            OrbitColumn(root, content, 1);

            var caption = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            OrbitCaption(caption, "Minimize", delegate { WindowState = WindowState.Minimized; });
            OrbitCaption(caption, "Maximize", delegate
            {
                WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
            });
            OrbitCaption(caption, "Close", Close);
            content.Children.Add(caption);

            orbitScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            orbitScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
            orbitScroll.PanningMode = PanningMode.VerticalOnly;
            orbitScroll.Focusable = false;
            orbitPanel.HorizontalAlignment = HorizontalAlignment.Center;
            orbitPanel.VerticalAlignment = VerticalAlignment.Top;
            orbitPanel.LayoutTransform = orbitScale;
            orbitPanel.MaxWidth = 960;
            orbitScroll.Content = orbitPanel;
            Grid.SetRow(orbitScroll, 1);
            content.Children.Add(orbitScroll);

            orbitDetail.Margin = new Thickness(0, 2, 0, 16);
            orbitTools.Margin = new Thickness(0, 0, 0, 13);
            orbitDetail.Children.Add(orbitTools);
            OrbitStyleButton(orbitLanguage, 15);
            OrbitIdentify(orbitLanguage, "Language");
            orbitLanguage.Background = Brushes.White;
            orbitLanguage.Padding = new Thickness(15, 6, 15, 6);
            orbitLanguage.Click += delegate { OrbitSwitch(); };
            pageHost.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            pageHost.VerticalContentAlignment = VerticalAlignment.Top;
            orbitDetail.Children.Add(pageHost);

            root.SizeChanged += delegate { OrbitResize(root.ActualWidth, root.ActualHeight); };
            orbitChinese = UiStrings.IsChinese;
            OrbitResize(Width, Height);
            orbitBuilt = true;
            OrbitShow(OrbitPage.Home);
            return root;
        }

        private void OrbitCaption(Panel panel, string id, Action action)
        {
            string label = id == "Minimize" ? OrbitT("Minimize", "\u6700\u5c0f\u5316") :
                id == "Maximize" ? OrbitT("Maximize or restore", "\u653e\u5927\u6216\u8fd8\u539f") : OrbitT("Close", "\u5173\u95ed");
            var b = OrbitButton(id, label, action, 7);
            b.ToolTip = label;
            b.Width = 43;
            b.Height = 36;
            b.Content = OrbitIcon(id, 16, OrbitSlate);
            WindowChrome.SetIsHitTestVisibleInChrome(b, true);
            panel.Children.Add(b);
        }

        private void OrbitResize(double w, double h)
        {
            if (Double.IsNaN(w) || Double.IsNaN(h) || w < 1 || h < 1) return;
            // Measure the content below the window controls. Navigation and pages have
            // independent bounds so a short screen does not squeeze the details sideways.
            double railScale = Math.Max(.60, Math.Min(1.12, Math.Min(w / 1270, h / 746)));
            orbitRailScale.ScaleX = orbitRailScale.ScaleY = railScale;
            double room = Math.Max(1, w - 310 * railScale - 42);
            double pageScale = Math.Max(.56, Math.Min(1.16, Math.Min(room / 734, (h - 40) / 740)));
            orbitScale.ScaleX = orbitScale.ScaleY = pageScale;
            orbitPanel.Width = Math.Min(orbitPage >= OrbitPage.Policy ? 948 : 842, room / pageScale);
            double available = Math.Max(1, h - 40) / pageScale;
            bool compact = available < 850;
            orbitArtHeight = Math.Max(105, Math.Min(267, available - (compact ? 575 : 635)));
            orbitRailTop.Margin = new Thickness(0, h / railScale < 806 ? 30 : 46, 0, 0);
            orbitScroll.Padding = new Thickness(12, 0, 12, 0);
            if (compact != orbitCompact)
            {
                orbitCompact = compact;
                if (orbitBuilt && orbitPage == OrbitPage.Home) OrbitShow(OrbitPage.Home);
            }
            if (orbitHero != null) orbitHero.Height = orbitArtHeight;
        }

        private UIElement OrbitRail()
        {
            var rail = new Grid { Margin = new Thickness(25, 0, 23, 26) };
            rail.RowDefinitions.Add(new RowDefinition());
            rail.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var brand = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(8, 0, 0, 27) };
            RenderOptions.SetBitmapScalingMode(orbitLogo, BitmapScalingMode.HighQuality);
            brand.Children.Add(orbitLogo);
            var word = OrbitText("Claude Guard", 25, OrbitInk, true);
            word.FontWeight = FontWeights.Bold;
            word.Margin = new Thickness(13, 0, 0, 0);
            brand.Children.Add(word);
            orbitRailTop.Children.Add(brand);
            for (int i = 0; i < 5; i++) OrbitAddNavigation(orbitRailTop, (OrbitPage)i);
            OrbitAddNavigation(orbitRailTop, OrbitPage.Bridge);
            rail.Children.Add(orbitRailTop);
            var footer = new StackPanel();
            OrbitAddNavigation(footer, OrbitPage.Icons);
            OrbitAddNavigation(footer, OrbitPage.Settings);
            var pick = OrbitButton("CurrentApp", OrbitPageName(OrbitPage.Launch), delegate { OrbitShow(OrbitPage.Launch); }, 23);
            pick.Background = BrushFrom("#9DFFFFFF");
            pick.Margin = new Thickness(0, 18, 0, 0);
            pick.Height = 76;
            var app = OrbitColumns(70, 36);
            var tile = new Border { Width = 48, Height = 48, CornerRadius = new CornerRadius(15), Background = Brushes.White };
            OrbitColumn(app, tile, 0);
            var copy = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            orbitClient.FontSize = 17;
            orbitClient.FontWeight = FontWeights.SemiBold;
            orbitClient.Foreground = BrushFrom(OrbitInk);
            orbitStateText.FontSize = 15;
            orbitStateText.Foreground = BrushFrom(OrbitSlate);
            orbitStateText.Margin = new Thickness(0, 3, 0, 0);
            orbitStateText.TextTrimming = TextTrimming.CharacterEllipsis;
            copy.Children.Add(orbitClient);
            copy.Children.Add(orbitStateText);
            OrbitColumn(app, copy, 1);
            OrbitColumn(app, OrbitIcon("Next", 17, OrbitSlate), 2);
            pick.Content = app;
            footer.Children.Add(pick);
            Grid.SetRow(footer, 1);
            rail.Children.Add(footer);
            orbitAppTile = tile;
            return new Border
            {
                Width = 310, LayoutTransform = orbitRailScale, Child = rail,
                BorderThickness = new Thickness(0, 0, 1, 0), BorderBrush = BrushFrom("#DDE6F7"),
                Background = OrbitGradient("#FCF7FE", "#EDF5FF", 72)
            };
        }

        private Border orbitAppTile;

        private void OrbitAddNavigation(StackPanel panel, OrbitPage page)
        {
            var b = OrbitButton(page.ToString(), OrbitPageName(page), delegate { OrbitShow(page); }, 19);
            b.Height = 55;
            b.Margin = new Thickness(0, 0, 0, 5);
            orbitLinks.Add(page, b);
            panel.Children.Add(b);
        }

        private void OrbitSelect()
        {
            foreach (var pair in orbitLinks)
            {
                var selected = pair.Key == OrbitSection(orbitPage);
                var b = pair.Value;
                string name = OrbitPageName(pair.Key);
                string ink = selected ? "#FFFFFF" : OrbitInk;
                var row = OrbitColumns(53, pair.Key == OrbitPage.Bridge ? -1 : 0);
                row.Height = 54;
                row.ClipToBounds = true;
                OrbitColumn(row, OrbitIcon(pair.Key.ToString(), 24, ink), 0);
                var label = OrbitText(name, 18, ink, true);
                label.FontWeight = selected ? FontWeights.Bold : FontWeights.SemiBold;
                OrbitColumn(row, label, 1);
                if (pair.Key == OrbitPage.Bridge)
                {
                    bridgeRailStatus = OrbitText(BridgeStateLabel(), 14, ink, true);
                    bridgeRailStatus.Margin = new Thickness(5, 0, 17, 0);
                    OrbitColumn(row, bridgeRailStatus, 2);
                }
                else if (selected)
                {
                    var arc = new Canvas { IsHitTestVisible = false };
                    var orbit = new Path
                    {
                        Stroke = BrushFrom("#64A9DDFF"), StrokeThickness = 1,
                        Data = Geometry.Parse("M-18,-13 C-89,15 -79,69 0,35")
                    };
                    OrbitPosition(arc, orbit, 0, 0);
                    OrbitPosition(arc, new Ellipse { Width = 7, Height = 7, Fill = BrushFrom("#B8F6FF") }, -26, 34);
                    OrbitColumn(row, arc, 2);
                }
                b.Content = row;
                b.Background = selected ? OrbitPrimaryBrush() : Brushes.Transparent;
                b.Effect = selected ? new DropShadowEffect { BlurRadius = 13, Direction = 270, ShadowDepth = 5, Opacity = .16, Color = BrushFrom("#224086").Color } : null;
                AutomationProperties.SetName(b, name);
                AutomationProperties.SetItemStatus(b, selected ? OrbitT("Selected", "\u5df2\u9009") : String.Empty);
            }
        }

        private void NavigateOrbit(int tabIndex)
        {
            switch (tabIndex)
            {
                case 1: OrbitShow(OrbitPage.Policy); break;
                case 2: OrbitShow(OrbitPage.Cleanup); break;
                case 3: OrbitShow(OrbitPage.System); break;
                default: OrbitShow(OrbitPage.Home); break;
            }
        }

        private void OrbitSwitch()
        {
            SwitchLanguage(UiStrings.IsChinese ? "en" : "zh");
        }

        private void OrbitShow(OrbitPage page)
        {
            if (!orbitBuilt) return;
            orbitRevision++;
            bool changed = orbitPage != page;
            if (changed && page >= OrbitPage.Policy)
                orbitReturn = orbitPage < OrbitPage.Policy ? orbitPage : OrbitSection(page);
            orbitPage = page;
            orbitBindings.Clear();
            bridgeRender = null;
            OrbitSelect();
            PaintBridge();
            orbitHero = null;
            orbitPanel.Children.Clear();
            orbitTools.Children.Clear();
            if (orbitScroll.ActualWidth > 0)
                orbitPanel.Width = Math.Min(page >= OrbitPage.Policy ? 948 : 842,
                    Math.Max(1, orbitScroll.ActualWidth - 42) / orbitScale.ScaleX);
            if (page >= OrbitPage.Policy)
            {
                if (page == OrbitPage.Policy)
                {
                    if (changed) exitPolicyPage.LoadCurrentPolicy();
                    pageHost.Content = exitPolicyPage;
                }
                else if (page == OrbitPage.Cleanup)
                {
                    if (changed) hygienePage.RefreshScan();
                    pageHost.Content = hygienePage;
                }
                else if (page == OrbitPage.System)
                {
                    if (changed) systemPage.UpdateStatus(lastResult);
                    pageHost.Content = systemPage;
                }
                else pageHost.Content = overviewPage;
                var back = OrbitLink("Back", OrbitT("Back", "返回"), "Back", delegate { OrbitShow(orbitReturn); });
                DockPanel.SetDock(back, Dock.Left);
                orbitTools.Children.Add(back);
                OrbitSetLabel(orbitLanguage, OrbitT("中文", "English"), null, OrbitBlue, 15);
                DockPanel.SetDock(orbitLanguage, Dock.Right);
                orbitTools.Children.Add(orbitLanguage);
                var label = OrbitText(OrbitPageName(page), 25, OrbitInk, true);
                label.Margin = new Thickness(14, 0, 16, 0);
                OrbitIdentify(label, "Heading");
                orbitTools.Children.Add(label);
                orbitPanel.Children.Add(orbitDetail);
            }
            else
            {
                var body = new StackPanel { Margin = new Thickness(0, page == OrbitPage.Home ? 0 : 6, 0, 13) };
                orbitPanel.Children.Add(body);
                switch (page)
                {
                    case OrbitPage.Home: OrbitHome(body); break;
                    case OrbitPage.Launch: OrbitLaunch(body); break;
                    case OrbitPage.Connection: OrbitConnection(body); break;
                    case OrbitPage.Privacy: OrbitPrivacy(body); break;
                    case OrbitPage.Activity: OrbitActivity(body); break;
                    case OrbitPage.Bridge: OrbitBridge(body); break;
                    case OrbitPage.Icons: OrbitIcons(body); break;
                    case OrbitPage.Settings: OrbitSettings(body); break;
                }
            }
            if (changed) orbitScroll.ScrollToTop();
            OrbitUpdate();
        }

        private void OrbitUpdate()
        {
            bool desktop = OrbitSelectedDesktop();
            if (!Object.Equals(orbitAppTile.Tag, desktop))
            {
                orbitAppTile.Child = OrbitIcon(desktop ? "Desktop" : "Code", 22, OrbitBlue);
                orbitAppTile.Tag = desktop;
            }
            orbitLogo.Source = OrbitPicture(orbitState);
            orbitClient.Text = orbitState == GuardIconState.Protected ? "Claude Guard" :
                desktop ? "Claude Desktop" : "Claude Code";
            orbitStateText.Text = OrbitStateLabel(orbitState, OrbitBusy());
            for (int i = 0; i < orbitBindings.Count; i++) orbitBindings[i]();
        }

        private void SyncOrbit(GuardIconState state)
        {
            if (!orbitBuilt) return;
            bool lostFreshness = state == GuardIconState.Warning && orbitState == GuardIconState.Protected && OrbitStale();
            orbitState = state;
            if (lastResult != null && (lostFreshness || !Object.ReferenceEquals(lastResult, orbitPrevious)) && !OrbitBusy())
            {
                orbitPrevious = lastResult;
                orbitEntries.Insert(0, new OrbitEntry
                {
                    Seen = DateTime.Now, State = state, Issue = OrbitProblem(),
                    Session = lastResult.SessionMonitored || lastResult.VerifiedDesktopSession || lastResult.VerifiedStudioOnly
                });
                if (orbitEntries.Count > 60) orbitEntries.RemoveAt(60);
            }
            if (UiStrings.IsChinese != orbitChinese)
            {
                orbitChinese = UiStrings.IsChinese;
                OrbitShow(orbitPage);
            }
            else OrbitUpdate();
        }

        private bool OrbitBusy()
        {
            return activeMode != null && !((activeMode == "Launch" || activeMode == "Adopt") &&
                lastResult != null && lastResult.SessionMonitored);
        }

        private bool OrbitStale()
        {
            return (activeMode == "Launch" || activeMode == "Adopt") && lastResult != null &&
                lastResult.SessionMonitored && !FreshMonitor();
        }

        private bool OrbitSelectedDesktop()
        {
            if (orbitChoiceMade) return orbitDesktop;
            return lastResult != null && (lastResult.VerifiedDesktopSession ||
                (lastResult.DesktopReady && !lastResult.CliReady));
        }

        private bool OrbitMayOpen(bool desktop)
        {
            if (OrbitBusy() || OrbitStale() || lastResult == null || desktopFocusPending ||
                (lastResult.ShutdownStatus == "Unconfirmed" && !lastResult.Ok)) return false;
            return desktop ? trayOpenDesktopItem.Enabled && CanOpenDesktop(lastResult, sessionZone, activeMode)
                           : trayOpenCliItem.Enabled && CanOpenCli(lastResult, sessionZone, activeMode);
        }

        private void OrbitOpen()
        {
            bool desktop = OrbitSelectedDesktop();
            if (!OrbitMayOpen(desktop)) return;
            if (desktop)
            {
                StartGuardedDesktopLaunch();
                return;
            }
            if (!OrbitHasFolder())
            {
                if (orbitPage != OrbitPage.Launch) OrbitShow(OrbitPage.Launch);
                OrbitPickFolder();
                return;
            }
            if (!OrbitKnownPermission()) return;
            if (orbitPage == OrbitPage.Home && (orbitContinue || orbitPermission != "default"))
            {
                OrbitShow(OrbitPage.Launch);
                return;
            }
            LaunchGuardedCliTerminal();
            OrbitUpdate();
        }

        private string OrbitAction()
        {
            if (orbitPage == OrbitPage.Home && !OrbitSelectedDesktop())
            {
                if (!OrbitHasFolder()) return OrbitT("Choose workspace", "\u9009\u62e9\u5de5\u4f5c\u6587\u4ef6\u5939");
                if (orbitContinue || orbitPermission != "default") return OrbitT("Review launch", "\u67e5\u770b\u542f\u52a8\u9009\u9879");
            }
            return OrbitSelectedDesktop() ? DesktopActionLabel(lastResult) : OrbitT("Launch Claude Code", "\u542f\u52a8 Claude Code");
        }

        private static string OrbitStateLabel(GuardIconState state, bool checking)
        {
            if (state == GuardIconState.Blocked) return OrbitT("Blocked", "\u5df2\u963b\u6b62");
            if (checking) return OrbitT("Checking", "\u68c0\u67e5\u4e2d");
            if (state == GuardIconState.Protected) return OrbitT("Protected", "\u9632\u62a4\u4e2d");
            if (state == GuardIconState.Ready) return OrbitT("Ready", "\u5df2\u5c31\u7eea");
            return OrbitT("Needs attention", "\u9700\u8981\u7559\u610f");
        }

        // ProtectionTrip also carries diagnostic ages. Interpret only the
        // exact reason and leave the complete value available in Activity.
        private static OrbitIssue OrbitTripIssue(string line)
        {
            if (String.IsNullOrWhiteSpace(line)) return OrbitIssue.None;
            string reason = line.Trim();
            int separator = reason.IndexOfAny(new[] { ' ', '\t', '\r', '\n' });
            if (separator >= 0) reason = reason.Substring(0, separator);
            switch (reason)
            {
                case "ExitExpired": case "ExitStale": return OrbitIssue.ExitExpired;
                case "LocalExpired": return OrbitIssue.LocalExpired;
                case "Firewall1Expired": case "Firewall2Expired": return OrbitIssue.RuleExpired;
                case "LocalInvalid": case "LocalCheckFailed": case "FirewallInvalid": return OrbitIssue.LocalProof;
                case "PolicyChanged": return OrbitIssue.ChangedPolicy;
                case "BindingChanged": return OrbitIssue.Adapter;
                case "RouteChanged": return OrbitIssue.Route;
                case "ExitRejected": return OrbitIssue.ExitMismatch;
                case "ExitInterrupted": return OrbitIssue.ProbeInterrupted;
                case "ExitUnverified": return OrbitIssue.ExitTimeout;
                case "MonitorError": return OrbitIssue.Monitor;
                case "FirewallCoverage": return OrbitIssue.Firewall;
                case "ProcessIdentity": return OrbitIssue.Identity;
                case "TimeZoneChanged": return OrbitIssue.Zone;
                case "ProxyChanged": return OrbitIssue.Proxy;
            }
            return OrbitIssue.None;
        }

        private OrbitIssue OrbitProblem()
        {
            GuardResult r = lastResult;
            if (r == null) return OrbitIssue.Pending;
            if (r.ShutdownStatus == "Unconfirmed") return OrbitIssue.StopUnknown;
            if (GuardDiagnostics.LiveTrip(r))
            {
                OrbitIssue cause = OrbitTripIssue(r.ProtectionTrip);
                if (cause != OrbitIssue.None) return cause;
            }
            if (OrbitStale()) return OrbitIssue.Stale;
            if (r.ProcessIdentityFailure) return OrbitIssue.Identity;
            if (r.FirewallSetupReason == "AdapterChanged") return OrbitIssue.Adapter;
            if (r.ExitStatus == "Policy mismatch") return OrbitIssue.ExitMismatch;
            if (r.GuardReason == "admission-local-expired" || r.GuardReason == "admission-firewall-expired")
                return OrbitIssue.LaunchDeadline;
            if (r.ExitFailureStage == "Deadline" && !String.IsNullOrEmpty(r.AdmissionTiming) &&
                !r.AdoptedSession && r.ShutdownStatus == "NotAttempted") return OrbitIssue.LaunchDeadline;
            if (r.ExitStatus == "Retrying" && r.SessionMonitored) return OrbitIssue.Retrying;
            if (r.ExitStatus == "Probe failed") return OrbitIssue.ExitTimeout;
            if (r.ShutdownStatus == "Confirmed" && !r.Ok) return OrbitIssue.Stopped;
            if (r.GuardReason == "capacity") return OrbitIssue.Busy;
            if (r.RegionalStatus == "Blocked" || r.RegionalStatus == "Unverified") return OrbitIssue.Region;
            if (!String.IsNullOrWhiteSpace(r.ProxyIssue) && r.ProxyIssue != "None") return OrbitIssue.Proxy;
            if (r.ExitFailureStage == "Bind") return OrbitIssue.Adapter;
            if (r.Route != "VPN route verified") return OrbitIssue.Route;
            if (GuardEngine.NeedsFirewallApproval(r)) return OrbitIssue.Approval;
            if (r.Firewall != "Effective blocks verified") return OrbitIssue.Firewall;
            if (r.TimeZoneStatus == "ExitVerificationRequired" || r.TimeZoneStatus == "ExitPolicyMissing" ||
                r.ExitStatus == "Not configured" || r.ExitStatus == "Disabled") return OrbitIssue.ExitMissing;
            if (r.TimeZoneStatus == "Unknown" || SessionTimeZoneConflicts(r, sessionZone) ||
                (r.TimeZoneStatus == "Mismatch" && !TimeZoneAllowsLaunch(r, sessionZone))) return OrbitIssue.Zone;
            if (r.RunningClaudeCount > 0 && !r.VerifiedDesktopSession && !r.VerifiedStudioOnly && !r.SessionMonitored)
                return OrbitIssue.Client;
            if (r.DesktopAutoStartChecked && r.DesktopAutoStart) return OrbitIssue.Startup;
            if (!r.CliReady && !r.DesktopReady && !r.VerifiedDesktopSession && !r.VerifiedStudioOnly && !r.SessionMonitored)
                return OrbitIssue.Missing;
            return orbitState == GuardIconState.Ready || orbitState == GuardIconState.Protected
                ? OrbitIssue.None : OrbitIssue.Other;
        }

        // Only bounded, translated facts enter the new pages. A raw exception can contain private data.
        private static string OrbitReason(OrbitIssue issue)
        {
            switch (issue)
            {
                case OrbitIssue.Pending: return OrbitT("Waiting for the first check.", "\u6b63\u5728\u7b49\u5019\u9996\u6b21\u68c0\u67e5\u7ed3\u679c\u3002");
                case OrbitIssue.ExitExpired: return OrbitT("The previous exit check expired before a new result was available.", "\u4e0a\u6b21\u51fa\u53e3\u68c0\u67e5\u7ed3\u679c\u5df2\u8fc7\u671f\uff0c\u65b0\u7ed3\u679c\u8fd8\u672a\u6536\u5230\u3002");
                case OrbitIssue.LocalExpired: return OrbitT("The local protection check did not finish in time.", "\u672c\u673a\u9632\u62a4\u68c0\u67e5\u672a\u80fd\u53ca\u65f6\u5b8c\u6210\u3002");
                case OrbitIssue.RuleExpired: return OrbitT("A firewall check did not finish in time.", "\u9632\u706b\u5899\u68c0\u67e5\u672a\u80fd\u53ca\u65f6\u5b8c\u6210\u3002");
                case OrbitIssue.LocalProof: return OrbitT("Guard could not verify the latest local checks.", "Guard \u65e0\u6cd5\u6838\u5b9e\u6700\u65b0\u7684\u672c\u673a\u68c0\u67e5\u7ed3\u679c\u3002");
                case OrbitIssue.ChangedPolicy: return OrbitT("The saved policy changed or could not be verified.", "\u5df2\u4fdd\u5b58\u7684\u89c4\u5219\u6709\u53d8\u52a8\uff0c\u6216\u6682\u65f6\u65e0\u6cd5\u6838\u5b9e\u3002");
                case OrbitIssue.ProbeInterrupted: return OrbitT("The network exit check was interrupted.", "\u7f51\u7edc\u51fa\u53e3\u68c0\u67e5\u4e2d\u65ad\u3002");
                case OrbitIssue.Monitor: return OrbitT("The protection monitor reported an error. Review the trip log in Activity.", "\u76d1\u6d4b\u7a0b\u5e8f\u53d1\u751f\u9519\u8bef\u3002\u8bf7\u5728\u6d3b\u52a8\u8bb0\u5f55\u67e5\u770b\u9632\u62a4\u8b66\u62a5\u3002");
                case OrbitIssue.Stale: return OrbitT("The last monitoring update expired. Guard is waiting for a fresh result.", "\u4e0a\u6b21\u76d1\u6d4b\u7ed3\u679c\u5df2\u8fc7\u671f\u3002Guard \u6b63\u5728\u7b49\u5019\u65b0\u7ed3\u679c\u3002");
                case OrbitIssue.StopUnknown: return OrbitT("Guard could not confirm that Claude closed. Check running apps before trying again.", "\u5c1a\u672a\u786e\u8ba4 Claude \u5df2\u5173\u95ed\u3002\u8bf7\u5148\u67e5\u770b\u4ecd\u5728\u8fd0\u884c\u7684\u5e94\u7528\u3002");
                case OrbitIssue.Stopped: return OrbitT("Guard confirmed that the session ended. Review protection details before reopening Claude.", "Guard \u5df2\u786e\u8ba4\u5e94\u7528\u5173\u95ed\u3002\u8bf7\u5148\u67e5\u770b\u9632\u62a4\u8be6\u60c5\uff0c\u518d\u91cd\u65b0\u6253\u5f00 Claude\u3002");
                case OrbitIssue.Identity: return OrbitT("Guard could not verify the identity of a running app.", "Guard \u65e0\u6cd5\u786e\u8ba4\u8fd0\u884c\u4e2d\u5e94\u7528\u7684\u8eab\u4efd\u3002");
                case OrbitIssue.Busy: return OrbitT("Another operation is using Guard. Wait for it to finish and check again.", "Guard \u6b63\u5728\u5904\u7406\u53e6\u4e00\u9879\u5de5\u4f5c\u3002\u5b8c\u6210\u540e\u8bf7\u518d\u68c0\u67e5\u3002");
                case OrbitIssue.Proxy: return OrbitT("The Windows proxy settings conflict with the protected connection.", "Windows \u4ee3\u7406\u8bbe\u7f6e\u4e0e\u53d7\u4fdd\u62a4\u7684\u8fde\u63a5\u6709\u51b2\u7a81\u3002");
                case OrbitIssue.Adapter: return OrbitT("The network adapter or its address changed. Review the connection before approving any change.", "\u7f51\u7edc\u9002\u914d\u5668\u6216\u5730\u5740\u6709\u53d8\u52a8\u3002\u8bf7\u5148\u6838\u5bf9\u8fde\u63a5\uff0c\u518d\u51b3\u5b9a\u662f\u5426\u786e\u8ba4\u3002");
                case OrbitIssue.Route: return OrbitT("Guard could not verify the VPN route. Open protection details to review the connection.", "Guard \u65e0\u6cd5\u786e\u8ba4 VPN \u8def\u7ebf\u3002\u8bf7\u6253\u5f00\u9632\u62a4\u8be6\u60c5\u67e5\u770b\u8fde\u63a5\u3002");
                case OrbitIssue.ExitMismatch: return OrbitT("The network exit did not match the saved rules. Review the connection before launching.", "\u7f51\u7edc\u51fa\u53e3\u4e0e\u4fdd\u5b58\u7684\u89c4\u5219\u4e0d\u7b26\u3002\u8bf7\u5148\u6838\u5bf9\u8fde\u63a5\u518d\u542f\u52a8\u3002");
                case OrbitIssue.LaunchDeadline: return OrbitT("The startup checks took too long. Guard kept the app closed.", "\u542f\u52a8\u68c0\u67e5\u8017\u65f6\u8fc7\u957f\uff0cGuard \u6ca1\u6709\u653e\u884c\u3002");
                case OrbitIssue.Retrying: return OrbitT("The session is still running. Guard is rechecking the exit within 90 seconds of the last verified sample.", "\u4f1a\u8bdd\u4ecd\u5728\u8fd0\u884c\u3002Guard \u6b63\u5728\u91cd\u65b0\u6838\u9a8c\u51fa\u53e3\uff0c\u4ece\u4e0a\u6b21\u901a\u8fc7\u6838\u9a8c\u7684\u53d6\u6837\u65f6\u95f4\u8d77\u6700\u591a\u7b49 90 \u79d2\u3002");
                case OrbitIssue.ExitTimeout: return OrbitT("Guard could not verify the network exit. Check the connection and try again.", "Guard \u65e0\u6cd5\u6838\u5b9e\u7f51\u7edc\u51fa\u53e3\u3002\u8bf7\u68c0\u67e5\u8fde\u63a5\u540e\u518d\u8bd5\u3002");
                case OrbitIssue.ExitMissing: return OrbitT("Exit verification is required. Review the exit policy and check again.", "\u9700\u8981\u6838\u5b9e\u7f51\u7edc\u51fa\u53e3\u3002\u8bf7\u67e5\u770b\u51fa\u53e3\u89c4\u5219\u540e\u518d\u68c0\u67e5\u3002");
                case OrbitIssue.Firewall: return OrbitT("Firewall coverage has not been verified. Open protection details to review the rules.", "\u9632\u706b\u5899\u7684\u4fdd\u62a4\u8303\u56f4\u5c1a\u672a\u6838\u5b9e\u3002\u8bf7\u6253\u5f00\u9632\u62a4\u8be6\u60c5\u67e5\u770b\u89c4\u5219\u3002");
                case OrbitIssue.Approval: return OrbitT("Windows needs permission to verify the firewall rules. Review the request in protection details.", "Windows \u9700\u8981\u8bb8\u53ef\u624d\u80fd\u6838\u5b9e\u9632\u706b\u5899\u89c4\u5219\u3002\u8bf7\u5728\u9632\u62a4\u8be6\u60c5\u67e5\u770b\u8bf7\u6c42\u3002");
                case OrbitIssue.Region: return OrbitT("The Windows language or region check did not pass. Review regional settings.", "Windows \u8bed\u8a00\u6216\u533a\u57df\u68c0\u67e5\u672a\u901a\u8fc7\u3002\u8bf7\u67e5\u770b\u533a\u57df\u8bbe\u7f6e\u3002");
                case OrbitIssue.Zone: return OrbitT("Guard could not match the time zone to the verified network exit.", "Guard \u65e0\u6cd5\u786e\u8ba4\u65f6\u533a\u4e0e\u5df2\u6838\u5b9e\u7684\u7f51\u7edc\u51fa\u53e3\u76f8\u7b26\u3002");
                case OrbitIssue.Client: return OrbitT("A running Claude app has no confirmed Guard session.", "Claude \u6b63\u5728\u8fd0\u884c\uff0cGuard \u5c1a\u672a\u786e\u8ba4\u9632\u62a4\u72b6\u6001\u3002");
                case OrbitIssue.Startup: return OrbitT("Claude Desktop can start with Windows. Review startup settings before your next session.", "Claude Desktop \u53ef\u968f Windows \u542f\u52a8\u3002\u8bf7\u5728\u4e0b\u6b21\u4f7f\u7528\u524d\u67e5\u770b\u542f\u52a8\u8bbe\u7f6e\u3002");
                case OrbitIssue.Missing: return OrbitT("Guard could not find a supported Claude app.", "Guard \u627e\u4e0d\u5230\u53ef\u652f\u6301\u7684 Claude \u5e94\u7528\u3002");
                case OrbitIssue.Other: return OrbitT("Review the last check in protection details.", "\u8bf7\u5728\u9632\u62a4\u8be6\u60c5\u67e5\u770b\u4e0a\u4e00\u6b21\u68c0\u67e5\u7ed3\u679c\u3002");
                default: return String.Empty;
            }
        }

        private string LaunchTlsRecheckExplanation()
        {
            if (idleLaunchRecheck.InFlight)
                return OrbitT("Guard is checking the connection and firewall again. Claude will stay closed.",
                    "Guard \u6b63\u5728\u91cd\u65b0\u68c0\u67e5\u8fde\u63a5\u548c\u9632\u706b\u5899\u3002Claude \u4e0d\u4f1a\u81ea\u52a8\u542f\u52a8\u3002");
            if (idleLaunchRecheck.Pending)
                return OrbitT("The secure connection failed. Guard will check again. You decide when to start Claude.",
                    "\u52a0\u5bc6\u8fde\u63a5\u4e2d\u65ad\uff0cGuard \u4f1a\u81ea\u52a8\u590d\u67e5\u3002\u901a\u8fc7\u540e\uff0c\u8bf7\u81ea\u884c\u542f\u52a8 Claude\u3002");
            return OrbitT("The network exit is still unverified. Check the connection, then select Check again.",
                "\u4ecd\u65e0\u6cd5\u6838\u5b9e\u7f51\u7edc\u51fa\u53e3\u3002\u8bf7\u786e\u8ba4\u8fde\u63a5\u6b63\u5e38\uff0c\u518d\u70b9\u300c\u91cd\u65b0\u68c0\u67e5\u300d\u3002");
        }

        private string OrbitSummary()
        {
            if (launchTlsBlocked) return LaunchTlsRecheckExplanation();
            if (OrbitBusy() && orbitState != GuardIconState.Blocked)
            {
                if (activeMode == "Launch") return OrbitT("Guard is checking the connection before opening Claude Desktop.", "Guard \u6b63\u5728\u68c0\u67e5\u8fde\u63a5\uff0c\u786e\u8ba4\u540e\u624d\u4f1a\u6253\u5f00 Claude Desktop\u3002");
                if (activeMode == "StopClaude") return OrbitT("Waiting for Windows to confirm that Claude closed.", "\u6b63\u5728\u7b49\u5019 Windows \u786e\u8ba4 Claude \u5df2\u5173\u95ed\u3002");
                return OrbitT("Guard is checking the connection and firewall.", "Guard \u6b63\u5728\u68c0\u67e5\u8fde\u63a5\u548c\u9632\u706b\u5899\u3002");
            }
            OrbitIssue issue = OrbitProblem();
            if (issue != OrbitIssue.None) return OrbitReason(issue);
            if (orbitState == GuardIconState.Protected)
            {
                if (lastResult.VerifiedStudioOnly)
                    return OrbitT("Guard verified the Studio session. The desktop app is separate.", "Guard \u5df2\u6838\u5b9e Studio \u7684\u8fde\u63a5\u3002\u684c\u9762\u5e94\u7528\u53e6\u884c\u68c0\u67e5\u3002");
                return OrbitT("Guard is monitoring the active session and checking the approved connection.", "Guard \u6b63\u5728\u76d1\u6d4b\u4f7f\u7528\u4e2d\u7684\u5e94\u7528\uff0c\u5b9a\u65f6\u6838\u5bf9\u83b7\u51c6\u7684\u8fde\u63a5\u3002");
            }
            return OrbitT("Guard will check the connection and firewall again before opening Claude.", "Guard \u4f1a\u5728\u6253\u5f00 Claude \u524d\u518d\u6b21\u68c0\u67e5\u8fde\u63a5\u548c\u9632\u706b\u5899\u3002");
        }

        private string OrbitLaunchNote()
        {
            if (launchTlsBlocked) return LaunchTlsRecheckExplanation();
            if (OrbitBusy() || OrbitStale() || lastResult == null) return OrbitSummary();
            if (!OrbitSelectedDesktop() && !OrbitHasFolder() && OrbitMayOpen(false))
                return OrbitT("Choose a local folder before opening Claude Code.", "\u6253\u5f00 Claude Code \u524d\u8bf7\u9009\u62e9\u672c\u673a\u6587\u4ef6\u5939\u3002");
            if (desktopFocusPending) return OrbitT("Looking for the protected desktop window.", "\u6b63\u5728\u5bfb\u627e\u53d7\u4fdd\u62a4\u7684\u684c\u9762\u7a97\u53e3\u3002");
            if (OrbitMayOpen(OrbitSelectedDesktop()))
            {
                if (OrbitSelectedDesktop() && lastResult.VerifiedDesktopSession)
                    return OrbitT("Guard will bring the verified desktop window to the front.", "Guard \u4f1a\u5c06\u5df2\u6838\u5b9e\u7684\u684c\u9762\u7a97\u53e3\u79fb\u5230\u524d\u9762\u3002");
                if (GuardEngine.NeedsFirewallApproval(lastResult) || lastResult.CanRepair)
                    return OrbitT("Guard will request the required firewall checks before launch.", "Guard \u4f1a\u5728\u542f\u52a8\u524d\u8bf7\u6c42\u8fdb\u884c\u6240\u9700\u7684\u9632\u706b\u5899\u68c0\u67e5\u3002");
                return OrbitT("Guard will check the exit and firewall again before launch.", "Guard \u4f1a\u5728\u542f\u52a8\u524d\u518d\u6b21\u68c0\u67e5\u7f51\u7edc\u51fa\u53e3\u548c\u9632\u706b\u5899\u3002");
            }
            if (OrbitSelectedDesktop() && !lastResult.DesktopReady && !lastResult.VerifiedDesktopSession)
                return OrbitT("Claude Desktop is unavailable. Check protection details for the app status.", "\u6682\u65f6\u65e0\u6cd5\u4f7f\u7528 Claude Desktop\u3002\u8bf7\u5728\u9632\u62a4\u8be6\u60c5\u67e5\u770b\u5e94\u7528\u72b6\u6001\u3002");
            if (!OrbitSelectedDesktop() && !lastResult.CliReady)
                return OrbitT("Claude Code is unavailable. Check protection details for the command line status.", "\u6682\u65f6\u65e0\u6cd5\u4f7f\u7528 Claude Code\u3002\u8bf7\u5728\u9632\u62a4\u8be6\u60c5\u67e5\u770b\u547d\u4ee4\u884c\u72b6\u6001\u3002");
            OrbitIssue issue = OrbitProblem();
            if (issue != OrbitIssue.None) return OrbitReason(issue);
            return OrbitT("Launch is unavailable. Check the app and companion console in protection details.", "\u6682\u65f6\u65e0\u6cd5\u542f\u52a8\u3002\u8bf7\u5728\u9632\u62a4\u8be6\u60c5\u68c0\u67e5\u5e94\u7528\u548c\u914d\u5957\u7684\u547d\u4ee4\u884c\u7a0b\u5e8f\u3002");
        }

        private static string OrbitTone(GuardIconState state)
        {
            if (state == GuardIconState.Blocked) return OrbitRed;
            if (state == GuardIconState.Warning) return OrbitAmber;
            return state == GuardIconState.Protected ? OrbitBlue : OrbitTeal;
        }

        private static void OrbitOrb(Canvas scene, double x, double y, double size, string color)
        {
            var fill = new RadialGradientBrush
            {
                Center = new Point(.26, .18), GradientOrigin = new Point(.26, .18), RadiusX = .84, RadiusY = .84
            };
            fill.GradientStops.Add(new GradientStop(BrushFrom("#F2FFFF").Color, 0));
            fill.GradientStops.Add(new GradientStop(BrushFrom(color).Color, .9));
            OrbitPosition(scene, new Ellipse { Fill = fill, Width = size, Height = size }, x, y);
        }

        private static void OrbitStar(Canvas scene, double x, double y, double size, string color, double angle)
        {
            var spark = new Path
            {
                Data = Geometry.Parse("M20,0 Q23,17 40,20 Q23,23 20,40 Q17,23 0,20 Q17,17 20,0 Z"),
                Width = size, Height = size, Stretch = Stretch.Fill, Fill = OrbitGradient("#FFECC7", color, 52),
                RenderTransform = new RotateTransform(angle, size / 2, size / 2)
            };
            OrbitPosition(scene, spark, x, y);
        }

        private Canvas OrbitScene(GuardIconState state)
        {
            var scene = new Canvas { Width = 600, Height = 270, IsHitTestVisible = false };
            string color = state == GuardIconState.Blocked ? "#FA214A" : state == GuardIconState.Warning ? "#F99C15" :
                           state == GuardIconState.Ready ? "#06BCC0" : "#0073FF";
            var upper = new Path
            {
                Data = Geometry.Parse("M40,120 C190,-15 351,264 592,137 C366,293 204,-6 40,120 Z"),
                Fill = OrbitGradient(color, "#172DA5ED", 15), Opacity = .32
            };
            var lower = new Path
            {
                Data = Geometry.Parse("M2,177 C130,264 361,-15 578,91 C330,16 177,281 2,177 Z"),
                Fill = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 0),
                    GradientStops = { new GradientStop(BrushFrom("#1F99DFFF").Color, 0),
                        new GradientStop(BrushFrom(color).Color, .42), new GradientStop(BrushFrom("#CAB0FF").Color, .93) } }
            };
            scene.Children.Add(upper);
            scene.Children.Add(lower);
            OrbitOrb(scene, 75, 99, 14, "#9951FA");
            OrbitOrb(scene, 138, 132, 32, color);
            OrbitOrb(scene, 434, 39, 32, "#9D64FF");
            OrbitOrb(scene, 496, 177, 21, "#00BCA3");
            OrbitStar(scene, 127, 31, 38, "#FFAC00", -12);
            OrbitStar(scene, 445, 107, 49, color, 10);
            OrbitStar(scene, 527, 88, 23, "#FFAE00", 8);
            OrbitStar(scene, 163, 200, 26, "#A04CFF", 6);
            var shadow = new RadialGradientBrush(BrushFrom(color).Color, Colors.Transparent);
            OrbitPosition(scene, new Ellipse { Fill = shadow, Width = 225, Height = 27, Opacity = .14 }, 187, 239);
            var shield = OrbitImage(OrbitPicture(state), 232);
            OrbitIdentify(shield, "Shield");
            AutomationProperties.SetName(shield, OrbitStateLabel(state, OrbitBusy()));
            shield.Effect = new DropShadowEffect { BlurRadius = 25, ShadowDepth = 8, Direction = 270,
                Color = BrushFrom("#244C8B").Color, Opacity = .16 };
            OrbitPosition(scene, shield, 184, 10);
            return scene;
        }

        private static void OrbitHeader(StackPanel body, OrbitPage page, string subtitle)
        {
            var title = OrbitText(OrbitPageName(page), 34, OrbitInk, true);
            OrbitIdentify(title, "Heading");
            title.FontWeight = FontWeights.Bold;
            title.Margin = new Thickness(0, 5, 0, 5);
            body.Children.Add(title);
            var text = OrbitText(subtitle, 18, OrbitSlate, false);
            text.Margin = new Thickness(0, 0, 0, 19);
            body.Children.Add(text);
        }

        private static void OrbitHeading(StackPanel body, string name, UIElement tool)
        {
            var row = OrbitColumns(0, -1);
            row.MinHeight = 36;
            row.Margin = new Thickness(4, 15, 0, 7);
            var text = OrbitText(name, 22, OrbitInk, true);
            text.FontWeight = FontWeights.Bold;
            OrbitColumn(row, text, 1);
            if (tool != null) OrbitColumn(row, tool, 2);
            body.Children.Add(row);
        }

        private static StackPanel OrbitGroup(StackPanel body)
        {
            var rows = new StackPanel();
            body.Children.Add(OrbitCard(rows));
            return rows;
        }

        private static void OrbitDivide(StackPanel rows)
        {
            if (rows.Children.Count > 0)
                rows.Children.Add(new Border { Height = 1, Background = BrushFrom(OrbitLine), Margin = new Thickness(90, 0, 24, 0) });
        }

        private static string OrbitBubbleColor(string icon)
        {
            switch (icon)
            {
                case "Privacy": case "Settings": return "#F0E9FF";
                case "Wall": case "Good": return "#DFF8F1";
                case "Alert": return "#FFF1DE";
                case "Stop": return "#FFEAF0";
                default: return "#E8F3FF";
            }
        }

        private static string OrbitGlyphColor(string icon)
        {
            switch (icon)
            {
                case "Privacy": case "Settings": return "#7836EB";
                case "Wall": case "Good": return OrbitTeal;
                case "Alert": return OrbitAmber;
                case "Stop": return OrbitRed;
                default: return OrbitBlue;
            }
        }

        private static Grid OrbitLineContents(string icon, string title, TextBlock subtitle, UIElement end, bool link)
        {
            var row = OrbitColumns(68, -1);
            row.Margin = new Thickness(21, 7, 18, 7);
            row.MinHeight = 56;
            var symbol = new Border
            {
                Height = 48, Width = 48, HorizontalAlignment = HorizontalAlignment.Left,
                Background = BrushFrom(OrbitBubbleColor(icon)), CornerRadius = new CornerRadius(16),
                Child = OrbitIcon(icon, 24, OrbitGlyphColor(icon))
            };
            OrbitColumn(row, symbol, 0);
            var labels = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
            labels.Children.Add(OrbitText(title, 18, OrbitInk, true));
            subtitle.Margin = new Thickness(0, 3, 0, 0);
            labels.Children.Add(subtitle);
            OrbitColumn(row, labels, 1);
            var tail = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (end != null) tail.Children.Add(end);
            if (link)
            {
                var next = OrbitIcon("Next", 18, "#6A819D");
                next.Margin = new Thickness(19, 0, 0, 0);
                tail.Children.Add(next);
            }
            OrbitColumn(row, tail, 2);
            return row;
        }

        private static Button OrbitAddRow(StackPanel rows, string id, string icon, string label, string sub, Action action)
        {
            OrbitDivide(rows);
            var button = OrbitButton(id, label, action, 22);
            button.Content = OrbitLineContents(icon, label, OrbitText(sub, 16, OrbitSlate, false), null, true);
            AutomationProperties.SetHelpText(button, sub);
            rows.Children.Add(button);
            return button;
        }

        private static void OrbitNote(StackPanel rows, string icon, string label, string sub)
        {
            OrbitDivide(rows);
            rows.Children.Add(OrbitLineContents(icon, label, OrbitText(sub, 16, OrbitSlate, false), null, false));
        }

        private void OrbitReading(StackPanel rows, string id, string icon, string label,
            string hint, Func<int> read, Action action)
        {
            OrbitDivide(rows);
            var flag = new ContentControl { VerticalContentAlignment = VerticalAlignment.Center, Focusable = false };
            var row = OrbitLineContents(icon, label, OrbitText(hint, 16, OrbitSlate, false), flag, action != null);
            Button b = null;
            if (action != null)
            {
                b = OrbitButton(id, label, action, 23);
                b.Content = row;
                rows.Children.Add(b);
            }
            else rows.Children.Add(row);
            int before = -100;
            orbitBindings.Add(delegate
            {
                int value = OrbitBusy() ? 3 : lastResult == null || OrbitStale() ? 0 : read();
                if (before == value) return;
                before = value;
                string word = value == 1 ? OrbitT("Verified", "\u5df2\u6838\u5b9e") :
                              value == -1 ? OrbitT("Review", "\u8bf7\u67e5\u770b") :
                              value == -2 ? OrbitT("Mismatch", "\u4e0d\u76f8\u7b26") :
                              value == 3 ? OrbitT("Checking", "\u68c0\u67e5\u4e2d") :
                              value == 4 ? OrbitT("Off", "\u5df2\u5173\u95ed") :
                              value == 5 ? OrbitT("Permitted", "\u7b26\u5408\u8981\u6c42") :
                              OrbitT("Not verified", "\u672a\u6838\u5b9e");
                string ink = value < 0 ? OrbitRed : value == 1 || value == 5 ? OrbitTeal : OrbitSlate;
                flag.Content = OrbitButtonLabel(word, value < 0 ? "Alert" : value == 1 || value == 5 ? "Good" : "Activity", ink, 16);
                if (b != null) AutomationProperties.SetItemStatus(b, word);
            });
        }

        private int OrbitExit()
        {
            switch (lastResult.ExitStatus)
            {
                case "Retrying": return 3;
                case "Verified": return 1;
                case "Policy mismatch": return -2;
                case "Probe failed": return -1;
                case "Disabled": return 4;
                default: return 0;
            }
        }

        private int OrbitFirewall()
        {
            if (lastResult.Firewall == "Effective blocks verified") return 1;
            if (lastResult.CanRepair || lastResult.Firewall == "Setup required") return -1;
            return 0;
        }

        private int OrbitRoute()
        {
            if (lastResult.Route == "VPN route verified") return 1;
            return lastResult.Route == "Unverified" ? -1 : 0;
        }

        private int OrbitRegion()
        {
            if (lastResult.RegionalStatus == "Allowed") return 5;
            return lastResult.RegionalStatus == "Blocked" ? -1 : 0;
        }

        private int OrbitZone()
        {
            if (lastResult.TimeZoneStatus == "Matched") return 1;
            return lastResult.TimeZoneStatus == "Mismatch" ? -2 : 0;
        }

        private int OrbitProxy()
        {
            if (lastResult.ProxyIssue == "None")
                return lastResult.Route == "VPN route verified" && lastResult.Ok ? 1 : 0;
            return String.IsNullOrWhiteSpace(lastResult.ProxyIssue) || lastResult.ProxyIssue == "Not checked" ? 0 : -1;
        }

        private void OrbitDetailsPage() { OrbitShow(OrbitPage.Details); }

        private Button OrbitRecheck()
        {
            var b = OrbitLink("Check", OrbitT("Check again", "\u91cd\u65b0\u68c0\u67e5"), "Check", RequestManualCheck);
            orbitBindings.Add(delegate { b.IsEnabled = activeMode == null || activeIdleRecheck; });
            return b;
        }

        private void OrbitExitRow(StackPanel rows)
        {
            OrbitReading(rows, "ExitCheck", "Connection", OrbitT("Network exit", "\u7f51\u7edc\u51fa\u53e3"),
                OrbitT("Compared with the saved exit policy", "\u6309\u5df2\u4fdd\u5b58\u7684\u51fa\u53e3\u89c4\u5219\u6838\u5bf9"), OrbitExit,
                delegate { OrbitShow(OrbitPage.Connection); });
        }

        private void OrbitWallRow(StackPanel rows)
        {
            OrbitReading(rows, "Firewall", "Wall", OrbitT("Firewall", "\u9632\u706b\u5899"),
                OrbitT("Windows rules for Claude apps", "\u9002\u7528\u4e8e Claude \u5e94\u7528\u7684 Windows \u89c4\u5219"), OrbitFirewall, OrbitDetailsPage);
        }

        private void OrbitHome(StackPanel body)
        {
            var art = new Viewbox { Height = orbitArtHeight, Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Center };
            orbitHero = art;
            body.Children.Add(art);
            var headline = OrbitText("", orbitCompact ? 37 : 44, OrbitInk, true);
            OrbitIdentify(headline, "Title");
            headline.FontWeight = FontWeights.Bold;
            headline.TextAlignment = TextAlignment.Center;
            headline.Margin = new Thickness(0, 0, 0, 3);
            TextOptions.SetTextFormattingMode(headline, TextFormattingMode.Display);
            body.Children.Add(headline);
            var copy = OrbitText("", 18, OrbitSlate, false);
            OrbitIdentify(copy, "Summary");
            copy.MaxWidth = 700;
            copy.MinHeight = 29;
            copy.TextAlignment = TextAlignment.Center;
            copy.Margin = new Thickness(0, orbitCompact ? 2 : 8, 0, orbitCompact ? 12 : 20);
            body.Children.Add(copy);
            var actions = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, Orientation = Orientation.Horizontal };
            actions.Margin = new Thickness(0, 0, 0, orbitCompact ? 3 : 10);
            var start = OrbitPill("Primary", OrbitAction(), "Play", true, OrbitOpen);
            var inspect = OrbitPill("Review", OrbitT("See details", "\u67e5\u770b\u8be6\u60c5"), "Alert", true, OrbitDetailsPage);
            var options = OrbitPill("Options", OrbitT("Launch options", "\u542f\u52a8\u9009\u9879"), "Settings", false,
                delegate { OrbitShow(OrbitPage.Launch); });
            options.Margin = new Thickness(13, 0, 0, 0);
            actions.Children.Add(start);
            actions.Children.Add(inspect);
            actions.Children.Add(options);
            body.Children.Add(actions);
            OrbitHeading(body, OrbitT("Protection checks", "\u9632\u62a4\u68c0\u67e5"), OrbitRecheck());
            var checks = OrbitGroup(body);
            OrbitExitRow(checks);
            OrbitReading(checks, "PrivacyCheck", "Privacy", OrbitT("Privacy", "\u9690\u79c1"),
                OrbitT("Windows language and region", "Windows \u8bed\u8a00\u4e0e\u533a\u57df"), OrbitRegion,
                delegate { OrbitShow(OrbitPage.Privacy); });
            OrbitWallRow(checks);
            var time = OrbitText("", 15, OrbitSlate, false);
            time.TextAlignment = TextAlignment.Center;
            time.Margin = new Thickness(0, 12, 0, 0);
            body.Children.Add(time);
            orbitBindings.Add(delegate
            {
                bool busy = OrbitBusy();
                if (!Object.Equals(art.Tag, orbitState))
                {
                    art.Child = OrbitScene(orbitState);
                    art.Tag = orbitState;
                }
                bool blocked = orbitState == GuardIconState.Blocked;
                bool ready = orbitState == GuardIconState.Ready;
                bool running = orbitState == GuardIconState.Protected;
                bool allowed = !busy && !blocked && OrbitMayOpen(OrbitSelectedDesktop());
                bool stopped = lastResult != null && lastResult.ShutdownStatus == "Confirmed" && !lastResult.Ok;
                headline.Text = launchTlsBlocked ? OrbitT("Claude did not start", "Claude \u672a\u542f\u52a8") :
                    blocked ? (stopped ? OrbitT("Session stopped", "\u5e94\u7528\u5df2\u5173\u95ed") : OrbitT("Protection alert", "\u9632\u62a4\u8b66\u62a5")) :
                    busy || lastResult == null ? OrbitT("Checking protection", "\u6b63\u5728\u68c0\u67e5\u9632\u62a4") :
                    running ? OrbitT("You're protected", "\u9632\u62a4\u5df2\u5f00\u542f") :
                    ready && allowed ? OrbitT("Ready to launch", "\u53ef\u4ee5\u542f\u52a8") :
                    ready ? OrbitT("Checks complete", "\u68c0\u67e5\u5b8c\u6210") : OrbitT("Needs attention", "\u8bf7\u67e5\u770b\u9632\u62a4\u72b6\u6001");
                copy.Text = OrbitSummary();
                start.Visibility = allowed ? Visibility.Visible : Visibility.Collapsed;
                start.IsEnabled = allowed;
                OrbitSetLabel(start, OrbitAction(), running ? "Open" : "Play", "#FFFFFF", 18);
                inspect.Visibility = allowed ? Visibility.Collapsed : Visibility.Visible;
                inspect.Background = blocked ? (Brush)BrushFrom(OrbitRed) : OrbitPrimaryBrush();
                time.Text = lastCheckUtc.HasValue ? OrbitT("Last status check at ", "\u4e0a\u6b21\u72b6\u6001\u68c0\u67e5\u65f6\u95f4 ") +
                    lastCheckUtc.Value.ToLocalTime().ToString("HH:mm:ss") :
                    OrbitT("No completed status check in this window", "\u672c\u7a97\u53e3\u5c1a\u672a\u5b8c\u6210\u72b6\u6001\u68c0\u67e5");
            });
        }

        private static StackPanel OrbitTabs(StackPanel body)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal };
            body.Children.Add(new Border
            {
                Background = BrushFrom("#DFEAF5"), CornerRadius = new CornerRadius(29),
                HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(5), Child = row
            });
            return row;
        }

        private static void OrbitMarkTab(Button button, bool selected, string label, string icon)
        {
            button.Background = selected ? Brushes.White : Brushes.Transparent;
            OrbitSetLabel(button, label, icon, selected ? OrbitBlue : OrbitInk, 16);
            AutomationProperties.SetItemStatus(button, selected ? OrbitT("Selected", "\u5df2\u9009") : String.Empty);
        }

        private static Button OrbitTab(StackPanel tabs, string id, string label, Action action)
        {
            var b = OrbitButton(id, label, action, 24);
            b.Height = 44;
            b.Padding = new Thickness(20, 0, 20, 0);
            tabs.Children.Add(b);
            return b;
        }

        private void OrbitChoose(bool desktop)
        {
            if (desktop != OrbitSelectedDesktop())
            {
                CancelIdleLaunchRecheck();
                orbitPermission = "default";
                orbitContinue = false;
            }
            orbitDesktop = desktop;
            orbitChoiceMade = true;
            OrbitUpdate();
        }

        private bool OrbitHasFolder()
        {
            return !String.IsNullOrWhiteSpace(orbitWorkspace);
        }

        private bool OrbitPickFolder()
        {
            string previous = orbitWorkspace;
            if (!ChooseOrbitWorkspace() || !OrbitHasFolder()) return false;
            if (!String.Equals(previous, orbitWorkspace, StringComparison.OrdinalIgnoreCase))
            {
                orbitContinue = false;
                orbitPermission = "default";
            }
            OrbitUpdate();
            return true;
        }

        private static string OrbitModeLabel(string permission)
        {
            switch (permission)
            {
                case "default": return OrbitT("Ask before edits", "\u7f16\u8f91\u524d\u8be2\u95ee");
                case "plan": return OrbitT("Plan only", "\u53ea\u62df\u8ba1\u5212");
                case "acceptEdits": return OrbitT("Accept edits", "\u5141\u8bb8\u7f16\u8f91");
                case "bypassPermissions": return OrbitT("Bypass permissions", "\u8df3\u8fc7\u6743\u9650\u786e\u8ba4");
                default: return OrbitT("Choose permissions", "\u8bf7\u9009\u62e9\u6743\u9650");
            }
        }

        private string OrbitModeHelp()
        {
            switch (orbitPermission)
            {
                case "default":
                    return OrbitT("Use Claude Code's usual permission prompts for this folder.", "\u6cbf\u7528 Claude Code \u5728\u6b64\u6587\u4ef6\u5939\u7684\u6743\u9650\u8be2\u95ee\u65b9\u5f0f\u3002");
                case "plan":
                    return OrbitT("Claude Code will start in planning mode without editing files.", "Claude Code \u4f1a\u5148\u62df\u5b9a\u8ba1\u5212\uff0c\u4e0d\u4f1a\u7f16\u8f91\u6587\u4ef6\u3002");
                case "acceptEdits":
                    return OrbitT("Claude Code can change files without asking about each edit. Confirm this permission at launch.", "Claude Code \u53ef\u76f4\u63a5\u4fee\u6539\u6587\u4ef6\uff0c\u65e0\u9700\u9010\u6b21\u8be2\u95ee\u3002\u542f\u52a8\u65f6\u987b\u786e\u8ba4\u8fd9\u9879\u6743\u9650\u3002");
                case "bypassPermissions":
                    return OrbitT("High risk. Claude Code can edit files and run commands without asking. Use only in an isolated environment. You must confirm at launch.",
                        "\u98ce\u9669\u5f88\u9ad8\u3002Claude Code \u53ef\u76f4\u63a5\u4fee\u6539\u6587\u4ef6\u548c\u6267\u884c\u547d\u4ee4\uff0c\u65e0\u9700\u9010\u6b21\u8be2\u95ee\u3002\u53ea\u9002\u5408\u5728\u9694\u79bb\u73af\u5883\u4f7f\u7528\u3002\u542f\u52a8\u65f6\u987b\u518d\u6b21\u786e\u8ba4\u3002");
                default:
                    return OrbitT("Choose a permission level before launching.", "\u8bf7\u5148\u9009\u597d\u6743\u9650\u518d\u542f\u52a8\u3002");
            }
        }

        private bool OrbitKnownPermission()
        {
            return orbitPermission == "default" || orbitPermission == "plan" ||
                orbitPermission == "acceptEdits" || orbitPermission == "bypassPermissions";
        }

        private void OrbitCodeOptions(StackPanel section)
        {
            var rows = OrbitGroup(section);
            var folder = OrbitText("", 16, OrbitSlate, false);
            folder.TextWrapping = TextWrapping.NoWrap;
            folder.TextTrimming = TextTrimming.CharacterEllipsis;
            string name = OrbitT("Workspace", "\u5de5\u4f5c\u6587\u4ef6\u5939");
            var choose = OrbitButton("Workspace", name, delegate { OrbitPickFolder(); }, 22);
            choose.Content = OrbitLineContents("Folder", name, folder, null, true);
            rows.Children.Add(choose);
            OrbitDivide(rows);
            var conversation = OrbitText("", 16, OrbitSlate, false);
            var bar = new StackPanel { Orientation = Orientation.Horizontal };
            var buttons = OrbitTabs(bar);
            string freshName = OrbitT("New session", "\u5f00\u59cb\u65b0\u5bf9\u8bdd");
            string resumeName = OrbitT("Continue last", "\u7ee7\u7eed\u4e0a\u6b21\u5bf9\u8bdd");
            var fresh = OrbitTab(buttons, "NewSession", freshName, delegate
            {
                if (orbitContinue) CancelIdleLaunchRecheck();
                orbitContinue = false;
                OrbitUpdate();
            });
            var resume = OrbitTab(buttons, "Continue", resumeName, delegate
            {
                if (!OrbitHasFolder()) return;
                if (!orbitContinue) CancelIdleLaunchRecheck();
                orbitContinue = true;
                OrbitUpdate();
            });
            fresh.Padding = resume.Padding = new Thickness(13, 0, 13, 0);
            rows.Children.Add(OrbitLineContents("Privacy", OrbitT("Conversation", "\u5bf9\u8bdd"), conversation, bar, false));
            OrbitHeading(section, OrbitT("Local permissions", "\u672c\u673a\u64cd\u4f5c\u6743\u9650"), null);
            var choices = new WrapPanel();
            section.Children.Add(choices);
            string[] modes = { "default", "acceptEdits", "plan", "bypassPermissions" };
            string[] ids = { "Ask", "Accept", "Plan", "Bypass" };
            for (int n = 0; n < modes.Length; n++)
            {
                string value = modes[n];
                string label = OrbitModeLabel(value);
                var item = OrbitButton(ids[n], label, delegate
                {
                    if (!OrbitHasFolder() && value != "default") return;
                    if (orbitPermission != value) CancelIdleLaunchRecheck();
                    orbitPermission = value;
                    OrbitUpdate();
                }, 24);
                item.Height = 47;
                item.Padding = new Thickness(14, 0, 14, 0);
                item.Margin = new Thickness(0, 0, 8, 5);
                choices.Children.Add(item);
                orbitBindings.Add(delegate
                {
                    bool selected = orbitPermission == value;
                    bool risk = value == "bypassPermissions";
                    item.IsEnabled = OrbitHasFolder() || value == "default";
                    item.Background = selected ? (Brush)BrushFrom(risk ? "#FFE3EB" : "#D9EBFF") : Brushes.White;
                    OrbitSetLabel(item, label, selected ? "Good" : null, risk ? OrbitRed : selected ? OrbitBlue : OrbitInk, 16);
                    AutomationProperties.SetItemStatus(item, selected ? OrbitT("Selected", "\u5df2\u9009") : String.Empty);
                });
            }
            var guidance = OrbitText("", 16, OrbitSlate, false);
            guidance.Margin = new Thickness(4, 6, 10, 0);
            OrbitIdentify(guidance, "PermissionNote");
            section.Children.Add(guidance);
            orbitBindings.Add(delegate
            {
                bool picked = OrbitHasFolder();
                folder.Text = picked ? orbitWorkspace : OrbitT("Choose a local folder", "\u8bf7\u9009\u62e9\u672c\u673a\u6587\u4ef6\u5939");
                folder.ToolTip = picked ? orbitWorkspace : null;
                conversation.Text = !picked ? OrbitT("Choose a folder to continue a conversation.", "\u9009\u597d\u6587\u4ef6\u5939\u540e\u53ef\u7ee7\u7eed\u4e0a\u6b21\u5bf9\u8bdd\u3002") :
                    orbitContinue ? OrbitT("Use the last conversation in this folder, if available.", "\u5982\u6709\u8bb0\u5f55\uff0c\u5c06\u7ee7\u7eed\u8fd9\u4e2a\u6587\u4ef6\u5939\u91cc\u7684\u4e0a\u6b21\u5bf9\u8bdd\u3002") :
                    OrbitT("Start without resuming a conversation.", "\u4e0d\u6cbf\u7528\u4e0a\u6b21\u7684\u5bf9\u8bdd\u3002");
                OrbitMarkTab(fresh, !orbitContinue, freshName, null);
                OrbitMarkTab(resume, orbitContinue, resumeName, null);
                resume.IsEnabled = picked;
                guidance.Text = picked ? OrbitModeHelp() :
                    OrbitT("Choose a workspace to set permissions for Claude Code.", "\u8bf7\u5148\u9009\u62e9\u5de5\u4f5c\u6587\u4ef6\u5939\uff0c\u518d\u8bbe\u5b9a Claude Code \u7684\u6743\u9650\u3002");
                guidance.Foreground = BrushFrom(orbitPermission == "bypassPermissions" ? OrbitRed :
                    orbitPermission == "acceptEdits" ? OrbitAmber : OrbitSlate);
            });
        }

        private void OrbitLaunch(StackPanel body)
        {
            var top = OrbitColumns(0, -1);
            top.Margin = new Thickness(0, 2, 0, 16);
            var title = OrbitText(OrbitPageName(OrbitPage.Launch), 34, OrbitInk, true);
            OrbitIdentify(title, "Heading");
            title.FontWeight = FontWeights.Bold;
            title.VerticalAlignment = VerticalAlignment.Center;
            AutomationProperties.SetHelpText(title, OrbitT("Choose an app and review the checks before it opens.", "\u9009\u62e9\u5e94\u7528\uff0c\u67e5\u770b\u542f\u52a8\u524d\u7684\u68c0\u67e5\u7ed3\u679c\u3002"));
            OrbitColumn(top, title, 1);
            var switcher = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            OrbitColumn(top, switcher, 2);
            body.Children.Add(top);
            var tabs = OrbitTabs(switcher);
            var code = OrbitTab(tabs, "Code", "Claude Code", delegate { OrbitChoose(false); });
            var desktop = OrbitTab(tabs, "Desktop", "Claude Desktop", delegate { OrbitChoose(true); });
            var codeSection = new StackPanel();
            body.Children.Add(codeSection);
            OrbitCodeOptions(codeSection);
            var desktopSection = new StackPanel();
            body.Children.Add(desktopSection);
            var rows = OrbitGroup(desktopSection);
            var mode = OrbitText("", 16, OrbitSlate, false);
            rows.Children.Add(OrbitLineContents("Desktop", OrbitT("How it opens", "\u6253\u5f00\u65b9\u5f0f"), mode, null, false));
            var zone = OrbitAddRow(rows, "SessionZone", "Activity", OrbitT("Session time zone", "\u672c\u6b21\u4f7f\u7528\u7684\u65f6\u533a"),
                OrbitT("Review the time zone in system settings", "\u5728\u7cfb\u7edf\u8bbe\u7f6e\u67e5\u770b\u65f6\u533a\u9009\u9879"), delegate { NavigateOrbit(3); });
            OrbitAddRow(rows, "DesktopUpdateSettings", "Check", OrbitT("Desktop updates", "\u684c\u9762\u5e94\u7528\u66f4\u65b0"),
                OrbitT("Update now or manage automatic updates", "\u7acb\u5373\u66f4\u65b0\u6216\u7ba1\u7406\u81ea\u52a8\u66f4\u65b0"),
                delegate { OrbitShow(OrbitPage.Settings); });
            var actions = new StackPanel { Orientation = Orientation.Horizontal };
            actions.Children.Add(OrbitLink("Details", OrbitPageName(OrbitPage.Details), "Next", OrbitDetailsPage));
            actions.Children.Add(OrbitRecheck());
            OrbitHeading(body, OrbitT("Before launch", "\u542f\u52a8\u524d"), actions);
            var checks = OrbitGroup(body);
            OrbitExitRow(checks);
            OrbitWallRow(checks);
            var footer = OrbitColumns(0, -1);
            footer.Margin = new Thickness(4, 16, 0, 0);
            var hint = OrbitText("", 17, OrbitSlate, false);
            hint.Margin = new Thickness(0, 0, 20, 0);
            OrbitColumn(footer, hint, 1);
            var launch = OrbitPill("Start", OrbitAction(), "Play", true, OrbitOpen);
            OrbitColumn(footer, launch, 2);
            body.Children.Add(footer);
            orbitBindings.Add(delegate
            {
                bool isDesktop = OrbitSelectedDesktop();
                OrbitMarkTab(code, !isDesktop, "Claude Code", "Code");
                OrbitMarkTab(desktop, isDesktop, "Claude Desktop", "Desktop");
                mode.Text = OrbitT("Use the guarded desktop app or return to its verified window.", "\u6253\u5f00\u53d7\u4fdd\u62a4\u7684\u684c\u9762\u5e94\u7528\uff0c\u6216\u56de\u5230\u5df2\u6838\u5b9e\u7684\u7a97\u53e3\u3002");
                codeSection.Visibility = isDesktop ? Visibility.Collapsed : Visibility.Visible;
                desktopSection.Visibility = isDesktop ? Visibility.Visible : Visibility.Collapsed;
                zone.IsEnabled = activeMode == null;
                hint.Text = OrbitLaunchNote();
                launch.IsEnabled = OrbitMayOpen(isDesktop) && (isDesktop || (OrbitHasFolder() && OrbitKnownPermission()));
                OrbitSetLabel(launch, OrbitAction(), isDesktop && lastResult != null && lastResult.VerifiedDesktopSession ? "Open" : "Play", "#FFFFFF", 18);
                AutomationProperties.SetHelpText(launch, hint.Text);
            });
        }

        private void OrbitConnection(StackPanel body)
        {
            OrbitHeader(body, OrbitPage.Connection, OrbitT("Review the connection Guard checked for Claude.", "\u67e5\u770b Guard \u4e3a Claude \u68c0\u67e5\u7684\u8fde\u63a5\u3002"));
            OrbitHeading(body, OrbitT("Connection checks", "\u8fde\u63a5\u68c0\u67e5"), OrbitRecheck());
            var checks = OrbitGroup(body);
            OrbitReading(checks, "Route", "Connection", OrbitT("VPN route", "VPN \u8def\u7ebf"),
                OrbitT("Traffic path checked by Guard", "Guard \u68c0\u67e5\u7684\u7f51\u7edc\u8def\u7ebf"), OrbitRoute, OrbitDetailsPage);
            OrbitReading(checks, "Exit", "Good", OrbitT("Network exit", "\u7f51\u7edc\u51fa\u53e3"),
                OrbitT("Verification against the saved rules", "\u6309\u5df2\u4fdd\u5b58\u7684\u89c4\u5219\u6838\u5b9e"), OrbitExit, OrbitDetailsPage);
            OrbitReading(checks, "Proxy", "Privacy", OrbitT("Proxy settings", "\u4ee3\u7406\u8bbe\u7f6e"),
                OrbitT("Check for conflicting Windows settings", "\u68c0\u67e5 Windows \u8bbe\u7f6e\u662f\u5426\u6709\u51b2\u7a81"), OrbitProxy, OrbitDetailsPage);
            OrbitWallRow(checks);
            OrbitHeading(body, OrbitT("Connection options", "\u8fde\u63a5\u9009\u9879"), null);
            var tools = OrbitGroup(body);
            OrbitAddRow(tools, "Policy", "Connection", OrbitPageName(OrbitPage.Policy),
                OrbitT("Review allowed exits and the check interval", "\u67e5\u770b\u83b7\u51c6\u7684\u51fa\u53e3\u548c\u68c0\u67e5\u95f4\u9694"), delegate { NavigateOrbit(1); });
            OrbitAddRow(tools, "Details", "Icons", OrbitPageName(OrbitPage.Details),
                OrbitT("App status, checks and available repairs", "\u5e94\u7528\u72b6\u6001\u3001\u68c0\u67e5\u7ed3\u679c\u548c\u53ef\u7528\u7684\u4fee\u590d\u9009\u9879"), OrbitDetailsPage);
        }

        // Read only translated summaries, never the raw settings or log contents.
        // A late completion belongs to the page that requested it.
        private int orbitRevision;
        // These readers supply display text only. Offline layout checks can supply completed results.
        private Func<Task<NetworkPrivacyCheck>> orbitPrivacyReader = delegate
        {
            return Task.Run(new Func<NetworkPrivacyCheck>(NetworkPrivacyCheck.Read));
        };
        private Func<string> orbitLocationReader = WindowsLocationGate.Read;
        private Func<string> orbitStartupReader = DashboardStartupSummary;

        private async void OrbitRefreshPrivacy(int revision, Button button, TextBlock title, TextBlock detail, TextBlock when)
        {
            if (!button.IsEnabled || revision != orbitRevision) return;
            button.IsEnabled = false;
            title.Text = OrbitT("Reading local settings", "\u6b63\u5728\u8bfb\u53d6\u672c\u673a\u8bbe\u7f6e");
            title.Foreground = BrushFrom(OrbitSlate);
            detail.Text = when.Text = String.Empty;
            try
            {
                NetworkPrivacyCheck result = await orbitPrivacyReader();
                if (revision != orbitRevision || Dispatcher.HasShutdownStarted) return;
                title.Text = OrbitT(result.SummaryEn, result.SummaryZh);
                detail.Text = OrbitT(result.DetailEn, result.DetailZh);
                title.Foreground = BrushFrom(result.Code == "Observed" ? OrbitInk : OrbitAmber);
                when.Text = OrbitT("Last read at ", "\u4e0a\u6b21\u8bfb\u53d6\u65f6\u95f4 ") + DateTime.Now.ToString("HH:mm:ss");
            }
            catch (System.IO.IOException) { title.Text = OrbitT("Settings unavailable", "\u6682\u65f6\u65e0\u6cd5\u8bfb\u53d6\u8bbe\u7f6e"); }
            catch (UnauthorizedAccessException) { title.Text = OrbitT("Settings unavailable", "\u6682\u65f6\u65e0\u6cd5\u8bfb\u53d6\u8bbe\u7f6e"); }
            finally { button.IsEnabled = true; }
        }

        private void OrbitPrivacySummary(StackPanel body, StackPanel checks)
        {
            var location = OrbitText("", 16, OrbitSlate, false);
            location.LineHeight = 24;
            OrbitIdentify(location, "LocationSwitches");
            string previous = null;
            orbitBindings.Add(delegate
            {
                string code = orbitLocationReader();
                if (previous == code) return;
                previous = code;
                location.Foreground = BrushFrom(WindowsLocationGate.Permitted(code) ? OrbitInk : OrbitRed);
                switch (code)
                {
                    case "BothOff":
                        location.Text = OrbitT("Device location and the location service switch are off.",
                            "\u8bbe\u5907\u5b9a\u4f4d\u548c\u5b9a\u4f4d\u670d\u52a1\u5f00\u5173\u90fd\u5df2\u5173\u95ed\u3002"); break;
                    case "DeviceOff":
                        location.Text = OrbitT("Device location is off. The service switch could not be verified.",
                            "\u8bbe\u5907\u5b9a\u4f4d\u5df2\u5173\u95ed\u3002\u65e0\u6cd5\u6838\u5b9e\u5b9a\u4f4d\u670d\u52a1\u5f00\u5173\u3002"); break;
                    case "DeviceOn": case "ServiceOn":
                        location.Text = OrbitT("Windows location is on. Guard will block startup.",
                            "Windows \u5b9a\u4f4d\u5df2\u5f00\u542f\u3002Guard \u4f1a\u963b\u6b62\u542f\u52a8\u3002"); break;
                    default:
                        location.Text = OrbitT("Device location is unknown. Guard will block startup.",
                            "\u65e0\u6cd5\u6838\u5b9e\u8bbe\u5907\u5b9a\u4f4d\u5f00\u5173\u3002Guard \u4f1a\u963b\u6b62\u542f\u52a8\u3002"); break;
                }
            });
            OrbitDivide(checks);
            checks.Children.Add(OrbitLineContents("Privacy", OrbitT("Device location", "\u8bbe\u5907\u5b9a\u4f4d"), location, null, false));
            int revision = orbitRevision;
            var title = OrbitText("", 19, OrbitInk, true);
            var detail = OrbitText("", 16, OrbitSlate, false);
            var when = OrbitText("", 15, OrbitSlate, false);
            OrbitIdentify(title, "PrivacyResult");
            OrbitIdentify(detail, "PrivacyDetail");
            var box = new StackPanel { Margin = new Thickness(24, 13, 24, 13) };
            detail.Margin = new Thickness(0, 6, 0, 0);
            detail.LineHeight = 24;
            box.Children.Add(title);
            box.Children.Add(detail);
            var actions = new StackPanel { Orientation = Orientation.Horizontal };
            when.VerticalAlignment = VerticalAlignment.Center;
            when.Margin = new Thickness(0, 0, 12, 0);
            actions.Children.Add(when);
            Button refresh = null;
            refresh = OrbitLink("ReadPrivacy", OrbitT("Read again", "\u91cd\u65b0\u8bfb\u53d6"), "Check",
                delegate { OrbitRefreshPrivacy(revision, refresh, title, detail, when); });
            actions.Children.Add(refresh);
            OrbitHeading(body, OrbitT("FlClash configuration", "FlClash \u8bbe\u7f6e"), actions);
            body.Children.Add(OrbitCard(box));
            OrbitRefreshPrivacy(revision, refresh, title, detail, when);
        }

        private async void OrbitRefreshHistory(int revision, Button button, TextBlock detail)
        {
            if (!button.IsEnabled || revision != orbitRevision) return;
            bool chinese = UiStrings.IsChinese;
            button.IsEnabled = false;
            detail.Text = OrbitT("Reading local protection history", "\u6b63\u5728\u8bfb\u53d6\u672c\u673a\u9632\u62a4\u8bb0\u5f55");
            try
            {
                string text = await Task.Run<string>(delegate { return GuardDiagnostics.ReadTripLog(chinese); });
                if (revision == orbitRevision && !Dispatcher.HasShutdownStarted)
                    detail.Text = String.IsNullOrWhiteSpace(text) ? OrbitT("History unavailable", "\u6682\u65f6\u65e0\u6cd5\u8bfb\u53d6\u8bb0\u5f55") : text;
            }
            catch (System.IO.IOException) { detail.Text = OrbitT("History unavailable", "\u6682\u65f6\u65e0\u6cd5\u8bfb\u53d6\u8bb0\u5f55"); }
            catch (UnauthorizedAccessException) { detail.Text = OrbitT("History unavailable", "\u6682\u65f6\u65e0\u6cd5\u8bfb\u53d6\u8bb0\u5f55"); }
            catch (System.Text.DecoderFallbackException) { detail.Text = OrbitT("The saved log could not be read.", "\u65e0\u6cd5\u8bfb\u53d6\u5df2\u4fdd\u5b58\u7684\u65e5\u5fd7\u3002"); }
            finally { button.IsEnabled = true; }
        }

        private void OrbitPrivacy(StackPanel body)
        {
            OrbitHeader(body, OrbitPage.Privacy, OrbitT("Windows checks and the limits of this Guard version.", "\u67e5\u770b Windows \u68c0\u67e5\u7ed3\u679c\u548c\u8fd9\u4e2a\u7248\u672c\u7684\u9632\u62a4\u8303\u56f4\u3002"));
            var actions = new StackPanel { Orientation = Orientation.Horizontal };
            var region = OrbitLink("RegionSettings", OrbitT("Regional settings", "\u533a\u57df\u8bbe\u7f6e"), "Settings", OpenRegionalSettings);
            var dns = OrbitLink("DnsSettings", OrbitT("DNS settings", "DNS \u8bbe\u7f6e"), "Connection", OpenDnsSettings);
            AutomationProperties.SetHelpText(region, OrbitT("Review the Windows language and region", "\u67e5\u770b Windows \u8bed\u8a00\u4e0e\u533a\u57df"));
            AutomationProperties.SetHelpText(dns, OrbitT("Review how Windows looks up domain names", "\u67e5\u770b Windows \u67e5\u8be2\u57df\u540d\u7684\u65b9\u5f0f"));
            actions.Children.Add(region);
            actions.Children.Add(dns);
            actions.Children.Add(OrbitRecheck());
            OrbitHeading(body, OrbitT("Windows checks", "Windows \u68c0\u67e5"), actions);
            var checks = OrbitGroup(body);
            OrbitReading(checks, "Region", "Privacy", OrbitT("Language and region", "\u8bed\u8a00\u4e0e\u533a\u57df"),
                OrbitT("Required startup settings", "\u542f\u52a8\u6240\u9700\u7684\u8bbe\u7f6e"), OrbitRegion, OrbitDetailsPage);
            OrbitReading(checks, "Zone", "Activity", OrbitT("Time zone", "\u65f6\u533a"),
                OrbitT("Compared with the verified network exit", "\u4e0e\u5df2\u6838\u5b9e\u7684\u7f51\u7edc\u51fa\u53e3\u6838\u5bf9"), OrbitZone, OrbitDetailsPage);
            OrbitReading(checks, "Proxy", "Connection", OrbitT("Proxy settings", "\u4ee3\u7406\u8bbe\u7f6e"),
                OrbitT("Check for conflicting Windows settings", "\u68c0\u67e5 Windows \u8bbe\u7f6e\u662f\u5426\u6709\u51b2\u7a81"), OrbitProxy, OrbitDetailsPage);
            OrbitPrivacySummary(body, checks);
            orbitBindings.Add(delegate { region.IsEnabled = dns.IsEnabled = activeMode == null; });
            var note = OrbitText(OrbitT("A configuration reading cannot confirm browser DNS, live IPv6 traffic, WebRTC or location access.",
                "\u5355\u51ed\u8bbe\u7f6e\u65e0\u6cd5\u6838\u5b9e\u6d4f\u89c8\u5668 DNS\u3001\u5b9e\u9645 IPv6 \u6d41\u91cf\u3001WebRTC \u6216\u5b9a\u4f4d\u6743\u9650\u3002"), 16, OrbitSlate, false);
            note.Margin = new Thickness(5, 10, 5, 0);
            body.Children.Add(note);
        }

        private void OrbitActivity(StackPanel body)
        {
            OrbitHeader(body, OrbitPage.Activity, OrbitT("Checks and alerts. Open the run log to see the original operations and responses.", "这里显示检查和警报。打开运行记录，可按顺序查看原始操作和返回结果。"));
            var tabs = OrbitTabs(body);
            OrbitLinkForRuns(tabs);
            string[] labels = { OrbitT("All events", "\u5168\u90e8\u8bb0\u5f55"), OrbitT("Checks", "\u68c0\u67e5"), OrbitT("Alerts", "\u8b66\u62a5"), OrbitT("Trip log", "\u9632\u62a4\u8bb0\u5f55") };
            string[] ids = { "Events", "Checks", "Alerts", "History" };
            var choices = new Button[labels.Length];
            var rows = new StackPanel();
            var recent = new StackPanel();
            OrbitHeading(recent, OrbitT("Most recent first", "最新记录在前"), OrbitLink("Logs", OrbitT("Log folder", "日志文件夹"), "Folder", OpenLogsFolder));
            recent.Children.Add(OrbitCard(rows));
            body.Children.Add(recent);
            int revision = orbitRevision;
            var history = new StackPanel();
            var detail = OrbitText("", 16, OrbitSlate, false);
            OrbitIdentify(detail, "HistoryText");
            detail.Margin = new Thickness(25, 20, 25, 20);
            detail.LineHeight = 25;
            Button refresh = null;
            refresh = OrbitLink("RefreshHistory", OrbitT("Refresh", "\u5237\u65b0"), "Check",
                delegate { OrbitRefreshHistory(revision, refresh, detail); });
            OrbitHeading(history, OrbitT("Saved protection alerts", "\u5df2\u4fdd\u5b58\u7684\u9632\u62a4\u8b66\u62a5"), refresh);
            history.Children.Add(OrbitCard(detail));
            body.Children.Add(history);
            for (int i = 0; i < choices.Length; i++)
            {
                int j = i;
                choices[i] = OrbitTab(tabs, ids[i], labels[i], delegate { orbitFilter = j; OrbitUpdate(); });
            }
            OrbitEntry latest = null;
            int currentFilter = -1;
            orbitBindings.Add(delegate
            {
                var first = orbitEntries.Count == 0 ? null : orbitEntries[0];
                if (currentFilter == orbitFilter && Object.ReferenceEquals(latest, first)) return;
                latest = first;
                currentFilter = orbitFilter;
                for (int i = 0; i < choices.Length; i++) OrbitMarkTab(choices[i], i == orbitFilter, labels[i], null);
                bool saved = orbitFilter == 3;
                history.Visibility = saved ? Visibility.Visible : Visibility.Collapsed;
                recent.Visibility = saved ? Visibility.Collapsed : Visibility.Visible;
                if (saved)
                {
                    OrbitRefreshHistory(revision, refresh, detail);
                    return;
                }
                rows.Children.Clear();
                foreach (OrbitEntry entry in orbitEntries)
                {
                    bool alert = entry.State == GuardIconState.Blocked || entry.State == GuardIconState.Warning;
                    if ((orbitFilter == 1 && alert) || (orbitFilter == 2 && !alert)) continue;
                    string name = OrbitStateLabel(entry.State, false);
                    string note = entry.Issue == OrbitIssue.None ?
                        (entry.Session ? OrbitT("Guard received a session update.", "Guard \u6536\u5230\u5e94\u7528\u7684\u9632\u62a4\u72b6\u6001\u3002") :
                                         OrbitT("Guard received a status check.", "Guard \u6536\u5230\u72b6\u6001\u68c0\u67e5\u7ed3\u679c\u3002")) :
                        OrbitReason(entry.Issue);
                    string icon = alert ? (entry.State == GuardIconState.Blocked ? "Stop" : "Alert") : entry.Session ? "Desktop" : "Good";
                    OrbitDivide(rows);
                    rows.Children.Add(OrbitLineContents(icon, name, OrbitText(note, 16, OrbitSlate, false),
                        OrbitText(entry.Seen.ToString("MM-dd HH:mm:ss"), 15, OrbitSlate, false), false));
                }
                if (rows.Children.Count == 0) OrbitNote(rows, "Activity", OrbitT("No matching results", "\u6ca1\u6709\u76f8\u7b26\u7684\u8bb0\u5f55"),
                    OrbitT("New results will appear here as Guard checks the connection.", "Guard \u68c0\u67e5\u8fde\u63a5\u540e\uff0c\u65b0\u7ed3\u679c\u4f1a\u5728\u8fd9\u91cc\u663e\u793a\u3002"));
            });
        }

        private void OrbitIcons(StackPanel body)
        {
            OrbitHeader(body, OrbitPage.Icons, OrbitT("The window, taskbar and tray use the same protection status.", "主窗口、任务栏和托盘图标采用同一个防护状态。"));
            var rows = OrbitGroup(body);
            OrbitIconRow(rows, GuardIconState.Ready, OrbitT("Ready", "\u5df2\u5c31\u7eea"),
                OrbitT("Guard completed its checks. Opening an app starts a fresh check.", "Guard \u5df2\u5b8c\u6210\u68c0\u67e5\u3002\u542f\u52a8\u5e94\u7528\u65f6\u4f1a\u518d\u68c0\u67e5\u3002"));
            OrbitIconRow(rows, GuardIconState.Protected, OrbitT("Protected", "\u9632\u62a4\u4e2d"),
                OrbitT("Guard verified a running session and is monitoring it.", "Guard \u5df2\u6838\u5b9e\u6b63\u5728\u8fd0\u884c\u7684\u5e94\u7528\uff0c\u5e76\u6301\u7eed\u76d1\u6d4b\u3002"));
            OrbitIconRow(rows, GuardIconState.Warning, OrbitT("Checking or needs attention", "\u6b63\u5728\u68c0\u67e5\u6216\u9700\u8981\u7559\u610f"),
                OrbitT("A check is in progress, a result is missing or a setting needs review.", "\u68c0\u67e5\u8fd8\u5728\u8fdb\u884c\u3001\u7ed3\u679c\u4e0d\u9f50\u5168\uff0c\u6216\u6709\u8bbe\u7f6e\u9700\u8981\u67e5\u770b\u3002"));
            OrbitIconRow(rows, GuardIconState.Blocked, OrbitT("Protection alert", "\u9632\u62a4\u8b66\u62a5"),
                OrbitT("A required check failed. Review the details to see whether shutdown was confirmed.", "\u5fc5\u8981\u68c0\u67e5\u672a\u901a\u8fc7\u3002\u8bf7\u67e5\u770b\u8be6\u60c5\uff0c\u786e\u8ba4\u5e94\u7528\u662f\u5426\u5df2\u5173\u95ed\u3002"));
            OrbitHeading(body, OrbitT("Current protection", "\u5f53\u524d\u9632\u62a4\u72b6\u6001"), null);
            OrbitAddRow(OrbitGroup(body), "Details", "Icons", OrbitPageName(OrbitPage.Details),
                OrbitT("See the full result and available actions", "\u67e5\u770b\u5b8c\u6574\u7ed3\u679c\u548c\u53ef\u7528\u64cd\u4f5c"), OrbitDetailsPage);
        }

        private void OrbitIconRow(StackPanel rows, GuardIconState state, string name, string note)
        {
            OrbitDivide(rows);
            var row = OrbitColumns(91, -1);
            row.Margin = new Thickness(14, 18, 24, 18);
            var image = OrbitImage(OrbitPicture(state), 64);
            OrbitIdentify(image, "Icon" + state.ToString());
            AutomationProperties.SetName(image, name);
            OrbitColumn(row, image, 0);
            var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            text.Children.Add(OrbitText(name, 20, OrbitInk, true));
            var description = OrbitText(note, 16, OrbitSlate, false);
            description.Margin = new Thickness(0, 4, 12, 0);
            text.Children.Add(description);
            OrbitColumn(row, text, 1);
            var active = OrbitText(OrbitT("Current", "\u5f53\u524d"), 16, OrbitTone(state), true);
            OrbitColumn(row, active, 2);
            rows.Children.Add(row);
            orbitBindings.Add(delegate { active.Visibility = state == orbitState ? Visibility.Visible : Visibility.Collapsed; });
        }

        private void OrbitLinkForRuns(StackPanel row)
        {
            var button = OrbitLink("RunLog", OrbitT("Run log", "运行记录"), "Activity", ShowIncidentDrawer);
            button.Margin = new Thickness(0, 0, 12, 0);
            row.Children.Add(button);
        }

        private static string DashboardStartupSummary()
        {
            try
            {
                using (var run = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                using (var allowed = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"))
                {
                    string path = System.Reflection.Assembly.GetExecutingAssembly().Location;
                    string target = run == null ? "" : Convert.ToString(run.GetValue("Claude Guard Tray", "")).Trim().Trim('"');
                    byte[] flags = allowed == null ? null : allowed.GetValue("Claude Guard Tray") as byte[];
                    if (flags != null && flags.Length > 0 && (flags[0] == 3 || flags[0] == 7))
                        return OrbitT("Guard is disabled at sign-in. Closing the window keeps it in the tray.", "Guard 登录自启已停用。关闭窗口后仍会留在托盘。");
                    if (target.Length == 0)
                        return OrbitT("Guard has no sign-in entry. Closing the window keeps it in the tray.", "未找到 Guard 登录启动项。关闭窗口后仍会留在托盘。");
                    if (!String.Equals(path, target, StringComparison.OrdinalIgnoreCase))
                        return OrbitT("The sign-in entry points to another copy of Guard.", "登录启动项指向另一份 Guard。");
                    if (flags == null || (flags.Length > 0 && (flags[0] == 2 || flags[0] == 6)))
                        return OrbitT("Guard is set to start at sign-in. Closing the window keeps it in the tray.", "Guard 已设置为登录时启动。关闭窗口后仍会留在托盘。");
                }
            }
            catch (Exception error) { GuardRunLog.Error("Dashboard.Startup", error); }
            return OrbitT("Guard could not read the sign-in setting.", "Guard 无法读取登录启动设置。");
        }

        private void OrbitDesktopUpdates(StackPanel body)
        {
            var rows = new StackPanel();
            var card = OrbitCard(rows);
            card.Margin = new Thickness(0, 0, 0, 14);
            body.Children.Add(card);

            var state = OrbitText("", 16, OrbitSlate, false);
            OrbitIdentify(state, "DesktopUpdateStatus");
            rows.Children.Add(OrbitLineContents("Check",
                OrbitT("Claude Desktop updates", "Claude Desktop \u66f4\u65b0"), state, null, false));
            OrbitDivide(rows);

            var actions = new WrapPanel { Margin = new Thickness(21, 12, 18, 8) };
            rows.Children.Add(actions);
            var updateNow = OrbitPill("DesktopUpdateNow", OrbitT("Update now", "\u7acb\u5373\u66f4\u65b0"),
                "Check", true, delegate { OrbitRequestDesktopUpdate(null); });
            updateNow.MinHeight = 44;
            updateNow.Padding = new Thickness(17, 4, 17, 4);
            updateNow.Margin = new Thickness(0, 0, 20, 8);
            updateNow.VerticalAlignment = VerticalAlignment.Center;
            actions.Children.Add(updateNow);

            var preferences = new StackPanel
            {
                Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8),
                VerticalAlignment = VerticalAlignment.Center
            };
            actions.Children.Add(preferences);
            string label = OrbitT("Automatic updates", "\u81ea\u52a8\u66f4\u65b0");
            var caption = OrbitText(label, 16, OrbitInk, true);
            caption.Margin = new Thickness(0, 0, 10, 0);
            preferences.Children.Add(caption);
            var tabs = OrbitTabs(preferences);
            string onText = OrbitT("On", "\u5f00");
            string offText = OrbitT("Off", "\u5173");
            var on = OrbitTab(tabs, "DesktopAutoUpdateOn", onText,
                delegate { OrbitRequestDesktopUpdate(true); });
            var off = OrbitTab(tabs, "DesktopAutoUpdateOff", offText,
                delegate { OrbitRequestDesktopUpdate(false); });
            on.Height = off.Height = 34;
            on.MinWidth = off.MinWidth = 52;
            on.Padding = off.Padding = new Thickness(13, 0, 13, 0);
            AutomationProperties.SetLabeledBy(on, caption);
            AutomationProperties.SetLabeledBy(off, caption);
            AutomationProperties.SetHelpText(on,
                OrbitT("Turn on automatic updates for Claude Desktop", "\u5f00\u542f Claude Desktop \u81ea\u52a8\u66f4\u65b0"));
            AutomationProperties.SetHelpText(off,
                OrbitT("Turn off automatic updates for Claude Desktop", "\u5173\u95ed Claude Desktop \u81ea\u52a8\u66f4\u65b0"));

            orbitBindings.Add(delegate
            {
                bool? automatic = DesktopAutoUpdateEnabled();
                state.Text = DesktopUpdateStateText() ?? String.Empty;
                caption.Text = automatic.HasValue ? label : label +
                    OrbitT(" (not verified)", "\uff08\u672a\u6838\u5b9e\uff09");
                updateNow.IsEnabled = DesktopUpdateActionAllowed(true);
                on.IsEnabled = off.IsEnabled = DesktopUpdateActionAllowed(false);
                OrbitMarkTab(on, automatic == true, onText, automatic == true ? "Good" : null);
                OrbitMarkTab(off, automatic == false, offText, automatic == false ? "Good" : null);
            });
        }

        private void OrbitRequestDesktopUpdate(bool? automatic)
        {
            if (!DesktopUpdateActionAllowed(!automatic.HasValue)) return;
            if (automatic.HasValue && DesktopAutoUpdateEnabled() == automatic) return;
            RequestDesktopUpdateAction(automatic);
            OrbitUpdate();
        }

        private void OrbitSettings(StackPanel body)
        {
            OrbitHeader(body, OrbitPage.Settings, orbitStartupReader());
            OrbitDesktopUpdates(body);
            var split = new Grid();
            split.ColumnDefinitions.Add(new ColumnDefinition());
            split.ColumnDefinitions.Add(new ColumnDefinition());
            var preferences = new StackPanel { Margin = new Thickness(0, 0, 9, 0) };
            var checks = new StackPanel { Margin = new Thickness(9, 0, 0, 0) };
            OrbitColumn(split, preferences, 0);
            OrbitColumn(split, checks, 1);
            body.Children.Add(split);
            OrbitHeading(preferences, OrbitT("Preferences", "\u504f\u597d\u8bbe\u7f6e"), null);
            var rows = OrbitGroup(preferences);
            OrbitAddRow(rows, "System", "Settings", OrbitPageName(OrbitPage.System),
                OrbitT("Time zone, firewall and shortcuts", "\u65f6\u533a\u3001\u9632\u706b\u5899\u3001\u5feb\u6377\u65b9\u5f0f\u548c\u7ef4\u62a4"), delegate { NavigateOrbit(3); });
            OrbitAddRow(rows, "Cleanup", "Cleanup", OrbitPageName(OrbitPage.Cleanup),
                OrbitT("Scan and restore desktop data", "\u626b\u63cf\u3001\u9694\u79bb\u548c\u6062\u590d\u684c\u9762\u7248\u8d44\u6599"), delegate { NavigateOrbit(2); });
            OrbitAddRow(rows, "Language", "Connection", OrbitT("Language", "\u754c\u9762\u8bed\u8a00"),
                OrbitT("English  /  \u5207\u6362\u81f3\u4e2d\u6587", "\u4e2d\u6587  /  Switch to English"), OrbitSwitch);
            OrbitAddRow(rows, "Details", "Icons", OrbitPageName(OrbitPage.Details),
                OrbitT("Display and launch checks", "\u5e94\u7528\u72b6\u6001\u3001\u663e\u793a\u9009\u9879\u548c\u542f\u52a8\u68c0\u67e5"), OrbitDetailsPage);
            OrbitHeading(checks, OrbitT("Diagnostics", "\u8bca\u65ad"), null);
            var tools = OrbitGroup(checks);
            OrbitAddRow(tools, "Logs", "Folder", OrbitT("Run log", "运行记录"), OrbitT("View local checks and responses", "\u67e5\u770b\u672c\u673a\u68c0\u67e5\u548c\u56de\u590d\u8bb0\u5f55"), ShowIncidentDrawer);
            var export = OrbitAddRow(tools, "Export", "Activity", OrbitT("Export diagnostics", "\u5bfc\u51fa\u8bca\u65ad\u8d44\u6599"),
                OrbitT("Save a diagnostic report", "\u4f7f\u7528\u5185\u7f6e\u8bca\u65ad\u5bfc\u51fa\u5de5\u5177"), ExportDiagnostics);
            OrbitAddRow(tools, "Scope", "Privacy", OrbitT("Protection scope", "\u9632\u62a4\u8303\u56f4"),
                OrbitT("Check coverage and limits", "\u67e5\u770b\u652f\u6301\u7684\u68c0\u67e5\u4e0e\u9650\u5236"), ShowLimitations);
            orbitBindings.Add(delegate { export.IsEnabled = activeMode == null; });
            var version = OrbitText("Claude Guard " + GuardEngine.VersionText, 15, OrbitSlate, false);
            version.Margin = new Thickness(0, 23, 0, 0);
            version.TextAlignment = TextAlignment.Center;
            checks.Children.Add(version);
        }
    }
}
