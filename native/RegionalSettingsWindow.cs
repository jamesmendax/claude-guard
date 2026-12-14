using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClaudeGuardNative
{
    // Shared with the encrypted DNS dialog. Keep native Tab, mnemonic and focus behavior.
    internal static class SwissDialog
    {
        internal static readonly Color Ink = Color.FromArgb(23, 26, 26);
        internal static readonly Color Paper = Color.FromArgb(253, 253, 252);
        internal static readonly Color Muted = Color.FromArgb(94, 99, 99);
        internal static readonly Color SubtleSurface = Color.FromArgb(245, 246, 243);
        internal static readonly Color Rule = Color.FromArgb(166, 170, 169);
        private static readonly Color Divider = Color.FromArgb(216, 220, 219);

        internal static void Style(Form form, int height)
        {
            // These dialogs are authored in 96-DPI units. Scale the completed layout once,
            // including the initial client area and footer, before the first display.
            form.SuspendLayout();
            form.BackColor = Paper;
            form.ForeColor = Ink;
            form.Font = new Font("Segoe UI", 10F, FontStyle.Regular, GraphicsUnit.Point);
            form.AutoScaleDimensions = new SizeF(96F, 96F);
            form.AutoScaleMode = AutoScaleMode.Dpi;
            form.ClientSize = new Size(666, height);
        }

        internal static void StyleButton(Button button, bool primary)
        {
            button.AutoSize = true;
            button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            button.MinimumSize = new Size(0, 34);
            button.Padding = new Padding(9, 2, 9, 2);
            button.FlatStyle = FlatStyle.Flat;
            button.UseVisualStyleBackColor = false;
            button.FlatAppearance.BorderColor = primary ? Ink : Rule;
            button.FlatAppearance.BorderSize = 1;
            button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(51, 57, 57) : Color.FromArgb(236, 238, 234);
            button.FlatAppearance.MouseDownBackColor = primary ? Color.Black : Color.FromArgb(219, 223, 221);
            button.ForeColor = primary ? Color.White : Ink;
            button.BackColor = primary ? Ink : Paper;
            if (primary)
            {
                button.EnabledChanged += delegate
                {
                    button.BackColor = button.Enabled ? Ink : SubtleSurface;
                    button.FlatAppearance.BorderColor = button.Enabled ? Ink : Divider;
                };
            }
        }

        internal static void StyleChoice(ComboBox selector)
        {
            selector.DrawMode = DrawMode.OwnerDrawFixed;
            selector.BackColor = Paper;
            selector.ForeColor = Ink;
            selector.DrawItem += delegate(object sender, DrawItemEventArgs e)
            {
                e.DrawBackground();
                if (e.Index >= 0 && e.Index < selector.Items.Count)
                {
                    var area = Rectangle.Inflate(e.Bounds, -3, 0);
                    TextRenderer.DrawText(e.Graphics, selector.GetItemText(selector.Items[e.Index]),
                        e.Font, area, e.ForeColor, TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                        TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                }
                e.DrawFocusRectangle();
            };
            EventHandler updateHeight = delegate { selector.ItemHeight = selector.Font.Height + 4; };
            selector.FontChanged += updateHeight;
            selector.HandleCreated += updateHeight;
        }

        internal static Label Section(string text, Control parent)
        {
            return new Label
            {
                AutoSize = true, Text = text,
                Font = new Font(parent.Font.FontFamily, 14F, FontStyle.Bold),
                ForeColor = Ink, Margin = new Padding(3, 1, 3, 15)
            };
        }

        internal static Control FooterRule()
        {
            return new Panel
            {
                Height = 1,
                Anchor = AnchorStyles.Left | AnchorStyles.Right,
                BackColor = Divider,
                Margin = new Padding(3, 5, 3, 8)
            };
        }

        internal static void WrapText(Label label, Control container)
        {
            label.AutoSize = true;
            label.UseMnemonic = false;
            label.Dock = DockStyle.Top;
            EventHandler updateWidth = delegate
            {
                int width = container.ClientSize.Width - container.Padding.Horizontal - label.Margin.Horizontal;
                var maximum = new Size(Math.Max(1, width), 0);
                if (label.MaximumSize != maximum)
                    label.MaximumSize = maximum;
            };
            container.ClientSizeChanged += updateWidth;
            updateWidth(container, EventArgs.Empty);
        }
    }

    internal sealed class RegionalSettingsWindow : Form
    {
        private const uint GetDefaultInputLanguage = 0x0059;
        private readonly TextBox overview = new TextBox
        {
            AccessibleName = UiStrings.T("Current Windows regional settings", "当前 Windows 区域设置"),
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical
        };
        private readonly ComboBox keyboards = new ComboBox
        {
            AccessibleName = UiStrings.T("Default input method", "默认输入法"),
            Dock = DockStyle.Fill,
            DropDownStyle = ComboBoxStyle.DropDownList
        };
        private readonly Button apply = MakeButton(UiStrings.T("&Apply default input", "应用默认输入法(&A)"));
        private readonly Button refresh = MakeButton(UiStrings.T("&Refresh", "刷新(&R)"));
        private readonly Label message = new Label
        {
            AccessibleName = UiStrings.T("Regional settings status", "区域设置状态"),
            ForeColor = SwissDialog.Muted,
            Margin = new Padding(3, 9, 3, 5)
        };
        private string currentOverride;
        private bool busy;

        public RegionalSettingsWindow() : this(FindEdge())
        {
        }

        internal RegionalSettingsWindow(string edgePath)
        {
            Text = UiStrings.T("Windows regional settings", "Windows 区域设置");
            SwissDialog.Style(this, 480);
            SwissDialog.StyleChoice(keyboards);
            SwissDialog.StyleButton(apply, true);
            MinimumSize = SizeFromClientSize(new Size(560, 390));
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            MaximizeBox = false;
            MinimizeBox = false;

            var content = new TableLayoutPanel
            {
                Padding = new Padding(24),
                Dock = DockStyle.Fill,
                ColumnCount = 2,
                RowCount = 7
            };
            content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            content.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            content.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            AddFullRow(content, SwissDialog.Section(UiStrings.T("Region and language", "区域与语言"), this), 0);
            overview.BackColor = SwissDialog.SubtleSurface;
            overview.ForeColor = SwissDialog.Ink;
            overview.BorderStyle = BorderStyle.FixedSingle;
            // Let the percentage row shrink. The native text box scrolls its contents.
            overview.AutoSize = false;
            keyboards.Margin = new Padding(3, 7, 10, 3);
            AddFullRow(content, overview, 1);
            AddFullRow(content, new Label { AutoSize = true, Text = UiStrings.T("Default &input method", "默认输入法(&I)"), Margin = new Padding(3, 12, 0, 5) }, 2);
            content.Controls.Add(keyboards, 0, 3);
            content.Controls.Add(apply, 1, 3);
            SwissDialog.WrapText(message, content);
            AddFullRow(content, message, 4);
            AddFullRow(content, SwissDialog.FooterRule(), 5);

            var links = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = Padding.Empty, WrapContents = true };
            links.Controls.Add(refresh);
            links.Controls.Add(MakeLink(UiStrings.T("Region and &language", "区域和语言(&L)"), delegate { OpenSettings("ms-settings:regionlanguage"); }));
            links.Controls.Add(MakeLink(UiStrings.T("Date and &time", "日期和时间(&T)"), delegate { OpenSettings("ms-settings:dateandtime"); }));
            if (edgePath != null)
                links.Controls.Add(MakeLink(UiStrings.T("&Edge languages", "Edge 语言(&E)"), delegate { OpenSettings(edgePath, "edge://settings/languages"); }));
            AddFullRow(content, links, 6);
            Controls.Add(content);

            refresh.Click += async delegate { await UpdateSettings(null, false); };
            keyboards.SelectedIndexChanged += delegate { UpdateButtons(); };
            apply.Click += async delegate
            {
                var choice = keyboards.SelectedItem as KeyboardChoice;
                if (choice != null && apply.Enabled)
                    await UpdateSettings(choice.Tip, true);
            };
            ResumeLayout(false);
            PerformLayout();
            UpdateButtons();
        }

        protected override async void OnShown(EventArgs e)
        {
            base.OnShown(e);
            await UpdateSettings(null, false);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            base.OnFormClosing(e);
            if (busy && e.CloseReason == CloseReason.UserClosing)
                e.Cancel = true;
        }

        private static void AddFullRow(TableLayoutPanel panel, Control control, int row)
        {
            panel.Controls.Add(control, 0, row);
            panel.SetColumnSpan(control, 2);
        }

        private static Button MakeButton(string caption)
        {
            var button = new Button { Text = caption };
            SwissDialog.StyleButton(button, false);
            return button;
        }

        private static Button MakeLink(string caption, EventHandler click)
        {
            Button button = MakeButton(caption);
            button.Click += click;
            return button;
        }

        private void OpenSettings(string target, string arguments = "")
        {
            try
            {
                using (Process process = Process.Start(new ProcessStartInfo(target, arguments) { UseShellExecute = true }))
                {
                }
            }
            catch (Win32Exception)
            {
                message.Text = UiStrings.T("Could not open the settings page.", "无法打开设置页面。");
            }
        }

        private void UpdateButtons()
        {
            var selection = keyboards.SelectedItem as KeyboardChoice;
            keyboards.Enabled = !busy && keyboards.Items.Count > 0;
            apply.Enabled = !busy && selection != null &&
                !String.Equals(selection.Tip, currentOverride, StringComparison.OrdinalIgnoreCase);
            refresh.Enabled = !busy;
        }

        private async Task UpdateSettings(string requestedTip, bool changeDefault)
        {
            if (busy)
                return;
            busy = true;
            UpdateButtons();
            message.Text = changeDefault ? UiStrings.T("Saving and checking the default input method.", "正在保存并核对默认输入法。") : UiStrings.T("Reading the current Windows settings.", "正在读取当前 Windows 设置。");
            try
            {
                RegionalSnapshot snapshot = await Task.Run(() => ReadSettings(requestedTip, changeDefault));
                if (IsDisposed)
                    return;
                PresentSnapshot(snapshot);
            }
            catch (Exception)
            {
                if (!IsDisposed)
                {
                    currentOverride = null;
                    overview.Clear();
                    keyboards.Items.Clear();
                    message.Text = UiStrings.T("Windows settings could not be verified. Use Refresh or open Windows Settings.", "无法核验 Windows 设置。请刷新，或打开 Windows 设置。");
                }
            }
            finally
            {
                busy = false;
                if (!IsDisposed)
                    UpdateButtons();
            }
        }

        internal void PresentSnapshot(RegionalSnapshot snapshot)
        {
            currentOverride = snapshot.Override;
            overview.Text = snapshot.Summary;
            keyboards.Items.Clear();
            foreach (KeyboardChoice choice in snapshot.Keyboards)
            {
                int index = keyboards.Items.Add(choice);
                if (String.Equals(choice.Tip, currentOverride, StringComparison.OrdinalIgnoreCase))
                    keyboards.SelectedIndex = index;
            }
            message.Text = snapshot.Message;
            UpdateButtons();
        }

        private static RegionalSnapshot ReadSettings(string requestedTip, bool changeDefault)
        {
            string inboxModule = Path.Combine(Environment.SystemDirectory,
                @"WindowsPowerShell\v1.0\Modules\International\International.psd1");
            var session = InitialSessionState.CreateDefault();
            session.ImportPSModule(new[] { inboxModule });
            using (Runspace runspace = RunspaceFactory.CreateRunspace(session))
            {
                runspace.Open();
                using (PowerShell shell = PowerShell.Create())
                {
                    shell.Runspace = runspace;
                    RegionalSnapshot snapshot = ReadSnapshot(shell);
                    if (!changeDefault)
                        return snapshot;

                    if (snapshot.Keyboards.Find(choice => String.Equals(choice.Tip, requestedTip,
                        StringComparison.OrdinalIgnoreCase)) == null)
                    {
                        snapshot.Message = UiStrings.T("That keyboard is no longer available. Select a current keyboard and try again.", "该键盘已不可用。请重新选择可用的键盘。");
                        return snapshot;
                    }

                    bool writeFailed = false;
                    try
                    {
                        shell.Commands.Clear();
                        shell.AddCommand("International\\Set-WinDefaultInputMethodOverride").AddParameter("ErrorAction", "Stop");
                        if (!String.IsNullOrEmpty(requestedTip))
                            shell.AddParameter("InputTip", requestedTip);
                        shell.Invoke();
                        writeFailed = shell.HadErrors;
                    }
                    catch (RuntimeException)
                    {
                        writeFailed = true;
                    }

                    snapshot = ReadSnapshot(shell);
                    snapshot.Message = !writeFailed && String.Equals(snapshot.Override, requestedTip, StringComparison.OrdinalIgnoreCase)
                        ? UiStrings.T("Windows saved the default. If an open app still uses the prior keyboard, switch input there or reopen it.", "Windows 已保存默认输入法。如果已打开的应用仍使用原键盘，请在应用内切换输入法，或重新打开应用。")
                        : UiStrings.T("Windows did not confirm the requested default. The current settings are shown above.", "Windows 未确认所选默认输入法。上方显示当前设置。");
                    return snapshot;
                }
            }
        }

        private static RegionalSnapshot ReadSnapshot(PowerShell shell)
        {
            var snapshot = new RegionalSnapshot();
            snapshot.Keyboards.Add(new KeyboardChoice("", UiStrings.T("Let Windows choose from the language list", "让 Windows 从语言列表中选择")));
            var languages = new List<string>();
            var tips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (PSObject result in Read(shell, "Get-WinUserLanguageList"))
            {
                var languageList = result == null ? null : result.BaseObject as IEnumerable;
                if (languageList == null)
                    continue;
                foreach (object item in languageList)
                {
                    PSObject language = PSObject.AsPSObject(item);
                    string tag = PropertyText(language, "LanguageTag");
                    if (!String.IsNullOrEmpty(tag))
                        languages.Add(tag);
                    PSPropertyInfo property = language.Properties["InputMethodTips"];
                    IEnumerable inputMethods = property == null ? null : property.Value as IEnumerable;
                    if (inputMethods == null)
                        continue;
                    foreach (object inputMethod in inputMethods)
                    {
                        string tip = Convert.ToString(inputMethod, CultureInfo.InvariantCulture);
                        if (!String.IsNullOrWhiteSpace(tip) && tips.Add(tip))
                            snapshot.Keyboards.Add(new KeyboardChoice(tip, LanguageName(tag) + "  (" + tip + ")"));
                    }
                }
            }

            var home = Read(shell, "Get-WinHomeLocation");
            var defaults = Read(shell, "Get-WinDefaultInputMethodOverride");
            snapshot.Override = defaults.Count == 0 ? "" : PropertyText(defaults[0], "InputMethodTip");
            if (defaults.Count > 0 && defaults[0] != null && snapshot.Override.Length == 0)
                throw new InvalidOperationException("Windows returned a default input method without its identifier.");
            string region = home.Count == 0 ? "" : PropertyText(home[0], "HomeLocation");
            WindowsStartupRegionResult startupRegion = WindowsStartupRegion.Check();
            CultureInfo format = ReadRegionalFormat();
            TimeZoneInfo.ClearCachedData();
            var selected = snapshot.Keyboards.Find(choice => String.Equals(choice.Tip, snapshot.Override,
                StringComparison.OrdinalIgnoreCase));
            snapshot.Summary = String.Join(Environment.NewLine, new[]
            {
                UiStrings.T("Country or region (GeoID)   ", "国家或地区 (GeoID)   ") + (region.Length == 0 ? UiStrings.T("Unavailable", "不可用") : region),
                UiStrings.T("Configured Windows display language   ", "Windows 显示语言设置   ") + (startupRegion.WindowsDisplayLanguage.Length == 0 ? UiStrings.T("Unavailable", "不可用") : startupRegion.WindowsDisplayLanguage),
                UiStrings.T("Windows UI resource language (fallback possible)   ", "Windows 界面资源语言（可能为回退语言）   ") + (startupRegion.WindowsUiResourceLanguage.Length == 0 ? UiStrings.T("Unavailable", "不可用") : startupRegion.WindowsUiResourceLanguage),
                UiStrings.T("Windows country or region   ", "Windows 国家或地区   ") + (startupRegion.WindowsHomeLocation.Length == 0 ? UiStrings.T("Unavailable", "不可用") : startupRegion.WindowsHomeLocation),
                UiStrings.T("Regional format   ", "区域格式   ") + (format == null ? UiStrings.T("Unavailable", "不可用") : format.DisplayName + "  (" + format.Name + ")"),
                UiStrings.T("Date and time pattern   ", "日期和时间格式   ") + (format == null ? UiStrings.T("Unavailable", "不可用") :
                    format.DateTimeFormat.ShortDatePattern + "  " + format.DateTimeFormat.ShortTimePattern),
                UiStrings.T("Time zone   ", "时区   ") + TimeZoneInfo.Local.DisplayName,
                UiStrings.T("Preferred languages   ", "首选语言   ") + (languages.Count == 0 ? UiStrings.T("Unavailable", "不可用") : String.Join(", ", languages)),
                UiStrings.T("Default input override   ", "默认输入法覆盖   ") + (selected == null ? snapshot.Override : selected.Caption),
                UiStrings.T("Windows default keyboard language   ", "Windows 默认键盘语言   ") + ReadDefaultKeyboardLanguage()
            });
            snapshot.Message = UiStrings.T("Change language order in Windows Settings. Applying an input choice keeps the existing languages and keyboards.", "请在 Windows 设置中更改语言顺序。应用输入法选项会保留现有语言和键盘。");
            return snapshot;
        }

        private static IList<PSObject> Read(PowerShell shell, string command)
        {
            shell.Commands.Clear();
            shell.Streams.Error.Clear();
            shell.AddCommand("International\\" + command).AddParameter("ErrorAction", "Stop");
            var values = shell.Invoke();
            if (shell.HadErrors)
                throw new InvalidOperationException("Windows could not read an international setting.");
            return values;
        }

        private static string PropertyText(PSObject value, string name)
        {
            PSPropertyInfo property = value == null ? null : value.Properties[name];
            return property == null ? "" : Convert.ToString(property.Value, CultureInfo.InvariantCulture) ?? "";
        }

        private static string LanguageName(string tag)
        {
            try { return CultureInfo.GetCultureInfo(tag).DisplayName; }
            catch (CultureNotFoundException) { return tag; }
        }

        private static string ReadDefaultKeyboardLanguage()
        {
            IntPtr layout = IntPtr.Zero;
            if (!SystemParametersInfo(GetDefaultInputLanguage, 0, ref layout, 0) || layout == IntPtr.Zero)
                return UiStrings.T("Unavailable", "不可用");
            int languageId = (int)(layout.ToInt64() & 0xffff);
            try { return CultureInfo.GetCultureInfo(languageId).DisplayName; }
            catch (CultureNotFoundException) { return UiStrings.T("Windows keyboard language ", "Windows 键盘语言 ") + languageId.ToString("X4"); }
        }

        private static CultureInfo ReadRegionalFormat()
        {
            var localeName = new StringBuilder(85);
            return GetUserDefaultLocaleName(localeName, localeName.Capacity) > 0
                ? new CultureInfo(localeName.ToString())
                : null;
        }

        private static string FindEdge()
        {
            foreach (Environment.SpecialFolder folder in new[] { Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.ProgramFiles })
            {
                string root = Environment.GetFolderPath(folder);
                if (String.IsNullOrWhiteSpace(root))
                    continue;
                string path = Path.Combine(root, @"Microsoft\Edge\Application\msedge.exe");
                if (File.Exists(path))
                    return path;
            }
            return null;
        }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SystemParametersInfo(uint action, uint argument, ref IntPtr value, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetUserDefaultLocaleName(StringBuilder localeName, int size);

        internal sealed class KeyboardChoice
        {
            internal readonly string Tip;
            internal readonly string Caption;

            internal KeyboardChoice(string tip, string caption)
            {
                Tip = tip;
                Caption = caption;
            }

            public override string ToString()
            {
                return Caption;
            }
        }

        internal sealed class RegionalSnapshot
        {
            internal readonly List<KeyboardChoice> Keyboards = new List<KeyboardChoice>();
            internal string Override;
            internal string Summary;
            internal string Message;
        }
    }
}
