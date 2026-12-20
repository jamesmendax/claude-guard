using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Net;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

namespace ClaudeGuardNative
{
    internal sealed class DnsSettingsWindow : Form
    {
        private const string Title = "Encrypted DNS";
        private const string AdminCommand = "--dns-admin";
        private const string ResourceName = "NativeDns.ps1";

        private sealed class Resolver
        {
            internal string Address;
            internal string Interfaces;
            internal string Template;
            internal bool AutoUpgrade;
            internal bool AllowFallback;

            public override string ToString()
            {
                return Address + "  (" + Interfaces + ")";
            }
        }

        private readonly ComboBox resolvers = new ComboBox();
        private readonly CheckBox fallback = new CheckBox();
        private readonly Label detail = new Label();
        private readonly Label status = new Label();
        private readonly Button apply = new OrbitForms.ActionButton();
        private readonly Button restore = new OrbitForms.ActionButton();
        private readonly Button refresh = new OrbitForms.ActionButton();
        private readonly Button networkSettings = new OrbitForms.ActionButton();
        private string backupAddress;
        private bool busy;

        internal DnsSettingsWindow()
        {
            Text = UiStrings.T(Title, "加密 DNS");
            OrbitForms.Style(this, 426);
            StartPosition = FormStartPosition.CenterParent;
            MinimumSize = SizeFromClientSize(new Size(552, 395));
            MaximizeBox = false;
            MinimizeBox = false;

            var layout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(24),
                ColumnCount = 1,
                RowCount = 4
            };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.Controls.Add(OrbitForms.Section(Text, this), 0, 0);

            var scroll = new Panel
            {
                Dock = DockStyle.Fill, AutoScroll = true, Margin = new Padding(3, 0, 3, 6),
                Padding = new Padding(12), BackColor = SystemInformation.HighContrast ? SystemColors.Window : OrbitForms.Paper
            };
            var content = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                ColumnCount = 1,
                RowCount = 6
            };
            content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            scroll.Controls.Add(content);
            layout.Controls.Add(scroll, 0, 1);
            layout.Controls.Add(OrbitForms.FooterRule(), 0, 2);

            var intro = new Label
            {
                ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : OrbitForms.Muted,
                Margin = new Padding(3, 0, 3, 15),
                Text = UiStrings.T("Use DNS-over-HTTPS for a resolver already assigned to a Windows network adapter. " +
                    "The change applies wherever Windows uses that resolver.",
                    "为 Windows 网卡已分配的解析器启用 DNS-over-HTTPS。所有使用该解析器的 Windows 连接都会受到影响。")
            };
            OrbitForms.WrapText(intro, scroll);
            content.Controls.Add(intro, 0, 0);
            content.Controls.Add(new Label { Text = UiStrings.T("Windows &resolver", "Windows 解析器(&R)"), AutoSize = true }, 0, 1);

            resolvers.Dock = DockStyle.Fill;
            resolvers.DropDownStyle = ComboBoxStyle.DropDownList;
            OrbitForms.StyleChoice(resolvers);
            resolvers.AccessibleName = UiStrings.T("Windows resolver", "Windows 解析器");
            resolvers.SelectedIndexChanged += delegate
            {
                var resolver = resolvers.SelectedItem as Resolver;
                fallback.Checked = resolver != null && resolver.AllowFallback;
                if (!busy && resolver != null && String.IsNullOrEmpty(backupAddress))
                    status.Text = SelectedResolverMessage(resolver);
                UpdateControls();
            };
            content.Controls.Add(resolvers, 0, 2);
            detail.AccessibleName = UiStrings.T("Resolver encryption details", "解析器加密详情");
            detail.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : OrbitForms.Muted;
            detail.Margin = new Padding(3, 6, 3, 8);
            detail.MinimumSize = new Size(0, 40);
            OrbitForms.WrapText(detail, scroll);
            content.Controls.Add(detail, 0, 3);
            fallback.Text = UiStrings.T("Allow &unencrypted DNS if HTTPS fails", "HTTPS 失败时允许使用未加密的 DNS(&U)");
            fallback.AutoSize = true;
            fallback.Margin = new Padding(3, 4, 3, 4);
            content.Controls.Add(fallback, 0, 4);
            status.AccessibleName = UiStrings.T("DNS settings status", "DNS 设置状态");
            status.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : OrbitForms.Ink;
            status.Margin = new Padding(3, 10, 3, 6);
            OrbitForms.WrapText(status, scroll);
            content.Controls.Add(status, 0, 5);

            var buttons = new FlowLayoutPanel
            {
                AutoSize = true, Dock = DockStyle.Fill, WrapContents = true, Margin = Padding.Empty
            };
            ConfigureButton(apply, UiStrings.T("&Apply", "应用(&A)"), delegate { Apply(); });
            ConfigureButton(restore, UiStrings.T("R&estore", "还原(&E)"), delegate { Restore(); });
            ConfigureButton(refresh, UiStrings.T("Re&fresh", "刷新(&F)"), delegate { RefreshSettings(null); });
            ConfigureButton(networkSettings, UiStrings.T("Open Windows &network settings", "打开 Windows 网络设置(&N)"), delegate { OpenNetworkSettings(); });
            OrbitForms.StyleButton(apply, true);
            buttons.Controls.AddRange(new Control[] { apply, restore, refresh, networkSettings });
            layout.Controls.Add(buttons, 0, 3);
            Controls.Add(layout);
            ResumeLayout(false);
            PerformLayout();
            UpdateControls();
            Shown += delegate { RefreshSettings(null); };
        }

        private static void ConfigureButton(Button button, string text, EventHandler onClick)
        {
            button.Text = text;
            button.Click += onClick;
        }

        private static string SelectedResolverMessage(Resolver resolver)
        {
            return UiStrings.T("Selected resolver  ", "已选解析器  ") + resolver.Address;
        }

        private void UpdateControls()
        {
            var resolver = resolvers.SelectedItem as Resolver;
            resolvers.Enabled = !busy && resolvers.Items.Count > 0;
            refresh.Enabled = !busy;
            restore.Enabled = !busy && !String.IsNullOrEmpty(backupAddress);
            apply.Enabled = !busy && resolver != null && String.IsNullOrEmpty(backupAddress);
            fallback.Enabled = apply.Enabled;
            if (resolver == null)
            {
                detail.Text = "";
                return;
            }
            string mode = resolver.AutoUpgrade
                ? (resolver.AllowFallback ? UiStrings.T("HTTPS with unencrypted fallback", "HTTPS，可回退到未加密 DNS") : UiStrings.T("HTTPS only", "仅 HTTPS"))
                : UiStrings.T("Automatic HTTPS upgrade is off", "自动升级 HTTPS 已关闭");
            detail.Text = resolver.Template + Environment.NewLine + mode;
        }

        private void RefreshSettings(string preferredAddress)
        {
            if (preferredAddress == null && resolvers.SelectedItem != null)
                preferredAddress = ((Resolver)resolvers.SelectedItem).Address;
            status.Text = UiStrings.T("Reading Windows DNS settings...", "正在读取 Windows DNS 设置…");
            RunBackground(delegate { return RunDns("Read", null, null); },
                delegate(Collection<PSObject> rows) { PresentResolvers(rows, preferredAddress); });
        }

        internal void PresentResolvers(Collection<PSObject> rows, string preferredAddress)
        {
            resolvers.Items.Clear();
            backupAddress = null;
            int selected = -1;
            foreach (PSObject row in rows)
            {
                string address = GetProperty<string>(row, "Address");
                if (GetProperty<string>(row, "Kind") == "Backup")
                {
                    backupAddress = address;
                    continue;
                }
                var resolver = new Resolver
                {
                    Address = address,
                    Interfaces = GetProperty<string>(row, "Interfaces"),
                    Template = GetProperty<string>(row, "Template"),
                    AutoUpgrade = GetProperty<bool>(row, "AutoUpgrade"),
                    AllowFallback = GetProperty<bool>(row, "AllowFallback")
                };
                int index = resolvers.Items.Add(resolver);
                if (address == preferredAddress)
                    selected = index;
            }
            resolvers.SelectedIndex = selected;
            status.Text = !String.IsNullOrEmpty(backupAddress)
                ? UiStrings.T("Original settings saved for ", "已保存以下解析器的原始设置：") + backupAddress + "."
                : selected >= 0 ? SelectedResolverMessage((Resolver)resolvers.SelectedItem)
                : (resolvers.Items.Count > 0
                    ? UiStrings.T("Select a resolver to review its settings.", "选择解析器以查看其设置。")
                    : UiStrings.T("No assigned Windows resolver has a known HTTPS template. Choose a resolver in Windows network settings.", "当前分配的解析器均无已知的 HTTPS 模板。请在 Windows 网络设置中选择解析器。"));
            UpdateControls();
        }

        private void RunBackground<T>(Func<T> work, Action<T> completed)
        {
            busy = true;
            UpdateControls();
            var worker = new BackgroundWorker();
            worker.DoWork += delegate(object sender, DoWorkEventArgs e) { e.Result = work(); };
            worker.RunWorkerCompleted += delegate(object sender, RunWorkerCompletedEventArgs e)
            {
                worker.Dispose();
                if (IsDisposed || Disposing)
                    return;
                busy = false;
                try
                {
                    if (e.Error != null)
                        throw e.Error;
                    completed((T)e.Result);
                }
                catch (Exception error)
                {
                    resolvers.Items.Clear();
                    backupAddress = null;
                    status.Text = error.Message;
                }
                UpdateControls();
            };
            worker.RunWorkerAsync();
        }

        private void Apply()
        {
            var resolver = resolvers.SelectedItem as Resolver;
            if (resolver == null || !IsCanonicalAddress(resolver.Address))
                return;
            string message = UiStrings.T("Enable DNS-over-HTTPS for " + resolver.Address + "?",
                "为 " + resolver.Address + " 启用 DNS-over-HTTPS？") + Environment.NewLine +
                (fallback.Checked
                    ? UiStrings.T("Windows can use unencrypted DNS if HTTPS fails.", "HTTPS 失败时，Windows 可以使用未加密的 DNS。")
                    : UiStrings.T("DNS queries to this resolver can fail if its HTTPS service is unavailable.", "如果此解析器的 HTTPS 服务不可用，发往它的 DNS 查询可能失败。"));
            if (OrbitForms.Show(this, message, Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question)
                != DialogResult.OK)
                return;
            RequestAdmin("apply " + resolver.Address + (fallback.Checked ? " fallback" : " strict"));
        }

        private void Restore()
        {
            string message = UiStrings.T("Restore the original encryption settings for " + backupAddress + "?",
                "还原 " + backupAddress + " 的原始加密设置？");
            if (OrbitForms.Show(this, message, Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) == DialogResult.OK)
                RequestAdmin("restore");
        }

        private void RequestAdmin(string operation)
        {
            string address = resolvers.SelectedItem == null ? null : ((Resolver)resolvers.SelectedItem).Address;
            status.Text = UiStrings.T("Waiting for Windows administrator approval and DNS verification...", "正在等待 Windows 管理员授权和 DNS 核验…");
            RunBackground(delegate
            {
                var start = new ProcessStartInfo(Application.ExecutablePath, AdminCommand + " " + operation)
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WorkingDirectory = Environment.SystemDirectory
                };
                try
                {
                    using (Process child = Process.Start(start))
                    {
                        if (child == null)
                            throw new InvalidOperationException("Windows could not start the DNS confirmation.");
                        child.WaitForExit();
                        return true;
                    }
                }
                catch (Win32Exception error)
                {
                    if (error.NativeErrorCode == 1223)
                        return false;
                    throw;
                }
            }, delegate(bool approved)
            {
                if (approved)
                    RefreshSettings(address);
                else
                    status.Text = UiStrings.T("Windows administrator approval was canceled.", "已取消 Windows 管理员授权。");
            });
        }

        private void OpenNetworkSettings()
        {
            try
            {
                using (Process settings = Process.Start(new ProcessStartInfo("ms-settings:network")
                    { UseShellExecute = true }))
                {
                }
            }
            catch (Exception error) { status.Text = error.Message; }
        }

        private static bool IsCanonicalAddress(string address)
        {
            IPAddress ip;
            return address.IndexOf('%') < 0 && IPAddress.TryParse(address, out ip) &&
                String.Equals(ip.ToString(), address, StringComparison.Ordinal);
        }

        private static T GetProperty<T>(PSObject value, string name)
        {
            PSPropertyInfo property = value.Properties[name];
            if (property == null)
                throw new InvalidOperationException("Windows returned incomplete DNS settings.");
            return LanguagePrimitives.ConvertTo<T>(property.Value);
        }

        private static Collection<PSObject> RunDns(string mode, string address, string fallbackMode)
        {
            string script;
            using (Stream resource = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName))
            {
                if (resource == null)
                    throw new InvalidOperationException("The packaged DNS control is missing.");
                using (var reader = new StreamReader(resource))
                    script = reader.ReadToEnd();
            }

            string root = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules");
            string cim = Path.Combine(root, "CimCmdlets", "CimCmdlets.psd1");
            string dns = Path.Combine(root, "DnsClient", "DnsClient.psd1");
            if (!File.Exists(cim) || !File.Exists(dns))
                throw new InvalidOperationException("This Windows installation does not provide the DNS-over-HTTPS commands.");
            InitialSessionState state = InitialSessionState.CreateDefault();
            state.Variables.Add(new SessionStateVariableEntry("PSModuleAutoLoadingPreference", "None",
                "Load only the specified inbox modules."));
            state.ImportPSModule(new[] { cim, dns });
            using (Runspace runspace = RunspaceFactory.CreateRunspace(state))
            {
                runspace.Open();
                using (PowerShell shell = PowerShell.Create())
                {
                    shell.Runspace = runspace;
                    shell.AddScript(script).AddParameter("Mode", mode);
                    if (address != null)
                        shell.AddParameter("Address", address).AddParameter("Fallback", fallbackMode);
                    Collection<PSObject> rows = shell.Invoke();
                    if (shell.Streams.Error.Count != 0)
                        throw new InvalidOperationException(shell.Streams.Error[0].Exception.Message);
                    return rows;
                }
            }
        }

        internal static int RunAdmin(string[] args)
        {
            if (args.Length < 2 || args[0] != AdminCommand ||
                !((args.Length == 2 && args[1] == "restore") ||
                    (args.Length == 4 && args[1] == "apply" && IsCanonicalAddress(args[2]) &&
                    (args[3] == "strict" || args[3] == "fallback"))))
                return 2;
            if (!GuardEngine.IsElevated())
                return 3;

            try
            {
                using (var mutex = new Mutex(false, @"Global\ClaudeGuardNativeEncryptedDns"))
                {
                    bool held;
                    try { held = mutex.WaitOne(0); }
                    catch (AbandonedMutexException) { held = true; }
                    if (!held)
                        throw new InvalidOperationException("Another DNS change is already running.");
                    Collection<PSObject> result;
                    try
                    {
                        result = args[1] == "apply"
                            ? RunDns("Apply", args[2], args[3])
                            : RunDns("Restore", null, null);
                    }
                    finally { mutex.ReleaseMutex(); }
                    if (result.Count != 1)
                        throw new InvalidOperationException("Windows did not return a DNS verification result.");
                    OrbitForms.Show(result[0].ToString(), Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 0;
                }
            }
            catch (Exception error)
            {
                OrbitForms.Show(error.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }
    }
}
