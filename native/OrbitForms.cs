using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace ClaudeGuardNative
{
    // Use the native window frame, keyboard navigation and dialog semantics.
    internal static class OrbitForms
    {
        internal static readonly Color Ink = Color.FromArgb(16, 37, 68);
        internal static readonly Color Paper = Color.White;
        internal static readonly Color Muted = Color.FromArgb(71, 92, 122);
        internal static readonly Color Surface = Color.FromArgb(242, 247, 255);
        internal static readonly Color Blue = Color.FromArgb(18, 97, 231);
        internal static readonly Color Rule = Color.FromArgb(202, 217, 238);

        internal static void Style(Form form, int height, int width = 666)
        {
            form.SuspendLayout();
            form.BackColor = SystemInformation.HighContrast ? SystemColors.Window : Surface;
            form.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : Ink;
            form.Font = new Font("Segoe UI", 10F, FontStyle.Regular, GraphicsUnit.Point);
            form.AutoScaleDimensions = new SizeF(96F, 96F);
            form.AutoScaleMode = AutoScaleMode.Dpi;
            form.ClientSize = new Size(width, height);
            form.Load += delegate { Fit(form); };
            form.DpiChanged += delegate
            {
                // WinForms applies the suggested bounds after the event.
                if (form.IsHandleCreated && !form.Disposing && !form.IsDisposed)
                    form.BeginInvoke((Action)delegate { if (!form.IsDisposed) Fit(form); });
            };
        }

        private static void Fit(Form form)
        {
            Rectangle work = Screen.FromControl(form).WorkingArea;
            if (work.Width <= 0 || work.Height <= 0) return;
            Size minimum = form.MinimumSize;
            if (minimum.Width > work.Width || minimum.Height > work.Height)
            {
                form.AutoScroll = true;
                form.AutoScrollMinSize = new Size(Math.Max(1, minimum.Width - (form.Width - form.ClientSize.Width)),
                    Math.Max(1, minimum.Height - (form.Height - form.ClientSize.Height)));
                form.MinimumSize = new Size(Math.Min(work.Width, minimum.Width), Math.Min(work.Height, minimum.Height));
            }
            Size size = new Size(Math.Min(form.Width, work.Width), Math.Min(form.Height, work.Height));
            form.Bounds = new Rectangle(Math.Max(work.Left, Math.Min(form.Left, work.Right - size.Width)),
                Math.Max(work.Top, Math.Min(form.Top, work.Bottom - size.Height)), size.Width, size.Height);
        }

        internal static void StyleButton(Button button, bool primary)
        {
            button.AutoSize = true;
            button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            button.MinimumSize = new Size(0, 36);
            button.Padding = new Padding(10, 3, 10, 3);
            button.Margin = new Padding(3, 4, 5, 4);
            button.UseVisualStyleBackColor = false;
            button.FlatStyle = SystemInformation.HighContrast ? FlatStyle.System : FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            button.ForeColor = primary ? Color.White : Ink;
            button.BackColor = primary ? Blue : Paper;
        }

        internal sealed class ActionButton : Button
        {
            private bool over, pressed;
            internal ActionButton()
            {
                DoubleBuffered = true;
                StyleButton(this, false);
            }

            protected override void OnMouseEnter(EventArgs e)
            {
                base.OnMouseEnter(e);
                over = true;
                Invalidate();
            }

            protected override void OnMouseLeave(EventArgs e)
            {
                base.OnMouseLeave(e);
                over = false;
                Invalidate();
            }

            protected override void OnMouseDown(MouseEventArgs e)
            {
                base.OnMouseDown(e);
                pressed = e.Button == MouseButtons.Left;
                Invalidate();
            }

            protected override void OnMouseCaptureChanged(EventArgs e)
            {
                base.OnMouseCaptureChanged(e);
                if (!Capture) { pressed = false; Invalidate(); }
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                if (SystemInformation.HighContrast || Width < 8 || Height < 8)
                {
                    base.OnPaint(e);
                    return;
                }
                bool primary = BackColor == Blue;
                Color fill = !Enabled ? Color.FromArgb(229, 237, 248) :
                    !over ? BackColor : primary ?
                        (pressed ? Color.FromArgb(9, 61, 158) : Color.FromArgb(14, 80, 199)) :
                        (pressed ? Color.FromArgb(208, 225, 251) : Color.FromArgb(230, 240, 255));
                Color edge = Enabled && (primary || over || Focused) ? Blue : Rule;
                var canvas = e.Graphics;
                canvas.Clear(Parent == null ? Paper : Parent.BackColor);
                int diameter = Math.Min(Math.Min(Height - 2, Width - 2), Math.Max(6, Font.Height));
                int right = Width - 2 - diameter, bottom = Height - 2 - diameter;
                using (var outline = new GraphicsPath())
                using (var brush = new SolidBrush(fill))
                using (var pen = new Pen(edge, Math.Max(1F, canvas.DpiX / 96F)))
                {
                    outline.AddArc(1, 1, diameter, diameter, 180, 90);
                    outline.AddArc(right, 1, diameter, diameter, 270, 90);
                    outline.AddArc(right, bottom, diameter, diameter, 0, 90);
                    outline.AddArc(1, bottom, diameter, diameter, 90, 90);
                    outline.CloseFigure();
                    canvas.SmoothingMode = SmoothingMode.AntiAlias;
                    canvas.FillPath(brush, outline);
                    canvas.DrawPath(pen, outline);
                }
                var flags = TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter |
                    TextFormatFlags.SingleLine | TextFormatFlags.NoPadding;
                if (!ShowKeyboardCues) flags |= TextFormatFlags.HidePrefix;
                TextRenderer.DrawText(canvas, Text, Font, ClientRectangle, Enabled ? ForeColor : Muted, flags);
                if (Focused && ShowFocusCues)
                    ControlPaint.DrawFocusRectangle(canvas, Rectangle.Inflate(ClientRectangle, -5, -5), ForeColor, fill);
            }
        }

        internal static void StyleChoice(ComboBox selector)
        {
            selector.DrawMode = DrawMode.OwnerDrawFixed;
            selector.BackColor = SystemInformation.HighContrast ? SystemColors.Window : Paper;
            selector.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : Ink;
            selector.DrawItem += delegate(object sender, DrawItemEventArgs e)
            {
                e.DrawBackground();
                if (e.Index >= 0 && e.Index < selector.Items.Count)
                {
                    var area = Rectangle.Inflate(e.Bounds, -5, 0);
                    TextRenderer.DrawText(e.Graphics, selector.GetItemText(selector.Items[e.Index]),
                        e.Font, area, e.ForeColor, TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                        TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                }
                e.DrawFocusRectangle();
            };
            EventHandler resize = delegate { selector.ItemHeight = selector.Font.Height + Math.Max(6, selector.Font.Height / 2); };
            selector.FontChanged += resize;
            selector.HandleCreated += resize;
            selector.DropDown += delegate
            {
                int width = selector.Width;
                foreach (object choice in selector.Items)
                    width = Math.Max(width, TextRenderer.MeasureText(selector.GetItemText(choice), selector.Font).Width +
                        SystemInformation.VerticalScrollBarWidth + 16);
                selector.DropDownWidth = Math.Min(Screen.FromControl(selector).WorkingArea.Width, width);
            };
        }

        internal static Label Section(string text, Control parent)
        {
            var title = new Label
            {
                AutoSize = true, Text = text, UseMnemonic = false,
                Font = new Font(parent.Font.FontFamily, 15F, FontStyle.Bold),
                ForeColor = parent.ForeColor, Padding = new Padding(12, 0, 0, 0),
                Margin = new Padding(3, 1, 3, 15)
            };
            title.Paint += delegate(object sender, PaintEventArgs e)
            {
                using (var bar = new SolidBrush(SystemInformation.HighContrast ? SystemColors.Highlight : Blue))
                    e.Graphics.FillRectangle(bar, 0, 3, Math.Max(3, title.Padding.Left / 3), Math.Max(1, title.Height - 6));
            };
            return title;
        }

        internal static Control FooterRule()
        {
            return new Panel
            {
                Height = 1, Anchor = AnchorStyles.Left | AnchorStyles.Right,
                BackColor = Rule, Margin = new Padding(3, 6, 3, 8)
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
                if (label.MaximumSize != maximum) label.MaximumSize = maximum;
            };
            container.ClientSizeChanged += updateWidth;
            updateWidth(container, EventArgs.Empty);
        }

        private static Button Answer(string caption, DialogResult answer, bool primary)
        {
            var button = new ActionButton { Text = caption, DialogResult = answer };
            StyleButton(button, primary);
            button.MinimumSize = new Size(88, 36);
            return button;
        }

        internal static DialogResult Show(string message, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            return Show(null, message, caption, buttons, icon);
        }

        internal static DialogResult Show(IWin32Window owner, string message, string caption,
            MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            bool yes = buttons == MessageBoxButtons.YesNo || buttons == MessageBoxButtons.YesNoCancel;
            bool cancel = buttons == MessageBoxButtons.OKCancel || buttons == MessageBoxButtons.YesNoCancel;
            if (!yes && !cancel && buttons != MessageBoxButtons.OK)
                throw new ArgumentOutOfRangeException("buttons");
            using (var dialog = new Form())
            {
                Style(dialog, 268, 520);
                dialog.Text = caption;
                dialog.StartPosition = owner == null ? FormStartPosition.CenterScreen : FormStartPosition.CenterParent;
                dialog.ShowInTaskbar = owner == null;
                dialog.MinimizeBox = dialog.MaximizeBox = false;
                dialog.MinimumSize = new Size(368 + dialog.Width - dialog.ClientSize.Width,
                    226 + dialog.Height - dialog.ClientSize.Height);

                var panel = new TableLayoutPanel
                {
                    Dock = DockStyle.Fill, Padding = new Padding(20),
                    ColumnCount = 1, RowCount = 3
                };
                panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
                panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
                panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                var heading = Section(caption, dialog);
                if (!SystemInformation.HighContrast)
                    heading.ForeColor = icon == MessageBoxIcon.Error ? Color.FromArgb(179, 42, 59) :
                        icon == MessageBoxIcon.Warning ? Color.FromArgb(142, 83, 10) : Ink;
                panel.Controls.Add(heading, 0, 0);
                var body = new Panel
                {
                    BackColor = SystemInformation.HighContrast ? SystemColors.Window : Paper,
                    Dock = DockStyle.Fill, Padding = new Padding(12), Margin = new Padding(3, 0, 3, 10)
                };
                body.Controls.Add(new TextBox
                {
                    Multiline = true, ReadOnly = true, TabStop = false, BorderStyle = BorderStyle.None,
                    ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill,
                    Text = (message ?? "").Replace("\r\n", "\n").Replace("\n", "\r\n"),
                    AccessibleName = caption, ForeColor = dialog.ForeColor, BackColor = body.BackColor
                });
                panel.Controls.Add(body, 0, 1);
                var actions = new FlowLayoutPanel
                {
                    AutoSize = true, Dock = DockStyle.Fill, WrapContents = true,
                    FlowDirection = FlowDirection.RightToLeft, Margin = Padding.Empty
                };
                Button safe = null;
                if (cancel)
                {
                    safe = Answer(UiStrings.T("Cancel", "\u53d6\u6d88"), DialogResult.Cancel, false);
                    actions.Controls.Add(safe);
                }
                if (yes)
                {
                    var negative = Answer(UiStrings.T("&No", "\u5426(&N)"), DialogResult.No, false);
                    if (safe == null) safe = negative;
                    actions.Controls.Add(negative);
                }
                var accept = yes ? Answer(UiStrings.T("&Yes", "\u662f(&Y)"), DialogResult.Yes, true) :
                    Answer(UiStrings.T("OK", "\u786e\u5b9a"), DialogResult.OK, true);
                actions.Controls.Add(accept);
                panel.Controls.Add(actions, 0, 2);
                dialog.Controls.Add(panel);
                // A keyboard confirmation must require a deliberate choice.
                dialog.AcceptButton = dialog.CancelButton = safe ?? accept;
                dialog.ActiveControl = safe ?? accept;
                dialog.ResumeLayout(true);
                DialogResult value = owner == null ? dialog.ShowDialog() : dialog.ShowDialog(owner);
                if (value == DialogResult.Cancel && !cancel) return yes ? DialogResult.No : DialogResult.OK;
                return value;
            }
        }
    }
}
