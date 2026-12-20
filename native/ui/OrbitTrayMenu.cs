using System;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ClaudeGuardNative
{
    // Keep the native menu, accessibility tree, keyboard handling and item events.
    internal sealed class OrbitTrayMenu : ContextMenuStrip
    {
        [DllImport("user32.dll")]
        private static extern IntPtr MonitorFromPoint(Point point, uint flags);

        [DllImport("shcore.dll")]
        private static extern int GetDpiForMonitor(IntPtr monitor, int type, out uint x, out uint y);

        private readonly Palette palette = new Palette();
        private readonly ToolStripSystemRenderer system = new ToolStripSystemRenderer();
        private Rectangle work;
        private Font menuFont;

        internal OrbitTrayMenu()
        {
            ShowImageMargin = false;
            ShowCheckMargin = false;
            ShowItemToolTips = false;
            AutoSize = false;
            CanOverflow = false;
        }

        private static float ScaleAt(Point point)
        {
            try
            {
                uint x, y;
                IntPtr monitor = MonitorFromPoint(point, 2);
                if (monitor != IntPtr.Zero && GetDpiForMonitor(monitor, 0, out x, out y) == 0 &&
                    x >= 72 && x <= 768) return x / 96f;
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
            return 1f;
        }

        protected override void OnOpening(CancelEventArgs e)
        {
            base.OnOpening(e);
            if (e.Cancel) return;
            Point cursor = System.Windows.Forms.Cursor.Position;
            work = Screen.FromPoint(cursor).WorkingArea;
            float scale = Math.Min(ScaleAt(cursor), Math.Min((work.Width - 12) / 250f, (work.Height - 12) / 320f));
            if (scale <= 0) { e.Cancel = true; return; }
            palette.Scale = scale;
            SuspendLayout();
            try
            {
                if (SystemInformation.HighContrast) Renderer = system;
                else Renderer = palette;
                int inset = palette.Pixels(6);
                int spacing = palette.Pixels(9);
                int rows = 0, lines = 0;
                foreach (ToolStripItem item in Items)
                {
                    if (item is ToolStripSeparator) lines++;
                    else rows++;
                }
                int available = work.Height - 8 - inset * 2 - spacing * lines;
                int limit = available / Math.Max(1, rows);
                if (limit < 12) { e.Cancel = true; return; }
                using (Font standard = SystemFonts.MenuFont)
                {
                    float pixels = Math.Min(limit * .62f, Math.Max(14f, standard.SizeInPoints * 96f / 72f) * scale);
                    if (menuFont == null || Math.Abs(menuFont.Size - pixels) > .1f)
                    {
                        Font old = menuFont;
                        menuFont = new Font(standard.FontFamily, pixels, FontStyle.Regular, GraphicsUnit.Pixel);
                        Font = menuFont;
                        if (old != null) old.Dispose();
                    }
                }

                int width = palette.Pixels(238), height = palette.Pixels(36);
                foreach (ToolStripItem item in Items)
                {
                    if (item is ToolStripSeparator) continue;
                    // Measure only the glyphs. Vertically centring a measurement in
                    // the whole working area inflates each row to its height limit.
                    Size label = TextRenderer.MeasureText(item.Text, menuFont,
                        new Size(Int32.MaxValue, Int32.MaxValue),
                        TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
                    width = Math.Max(width, label.Width + palette.Pixels(65));
                    height = Math.Max(height, label.Height + palette.Pixels(12));
                }
                width = Math.Min(width, work.Width - 2 * inset - 8);
                height = Math.Min(limit, height);
                Padding = new Padding(inset);
                foreach (ToolStripItem item in Items)
                {
                    item.AutoSize = false;
                    item.Margin = System.Windows.Forms.Padding.Empty;
                    item.Size = new Size(width, item is ToolStripSeparator ? spacing : height);
                }
                Size = new Size(width + inset * 2, height * rows + spacing * lines + inset * 2);
            }
            finally { ResumeLayout(true); }
        }

        protected override void OnOpened(EventArgs e)
        {
            base.OnOpened(e);
            int left = Math.Max(work.Left, Math.Min(Left, work.Right - Width));
            int top = Math.Max(work.Top, Math.Min(Top, work.Bottom - Height));
            if (left != Left || top != Top) Location = new Point(left, top);
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing && menuFont != null)
            {
                menuFont.Dispose();
                menuFont = null;
            }
        }

        private sealed class Palette : ToolStripRenderer
        {
            internal float Scale = 1;
            internal const TextFormatFlags LabelFlags = TextFormatFlags.VerticalCenter |
                TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding |
                TextFormatFlags.EndEllipsis;
            private static readonly Color Blue = Color.FromArgb(18, 97, 231);
            private static readonly Color Ink = Color.FromArgb(31, 51, 80);
            private static readonly Color Red = Color.FromArgb(185, 44, 56);
            private static readonly Color Muted = Color.FromArgb(132, 146, 165);
            internal int Pixels(int logical) { return Math.Max(1, (int)Math.Round(logical * Scale)); }

            protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
            {
                e.Graphics.Clear(Color.White);
            }

            protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
            {
                using (var border = new Pen(Color.FromArgb(209, 222, 239)))
                    e.Graphics.DrawRectangle(border, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
            }

            protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
            {
                int d = Pixels(12);
                using (var pen = new Pen(Color.FromArgb(225, 233, 244)))
                    e.Graphics.DrawLine(pen, d, e.Item.Height / 2, e.Item.Width - d, e.Item.Height / 2);
            }

            protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
            {
                var g = e.Graphics;
                string command = e.Item.Name;
                bool danger = command == "trayStopClaudeItem" || command == "trayExitItem";
                bool hot = e.Item.Selected && e.Item.Enabled;
                var saved = g.Save();
                try
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.FillRectangle(Brushes.White, 0, 0, e.Item.Width, e.Item.Height);
                    if (hot)
                    {
                        int d = Math.Min(Pixels(14), e.Item.Height - 4);
                        int right = e.Item.Width - 2, bottom = e.Item.Height - 2;
                        using (var path = new GraphicsPath())
                        using (var fill = new SolidBrush(danger ? Color.FromArgb(255, 239, 241) : Color.FromArgb(232, 242, 255)))
                        {
                            path.AddArc(1, 1, d, d, 180, 90);
                            path.AddArc(right - d, 1, d, d, 270, 90);
                            path.AddArc(right - d, bottom - d, d, d, 0, 90);
                            path.AddArc(1, bottom - d, d, d, 90, 90);
                            path.CloseFigure();
                            g.FillPath(fill, path);
                        }
                    }
                    float s = Math.Min(Scale, e.Item.Height / 25f);
                    g.TranslateTransform(Pixels(12), (e.Item.Height - 20 * s) / 2f);
                    g.ScaleTransform(s, s);
                    using (var pen = new Pen(!e.Item.Enabled ? Muted : danger ? Red : Blue, 1.65f))
                    {
                        pen.StartCap = pen.EndCap = LineCap.Round;
                        pen.LineJoin = LineJoin.Round;
                        DrawMark(g, pen, command);
                    }
                }
                finally { g.Restore(saved); }
            }

            protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
            {
                string command = e.Item.Name;
                Color text = !e.Item.Enabled ? Muted : (command == "trayStopClaudeItem" || command == "trayExitItem") ? Red : e.Item.Selected ? Blue : Ink;
                int x = Pixels(43);
                var bounds = new Rectangle(x, 0, e.Item.Width - x - Pixels(10), e.Item.Height);
                TextRenderer.DrawText(e.Graphics, e.Text, e.TextFont, bounds, text, LabelFlags);
            }

            private static void DrawMark(Graphics g, Pen p, string command)
            {
                switch (command)
                {
                    case "trayShowItem":
                        g.DrawRectangle(p, 2, 3, 16, 14);
                        g.DrawLine(p, 2, 7, 18, 7);
                        g.DrawLine(p, 7, 7, 7, 17);
                        break;
                    case "trayCheckItem":
                        g.DrawEllipse(p, 2, 2, 16, 16);
                        g.DrawLines(p, new[] { new Point(6, 10), new Point(9, 13), new Point(14, 7) });
                        break;
                    case "trayTripLogItem":
                        g.DrawArc(p, 3, 3, 14, 14, 212, 302);
                        g.DrawLines(p, new[] { new Point(3, 3), new Point(3, 7), new Point(7, 7) });
                        g.DrawLines(p, new[] { new Point(10, 6), new Point(10, 10), new Point(13, 12) });
                        break;
                    case "trayHistoryItem":
                        g.DrawRectangle(p, 3, 2, 14, 16);
                        g.DrawLine(p, 6, 6, 14, 6);
                        g.DrawLine(p, 6, 10, 14, 10);
                        g.DrawLine(p, 6, 14, 10, 14);
                        break;
                    case "trayOpenDesktopItem":
                        g.DrawRectangle(p, 2, 3, 16, 11);
                        g.DrawLine(p, 10, 14, 10, 17);
                        g.DrawLine(p, 6, 17, 14, 17);
                        break;
                    case "trayOpenCliItem":
                        g.DrawRectangle(p, 2, 3, 16, 14);
                        g.DrawLines(p, new[] { new Point(6, 7), new Point(9, 10), new Point(6, 13) });
                        g.DrawLine(p, 11, 13, 14, 13);
                        break;
                    case "trayStopClaudeItem":
                        g.DrawEllipse(p, 2, 2, 16, 16);
                        g.DrawRectangle(p, 7, 7, 6, 6);
                        break;
                    case "trayHygieneItem":
                        g.DrawLine(p, 13, 8, 18, 2);
                        g.DrawPolygon(p, new[] { new Point(3, 13), new Point(10, 6), new Point(16, 11),
                            new Point(12, 18), new Point(5, 18) });
                        g.DrawLine(p, 7, 17, 10, 13);
                        break;
                    case "trayExitItem":
                        g.DrawArc(p, 3, 3, 14, 14, -54, 288);
                        g.DrawLine(p, 10, 2, 10, 10);
                        break;
                }
            }
        }
    }
}
