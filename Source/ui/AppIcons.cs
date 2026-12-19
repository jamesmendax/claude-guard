using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;

namespace ClaudeGuardNative
{
    internal enum GuardIconState
    {
        Ready,
        Warning,
        Blocked
    }

    internal static class AppIcons
    {
        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr handle);

        /// <summary>
        /// Crisp uniform 15x15 vector navigation icons matching the approved Swiss Grid sidebar.
        /// </summary>
        internal static UIElement CreateNavIcon(string kind)
        {
            var canvas = new Canvas { Width = 16, Height = 16 };
            var stroke = new SolidColorBrush(System.Windows.Media.Color.FromRgb(75, 81, 98));
            if (kind == "overview")
            {
                AddRect(canvas, 2, 2, 5, 5, 1.2, stroke);
                AddRect(canvas, 9, 2, 5, 5, 1.2, stroke);
                AddRect(canvas, 2, 9, 5, 5, 1.2, stroke);
                AddRect(canvas, 9, 9, 5, 5, 1.2, stroke);
            }
            else if (kind == "exit")
            {
                var globe = new Ellipse { Width = 12, Height = 12, Stroke = stroke, StrokeThickness = 1.5 };
                Canvas.SetLeft(globe, 2);
                Canvas.SetTop(globe, 2);
                canvas.Children.Add(globe);
                canvas.Children.Add(new Path
                {
                    Data = Geometry.Parse("M 2.2,8 H 13.8 M 8,2 A 8.5,8.5 0 0 1 8,14 M 8,2 A 8.5,8.5 0 0 0 8,14"),
                    Stroke = stroke,
                    StrokeThickness = 1.4
                });
            }
            else if (kind == "hygiene")
            {
                canvas.Children.Add(new Path
                {
                    Data = Geometry.Parse("M 2.5,4.8 H 13.5 M 5.5,4.8 V 3.2 A 1,1 0 0 1 6.5,2.2 H 9.5 A 1,1 0 0 1 10.5,3.2 V 4.8 M 4,4.8 L 4.7,12.8 A 1.2,1.2 0 0 0 5.9,13.9 H 10.1 A 1.2,1.2 0 0 0 11.3,12.8 L 12,4.8"),
                    Stroke = stroke,
                    StrokeThickness = 1.5,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    StrokeLineJoin = PenLineJoin.Round
                });
            }
            else
            {
                // Precision 3-slider hardware icon for System & Maintenance
                AddSliderRow(canvas, 4.5, 5.5, stroke);
                AddSliderRow(canvas, 8.5, 10.5, stroke);
                AddSliderRow(canvas, 12.5, 6.5, stroke);
            }

            return new Viewbox
            {
                Width = 15,
                Height = 15,
                Stretch = Stretch.Uniform,
                Child = canvas
            };
        }

        private static void AddRect(Canvas canvas, double x, double y, double w, double h, double r, System.Windows.Media.Brush stroke)
        {
            var rect = new System.Windows.Shapes.Rectangle
            {
                Width = w,
                Height = h,
                RadiusX = r,
                RadiusY = r,
                Stroke = stroke,
                StrokeThickness = 1.5
            };
            Canvas.SetLeft(rect, x);
            Canvas.SetTop(rect, y);
            canvas.Children.Add(rect);
        }

        private static void AddSliderRow(Canvas canvas, double y, double knobX, System.Windows.Media.Brush stroke)
        {
            canvas.Children.Add(new Line
            {
                X1 = 2.5,
                Y1 = y,
                X2 = 13.5,
                Y2 = y,
                Stroke = stroke,
                StrokeThickness = 1.5,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round
            });
            var knob = new Ellipse
            {
                Width = 3.6,
                Height = 3.6,
                Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(239, 239, 242)),
                Stroke = stroke,
                StrokeThickness = 1.5
            };
            Canvas.SetLeft(knob, knobX - 1.8);
            Canvas.SetTop(knob, y - 1.8);
            canvas.Children.Add(knob);
        }

        internal static Bitmap RenderApertureGateBitmap(int size, GuardIconState state)
        {
            int scale = size <= 64 ? 4 : 2;
            int hi = size * scale;
            using (var src = new Bitmap(hi, hi, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            {
                using (Graphics g = Graphics.FromImage(src))
                {
                    g.SmoothingMode = SmoothingMode.HighQuality;
                    g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                    g.CompositingQuality = CompositingQuality.HighQuality;
                    g.Clear(System.Drawing.Color.Transparent);

                    // Keep the aperture recognizable even at notification area size.
                    // An alert changes the entire tile and adds a high-contrast glyph.
                    bool normal = state == GuardIconState.Ready;
                    bool amber = state == GuardIconState.Warning;
                    var background = normal ? System.Drawing.Color.FromArgb(21, 23, 28)
                        : amber ? System.Drawing.Color.FromArgb(255, 178, 24)
                        : System.Drawing.Color.FromArgb(213, 28, 47);
                    var ink = amber ? System.Drawing.Color.FromArgb(36, 25, 8) : System.Drawing.Color.White;
                    float k = hi / 256f;
                    using (GraphicsPath bgPath = CreateRoundRect(8f * k, 8f * k, 240f * k, 240f * k, 54f * k))
                    using (var bgBrush = new SolidBrush(background))
                        g.FillPath(bgBrush, bgPath);

                    if (normal)
                    {
                        using (GraphicsPath rimPath = CreateRoundRect(11f * k, 11f * k, 234f * k, 234f * k, 51f * k))
                        using (var rimPen = new System.Drawing.Pen(System.Drawing.Color.FromArgb(47, 52, 64), 4f * k))
                            g.DrawPath(rimPen, rimPath);
                    }

                    float cx = (normal ? 133f : 109f) * k;
                    float cy = 128f * k;
                    float rad = 60f * k;
                    using (var arcPen = new System.Drawing.Pen(ink, (normal ? 26f : 32f) * k))
                    {
                        arcPen.StartCap = LineCap.Round;
                        arcPen.EndCap = LineCap.Round;
                        g.DrawArc(arcPen, cx - rad, cy - rad, rad * 2f, rad * 2f, 50f, 260f);
                    }
                    if (normal)
                    {
                        using (var dot = new SolidBrush(System.Drawing.Color.FromArgb(34, 197, 94)))
                            g.FillEllipse(dot, 153f * k, 105f * k, 46f * k, 46f * k);
                    }
                    else
                    {
                        using (var glyph = new SolidBrush(ink))
                        using (var stem = CreateRoundRect(177f * k, 52f * k, 36f * k, 99f * k, 11f * k))
                        {
                            g.FillPath(glyph, stem);
                            g.FillEllipse(glyph, 175f * k, 167f * k, 40f * k, 40f * k);
                        }
                    }
                }

                var dst = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
                using (Graphics dg = Graphics.FromImage(dst))
                {
                    dg.InterpolationMode = InterpolationMode.HighQualityBicubic;
                    dg.SmoothingMode = SmoothingMode.HighQuality;
                    dg.PixelOffsetMode = PixelOffsetMode.HighQuality;
                    dg.DrawImage(src, 0, 0, size, size);
                }
                return dst;
            }
        }

        internal static Icon CreateTrayIcon(GuardIconState state, int size = 32)
        {
            using (Bitmap bmp = RenderApertureGateBitmap(size, state))
            {
                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (Icon temp = Icon.FromHandle(hIcon))
                        return (Icon)temp.Clone();
                }
                finally
                {
                    DestroyIcon(hIcon);
                }
            }
        }

        internal static ImageSource CreateTaskbarOverlay(GuardIconState state)
        {
            if (state == GuardIconState.Ready) return null;
            // Explorer scales the badge independently of the window or pinned icon.
            bool warning = state == GuardIconState.Warning;
            var background = new SolidColorBrush(warning
                ? System.Windows.Media.Color.FromRgb(255, 178, 24)
                : System.Windows.Media.Color.FromRgb(213, 28, 47));
            var ink = warning ? System.Windows.Media.Brushes.Black : System.Windows.Media.Brushes.White;
            var drawing = new DrawingGroup();
            using (DrawingContext context = drawing.Open())
            {
                context.DrawEllipse(background, new System.Windows.Media.Pen(ink, 1),
                    new System.Windows.Point(8, 8), 7.5, 7.5);
                context.DrawRoundedRectangle(ink, null, new Rect(6.5, 2.5, 3, 7), 1, 1);
                context.DrawEllipse(ink, null, new System.Windows.Point(8, 12), 1.5, 1.5);
            }
            var badge = new DrawingImage(drawing);
            badge.Freeze();
            return badge;
        }

        internal static ImageSource CreateWindowIconSource(GuardIconState state)
        {
            using (Icon icon = CreateTrayIcon(state, 64))
            {
                BitmapSource source = Imaging.CreateBitmapSourceFromHIcon(
                    icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                source.Freeze();
                return source;
            }
        }

        private static GraphicsPath CreateRoundRect(float x, float y, float w, float h, float r)
        {
            float d = r * 2f;
            var path = new GraphicsPath();
            path.AddArc(x, y, d, d, 180f, 90f);
            path.AddArc(x + w - d, y, d, d, 270f, 90f);
            path.AddArc(x + w - d, y + h - d, d, d, 0f, 90f);
            path.AddArc(x, y + h - d, d, d, 90f, 90f);
            path.CloseFigure();
            return path;
        }
    }
}
