using System;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace ClaudeGuardNative
{
    // These indices also select the matching 03A images in the compiled package.
    internal enum GuardIconState { Ready, Protected, Warning, Blocked }

    internal static class AppIcons
    {
        private static readonly BitmapSource[] artwork = new BitmapSource[4];

        private static Stream ImageFile(GuardIconState state, string extension)
        {
            if ((uint)state >= (uint)artwork.Length) throw new ArgumentOutOfRangeException("state");
            Stream input = Assembly.GetExecutingAssembly().GetManifestResourceStream("Orbit" + (int)state + extension);
            if (input == null) throw new InvalidDataException("Missing shield artwork.");
            return input;
        }

        internal static Icon CreateTrayIcon(GuardIconState state, int size = 32)
        {
            using (Stream input = ImageFile(state, ".ico"))
            using (Icon loaded = new Icon(input, new Size(size, size)))
                return (Icon)loaded.Clone();
        }

        internal static ImageSource CreateWindowIconSource(GuardIconState state)
        {
            lock (artwork)
            {
                int index = (int)state;
                if (artwork[index] != null) return artwork[index];
                using (Stream input = ImageFile(state, ".png"))
                {
                    BitmapFrame frame = BitmapFrame.Create(input, BitmapCreateOptions.PreservePixelFormat,
                        BitmapCacheOption.OnLoad);
                    frame.Freeze();
                    artwork[index] = frame;
                    return frame;
                }
            }
        }
    }
}
