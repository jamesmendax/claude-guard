using System;
using System.IO;

namespace ClaudeGuardNative
{
    internal static class BridgePaths
    {
        internal static string Profile {
            get {
                string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (String.IsNullOrEmpty(root)) throw new DirectoryNotFoundException();
                return Path.Combine(root, "ClaudeGuardNative", "Bridge", GuardEngine.VersionText);
            }
        }
    }
}
