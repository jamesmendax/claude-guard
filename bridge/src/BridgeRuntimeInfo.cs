using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

internal static class BridgeRuntimeInfo
{
    private const string ConfigName = "CLAUDE_CONFIG_DIR";
    private const uint QueryAndSynchronize = 0x1000 | 0x100000;
    private const uint StillRunning = 0x102;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern SafeWaitHandle OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool GetProcessTimes(SafeWaitHandle handle, out long start,
        out long exit, out long kernel, out long user);

    private static string ReadStart(string text)
    {
        int pid;
        if (!Int32.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out pid) ||
            pid <= 0 || pid.ToString(CultureInfo.InvariantCulture) != text) return null;

        // Hold the original kernel object while checking the bridge's .NET representation.
        // A different PID generation, denied handle or exit during the read is not a match.
        using (var handle = OpenProcess(QueryAndSynchronize, false, pid))
        {
            long started, exited, kernel, user;
            if (handle.IsInvalid || WaitForSingleObject(handle, 0) != StillRunning ||
                !GetProcessTimes(handle, out started, out exited, out kernel, out user) ||
                started <= 0) return null;
            using (var peer = Process.GetProcessById(pid))
            {
                long reference = peer.StartTime.ToUniversalTime().ToFileTimeUtc();
                if (reference != started || WaitForSingleObject(handle, 0) != StillRunning) return null;
                return reference.ToString(CultureInfo.InvariantCulture);
            }
        }
    }

    private static string ReadConfig()
    {
        string value = Environment.GetEnvironmentVariable(ConfigName, EnvironmentVariableTarget.User);
        // Distinguish a missing value from an unreadable, malformed or changing value.
        using (var key = Registry.CurrentUser.OpenSubKey("Environment", false))
        {
            object missing = new object();
            object raw = key == null ? missing : key.GetValue(ConfigName, missing,
                RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (Object.ReferenceEquals(raw, missing)) return value == null ? String.Empty : null;
            if (!(raw is string) || value == null || raw as string != value) return null;
            foreach (char c in value) if (Char.IsControl(c)) return null;
            return value;
        }
    }

    private static int Main(string[] args)
    {
        try
        {
            string result;
            if (args.Length == 2 && args[0] == "--process-start") result = ReadStart(args[1]);
            else if (args.Length == 1 && args[0] == "--claude-config-dir") result = ReadConfig();
            else return 2;
            if (result == null) return 1;
            byte[] bytes = new UTF8Encoding(false, true).GetBytes(result);
            using (var output = Console.OpenStandardOutput()) output.Write(bytes, 0, bytes.Length);
            return 0;
        }
        catch (Exception)
        {
            // Never print the configured path, registry errors or process details on failure.
            return 1;
        }
    }
}
