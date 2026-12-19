using System;
using System.IO;
using System.Security;
using Microsoft.Win32;

namespace ClaudeGuardNative
{
    // Check only Windows device controls. Never request coordinates, enumerate
    // applications or read location history. These controls say nothing about
    // location inferred by an external service from a network address.
    public static class WindowsLocationGate
    {
        private const string Consent = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
        private const string Service = @"SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration";

        private static object Value(string path, string name, RegistryValueKind required)
        {
            try
            {
                using (var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = hive.OpenSubKey(path, false))
                {
                    if (key == null || key.GetValueKind(name) != required) return null;
                    return key.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
                }
            }
            catch (UnauthorizedAccessException) { return null; }
            catch (SecurityException) { return null; }
            catch (IOException) { return null; }
        }

        internal static string Evaluate(string consent, object service)
        {
            if (String.Equals(consent,"Allow",StringComparison.OrdinalIgnoreCase)) return "DeviceOn";
            if (Object.Equals(service,1)) return "ServiceOn";
            if (!String.Equals(consent,"Deny",StringComparison.OrdinalIgnoreCase)) return "Unknown";
            return Object.Equals(service,0) ? "BothOff" : "DeviceOff";
        }

        public static string Read()
        {
            return Evaluate(Value(Consent,"Value",RegistryValueKind.String) as string,
                Value(Service,"Status",RegistryValueKind.DWord));
        }

        internal static bool Permitted(string status)
        {
            return status == "BothOff" || status == "DeviceOff";
        }

        public static void RequireDisabled()
        {
            string status = Read();
            if (!Permitted(status))
                throw new InvalidOperationException(status == "Unknown"
                    ? UiStrings.T("Guard could not verify the Windows device location switch. Check Windows privacy settings.",
                        "\u65e0\u6cd5\u6838\u5b9e Windows \u8bbe\u5907\u5b9a\u4f4d\u5f00\u5173\u3002\u8bf7\u68c0\u67e5 Windows \u9690\u79c1\u8bbe\u7f6e\u3002")
                    : UiStrings.T("Windows device location is enabled. Turn it off in Windows privacy settings before starting.",
                        "Windows \u8bbe\u5907\u5b9a\u4f4d\u5df2\u5f00\u542f\u3002\u8bf7\u5148\u5728 Windows \u9690\u79c1\u8bbe\u7f6e\u4e2d\u5173\u95ed\u5b9a\u4f4d\u3002"));
        }
    }
}
