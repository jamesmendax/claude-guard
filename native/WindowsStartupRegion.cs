using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace ClaudeGuardNative
{
    public sealed class WindowsStartupRegionResult
    {
        public string Status;
        public string WindowsDisplayLanguage;
        public string WindowsUiResourceLanguage;
        public string WindowsHomeLocation;
        public string EnglishMessage;
        public string ChineseMessage;
        public string Message { get { return UiStrings.T(EnglishMessage, ChineseMessage); } }
    }

    // User-level Windows display language and Home Location, not process culture, input, exit or time zone.
    public static class WindowsStartupRegion
    {
        // These values are for rejecting an incompatible Windows resource only.
        // They are never used to select a locale or to change a preference.
        private static readonly CultureInfo MainlandResource =
            CultureInfo.GetCultures(CultureTypes.SpecificCultures).Single(c =>
                c.TwoLetterISOLanguageName == "zh" && c.Name.Split('-').Length == 2 &&
                new RegionInfo(c.Name).EnglishName == "China");
        private static readonly RegionInfo RestrictedHome = new RegionInfo(MainlandResource.Name);
        private static readonly string MainlandRegion = RestrictedHome.TwoLetterISORegionName;

        private static bool IsRestrictedNumericRegion(int value)
        {
            // SYSGEOTYPE.GEO_ISO_UN_NUMBER. A missing mapping never authorizes a numeric input.
            const int GeoUnitedNationsNumber = 0x000C;
            var number = new StringBuilder(16);
            int expected;
            return GetGeoInfoW(RestrictedHome.GeoId, GeoUnitedNationsNumber, number, number.Capacity, 0) > 0 &&
                Int32.TryParse(number.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out expected) &&
                value == expected;
        }
        private const ushort CustomUiLanguage = 0x1400;
        private const uint MuiLanguageName = 8;
        private const int GeoClassNation = 16;
        private const int GeoIso2 = 4;
        private static readonly Regex LanguageTag = new Regex(@"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$", RegexOptions.CultureInvariant);
        private static readonly Regex IsoRegion = new Regex(@"^[A-Z]{2}$", RegexOptions.CultureInvariant);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern ushort GetUserDefaultUILanguage();

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetUserPreferredUILanguages(uint flags, out uint count, [Out] char[] buffer, ref uint size);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int GetUserDefaultGeoName(StringBuilder buffer, int length);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern int GetUserGeoID(int geoClass);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int GetGeoInfoW(int id, int type, StringBuilder buffer, int length, ushort language);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private delegate bool MuiLanguageVisitor([MarshalAs(UnmanagedType.LPWStr)] string language, IntPtr argument);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumUILanguagesW(MuiLanguageVisitor visitor, uint flags, IntPtr argument);

        public static WindowsStartupRegionResult Check()
        {
            string resource = ReadUiResourceLanguage();
            string uiOverride;
            bool overrideRead = ReadUiOverride(out uiOverride);
            return EvaluateConfiguration(resource, overrideRead, uiOverride, HasPendingUiChange(),
                GetProfileLanguages(), GetInstalledMuiLanguages(), GetMuiCompatibility, ReadHomeLocation());
        }

        private static bool ReadUiOverride(out string configured)
        {
            configured = "";
            try
            {
                using (Runspace runspace = RunspaceFactory.CreateRunspace(GuardEngine.CreateSessionState("International")))
                using (PowerShell shell = PowerShell.Create())
                {
                    runspace.Open();
                    shell.Runspace = runspace;
                    shell.AddScript("$o=Get-WinUILanguageOverride -ErrorAction Stop; if ($null -ne $o) { [string]$o.Name }");
                    var found = GuardEngine.Invoke(shell);
                    if (found.Count == 0)
                        return true;
                    if (found.Count != 1)
                        return false;
                    string name = found[0] == null ? null : found[0].BaseObject as string;
                    if (!IsKnownLanguageTag(name))
                        return false;
                    configured = name;
                    return true;
                }
            }
            catch (Exception) { return false; }
        }

        private static bool HasPendingUiChange()
        {
            try
            {
                using (var main = Registry.CurrentUser.OpenSubKey(@"Control Panel\Desktop", false))
                {
                    if (main == null)
                        return true;
                    // This is only a conservative veto; this registry marker is not used to determine a language.
                    object pending = main.GetValue("PreferredUILanguagesPending");
                    var list = pending as string[];
                    return list != null ? list.Any(x => !String.IsNullOrWhiteSpace(x)) :
                        pending != null && !String.IsNullOrWhiteSpace(pending.ToString());
                }
            }
            catch (Exception) { return true; }
        }

        private static string[] GetProfileLanguages()
        {
            try
            {
                Type cls = Type.GetType("Windows.System.UserProfile.GlobalizationPreferences, Windows, ContentType=WindowsRuntime", false);
                var property = cls == null ? null : cls.GetProperty("Languages");
                return property == null ? null : Strings(property.GetValue(null, null));
            }
            catch (Exception) { return null; }
        }

        private static string[] GetMuiCompatibility(string configured)
        {
            try
            {
                Type cls = Type.GetType("Windows.Globalization.Language, Windows, ContentType=WindowsRuntime", false);
                var method = cls == null ? null : cls.GetMethod("GetMuiCompatibleLanguageListFromLanguageTags");
                return method == null ? null : Strings(method.Invoke(null, new object[] { new[] { configured } }));
            }
            catch (Exception) { return null; }
        }

        private static string[] Strings(object value)
        {
            var items = value as IEnumerable;
            if (items == null)
                return null;
            var values = new List<string>();
            foreach (object item in items)
            {
                var name = item as string;
                if (!IsKnownLanguageTag(name) || values.Count >= 128)
                    return null;
                values.Add(name);
            }
            return values.ToArray();
        }

        private static string[] GetInstalledMuiLanguages()
        {
            try
            {
                var values = new List<string>();
                bool success = EnumUILanguagesW(delegate(string tag, IntPtr arg) {
                    if (!IsKnownLanguageTag(tag) || values.Count >= 128)
                        return false;
                    values.Add(tag);
                    return true;
                }, MuiLanguageName, IntPtr.Zero);
                return success ? values.ToArray() : null;
            }
            catch (EntryPointNotFoundException) { return null; }
            catch (DllNotFoundException) { return null; }
        }

        private static bool SameTag(string a, string b)
        {
            return String.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsKnownLanguageTag(string tag)
        {
            return !String.IsNullOrWhiteSpace(tag) && LanguageTag.IsMatch(tag) &&
                !SameTag(tag, "und") && !SameTag(tag, "iv");
        }

        // Microsoft describes user display language as an explicit override or as derived dynamically
        // from ordered user languages. WinRT supplies that profile and its resource-compatibility map.
        // Only accept a configured choice if its first installed resource matches the active MUI resource.
        public static string ResolveConfiguredDisplay(string resource, bool overrideRead, string uiOverride,
            bool pending, string[] preferences, string[] installed, Func<string, string[]> compatible)
        {
            if (!overrideRead || pending || compatible == null || !IsKnownLanguageTag(resource) ||
                installed == null || installed.Length < 1 || !installed.All(IsKnownLanguageTag) ||
                !installed.Any(x => SameTag(x, resource)))
                return "";
            bool explicitChoice = !String.IsNullOrEmpty(uiOverride);
            string[] choices = explicitChoice ? new[] { uiOverride } : preferences;
            if (choices == null || choices.Length < 1 || choices.Length > 128)
                return "";

            foreach (string language in choices)
            {
                if (!IsKnownLanguageTag(language))
                    return "";
                string[] map = compatible(language);
                if (map == null || map.Length < 1 || !map.All(IsKnownLanguageTag))
                    return "";
                string available = map.FirstOrDefault(x => installed.Any(y => SameTag(x, y)));
                if (available != null)
                    return SameTag(available, resource) ? language : "";
                if (explicitChoice)
                    return "";
            }
            return "";
        }

        private static string ReadUiResourceLanguage()
        {
            try
            {
                ushort id = GetUserDefaultUILanguage();
                if (id == 0 || id == 0x007f)
                    return "";
                if (id == MainlandResource.LCID)
                    return MainlandResource.Name;
                if (id == CustomUiLanguage)
                {
                    // Only Windows' special LIP value requires the name API. The remainder is the fallback list.
                    uint count, size = 0;
                    if (!GetUserPreferredUILanguages(MuiLanguageName, out count, null, ref size) ||
                        count < 1 || size < 3 || size > 4096)
                        return "";
                    var values = new char[size];
                    if (!GetUserPreferredUILanguages(MuiLanguageName, out count, values, ref size) || count < 1)
                        return "";
                    int end = Array.IndexOf(values, '\0');
                    return end > 0 ? new string(values, 0, end) : "";
                }
                // An unrecognized LANGID is unknown; never infer either "zh" or any region.
                try { return CultureInfo.GetCultureInfo(id).Name; }
                catch (CultureNotFoundException) { return ""; }
            }
            catch (DllNotFoundException) { return ""; }
            catch (EntryPointNotFoundException) { return ""; }
        }

        private static string ReadHomeLocation()
        {
            var buffer = new StringBuilder(32);
            try
            {
                return GetUserDefaultGeoName(buffer, buffer.Capacity) > 0 ? buffer.ToString() : "";
            }
            catch (DllNotFoundException) { return ""; }
            catch (EntryPointNotFoundException)
            {
                try
                {
                    // Documented Win32 fallback for Windows releases before GetUserDefaultGeoName.
                    int id = GetUserGeoID(GeoClassNation);
                    return id > 0 && GetGeoInfoW(id, GeoIso2, buffer, buffer.Capacity, 0) > 0 ? buffer.ToString() : "";
                }
                catch (DllNotFoundException) { return ""; }
                catch (EntryPointNotFoundException) { return ""; }
            }
        }

        internal static bool IsMainlandSimplifiedChinese(string tag)
        {
            if (String.IsNullOrWhiteSpace(tag)) return false;
            if (SameTag(tag, MainlandResource.Name))
                return true;
            string[] parts = tag.Split('-');
            return parts.Length == 3 && SameTag(parts[0], MainlandResource.TwoLetterISOLanguageName) &&
                SameTag(parts[1], "Hans") && SameTag(parts[2], MainlandRegion);
        }





        private static bool IsSingaporeSimplifiedChinese(string tag)
        {
            return SameTag(tag, "zh-SG") || SameTag(tag, "zh-Hans-SG");
        }

        private static bool IsMainlandChinesePreference(string tag)
        {
            string[] parts = tag.Split('-');
            return parts.Length > 1 && SameTag(parts[0], "zh") && parts.Skip(1).Any(part => SameTag(part, MainlandRegion));
        }

        public static WindowsStartupRegionResult EvaluateConfiguration(string resource, bool overrideRead, string uiOverride,
            bool pending, string[] preferences, string[] installed, Func<string, string[]> compatible, string homeLocation)
        {
            string configured = ResolveConfiguredDisplay(resource, overrideRead, uiOverride, pending,
                preferences, installed, compatible);
            WindowsStartupRegionResult result = Evaluate(configured, homeLocation);

            // Windows may use the mainland Chinese UI resource alongside a user's Singapore
            // language preference. Preserve the actual override in the result; only this
            // checked combination receives the compatibility exception.
            if (IsMainlandSimplifiedChinese(configured) && SameTag(configured, uiOverride) && SameTag(resource, MainlandResource.Name) &&
                preferences != null && preferences.Length > 0 && preferences.Length <= 128 &&
                preferences.All(IsKnownLanguageTag) && !preferences.Any(IsMainlandChinesePreference) &&
                Evaluate("en-US", homeLocation).Status == "Allowed")
            {
                string singapore = preferences.FirstOrDefault(IsSingaporeSimplifiedChinese);
                if (singapore != null && SameTag(singapore, ResolveConfiguredDisplay(resource, overrideRead, singapore,
                    pending, preferences, installed, compatible)))
                {
                    result.Status = "Allowed";
                    result.EnglishMessage = "Windows display language override is " + configured + ". " +
                        "The language list contains Simplified Chinese (Singapore), which is compatible with the active UI resource. " +
                        "Applications may still read the " + configured + " override. Windows region is " + result.WindowsHomeLocation + ".";
                    result.ChineseMessage = "Windows 显示语言覆盖为 " + configured + "。语言列表包含与当前界面资源兼容的新加坡简体中文。" +
                        "应用仍可能读取到 " + configured + "。Windows 默认地区为 " + result.WindowsHomeLocation + "。";
                }
            }

            result.WindowsUiResourceLanguage = resource ?? "";
            result.EnglishMessage += " Active Windows UI resource (may be a fallback): " +
                (String.IsNullOrEmpty(resource) ? "unavailable" : resource) + ".";
            result.ChineseMessage += "Windows 界面资源语言（可能是回退）：" +
                (String.IsNullOrEmpty(resource) ? "无法核验" : resource) + "。";
            return result;
        }

        public static WindowsStartupRegionResult Evaluate(string displayLanguage, string homeLocation)
        {
            string lang = (displayLanguage ?? "").Trim();
            string region = (homeLocation ?? "").Trim().ToUpperInvariant();
            if (!LanguageTag.IsMatch(lang) || lang.Equals("und", StringComparison.OrdinalIgnoreCase) ||
                lang.Equals("iv", StringComparison.OrdinalIgnoreCase))
                lang = "";
            int numericRegion;
            if (region.Length == 3 && Int32.TryParse(region, NumberStyles.None, CultureInfo.InvariantCulture, out numericRegion) &&
                IsRestrictedNumericRegion(numericRegion))
                region = MainlandRegion;
            if (!IsoRegion.IsMatch(region) || region == "XX" || region == "ZZ")
                region = "";

            bool mainlandLanguage = lang.Length != 0 && IsMainlandSimplifiedChinese(lang);
            bool mainlandRegion = region == MainlandRegion;
            string status = mainlandLanguage || mainlandRegion ? "Blocked" :
                (lang.Length == 0 || region.Length == 0 ? "Unverified" : "Allowed");
            string enLanguage = lang.Length == 0 ? "Windows display language could not be verified." :
                (mainlandLanguage ? "Windows display language is Simplified Chinese (mainland China, " + lang + ")." :
                    "Windows display language is not Simplified Chinese (mainland China): " + lang + ".");
            string zhLanguage = lang.Length == 0 ? "无法确认 Windows 设置的显示语言。" :
                (mainlandLanguage ? "Windows 设置的显示语言为简体中文（中国大陆，" + lang + "），触发拦截。" :
                    "Windows 设置的显示语言不是中国大陆简体中文（" + lang + "），未触发拦截。");
            string enRegion = region.Length == 0 ? "Windows default country or region could not be verified." :
                (mainlandRegion ? "Windows default country or region is mainland China." :
                    "Windows default country or region is not mainland China (" + region + ").");
            string zhRegion = region.Length == 0 ? "无法核验 Windows 默认国家或地区。" :
                (mainlandRegion ? "Windows 默认国家或地区为中国大陆，触发拦截。" :
                    "Windows 默认国家或地区不是中国大陆（" + region + "），未触发拦截。");
            return new WindowsStartupRegionResult
            {
                Status = status,
                WindowsDisplayLanguage = lang,
                WindowsUiResourceLanguage = "",
                WindowsHomeLocation = region,
                EnglishMessage = enLanguage + " " + enRegion,
                ChineseMessage = zhLanguage + zhRegion
            };
        }
    }
}
