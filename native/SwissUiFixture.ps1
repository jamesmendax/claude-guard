# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
# Test-only data providers. Do not show the Window or invoke launch/maintenance commands.
function New-SwissFixture {
    param([Reflection.Assembly]$Assembly, [string]$ConsoleExe)
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing
    $flags = [Reflection.BindingFlags]'Instance,NonPublic,Public'
    $static = [Reflection.BindingFlags]'Static,NonPublic'
    if (-not ('SwissFixtureData' -as [type])) {
        $compiler = New-Object Microsoft.CSharp.CSharpCodeProvider
        $options = New-Object System.CodeDom.Compiler.CompilerParameters
        $options.GenerateInMemory = $true
        $null = $options.ReferencedAssemblies.Add($Assembly.Location)
        $source = @'
using System;
using ClaudeGuardNative;
public sealed class SwissFixtureData {
    public string ConsolePath;
    public int Reads, Scans, Saves, Probes;
    public bool ScanFails;
    public readonly ExitPolicyReadResult Policy = new ExitPolicyReadResult {
        Found = true, Policy = ExitPolicy.CreateDefault()
    };
    public readonly ExitProbeResult Probe = new ExitProbeResult {
        Ok = true, PolicyAllowed = true, Ip = "203.0.113.42", MaskedIp = "203.0.*.*",
        Country = "JP", Colo = "NRT", LatencyMs = 62, Message = "Verified 203.0.113.42"
    };
    public readonly DesktopHygieneReport Report = new DesktopHygieneReport {
        Locations = new[] {
            new DesktopDataLocation { Kind = "Classic", Exists = true, HasMcpConfig = true,
                CleanableItems = new[] { "Cache", "logs", "Network" } }
        },
        TotalCleanableBytes = 182452224, HasAutoStartEnabled = true,
        Backups = new[] { @"D:\Fixtures\desktop-20261214-094000", @"D:\Fixtures\desktop-20261211-120000" }
    };
    public SwissFixtureData() {
        Policy.Policy.Enabled = true;
        Policy.Policy.AllowedCountries = new[] { "JP", "SG" };
        Policy.Policy.AllowedIpv4s = new[] { "203.0.113.42", "198.51.100.27" };
    }
    public Func<string> Locate { get { return () => String.IsNullOrEmpty(ConsolePath) ? null : ConsolePath; } }
    public Func<ExitPolicyReadResult> Read { get { return () => { Reads++; return Policy; }; } }
    public Action<ExitPolicy> Save { get { return p => { Saves++; Policy.Policy = p; }; } }
    public Func<ExitPolicy,ExitProbeResult> Check { get { return p => { Probes++; return Probe; }; } }
    public Func<DesktopHygieneReport> Scan { get { return () => {
        Scans++;
        if (ScanFails) throw new InvalidOperationException("Synthetic scan failure.");
        return Report;
    }; } }
}
'@
        try {
            $compiled = $compiler.CompileAssemblyFromSource($options, [string[]]@($source))
            if ($compiled.Errors.HasErrors) { throw ($compiled.Errors | Out-String) }
            $null = $compiled.CompiledAssembly
        } finally { $compiler.Dispose() }
    }
    $data = [SwissFixtureData]::new()
    $data.ConsolePath = (Resolve-Path -LiteralPath $ConsoleExe).Path
    $preferences = $Assembly.GetType('ClaudeGuardNative.UiStrings').GetField('cachedPrefs', $static).GetValue($null)
    $preferences.AutoMinimizeToTray = $true
    $preferences.Language = 'en'
    $selectLanguage = [Action[string]]{ param($language) $preferences.Language = $language }.GetNewClosure()
    $policy = $Assembly.GetType('ClaudeGuardNative.ExitPolicyPage').GetConstructors($flags) |
        Where-Object { $_.GetParameters().Length -eq 3 }
    $hygiene = $Assembly.GetType('ClaudeGuardNative.DesktopHygienePage').GetConstructors($flags) |
        Where-Object { $_.GetParameters().Length -eq 1 }
    $shell = $Assembly.GetType('ClaudeGuardNative.GuardMainWindow').GetConstructors($flags) |
        Where-Object { $_.GetParameters().Length -eq 5 }
    $exitPage = $policy.Invoke([object[]]@($data.Read, $data.Check, $data.Save))
    $hygienePage = $hygiene.Invoke([object[]]@($data.Scan))
    $window = $shell.Invoke([object[]]@($false, $exitPage, $hygienePage, $selectLanguage, $data.Locate))
    if ($window.IsLoaded -or $window.IsVisible -or $window.GetType().GetField('tray', $flags).GetValue($window).Visible) {
        throw 'The offline fixture must remain detached from the Windows desktop.'
    }
    [pscustomobject]@{ Window = $window; Data = $data; Preferences = $preferences }
}
