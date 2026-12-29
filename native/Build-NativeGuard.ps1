#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '.build'))

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'BuildTools.ps1')
$version = '2.1.33'
$buildFolder = [IO.Path]::GetFullPath($OutputDirectory)
$corePath = Join-Path $buildFolder 'NetworkCore.ps1'
$coreFiles = @(
    'NetworkAdapters.ps1'
    'ApplicationInventory.ps1'
    'FirewallPolicy.ps1'
    'WindowsApplication.ps1'
)
$core = foreach ($file in $coreFiles) {
    [IO.File]::ReadAllText((Join-Path $PSScriptRoot $file))
}
$null = [IO.Directory]::CreateDirectory($buildFolder)
$separator = [Environment]::NewLine + [Environment]::NewLine
[IO.File]::WriteAllText($corePath, ($core -join $separator), [Text.UTF8Encoding]::new($false))

# A GUI and console built together can share a consent session. A different
# build must establish its own reader and verify its own policy implementation.
$consentBuildPath = Join-Path $buildFolder 'GuardConsentBuild.bin'
$consentBuild = [byte[]]::new(32)
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $random.GetBytes($consentBuild) } finally { $random.Dispose() }
[IO.File]::WriteAllBytes($consentBuildPath, $consentBuild)

$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$wpf = Join-Path $framework 'WPF'
$automation = Join-Path $env:windir 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35\System.Management.Automation.dll'
$cim = Join-Path $env:windir 'Microsoft.NET\assembly\GAC_MSIL\Microsoft.Management.Infrastructure\v4.0_1.0.0.0__31bf3856ad364e35\Microsoft.Management.Infrastructure.dll'
$null = & (Join-Path $PSScriptRoot 'Build-Bridge.ps1') -OutputDirectory $buildFolder
$bridgeFile = Join-Path $buildFolder 'GuardBridge.zip'
$compilerArguments = @(
    '/reference:System.IO.Compression.dll',
    "/resource:$bridgeFile,GuardBridge.zip",
    (Join-Path $PSScriptRoot 'BridgeBundle.cs'),
    (Join-Path $PSScriptRoot 'BridgePaths.cs'),
    (Join-Path $PSScriptRoot 'BridgeInstall.cs'),
    (Join-Path $PSScriptRoot 'BridgeWorkers.cs'),
    (Join-Path $PSScriptRoot 'BridgeController.cs'),
    (Join-Path $PSScriptRoot 'BridgeLifecycle.cs'),
    (Join-Path $PSScriptRoot 'BridgeRegistration.cs'),
    (Join-Path $PSScriptRoot 'ui\BridgeCommands.cs'),
    (Join-Path $PSScriptRoot 'ui\OrbitBridge.cs'),
    (Join-Path $PSScriptRoot 'ui\BridgeSettings.cs'),
    '/nologo', '/platform:x64', '/optimize+', '/warnaserror+', '/codepage:65001',
    "/reference:$automation",
    "/reference:$cim",
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Runtime.Serialization.dll',
    '/reference:System.Drawing.dll',
    '/reference:System.Web.Extensions.dll',
    '/reference:System.Xaml.dll',
    "/reference:$(Join-Path $wpf 'WindowsBase.dll')",
    "/reference:$(Join-Path $wpf 'PresentationCore.dll')",
    "/reference:$(Join-Path $wpf 'PresentationFramework.dll')",
    "/win32manifest:$(Join-Path $PSScriptRoot 'GuardNative.manifest')",
    "/win32icon:$(Join-Path $PSScriptRoot 'assets\Orbit2.ico')",
    "/resource:$($corePath),NetworkCore.ps1",
    "/resource:$consentBuildPath,GuardConsentBuild",
    "/resource:$(Join-Path $PSScriptRoot 'DesktopStore.ps1'),DesktopStore.ps1",
    "/resource:$(Join-Path $PSScriptRoot 'NativeGuard.ps1'),NativeGuard.ps1",
    "/resource:$(Join-Path $PSScriptRoot 'NativeSession.ps1'),NativeSession.ps1",
    "/resource:$(Join-Path $PSScriptRoot 'NativeDns.ps1'),NativeDns.ps1",
    "/resource:$(Join-Path $PSScriptRoot 'ui\Theme.xaml'),Theme.xaml",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit0.png'),Orbit0.png",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit0.ico'),Orbit0.ico",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit1.png'),Orbit1.png",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit1.ico'),Orbit1.ico",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit2.png'),Orbit2.png",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit2.ico'),Orbit2.ico",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit3.png'),Orbit3.png",
    "/resource:$(Join-Path $PSScriptRoot 'assets\Orbit3.ico'),Orbit3.ico",
    (Join-Path $PSScriptRoot 'Program.cs'),
    (Join-Path $PSScriptRoot 'AssistantAdmission.cs'),
    (Join-Path $PSScriptRoot 'AssociationBudget.cs'),
    (Join-Path $PSScriptRoot 'EffectiveRuleValidator.cs'),
    (Join-Path $PSScriptRoot 'FilterPipeline.cs'),
    (Join-Path $PSScriptRoot 'FirewallAssociations.cs'),
    (Join-Path $PSScriptRoot 'FirewallScopePlan.cs'),
    (Join-Path $PSScriptRoot 'LiveAdapterBinding.cs'),
    (Join-Path $PSScriptRoot 'MonitorPolicyReader.cs'),
    (Join-Path $PSScriptRoot 'ProcessCensus.cs'),
    (Join-Path $PSScriptRoot 'PublicRouteSelector.cs'),
    (Join-Path $PSScriptRoot 'ResourceSnapshot.cs'),
    (Join-Path $PSScriptRoot 'ui\OverviewChurn.cs'),
    (Join-Path $PSScriptRoot 'DesktopMaintenance.cs'),
    (Join-Path $PSScriptRoot 'ServiceInventory.cs'),
    (Join-Path $PSScriptRoot 'InventoryRound.cs'),
    (Join-Path $PSScriptRoot 'ExitRecovery.cs'),
    (Join-Path $PSScriptRoot 'IndependentExit.cs'),
    (Join-Path $PSScriptRoot 'ui\DesktopUpdateActions.cs'),
    (Join-Path $PSScriptRoot 'GuardMutex.cs'),
    (Join-Path $PSScriptRoot 'WorkerVersionLock.cs'),
    (Join-Path $PSScriptRoot 'DesktopUpdatePolicy.cs'),
    (Join-Path $PSScriptRoot 'GuardUpdates.cs'),
    (Join-Path $PSScriptRoot 'GuardAlert.cs'),
    (Join-Path $PSScriptRoot 'FirewallVerification.cs'),
    (Join-Path $PSScriptRoot 'PreparedFirewallReader.cs'),
    (Join-Path $PSScriptRoot 'GuardStateFile.cs'),
    (Join-Path $PSScriptRoot 'ConsentProofFiles.cs'),
    (Join-Path $PSScriptRoot 'CliProcessJob.cs'),
    (Join-Path $PSScriptRoot 'CliWorkspace.cs'),
    (Join-Path $PSScriptRoot 'NetworkPrivacyCheck.cs'),
    (Join-Path $PSScriptRoot 'SessionTrail.cs'),
    (Join-Path $PSScriptRoot 'SessionProtection.cs'),
    (Join-Path $PSScriptRoot 'SessionFirewall.cs'),
    (Join-Path $PSScriptRoot 'ParallelRun.cs'),
    (Join-Path $PSScriptRoot 'GuardedDesktopWindow.cs'),
    (Join-Path $PSScriptRoot 'StudioCliRun.cs'),
    (Join-Path $PSScriptRoot 'UiStrings.cs'),
    (Join-Path $PSScriptRoot 'ExitProbe.cs'),
    (Join-Path $PSScriptRoot 'NetworkMonitor.cs'),
    (Join-Path $PSScriptRoot 'WindowsIpv4Metric.cs'),
    (Join-Path $PSScriptRoot 'DesktopHygiene.cs'),
    (Join-Path $PSScriptRoot 'ui\AppIcons.cs'),
    (Join-Path $PSScriptRoot 'ui\OverviewPage.cs'),
    (Join-Path $PSScriptRoot 'ui\ExitPolicyPage.cs'),
    (Join-Path $PSScriptRoot 'ui\DesktopHygienePage.cs'),
    (Join-Path $PSScriptRoot 'ui\SystemMaintenancePage.cs'),
    (Join-Path $PSScriptRoot 'ui\GuardMainWindow.cs'),
    (Join-Path $PSScriptRoot 'ui\OrbitDialog.cs'),
    (Join-Path $PSScriptRoot 'ui\OrbitIncidentDrawer.cs'),
    (Join-Path $PSScriptRoot 'ui\OrbitTaskbar.cs'),
    (Join-Path $PSScriptRoot 'ui\OrbitTrayMenu.cs'),
    (Join-Path $PSScriptRoot 'ui\OrbitShell.cs'),
    (Join-Path $PSScriptRoot 'RegionalSettingsWindow.cs'),
    (Join-Path $PSScriptRoot 'WindowsStartupRegion.cs'),
    (Join-Path $PSScriptRoot 'WindowsLocationGate.cs'),
    (Join-Path $PSScriptRoot 'DnsSettingsWindow.cs'),
    (Join-Path $PSScriptRoot 'GuardDiagnostics.cs'),
    (Join-Path $PSScriptRoot 'IncidentHistory.cs'),
    (Join-Path $PSScriptRoot 'OrbitForms.cs'),
    (Join-Path $PSScriptRoot 'TripHistory.cs')
)
$appName = "ClaudeGuardNative-$version-x64.exe"
$consoleName = "ClaudeGuardNativeConsole-$version-x64.exe"
$app = Join-Path $buildFolder $appName
$console = Join-Path $buildFolder $consoleName
$compiler = Join-Path $framework 'csc.exe'
$management = "/resource:$(Join-Path $PSScriptRoot 'Manage-NativeGuard.ps1'),Manage-NativeGuard.ps1"
Invoke-GuardBuildTool -Executable $compiler -ToolArguments (@('/target:exe','/define:GUARD_CONSOLE',$management,"/out:$console") + $compilerArguments)
$consolePin = Join-Path $buildFolder 'GuardBridgeConsole.sha256'
[IO.File]::WriteAllText($consolePin,(Get-GuardBuildHash $console).ToLowerInvariant(),[Text.Encoding]::ASCII)
Invoke-GuardBuildTool -Executable $compiler -ToolArguments (@('/target:winexe',"/out:$app","/resource:$consolePin,GuardBridgeConsole.sha256") + $compilerArguments)
foreach ($binary in @($app, $console)) {
    $identity = [Reflection.AssemblyName]::GetAssemblyName($binary)
    $file = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)
    if ($identity.Name -ne [IO.Path]::GetFileNameWithoutExtension($binary) -or
        $identity.Version.ToString() -ne "$version.0" -or $file.FileVersion -ne "$version.0") {
        throw 'The compiled identity or file version does not match this release.'
    }
}
$lines = foreach ($image in @($app, $console)) { '{0}  {1}' -f (Get-GuardBuildHash $image), [IO.Path]::GetFileName($image) }
[IO.File]::WriteAllLines((Join-Path $buildFolder 'SHA256SUMS.txt'), [string[]]$lines, [Text.Encoding]::ASCII)
$lines
