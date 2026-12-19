#Requires -Version 5.1
param([string]$NativeSource = (Join-Path $PSScriptRoot 'NativeGuard.ps1'))
$ErrorActionPreference = 'Stop'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($NativeSource,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$definitions=@{}
foreach ($f in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) {
    $definitions[$f.Name] = $f.Extent.Text
}
foreach ($name in 'Resolve-GuardManifestAppImage','Test-GuardAliasLeaf','Get-GuardManifestDesktopAlias',
        'Test-GuardAliasDirectory','Test-GuardRegisteredExecutionAlias','Resolve-GuardDesktopExecutionAlias','Get-GuardNativeDesktop') {
    if (!$definitions[$name]) { throw "Missing production function: $name" }
    . ([scriptblock]::Create($definitions[$name]))
}
function Assert-Equal($Actual,$Expected,[string]$Name) {
    if ($Actual -cne $Expected) { throw "$Name :: expected '$Expected', got '$Actual'" }
}
function Assert-Refused([scriptblock]$Call,[string]$Why) {
    try { $null=& $Call } catch { return }
    throw "Guard accepted an unsafe case: $Why"
}
function Test-GuardPathWithin([string]$Path,[string]$Root) {
    $Path.StartsWith($Root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)
}
$folder = Join-Path ([IO.Path]::GetTempPath()) ('guard-alias-review-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($folder)
$root = Join-Path $folder 'FixturePackage'
$desktopPath = Join-Path $root 'app\Claude.exe'
$manifest = [xml]@'
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:x="http://schemas.microsoft.com/appx/manifest/uap/windows10/5"
         xmlns:d="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4">
  <Applications>
    <Application Id="Other" Executable="app\Other.exe">
      <Extensions><x:Extension Category="windows.appExecutionAlias">
        <x:AppExecutionAlias d:Subsystem="windows"><x:ExecutionAlias Alias="other.exe"/></x:AppExecutionAlias>
      </x:Extension></Extensions>
    </Application>
    <Application Id="Claude" Executable="app\Claude.exe" EntryPoint="Windows.FullTrustApplication">
      <Extensions><x:Extension Category="windows.appExecutionAlias" Executable="app\Claude.exe" EntryPoint="Windows.FullTrustApplication">
        <x:AppExecutionAlias d:Subsystem="windows"><x:ExecutionAlias Alias="official-demo-desktop.exe"/></x:AppExecutionAlias>
      </x:Extension></Extensions>
    </Application>
  </Applications>
</Package>
'@
$entry = $manifest.SelectSingleNode("//*[local-name()='Application' and @Id='Claude']")
$other = $manifest.SelectSingleNode("//*[local-name()='Application' and @Id='Other']")
$extension = $entry.SelectSingleNode(".//*[@Category='windows.appExecutionAlias']")
$group = $extension.FirstChild
$leaf = $group.FirstChild
Assert-Equal (Get-GuardManifestDesktopAlias $entry $root $desktopPath) 'official-demo-desktop.exe' 'arbitrary manifest prefixes/name are respected'
Assert-Refused { Get-GuardManifestDesktopAlias $other $root $desktopPath } 'unrelated application'
$extension.SetAttribute('Executable','app\Other.exe')
Assert-Refused { Get-GuardManifestDesktopAlias $entry $root $desktopPath } 'extension override points to another image'
$extension.SetAttribute('Executable','app\Claude.exe')
Assert-Equal (Get-GuardManifestDesktopAlias $entry $root $desktopPath) 'official-demo-desktop.exe' 'override with expected image'
$extension.RemoveAttribute('Executable')
$extension.SetAttribute('EntryPoint','Fixture.OtherApp')
Assert-Refused { Get-GuardManifestDesktopAlias $entry $root $desktopPath } 'unrelated extension entry point'
$extension.SetAttribute('EntryPoint','Windows.FullTrustApplication')
$group.Attributes.GetNamedItem('Subsystem','http://schemas.microsoft.com/appx/manifest/desktop/windows10/4').Value='console'
Assert-Refused { Get-GuardManifestDesktopAlias $entry $root $desktopPath } 'console alias'
$group.Attributes.GetNamedItem('Subsystem','http://schemas.microsoft.com/appx/manifest/desktop/windows10/4').Value='windows'
foreach ($name in '..\other.exe','file.exe:alt','C:\foreign.exe','CON.exe','foreign*.exe',' a.exe') {
    $leaf.SetAttribute('Alias',$name)
    Assert-Refused { Get-GuardManifestDesktopAlias $entry $root $desktopPath } "unsafe leaf $name"
}
$leaf.SetAttribute('Alias','official-demo-desktop.exe')
$copy = $group.AppendChild($leaf.CloneNode($true))
Assert-Refused { Get-GuardManifestDesktopAlias $entry $root $desktopPath } 'ambiguous duplicate alias'
$null = $group.RemoveChild($copy)
$null = $extension.ParentNode.RemoveChild($extension)
Assert-Refused { Get-GuardManifestDesktopAlias $entry $root $desktopPath } 'missing alias in matched Application'
$null = $entry.FirstChild.AppendChild($extension)
$unknown = $manifest.CreateElement('evil','AppExecutionAlias','https://example.test/not-a-windows-namespace')
$old = $extension.ReplaceChild($unknown,$group)
Assert-Refused { Get-GuardManifestDesktopAlias $entry $root $desktopPath } 'lookalike XML namespace'
$null = $extension.ReplaceChild($old,$unknown)
$src = $definitions['Invoke-GuardNativeDesktop']
if ($src -match 'Start-GuardWindowsApplication|EncloseActivatedRoot|\$storeGap' -or
    $src.IndexOf('$desktopJob.StartSuspended($launchImage') -lt 0 -or
    $src.IndexOf('Get-GuardStartedProcessIdentity $started $context.Desktop.Path') -lt 0) {
    throw 'Desktop suspended launch no longer distinguishes the alias from the expected installed image.'
}
$plain = Join-Path $folder 'ordinary.exe'
[IO.File]::WriteAllText($plain,'This is not a Windows App Execution Alias.')
Assert-Refused { Test-GuardRegisteredExecutionAlias $plain } 'same-name ordinary program on disk'
Assert-Equal (Test-GuardRegisteredExecutionAlias (Join-Path $folder 'missing.exe')) $false 'missing path'

# No writes in WindowsApps: resolve paths against an isolated synthetic filesystem oracle.
$family = 'Fixture.Claude_123456789abcd'
$scopedRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('Microsoft\WindowsApps\'+$family)
$script:fixtureScopedAlias = Join-Path $scopedRoot 'official-demo-desktop.exe'
$script:fixtureGlobalAlias = Join-Path (Split-Path -Parent $scopedRoot) 'official-demo-desktop.exe'
function Test-GuardAliasDirectory([string]$Path) { return $true }
function Test-GuardRegisteredExecutionAlias([string]$Path) {
    $script:checked += $Path
    if ($script:fixtureMode -eq 'invalid' -and $Path -ieq $script:fixtureScopedAlias) { throw 'wrong reparse tag'; }
    if ($script:fixtureMode -eq 'scoped') { return $Path -ieq $script:fixtureScopedAlias }
    if ($script:fixtureMode -eq 'global') { return $Path -ieq $script:fixtureGlobalAlias }
    return $false
}
foreach ($case in 'scoped','global','missing','invalid') {
    $script:checked=@(); $script:fixtureMode=$case
    if ($case -eq 'scoped') { Assert-Equal (Resolve-GuardDesktopExecutionAlias $family 'official-demo-desktop.exe') $script:fixtureScopedAlias 'package-qualified alias priority' }
    if ($case -eq 'global') { Assert-Refused { Resolve-GuardDesktopExecutionAlias $family 'official-demo-desktop.exe' } 'global alias may belong to a different package' }
    if ($case -eq 'missing') { Assert-Refused { Resolve-GuardDesktopExecutionAlias $family 'official-demo-desktop.exe' } 'both local aliases absent' }
    if ($case -eq 'invalid') { Assert-Refused { Resolve-GuardDesktopExecutionAlias $family 'official-demo-desktop.exe' } 'scoped alias replaced by a wrong reparse tag' }
    Assert-Equal $script:checked.Count 1 'do not probe a global same-name alias, including when the scoped name is absent'
}
'PASS: real Windows reparse inspection rejects regular files; manifest app/image/GUI namespace validation; alias routing and refusal fixtures. No real package activated.'
