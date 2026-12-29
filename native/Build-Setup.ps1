#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '.build'))

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'BuildTools.ps1')
$version = '2.1.33'
$destination = [IO.Path]::GetFullPath($OutputDirectory)
$null = & (Join-Path $PSScriptRoot 'Build-NativeGuard.ps1') -OutputDirectory $destination
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$setup = Join-Path $destination "ClaudeGuardNative-$version-x64-Setup.exe"
$options = @(
    '/nologo', '/platform:x64', '/target:winexe', '/optimize+', '/warnaserror+', '/codepage:65001',
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Drawing.dll',
    "/win32manifest:$(Join-Path $PSScriptRoot 'installer\Installer.manifest')",
    "/win32icon:$(Join-Path $PSScriptRoot 'assets\Orbit2.ico')",
    "/out:$setup"
)
foreach ($name in "ClaudeGuardNative-$version-x64.exe", "ClaudeGuardNativeConsole-$version-x64.exe", 'SHA256SUMS.txt') {
    $options += "/resource:$(Join-Path $destination $name),$name"
}
$options += Join-Path $PSScriptRoot 'installer\Installer.cs'
Invoke-GuardBuildTool -Executable $compiler -ToolArguments $options
foreach ($binary in @($setup)) {
    $identity = [Reflection.AssemblyName]::GetAssemblyName($binary)
    $file = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)
    if ($identity.Name -ne [IO.Path]::GetFileNameWithoutExtension($binary) -or
        $identity.Version.ToString() -ne "$version.0" -or $file.FileVersion -ne "$version.0") {
        throw 'The compiled identity or file version does not match this release.'
    }
}
Invoke-GuardBuildTool -Executable $setup -ToolArguments @('--verify-only') -WorkingDirectory $destination
Get-GuardBuildHash $setup
