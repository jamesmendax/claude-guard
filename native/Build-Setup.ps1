#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '.build'))

$ErrorActionPreference = 'Stop'
$version = '2.1.3'
$destination = [IO.Path]::GetFullPath($OutputDirectory)
$null = & (Join-Path $PSScriptRoot 'Build-NativeGuard.ps1') -OutputDirectory $destination
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$setup = Join-Path $destination "ClaudeGuardNative-$version-x64-Setup.exe"
$options = @(
    '/nologo', '/platform:x64', '/target:winexe', '/optimize+', '/warnaserror+', '/codepage:65001',
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Drawing.dll',
    "/win32manifest:$(Join-Path $PSScriptRoot 'installer\Installer.manifest')",
    "/win32icon:$(Join-Path $PSScriptRoot 'assets\ClaudeGuard.ico')",
    "/out:$setup"
)
foreach ($name in "ClaudeGuardNative-$version-x64.exe", "ClaudeGuardNativeConsole-$version-x64.exe", 'SHA256SUMS.txt') {
    $options += "/resource:$(Join-Path $destination $name),$name"
}
$options += Join-Path $PSScriptRoot 'installer\Installer.cs'
& $compiler @options
if ($LASTEXITCODE -ne 0) { throw 'The setup build failed.' }
foreach ($binary in @($setup)) {
    $identity = [Reflection.AssemblyName]::GetAssemblyName($binary)
    $file = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)
    if ($identity.Name -ne [IO.Path]::GetFileNameWithoutExtension($binary) -or
        $identity.Version.ToString() -ne "$version.0" -or $file.FileVersion -ne "$version.0") {
        throw 'The compiled identity or file version does not match this release.'
    }
}
$verification = Start-Process -FilePath $setup -ArgumentList '--verify-only' -WorkingDirectory $destination -WindowStyle Hidden -PassThru -Wait
if ($verification.ExitCode -ne 0) { throw 'The embedded package could not be verified.' }
Get-FileHash -Algorithm SHA256 -LiteralPath $setup
