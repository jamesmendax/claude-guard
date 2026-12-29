#Requires -Version 5.1
# Offline checks only. The shipped images are loaded for inspection.
# No installer action, firewall write, external probe, or Claude launch.
param([string]$BuildDirectory = (Join-Path $PSScriptRoot '..\native\.build'))
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\native\BuildTools.ps1')
$build = [IO.Path]::GetFullPath($BuildDirectory)
$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
$cim = Join-Path $env:windir 'Microsoft.NET\assembly\GAC_MSIL\Microsoft.Management.Infrastructure\v4.0_1.0.0.0__31bf3856ad364e35\Microsoft.Management.Infrastructure.dll'
$images = @('ClaudeGuardNative-2.1.33-x64.exe','ClaudeGuardNativeConsole-2.1.33-x64.exe')
$manifest = [IO.File]::ReadAllLines((Join-Path $build 'SHA256SUMS.txt'))
if ($manifest.Count -ne 2) { throw 'Expected a pair of checksums.' }
$expected = @{}
function Assert-Pair {
    foreach ($image in $images) {
        $file = Join-Path $build $image
        $hash = Get-GuardBuildHash $file
        if (("$hash  $image") -notin $manifest -or [Reflection.AssemblyName]::GetAssemblyName($file).Version.ToString() -ne '2.1.33.0') {
            throw 'Use the two files from one matching build.'
        }
        $expected[$image] = $hash
    }
}
Assert-Pair
$cases = @(
    'ReplyWindow','CensusDeadline','StartupDisconnect','AdjacentReads',
    'AdapterBinding','PairedAssociations','ResourceSampling','OverviewChurn','ProcessWallClock',
    'DualProvider','WindowBudget','AssociationChecks','AssistantCollectors','AssociationBudget','ExitRecovery'
)
$passed = 0
foreach ($name in $cases) {
    $fixture = Join-Path $build ('Test-' + $name + '-' + [Guid]::NewGuid().ToString('N') + '.exe')
    if ([IO.File]::Exists($fixture)) { throw 'Unexpected fixture path.' }
    try {
        $inputs = @((Join-Path $PSScriptRoot "$name.cs"))
        if ($name -eq 'AssociationBudget') { $inputs += Join-Path $PSScriptRoot '..\native\AssociationBudget.cs' }
        $flags = @('/nologo','/noconfig','/platform:x64','/optimize+','/target:exe','/codepage:65001','/warnaserror+',
            "/reference:$framework\System.dll","/reference:$framework\System.Core.dll","/reference:$cim","/out:$fixture")
        Invoke-GuardBuildTool -Executable $compiler -ToolArguments ($flags + $inputs)
        if ($name -eq 'AssociationBudget') {
            Invoke-GuardBuildTool -Executable $fixture
            $passed++
            continue
        }
        foreach ($image in $images) {
            $file = Join-Path $build $image
            $arguments = @($file)
            switch ($name) {
                'ExitRecovery' { $arguments += 'full' }
                'ReplyWindow' { $arguments += 'history' }
                'AdapterBinding' { $arguments += '--offline' }
                'AssistantCollectors' { $arguments += $expected[$image] }
            }
            Invoke-GuardBuildTool -Executable $fixture -ToolArguments $arguments
            $passed++
        }
    } finally {
        if ([IO.File]::Exists($fixture)) { [IO.File]::Delete($fixture) }
    }
}
foreach ($image in $images) {
    $file = Join-Path $build $image
    & (Join-Path $PSScriptRoot '..\native\Test-PeerHandoff.ps1') -ImageFile $file
    & (Join-Path $PSScriptRoot 'Test-Clock.ps1') -ImageFile $file
    & (Join-Path $PSScriptRoot 'Test-AdmissionRenewal.ps1') -ImageFile $file
    & (Join-Path $PSScriptRoot 'Test-Classification.ps1') -ImageFile $file
    $passed += 4
}
Assert-Pair
if ($passed -ne 37) { throw 'Incomplete release verification.' }
"PASS offline release checks=$passed gui=18 console=18 source=1"
