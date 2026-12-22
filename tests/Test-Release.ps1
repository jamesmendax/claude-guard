#Requires -Version 5.1
param([string]$BuildDirectory = (Join-Path $PSScriptRoot '..\native\.build'))
$ErrorActionPreference = 'Stop'
$build = [IO.Path]::GetFullPath($BuildDirectory)
$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
$images = @('ClaudeGuardNative-2.1.24-x64.exe','ClaudeGuardNativeConsole-2.1.24-x64.exe')
$manifest = [IO.File]::ReadAllLines((Join-Path $build 'SHA256SUMS.txt'))
if ($manifest.Count -ne 2) { throw 'Expected a pair of checksums.' }
foreach ($image in $images) {
    $file = Join-Path $build $image
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash
    if (("$hash  $image") -notin $manifest -or [Reflection.AssemblyName]::GetAssemblyName($file).Version.ToString() -ne '2.1.24.0') {
        throw 'Use the two files from one matching build.'
    }
}
foreach ($name in 'ExitRecovery','ReplyWindow') {
    $fixture = Join-Path $build ('Test-' + $name + '-' + [Guid]::NewGuid().ToString('N') + '.exe')
    if ([IO.File]::Exists($fixture)) { throw 'Unexpected fixture path.' }
    try {
        & $compiler /nologo /noconfig /platform:x64 /optimize+ /target:exe "/reference:$framework\System.dll" "/reference:$framework\System.Core.dll" "/out:$fixture" (Join-Path $PSScriptRoot "$name.cs")
        if ($LASTEXITCODE -ne 0) { throw "Failed to compile $name." }
        foreach ($image in $images) {
            $file = Join-Path $build $image
            if ($name -eq 'ExitRecovery') { & $fixture $file full }
            else { & $fixture $file }
            if ($LASTEXITCODE -ne 0) { throw "$name failed on $image." }
        }
    } finally {
        if ([IO.File]::Exists($fixture)) { [IO.File]::Delete($fixture) }
    }
}
foreach ($image in $images) {
    $file = Join-Path $build $image
    & (Join-Path $PSScriptRoot '..\native\Test-PeerHandoff.ps1') -ImageFile $file
    & (Join-Path $PSScriptRoot 'Test-Clock.ps1') -ImageFile $file
}
& (Join-Path $PSScriptRoot 'Test-Classification.ps1') -ImageFile (Join-Path $build $images[0])
