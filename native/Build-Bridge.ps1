#Requires -Version 5.1
# Build only the listed runtime files. The source, tests and local bindings
# are never searched recursively or copied from an installed profile.
param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'BuildTools.ps1')
[void][System.Reflection.Assembly]::LoadWithPartialName('System.IO.Compression')
$source = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\bridge'))
$dest = [IO.Path]::GetFullPath($OutputDirectory)
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$items = [Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($entry in [IO.File]::ReadAllLines((Join-Path $source 'runtime-files.txt'))) {
    if ($entry -cnotmatch '\A(?:src/|vendor/)?[A-Za-z][A-Za-z0-9_.-]{0,95}\z' -or
        $entry.Contains('..') -or $entry -match '(binding|\.exe$|\.cs$)') {
        if ($entry -ne 'src/public-binding.mjs') { throw 'Unexpected Bridge package name.' }
    }
    $file = [IO.Path]::GetFullPath((Join-Path $source $entry))
    if (([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Indirect Bridge build input.'
    }
    $items.Add($entry,$file)
}
foreach ($leaf in 'BridgePipeInfo','BridgeReceiptAccess','BridgeRuntimeInfo') {
    $tool = Join-Path $dest ($leaf + '.exe')
    $arguments = @('/nologo','/platform:x64','/target:exe','/optimize+','/warnaserror+','/codepage:65001',
        '/reference:System.Web.Extensions.dll',"/out:$tool",(Join-Path $source "src\$leaf.cs"))
    $null = Invoke-GuardBuildTool -Executable $compiler -ToolArguments $arguments -WorkingDirectory $dest
    $items.Add("src/$leaf.exe",$tool)
}
$zip = Join-Path $dest 'GuardBridge.zip'
$output = [IO.File]::Open($zip,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {
    $archive = [IO.Compression.ZipArchive]::new($output,[IO.Compression.ZipArchiveMode]::Create,$true)
    try {
        foreach ($pair in $items.GetEnumerator()) {
            $entry = $archive.CreateEntry($pair.Key,[IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = [DateTimeOffset]::new(2026,12,29,0,0,0,[TimeSpan]::Zero)
            $part = $entry.Open()
            try {
                $inputFile = [IO.File]::OpenRead($pair.Value)
                try { $inputFile.CopyTo($part) } finally { $inputFile.Dispose() }
            } finally { $part.Dispose() }
        }
    } finally { $archive.Dispose() }
} finally { $output.Dispose() }
