#Requires -Version 5.1
# Separate fixture Guard processes own real Windows jobs and communicate over local pipes.
$ErrorActionPreference='Stop'
$folder=Join-Path ([IO.Path]::GetTempPath()) ('guard-review-kernel-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($folder)
$old=$env:GUARD_REVIEW_NAMESPACE
try {
    $exe=Join-Path $folder 'ClaudeGuardNativeConsole.exe'
    $csc=Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $automation=Join-Path $env:windir 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35\System.Management.Automation.dll'
    $stamp=Join-Path $folder 'build.bin'
    $launchBody=Join-Path $folder 'GuardCliLaunch.ps1'
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'NativeGuard.ps1'),[ref]$null,[ref]$null)
    $launch=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Start-GuardNativeCli'},$false)
    if (-not $launch) { throw 'Could not find the production CLI launch function.' }
    [IO.File]::WriteAllText($launchBody,$launch.Extent.Text)
    foreach($binary in @($exe,(Join-Path $folder 'ClaudeGuardNative-fixture-x64.exe'))){
        [IO.File]::WriteAllBytes($stamp, [byte[]]([guid]::NewGuid().ToByteArray() + [guid]::NewGuid().ToByteArray()))
        & $csc /nologo /platform:x64 /target:exe /warnaserror+ /define:GUARD_PARALLEL_TEST "/out:$binary" "/reference:$automation" "/resource:$stamp,GuardConsentBuild" "/resource:$launchBody,GuardCliLaunch" (Join-Path $PSScriptRoot 'CliProcessJob.cs') (Join-Path $PSScriptRoot 'ParallelRun.cs') (Join-Path (Split-Path $PSScriptRoot) 'tests\ParallelKernelFixture.cs')
        if($LASTEXITCODE){throw 'Could not compile isolated kernel fixture.'}
    }
    [IO.File]::Copy($exe, (Join-Path $folder 'ClaudeGuardNative.exe'))
    $relocated = Join-Path $folder 'foreign-install'
    [void][IO.Directory]::CreateDirectory($relocated)
    [IO.File]::Copy($exe, (Join-Path $relocated 'ClaudeGuardNativeConsole.exe'))
    foreach($kind in 'cancel','crash'){
        $env:GUARD_REVIEW_NAMESPACE=[guid]::NewGuid().ToString()
        & $exe drive $kind (Join-Path $folder $kind)
        if($LASTEXITCODE){Get-ChildItem (Join-Path $folder $kind) -Filter *.error|ForEach-Object{Get-Content $_.FullName}; throw "$kind failed"}
    }
} finally {
    $env:GUARD_REVIEW_NAMESPACE=$old
    foreach ($kind in 'cancel','crash') {
        $case = Join-Path $folder $kind
        if (-not [IO.Directory]::Exists($case)) { continue }
        foreach ($file in [IO.Directory]::EnumerateFiles($case)) { [IO.File]::Delete($file) }
        [IO.Directory]::Delete($case)
    }
    $relocated = Join-Path $folder 'foreign-install'
    if ([IO.Directory]::Exists($relocated)) {
        [IO.File]::Delete((Join-Path $relocated 'ClaudeGuardNativeConsole.exe'))
        [IO.Directory]::Delete($relocated)
    }
    foreach ($file in [IO.Directory]::EnumerateFiles($folder)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($folder)
}
