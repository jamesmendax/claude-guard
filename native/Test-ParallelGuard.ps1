#Requires -Version 5.1
# No Claude, accounts, network adapters, firewall, or host timezone. Two separate fixture guard processes.
$ErrorActionPreference='Stop'
$folder=Join-Path ([IO.Path]::GetTempPath()) ('guard-review-kernel-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($folder)
$exe=Join-Path $folder 'ClaudeGuardNativeConsole.exe'
$csc=Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$stamp=Join-Path $folder 'build.bin'
foreach($binary in @($exe,(Join-Path $folder 'ClaudeGuardNative.exe'))){
    [IO.File]::WriteAllBytes($stamp, [byte[]]([guid]::NewGuid().ToByteArray() + [guid]::NewGuid().ToByteArray()))
    & $csc /nologo /platform:x64 /target:exe /warnaserror+ /define:GUARD_PARALLEL_TEST "/out:$binary" "/resource:$stamp,GuardConsentBuild" (Join-Path $PSScriptRoot 'CliProcessJob.cs') (Join-Path $PSScriptRoot 'ParallelRun.cs') (Join-Path (Split-Path $PSScriptRoot) 'tests\ParallelKernelFixture.cs')
    if($LASTEXITCODE){throw 'Could not compile isolated kernel fixture.'}
}
$old=$env:GUARD_REVIEW_NAMESPACE
try {foreach($kind in 'cancel','crash'){
    $env:GUARD_REVIEW_NAMESPACE=[guid]::NewGuid().ToString()
    & $exe drive $kind (Join-Path $folder $kind)
    if($LASTEXITCODE){Get-ChildItem (Join-Path $folder $kind) -Filter *.error|ForEach-Object{Get-Content $_.FullName}; throw "$kind failed"}
}}finally{$env:GUARD_REVIEW_NAMESPACE=$old}
