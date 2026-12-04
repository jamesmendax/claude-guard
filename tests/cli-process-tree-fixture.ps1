#Requires -Version 5.1
param([ValidateSet('Root','Intermediate','Leaf','Inner')][string]$Role)
$ErrorActionPreference = 'Stop'
$directory = $env:GUARD_TREE_TEST_DIRECTORY
$shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$current = [Diagnostics.Process]::GetCurrentProcess()
try {
    $record = Join-Path $directory $Role
    [IO.File]::WriteAllText("$record.tmp", "$PID $($current.StartTime.ToUniversalTime().ToFileTimeUtc())")
    [IO.File]::Move("$record.tmp", $record)
} finally { $current.Dispose() }

$next = switch ($Role) { 'Root' { 'Intermediate' } 'Intermediate' { 'Leaf' } 'Leaf' { 'Inner' } }
if ($next) {
    $start = [Diagnostics.ProcessStartInfo]::new($shell, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$PSCommandPath`" -Role $next")
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    [Diagnostics.Process]::Start($start).Dispose()
}
if ($Role -eq 'Root') {
    [Console]::WriteLine("fixture-out $([Console]::ReadLine())")
    [Console]::Error.WriteLine('fixture-err')
}
$clock = [Diagnostics.Stopwatch]::StartNew()
while (-not [IO.File]::Exists((Join-Path $directory "release-$Role"))) {
    if ($clock.Elapsed.TotalSeconds -gt 60) { exit 99 }
    [Threading.Thread]::Sleep(25)
}
exit 37
