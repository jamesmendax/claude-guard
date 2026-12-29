#Requires -Version 5.1
# Invoke a compiler, fixture or non-interactive verifier and read its own exit code.
# All release arguments are individual switches, file names or fixed test modes.
function Invoke-GuardBuildTool {
    param(
        [Parameter(Mandatory=$true)][string]$Executable,
        [string[]]$ToolArguments = @(),
        [string]$WorkingDirectory = $PSScriptRoot
    )
    $quoted = foreach ($value in $ToolArguments) {
        if ($null -eq $value -or $value.IndexOf('"') -ge 0 -or $value.EndsWith('\') -or $value -match '[\r\n]') {
            throw 'Unexpected build argument.'
        }
        '"' + $value + '"'
    }
    $spec = [Diagnostics.ProcessStartInfo]::new()
    $spec.FileName = [IO.Path]::GetFullPath($Executable)
    $spec.WorkingDirectory = [IO.Path]::GetFullPath($WorkingDirectory)
    $spec.Arguments = $quoted -join ' '
    $spec.UseShellExecute = $false
    $spec.CreateNoWindow = $true
    $spec.RedirectStandardOutput = $true
    $spec.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $spec
    try {
        if (!$process.Start()) { throw 'Cannot start the build tool.' }
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $code = $process.ExitCode
        $stdout = $output.GetAwaiter().GetResult()
        $stderr = $errors.GetAwaiter().GetResult()
        if ($code -ne 0) {
            throw ('{0} failed ({1}). {2} {3}' -f [IO.Path]::GetFileName($Executable), $code, $stdout.Trim(), $stderr.Trim())
        }
        if ($stderr.Trim()) { throw $stderr.Trim() }
        if ($stdout.Trim()) { $stdout.Trim() }
    } finally {
        $process.Dispose()
    }
}

function Get-GuardBuildHash {
    param([Parameter(Mandatory=$true)][string]$Filename)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $file = [IO.File]::OpenRead($Filename)
        try { [BitConverter]::ToString($hash.ComputeHash($file)).Replace('-', '') }
        finally { $file.Dispose() }
    } finally { $hash.Dispose() }
}
