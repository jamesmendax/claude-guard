#Requires -Version 5.1
#Requires -PSEdition Desktop
[CmdletBinding()]
param([string]$Inventory)
$ErrorActionPreference = 'Stop'
if (!$Inventory) { $Inventory = Join-Path $PSScriptRoot 'ApplicationInventory.ps1' }

# Substitute the OS image-query result in memory, at the bottom of the actual
# capture path. The public entry point, handle checks, waits and ownership
# verification all execute the product code against a real suspended child.
$source = [IO.File]::ReadAllText($Inventory)
$signature = 'private static string ProcessPath(System.IntPtr process)'
$query = 'var path = new System.Text.StringBuilder(32768);'
$hook = @'
public static int FixturePid, FixtureCalls;
public static string FixtureMode;
public static System.Threading.Thread FixtureRetirement;
public static Microsoft.Win32.SafeHandles.SafeWaitHandle FixtureStopHandle;
[System.Runtime.InteropServices.DllImport("kernel32")]
private static extern uint GetProcessId(System.IntPtr handle);
'@
$intercept = @'
if (GetProcessId(process) != FixturePid) throw new System.Exception("Fixture PID mismatch.");
FixtureCalls++;
if (FixtureMode == "exiting" && FixtureCalls == 1) {
    FixtureRetirement = new System.Threading.Thread(delegate() {
        System.Threading.Thread.Sleep(30);
        TerminateProcess(FixtureStopHandle, 0);
    });
    FixtureRetirement.Start();
    return null;
}
if (FixtureMode == "live-unknown" || (FixtureMode == "second-read" && FixtureCalls == 1)) return null;
'@
$methodStart = $source.IndexOf($signature, [StringComparison]::Ordinal)
if ($methodStart -lt 0) { throw 'Cannot find the real process image query.' }
$body = $source.IndexOf($query, $methodStart, [StringComparison]::Ordinal)
if ($body -lt 0 -or $body - $methodStart -gt 140) { throw 'Unexpected OS query source.' }
$source = $source.Insert($body, $intercept + [Environment]::NewLine)
$source = $source.Insert($methodStart, $hook + [Environment]::NewLine)
. ([scriptblock]::Create($source))
Initialize-GuardApplicationInterop
Add-Type -Path (Join-Path $PSScriptRoot 'CliProcessJob.cs')

$exe = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$errors = @()
foreach ($mode in 'exiting','live-unknown','second-read','normal','wrong-image','wrong-owner','wrong-session') {
    $job = [ClaudeGuardNative.CliProcessJob]::new()
    $original = $capture = $null
    try {
        $job.StartSuspended($exe, '/d /c exit', $env:TEMP, $false)
        $target = $job.Root
        $birth = $target.StartTime.ToUniversalTime().ToFileTimeUtc()
        $original = [ClaudeGuardNative.ApplicationInterop]::OpenMatchingProcess($target.Id, $birth)
        if (!$original) { throw 'Unable to pin the fixture-owned child.' }
        [ClaudeGuardNative.ApplicationInterop]::FixturePid = $target.Id
        [ClaudeGuardNative.ApplicationInterop]::FixtureStopHandle = $original
        [ClaudeGuardNative.ApplicationInterop]::FixtureMode = $mode
        [ClaudeGuardNative.ApplicationInterop]::FixtureCalls = 0
        [ClaudeGuardNative.ApplicationInterop]::FixtureRetirement = $null
        $path = if ($mode -eq 'wrong-image') { Join-Path ([Environment]::SystemDirectory) 'where.exe' } else { $exe }
        $sid = if ($mode -eq 'wrong-owner') { 'S-1-0-0' } else { $owner }
        $session = if ($mode -eq 'wrong-session') { $target.SessionId + 1 } else { $target.SessionId }
        $errorMessage = $null
        try {
            $capture = [ClaudeGuardNative.ApplicationInterop]::OpenVerifiedSessionProcess(
                $target.Id, $birth, $session, $path, $sid)
        } catch {
            $errorMessage = $_.Exception.GetBaseException().Message
        }
        $calls = [ClaudeGuardNative.ApplicationInterop]::FixtureCalls
        $retirement = [ClaudeGuardNative.ApplicationInterop]::FixtureRetirement
        if ($retirement) { $null = $retirement.Join(1000) }
        $passed = switch ($mode) {
            'exiting'       { !$errorMessage -and !$capture -and $target.HasExited -and $calls -eq 1 }
            'live-unknown'  { $errorMessage -like '*verify the image*' -and !$capture -and !$target.HasExited }
            'second-read'   { !$errorMessage -and $capture -and !$target.HasExited -and $calls -eq 2 }
            'normal'        { !$errorMessage -and $capture -and !$target.HasExited -and $calls -eq 1 }
            'wrong-image'   { $errorMessage -like '*verify the image*' -and !$capture }
            'wrong-owner'   { $errorMessage -like '*another Windows user*' -and !$capture }
            'wrong-session' { $errorMessage -like '*current interactive session*' -and !$capture }
        }
        if (!$passed) { $errors += $mode }
        [pscustomobject]@{ Case=$mode; Passed=[bool]$passed; ImageQueries=$calls; Exited=$target.HasExited; Error=$errorMessage } | ConvertTo-Json -Compress
    } finally {
        if ($capture) { $capture.Dispose() }
        if ($original) { $original.Dispose() }
        try { $job.StopAndConfirm(4000) } finally { $job.Dispose() }
    }
}
if ($errors.Count) { throw ('Capture regression failed for ' + ($errors -join ', ')) }
