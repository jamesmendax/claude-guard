#Requires -Version 5.1
#Requires -PSEdition Desktop
# Run in a fresh powershell.exe -NoProfile -STA. No picker or client is displayed.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'Use powershell.exe -STA.' }
$scratch = Get-Item -LiteralPath ([IO.Path]::GetTempPath())
if (!$scratch.PSIsContainer -or ($scratch.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe scratch path.' }
$env:TEMP = $env:TMP = $env:TMPDIR = $env:DOTNET_CLI_HOME = $scratch.FullName
$file = Join-Path $PSScriptRoot 'CliWorkspace.cs'
$src = [IO.File]::ReadAllText($file)
function Replace-Once([string]$Text,[string]$From,[string]$To) {
    if ([regex]::Matches($Text,[regex]::Escape($From)).Count -ne 1) { throw "Unexpected picker source around $From" }
    $Text.Replace($From,$To)
}
if ($src -cnotmatch '\[PreserveSig\]\s+int\s+ClearClientData\s*\(\s*\)\s*;') {
    throw 'ClearClientData must preserve its HRESULT so a cleanup failure cannot replace the picker outcome.'
}
# Reserve the native vtable slot but eliminate the callable Show method and its call.
$src = Replace-Once $src 'dialog.Show(owner)' 'PickerFixture.Response'
$src = Replace-Once $src 'int Show(IntPtr owner);' 'int ReservedSlot(IntPtr owner);'
$src = Replace-Once $src 'dialog.GetResult(out result);' 'Marshal.ThrowExceptionForHR(SHCreateItemFromParsingName(PickerFixture.Path, IntPtr.Zero, ref shellItem, out result));'
$src = Replace-Once $src 'dialog.ClearClientData()' 'PickerFixture.Cleanup(dialog.ClearClientData())'
$src += @"
public static class PickerFixture
{
    public static int Response, Calls, Actual, Returned;
    public static bool ForceFailure;
    public static string Path;
    public static int Cleanup(int status)
    {
        Calls++;
        Actual = status;
        Returned = ForceFailure ? unchecked((int)0x80004005) : status;
        return Returned;
    }
    public static string Run(string initial, string selected, bool cancel, bool fail)
    {
        Path = selected;
        ForceFailure = fail;
        Calls = 0;
        Response = cancel ? unchecked((int)0x800704C7) : 0;
        return ClaudeGuardNative.CliWorkspace.ChooseDirectory(IntPtr.Zero, initial, "Offline", "Select");
    }
}
"@
if ($src -match '\bShow(?:Dialog)?\s*\(|\.\s*(?:ReservedSlot|GetResult)\s*\(') {
    throw 'A UI or result call remains. Refusing to compile or execute.'
}
if ($PSScriptRoot -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($PSScriptRoot)).DriveType -ne 'Fixed') { throw 'Use a local checkout.' }
Add-Type -TypeDefinition $src
foreach ($force in $false,$true) {
    foreach ($case in 'Selected','Cancelled','Invalid') {
        $selected = if ($case -eq 'Invalid') { $file } else { $PSScriptRoot }
        $errorSeen = $null
        $answer = $null
        try { $answer = [PickerFixture]::Run($scratch.FullName,$selected,($case -eq 'Cancelled'),$force) }
        catch { $errorSeen = $_.Exception.GetBaseException() }
        if ([PickerFixture]::Calls -ne 1 -or ($force -and [PickerFixture]::Returned -ne -2147467259)) {
            throw "Missing cleanup or injected E_FAIL in $case."
        }
        if ($case -eq 'Invalid') {
            if ($errorSeen -isnot [IO.IOException] -or $errorSeen.Message -notlike '*ordinary folder*') {
                throw "Original validation error was lost. $errorSeen"
            }
        } elseif ($errorSeen) { throw $errorSeen }
        elseif ($case -eq 'Cancelled' -and $null -ne $answer) { throw 'Cancellation must return null.' }
        elseif ($case -eq 'Selected' -and $answer -ine $selected) { throw 'Selected directory was lost.' }
        'PASS {0}, native cleanup 0x{1:X8}, effective cleanup 0x{2:X8}' -f $case,[PickerFixture]::Actual,[PickerFixture]::Returned
    }
}
