#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$scratch = 'D:\GuardLab\Projects\temp'
$scratchItem = Get-Item -LiteralPath $scratch
if ($scratchItem.FullName -cne $scratch -or ($scratchItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Use the verified D drive scratch directory.'
}
$env:TEMP = $env:TMP = $env:TMPDIR = $env:DOTNET_CLI_HOME = $scratch

$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'CliWorkspace.cs') -Raw
$argvReader = @'
public static class WorkspaceTestArgv
{
    public static string Resolve(string path) { return ClaudeGuardNative.CliWorkspace.ResolveLocalDirectory(path); }
    public static string Build(string path, string zone) { return ClaudeGuardNative.CliWorkspace.BuildLaunchArguments(path, zone); }
    public static string[] Interactive(string[] args) { return ClaudeGuardNative.CliWorkspace.InteractiveArguments(args); }
    public static string Quote(string argument) { return ClaudeGuardNative.CliWorkspace.QuoteArgument(argument); }
    [System.Runtime.InteropServices.DllImport("shell32.dll", CharSet =
        System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern System.IntPtr CommandLineToArgvW(string raw, out int count);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern System.IntPtr LocalFree(System.IntPtr memory);

    public static string[] Parse(string raw)
    {
        int count;
        System.IntPtr memory = CommandLineToArgvW(raw, out count);
        if (memory == System.IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
        try
        {
            string[] items = new string[count];
            for (int index = 0; index < count; index++)
                items[index] = System.Runtime.InteropServices.Marshal.PtrToStringUni(
                    System.Runtime.InteropServices.Marshal.ReadIntPtr(memory, index * System.IntPtr.Size));
            return items;
        }
        finally { LocalFree(memory); }
    }
}
'@
Add-Type -TypeDefinition ($source + [Environment]::NewLine + $argvReader)

function Assert-Equal($Actual, $Expected, [string]$Reason) {
    if ($Actual -cne $Expected) { throw $Reason }
}

function Assert-Rejected([string]$Path) {
    try { $null = [WorkspaceTestArgv]::Resolve($Path) }
    catch [System.Management.Automation.MethodInvocationException] { return }
    throw "Workspace validation should have rejected $Path"
}

$workspace = Join-Path $scratch ('CLI workspace & (test) ' + [Guid]::NewGuid().ToString('N'))
$redirect = Join-Path $scratch ('CLI redirect ' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $workspace
try {
    Assert-Equal ([WorkspaceTestArgv]::Build([NullString]::Value, [NullString]::Value)) $null 'Cancel must yield no launch arguments.'
    Assert-Equal ([WorkspaceTestArgv]::Resolve($workspace)) $workspace 'Local folder with spaces must resolve.'
    $argsForLaunch = [WorkspaceTestArgv]::Build($workspace, 'Tokyo Standard Time')
    $argv = [WorkspaceTestArgv]::Parse('guard.exe ' + $argsForLaunch)
    Assert-Equal $argv.Count 9 'Expected workspace and CLI permission arguments.'
    Assert-Equal $argv[1] '--cli' 'The console must launch CLI mode.'
    Assert-Equal $argv[2] '--time-zone' 'The session time zone must keep its own option.'
    Assert-Equal $argv[3] 'Tokyo Standard Time' 'Session time zone spacing changed.'
    Assert-Equal $argv[4] '--workspace' 'The folder must keep its own option.'
    Assert-Equal $argv[5] $workspace 'Shell metacharacters must remain part of one path argument.'
    Assert-Equal $argv[6] '--' 'Guard must separate Claude options from the folder.'
    Assert-Equal $argv[7] '--permission-mode' 'Missing permission flag.'
    Assert-Equal $argv[8] 'bypassPermissions' 'Wrong default CLI permission mode.'
    Assert-Equal ([WorkspaceTestArgv]::Interactive([string[]]@()) -join ' ') '--permission-mode bypassPermissions' 'Plain CLI default.'
    Assert-Equal ([WorkspaceTestArgv]::Interactive([string[]]@('--continue')) -join ' ') '--permission-mode bypassPermissions --continue' 'Continue mode.'
    Assert-Equal ([WorkspaceTestArgv]::Interactive([string[]]@('--resume','two words'))[3]) 'two words' 'Session name must remain one argument.'
    foreach ($flags in @('--permission-mode auto','--permission-mode=plan','--print','mcp serve','--help','--resume --permission-mode=default','--continue --permission-mode auto')) {
        Assert-Equal ([WorkspaceTestArgv]::Interactive($flags.Split(' ')) -join ' ') $flags 'Do not rewrite explicit arguments.'
    }

    foreach ($argument in @('', 'D:\', 'C:\a folder\', 'a"b', 'x\"y')) {
        $encoded = [WorkspaceTestArgv]::Quote($argument)
        $decoded = [WorkspaceTestArgv]::Parse('guard.exe ' + $encoded)
        Assert-Equal $decoded.Count 2 'Expected exactly one quoted test argument.'
        Assert-Equal $decoded[1] $argument 'Windows argv round trip changed the argument.'
    }

    Assert-Rejected (Join-Path $workspace 'missing')
    Assert-Rejected 'relative\folder'
    Assert-Rejected 'D:relative'
    Assert-Rejected '\\server.invalid\share\directory'
    Assert-Rejected '\\?\UNC\server.invalid\share'
    Assert-Rejected ($workspace + ':alternate-stream')
    $null = New-Item -ItemType Junction -Path $redirect -Target $workspace
    Assert-Rejected $redirect
    Write-Output 'CLI workspace tests passed.'
}
finally {
    foreach ($candidate in @($redirect, $workspace)) {
        $absolute = [IO.Path]::GetFullPath($candidate)
        if ([IO.Path]::GetDirectoryName($absolute) -cne $scratch) { throw 'Unexpected scratch cleanup path.' }
        if (Test-Path -LiteralPath $absolute) { [IO.Directory]::Delete($absolute) }
    }
}

