#Requires -Version 5.1
# Run in a fresh Windows PowerShell process. Only the inert fixture is launched.
[CmdletBinding()]
param([string]$ConsoleExe = 'D:\GuardLab\Projects\Workspace\Guard-2.1.2.18\Build\ClaudeGuardNativeConsole-2.1.2-x64.exe')
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1.' }
$env:TEMP=$env:TMP=$env:TMPDIR=$env:DOTNET_CLI_HOME='D:\GuardLab\Projects\temp'
$root = (Resolve-Path -LiteralPath 'D:\GuardLab\Projects\Workspace\Guard-2.1.2.18\Verification').Path
$folder = Join-Path $root ('Workspace Test ' + [guid]::NewGuid().ToString('N'))
$console = (Resolve-Path -LiteralPath $ConsoleExe).Path
$assembly = [Reflection.Assembly]::LoadFrom($console)
if ($assembly.GetType('ClaudeGuardNative.SessionProtection',$true) -ne [ClaudeGuardNative.SessionProtection]) {throw 'Unexpected assembly.'}
$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$ctor = @([ClaudeGuardNative.SessionProtection].GetConstructors($flags) | Where-Object { $_.GetParameters().Count -eq 3 })
if ($ctor.Count -ne 1) {throw 'The offline transport constructor is unavailable.'}
foreach ($source in 'ApplicationInventory.ps1','NativeGuard.ps1') {
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $source),[ref]$null,[ref]$errors)
    if ($errors.Count) {throw $errors[0]}
    foreach ($function in $tree.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in @(
            'Start-GuardNativeCli','Get-GuardNativeCliCommandLine','ConvertTo-GuardNativeArgument',
            'Initialize-GuardApplicationInterop','Get-GuardStartedProcessIdentity','Add-GuardFailureContext','Assert-GuardAdmissionProofFresh','Get-GuardAdmissionRemainingMilliseconds','New-GuardExitFailure')
    },$false)) { . ([scriptblock]::Create($function.Extent.Text)) }
}
Initialize-GuardApplicationInterop
# Pure CLR callbacks are safe on the deadline thread.
$fixtureSource = @"
using System;
using System.Threading;
using System.Threading.Tasks;
using ClaudeGuardNative;
public static class OfflineWorkspaceClock {
    public static int Calls, Cuts;
    public static readonly Func<long> Now = System.Diagnostics.Stopwatch.GetTimestamp;
    public static readonly Func<CancellationToken,Task<ExitProbeResult>> Sample = token => {
        Interlocked.Increment(ref Calls);
        throw new InvalidOperationException("No network in this fixture.");
    };
    public static readonly Action Stop = () => { Interlocked.Increment(ref Cuts); };
}
"@
$compiler = [Microsoft.CSharp.CSharpCodeProvider]::new()
try {
    $options = [CodeDom.Compiler.CompilerParameters]::new()
    $options.GenerateInMemory = $true
    $null = $options.ReferencedAssemblies.Add("System.dll")
    $null = $options.ReferencedAssemblies.Add($assembly.Location)
    $result = $compiler.CompileAssemblyFromSource($options,[string[]]@($fixtureSource))
    if ($result.Errors.HasErrors) {throw ($result.Errors | Out-String)}
    $null = $result.CompiledAssembly
} finally { $compiler.Dispose() }
$exitPolicy = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$exitPolicy.Enabled = $true
$exitPolicy.AllowedIpv4s = @('203.0.113.42')
$probe = [ClaudeGuardNative.ExitProbe]::ParseTrace('example.invalid',"ip=203.0.113.42`nloc=JP",1)
$probe = [ClaudeGuardNative.ExitProbe]::Evaluate($probe,$exitPolicy)
$localIpv4 = '192.0.2.8'
$beforeSession = @{Vpn=@{ifIndex=7;InterfaceGuid='11e56e52-e522-40da-b288-750d90e1a745'}}
$ParallelOwner = $null
$script:GuardShutdownConfirmSeconds = 5
$CliDirectory = $folder
$parentCwd = [Environment]::CurrentDirectory
$oldConfig = $env:CLAUDE_CONFIG_DIR
$job = $null
$Protection = $null
$null = New-Item -ItemType Directory -Path $folder
$child = Join-Path $folder 'WorkspaceWitness.exe'
try {
    # The expected folder is passed as one argument. Exit codes distinguish
    # quoting, working-directory and environment regressions without saving paths.
    Add-Type -OutputAssembly $child -OutputType ConsoleApplication -TypeDefinition @"
using System;
public static class WorkspaceWitness {
    public static int Main(string[] args) {
        if (args.Length != 2) return 11;
        if (!String.Equals(Environment.CurrentDirectory, args[0], StringComparison.OrdinalIgnoreCase)) return 12;
        if (Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR") != args[1]) return 13;
        return 0;
    }
}
"@
    $env:CLAUDE_CONFIG_DIR = Join-Path $root 'Synthetic Config'
    $Protection = $ctor[0].Invoke([object[]]@([OfflineWorkspaceClock]::Now,[OfflineWorkspaceClock]::Sample,[OfflineWorkspaceClock]::Stop))
    $binder = [ClaudeGuardNative.SessionProtection].GetMethod('BindWorkspace',$flags)
    $null = $binder.Invoke($Protection,[object[]]@([string]$folder))
    if (!$Protection.WorkspaceRequested) { throw 'A protected workspace was not bound.' }
    foreach ($invalid in @($null,'',$root)) {
        $blocked = $false
        try { $null = $Protection.ResolveWorkspace($invalid) }
        catch { $blocked = $_.Exception.GetBaseException() -is [InvalidOperationException] }
        if (!$blocked) { throw 'A missing or substituted folder was allowed.' }
    }
    $verifiedLocalStart = [OfflineWorkspaceClock]::Now.Invoke()
    $probe.AttemptStartedTicks = $verifiedLocalStart
    $job = Start-GuardNativeCli $child @($folder,$env:CLAUDE_CONFIG_DIR)
    if (!$job.CreatedRoot -or !$job.Root.WaitForExit(5000)) {throw 'The inert child failed to exit.'}
    if ($job.Root.ExitCode -ne 0) {throw "Workspace witness returned $($job.Root.ExitCode)."}
    $job.StopAndConfirm(5000)
    $Protection.EnsureHealthy()
    if ($Protection.Sequence -ne 1 -or $Protection.LastVerified.Ip -ne $probe.Ip -or
        $job.GetActiveProcessCount() -ne 0 -or [Environment]::CurrentDirectory -ne $parentCwd -or
        [OfflineWorkspaceClock]::Calls -or [OfflineWorkspaceClock]::Cuts) {throw 'Unexpected job, proof or parent state.'}
    'PASS Start-GuardNativeCli verified the suspended witness, started protection, preserved the separate config path and resumed it in a folder with spaces. Exit 0, zero active job members, zero probes.'
} finally {
    if ($Protection) { $Protection.Dispose() }
    if ($job) { $job.Dispose() }
    $env:CLAUDE_CONFIG_DIR = $oldConfig
    if ((Resolve-Path -LiteralPath $folder).Path -ceq $folder -and
        [IO.Path]::GetDirectoryName($folder) -ceq $root -and
        !((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        if ([IO.File]::Exists($child)) { [IO.File]::Delete($child) }
        [IO.Directory]::Delete($folder,$false)
    }
}
