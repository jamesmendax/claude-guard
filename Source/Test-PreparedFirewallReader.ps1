#Requires -Version 5.1
param([Parameter(Mandatory)][string]$GuardPath)
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $GuardPath).ProviderPath)
$type = $assembly.GetType('ClaudeGuardNative.PreparedFirewallReader', $true)
$flags = [Reflection.BindingFlags]'NonPublic, Static'
$pack = $type.GetMethod('Pack', $flags)
$verify = $type.GetMethod('Verify', $flags)

$reject = $type.GetMethod('IsPolicyRejection', $flags)
function Test-WorkerRejection([Exception]$errorObject) {
    while ($errorObject) {
        if ($errorObject -is [Management.Automation.RuntimeException] -and $reject.Invoke($null, @($errorObject))) { return $true }
        $errorObject = $errorObject.InnerException
    }
    return $false
}

# Exercise the production coverage checker using controlled data at the Windows provider boundary.
$session = [RunspaceFactory]::CreateRunspace()
$session.Open()
function Invoke-Fixture([string]$Script) {
    $shell = [PowerShell]::Create()
    try {
        $shell.Runspace = $session
        $null = $shell.AddScript($Script, $false)
        $output = $shell.Invoke()
        if ($shell.Streams.Error.Count) { throw $shell.Streams.Error[0] }
        $output
    } finally { $shell.Dispose() }
}

try {
    Invoke-Fixture ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'FirewallPolicy.ps1')))
    Invoke-Fixture @'
$ErrorActionPreference = 'Stop'
$global:enabled = $true
$global:negated = $false
$global:reads = 0
function Get-NetFirewallProfile {
    param($PolicyStore)
    if ($PolicyStore -ne 'ActiveStore') { throw 'Incorrect profile store.' }
    $global:reads++
    foreach ($name in 'Domain','Private','Public') {
        [pscustomobject]@{Name=$name;Enabled=$enabled;AllowLocalFirewallRules='True'}
    }
}
function Get-NetFirewallRule {
    param($PolicyStore,$Name)
    if ($PolicyStore -ne 'ActiveStore' -or $Name -ne 'Guard-Fixture') { throw 'Incorrect rule query.' }
    [pscustomobject]@{Name='Guard-Fixture';Enabled='True';Action='Block';Direction='Outbound';Profile='Any';
       PolicyStoreSourceType='Local';PolicyStoreSource='PersistentStore';EdgeTraversalPolicy='Block';
       PrimaryStatus='OK';EnforcementStatus='Enforced'}
}
function Get-FixtureFilter {
    process {
        [pscustomobject]@{InstanceID=$_.Name;IsNegated=$negated;Program='D:\Fixture\agent.exe';Package='Any';
            LocalAddress='Any';RemoteAddress='Any';InterfaceAlias='Fixture Ethernet';InterfaceType='Any';Service='Any';
            Protocol='Any';LocalPort='Any';RemotePort='Any';IcmpType='Any';DynamicTarget='Any';
            Authentication='NotRequired';Encryption='NotRequired';OverrideBlockRules='False';
            LocalUser='Any';RemoteUser='Any';RemoteMachine='Any'}
    }
}
foreach ($family in 'Application','Address','Interface','InterfaceType','Port','Security','Service') {
    Set-Item -LiteralPath ('function:global:Get-NetFirewall'+$family+'Filter') -Value ${function:Get-FixtureFilter}
}
'@
    $arrays = [object[]]::new(6)
    $arrays[0] = [string[]]@('Guard-Fixture')
    $arrays[1] = [string[]]@('Fixture Ethernet')
    $arrays[2] = [string[]]@('D:\Fixture\agent.exe')
    $arrays[3] = [string[]]@('')
    $arrays[4] = [string[]]@('')
    $arrays[5] = [bool[]]@($true)
    $payload = [byte[]]$pack.Invoke($null, $arrays)
    $argsForVerify = [object[]]::new(3)
    $argsForVerify[0] = $session
    $argsForVerify[1] = [byte]3
    $argsForVerify[2] = $payload
    if (-not $verify.Invoke($null, $argsForVerify)) { throw 'Valid complete coverage was rejected.' }
    Invoke-Fixture '$global:negated = $true'
    $denied = $false
    try { $null = $verify.Invoke($null, $argsForVerify) } catch {
        $denied = $_.Exception.ToString() -like '*unambiguous associated filter*' -and (Test-WorkerRejection $_.Exception)
    }
    if (-not $denied) { throw 'A second request did not recheck a newly negated association.' }
    Invoke-Fixture '$global:negated = $false; $global:enabled = $false'
    $argsForVerify[1] = [byte]2
    $argsForVerify[2] = [byte[]]@()
    $denied = $false
    try { $null = $verify.Invoke($null, $argsForVerify) } catch {
        $denied = $_.Exception.ToString() -like '*must be enabled*' -and (Test-WorkerRejection $_.Exception)
    }
    if (-not $denied -or (Invoke-Fixture '$global:reads') -ne 3) { throw 'A changed profile was not freshly rejected.' }
    $argsForVerify[1] = [byte]3
    $argsForVerify[2] = [byte[]]($payload + [byte]0)
    Invoke-Fixture '$global:enabled = $true'
    $denied = $false
    try { $null = $verify.Invoke($null, $argsForVerify) } catch {
        $denied = $_.Exception.ToString() -like '*InvalidDataException*'
    }
    if (-not $denied) { throw 'The coverage decoder accepted trailing bytes.' }
    $argsForVerify[1] = [byte]5
    $argsForVerify[2] = $payload
    Invoke-Fixture '$script:GuardVerifiedRuleMap = $null'
    $cold = $false
    try { $null = $verify.Invoke($null, $argsForVerify) } catch {
        $cold = $_.Exception.ToString() -like '*No full verified rule mapping*' -and !(Test-WorkerRejection $_.Exception)
    }
    if (!$cold) { throw 'Missing worker context must be eligible for a full check.' }
    if ($type::Ready() -or $type::TryProfiles()) { throw 'A non-installed host was accepted as a prepared reader client.' }
    'PASS prepared firewall reader: complete coverage, fresh negation, fresh profiles, strict payload, untrusted host.'
} finally { $session.Dispose() }

# An in-flight monitor read must return control to the job owner on a stop request.
$pipeName = 'GuardMonitorStopFixture-' + [guid]::NewGuid().ToString('N')
$pipeOptions = [IO.Pipes.PipeOptions]::Asynchronous
$server = [IO.Pipes.NamedPipeServerStream]::new($pipeName, 'InOut', 1, 'Byte', $pipeOptions)
$client = [IO.Pipes.NamedPipeClientStream]::new('.', $pipeName, 'InOut', $pipeOptions)
try {
    $connection = $server.BeginWaitForConnection($null, $null)
    $client.Connect(3000)
    $server.EndWaitForConnection($connection)
    $transfer = $type.GetMethod('Transfer', $flags)
    $waitArgs = [object[]]@($client, [byte[]]::new(49), $false, [Diagnostics.Stopwatch]::StartNew(), 3000, [Func[bool]]{ $true })
    $cancelled = $false
    try { $null = $transfer.Invoke($null, $waitArgs) }
    catch { $cancelled = $_.Exception.GetBaseException() -is [OperationCanceledException] }
    if (!$cancelled) { throw 'An incomplete monitor reply did not yield to the verified stop request.' }
    'PASS an in-flight monitor read cannot supply coverage after a stop request.'
} finally { $server.Dispose(); $client.Dispose() }

# Run the production process-creation method from a launcher which exits immediately.
# Both executables are inert fixtures. No installed Guard, firewall, or Claude is invoked.
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('GuardDispatchFixture-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($scratch)
$fixture = Join-Path $scratch 'DispatchFixture.exe'
try {
    Add-Type -OutputType ConsoleApplication -OutputAssembly $fixture -TypeDefinition @'
using System;
using System.IO;
using System.Reflection;
using System.Threading;
public static class DispatchFixture
{
    public static int Main(string[] args)
    {
        string exe = Assembly.GetExecutingAssembly().Location;
        string dir = Path.GetDirectoryName(exe);
        string lockFile = Path.Combine(dir, "inheritable-handle");
        if (args.Length == 2 && args[0] == "--dispatch")
        {
            Environment.SetEnvironmentVariable("GUARD_FIXTURE_PRIVATE_VALUE", "inert-test-marker");
            var type = Assembly.LoadFrom(args[1]).GetType("ClaudeGuardNative.PreparedFirewallReader", true);
            using (var file = new FileStream(lockFile, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Inheritable))
                type.GetMethod("Dispatch", BindingFlags.Static | BindingFlags.NonPublic).Invoke(null, new object[] { exe });
            return 0;
        }
        if (args.Length != 1 || args[0] != "--prewarm-worker") return 2;
        Thread.Sleep(350);
        try
        {
            if (Environment.GetEnvironmentVariable("GUARD_FIXTURE_PRIVATE_VALUE") != null ||
                !String.Equals(Environment.CurrentDirectory, dir, StringComparison.OrdinalIgnoreCase) ||
                Environment.GetEnvironmentVariable("TMPDIR") != Path.GetTempPath()) throw new InvalidOperationException();
            using (File.Open(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {}
            File.WriteAllText(Path.Combine(dir, "result"), "passed");
        }
        catch (Exception error) { File.WriteAllText(Path.Combine(dir, "result"), error.GetType().Name); }
        return 0;
    }
}
'@
    & $fixture --dispatch $assembly.Location
    if ($LASTEXITCODE) { throw "Disposable launcher exited with $LASTEXITCODE." }
    $receipt = Join-Path $scratch 'result'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($receipt) -and $clock.Elapsed.TotalSeconds -lt 8) { Start-Sleep -Milliseconds 60 }
    if (-not [IO.File]::Exists($receipt) -or [IO.File]::ReadAllText($receipt) -cne 'passed') {
        throw 'A short-lived caller did not dispatch an isolated worker with the required environment and handles.'
    }
    'PASS short-lived dispatch: worker started, private environment and inheritable file handle excluded, temp and cwd verified.'
} finally {
    foreach ($leaf in 'result','inheritable-handle','DispatchFixture.exe') {
        $file = Join-Path $scratch $leaf
        if ([IO.File]::Exists($file)) {
            for ($attempt = 0; $attempt -lt 20; $attempt++) {
                try { [IO.File]::Delete($file); break }
                catch [IO.IOException] { if ($attempt -eq 19) { throw }; Start-Sleep -Milliseconds 60 }
            }
        }
    }
    [IO.Directory]::Delete($scratch, $false)
}
