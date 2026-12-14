#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

# Compile the production reader unchanged with stand-ins for its Windows dependencies.
$program = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Program.cs'))
$reader = [regex]::Match($program, '(?ms)^        internal sealed class ApprovedFirewallChecks\b.*?^        \}').Value
if (-not $reader) { throw 'Could not find ApprovedFirewallChecks in Program.cs.' }
$source = @'
using System;
using System.Collections.ObjectModel;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;

public sealed class ConsentRunspaceFixture
{
    public string Proof { get; set; }
    public bool Denied { get; set; }
    public bool NewProgram { get; set; }
    public int Reads { get; set; }

    private static readonly ConsentRunspaceFixture Fixture = new ConsentRunspaceFixture();
    private static Runspace runspace;
    private static int opens;

    private static string WindowsModuleRoot() { return "fixture"; }

    private static Runspace OpenWindowsChecksRunspace(string moduleRoot)
    {
        Require(moduleRoot == "fixture", "The reader used an unexpected module root.");
        opens++;
        InitialSessionState state = InitialSessionState.CreateDefault2();
        state.Variables.Add(new SessionStateVariableEntry("PSModuleAutoLoadingPreference", "None", ""));
        state.Variables.Add(new SessionStateVariableEntry("fixture", Fixture, ""));
        runspace = RunspaceFactory.CreateRunspace(state);
        runspace.Open();
        return runspace;
    }

    private static string ReadResource(string name)
    {
        Require(name == "NativeGuard.ps1", "The reader requested an unexpected script.");
        return @"param([string]$Mode)
if ($Mode -cne 'VerifyFirewall') { throw 'Unexpected verification mode.' }
$fixture.Reads++
[pscustomobject]@{
    Ok = -not $fixture.Denied
    FirewallProof = $fixture.Proof
    NewProgramCoverageMissing = $fixture.NewProgram
    Message = 'Fixture policy failure.'
}";
    }

    private static Collection<PSObject> Invoke(PowerShell shell)
    {
        var values = shell.Invoke();
        if (shell.HadErrors) throw new InvalidOperationException(shell.Streams.Error[0].ToString());
        return values;
    }

    private sealed class GuardResult
    {
        public bool Ok;
        public string FirewallProof;
        public bool NewProgramCoverageMissing;
        public string Message;
    }

    private static class FirewallVerification
    {
        internal const string NewProgramNeedsCoverage = "new-program-needs-coverage";
    }

    private static GuardResult ReadResult(PSObject value)
    {
        return new GuardResult
        {
            Ok = (bool)value.Properties["Ok"].Value,
            FirewallProof = (string)value.Properties["FirewallProof"].Value,
            NewProgramCoverageMissing = (bool)value.Properties["NewProgramCoverageMissing"].Value,
            Message = (string)value.Properties["Message"].Value
        };
    }

// ApprovedFirewallChecks

    public static void Run()
    {
        using (var reader = new ApprovedFirewallChecks())
        {
            Require(opens == 0, "The reader opened its runspace eagerly.");
            Fixture.Proof = new string('a', 64);
            Require(reader.Read() == Fixture.Proof, "The first request returned the wrong proof.");
            Fixture.Proof = new string('b', 64);
            Require(reader.Read() == Fixture.Proof, "The second request returned stale proof.");
            Fixture.Denied = true;
            try
            {
                reader.Read();
                throw new Exception("The failed request returned an earlier proof.");
            }
            catch (InvalidOperationException error)
            {
                Require(error.Message == "Fixture policy failure.", "The failed request returned the wrong error.");
            }
            Fixture.NewProgram = true;
            Require(reader.Read() == FirewallVerification.NewProgramNeedsCoverage,
                "The reader did not return a negative result for a missing new program.");
            Require(opens == 1 && Fixture.Reads == 4, "The reader did not run every check in its one runspace.");
            reader.Dispose();
            Require(runspace.RunspaceStateInfo.State == RunspaceState.Closed, "Disposing left the fixture runspace open.");
            try
            {
                reader.Read();
                throw new Exception("The disposed reader accepted a new request.");
            }
            catch (ObjectDisposedException) { }
            Require(opens == 1 && Fixture.Reads == 4, "A disposed reader performed more work.");
        }
    }

    private static void Require(bool condition, string error)
    {
        if (!condition) throw new InvalidOperationException(error);
    }
}
'@
$source = $source.Replace('// ApprovedFirewallChecks', $reader)
Add-Type -TypeDefinition $source -ReferencedAssemblies ([System.Management.Automation.PowerShell].Assembly.Location)
[ConsentRunspaceFixture]::Run()
'PASS: One runspace handled four fresh requests, reported missing new coverage, and rejected a read after disposal.'
