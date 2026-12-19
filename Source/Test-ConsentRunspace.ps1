#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

# Compile the production reader unchanged with stand-ins for its Windows dependencies.
$program = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Program.cs'))
$reader = [regex]::Match($program, '(?ms)^        internal sealed class ApprovedFirewallChecks\b.*?^        \}').Value
if (-not $reader) { throw 'Could not find ApprovedFirewallChecks in Program.cs.' }
$source = @'
using System;
using System.Collections.ObjectModel;
using System.Diagnostics;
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
        state.Commands.Add(new SessionStateFunctionEntry("Test-GuardAnthropicSignature",
            @"param([string]$Path)
if ($Path -eq 'DoNotTrust') { throw 'Synthetic provider fault.' }
$script:GuardSignatureCache[$Path] = @{ Revision = 'receipt'; Valid = $true }
$true"));
        runspace = RunspaceFactory.CreateRunspace(state);
        runspace.Open();
        return runspace;
    }

    private static string ReadResource(string name)
    {
        Require(name == "NativeGuard.ps1", "The reader requested an unexpected script.");
        return @"param([string]$Mode)
if ($Mode -cne 'VerifyFirewall') { throw 'Unexpected verification mode.' }
if ($GuardApprovedSignatureCache -isnot [hashtable]) { throw 'Missing private signature cache.' }
if ($fixture.Reads -eq 0 -and $GuardApprovedSignatureCache.Count) { throw 'Signatures crossed reader boundaries.' }
if ($fixture.Reads -gt 0 -and $GuardApprovedSignatureCache.MockFile -ne $fixture.Reads) { throw 'Reader lost its private signature state.' }
$fixture.Reads++
$GuardApprovedSignatureCache.MockFile = $fixture.Reads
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
        Fixture.NewProgram = Fixture.Denied = false;
        Fixture.Reads = 0;
        using (var fresh = new ApprovedFirewallChecks())
            Require(fresh.Read() == Fixture.Proof && opens == 2 && Fixture.Reads == 1, "A new reader reused the previous reader state.");
        using (var reader = new ApprovedFirewallChecks())
        {
            var flags = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
            var renew = typeof(ApprovedFirewallChecks).GetMethod("RefreshSignatures", flags);
            var newSet = renew.Invoke(reader, new object[] { new string[] { "One", "Two" } });
            Require(newSet != null, "The isolated renewal failed.");
            var files = (System.Collections.Hashtable)newSet.GetType().GetField("Files", flags).GetValue(newSet);
            Require(files.Count == 2 && files.ContainsKey("One") && files.ContainsKey("Two") && !files.ContainsKey("MockFile"),
                "The renewal did not rebuild each requested file from scratch.");
            var bad = renew.Invoke(reader, new object[] { new string[] { "One", "DoNotTrust" } });
            Require(bad == null && Fixture.Reads == 1, "A failed or incomplete renewal returned usable evidence.");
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
'PASS Each request rechecked coverage. A fresh reader inherited no signatures. Renewal used a private runspace and rejected an incomplete result.'
