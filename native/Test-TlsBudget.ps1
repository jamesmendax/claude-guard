# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
# Exercise the production attempt loop and handshake deadline in memory. Only
# its transport boundaries are replaced. This test never resolves a host or connects.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
foreach ($folder in @([IO.Path]::GetTempPath(), $env:TEMP, $env:TMP)) {
    if ($folder -notmatch '^[A-Za-z]:\\' -or ![IO.Directory]::Exists($folder) -or
        ([IO.DirectoryInfo]::new($folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Use existing local temporary directories without redirection.'
    }
}
$code=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ExitProbe.cs'))
function Set-TransportBoundary([string]$Pattern,[string]$Value) {
    if(([regex]::Matches($script:code,$Pattern)).Count -ne 1){ throw "Unexpected test boundary $Pattern" }
    $script:code=[regex]::Replace($script:code,$Pattern,$Value)
}
Set-TransportBoundary 'remoteIp = ResolveIpv4\([^;]+\);' 'timing.Ordinal = timing.Count = 1;'
Set-TransportBoundary 'Task connect = Task.Factory.FromAsync\([^;]+;' 'Task connect = Task.FromResult(true);'
Set-TransportBoundary 'new NetworkStream\(socket, false\)' 'new MemoryStream()'
Set-TransportBoundary 'SslStream tls = null;' 'TestHandshake tls = null;'
Set-TransportBoundary 'tls = new SslStream\(' 'tls = new TestHandshake('
Set-TransportBoundary 'string rawHttp = ReadBoundedAscii\(tls, MaxResponseBytes\);' 'string rawHttp = TestHandshake.Reply();'
if($code -match '\bsocket\.(BeginConnect|Connect)\('){ throw 'Test transport unexpectedly retained a connection.' }
$code+=@'
namespace ClaudeGuardNative
{
    public sealed class TestHandshake : IDisposable
    {
        private readonly RemoteCertificateValidationCallback check;
        private static int count, writes, delayed, rejected;
        private static TaskCompletionSource<bool> blocked;
        internal bool IsAuthenticated, IsEncrypted;
        internal int ReadTimeout, WriteTimeout;
        internal TestHandshake(Stream s, bool leaveOpen, RemoteCertificateValidationCallback callback) { check = callback; }
        internal Task AuthenticateAsClientAsync(string host, X509CertificateCollection chain, SslProtocols protocol, bool revocation)
        {
            int attempt = Interlocked.Increment(ref count);
            if (!revocation || protocol != SslProtocols.Tls12) throw new AuthenticationException("Weakened verification.");
            if (attempt <= delayed) return blocked.Task;
            if (!check(this,null,null,attempt == rejected ? SslPolicyErrors.RemoteCertificateNameMismatch : SslPolicyErrors.None))
                throw new AuthenticationException("Untrusted test certificate.");
            IsEncrypted = IsAuthenticated = true;
            return Task.FromResult(true);
        }
        internal void Write(byte[] request, int offset, int length)
        {
            Interlocked.Increment(ref writes);
            if (!IsEncrypted || !IsAuthenticated) throw new Exception("HTTP issued before authentication.");
        }
        internal void Flush() { }
        public void Dispose() { }
        internal static string Reply() { return "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nip=192.0.2.42\nloc=JP\n"; }
        public static string Run(int stalls, int refusal)
        {
            count = writes = 0; delayed = stalls; rejected = refusal;
            blocked = new TaskCompletionSource<bool>();
            ExitPolicy policy = ExitPolicy.CreateDefault();
            policy.Enabled = true;
            policy.AllowedIpv4s = new [] {"192.0.2.42"};
            policy.AllowedCountries = new [] {"JP"};
            var core = typeof(ExitProbe).GetMethod("CheckWithPolicyCore", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            var watch = Stopwatch.StartNew();
            var reply = (ExitProbeResult)core.Invoke(null,new object[]{policy,1000,true,null,60,null,0,null,true,CancellationToken.None});
            blocked.TrySetResult(true);
            Thread.Sleep(75);
            if (stalls >= 3)
            {
                if (reply.PolicyAllowed || writes != 0 || count != 3 || watch.ElapsedMilliseconds > 4900)
                    throw new Exception("Unbounded or incorrectly accepted stalled probes.");
            }
            else if (refusal > 0)
            {
                if (reply.PolicyAllowed || writes != 0 || count != refusal || reply.FailureReason != "Certificate")
                    throw new Exception("A rejected certificate was not terminal.");
            }
            else if (!reply.Ok || !reply.PolicyAllowed || count != stalls+1 || writes != 1 || watch.ElapsedMilliseconds > 4000)
                throw new Exception("Blocked attempt interfered with the fresh request: " + reply.AttemptHistory);
            return "PASS " + reply.AttemptHistory + " in " + watch.ElapsedMilliseconds + " ms, HTTP writes " + writes;
        }
    }
}
'@
Add-Type -TypeDefinition $code -ReferencedAssemblies 'System.dll','System.Core.dll','System.Web.Extensions.dll'
[ClaudeGuardNative.TestHandshake]::Run(0,0)
[ClaudeGuardNative.TestHandshake]::Run(1,0)
[ClaudeGuardNative.TestHandshake]::Run(2,0)
[ClaudeGuardNative.TestHandshake]::Run(3,0)
[ClaudeGuardNative.TestHandshake]::Run(0,1)
[ClaudeGuardNative.TestHandshake]::Run(1,2)

