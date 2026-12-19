$srcCode=@'
using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Reflection;
using ClaudeGuardNative;
public static class TestClock {
    public static ExitPolicy Policy() {
        var p=ExitPolicy.CreateDefault();
        p.Enabled=true;
        p.AllowedIpv4s=new [] { "203.0.113.6" };
        return p;
    }
    public static ExitProbeResult Verified(){
        return new ExitProbeResult { Ok=true,PolicyAllowed=true,Country="SG",Ip="203.0.113.6",Attempts=1,AttemptStartedTicks=Stopwatch.GetTimestamp() };
    }
    public static SessionProtection Monitor() {
        Func<long> clock=Stopwatch.GetTimestamp;
        Func<CancellationToken,Task<ExitProbeResult>> sample=delegate(CancellationToken token){return Task.FromResult(Verified());};
        Action stop=delegate {};
        return (SessionProtection)Activator.CreateInstance(typeof(SessionProtection),BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{clock,sample,stop},null);
    }
}
'@
$compiler=[Microsoft.CSharp.CSharpCodeProvider]::new()
try {
    $opt=[CodeDom.Compiler.CompilerParameters]::new()
    $opt.GenerateInMemory=$true
    $opt.TreatWarningsAsErrors=$true
    foreach($dll in 'System.dll','System.Core.dll',$a.Location,[PowerShell].Assembly.Location) {
        $null=$opt.ReferencedAssemblies.Add($dll)
    }
    $res=$compiler.CompileAssemblyFromSource($opt,[string[]]@($srcCode))
    if($res.Errors.HasErrors){throw ($res.Errors|Out-String)}
    $null=$res.CompiledAssembly
} finally { $compiler.Dispose() }
