# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
# Windows PowerShell 5.1. A never-completing transport and a Windows job holding
# a task-owned, inert, sleeping process. No connections, settings or user apps.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
foreach ($folder in @([IO.Path]::GetTempPath(), $env:TEMP, $env:TMP)) {
    if ($folder -notmatch '^[A-Za-z]:\\' -or ![IO.Directory]::Exists($folder) -or
        ([IO.DirectoryInfo]::new($folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Use existing local temporary directories without redirection.'
    }
}
$folder=Join-Path $env:TEMP ('GuardDeadline-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $folder
$client=Join-Path $folder 'Sleeper.exe'
$imports=@()
$classes=foreach($file in 'CliWorkspace.cs','ExitProbe.cs','CliProcessJob.cs','SessionProtection.cs'){
   $text=[IO.File]::ReadAllText((Join-Path $PSScriptRoot $file))
   $pos=$text.IndexOf('namespace ClaudeGuardNative')
   $imports+=$text.Substring(0,$pos) -split '\r?\n'|Where-Object {$_ -match '^using '}
   $text.Substring($pos)
}
$check=@'
namespace ClaudeGuardNative
{
    public static class RealDeadlineFixture
    {
        public static string Run(string app, string cwd, int mode)
        {
            const string binding="8f3a53aa-24b4-4193-81bf-fb1cbaac0325";
            var policy=ExitPolicy.CreateDefault();
            policy.Enabled=true;
            policy.AllowedIpv4s=new[]{"203.0.113.6"};
            var clock=new Stopwatch();
            using (var job=new CliProcessJob())
            {
                job.StartSuspended(app,"",cwd,false);
                var pending=new TaskCompletionSource<ExitProbeResult>();
                int sampleCount=0;
                long cut=-1;
                Func<CancellationToken,Task<ExitProbeResult>> send = delegate(CancellationToken token) {
                    token.Register(delegate { pending.TrySetCanceled(); });
                    int n=Interlocked.Increment(ref sampleCount);
                    if(mode==0)return pending.Task;
                    bool mismatch=mode==1;
                    long start=Stopwatch.GetTimestamp();
                    if(mode==3 && n==1)
                    {
                        // Two six-second timeouts with a half-second gap after each.
                        Thread.Sleep(13000);
                        start=Stopwatch.GetTimestamp();
                        Thread.Sleep(1850);
                    }
                    return Task.FromResult(new ExitProbeResult {
                        Ok=true,PolicyAllowed=!mismatch,Country="JP",Ip=mismatch?"203.0.113.9":"203.0.113.6",
                        Attempts=mode==3 && n==1 ? 3 : 1, AttemptStartedTicks=start
                    });
                };
                using(var protection=new SessionProtection(Stopwatch.GetTimestamp,send,delegate {
                    cut=clock.ElapsedMilliseconds;
                    job.CutOff();
                }))
                {
                    clock.Start();
                    long initial=Stopwatch.GetTimestamp();
                    if(mode>=4)protection.ArmFirewallSegments(initial,initial);
                    protection.Start(job,policy,"192.0.2.8",7,binding,
                        new ExitProbeResult { Ok=true,PolicyAllowed=true,Ip="203.0.113.6",Country="JP",AttemptStartedTicks=initial },initial);
                    protection.EnsureHealthy();
   if(mode>=4) protection.MarkLive();
                    job.Resume();
                    int recovered=0;
                    long verifying=0;
   while (clock.ElapsedMilliseconds<(mode>=4?47500:32500) && !job.Root.WaitForExit(40))
                    {
                        if(mode!=2 && protection.Failure==null)
                        {
                            try { protection.ConfirmLocal(Stopwatch.GetTimestamp(),"192.0.2.8",7,binding,false); }
                            catch(InvalidOperationException){if(protection.Failure==null)throw;}
                        }
                        if(mode>=4 && protection.Failure==null && clock.ElapsedMilliseconds>1000 && recovered==0 && mode==5 && clock.ElapsedMilliseconds>=41000)
                        {
                            protection.ConfirmFirewallSegment(1,verifying);
                            recovered=1;
                        }
                        if(mode>=4 && protection.Failure==null && clock.ElapsedMilliseconds>=17000 && verifying==0)
    {
     protection.ConfirmFirewallSegment(2,Stopwatch.GetTimestamp());
     verifying=Stopwatch.GetTimestamp();
     protection.BeginFirewallRead(1);
    }
                        if(mode==5 && clock.ElapsedMilliseconds>42400)break;
                        if(mode==3 && protection.LastVerified.Attempts==3)recovered=1;
                        if(mode==3 && clock.ElapsedMilliseconds>21000)break;
                    }
                    long elapsed=clock.ElapsedMilliseconds;
                    bool live=!job.Root.HasExited;
                    if (mode==3 || mode==5)
                    {
                        if(!live || recovered!=1 || cut>=0 || protection.Failure!=null)throw new Exception("Recovered session was stopped.");
                    }
                    else
                    {
                        if(live || cut<0 || elapsed>=(mode==4?47000:32000) || protection.Failure==null || protection.CutoffFailed)
                            throw new Exception("Shutdown missed the deadline or has no proof.");
                        if(mode==1 && (elapsed>5200 || sampleCount!=1))throw new Exception("Mismatch was retried.");
                        if(mode==0 && !protection.ProtectionTrip.StartsWith("ExitExpired "))throw new Exception("Wrong remote timeout");
                        if(mode==4 && !protection.ProtectionTrip.StartsWith("Firewall1Expired "))throw new Exception("Wrong firewall group");
                        if(mode!=1 && cut<(mode==4?44950:29950))throw new Exception("Premature expiration.");
                    }
                    job.StopAndConfirm(1200);
                    return String.Format("PASS {0}  stop requested {1} ms  observed {2} ms  calls {3}  recovered {4}  active after cleanup {5}",
                        new[]{"remote stall","exit mismatch","local stall","healthy recovery","firewall group one stall","slow firewall recovery"}[mode],cut,elapsed,sampleCount,recovered,job.GetActiveProcessCount());
                }
            }
        }
        public static string[] All(string exe,string folder)
        {
            var cases=new Task<string>[6];
            for(int i=0;i<6;i++)
            {
                int mode=i;
                cases[i]=Task.Factory.StartNew(()=>Run(exe,folder,mode),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
            }
            Task.WaitAll(cases);
            return Array.ConvertAll(cases,x=>x.Result);
        }
    }
}
'@
try {
    Add-Type -TypeDefinition 'public static class InertGuardFixture { public static void Main() { System.Threading.Thread.Sleep(55000); } }' -OutputAssembly $client -OutputType WindowsApplication
    $units=(($imports|Sort-Object -Unique) -join [Environment]::NewLine)+[Environment]::NewLine+($classes -join [Environment]::NewLine)+[Environment]::NewLine+$check
    Add-Type -TypeDefinition $units -ReferencedAssemblies System.dll,System.Core.dll,System.Web.Extensions.dll
    [ClaudeGuardNative.RealDeadlineFixture]::All($client,$folder)
} finally {
    if((Test-Path -LiteralPath $client) -and (Get-Item -LiteralPath $client).Directory.FullName -ceq $folder){Remove-Item -LiteralPath $client -Force}
    if((Get-Item -LiteralPath $folder).Parent.FullName.TrimEnd('\') -ieq $env:TEMP.TrimEnd('\')){[IO.Directory]::Delete($folder,$false)}
}
