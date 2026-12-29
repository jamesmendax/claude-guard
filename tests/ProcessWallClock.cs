// Observe the production coordinator with the real monotonic clock and the
// two recorded Windows delays. No process provider or product entry point.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;

internal sealed class ProcessWallClock
{
    private const BindingFlags Flags=BindingFlags.NonPublic|BindingFlags.Public|BindingFlags.Instance;
    private readonly int delay;
    private readonly bool refreshed;
    private readonly object reader;
    private readonly ManualResetEvent discarded=new ManualResetEvent(false);
    private readonly ManualResetEvent called=new ManualResetEvent(false);
    private long first, rescued, returned;
    private int calls, backups;
    public ProcessWallClock(Assembly asm, int milliseconds, bool refresh)
    {
        delay=milliseconds; refreshed=refresh;
        Type type=asm.GetType("ClaudeGuardNative.ProcessReadCoordinator"+(char)96+"1",true)
            .MakeGenericType(typeof(string));
        reader=Activator.CreateInstance(type,Flags,null,new object[]{
            (Func<string>)Primary,(Func<string>)Alternate,null,null,(Func<long>)Stopwatch.GetTimestamp,
            Stopwatch.Frequency,(Action<string,string>)Observe},null);
    }
    static long Elapsed(long from, long to)
    {
        return (to-from)*1000L/Stopwatch.Frequency;
    }
    private string Primary()
    {
        int number=Interlocked.Increment(ref calls);
        if(number==1)
        {
            first=Stopwatch.GetTimestamp();
            called.Set();
            Thread.Sleep(delay);
            returned=Stopwatch.GetTimestamp();
            return "never-use";
        }
        return "fresh-primary";
    }
    private string Alternate()
    {
        if(Interlocked.Increment(ref backups)==1) rescued=Stopwatch.GetTimestamp();
        Thread.Sleep(20);
        return "fresh-alternate";
    }
    private void Observe(string label,string record)
    {
        if(label=="Inventory.Census.DiscardLate"&&record.Contains("query=1 "))discarded.Set();
    }
    private object Call(string method, params object[] args)
    {
        return reader.GetType().GetMethod(method,Flags).Invoke(reader,args);
    }
    private void Run()
    {
        int polls=0;
        long start=Stopwatch.GetTimestamp();
        try {
            Call("Begin",start,refreshed);
            if(!called.WaitOne(5000))throw new Exception("Primary thread not scheduled");
            while(!(bool)Call("WaitForSlice",start)){}
            if((string)Call("Receive",start)!="fresh-alternate")throw new Exception("Wrong winner");
            long elapsed=Elapsed(start,Stopwatch.GetTimestamp());
            if(elapsed>=20000||Elapsed(start,rescued)<2000)throw new Exception("Rescue timing");
            while(!discarded.WaitOne(1000)){
                long t=Stopwatch.GetTimestamp();
                if(Elapsed(start,t)>45000)throw new Exception("Orphaned request");
                Call("Begin",t,false);
                while(!(bool)Call("WaitForSlice",t)){}
                string answer=(string)Call("Receive",t);
                if(answer!="fresh-alternate"&&answer!="fresh-primary")throw new Exception("Late result reused");
                polls++;
            }
            if(polls<5||backups<5||Elapsed(first,returned)<delay-15)throw new Exception("Missing overlapping polls");
            long last=Stopwatch.GetTimestamp();
            Call("Begin",last,false);
            while(!(bool)Call("WaitForSlice",last)){}
            if((string)Call("Receive",last)!="fresh-primary")throw new Exception("Primary did not recover");
            Console.WriteLine("PASS delayMs="+delay+" observedMs="+Elapsed(first,returned)+
                " freshMs="+elapsed+" extraPolls="+polls+" staleDiscarded=1 primaryRestored=1");
        } finally { ((IDisposable)reader).Dispose(); }
    }
    static int Main(string[] args)
    {
        try {
            var a=Assembly.Load(File.ReadAllBytes(args[0]));
            if(a.GetName().Version.ToString()!="2.1.33.0")return 2;
            new ProcessWallClock(a,30230,false).Run();
            new ProcessWallClock(a,25197,true).Run();
            return 0;
        }catch(Exception ex){Console.Error.WriteLine(ex.GetBaseException().Message);return 1;}
    }
}
