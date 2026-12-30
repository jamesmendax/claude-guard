using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq.Expressions;
using System.Net;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

// The real SessionProtection thread and ExitProbe retries run on a simulated
// monotonic clock. There is no job or client. The transport is a test delegate.
// All times are milliseconds from the preceding valid sample's start.
internal sealed class ExitRecovery
{
    const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;
    readonly Type guard, result, rules, transport;
    readonly bool proposed;
    readonly ManualResetEventSlim waiting = new ManualResetEventSlim();
    readonly ManualResetEventSlim proceed = new ManualResetEventSlim();
    object active;
    long revision;
    int recoveryCount, openingCount, receiptOrigin;
    bool Prior { get { return test != "firstRound"; } }
    bool Grant { get { return !new HashSet<string>{"noNotifications","changedBefore","firstRound","localOld",
        "finalChange","lateFinal","independent","certificate","foreign","binding","unpublished","finalGood","unmonitored","hungOld",
        "partial","httpStatus","lateRecognized","partialIndependent","partialFinal","nonUnique","noSecond",
        "invalidFinal","rulesOld","mainChange","mixedVerdict"}.Contains(test); } }
    bool Field { get { return test.StartsWith("field", StringComparison.Ordinal); } }
    bool Baseline { get { return test == "fieldPrevious"; } }
    bool GoodRetry { get { return test=="fieldReplied" || FieldShift!=0; } }
    int FieldShift { get { return test=="fieldNewBudget" || test=="fieldLastSlot"?1788:0; } }
    bool LongRun { get { return Field || test=="blackout"; } }
    bool Stalled { get { return test=="earlyHang" || test=="hung" || test=="late" ||
        test=="duringEvent" || test=="lostRules" || test=="lostBinding" ||
        test=="staleFirst" || test=="staleSecond" || test=="staleLocal" || test=="ambiguous"; } }
    object round, primaryRound;
    int delayedCount, primaryProbeThread, primaryRetryReleased;
    bool AtRetry(int n)
    {
        return RetryPublished(Volatile.Read(ref round), n);
    }

    static bool RetryPublished(object r, int n)
    {
        if (r == null) return false;
        var frame = r.GetType().GetField("Current",Hidden).GetValue(r);
        return frame != null && (int)frame.GetType().GetField("Number",Hidden).GetValue(frame)==n &&
            (string)frame.GetType().GetField("Stage",Hidden).GetValue(frame)=="Retry";
    }

    // Use observed starts and failures up to the last captured miss. All
    // subsequent responses are explicitly controlled scenarios, not history.
    object FieldPrimary(int n, object progress, Action<IPAddress,Task> pending)
    {
        Check(Position()==(n==1?7018:n==2?13533+FieldShift:20058+FieldShift), "Observed primary start "+Position());
        if(n==1) {
            var type=progress.GetType();
            Advance(12306);
            type.GetMethod("Enter",Hidden).Invoke(progress,new object[]{"HTTP"});
            int budget=(int)type.GetMethod("OpenResponse",Hidden).Invoke(progress,new object[]{712});
            Check(Math.Abs(budget-(Baseline?1212:3000))<=2,"Response window "+budget);
            Advance(13533+FieldShift); first.Set();
            return Missing("HTTP","Timeout",6501+FieldShift);
        }
        if(n==2) {
            Advance(19544+FieldShift); second.Set();
            return Missing("TLS","Timeout",6009);
        }
        Advance(20126+FieldShift);
        progress.GetType().GetMethod("Enter",Hidden).Invoke(progress,new object[]{"TLS"});
        var handshake=new TaskCompletionSource<bool>();
        pending(endpoint,handshake.Task);
        Advance(20243+FieldShift);
        Check(independent.Wait(1800),"Missing observed fallback");
        Advance(25129+FieldShift); handshake.SetResult(true); third.Set();
        return Missing("TLS","Transport",5070);
    }

    object LongResponse(int i, CancellationToken cancel)
    {
        if (Baseline || i<8) {
            if (i==6 && GoodRetry) {
                Advance(receiptOrigin+1917);
                return Reply(1917,true);
            }
            if (i==6 && test=="fieldConflict") {
                Advance(receiptOrigin+1250);
                return Reply(1250,false);
            }
            if (i==6 && test=="fieldEvent") {
                Change();
                return Reply(300,true);
            }
            int spent=i==1?5053:i==2?5040:5001;
            Advance(receiptOrigin+spent);
            return Missing("TLS","Transport",spent);
        }
        if (test=="fieldLast") {
            Advance(89999);
            return Reply(89999-receiptOrigin,true);
        }
        waiting.Set();
        Check(proceed.Wait(2800,cancel),"No hard cutoff");
        return Reply(90000-receiptOrigin,true);
    }

    void DriveLong(long before)
    {
        int stop=Baseline?2:test=="fieldConflict" || GoodRetry || test=="fieldEvent"?6:8;
        delayedCount=stop;
        for(int n=1;n<stop;n++) {
            int attempt=n;
            Check(SpinWait.SpinUntil(()=>AtRetry(attempt) || cutoffs!=0,2300),"Missing attempt "+n);
            Check(cutoffs==0 && recoveryCount==n && (long)Read(active,"Sequence")==before,"Spurious renewal");
            int last=receiptOrigin;
            int due=Baseline?36639:last+(n==1?6053:8000);
            Confirm(Position()-50,true,true);
            Advance(due-1);
            Thread.Sleep(120);
            Check(recoveryCount==n,"Early attempt "+n);
            Advance(due);
        }
        if(stop==8 && test!="fieldLast") {
            Check(waiting.Wait(1650),"Final in-flight retry");
            Advance(89999);
            Thread.Sleep(75);
            Check(cutoffs==0 && (long)Read(active,"Sequence")==before,"Abandoned last millisecond");
            Advance(90000);
            proceed.Set();
        }
    }

    void HeldCheck(object m, long before, int origin)
    {
        Check(waiting.Wait(1800),"Recovery did not start");
        if (test=="duringEvent") Change();
        else if (test=="lostRules") guard.GetMethod("RejectFirewall").Invoke(m,new object[]{true});
        else if (test=="lostBinding" || test=="ambiguous") {
            try {
                if(test=="ambiguous") guard.GetMethod("ConfirmObservedLocal").Invoke(m,
                    new object[]{Stamp(30700),"192.0.2.7",1,identity,false,false});
                else guard.GetMethod("ConfirmLocal").Invoke(m,new object[]{Stamp(30700),"192.0.2.8",1,identity,false});
            }
            catch(TargetInvocationException) { Check(cutoffs==1,"Binding changed"); }
        } else {
            int limit=test=="staleLocal"?origin-300+12000:
                test=="staleFirst"||test=="staleSecond"?origin-300+30000:90000;
            for (int t=origin+7000; t<limit; t+=7000) {
                Advance(t);
                Confirm(t-200,test!="staleLocal",!test.StartsWith("stale",StringComparison.Ordinal));
                if(test=="staleFirst" || test=="staleSecond") {
                    int other=test=="staleFirst"?2:1;
                    guard.GetMethod("BeginFirewallRead").Invoke(m,new object[]{other});
                    guard.GetMethod("ConfirmFirewallSegment").Invoke(m,new object[]{other,Stamp(t-200)});
                }
            }
            Advance(limit-1);
            Thread.Sleep(85);
            Check(cutoffs==0 && (long)Read(m,"Sequence")==before,"Early cap");
            Advance(limit);
            if(test=="late") proceed.Set();
        }
    }

    readonly string test;
    readonly IPAddress endpoint = IPAddress.Parse("192.0.2.80");
    readonly string identity = Guid.NewGuid().ToString("D");
    readonly ManualResetEventSlim first = new ManualResetEventSlim();
    readonly ManualResetEventSlim second = new ManualResetEventSlim();
    readonly ManualResetEventSlim third = new ManualResetEventSlim();
    readonly ManualResetEventSlim independent = new ManualResetEventSlim();
    readonly ManualResetEventSlim allowReturn = new ManualResetEventSlim();
    long ticks = Stamp(0);
    int starts, backups, finals, cutoffs, offered, sentAt, finalAt;
    string error;

    ExitRecovery(Assembly a, bool proposal, string choice)
    {
        guard = a.GetType("ClaudeGuardNative.SessionProtection", true);
        result = a.GetType("ClaudeGuardNative.ExitProbeResult", true);
        rules = a.GetType("ClaudeGuardNative.ExitPolicy", true);
        transport = a.GetType("ClaudeGuardNative.ExitProbe+MonitorTransport", true);
        proposed = proposal;
        test = choice;
        // The field replay already ends its first reply at the second attempt time.
        primaryRetryReleased = Field ? 1 : 0;
    }

    static long Stamp(int ms) { return (100000L + ms) * Stopwatch.Frequency / 1000; }
    long Clock()
    {
        if (Volatile.Read(ref primaryProbeThread) == Thread.CurrentThread.ManagedThreadId)
        {
            int retry = Volatile.Read(ref primaryRetryReleased) + 1;
            if (retry <= 2 && RetryPublished(primaryRound, retry))
                Check(SpinWait.SpinUntil(() => Volatile.Read(ref primaryRetryReleased) >= retry, 2300),
                    "Driver did not advance the primary clock " + retry);
        }
        return Interlocked.Read(ref ticks);
    }

    void AdvancePrimaryRetry(int retry, int next)
    {
        // A transport reply event precedes the worker's recorded completion time.
        Check(SpinWait.SpinUntil(() => RetryPublished(primaryRound, retry), 1800),
            "Primary retry was not published " + retry);
        Advance(next);
        Volatile.Write(ref primaryRetryReleased, retry);
    }
    int Position() { return (int)((Clock() - Stamp(0)) * 1000 / Stopwatch.Frequency); }
    void Advance(int ms)
    {
        Check(Stamp(ms) >= Clock(), "Clock regression");
        Interlocked.Exchange(ref ticks, Stamp(ms));
    }
    void Check(bool ok, string why)
    {
        if (!ok) {
            Interlocked.CompareExchange(ref error, test + " " + why, null);
            throw new InvalidOperationException(error);
        }
    }
    static void Set(object x, string key, object value)
    {
        x.GetType().GetField(key, Hidden | BindingFlags.Public).SetValue(x, value);
    }
    static object Read(object x, string key)
    {
        return x.GetType().GetProperty(key).GetValue(x, null);
    }
    object Reply(int elapsed, bool same)
    {
        object value = Activator.CreateInstance(result);
        Set(value, "Ok", true);
        Set(value, "PolicyAllowed", true);
        Set(value, "Ip", same ? "192.0.2.9" : "192.0.2.10");
        Set(value, "Country", "SG");
        Set(value, "LatencyMs", elapsed);
        Set(value, "AttemptStartedTicks", Clock());
        return value;
    }
    object Missing(string stage, string reason, int elapsed)
    {
        object value = Activator.CreateInstance(result);
        Set(value, "FailureStage", stage);
        Set(value, "FailureReason", reason);
        Set(value, "TransientFailure", reason != "Certificate" && stage != "Bind");
        Set(value, "LatencyMs", elapsed);
        return value;
    }
    object Watch()
    {
        var args = Array.ConvertAll(transport.GetMethod("Invoke").GetParameters(),
            p => Expression.Parameter(p.ParameterType, p.Name));
        var call = Expression.Call(Expression.Constant(this), GetType().GetMethod("Respond"), args);
        Delegate probe = Expression.Lambda(transport, Expression.Convert(call, result), args).Compile();
        return Activator.CreateInstance(guard, Hidden, null, new object[] {
            new Func<long>(Clock), null, new Action(() => Interlocked.Increment(ref cutoffs)), probe }, null);
    }
    public object Respond(string host, int budget, IPAddress local, int index, string id,
        HashSet<IPAddress> tried, CancellationToken cancel, object progress,
        IPAddress pinned, Action<IPAddress,Task> pending)
    {
        Check(local.Equals(IPAddress.Parse("192.0.2.7")) && index == 1 && id == identity &&
            cancel.CanBeCanceled, "Binding");
        if (host == "api.ip2location.io") {
            Check(Interlocked.Increment(ref backups) == 1 && starts == 3 && pinned == null &&
                pending == null && progress == null && tried.Count == 0, "Unexpected secondary request");
            sentAt = Position();
            Check(sentAt == (Field?20243+FieldShift:proposed?17311:18113), "Wrong secondary dispatch");
            Check(Math.Abs(budget - Math.Min(9000,30000 - sentAt)) <= 1, "Secondary budget");
            independent.Set();
            Check(allowReturn.Wait(3500,cancel), "Secondary release");
            bool denial = test == "foreign" || test == "certificate" || test == "binding";
            int spent = test=="fieldLastSlot"?7457:Field ? 5055 : test == "independent" || denial ? 7000 : 7457;
            Advance(test=="fieldLastSlot"?29520:Field ? 25330+FieldShift : sentAt + spent + (spent == 7457 ? 33 : 0));
            object value;
            if (test == "foreign" || test == "independent") value = Reply(spent, test == "independent");
            else if (test == "certificate") value = Missing("TLS","Certificate",spent);
            else if (test == "binding") value = Missing("Bind","Binding",spent);
            else if (test=="partialIndependent") {
                value = Missing("HTTP","Timeout",spent);
                Set(value,"ReplyObserved",true);
            } else value = Missing("TLS","Timeout",spent);
            Set(value,"IndependentLookupMs",test=="fieldLastSlot"?2430:Field?2:2430);
            Set(value,"Host",host);
            return value;
        }
        Check(host == "probe.invalid", "Unexpected test peer");
        if (pinned != null) {
            Check(Interlocked.Increment(ref finals) == 1 && endpoint.Equals(pinned) && backups == 1 &&
                third.IsSet && progress == null && pending == null, "Wrong final scope");
            finalAt = Position();
            offered = budget;
            Check(test!="fieldLastSlot" && finalAt == (Field?25330+FieldShift:sentAt+7490) && Math.Abs(budget - (30000 - finalAt)) <= 1,
                "Final slot exceeded deadline");
            if(Field) { Advance(30004); return Missing("TLS","Timeout",4673-FieldShift); }
            if(test=="partialFinal") { Advance(29600); var reply=Missing("HTTP","Timeout",4799);
                Set(reply,"ReplyObserved",true); return reply; }
            if (test=="finalChange") { Advance(finalAt+800); return Reply(800,false); }
            if (test=="finalGood") { Advance(finalAt+4800); return Reply(4800,true); }
            if (test=="invalidFinal") { Advance(finalAt+800); return Missing("TLS","Certificate",800); }
            if (test=="hungOld") {
                Advance(30300);
                cancel.WaitHandle.WaitOne(1800);
                cancel.ThrowIfCancellationRequested();
                throw new Exception("Missing publication cutoff");
            }
            if (test=="earlyEvent" || test=="earlyHang") {
                Advance(finalAt+1000);
                return Missing("TLS","Transport",1000);
            }
            Advance(test=="unpublished"?30305:30010);
            return test=="lateFinal"?Reply(budget+10,true):Missing("TLS","Timeout",budget+10);
        }
        if (Prior && Interlocked.CompareExchange(ref openingCount,1,0)==0) {
            Check(Position()==0, "Warm round origin");
            Advance(1736);
            return Reply(1736,true);
        }
        bool recovery=(bool)progress.GetType().GetField("Recovery",Hidden).GetValue(progress);
        if (recovery) {
            int i=Interlocked.Increment(ref recoveryCount);
            Check(Grant && i<=12 && budget==6000 && pending==null && pinned==null && starts==3 &&
                (bool)Read(active,"ExitRetryActive"),"Duplicate or unqualified request");
            Volatile.Write(ref round,progress);
            receiptOrigin=Position();
            if (LongRun) return LongResponse(i,cancel);
            if (Stalled) {
                waiting.Set();
                if (test=="late") {
                    Check(proceed.Wait(2400,cancel),"Late release");
                    return Reply(14000,true);
                }
                cancel.WaitHandle.WaitOne(2500);
                cancel.ThrowIfCancellationRequested();
                throw new Exception("No cancellation");
            }
            if (i==1 && (test=="second" || test=="blackout" || test=="beforeSecond")) {
                Advance(receiptOrigin+6010);
                waiting.Set();
                return Missing("TLS","Timeout",6010);
            }
            if (test=="retryPartial") {
                Advance(receiptOrigin+3100);
                var part=Missing("HTTP","Timeout",3100); Set(part,"ReplyObserved",true); return part;
            }
            if(test=="retryStatus") { Advance(receiptOrigin+1000); return Missing("HTTP","Unavailable",1000); }
            Advance(receiptOrigin+1700);
            if(test=="retryCert") return Missing("TLS","Certificate",1700);
            if(test=="retryBind") return Missing("Bind","Binding",1700);
            return Reply(1700,test!="retryForeign");
        }
        int n = Interlocked.Increment(ref starts);
        if (n == 1) {
            primaryRound = progress;
            Volatile.Write(ref primaryProbeThread, Thread.CurrentThread.ManagedThreadId);
        }
        if(Field) {
            Check(n<=3 && budget==6000,"Observed count");
            return FieldPrimary(n,progress,pending);
        }
        Check(n <= 3 && budget == 6000 && Position() == (n == 1 ? 4018 : n == 2 ? 10537 : 17054),
            "Unexpected primary dispatch");
        if (n == 1) {
            Advance(10033);
            first.Set();
            if(test=="partial") { var val=Missing("HTTP","Timeout",6014); Set(val,"ReplyObserved",true); return val; }
            if(test=="lateRecognized") return Reply(6014,true);
            if(test=="httpStatus") return Missing("HTTP","Unavailable",6014);
            return test=="mixedVerdict" ? Missing("HTTP","Other",6014) : Missing("HTTP","Timeout",6014);
        }
        if (n == 2) {
            Advance(16549);
            second.Set();
            return Missing("TLS","Timeout",6011);
        }
        if (test=="mixedVerdict") {
            Check(pending==null, "Unrecognized error counted as lost transport");
            Advance(22218); third.Set();
            return Missing("TLS","Transport",5162);
        }
        Check(pending != null, "Third attempt not tracked");
        Advance(17211);
        progress.GetType().GetMethod("Enter",Hidden).Invoke(progress,new object[]{"TLS"});
        var handshake = new TaskCompletionSource<bool>();
        pending(endpoint,handshake.Task);
        Advance(17310);
        Check(!independent.Wait(85), "Minimum stagger was skipped");
        Advance(17311);
        if (!proposed) {
            Check(!independent.Wait(90), "Original policy dispatched early");
            Advance(18113);
        }
        Check(independent.Wait(1900), "Missing independent worker");
        Advance(22218);
        handshake.SetResult(true);
        third.Set();
        if (test == "mainChange") return Reply(5162,false);
        return Missing("TLS","Transport",5162);
    }

    void Confirm(int at, bool local, bool firewall)
    {
        if (local) guard.GetMethod("ConfirmLocal").Invoke(active,
            new object[]{Stamp(at),"192.0.2.7",1,identity,false});
        if (firewall) for (int group=1;group<=2;group++) {
            if(test=="noSecond" && group==2) continue;
            guard.GetMethod("BeginFirewallRead").Invoke(active,new object[]{group});
            guard.GetMethod("ConfirmFirewallSegment").Invoke(active,new object[]{group,Stamp(at)});
        }
    }
    void Change()
    {
        Interlocked.Increment(ref revision);
    }
    void Run()
    {
        var policy=Activator.CreateInstance(rules);
        Set(policy,"Enabled",true);
        Set(policy,"TargetHost","probe.invalid");
        Set(policy,"AllowedIpv4s",new[]{"192.0.2.9","192.0.2.10"});
        Set(policy,"AllowedCountries",new string[0]);
        if (Prior) ticks=Stamp(-4000);
        using (var m=(IDisposable)Watch()) {
            active=m;
            try {
                if (test!="unmonitored") {
                    Func<long> sample=()=>test=="noNotifications"?-1:Interlocked.Read(ref revision);
                    Set(m,"networkRevision",sample);
                }
                guard.GetMethod("ArmFirewallSegments").Invoke(m,new object[]{Clock(),Clock()});
                guard.GetMethod("Start").Invoke(m,new object[]{
                    null,policy,"192.0.2.7",1,identity,Reply(1690,true),Clock()});
                guard.GetMethod("MarkLive").Invoke(m,null);
                if (Prior) {
                    Advance(0);
                    Check(SpinWait.SpinUntil(()=>(long)Read(m,"Sequence")==2,1900),"Warm check");
                }
                long before=(long)Read(m,"Sequence");
                Advance(Field?7018:4018);
                Check(first.Wait(1800),"First attempt");
                Confirm(9920,true,test!="rulesOld");
                if (!Field) AdvancePrimaryRetry(1, 10537);
                Check(second.Wait(2200),"Second attempt");
                AdvancePrimaryRetry(2, Field?20058+FieldShift:17054);
                Check(third.Wait(3800),"Third attempt");
                if (test!="mainChange" && test!="mixedVerdict") {
                    int localAt=Field?24700:21800;
                    Confirm(localAt,test!="localOld" && test!="nonUnique",test!="rulesOld");
                    if (test=="nonUnique")
                        guard.GetMethod("ConfirmObservedLocal").Invoke(m,
                            new object[]{Stamp(localAt),"192.0.2.7",1,identity,false,false});
                    if(test=="changedBefore") Change();
                    Thread.Sleep(65);
                    Check(cutoffs==0,"Premature cutoff");
                    allowReturn.Set();
                }
                if (Grant) {
                    Check(SpinWait.SpinUntil(()=>(bool)Read(m,"ExitRetryActive") || cutoffs!=0,2400),"Grant wait");
                    Check((bool)Read(m,"ExitRetryActive") && cutoffs==0 &&
                        (long)Read(m,"Sequence")==before,"No bounded retry or spurious renewal");
                    int origin=Position();
                    Check(origin==(test=="fieldLastSlot"?29520:Field?30004:(test=="earlyEvent"||test=="earlyHang")?25801:30010),"Grant instant "+origin);
                    Check((long)guard.GetField("lastRemote",Hidden).GetValue(m)==Stamp(0),"Old proof moved");
                    Confirm(origin-300,true,true);
                    if (test=="earlyEvent" || test=="event") Change();
                    else {
                        Advance(origin+999);
                        Thread.Sleep(130);
                        Check(recoveryCount==0,"Rest interval skipped");
                        Advance(Field?31074:origin+1000);
                        if (LongRun) DriveLong(before);
                        else if (test=="second" || test=="beforeSecond") {
                            Check(waiting.Wait(1600) && SpinWait.SpinUntil(()=>AtRetry(1),1200),"Missing first recovery");
                            Confirm(36780,true,true);
                            if(test=="beforeSecond") Change();
                            else Advance(38020);
                        }
                        if (Stalled) HeldCheck(m,before,origin);
                    }
                }
                bool pass=test=="first" || test=="second" || test=="finalGood" || test=="independent" ||
                    GoodRetry || test=="fieldLast";
                Check(SpinWait.SpinUntil(()=>(long)Read(m,"Sequence")>before || cutoffs!=0,2800),
                    "No decision");
                Check(error==null && starts==3 && backups==(test=="mixedVerdict"?0:1),"Dispatch counts");
                string cause=(string)Read(m,"TripCauseName");
                int expected=!Grant || test=="event" || test=="earlyEvent" ? 0 :
                    LongRun?delayedCount:test=="second"?2:1;
                Check(recoveryCount==expected,"Retry count "+recoveryCount);
                Check(cutoffs==(pass?0:1) && (long)Read(m,"Sequence")==before+(pass?1:0),
                    "Decision "+cause);
                if (pass) {
                    object proof=Read(m,"LastVerified");
                    long stamp=(long)result.GetField("AttemptStartedTicks").GetValue(proof);
                    int origin=test=="independent"?sentAt:test=="finalGood"?finalAt:receiptOrigin;
                    Check(stamp==Stamp(origin) && !(bool)Read(m,"ExitRetryActive"),"Stale renewal");
                } else {
                    Check((long)guard.GetField("lastRemote",Hidden).GetValue(m)==Stamp(0),"Invalid renewal");
                    if (test=="lostRules") Check(cause=="FirewallCoverage","Rule verdict "+cause);
                    if (test=="lostBinding" || test=="binding") Check(cause=="BindingChanged","Binding verdict");
                    if (test=="mainChange" || test=="foreign" || test=="retryForeign" || test=="finalChange")
                        Check(cause=="ExitRejected","Conflicting reply");
                    if (test=="hung" || test=="earlyHang" || test=="late" || test=="blackout" || test=="fieldExact")
                        Check(cause=="ExitExpired","Absolute deadline "+cause);
                    if (test=="staleFirst") Check(cause=="Firewall1Expired","First group");
                    if (test=="staleSecond") Check(cause=="Firewall2Expired","Second group");
                    if (test=="staleLocal") Check(cause=="LocalExpired","Complete local proof");
                    if (test=="ambiguous") Check(cause=="BindingChanged","No unique binding");
                    if (test=="fieldConflict") Check(cause=="ExitRejected","Retry accepted a mismatch");
                    if (test=="fieldEvent") Check(cause=="RouteChanged","Retry accepted a network event");
                    if (Baseline) Check(cause=="ExitUnverified" && Position()==41679,"Previous behavior "+cause);
                }
                Console.WriteLine("{0} {1} retries={2} atMs={3}",test,pass?"Verified":cause,recoveryCount,Position());
            } finally {
                allowReturn.Set(); proceed.Set();
            }
        }
        first.Dispose(); second.Dispose(); third.Dispose(); waiting.Dispose(); proceed.Dispose();
        independent.Dispose(); allowReturn.Dispose();
    }
    public static int Main(string[] args)
    {
        try {
            if(args.Length!=2 || !new HashSet<string>{"full","quick","previous","field"}.Contains(args[1])) return 2;
            var image=Assembly.Load(File.ReadAllBytes(args[0]));
            if(image.GetName().Version.ToString()!=(args[1]=="previous"?"2.1.32.0":"2.1.36.0")) return 3;
            var cases=new[]{"first","second","blackout","hung","earlyHang","late","independent","finalGood",
                "finalChange","foreign","mainChange","certificate","binding","invalidFinal","mixedVerdict",
                "unmonitored","noNotifications","changedBefore","firstRound","rulesOld","localOld","lateFinal",
                "unpublished","hungOld","earlyEvent","event","duringEvent","beforeSecond","lostRules",
                "lostBinding","retryCert","retryBind","retryForeign",
                "staleLocal","staleFirst","staleSecond","ambiguous","nonUnique","noSecond",
                "partial","httpStatus","lateRecognized","partialIndependent","partialFinal","retryPartial","retryStatus"};
            var fieldCases=new[]{"fieldReplied","fieldLast","fieldExact","fieldConflict","fieldEvent","fieldNewBudget","fieldLastSlot"};
            // Both adjacent builds use the same conditional recovery limits.
            if(args[1]=="previous" || args[1]=="field") cases=fieldCases;
            if(args[1]=="full") {
                var all=new List<string>(cases);
                all.AddRange(fieldCases);
                cases=all.ToArray();
            }
            int n=args[1]=="quick"?4:cases.Length;
            for(int i=0;i<n;i++) new ExitRecovery(image,true,cases[i]).Run();
            Console.WriteLine("PASS "+n);
            return 0;
        } catch(Exception ex) {
            Console.Error.WriteLine(ex.GetBaseException().Message);
            return 1;
        }
    }
}
