using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;

// Exercise the shipped attempt bookkeeping with an injected monotonic clock.
// No product entry point, transport, socket, worker or client is started.
internal sealed class ReplyWindow
{
    const BindingFlags Hidden = BindingFlags.NonPublic | BindingFlags.Instance;
    readonly object progress;
    readonly MethodInfo begin, enter, open, end;
    long milliseconds = 100000;

    long Now() { return milliseconds * Stopwatch.Frequency / 1000; }

    ReplyWindow(Assembly image)
    {
        Type type = image.GetType("ClaudeGuardNative.ExitProbe+Progress", true);
        progress = Activator.CreateInstance(type, Hidden, null,
            new object[] { new Func<long>(Now) }, null);
        begin = type.GetMethod("BeginAttempt", Hidden);
        enter = type.GetMethod("Enter", Hidden);
        open = type.GetMethod("OpenResponse", Hidden);
        end = type.GetMethod("EndAttempt", Hidden);
    }

    static void Check(string label, int actual, int expected, int tolerance = 0)
    {
        if (actual < expected - tolerance || actual > expected)
            throw new Exception(label + ": expected " + expected + " ms, got " + actual + " ms");
    }

    void Stage(string stage) { enter.Invoke(progress, new object[] { stage }); }
    int ReadLimit(int left) { return (int)open.Invoke(progress, new object[] { left }); }
    int Finish() { return (int)end.Invoke(progress, null); }

    void Attempt(string name, int reserve, int age, int left, int credit,
        bool http = true, bool cancel = false)
    {
        using (var timer = new CancellationTokenSource())
        {
            begin.Invoke(progress, new object[] { timer, Now(), reserve });
            Stage("TCP");
            milliseconds += 250;
            Stage("TLS");
            milliseconds += age - 250;
            if (http) Stage("HTTP");
            if (cancel) timer.Cancel();

            int allowance = ReadLimit(left);
            int expected = cancel || age >= 6000 ? 0 : left + credit;
            Check(name + " read", allowance, expected, credit == 0 ? 0 : 1);
            if (credit > 0) Check(name + " repeat", ReadLimit(left), left);
            Check(name + " accounted", Finish(), credit);
        }

        // A late stage notification must not reopen a completed attempt.
        Stage("HTTP");
        Check(name + " sealed", ReadLimit(844), 844);
        Check(name + " cleared", Finish(), 0);
        milliseconds++;
    }

    sealed class DelayedStream : MemoryStream
    {
        public int First, Second, Calls;
        readonly Action advance;
        public DelayedStream(Action action) : base(new byte[] { 65, 66 }) { advance = action; }
        public override int ReadTimeout { get; set; }
        public override int Read(byte[] buffer, int offset, int count)
        {
            ++Calls;
            if (Calls == 1) First = ReadTimeout;
            if (Calls == 2) Second = ReadTimeout;
            int n = base.Read(buffer, offset, Math.Min(1, count));
            advance();
            return n;
        }
    }

    void StreamCase(int pause, bool cancel)
    {
        using (var timer = new CancellationTokenSource())
        using (var stream = new DelayedStream(() => { milliseconds += pause; if (cancel) timer.Cancel(); }))
        {
            begin.Invoke(progress, new object[] { timer, Now(), 500 });
            Stage("TLS");
            milliseconds += 5156;
            Stage("HTTP");
            int cap = ReadLimit(844);
            Check("initial", cap, 1344, 1);
            MethodInfo read = progress.GetType().DeclaringType.GetMethod("ReadBoundedBytes",
                BindingFlags.Static | BindingFlags.NonPublic);
            bool timedOut = false;
            try
            {
                object text = read.Invoke(null, new object[] { stream, 100, progress, cap });
                if (System.Text.Encoding.UTF8.GetString((byte[])text) != "AB") throw new Exception("Unexpected response");
            }
            catch (TargetInvocationException e)
            {
                if (!(e.GetBaseException() is TimeoutException)) throw;
                timedOut = true;
            }
            if (timedOut != (pause >= cap || cancel)) throw new Exception("Wrong stream expiry");
            Check("read count", stream.Calls, timedOut ? 1 : 3);
            Check("absolute first", stream.First, cap);
            if (!timedOut) Check("absolute second", stream.Second, cap - pause, 1);
            Check("fixed credit", Finish(), 500);
            milliseconds++;
        }
    }

    // Replay only the recorded monotonic timing of the original attempt.
    // No data is synthesized after an interrupted read. Verification here
    // means a previously successful completion still fits the new budget.
    void History()
    {
        // Four columns per synthetic row: attempt, setup, total and verification.
        // Supply a repeatable mix of successes and missing replies without a user log.
        string[] samples = {
            "1 1500 2200 1", "1 5300 6250 1", "2 5300 6800 0", "3 -1 6100 0",
            "3 4200 5600 1", "1 -1 4200 0", "2 5700 6200 1", "2 5900 6900 0"
        };
        int count = 0, previousOk = 0, lost = 0, missing = 0;
        int beforeHttp = 0, atHttp = 0, credited = 0, changedFailures = 0;
        int leastHeadroom = Int32.MaxValue;
        long lastStamp = milliseconds;
        foreach (string line in samples)
        {
            string[] fields = line.Split(' ');
            if (fields.Length != 4) throw new InvalidDataException("Expected four timing fields");
            int attempt = Int32.Parse(fields[0]);
            int setup = Int32.Parse(fields[1]);
            int elapsed = Int32.Parse(fields[2]);
            int verified = Int32.Parse(fields[3]);
            if (attempt < 1 || attempt > 3 || setup < -1 || elapsed < 0 || elapsed > 120000 ||
                setup > elapsed || verified < 0 || verified > 1 || (verified == 1 && setup < 0))
                throw new InvalidDataException("Invalid attempt timing");
            int reserve = attempt < 3 ? 500 : 0;
            int left = Math.Max(0, 6000 - setup);
            int allowance = 0;
            ++count;
            using (var timer = new CancellationTokenSource())
            {
                begin.Invoke(progress, new object[] { timer, Now(), reserve });
                Stage("TLS");
                if (setup >= 0)
                {
                    milliseconds += setup;
                    Stage("HTTP");
                    allowance = ReadLimit(left);
                    milliseconds += elapsed - setup;
                }
                else milliseconds += elapsed;
                int extra = Finish();
                if (extra < 0 || extra > reserve || left + extra < allowance || milliseconds != lastStamp + elapsed)
                    throw new InvalidDataException("Budget or timer drift");
                if (extra > 0) ++credited;
                if (verified == 1)
                {
                    ++previousOk;
                    int margin = allowance - (elapsed - setup);
                    leastHeadroom = Math.Min(leastHeadroom, margin);
                    if (margin <= 0 || elapsed >= 6000 + extra) ++lost;
                }
                else
                {
                    ++missing;
                    if (setup < 0) ++beforeHttp;
                    else ++atHttp;
                    if (extra > 0) ++changedFailures;
                }
            }
            milliseconds++;
            lastStamp = milliseconds;
        }
        if (count == 0 || previousOk == 0 || missing + previousOk != count)
            throw new InvalidDataException("No usable attempts");
        Console.WriteLine("History total=" + count + " priorSuccess=" + previousOk + " lost=" + lost +
            " missing=" + missing + " beforeHttp=" + beforeHttp + " atHttp=" + atHttp +
            " credited=" + credited + " creditedUnanswered=" + changedFailures + " minimumMarginMs=" + leastHeadroom);
        Check("Previously valid timings lost", lost, 0);
        Check("Synthetic successes", previousOk, 4);
        Check("Synthetic failures", missing, 4);
    }

    // At 7.018 s the first live attempt began. Authentication took
    // 5.288 s. The previous verified response needed another 1.433 s.
    // That last value is a comparison, not a claim about missing bytes.
    void Field(bool previous)
    {
        Type type = progress.GetType();
        FieldInfo limit = type.GetField("ReplyDeadline", Hidden);
        FieldInfo number = type.GetField("Number", Hidden);
        if ((limit == null) != previous) throw new Exception("Unexpected image");
        number.SetValue(progress, 1);
        if (!previous) limit.SetValue(progress, Now() + 22982L * Stopwatch.Frequency / 1000);
        using (var timer = new CancellationTokenSource())
        {
            begin.Invoke(progress, new object[] { timer, Now(), 500 });
            Stage("TLS");
            milliseconds += 5288;
            Stage("HTTP");
            int available = ReadLimit(712);
            Check("observed reply window", available, previous ? 1212 : 3000, 2);
            if ((available > 1433) == previous) throw new Exception("Prior reply timing classification");
            milliseconds += 1433;
            MethodInfo remaining = type.GetMethod("Remaining", Hidden);
            int left = (int)remaining.Invoke(progress, new object[] { 6000 });
            Check("prior first byte", left, previous ? 0 : 1567, 2);
            if (!previous)
            {
                milliseconds += 1567;
                Check("exact boundary", (int)remaining.Invoke(progress, new object[] { 6000 }), 0);
            }
            Check("accounted once", Finish(), previous ? 500 : 2288, 2);
            Console.WriteLine("Field windowMs=" + available + " priorFirstByteMs=1433 priorFits=" +
                (available > 1433) + " missingReplyProven=False");
        }
        if (previous) return;
        limit.SetValue(progress, Now() + 20900L * Stopwatch.Frequency / 1000);
        Attempt("keep last slots", 500, 5288, 712, 500);
        limit.SetValue(progress, Now() + 21600L * Stopwatch.Frequency / 1000);
        Attempt("partial spare", 500, 5288, 712, 1000);
        number.SetValue(progress, 2);
        limit.SetValue(progress, Now() + 16400L * Stopwatch.Frequency / 1000);
        Attempt("keep last attempt", 500, 5288, 712, 2288);
        number.SetValue(progress, 3);
        Attempt("no third", 0, 5288, 712, 0);
        number.SetValue(progress, 1);
        limit.SetValue(progress, Now() + 29000L * Stopwatch.Frequency / 1000);
        Attempt("expired even with slack", 500, 6001, 320, 0);
        Attempt("no handshake credit", 500, 5288, 712, 0, http: false);
        limit.SetValue(progress, Now() + 28000L * Stopwatch.Frequency / 1000);
        Attempt("cancel is terminal", 500, 5288, 712, 0, cancel: true);
        limit.SetValue(progress, 0L);
        number.SetValue(progress, 0);
    }

    void Run()
    {
        Attempt("before HTTP", 500, 5156, 844, 0, http: false);
        Attempt("no reserve", 0, 5156, 844, 0);
        Attempt("ample", 500, 3000, 3000, 0);
        Attempt("threshold", 500, 4500, 1500, 0);
        Attempt("cancelled", 500, 5156, 844, 0, cancel: true);
        // The caller's remaining time may be stale. The HTTP stage is new,
        // but the attempt itself has reached its original deadline.
        Attempt("expired", 500, 6000, 844, 0);
        Attempt("incident", 500, 5156, 844, 500);
        Attempt("small reserve", 217, 5156, 844, 217);
        Attempt("large reserve", 1200, 5156, 844, 500);
        Attempt("response ceiling", 500, 4750, 1250, 250);
        Attempt("fresh attempt", 500, 5156, 844, 500);
        StreamCase(440, false);
        StreamCase(1344, false);
        StreamCase(2500, false);
        StreamCase(30, true);
    }

    public static int Main(string[] args)
    {
        try
        {
            var replay = new ReplyWindow(Assembly.Load(File.ReadAllBytes(args[0])));
            replay.Run();
            replay.Field(args.Length == 2 && args[1] == "previous");
            if (args.Length == 2 && args[1] == "history") replay.History();
            Console.WriteLine("PASS ReplyWindow");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetBaseException().Message);
            return 1;
        }
    }
}
