using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace ClaudeGuardNative
{
    // One ordered local stream for the life of the ordinary user's Guard process.
    // No samples are held back until a failure. Rotation starts a new part and never
    // rewrites the previous part. This is separate from the short protection summary.
    public static class GuardRunLog
    {
        private const long PartBytes = 2L * 1024 * 1024;
        private static readonly object gate = new object();
        private static readonly UTF8Encoding utf8 = new UTF8Encoding(false);
        private static readonly Stopwatch clock = Stopwatch.StartNew();
        private static readonly Regex hidden = new Regex(
            @"(?i)(?:\b(?:bearer|basic)\s+[a-z0-9./_+=~-]+|\b(?:authorization|cookie|password|passwd|credentials?|user(?:name)?|command(?:line)?|arguments?|api[-_]?key|(?:access[-_]?|refresh[-_]?)?token|(?:client[-_]?)?secret)\s*[""']?\s*[:=]\s*[""']?[^\r\n]+|sk-[a-z0-9_-]{12,}|(?:https?|wss?|ftp|file)://[^\s""'<>]+|[a-z0-9%_.+-]+@[a-z0-9.-]+\.[a-z]{2,}|(?<![\w])(?!System\.)(?:[a-z0-9_-]+\.)+(?:com|net|org|io|dev|co|ai|app|local|invalid|test|example|sg)\b|S-1-\d+(?:-\d+){2,}|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[a-f0-9]{0,4}:){3,}[a-f0-9:]*|(?<![a-f0-9:])(?:[a-f0-9]{1,4}:)*[a-f0-9]{0,4}::[a-f0-9:]*|[a-z]:[\\/][^\r\n""'<>]*?(?=\s+(?:win32|error|hresult|pid|returned|code)=|[\r\n""'<>]|\z)|\\\\[a-z0-9.-]+\\[^\r\n""'<>]*?(?=\s+(?:win32|error|hresult|pid|returned|code)=|[\r\n""'<>]|\z))",
            RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        private static readonly Regex locale = new Regex(@"zh(?:[-_. ]*hans)?[-_. ]*c[n]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly JavaScriptSerializer json = new JavaScriptSerializer();
        private static FileStream stream;
        private sealed class Pending
        {
            internal DateTime Utc;
            internal long Sequence, Elapsed;
            internal int ThreadId;
            internal string Operation;
            internal object Value;
            internal bool Durable;
            internal int Skipped;
        }
        // Keep the writer bounded, even in an error loop. Only the final
        // process-exit record can take the final slot.
        private const int QueueLimit = 16384, Reserved = 256;
        private static readonly Dictionary<string, int> unknownImages =
            new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private static readonly Queue<Pending> pending = new Queue<Pending>();
        private static Thread writer;
        private static int skipped;
        private static long number;
        private static int part, pid;
        private static string prefix;
        private static volatile bool enabled, unavailable;
        internal static bool Unavailable { get { return unavailable; } }
        public static bool Recording { get { return enabled; } }

        internal sealed class ExitStage
        {
            public readonly long probe, parent, ticks, frequency, spanTicks, totalTicks;
            public readonly int sequence, attempt;
            public readonly string stage, previous;

            internal ExitStage(long id, long origin, int number, string label, long began, ExitStage prior)
            {
                probe = id;
                parent = origin;
                attempt = number;
                stage = label;
                ticks = Stopwatch.GetTimestamp();
                frequency = Stopwatch.Frequency;
                totalTicks = ticks - began;
                spanTicks = ticks - (prior == null ? began : prior.ticks);
                sequence = prior == null ? 1 : prior.sequence + 1;
                previous = prior == null ? "Created" : prior.stage;
            }
        }

        internal static void RecordExitStage(long id, long parent, int attempt, string label, long began, ref ExitStage previous)
        {
            if (!enabled) return;
            // The stage and queue sequence use the same short critical section.
            // Serialization, file I/O and shutdown waits stay on the existing paths.
            lock (gate)
            {
                if (!enabled) return;
                var current = new ExitStage(id, parent, attempt, label, began, previous);
                previous = current;
                Append("ExitProbe.Stage", current, false);
            }
        }

        internal struct FirewallRound
        {
            public long session, sampleNumber, queuedTicks, preparationTicks, receiptStartTicks, observedTicks;
            public long previousFirstTicks, previousSecondTicks, ticksPerSecond;
            public int group, queueNumber, previousFirstAgeMs, previousSecondAgeMs;
        }

        internal static void RecordRound(string operation, FirewallRound row)
        {
            if (enabled) Append(operation, row, false);
        }

        internal static void ProgressClosed(long session, int reader, FirewallProgressBuffer progress)
        {
            if (!enabled) return;
            try {
                Append("FirewallProgressClosed", new { session, reader, observedTicks = Stopwatch.GetTimestamp(),
                    drained = progress.DrainedCount, buffered = progress.BufferedCount }, false);
            }
            catch (Exception) { unavailable = true; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryStatus
        {
            internal uint length, load;
            internal ulong totalPhysical, freePhysical, totalPageFile, freePageFile;
            internal ulong totalVirtual, freeVirtual, extendedVirtual;
        }

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx(ref MemoryStatus memory);

        // Called by the resource sampler only. Report numeric observations,
        // with -1 for process or machine counters that Windows could not supply.
        internal static void RecordResources(long session, string reason, long triggerTicks,
            long firstDrained, int firstBuffered, long secondDrained, int secondBuffered)
        {
            if (!enabled) return;
            long started = Stopwatch.GetTimestamp(), cpu = -1, working = -1, privateBytes = -1, free = -1;
            int handles = -1, threads = -1;
            try
            {
                using (Process process = Process.GetCurrentProcess())
                {
                    cpu = process.TotalProcessorTime.Ticks;
                    working = process.WorkingSet64;
                    privateBytes = process.PrivateMemorySize64;
                    handles = process.HandleCount;
                    threads = process.Threads.Count;
                }
            }
            catch (Exception) { }
            try
            {
                var memory = new MemoryStatus { length = (uint)Marshal.SizeOf(typeof(MemoryStatus)) };
                if (GlobalMemoryStatusEx(ref memory)) free = (long)memory.freePhysical;
            }
            catch (Exception) { }
            Append("GuardResources", new {
                session, reason, triggerTicks, sampledTicks = started, finishedTicks = Stopwatch.GetTimestamp(),
                ticksPerSecond = Stopwatch.Frequency, cpu100ns = cpu, workingSetBytes = working,
                privateBytes, handles, threads, availablePhysicalBytes = free, managedBytes = GC.GetTotalMemory(false),
                gc0 = GC.CollectionCount(0), gc1 = GC.CollectionCount(1), gc2 = GC.CollectionCount(2),
                firstDrained, firstBuffered, secondDrained, secondBuffered
            }, reason == "Cutoff");
        }

        public static Action<string> ProcessObserver
        {
            get { return ObserveProcess; }
        }

        private static void ObserveProcess(string value)
        {
            bool failed = value != null && (value.Contains(" error=") || value.Contains(" exception="));
            Append("ApplicationInterop", value, failed);
        }

        internal static void Begin()
        {
            try
            {
                if (GuardEngine.IsElevated()) return;
                lock (gate)
                {
                    if (enabled) return;
                    using (Process p = Process.GetCurrentProcess()) pid = p.Id;
                    if (!GuardDiagnostics.SafeLogs(true)) { unavailable = true; return; }
                    prefix = "Run-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fffffff", CultureInfo.InvariantCulture)
                        + "-" + pid.ToString(CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N").Substring(0, 8);
                    OpenPart();
                    writer = new Thread(WriteLoop) { Name = "Guard local log", IsBackground = true };
                    enabled = true;
                    writer.Start();
                    AppDomain.CurrentDomain.ProcessExit += OnExit;
                    AppDomain.CurrentDomain.UnhandledException += OnException;
#if GUARD_CONSOLE
                    Write("Main", "Console " + GuardEngine.VersionText);
#else
                    Write("Main", "Dashboard " + GuardEngine.VersionText);
#endif
                }
            }
            catch (Exception) { unavailable = true; }
        }

        private static void OpenPart()
        {
            if (!GuardDiagnostics.SafeLogs(false)) throw new IOException();
            string next = prefix + "-" + (++part).ToString("D6", CultureInfo.InvariantCulture) + ".jsonl";
            var file = new FileStream(Path.Combine(GuardDiagnostics.LogFolder, next), FileMode.CreateNew,
                FileAccess.Write, FileShare.Read, 4096, FileOptions.SequentialScan);
            var prior = stream;
            stream = file;
            if (prior != null) prior.Dispose();
        }

        private static string LocalText(string value)
        {
            if (String.IsNullOrEmpty(value)) return "";
            try { return locale.Replace(hidden.Replace(value, "[private]"), "[locale]"); }
            catch (RegexMatchTimeoutException) { unavailable = true; return "[redaction timeout]"; }
        }

        private static string ImageLabel(string path)
        {
            if (String.IsNullOrEmpty(path)) return "";
            string name = Path.GetFileName(path).ToLowerInvariant();
            switch (name)
            {
                case "claude.exe": case "claudecode.exe": case "cowork-svc.exe":
                case "claude-code.exe": case "claude-desktop.exe": case "claude-helper.exe":
                case "chrome-native-host.exe": case "claude-make-data-folder.exe":
                case "claude-ssh-askpass.exe": case "claude-ssh-broker.exe": case "claude-ssh-proxy.exe":
                case "github-mcp-server.exe": case "openconsole.exe":
                    return name;
            }
            lock (gate)
            {
                int label;
                if (!unknownImages.TryGetValue(path, out label))
                {
                    if (unknownImages.Count >= 1024) return "other";
                    unknownImages.Add(path, label = unknownImages.Count + 1);
                }
                return "image-" + label.ToString(CultureInfo.InvariantCulture);
            }
        }

        private static void Append(string operation, object data, bool durable)
        {
            if (!enabled) return;
            try
            {
                lock (gate)
                {
                    if (!enabled) return;
                    // Disk waits must never postpone a cutoff. A full queue is observable.
                    int limit = durable ? QueueLimit - 1 : QueueLimit - Reserved;
                    if (pending.Count >= limit && operation != "ProcessExit") { ++skipped; unavailable = true; return; }
                    var item = new Pending {
                        Utc = DateTime.UtcNow, Sequence = ++number, Elapsed = clock.ElapsedMilliseconds,
                        ThreadId = Thread.CurrentThread.ManagedThreadId, Operation = operation, Value = data,
                        Durable = durable, Skipped = skipped
                    };
                    skipped = 0;
                    pending.Enqueue(item);
                    if (pending.Count == 1) Monitor.Pulse(gate);
                }
            }
            catch (Exception) { unavailable = true; }
        }

        private static void WriteLoop()
        {
            try
            {
                int missedWrites = 0;
                var flushed = Stopwatch.StartNew();
                for (;;)
                {
                    Pending item;
                    lock (gate)
                    {
                        while (enabled && pending.Count == 0) Monitor.Wait(gate);
                        if (pending.Count == 0) return;
                        item = pending.Dequeue();
                    }
                    try
                    {
                        if (stream.Position >= PartBytes) OpenPart();
                        object data = item.Value;
                        if (data is string) data = LocalText((string)data);
                        string line = json.Serialize(new {
                            utc = item.Utc.ToString("O", CultureInfo.InvariantCulture),
                            sequence = item.Sequence, elapsedMs = item.Elapsed,
                            process = pid, thread = item.ThreadId, skippedBefore = item.Skipped,
                            writeFailuresBefore = missedWrites,
                            operation = LocalText(item.Operation), data = data
                        });
                        byte[] bytes = utf8.GetBytes(line + "\n");
                        stream.Write(bytes, 0, bytes.Length);
                        bool drained;
                        lock (gate) drained = pending.Count == 0;
                        if (item.Durable || drained || flushed.ElapsedMilliseconds >= 50)
                        {
                            stream.Flush(item.Durable);
                            flushed.Restart();
                        }
                        missedWrites = 0;
                    }
                    catch (Exception)
                    {
                        unavailable = true;
                        missedWrites += item.Skipped + 1;
                    }
                }
            }
            catch (Exception) { unavailable = true; }
            finally
            {
                try { if (stream != null) { stream.Flush(true); stream.Dispose(); } }
                catch (Exception) { unavailable = true; }
            }
        }

        public static void Write(string operation, string value)
        {
            if (!enabled) return;
            try { Append(operation, value, false); }
            catch (Exception) { unavailable = true; }
        }

        public static void Observed(string operation, int id, int parent, long created, int session, string image)
        {
            if (!enabled) return;
            try
            {
                Append(operation, new { pid = id, parentPid = parent, createdFileTime = created,
                    sessionId = session, image = ImageLabel(image) }, false);
            }
            catch (Exception) { unavailable = true; }
        }

        public static void ScriptError(string operation, ErrorRecord error)
        {
            ScriptErrorAt(operation, error, 0);
        }

        public static void ScriptErrorAt(string operation, ErrorRecord error, long detectedAt)
        {
            if (!enabled || error == null) return;
            try
            {
                var source = error.InvocationInfo;
                // Recording can follow a mandatory shutdown. Keep the original
                // detection tick distinct from the time this record was queued.
                Append(operation, new {
                    detectedTicks = detectedAt, recordedTicks = Stopwatch.GetTimestamp(),
                    ticksPerSecond = Stopwatch.Frequency,
                    errorId = LocalText(error.FullyQualifiedErrorId),
                    line = source == null ? 0 : source.ScriptLineNumber,
                    column = source == null ? 0 : source.OffsetInLine,
                    stack = LocalText(error.ScriptStackTrace),
                    exceptions = Exceptions(error.Exception)
                }, true);
            }
            catch (Exception) { unavailable = true; }
        }

        private static object[] Exceptions(Exception error)
        {
            var entries = new List<object>();
            for (int i = 0; error != null && i < 32; ++i, error = error.InnerException)
            {
                Win32Exception native = error as Win32Exception;
                entries.Add(new { inner = i, type = LocalText(error.GetType().FullName),
                    hresult = error.HResult, win32 = native == null ? (int?)null : native.NativeErrorCode,
                    message = LocalText(error.Message), stack = LocalText(error.StackTrace) });
            }
            return entries.ToArray();
        }

        internal static void Error(string operation, Exception error)
        {
            if (!enabled) return;
            try { Append(operation, new { exceptions = Exceptions(error) }, true); }
            catch (Exception) { unavailable = true; }
        }

        internal static void Result(string operation, GuardResult value)
        {
            if (!enabled) return;
            try
            {
                if (value == null) { Write(operation, "null"); return; }
                // Do not serialise a GuardResult wholesale. It contains proof material and addresses.
                Append(operation, new {
                    value.Ok, value.Ready, value.ExitCode, message = LocalText(value.Message),
                    StartupStage = LocalText(value.StartupStage),
                    AdmissionTiming = LocalText(value.AdmissionTiming), GuardReason = LocalText(value.GuardReason),
                    ShutdownStatus = LocalText(value.ShutdownStatus),
                    ExitStatus = LocalText(value.ExitStatus), ExitFailureStage = LocalText(value.ExitFailureStage), value.ExitProbeAttempts,
                    ExitAttemptHistory = LocalText(value.ExitAttemptHistory), ExitAttemptTiming = LocalText(value.ExitAttemptTiming),
                    ExitCheckedUtc = LocalText(value.ExitCheckedUtc), CheckedUtc = LocalText(value.CheckedUtc),
                    Route = LocalText(value.Route), Firewall = LocalText(value.Firewall), value.BlockedAdapterCount, value.ProtectedTargetCount,
                    value.RunningClaudeCount, value.ProcessIdentityFailure,
                    ProtectionTrip = LocalText(value.ProtectionTrip),
                    TripId = LocalText(value.TripId), value.TripLogged,
                    InterruptedStep = LocalText(value.InterruptedStep),
                    FirewallTiming = LocalText(value.FirewallTiming),
                    value.SessionMonitored, value.AdoptedSession, value.DesktopReady, value.CliReady,
                    value.VerifiedDesktopSession, value.NewProgramCoverageMissing, value.RetryAfterRepair
                }, !value.Ok);
            }
            catch (Exception) { unavailable = true; }
        }

        private static void OnException(object sender, UnhandledExceptionEventArgs args)
        {
            Error("UnhandledException", args.ExceptionObject as Exception);
            if (args.IsTerminating) OnExit(null, EventArgs.Empty);
        }

        private static void OnExit(object sender, EventArgs args)
        {
            Finish(Environment.ExitCode);
        }

        internal static void Finish(int code)
        {
            try
            {
                lock (gate)
                {
                    if (!enabled) return;
                    Append("ProcessExit", code, true);
                    enabled = false;
                    Monitor.PulseAll(gate);
                }
                if (writer != null && Thread.CurrentThread != writer && !writer.Join(1800))
                    unavailable = true;
            }
            catch (Exception) { unavailable = true; }
        }
    }
}
