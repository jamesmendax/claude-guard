#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'GuardMutex.cs'))
$source = $source.Replace('namespace ClaudeGuardNative', 'namespace GuardAdmissionTests')
$fixture = @'
namespace GuardAdmissionTests
{
    public static class AdmissionMutexFixture
    {
        static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }

        public static void Run(string caseName)
        {
            string prefix = @"Local\GuardAdmissionFixture-" + Guid.NewGuid().ToString("N");
            string writer = prefix + "-writer", desktop = prefix + "-desktop", studio = prefix + "-studio";
            string blocked = caseName.StartsWith("writer") ? writer : studio;
            bool deny = caseName.Contains("denied");
            bool persistent = caseName.Contains("persistent");
            bool limited = caseName == "limited unlocked";
            bool occupied = caseName == "occupied session";
            bool single = caseName == "writer denied single";
            bool cancelled = caseName == "writer cancelled";
            Exception workerError = null;
            using (var ready = new ManualResetEvent(false))
            using (var release = new ManualResetEvent(false))
            {
                var worker = new Thread(delegate()
                {
                    try
                    {
                        using (var owner = new Mutex(true, blocked))
                        {
                            if (deny || limited)
                            {
                                var security = new MutexSecurity();
                                security.SetAccessRuleProtection(true, false);
                                var sid = System.Security.Principal.WindowsIdentity.GetCurrent().User;
                                security.AddAccessRule(new MutexAccessRule(sid,
                                    limited ? MutexRights.Synchronize | MutexRights.Modify : MutexRights.ReadPermissions,
                                    AccessControlType.Allow));
                                owner.SetAccessControl(security);
                            }
                            if (limited) owner.ReleaseMutex();
                            ready.Set();
                            release.WaitOne(persistent || limited || occupied || cancelled ? 10000 : 600);
                            if (!limited) owner.ReleaseMutex();
                        }
                    }
                    catch (Exception error) { workerError = error; ready.Set(); }
                });
                worker.IsBackground = true;
                worker.Start();
                Mutex[] slots = null;
                try
                {
                    Require(ready.WaitOne(5000), "Fixture did not start.");
                    if (workerError != null) throw workerError;
                    if (deny)
                    {
                        bool inaccessible = false;
                        try { using (Mutex.OpenExisting(blocked, MutexRights.Synchronize | MutexRights.Modify)) {} }
                        catch (UnauthorizedAccessException) { inaccessible = true; }
                        Require(inaccessible, "The fixture kernel ACL did not deny the requested rights.");
                    }
                    Stopwatch clock = Stopwatch.StartNew();
                    int budget = persistent ? 350 : 3500;
                    Func<bool> stop = cancelled ? (Func<bool>)(() => clock.ElapsedMilliseconds >= 200) : null;
                    if (single)
                    {
                        Mutex only = GuardMutex.TryEnter(writer, budget);
                        if (only != null) slots = new[] { only };
                    }
                    else slots = GuardMutex.EnterSession(writer, new[] { desktop, studio }, budget, stop);
                    Require((slots == null) == (persistent || occupied || cancelled), "Unexpected admission: " + caseName);
                    if (persistent) Require(clock.ElapsedMilliseconds >= 300 && clock.ElapsedMilliseconds < 3000, "Denial exceeded its budget.");
                    if (occupied || cancelled) Require(clock.ElapsedMilliseconds < 2500, "Occupied session or cancellation waited for the foreground deadline.");
                    if (slots != null && !limited) Require(clock.ElapsedMilliseconds >= 200, "Entered before maintenance released its lock.");
                }
                finally
                {
                    GuardMutex.Release(slots);
                    release.Set();
                    Require(worker.Join(5000), "Fixture holder did not exit.");
                }
                if (workerError != null) throw workerError;
                // A different thread must now be able to take every lock, including the first
                // slot of a failed two-slot request. Same-thread waits could mask a leaked lock.
                bool free = false;
                var check = new Thread(delegate()
                {
                    Mutex[] all = GuardMutex.EnterSession(writer, new[] {desktop,studio}, 0, null);
                    free = all != null;
                    GuardMutex.Release(all);
                });
                check.Start(); Require(check.Join(5000) && free, "Partial ownership leaked: " + caseName);
            }
        }
    }
}
'@
Add-Type -TypeDefinition ($source + [Environment]::NewLine + $fixture)
foreach ($case in 'writer busy','writer denied','studio denied','writer denied single',
        'studio denied persistent','limited unlocked','occupied session','writer cancelled') {
    [GuardAdmissionTests.AdmissionMutexFixture]::Run($case)
    "PASS admission mutex: $case"
}
