#Requires -Version 5.1
param([string]$HoldNamespace, [string]$HoldIdentity, [switch]$PublishedBuild)

$ErrorActionPreference = 'Stop'
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'GuardMutex.cs'))
$source = $source.Replace('namespace ClaudeGuardNative', 'namespace GuardAdmissionTests')
$fixture = @'
namespace GuardAdmissionTests
{
    using System.Security.AccessControl;

    public static class AdmissionMutexFixture
    {
        [DllImport("ntdll.dll", ExactSpelling = true)]
        static extern int NtQueryObject(SafeWaitHandle handle, int infoClass, [Out] byte[] info, int length, out int returned);

        static void CheckHandleRights(Mutex mutex)
        {
            byte[] info = new byte[56]; // PUBLIC_OBJECT_BASIC_INFORMATION
            int returned;
            int status = NtQueryObject(mutex.SafeWaitHandle, 0, info, info.Length, out returned);
            Require(status == 0 && returned >= 8,
                "ObjectBasicInformation failed with status " + status.ToString("X8") + " and length " + returned);
            Require(BitConverter.ToUInt32(info, 4) == (uint)(MutexRights.Synchronize | MutexRights.Modify),
                "The granted kernel handle access must be exactly Synchronize and Modify.");
        }

        static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }

        static void ReleaseConversation(Mutex[] slots, EventWaitHandle[] group)
        {
            try { GuardMutex.Release(slots); }
            finally { if (group != null) foreach (EventWaitHandle handle in group) handle.Dispose(); }
        }

        // The published conversation builds shared the two old events and then
        // attempted their original mutex names, claiming the first free CLI slot.
        static Mutex[] EnterPublishedConversation(string prefix, bool cli, out EventWaitHandle[] group)
        {
            group = null;
            Mutex writer = null;
            EventWaitHandle desktop = null, studio = null;
            try
            {
                writer = GuardMutex.TryEnter(prefix + "writer", 0);
                if (writer == null) return null;
                desktop = new EventWaitHandle(false, EventResetMode.ManualReset, prefix + "desktop");
                studio = new EventWaitHandle(false, EventResetMode.ManualReset, prefix + "studio");
                Mutex slot = cli ? GuardMutex.TryEnter(prefix + "studio-0", 0) : GuardMutex.TryEnter(prefix + "desktop-Desktop", 0);
                if (cli && slot == null) slot = GuardMutex.TryEnter(prefix + "studio-1", 0);
                if (slot == null) return null;
                group = new[] { desktop, studio };
                desktop = studio = null;
                return new[] { slot };
            }
            catch (WaitHandleCannotBeOpenedException) { return null; }
            finally
            {
                if (desktop != null) desktop.Dispose();
                if (studio != null) studio.Dispose();
                if (writer != null) { writer.ReleaseMutex(); writer.Dispose(); }
            }
        }

        static Mutex[] EnterCurrentConversation(string prefix, string identity, Func<bool> verifyOwner, Action<int> publish, out EventWaitHandle[] group)
        {
            return GuardMutex.EnterConversation(prefix + "writer", prefix + "desktop", prefix + "studio", identity,
                true, 32, 0, null, verifyOwner, publish, out group);
        }

        public static bool CanEnterConversation(string prefix, string identity, bool published, bool cli)
        {
            EventWaitHandle[] group;
            bool notified = false;
            Mutex[] slots = published ? EnterPublishedConversation(prefix, cli, out group) :
                EnterCurrentConversation(prefix, identity, () => true, index => notified = true, out group);
            ReleaseConversation(slots, group);
            if (!published) Require(notified == (slots != null), "Publication disagreed with admission.");
            return slots != null;
        }

        public static void HoldConversation(string prefix, string identity, bool published)
        {
            using (var ready = EventWaitHandle.OpenExisting(prefix + "ready"))
            using (var finish = EventWaitHandle.OpenExisting(prefix + "finish"))
            {
                EventWaitHandle[] group;
                Mutex[] slots = published ? EnterPublishedConversation(prefix, true, out group) :
                    EnterCurrentConversation(prefix, identity, () => false, index => Require(index == 0, "Unexpected CLI slot"), out group);
                try
                {
                    Require(slots != null, "The first process could not open the group.");
                    ready.Set();
                    Require(finish.WaitOne(15000), "Timed out waiting for the other test process.");
                }
                finally { ReleaseConversation(slots, group); }
            }
        }

        public static void CheckOrphanedIdentity()
        {
            string prefix = @"Local\GuardOrphanFixture-" + Guid.NewGuid().ToString("N");
            Func<bool> mustBeNewGroup = () => { throw new InvalidOperationException("A first owner challenged for an existing owner."); };
            EventWaitHandle[] departed;
            Mutex[] original = EnterCurrentConversation(prefix, "BuildA", mustBeNewGroup, index => {}, out departed);
            Require(original != null, "Could not establish the original group.");
            GuardMutex.Release(original);
            using (EventWaitHandle orphanMarker = departed[0])
            {
                for (int i = 1; i < departed.Length; ++i) departed[i].Dispose();
                EventWaitHandle[] successor;
                Mutex[] current = EnterCurrentConversation(prefix, "BuildB", mustBeNewGroup, index => {}, out successor);
                try
                {
                    Require(current != null, "A stale other-build marker prevented the next group opening.");
                    foreach (string identity in new[] { "BuildA", "BuildB" })
                    {
                        EventWaitHandle[] joinedGroup;
                        bool challenged = false;
                        Mutex[] joined = EnterCurrentConversation(prefix, identity, () => { challenged = true; return false; },
                            index => { throw new Exception("A group with no authenticated owner published a slot."); }, out joinedGroup);
                        ReleaseConversation(joined, joinedGroup);
                        Require(challenged && joined == null, "A stale or closing group admitted " + identity + ".");
                    }
                    Require(CanEnterConversation(prefix, "BuildB", false, true), "A compatible live owner was rejected.");
                }
                finally { ReleaseConversation(current, successor); }
            }
            Require(CanEnterConversation(prefix, "BuildA", false, true), "Stale handles prevented a normal restart.");
        }

        public static void CheckConversations()
        {
            string prefix = @"Local\GuardMultiFixture-" + Guid.NewGuid().ToString("N");
            string writer = prefix + "writer", desktop = prefix + "desktop", pool = prefix + "studio";
            var entered = new ManualResetEvent[3];
            var finish = new ManualResetEvent[3];
            var workers = new Thread[3];
            var errors = new Exception[3];
            try
            {
                for (int i = 0; i < workers.Length; ++i)
                {
                    int n = i;
                    entered[n] = new ManualResetEvent(false);
                    finish[n] = new ManualResetEvent(false);
                    workers[n] = new Thread(delegate()
                    {
                        EventWaitHandle[] group = null;
                        Mutex[] slots = null;
                        try
                        {
                            slots = GuardMutex.EnterConversation(writer, desktop, pool, "SameBuildAndInstallation", n != 2, 2, 3000, null, () => true,
                                index => Require(index == (n == 2 ? -1 : n), "Wrong reserved slot"), out group);
                            Require(slots != null, "Concurrent conversation denied");
                            entered[n].Set();
                            finish[n].WaitOne(10000);
                        }
                        catch (Exception error) { errors[n] = error; }
                        finally
                        {
                            ReleaseConversation(slots, group);
                            entered[n].Set();
                        }
                    });
                    workers[n].Start();
                    Require(entered[n].WaitOne(5000) && errors[n] == null, "Failed to open conversation " + n + ": " + errors[n]);
                }
                EventWaitHandle[] overflow;
                Require(GuardMutex.EnterConversation(writer, desktop, pool, "SameBuildAndInstallation", true, 2, 100, null, () => true,
                    index => { throw new Exception("Capacity was not enforced"); }, out overflow) == null, "Overflow admitted");
                Require(GuardMutex.HasConversationGroup(pool), "No live conversation group");
                Require(GuardMutex.EnterSession(writer, new[] {pool}, 0, null) == null, "Legacy exclusive admission overlapped");
                Require(GuardMutex.EnterSession(writer, new[] {desktop}, 0, null) == null, "Pre-Studio exclusive admission overlapped");
                finish[0].Set();
                Require(workers[0].Join(5000) && GuardMutex.HasConversationGroup(pool), "First CLI retired the group");
                finish[2].Set();
                Require(workers[2].Join(5000) && GuardMutex.HasConversationGroup(pool), "Desktop retired the remaining CLI");
                finish[1].Set();
                Require(workers[1].Join(5000) && !GuardMutex.HasConversationGroup(pool), "Final exit retained the group");
                foreach (string legacyName in new[] { desktop, pool, desktop + "-Desktop", pool + "-0" })
                    using (var legacy = new Mutex(false, legacyName))
                        Require(GuardMutex.EnterConversation(writer, desktop, pool, "SameBuildAndInstallation", true, 2, 0, null, () => true,
                            index => { }, out overflow) == null && !GuardMutex.HasConversationGroup(pool), "Legacy mutex was ignored");
            }
            finally
            {
                for (int i = 0; i < workers.Length; ++i)
                {
                    if (finish[i] != null) finish[i].Set();
                    if (workers[i] != null) workers[i].Join(5000);
                    if (finish[i] != null) finish[i].Dispose();
                    if (entered[i] != null) entered[i].Dispose();
                }
            }
        }

        public static void Run(string caseName)
        {
            string prefix = @"Local\GuardAdmissionFixture-" + Guid.NewGuid().ToString("N");
            string writer = prefix + "-writer", desktop = prefix + "-desktop", studio = prefix + "-studio";
            if (caseName == "wrong object type")
            {
                using (var other = new EventWaitHandle(false, EventResetMode.ManualReset, studio))
                    Require(GuardMutex.EnterSession(writer, new[] { desktop, studio }, 0, null) == null,
                        "A different named kernel object was admitted as a mutex.");
                return;
            }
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
                        try { using (Mutex.OpenExisting(blocked)) {} }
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
                    if (slots != null) foreach (Mutex slot in slots) CheckHandleRights(slot);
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
$compilerOptions = @{}
if ($PSVersionTable.PSEdition -eq 'Core') {
    $compilerOptions.ReferencedAssemblies = (Get-ChildItem -LiteralPath (Join-Path $PSHOME 'ref') -Filter '*.dll').FullName
}
Add-Type -TypeDefinition ($source + [Environment]::NewLine + $fixture) @compilerOptions
if ($HoldNamespace) {
    [GuardAdmissionTests.AdmissionMutexFixture]::HoldConversation($HoldNamespace, $HoldIdentity, $PublishedBuild.IsPresent)
    return
}

[GuardAdmissionTests.AdmissionMutexFixture]::CheckConversations()
'PASS conversation admission: multiple CLI and Desktop, capacity, independent exits and legacy exclusion'
[GuardAdmissionTests.AdmissionMutexFixture]::CheckOrphanedIdentity()
'PASS orphan marker and closing owner cannot attest entry into a live group'
foreach ($scenario in 'Current','Published','Crash') {
    $publishedFirst = $scenario -ceq 'Published'
    $prefix = 'Local\GuardCrossBuildFixture-' + [guid]::NewGuid().ToString('N')
    $ready = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, ($prefix + 'ready'))
    $finish = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, ($prefix + 'finish'))
    $owner = $null
    try {
        $windowsShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        $arguments = @('-NoProfile', '-File', ('"' + $PSCommandPath + '"'), '-HoldNamespace', $prefix, '-HoldIdentity', 'BuildAInstallOne')
        if ($publishedFirst) { $arguments += '-PublishedBuild' }
        $owner = Start-Process -FilePath $windowsShell -ArgumentList $arguments -WindowStyle Hidden -PassThru
        if (-not $ready.WaitOne(10000)) { throw 'The separate Guard admission process did not claim its group.' }
        if ([GuardAdmissionTests.AdmissionMutexFixture]::CanEnterConversation($prefix, 'BuildAInstallOne', $false, $true) -eq $publishedFirst) {
            throw 'The active group failed to distinguish a compatible build from a published group without an identity.'
        }
        foreach ($identity in 'BuildAInstallTwo','BuildBInstallOne') {
            if ([GuardAdmissionTests.AdmissionMutexFixture]::CanEnterConversation($prefix, $identity, $false, $true)) {
                throw "An incompatible group joined using $identity."
            }
        }
        if (-not $publishedFirst) {
            foreach ($cli in $false,$true) {
                if ([GuardAdmissionTests.AdmissionMutexFixture]::CanEnterConversation($prefix, '', $true, $cli)) {
                    throw "A published build joined an incompatible active group with CLI=$cli."
                }
            }
        }
        if ($scenario -ceq 'Crash') {
            $owner.Kill()
        } else {
            [void]$finish.Set()
        }
        if (-not $owner.WaitForExit(10000) -or ($scenario -cne 'Crash' -and $owner.ExitCode -ne 0)) {
            throw 'The separate Guard admission process failed.'
        }
        if (-not [GuardAdmissionTests.AdmissionMutexFixture]::CanEnterConversation($prefix, 'BuildBInstallOne', $false, $true) -or
            -not [GuardAdmissionTests.AdmissionMutexFixture]::CanEnterConversation($prefix, '', $true, $false)) {
            throw 'The last exit did not release the new or published format.'
        }
        "PASS cross-process conversation build and installation isolation, scenario=$scenario"
    } finally {
        [void]$finish.Set()
        if ($owner) {
            if (-not $owner.WaitForExit(5000)) { $owner.Kill(); $owner.WaitForExit() }
            $owner.Dispose()
        }
        $finish.Dispose()
        $ready.Dispose()
    }
}
foreach ($case in 'writer busy','writer denied','studio denied','writer denied single',
        'studio denied persistent','limited unlocked','occupied session','writer cancelled','wrong object type') {
    [GuardAdmissionTests.AdmissionMutexFixture]::Run($case)
    "PASS admission mutex: $case"
}
