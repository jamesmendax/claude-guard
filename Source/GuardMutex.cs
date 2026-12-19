using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    public static class GuardMutex
    {
        public const int ForegroundWaitMs = 180000;
        private const int RetryMs = 200;
        private const uint Synchronize = 0x00100000, MutexModifyState = 0x00000001;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeWaitHandle CreateMutexExW(IntPtr attributes, string name, uint flags, uint desiredAccess);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeWaitHandle OpenEventW(uint desiredAccess, bool inherit, string name);

        private static Mutex Open(string name)
        {
            if (String.IsNullOrEmpty(name) || name.IndexOf('\0') >= 0) throw new ArgumentException("Expected a mutex name.", "name");
            // Atomically open or create with the current token's default DACL and only the two rights we use.
            Mutex mutex = new Mutex(false);
            try
            {
                using (SafeWaitHandle original = mutex.SafeWaitHandle)
                {
                    SafeWaitHandle named = CreateMutexExW(IntPtr.Zero, name, 0, Synchronize | MutexModifyState);
                    int error = Marshal.GetLastWin32Error();
                    if (named.IsInvalid)
                    {
                        named.Dispose();
                        if (error == 6) throw new WaitHandleCannotBeOpenedException(); // ERROR_INVALID_HANDLE: wrong object type.
                        throw Marshal.GetExceptionForHR(unchecked((int)0x80070000) | error, new IntPtr(-1));
                    }
                    mutex.SafeWaitHandle = named;
                }
                return mutex;
            }
            catch { mutex.Dispose(); throw; }
        }

        private static int Remaining(Stopwatch clock, int budget)
        {
            return (int)Math.Max(0L, budget - clock.ElapsedMilliseconds);
        }

        private static bool Retry(Stopwatch clock, int budget)
        {
            int left = Remaining(clock, budget);
            if (left == 0) return false;
            Thread.Sleep(Math.Min(RetryMs, left));
            return true;
        }

        public static Mutex TryEnter(string name, int milliseconds)
        {
            Stopwatch clock = Stopwatch.StartNew();
            while (true)
            {
                try
                {
                    Mutex mutex = Open(name);
                    bool owned = false;
                    try
                    {
                        try { owned = mutex.WaitOne(Remaining(clock, milliseconds)); }
                        catch (AbandonedMutexException) { owned = true; }
                        return owned ? mutex : null;
                    }
                    finally { if (!owned) mutex.Dispose(); }
                }
                catch (UnauthorizedAccessException)
                {
                    if (!Retry(clock, milliseconds)) throw;
                }
            }
        }

        internal static Mutex[] EnterSession(string writerName, string[] names, int milliseconds, Func<bool> cancelled)
        {
            Stopwatch clock = Stopwatch.StartNew();
            do
            {
                if (cancelled != null && cancelled()) return null;
                Mutex[] slots = new Mutex[names.Length];
                Mutex writer = null;
                bool admitted = false;
                try
                {
                    writer = TryEnter(writerName, 0);
                    if (writer != null)
                    {
                        for (int i = 0; i < names.Length; ++i)
                        {
                            slots[i] = TryEnter(names[i], 0);
                            if (slots[i] == null) return null; // An existing session owns this slot.
                        }
                        admitted = true;
                        return slots;
                    }
                }
                catch (UnauthorizedAccessException)
                {
                    // An elevated refresh can own a mutex that this token cannot open.
                    // Never treat denial as admission. Retry only after dropping all gates.
                }
                catch (WaitHandleCannotBeOpenedException)
                {
                    // A different kind of kernel object cannot coordinate a Guard session.
                    return null;
                }
                finally
                {
                    try { if (!admitted) Release(slots); }
                    finally { if (writer != null) { writer.ReleaseMutex(); writer.Dispose(); } }
                }
            } while (Retry(clock, milliseconds));
            return null;
        }

        // Admission is serialized with the pre-conversation and earlier conversation builds.
        // A shared group must already carry this build and installation's marker before joining.
        internal static Mutex[] EnterConversation(string writerName, string desktopName, string studioName, string groupIdentity,
            bool cli, int cliSlots, int milliseconds, Func<bool> cancelled, Func<bool> verifyOwner, Action<int> publish,
            out EventWaitHandle[] group, bool manualUpdate = false)
        {
            if (String.IsNullOrEmpty(groupIdentity)) throw new ArgumentException("Expected a Guard group identity.", "groupIdentity");
            group = null;
            string groupName = studioName + "-ConversationGroup-v1-" + groupIdentity + (manualUpdate ? "-ManualUpdate" : "");
            Stopwatch clock = Stopwatch.StartNew();
            do
            {
                if (cancelled != null && cancelled()) return null;
                Mutex writer = null, slot = null;
                EventWaitHandle legacyDesktop = null, legacyStudio = null, marker = null;
                EventWaitHandle legacyDesktopSlot = null, legacyCliSlot = null;
                try
                {
                    writer = TryEnter(writerName, 0);
                    if (writer != null)
                    {
                        bool newDesktop, newStudio;
                        legacyDesktop = new EventWaitHandle(false, EventResetMode.ManualReset, desktopName, out newDesktop);
                        legacyStudio = new EventWaitHandle(false, EventResetMode.ManualReset, studioName, out newStudio);
                        bool newGroup = newDesktop && newStudio;
                        if (manualUpdate && !newGroup) return null;
                        if (newGroup)
                        {
                            bool newMarker;
                            marker = new EventWaitHandle(false, EventResetMode.ManualReset, groupName, out newMarker);
                            if (!newMarker) return null;
                        }
                        else if (!EventWaitHandle.TryOpenExisting(groupName, out marker)) return null;

                        // Earlier conversation builds probe the Desktop slot and CLI slot zero
                        // as mutexes. The incompatible object type rejects them before launch.
                        bool newDesktopBlocker, newCliBlocker;
                        legacyDesktopSlot = new EventWaitHandle(false, EventResetMode.ManualReset, desktopName + "-Desktop", out newDesktopBlocker);
                        legacyCliSlot = new EventWaitHandle(false, EventResetMode.ManualReset, studioName + "-0", out newCliBlocker);
                        if (newGroup && (!newDesktopBlocker || !newCliBlocker)) return null;
                        // Process teardown can leave a marker handle alive after the other group
                        // handles disappear. A live matching owner must back an existing marker.
                        if (!newGroup && !verifyOwner()) return null;
                        int index = -1;
                        if (cli)
                        {
                            for (index = 0; index < cliSlots; ++index)
                            {
                                slot = TryEnter(studioName + "-ConversationSlot-v1-CLI-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture), 0);
                                if (slot != null) break;
                            }
                        }
                        else slot = TryEnter(desktopName + "-ConversationSlot-v1-Desktop", 0);
                        if (slot == null) return null;
                        publish(index);
                        Mutex[] held = new[] { slot };
                        slot = null;
                        // Keep the old gates until after this owner's identity marker is released.
                        group = new[] { marker, legacyDesktopSlot, legacyCliSlot, legacyDesktop, legacyStudio };
                        marker = legacyDesktopSlot = legacyCliSlot = legacyDesktop = legacyStudio = null;
                        return held;
                    }
                }
                catch (UnauthorizedAccessException) { /* An elevated writer can temporarily deny open. */ }
                catch (WaitHandleCannotBeOpenedException) { return null; }
                finally
                {
                    if (slot != null) { slot.ReleaseMutex(); slot.Dispose(); }
                    if (marker != null) marker.Dispose();
                    if (legacyDesktopSlot != null) legacyDesktopSlot.Dispose();
                    if (legacyCliSlot != null) legacyCliSlot.Dispose();
                    if (legacyDesktop != null) legacyDesktop.Dispose();
                    if (legacyStudio != null) legacyStudio.Dispose();
                    if (writer != null) { writer.ReleaseMutex(); writer.Dispose(); }
                }
            } while (Retry(clock, milliseconds));
            return null;
        }

        public static bool HasConversationGroup(string legacyStudioName)
        {
            using (SafeWaitHandle group = OpenEventW(Synchronize, false, legacyStudioName))
            {
                if (!group.IsInvalid) return true;
                int error = Marshal.GetLastWin32Error();
                if (error == 2 || error == 6) return false; // Absent, or a legacy mutex; the caller then checks that mutex.
                throw new System.ComponentModel.Win32Exception(error);
            }
        }

        internal static void Release(Mutex[] slots)
        {
            if (slots == null) return;
            for (int i = slots.Length - 1; i >= 0; --i)
            {
                if (slots[i] == null) continue;
                try { slots[i].ReleaseMutex(); }
                finally { slots[i].Dispose(); }
            }
        }
    }
}
