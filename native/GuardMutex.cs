using System;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Threading;

namespace ClaudeGuardNative
{
    public static class GuardMutex
    {
        public const int ForegroundWaitMs = 180000;
        private const int RetryMs = 200;

        private static Mutex Open(string name)
        {
            Mutex mutex;
            if (Mutex.TryOpenExisting(name, MutexRights.Synchronize | MutexRights.Modify, out mutex))
                return mutex;
            // Creation uses the current token's default security descriptor. An existing
            // object created in this race is still subject to Windows access checks.
            return new Mutex(false, name);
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
