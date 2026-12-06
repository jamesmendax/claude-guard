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
