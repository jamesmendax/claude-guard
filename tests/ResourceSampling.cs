using System;
using System.Reflection;
using System.Runtime.InteropServices;

// Exercises only pure calculations and a synthetic x64 buffer in the packaged
// assembly. No Guard entry point, host process snapshot or client is invoked.
internal static class ResourceSampling
{
    private delegate bool Read(IntPtr data, int length, int self, bool pressure,
        out int count, out long[] top, out string[] categories);

    private static void Check(bool result, string label)
    {
        if (!result) throw new InvalidOperationException(label);
    }

    private static T Bind<T>(Type source, string name) where T : class
    {
        MethodInfo method = source.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static);
        return (T)(object)Delegate.CreateDelegate(typeof(T), method);
    }

    private static void Layout(Type source, string name, int size, string field, int offset)
    {
        Type structure = source.GetNestedType(name, BindingFlags.NonPublic);
        Check(Marshal.SizeOf(structure) == size && Marshal.OffsetOf(structure, field).ToInt32() == offset, name);
    }

    private static void Reject(Read read, IntPtr data, int length, int self, string label)
    {
        int count;
        long[] top;
        string[] categories;
        Check(!read(data, length, self, true, out count, out top, out categories) &&
            count == -1 && top == null && categories == null, label);
    }

    private static void Name(IntPtr data, int row, string name)
    {
        Check(name.Length <= 63, "fixture name");
        Marshal.WriteInt16(data, row + 56, (short)(2 * name.Length));
        Marshal.WriteInt16(data, row + 58, (short)(2 * name.Length + 2));
        Marshal.WriteInt64(data, row + 64, data.ToInt64() + row + 416);
        for (int i = 0; i < name.Length; i++)
            Marshal.WriteInt16(data, row + 416 + 2 * i, (short)name[i]);
        Marshal.WriteInt16(data, row + 416 + 2 * name.Length, 0);
    }

    private static void First(Read read, IntPtr data, int length, int self, string expected)
    {
        int count;
        long[] top;
        string[] categories;
        Check(read(data, length, self, true, out count, out top, out categories) &&
            count == 2 && top[0] == 1792 && categories[0] == expected && categories[1] == "Browser",
            "fixed classification or safe fallback");
    }

    private static void Main(string[] args)
    {
        Check(args.Length == 1 && IntPtr.Size == 8, "x64 test");
        Type source = Assembly.LoadFile(args[0]).GetType("ClaudeGuardNative.ResourceSnapshot", true);
        Layout(source, "MemoryStatus", 64, "freePhysical", 16);
        Layout(source, "PerformanceInfo", 104, "pageSize", 80);
        Layout(source, "ProcessCounters", 80, "privateUsage", 72);
        var bytes = Bind<Func<ulong, ulong, long>>(source, "Bytes");
        var pressure = Bind<Func<long, long, long, long, bool>>(source, "UnderPressure");
        var read = Bind<Read>(source, "ReadRows");
        Check(bytes(4, 4096) == 16384 && bytes(0, 4096) == 0, "page units");
        Check(bytes(4, 0) == -1 && bytes(ulong.MaxValue, 4096) == -1, "unknown and overflow");
        const long mib = 1048576;
        Check(!pressure(-1, -1, -1, -1), "unknown counters");
        Check(pressure(8192 * mib, 46 * mib, -1, -1), "low physical memory");
        Check(pressure(16384 * mib, 800 * mib, -1, -1), "relative pressure");
        Check(!pressure(65536 * mib, 1025 * mib, -1, -1), "relative threshold cap");
        Check(pressure(-1, -1, 1536 * mib, 2048 * mib), "commit pressure");
        Check(!pressure(8192 * mib, 513 * mib, 1535 * mib, 2048 * mib), "healthy counters");

        const int stride = 544, self = 13, leader = stride * 7;
        long[] sizes = { 9000, 321, 127, 15000, 511, 130, 1800, 1802 };
        int length = sizes.Length * stride;
        IntPtr data = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.Copy(new byte[length], 0, data, length);
            for (int i = 0; i < sizes.Length; i++)
            {
                int start = stride * i;
                Marshal.WriteInt32(data, start, i + 1 == sizes.Length ? 0 : stride);
                Marshal.WriteInt32(data, start + 4, 2);
                Marshal.WriteInt64(data, start + 64, -1);
                Marshal.WriteInt64(data, start + 80, i == 0 ? 0 : 10 + i);
                Marshal.WriteInt64(data, start + 144, sizes[i] * mib);
            }
            Name(data, stride, "FlClash.exe");
            Name(data, stride * 4, "svchost.exe");
            Name(data, stride * 6, "firefox.exe");
            Name(data, leader, "ClAuDe.ExE");
            int count;
            long[] top;
            string[] categories;
            for (int round = 0; round < 2180; round++)
            {
                bool low = (round & 1) == 0;
                Check(read(data, length, self, low, out count, out top, out categories) && count == 2, "self thread count");
                if (low)
                    Check(top.Length == 4 && categories.Length == 4 && top[0] == 1792 && top[1] == 1792 &&
                        top[2] == 448 && top[3] == 320 && categories[0] == "Claude" && categories[1] == "Browser" &&
                        categories[2] == "Windows" && categories[3] == "Proxy", "rank before rounding, no self or idle");
                else Check(top == null && categories == null, "no ranking outside pressure");
            }
            Name(data, leader, "ClaudeGuardNativeConsole-2.1.36-x64.exe");
            First(read, data, length, self, "Guard");
            Name(data, leader, "node.exe");
            First(read, data, length, self, "Development");
            foreach (string unknown in new[] { "sample.exe", "other/claude.exe", "claude.exe\0suffix", "my-claude.exe" })
            {
                Name(data, leader, unknown);
                First(read, data, length, self, "Unclassified");
            }
            Name(data, leader, "claude.exe");
            long address = data.ToInt64();
            foreach (long bad in new[] { -1L, 0L, long.MaxValue - 1, address - 8, address + stride + 416,
                address + leader, address + leader + 415, address + leader + 417, address + length - 20,
                address + length, address + length + 8 })
            {
                Marshal.WriteInt64(data, leader + 64, bad);
                First(read, data, length, self, "Unclassified");
            }
            Name(data, leader, "claude.exe");
            foreach (short maximum in new short[] { -1, 0, 18, 21, 130 })
            {
                Marshal.WriteInt16(data, leader + 58, maximum);
                First(read, data, length, self, "Unclassified");
            }
            Name(data, leader, "claude.exe");
            foreach (short invalid in new short[] { -1, 0, 19, 130 })
            {
                Marshal.WriteInt16(data, leader + 56, invalid);
                First(read, data, length, self, "Unclassified");
            }
            Name(data, leader, "claude.exe");
            Reject(read, data, length, 999, "self missing");
            Reject(read, data, length - 129, self, "last row truncated");
            Reject(read, data, 2097153, self, "byte cap");
            Reject(read, IntPtr.Zero, length, self, "missing buffer");
            foreach (int bad in new[] { -8, 8, 411, 408, length, int.MaxValue })
            {
                Marshal.WriteInt32(data, 0, bad);
                Reject(read, data, length, self, "bad row size");
            }
            Marshal.WriteInt32(data, 0, stride);
            Marshal.WriteInt32(data, 4, int.MaxValue);
            Reject(read, data, length, self, "thread overflow");
            Marshal.WriteInt32(data, 4, 2);
            Marshal.WriteInt64(data, 7 * stride + 80, self);
            Reject(read, data, length, self, "duplicate self");
        }
        finally { Marshal.FreeHGlobal(data); }
        Console.WriteLine("PASS resource sampling");
    }
}
