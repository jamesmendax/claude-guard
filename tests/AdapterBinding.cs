using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

// Read the compiled methods without starting the product. The default test
// builds its own unshared adapter list and never enumerates real interfaces.
internal static class AdapterBinding
{
    private const string First = "{00000000-0000-0000-0000-00000000000A}";
    private const string Second = "{00000000-0000-0000-0000-00000000000B}";
    private const int Capacity = 4096;
    private static readonly IPAddress Source = new IPAddress(new byte[] { 192, 0, 2, 12 });
    private static readonly IPAddress Other = new IPAddress(new byte[] { 192, 0, 2, 13 });
    private static MethodInfo parse, read, original, select, originalOwner, find;
    private static int checks;

    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidOperationException("Binding test failed.");
        checks++;
    }

    private sealed class Sample : IDisposable
    {
        private readonly IntPtr start = Marshal.AllocHGlobal(Capacity);
        internal IntPtr At(int n) { return IntPtr.Add(start, n); }
        internal void Value(int n, int value) { Marshal.WriteInt32(start, n, value); }
        internal void Link(int n, int dest) { Marshal.WriteIntPtr(start, n, dest < 0 ? IntPtr.Zero : At(dest)); }
        internal void Address(int n, IPAddress value, int state)
        {
            Value(n, 64);
            Link(n + 16, n + 64);
            Value(n + 24, 16);
            Value(n + 40, state);
            Value(n + 64, 2);
            Marshal.Copy(value.GetAddressBytes(), 0, At(n + 68), 4);
        }
        private void Adapter(int n, int index, string name)
        {
            Value(n, 448);
            Value(n + 4, index);
            Link(n + 16, n + 448);
            Link(n + 24, n + 512);
            Value(n + 92, 128);
            Value(n + 104, 1);
            byte[] bytes = Encoding.ASCII.GetBytes(name);
            Marshal.Copy(bytes, 0, At(n + 448), bytes.Length);
        }
        internal void Reset()
        {
            Marshal.Copy(new byte[Capacity], 0, start, Capacity);
            Adapter(0, 7, First);
            Address(512, Source, 4);
            Link(8, 1024);
            Adapter(1024, 11, Second);
            Address(1536, Other, 4);
        }
        internal void Expect(string result, IPAddress source = null, int expectedOwner = 0,
            int index = 7, string guid = First, bool available = true)
        {
            object[] args = {start, Capacity, source, index, guid, null, 0};
            Require(available == (bool)parse.Invoke(null, args));
            Require((string)args[5] == result && (int)args[6] == expectedOwner);
        }
        internal void RejectOwner(int index, string guid)
        {
            try { Expect(null, Source, 7, index, guid); }
            catch (TargetInvocationException ex)
            {
                Require(ex.InnerException is InvalidOperationException);
                return;
            }
            throw new InvalidOperationException("No owner rejection.");
        }
        public void Dispose() { Marshal.FreeHGlobal(start); }
    }

    private static void Offline()
    {
        using (var v = new Sample())
        {
            v.Reset();
            v.Expect(Source.ToString(), guid: First.Trim('{', '}').ToLowerInvariant());
            v.Expect(Other.ToString(), index: 11, guid: Second);
            v.Expect(null, Source, 7);
            v.Expect(null, Source, 7, 0, null);
            v.Expect(null, index: 7, guid: Second);
            v.Expect(null, index: 11, guid: First);
            v.Expect(null, index: 33, guid: Guid.Empty.ToString());
            v.RejectOwner(11, First);
            v.RejectOwner(7, Second);
            v.Value(104, 2);
            v.Expect(null);
            v.Expect(null, Source);
            v.Reset();
            v.Link(24, -1);
            v.Expect(null);
            v.Expect(null, Source);
            v.Reset();
            for (int state = 0; state < 4; state++)
            {
                v.Value(512 + 40, state);
                v.Expect(null);
            }
            v.Reset();
            v.Address(1536, Source, 4);
            v.Expect(null);
            v.RejectOwner(7, First);
            v.Value(1024 + 104, 2);
            v.Expect(Source.ToString());
            v.Expect(null, Source, 7);
            v.Reset();
            v.Link(1536 + 8, 1664);
            v.Address(1664, Other, 4);
            v.Expect(null);
            v.Expect(null, Source, 7);
            v.Reset();
            v.Link(512 + 8, 640);
            v.Address(640, new IPAddress(new byte[] { 192, 0, 2, 14 }), 4);
            v.Expect(null);
            v.Expect(null, Source, 7);
            foreach (IPAddress ip in new[] {IPAddress.Loopback, IPAddress.Any,
                new IPAddress(new byte[] {169, 254, 3, 9}), new IPAddress(new byte[] {127, 4, 3, 2})})
            {
                v.Address(640, ip, 2);
                v.Expect(Source.ToString());
            }
            v.Reset();
            v.Value(0, 20);
            v.Expect(null, available:false);
            v.Reset();
            v.Value(512, 16);
            v.Expect(null, available:false);
            v.Reset();
            v.Link(8, 0);
            v.Expect(null, available:false);
            v.Reset();
            v.Link(512 + 8, 512);
            v.Expect(null, available:false);
            v.Reset();
            v.Link(16, Capacity + 1);
            v.Expect(null, available:false);
            v.Reset();
            v.Link(512 + 16, Capacity - 4);
            v.Expect(null, available:false);
            v.Reset();
            v.Value(512 + 24, 0);
            v.Expect(null, available:false);
            v.Reset();
            v.Value(512 + 64, 23);
            v.Expect(null, available:false);
            v.Reset();
            v.Value(92, 0);
            v.Expect(null, available:false);
            v.Reset();
            v.Value(4, 0);
            v.Expect(null, available:false);
        }
        Require(select.Invoke(null, new object[] {0, First}) == null);
        Require(select.Invoke(null, new object[] {7, ""}) == null);
        Console.WriteLine("PASS adapter fixtures assertions=" + checks);
    }

    private static string Query(bool native, int index, string id, ref long elapsed)
    {
        object[] args = native ? new object[] {null,index,id,null,0} : new object[] {index,id};
        long started = Stopwatch.GetTimestamp();
        object result = (native ? read : original).Invoke(null, args);
        elapsed += Stopwatch.GetTimestamp() - started;
        if (!native) return (string)result;
        Require((bool)result);
        return (string)args[3];
    }

    private static void Local()
    {
        int comparisons = 0, owners = 0, preferred = 0;
        long nativeTicks = 0, managedTicks = 0;
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                !nic.Supports(NetworkInterfaceComponent.IPv4)) continue;
            var props = nic.GetIPProperties();
            int index = props.GetIPv4Properties().Index;
            if (index <= 0) continue;
            string id = nic.Id;
            string baseline = Query(false, index, id, ref managedTicks);
            Require(Query(true, index, id, ref nativeTicks) == baseline);
            Require((string)select.Invoke(null, new object[]{index,id}) == baseline);
            comparisons++;
            if (baseline != null) preferred++;
            foreach (var row in props.UnicastAddresses)
            {
                var ip = row.Address;
                if (ip.AddressFamily != AddressFamily.InterNetwork ||
                    IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any)) continue;
                var args = new object[]{ip,index,id};
                Require((int)originalOwner.Invoke(null, args) == index);
                object[] native = {ip,index,id,null,0};
                Require((bool)read.Invoke(null, native) && (int)native[4] == index);
                Require((int)find.Invoke(null, args) == index);
                owners++;
            }
        }
        Require(comparisons > 0 && owners > 0 && preferred > 0);
        Console.WriteLine("PASS adapter local paired=" + comparisons + " owners=" + owners +
            " nativeUs=" + nativeTicks*1000000L/Stopwatch.Frequency +
            " managedUs=" + managedTicks*1000000L/Stopwatch.Frequency);
    }

    private static int Main(string[] args)
    {
        try
        {
            Require(args.Length == 2 && IntPtr.Size == 8);
            var image = Assembly.Load(File.ReadAllBytes(args[0]));
            Require(image.GetName().Version.ToString() == "2.1.36.0");
            const BindingFlags methods = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static;
            var reader = image.GetType("ClaudeGuardNative.LiveAdapterBinding", true);
            var probe = image.GetType("ClaudeGuardNative.ExitProbe", true);
            parse = reader.GetMethod("TryParse", methods);
            read = reader.GetMethod("TryRead", methods);
            original = probe.GetMethod("ManagedSingleAdapterAddress", methods);
            select = probe.GetMethod("SingleAdapterAddress", methods);
            originalOwner = probe.GetMethod("ManagedSourceInterface", methods);
            find = probe.GetMethod("FindSourceInterface", methods);
            if (args[1] == "--local") Local();
            else { Require(args[1] == "--offline"); Offline(); }
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Adapter check failed after " + checks + " assertions: " +
                ex.GetBaseException().GetType().Name);
            return 1;
        }
    }
}
