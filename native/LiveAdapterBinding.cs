using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace ClaudeGuardNative
{
    // Read a new IPv4 unicast snapshot for every decision. Never share one
    // between a checkpoint, a confirmation and the actual socket bind.
    internal static class LiveAdapterBinding
    {
        // IP_ADAPTER_ADDRESSES_LH through OperStatus. PhysicalAddress is
        // the fixed eight-byte field in iptypes.h.
        [StructLayout(LayoutKind.Sequential)]
        private struct Adapter
        {
            internal uint Length, IfIndex;
            internal IntPtr Next, Name, Unicast, Anycast, Multicast, Dns;
            internal IntPtr Suffix, Description, FriendlyName;
            internal ulong PhysicalAddress;
            internal uint PhysicalLength, Flags, Mtu, Type;
            internal int Status;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SocketAddress
        {
            internal IntPtr Pointer;
            internal int Length;
        }

        // IP_ADAPTER_UNICAST_ADDRESS_LH through DadState.
        [StructLayout(LayoutKind.Sequential)]
        private struct Unicast
        {
            internal uint Length, Flags;
            internal IntPtr Next;
            internal SocketAddress Address;
            internal int PrefixOrigin, SuffixOrigin, DadState;
        }

        private const uint IPv4Enabled = 0x80;
        private const uint SkipAnycastMulticastDnsAndNames = 2 | 4 | 8 | 32;
        private const uint Overflow = 111;
        private const int MaximumBytes = 4 * 1024 * 1024;
        private static readonly int AdapterSize = Marshal.SizeOf(typeof(Adapter));
        private static readonly int UnicastSize = Marshal.SizeOf(typeof(Unicast));

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetAdaptersAddresses(uint family, uint flags,
            IntPtr reserved, IntPtr buffer, ref uint bytes);

        // A false return means unavailable or malformed native data. Only
        // this case delegates to the original managed enumeration. A valid
        // snapshot with no unique answer remains a negative decision.
        internal static bool TryRead(IPAddress requested, int expectedIndex, string expectedId,
            out string single, out int owner)
        {
            single = null;
            owner = 0;
            if (IntPtr.Size != 8 || !BitConverter.IsLittleEndian || Environment.OSVersion.Platform != PlatformID.Win32NT)
                return false;
            uint bytes = 15 * 1024;
            try
            {
                for (int attempt = 0; attempt < 3 && bytes >= AdapterSize && bytes <= MaximumBytes; attempt++)
                {
                    int capacity = (int)bytes;
                    IntPtr buffer = Marshal.AllocHGlobal(capacity);
                    try
                    {
                        uint status = GetAdaptersAddresses((uint)AddressFamily.InterNetwork,
                            SkipAnycastMulticastDnsAndNames, IntPtr.Zero, buffer, ref bytes);
                        if (status == Overflow && bytes > capacity) continue;
                        if (status != 0 || bytes > capacity || bytes < AdapterSize) return false;
                        return TryParse(buffer, (int)bytes, requested, expectedIndex, expectedId, out single, out owner);
                    }
                    finally { Marshal.FreeHGlobal(buffer); }
                }
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
            return false;
        }

        private static bool Fits(IntPtr start, int length, IntPtr at, int size)
        {
            if (size < 0 || length < size || at == IntPtr.Zero) return false;
            long offset = at.ToInt64() - start.ToInt64();
            return offset >= 0 && offset <= length - size;
        }

        private static bool TryName(IntPtr start, int length, IntPtr name, out string id)
        {
            id = null;
            if (!Fits(start, length, name, 1)) return false;
            int limit = Math.Min(256, length - (int)(name.ToInt64() - start.ToInt64()));
            for (int i = 0; i < limit; i++)
            {
                byte value = Marshal.ReadByte(name, i);
                if (value > 127) return false;
                if (value != 0) continue;
                if (i == 0) return false;
                id = Marshal.PtrToStringAnsi(name, i).Trim('{', '}');
                return id.Length != 0;
            }
            return false;
        }

        // The selection check rejects duplicate usable addresses anywhere.
        // The per-socket check matches only the requested source, retaining
        // the stricter exact interface check even on a multi-address VPN.
        internal static bool TryParse(IntPtr start, int bytes, IPAddress requested,
            int expectedIndex, string expectedId, out string single, out int owner)
        {
            single = null;
            owner = 0;
            if (start == IntPtr.Zero || bytes < AdapterSize || bytes > MaximumBytes) return false;
            bool selecting = requested == null;
            string expected = String.IsNullOrEmpty(expectedId) ? null : expectedId.Trim('{', '}');
            var nodes = new HashSet<IntPtr>();
            var seen = selecting ? new HashSet<uint>() : null;
            uint selectedAddress = 0;
            int selectedIndex = 0;
            for (IntPtr nextAdapter = start; nextAdapter != IntPtr.Zero; )
            {
                IntPtr at = nextAdapter;
                if (!Fits(start, bytes, at, AdapterSize) || !nodes.Add(at)) return false;
                var adapter = (Adapter)Marshal.PtrToStructure(at, typeof(Adapter));
                if (adapter.Length < AdapterSize || adapter.Length > bytes ||
                    !Fits(start, bytes, at, (int)adapter.Length)) return false;
                nextAdapter = adapter.Next;
                if (adapter.Status != (int)OperationalStatus.Up) continue;
                if ((adapter.Flags & IPv4Enabled) == 0) return false;
                if (adapter.IfIndex == 0 || adapter.IfIndex > Int32.MaxValue) return false;
                int index = (int)adapter.IfIndex;
                string id;
                if (!TryName(start, bytes, adapter.Name, out id)) return false;
                bool sameId = String.Equals(id, expected, StringComparison.OrdinalIgnoreCase);
                bool selected = index == expectedIndex;
                if (selecting && selected != sameId) return true;
                for (IntPtr nextIp = adapter.Unicast; nextIp != IntPtr.Zero; )
                {
                    IntPtr ip = nextIp;
                    if (!Fits(start, bytes, ip, UnicastSize) || !nodes.Add(ip)) return false;
                    var row = (Unicast)Marshal.PtrToStructure(ip, typeof(Unicast));
                    if (row.Length < UnicastSize || row.Length > bytes ||
                        !Fits(start, bytes, ip, (int)row.Length)) return false;
                    nextIp = row.Next;
                    IntPtr socket = row.Address.Pointer;
                    if (row.Address.Length < 16 || !Fits(start, bytes, socket, row.Address.Length) ||
                        Marshal.ReadInt16(socket) != (short)AddressFamily.InterNetwork) return false;
                    // sockaddr_in stores the four address bytes at offset four.
                    uint address = unchecked((uint)Marshal.ReadInt32(socket, 4));
                    if (selecting)
                    {
                        if (address == 0 || (address & 255) == 127 || (address & 65535) == 0xfea9) continue;
                        if (!seen.Add(address)) return true;
                        if (!selected) continue;
                        if (selectedAddress != 0 ||
                            row.DadState != (int)DuplicateAddressDetectionState.Preferred) return true;
                        selectedAddress = address;
                    }
                    else
                    {
                        if (!requested.Equals(new IPAddress((long)address))) continue;
                        if (selectedIndex != 0 && selectedIndex != index)
                            throw new InvalidOperationException("The VPN source address has no unique interface identity.");
                        if ((expectedIndex > 0 && !selected) || (!String.IsNullOrEmpty(expectedId) && !sameId))
                            throw new InvalidOperationException("The VPN source interface identity changed after verification.");
                        selectedIndex = index;
                    }
                }
            }
            if (selectedAddress != 0) single = new IPAddress((long)selectedAddress).ToString();
            owner = selectedIndex;
            return true;
        }
    }
}
