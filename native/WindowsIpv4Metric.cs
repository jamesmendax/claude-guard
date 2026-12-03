using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace ClaudeGuardNative
{
    public sealed class WindowsIpv4Metric
    {
        public uint InterfaceIndex { get; private set; }
        public Guid AdapterGuid { get; private set; }
        public uint Metric { get; private set; }

        // IP_ADAPTER_ADDRESSES_LH, through Ipv4Metric. The native structure continues after these fields.
        [StructLayout(LayoutKind.Sequential)]
        private struct Adapter
        {
            internal uint Length, IfIndex;
            internal IntPtr Next, AdapterName, FirstUnicast, FirstAnycast, FirstMulticast, FirstDns;
            internal IntPtr DnsSuffix, Description, FriendlyName;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] internal byte[] PhysicalAddress;
            internal uint PhysicalAddressLength, Flags, Mtu, IfType, OperStatus, Ipv6IfIndex;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] internal uint[] ZoneIndices;
            internal IntPtr FirstPrefix;
            internal ulong TransmitLinkSpeed, ReceiveLinkSpeed;
            internal IntPtr FirstWins, FirstGateway;
            internal uint Ipv4Metric;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr buffer, ref uint size);

        public static WindowsIpv4Metric[] Read()
        {
            const uint afInet = 2;
            const uint skipAddressLists = 1 | 2 | 4 | 8;
            const uint bufferOverflow = 111;
            uint bytes = 15 * 1024;
            int required = Marshal.SizeOf(typeof(Adapter));
            for (int attempt = 0; attempt < 3; attempt++)
            {
                IntPtr buffer = Marshal.AllocHGlobal(checked((int)bytes));
                try
                {
                    uint result = GetAdaptersAddresses(afInet, skipAddressLists, IntPtr.Zero, buffer, ref bytes);
                    if (result == bufferOverflow) continue;
                    if (result != 0) break;
                    var records = new List<WindowsIpv4Metric>();
                    for (IntPtr p = buffer; p != IntPtr.Zero; )
                    {
                        if (Marshal.ReadInt32(p) < required) return new WindowsIpv4Metric[0];
                        var row = (Adapter)Marshal.PtrToStructure(p, typeof(Adapter));
                        Guid id;
                        if (row.IfIndex != 0 && Guid.TryParse(Marshal.PtrToStringAnsi(row.AdapterName), out id))
                            records.Add(new WindowsIpv4Metric { InterfaceIndex = row.IfIndex, AdapterGuid = id, Metric = row.Ipv4Metric });
                        p = row.Next;
                    }
                    return records.ToArray();
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            return new WindowsIpv4Metric[0];
        }
    }
}
