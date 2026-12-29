using System;
using System.Collections.Generic;

namespace ClaudeGuardNative
{
    // One instance per fresh IPv4 table. No route or protection decision survives a read.
    public sealed class PublicRouteSelector
    {
        private const ulong Limit = 1UL << 32;
        // Half-open intervals, in the same order as the standalone PowerShell reader.
        private static readonly ulong[] LocalBounds = {
            0x00000000UL, 0x01000000UL, 0x0a000000UL, 0x0b000000UL,
            0x64400000UL, 0x64800000UL, 0x7f000000UL, 0x80000000UL,
            0xa9fe0000UL, 0xa9ff0000UL, 0xac100000UL, 0xac200000UL,
            0xc0a80000UL, 0xc0a90000UL, 0xe0000000UL, Limit
        };

        private struct Choice
        {
            internal int Index;
            internal long Cost;
            internal bool Alive, AllAlive, Tied, Unknown, Multiple;

            internal void Consider(int index, long cost, bool known, bool alive)
            {
                Multiple |= Index != index;
                AllAlive &= alive;
                if (!known || Unknown)
                {
                    // Without a metric, no other interface can be ruled out. On one
                    // interface every possible winner must have a usable state.
                    Unknown = true;
                    Alive = AllAlive;
                    return;
                }
                if (cost < Cost)
                {
                    Index = index;
                    Cost = cost;
                    Alive = alive;
                    Tied = false;
                }
                else if (cost == Cost)
                {
                    Tied |= Index != index;
                    Alive &= alive;
                }
            }
        }

        private readonly Dictionary<ulong, Choice> networks;
        private readonly ulong[] boundaries;
        private int count;
        private ulong lengths;
        private bool valid;

        public PublicRouteSelector(int capacity)
        {
            if (capacity < 0) throw new ArgumentOutOfRangeException("capacity");
            boundaries = new ulong[checked(LocalBounds.Length + capacity * 2)];
            Array.Copy(LocalBounds, boundaries, LocalBounds.Length);
            count = LocalBounds.Length;
            networks = new Dictionary<ulong, Choice>(capacity);
            valid = true;
        }

        private static int Number(string text, ref int cursor, int maximum, char delimiter)
        {
            int start = cursor;
            int value = 0;
            while (cursor < text.Length && text[cursor] >= '0' && text[cursor] <= '9')
            {
                value = value * 10 + (text[cursor++] - '0');
                if (value > maximum) throw new FormatException("IPv4 prefix component out of range.");
            }
            if (cursor == start || (cursor - start > 1 && text[start] == '0') ||
                (delimiter == '\0' ? cursor != text.Length : cursor == text.Length || text[cursor++] != delimiter))
                throw new FormatException("Windows returned an invalid IPv4 route prefix.");
            return value;
        }

        public void Add(int index, string prefix, string state, bool known, long cost)
        {
            if (!valid) throw new InvalidOperationException("The route table is incomplete.");
            valid = false;
            if (index <= 0 || prefix == null || cost < 0)
                throw new InvalidOperationException("Invalid IPv4 interface or metric.");
            int cursor = 0;
            ulong address = 0;
            for (int component = 0; component < 4; component++)
                address = (address << 8) | (uint)Number(prefix, ref cursor, 255, component < 3 ? '.' : '/');
            int length = Number(prefix, ref cursor, 32, '\0');
            ulong size = 1UL << (32 - length);
            ulong start = address & ~(size - 1);
            ulong key = ((ulong)length << 32) | start;
            bool alive = String.Equals(state, "Alive", StringComparison.OrdinalIgnoreCase);
            Choice best;
            if (networks.TryGetValue(key, out best))
                best.Consider(index, cost, known, alive);
            else
            {
                best = new Choice { Index = index, Cost = cost, Unknown = !known, Alive = alive, AllAlive = alive };
                lengths |= 1UL << length;
                boundaries[count++] = start;
                boundaries[count++] = start + size;
            }
            networks[key] = best;
            valid = true;
        }

        public int SelectIndex()
        {
            if (!valid) throw new InvalidOperationException("The route table is incomplete.");
            valid = false;
            Array.Sort(boundaries, 0, count);
            int result = 0, local = 0;
            for (int i = 0; i < count; i++)
            {
                ulong point = boundaries[i];
                if (point >= Limit || (i > 0 && point == boundaries[i - 1])) continue;
                while (local < LocalBounds.Length && point >= LocalBounds[local + 1]) local += 2;
                if (local < LocalBounds.Length && point >= LocalBounds[local]) continue;

                // The selected prefix cannot change between any two adjacent boundaries.
                // Probe every public interval, including intervals of just one address.
                Choice best = new Choice();
                for (int length = 32; length >= 0; length--)
                {
                    if ((lengths & (1UL << length)) == 0) continue;
                    ulong start = point & (UInt64.MaxValue << (32 - length));
                    if (networks.TryGetValue(((ulong)length << 32) | start, out best)) break;
                }
                if (best.Tied || (best.Unknown && best.Multiple))
                    throw new InvalidOperationException("The best Internet route is ambiguous across network interfaces.");
                if (best.Index <= 0 || !best.Alive)
                    throw new InvalidOperationException("An active route to the full Internet address range could not be verified.");
                if (result != 0 && result != best.Index)
                    throw new InvalidOperationException("Internet routes use different interfaces. A full-tunnel VPN is required.");
                result = best.Index;
            }
            if (result == 0) throw new InvalidOperationException("Windows did not report an active IPv4 Internet route.");
            return result;
        }
    }
}
