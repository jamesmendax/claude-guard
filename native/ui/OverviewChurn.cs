using System;
using System.Collections.Generic;
using System.Globalization;

namespace ClaudeGuardNative
{
    // This state only schedules a trailing overview read. It carries no launch or protection evidence.
    internal sealed class OverviewChurn
    {
        private const int RefreshSeconds = 12;
        private readonly long refreshTicks;
        private readonly long membershipFreshTicks;
        private string[] desktop;
        private long? refreshDue;

        internal OverviewChurn(long ticksPerSecond)
        {
            if (ticksPerSecond <= 0) throw new ArgumentOutOfRangeException("ticksPerSecond");
            refreshTicks = checked(RefreshSeconds * ticksPerSecond);
            membershipFreshTicks = Math.Max(1, ticksPerSecond / 2);
        }

        internal bool HasBaseline { get { return desktop != null; } }

        internal void Reset(string[] verifiedDesktop = null)
        {
            desktop = verifiedDesktop != null && verifiedDesktop.Length > 0 ? verifiedDesktop : null;
            refreshDue = null;
        }

        internal bool IsRefreshDue(long now)
        {
            return refreshDue.HasValue && now >= refreshDue.Value;
        }

        internal bool TryDefer(string[] verifiedDesktop, long sampledAt, long now)
        {
            if (desktop == null || verifiedDesktop == null || desktop.Length != verifiedDesktop.Length ||
                sampledAt > now || now - sampledAt > membershipFreshTicks || IsRefreshDue(now))
                return false;

            for (int i = 0; i < desktop.Length; i++)
                if (!String.Equals(desktop[i], verifiedDesktop[i], StringComparison.Ordinal)) return false;

            if (!refreshDue.HasValue) refreshDue = sampledAt + refreshTicks;
            return true;
        }

        internal static string[] ReadDesktopRows(string signature, int expectedCount)
        {
            if (String.IsNullOrEmpty(signature) || expectedCount <= 0) return null;
            string[] rows = signature.Split(',');
            if (rows.Length != expectedCount) return null;
            var ids = new int[rows.Length];
            var births = new long[rows.Length];
            for (int i = 0; i < rows.Length; i++)
            {
                string[] identity = rows[i].Split(':');
                if (identity.Length != 2 ||
                    !Int32.TryParse(identity[0], NumberStyles.None, CultureInfo.InvariantCulture, out ids[i]) ||
                    !Int64.TryParse(identity[1], NumberStyles.None, CultureInfo.InvariantCulture, out births[i]))
                    return null;
            }

            bool[] membership;
            try { membership = ParallelRun.ObserveOverviewDesktopMembership(ids, births); }
            catch (Exception) { return null; }
            if (membership == null) return null;

            var desktopRows = new List<string>();
            for (int i = 0; i < rows.Length; i++)
                if (membership[i]) desktopRows.Add(rows[i]);
            return desktopRows.Count == 0 ? null : desktopRows.ToArray();
        }
    }
}
