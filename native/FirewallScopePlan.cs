using System;
using System.Collections.Generic;

namespace ClaudeGuardNative
{
    public sealed partial class SessionProtection
    {
        // Missing or incomplete change notification coverage is never stable.
        public long FirewallNetworkRevision { get { return NetworkRevision(); } }
    }
    // Private to one monitor runspace. Only the deterministic cross product of
    // validated target, alias and enforcement inputs is retained. No live rule,
    // route, policy, timestamp, provider object or success verdict belongs here.
    public sealed class FirewallScopePlan
    {
        public sealed class Entry
        {
            public string Alias { get; private set; }
            public string Program { get; private set; }
            public string Package { get; private set; }
            public string RemoteAddress { get; private set; }
            public bool RequireEnforced { get; private set; }
            public string Key { get; private set; }

            internal Entry(string alias, string program, string package, string remote, bool enforce)
            {
                Alias = alias;
                Program = program;
                Package = package;
                RemoteAddress = remote;
                RequireEnforced = enforce;
                Key = String.Join("\x1f", alias, program, package, remote ?? "Any");
            }
        }

        private string[] programs, packages, aliases;
        private bool[] required;
        private string remote;
        private Entry[] rows;

        private static bool Same<T>(T[] prior, T[] next)
        {
            if (prior == null || prior.Length != next.Length) return false;
            for (int i = 0; i < prior.Length; i++)
                if (!EqualityComparer<T>.Default.Equals(prior[i], next[i])) return false;
            return true;
        }

        public Entry[] Describe(string[] paths, string[] sids, string[] names, bool[] enforced, string ipv6)
        {
            if (paths == null || sids == null || names == null || enforced == null ||
                names.Length != enforced.Length || String.IsNullOrEmpty(ipv6))
                throw new ArgumentException("Incomplete firewall scope.");
            if (rows == null || ipv6 != remote || !Same(programs, paths) || !Same(packages, sids) ||
                !Same(aliases, names) || !Same(required, enforced))
            {
                var next = new Entry[checked((paths.Length + sids.Length) * (names.Length + 1))];
                int index = 0;
                for (int i = 0; i <= names.Length; i++)
                {
                    bool global = i == names.Length;
                    string alias = global ? "Any" : names[i];
                    string address = global ? ipv6 : null;
                    bool enforce = global || enforced[i];
                    foreach (var program in paths)
                        next[index++] = new Entry(alias, program, null, address, enforce);
                    foreach (var package in sids)
                        next[index++] = new Entry(alias, null, package, address, enforce);
                }
                // Invalidate before committing any piece of the new description.
                rows = null;
                programs = (string[])paths.Clone();
                packages = (string[])sids.Clone();
                aliases = (string[])names.Clone();
                required = (bool[])enforced.Clone();
                remote = ipv6;
                rows = next;
            }
            return (Entry[])rows.Clone();
        }
    }
}
