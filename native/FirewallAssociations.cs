using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace ClaudeGuardNative
{
    // The active store exposes these four classes by rule to ordinary users.
    // Keep a bounded number of local association reads outstanding. Callbacks
    // never invoke PowerShell, change a deadline, or publish partial evidence.
    public static class FirewallAssociations
    {
        private const int Width = AssociationBudget.LaneLimit;

        private sealed class Request : IObserver<CimInstance>, IDisposable
        {
            internal readonly int Index;
            internal readonly bool Retried;
            private readonly object sync;
            private readonly AssociationBudget.Lane lane;
            private IDisposable subscription;
            private long began, ended;
            internal bool Finished;
            internal Exception Error;
            internal CimInstance Row;
            internal bool Transferred;
            private bool closed;
            private bool disposed;

            internal Request(object gate, int index, bool retried, AssociationBudget.Lane budgetLane)
            {
                sync = gate;
                Index = index;
                Retried = retried;
                lane = budgetLane;
            }

            internal void Bind(Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe,
                int column, CimInstance rule)
            {
                if (lane != null)
                {
                    began = Stopwatch.GetTimestamp();
                    ++lane.Stats.Starts;
                    if (Retried) ++lane.Stats.Retries;
                }
                subscription = subscribe(column, rule, this);
                if (subscription == null) throw new InvalidOperationException(Retried ? "Unbound retry." : "Unbound firewall provider.");
            }

            private void Finish()
            {
                if (!Finished && lane != null)
                {
                    ended = Stopwatch.GetTimestamp();
                    lane.Stats.Terminal(began, ended, Error == null && Row != null);
                }
                Finished = true;
                Monitor.PulseAll(sync);
            }

            public void OnNext(CimInstance item)
            {
                bool keep = false;
                lock (sync)
                {
                    if (Object.ReferenceEquals(Row, item)) keep = true;
                    if (!closed)
                    {
                        if (item == null || Row != null || Finished)
                        {
                            Error = new InvalidDataException("Unexpected or duplicated firewall association.");
                            Finish();
                        }
                        else { Row = item; keep = true; }
                    }
                }
                if (!keep && item != null) item.Dispose();
            }

            public void OnError(Exception reason)
            {
                lock (sync)
                {
                    if (closed) return;
                    if (Finished) Error = new InvalidDataException("Duplicate firewall terminal response.", Error);
                    else Error = reason ?? new InvalidDataException("Unspecified firewall read failure.");
                    Finish();
                }
            }

            public void OnCompleted()
            {
                lock (sync)
                {
                    if (closed) return;
                    if (Finished) Error = new InvalidDataException("Duplicate firewall terminal response.", Error);
                    else if (Row == null) Error = new InvalidDataException("Missing firewall association.");
                    Finish();
                }
            }

            // Seal a terminal response under the same gate as its callbacks.
            internal void Seal() { closed = true; }

            public void Dispose() { Dispose(false); }

            internal void Dispose(bool keepSlot)
            {
                CimInstance item;
                lock (sync)
                {
                    if (disposed) return;
                    disposed = true;
                    closed = true;
                    item = Transferred ? null : Row;
                }
                long retiring = lane == null ? 0 : Stopwatch.GetTimestamp();
                bool retired = false;
                try
                {
                    if (subscription != null)
                    {
                        subscription.Dispose();
                        retired = true;
                    }
                }
                finally
                {
                    if (lane != null)
                    {
                        if (began != 0) lane.Stats.ProviderTicks += (ended == 0 ? retiring : ended) - began;
                        if (subscription != null) lane.Stats.DisposeTicks += Stopwatch.GetTimestamp() - retiring;
                        if (retired) ++lane.Stats.Retired;
                        // A failed bind or disposal cannot prove the provider retired.
                        if (!keepSlot && (retired || began == 0)) lane.RetireSlot();
                    }
                    if (item != null) item.Dispose();
                }
            }
        }

        private static string Key(CimInstance row)
        {
            var property = row.CimInstanceProperties["InstanceID"];
            string id = property == null ? null : property.Value as string;
            if (String.IsNullOrEmpty(id)) throw new InvalidDataException("Missing firewall association identity.");
            return id;
        }

        // A provider timeout can retire a request only when it has already
        // terminated with no rows. A denial or partial reply never qualifies.
        private static bool Retry(Request item)
        {
            var error = item.Error as CimException;
            return item.Finished && !item.Retried && item.Row == null && error != null &&
                error.NativeErrorCode == NativeErrorCode.InvalidOperationTimeout;
        }

        private static CimInstance[] Collect(CimInstance[] rules, string filterClass,
            Func<CimInstance, IObserver<CimInstance>, IDisposable> subscribe, Func<bool> stop)
        {
            return CollectWindow(rules, new[] {filterClass},
                delegate(int column, CimInstance rule, IObserver<CimInstance> receive) {
                    return subscribe(rule, receive);
                }, stop)[0];
        }

        private static readonly string[] PairTypes = { "MSFT_NetProtocolPortFilter", "MSFT_NetInterfaceTypeFilter" };

        private static CimInstance[][] CollectPair(CimInstance[] rules,
            Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe, Func<bool> stop)
        {
            return CollectWindow(rules, PairTypes, subscribe, stop);
        }

        private static readonly string[] NetworkTypes = { "MSFT_NetInterfaceFilter", "MSFT_NetAddressFilter" };

        private static CimInstance[][] CollectNetworkPair(CimInstance[] rules,
            Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe, Func<bool> stop)
        {
            return CollectWindow(rules, NetworkTypes, subscribe, stop);
        }

        private static void ReleaseRows(CimInstance[][] rows)
        {
            if (rows == null) return;
            foreach (var column in rows)
                foreach (var row in column)
                    if (row != null) try { row.Dispose(); } catch { /* Preserve the primary failure. */ }
        }

        // Interleave both filters within the same twelve lane slots. Each slot
        // identifies a rule and a column for its entire lifetime, including retry.
        // Only this initiating thread can call stop, subscribe or publish a result.
        private static CimInstance[][] CollectWindow(CimInstance[] rules, string[] types,
            Func<int, CimInstance, IObserver<CimInstance>, IDisposable> subscribe, Func<bool> stop,
            AssociationBudget budget = null, int group = 0, Func<AssociationBudget.Deadlines> deadlines = null,
            AssociationBudget.Metrics metrics = null)
        {
            if (rules == null || rules.Length == 0) throw new ArgumentException("Missing active rules.");
            int columns = types.Length;
            int total = checked(rules.Length * columns);
            var active = new Request[Width];
            var result = new CimInstance[columns][];
            var assigned = new HashSet<string>[columns];
            for (int i = 0; i < columns; ++i)
            {
                result[i] = new CimInstance[rules.Length];
                assigned[i] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            }
            var gate = budget == null ? new object() : budget.Gate;
            int next = 0, remaining = total;
            bool complete = false;
            var lane = budget == null ? null : budget.Open(group, total, metrics);
            try
            {
                while (remaining != 0)
                {
                    if (stop != null && stop()) throw new OperationCanceledException("Firewall verification stopped.");
                    if (lane != null && next < total && deadlines != null) budget.Prioritize(deadlines());
                    for (int n = 0; n < Width && next < total; n++)
                    {
                        if (active[n] != null) continue;
                        var entry = new Request(gate, next, false, lane);
                        if (lane != null && !lane.TryEnter()) break;
                        active[n] = entry;
                        ++next;
                        if (lane != null && stop != null && stop()) throw new OperationCanceledException("Firewall verification stopped.");
                        entry.Bind(subscribe, entry.Index % columns, rules[entry.Index / columns]);
                    }
                    int slot = -1;
                    lock (gate)
                    {
                        for (int i = 0; i < Width; i++)
                        {
                            if (active[i] == null || !active[i].Finished) continue;
                            if (active[i].Error != null && !Retry(active[i]))
                                throw new InvalidDataException("The effective association read failed.", active[i].Error);
                            if (slot < 0) slot = i;
                        }
                        if (slot < 0)
                        {
                            if (lane == null || !lane.MayEnter()) Monitor.Wait(gate, 100);
                            continue;
                        }
                        active[slot].Seal();
                    }
                    Request ready = active[slot];
                    int index = ready.Index / columns;
                    int column = ready.Index % columns;
                    string filterClass = types[column];
                    if (Retry(ready))
                    {
                        var replacement = new Request(gate, ready.Index, true, lane);
                        ready.Dispose(true);
                        active[slot] = replacement;
                        if (stop != null && stop()) throw new OperationCanceledException("Firewall verification stopped.");
                        replacement.Bind(subscribe, column, rules[index]);
                        if (GuardRunLog.Recording)
                            GuardRunLog.Write("Filter.Retry", "type=" + filterClass + " index=" + index);
                        continue;
                    }
                    var current = ready.Row;
                    if (current == null || !String.Equals(current.CimSystemProperties.ClassName, filterClass, StringComparison.OrdinalIgnoreCase) ||
                        !String.Equals(Key(current), Key(rules[index]), StringComparison.OrdinalIgnoreCase) || !assigned[column].Add(Key(current)))
                        throw new InvalidDataException("A firewall filter did not belong to the requested rule.");
                    result[column][index] = current;
                    ready.Transferred = true;
                    ready.Dispose();
                    active[slot] = null;
                    --remaining;
                }
                if (stop != null && stop()) throw new OperationCanceledException("Firewall verification stopped.");
                complete = true;
                return result;
            }
            finally
            {
                if (lane != null) lane.Dispose();
                if (!complete)
                {
                    foreach (var item in active)
                        if (item != null) try { item.Dispose(); } catch { /* Drain all other slots too. */ }
                    ReleaseRows(result);
                }
            }
        }

        public static CimInstance[] Read(CimInstance[] rules, string kind, Func<bool> stop)
        {
            if (rules == null || rules.Length == 0) throw new ArgumentException("Missing active rules.");
            string suffix;
            switch (kind)
            {
                case "Port": suffix = "ProtocolPort"; break;
                case "Interface": case "InterfaceType": case "Address": suffix = kind; break;
                default: throw new ArgumentOutOfRangeException("kind");
            }
            return ReadLocal(rules, suffix, stop)[0];
        }

        // The caller owns both complete columns on success: Port, then InterfaceType.
        public static CimInstance[][] ReadPair(CimInstance[] rules, Func<bool> stop)
        {
            return ReadLocal(rules, null, stop);
        }

        public static CimInstance[][] ReadNetworkPair(CimInstance[] rules, Func<bool> stop)
        {
            return ReadLocal(rules, null, stop, true);
        }

        internal static CimInstance[][] ReadScheduledPair(CimInstance[] rules, Func<bool> stop,
            SessionProtection owner, bool network, AssociationBudget.Metrics metrics)
        {
            return ReadLocal(rules, null, stop, network, owner, metrics);
        }

        private static CimInstance[][] ReadLocal(CimInstance[] rules, string suffix, Func<bool> stop, bool network = false,
            SessionProtection owner = null, AssociationBudget.Metrics metrics = null)
        {
            if (rules == null || rules.Length == 0) throw new ArgumentException("Missing active rules.");
            const string space = @"root\standardcimv2";
            foreach (var rule in rules)
            {
                if (rule == null || !String.Equals(rule.CimSystemProperties.ClassName, "MSFT_NetFirewallRule", StringComparison.OrdinalIgnoreCase) ||
                    !String.Equals((rule.CimSystemProperties.Namespace ?? "").Replace('/', '\\'), space, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("An active firewall identity was expected.");
            }
            CimInstance[][] result = null;
            try
            {
                using (var local = CimSession.Create(null))
                using (var options = new CimOperationOptions())
                {
                    options.ShortenLifetimeOfResults = false;
                    options.SetCustomOption("PolicyStore", "ActiveStore", CimType.String, true);
                    const string prefix = "MSFT_NetFirewallRuleFilterBy";
                    if (suffix == null)
                    {
                        string[] types = network ? NetworkTypes : PairTypes;
                        var budget = owner == null ? null : owner.FirewallAssociationBudget;
                        var deadlines = owner == null ? null : new Func<AssociationBudget.Deadlines>(owner.FirewallAssociationDeadlines);
                        result = CollectWindow(rules, types, delegate(int column, CimInstance rule, IObserver<CimInstance> receive) {
                            string link = network ? (column == 0 ? "Interface" : "Address") :
                                (column == 0 ? "ProtocolPort" : "InterfaceType");
                            return local.EnumerateAssociatedInstancesAsync(space, rule, prefix + link, types[column],
                                "GroupComponent", "PartComponent", options).Subscribe(receive);
                        }, stop, budget, network ? 2 : 1, deadlines, metrics);
                    }
                    else
                    {
                        string type = "MSFT_Net" + suffix + "Filter";
                        result = new[] {Collect(rules, type, delegate(CimInstance rule, IObserver<CimInstance> receive) {
                            return local.EnumerateAssociatedInstancesAsync(space, rule, prefix + suffix, type,
                                "GroupComponent", "PartComponent", options).Subscribe(receive);
                        }, stop)};
                    }
                }
                return result;
            }
            catch
            {
                ReleaseRows(result);
                throw;
            }
        }
    }
}
