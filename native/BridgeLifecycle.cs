using System;
using System.Globalization;
using System.Diagnostics;

namespace ClaudeGuardNative
{
    // This value is deliberately separate from GuardResult and GuardIconState.
    // A Bridge error has no authority to change a protection decision.
    internal sealed class BridgeView
    {
        internal readonly string State, Reason;
        internal readonly int Clients, Processes, Active, Codex, Claude, Antigravity;
        internal readonly int AntigravityGates, AntigravityReceivers;
        internal bool AntigravityReady { get { return AntigravityGates > 0 && AntigravityReceivers == 1; } }
        internal bool Partial { get { return State == "on" && Antigravity > 0 && !AntigravityReady; } }
        internal readonly long PrivateBytes, ResidentBytes;
        internal readonly int IdlePorts, Workers, IdleSeconds;
        internal readonly bool Enabled;
        internal readonly DateTime ReceivedAtUtc;

        internal BridgeView(string state, bool enabled, string reason = "ok",
            int clients = 0, int processes = 0, int active = 0, long privateBytes = 0,
            int codex = 0, int claude = 0, int antigravity = 0,
            long residentBytes = -1, int idlePorts = -1, int workers = -1, int idleSeconds = 60,
            int antigravityGates = 0, int antigravityReceivers = 0)
        {
            State = state; Enabled = enabled; Reason = reason;
            Clients = clients; Processes = processes; Active = active; PrivateBytes = privateBytes;
            Codex = codex; Claude = claude; Antigravity = antigravity;
            ResidentBytes = state == "off" ? 0 : residentBytes;
            IdlePorts = state == "off" ? 0 : idlePorts;
            Workers = state == "off" ? 0 : workers;
            IdleSeconds = idleSeconds;
            AntigravityGates = antigravityGates; AntigravityReceivers = antigravityReceivers;
            ReceivedAtUtc = DateTime.UtcNow;
        }

        internal static BridgeView Attention(string reason, bool enabled)
        {
            return new BridgeView("attention", enabled, reason);
        }

        internal BridgeView Stopping()
        {
            return new BridgeView("stopping", false, "ok", Clients, Processes, Active, PrivateBytes,
                Codex, Claude, Antigravity, ResidentBytes, IdlePorts, Workers, IdleSeconds,
                AntigravityGates, AntigravityReceivers);
        }

        private static long Count(string value, long limit)
        {
            long n;
            if (!Int64.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out n) ||
                n < 0 || n > limit || value != n.ToString(CultureInfo.InvariantCulture)) throw new FormatException();
            return n;
        }

        internal static BridgeView Parse(string line)
        {
            if (String.IsNullOrEmpty(line) || line.Length > 150) throw new FormatException();
            var fields = line.Split(' ');
            if (fields.Length != 16 || fields[0] != "BRIDGE4") throw new FormatException();
            string state = fields[1], reason = fields[9];
            bool fault = state == "attention";
            if ((!fault && state != "off" && state != "on" && state != "stopping") ||
                reason != (fault ? "unconfirmed" : "ok")) throw new FormatException();
            int clients = (int)Count(fields[2], 96), processes = (int)Count(fields[3], 161);
            int active = (int)Count(fields[4], 254);
            long memory = Count(fields[5], Int64.MaxValue);
            int codex = (int)Count(fields[6], 96), claude = (int)Count(fields[7], 96);
            int other = (int)Count(fields[8], 96);
            long resident = fields[10] == "-" ? -1 : Count(fields[10], Int64.MaxValue);
            int idle = (int)Count(fields[11], 96), workers = (int)Count(fields[12], 160);
            int seconds = (int)Count(fields[13], 60);
            int gates = (int)Count(fields[14], 96), receivers = (int)Count(fields[15], 1);
            if (gates + receivers > other || receivers > workers) throw new FormatException();
            int direct = clients + workers + 1;
            if (codex + claude + other != clients || idle > codex + other || seconds != 60 ||
                (processes == 0 && (clients != 0 || active != 0 || memory != 0 || workers != 0 ||
                    resident > 0 || (!fault && state != "off"))) ||
                (processes > 0 && (state == "off" || (processes != direct && processes != direct+1)
                    || (memory == 0 && !fault))) ||
                (active > 0 && clients == 0 && workers == 0)) throw new FormatException();
            return new BridgeView(state, state == "on", reason, clients, processes, active, memory,
                codex, claude, other, resident, idle, workers, seconds, gates, receivers);
        }

        internal bool SameDisplay(BridgeView prior)
        {
            return prior != null && State == prior.State && Reason == prior.Reason && Enabled == prior.Enabled &&
                Active == prior.Active && Processes == prior.Processes && Claude == prior.Claude &&
                Codex == prior.Codex && Antigravity == prior.Antigravity &&
                AntigravityGates == prior.AntigravityGates && AntigravityReceivers == prior.AntigravityReceivers &&
                IdlePorts == prior.IdlePorts && Workers == prior.Workers && IdleSeconds == prior.IdleSeconds &&
                (ResidentBytes < 0) == (prior.ResidentBytes < 0) &&
                ResidentBytes / 65536 == prior.ResidentBytes / 65536 &&
                PrivateBytes / 65536 == prior.PrivateBytes / 65536;
        }
    }

    internal sealed class BridgeLifecycle
    {
        internal bool StopRequested { get; private set; }
        internal bool Unconfirmed { get; private set; }
        internal bool Terminal { get; private set; }
        internal BridgeView Last { get; private set; }
        internal long LastTicks { get; private set; }

        internal BridgeLifecycle(long now)
        {
            Last = new BridgeView("starting", true);
            LastTicks = now;
        }
        internal void RequestStop()
        {
            StopRequested = true;
            if (!Unconfirmed) Last = Last.Stopping();
        }
        internal void Fail()
        {
            StopRequested = Unconfirmed = true;
            Last = BridgeView.Attention("unconfirmed", false);
        }
        internal void Read(string line, long now)
        {
            if (Terminal || now < LastTicks) { Fail(); return; }
            BridgeView next;
            try { next = BridgeView.Parse(line); }
            catch (FormatException) { Fail(); return; }
            LastTicks = now;
            if (next.State == "attention" || (!StopRequested && next.State != "on"))
            {
                Fail();
                return;
            }
            if (next.State == "off") Terminal = true;
            // The final packet alone cannot turn the switch off. Wait for the
            // exact process to exit and for the independent absence check.
            if (!Unconfirmed) Last = StopRequested ? next.Stopping() : next;
        }
        internal bool Stale(long now)
        {
            return now < LastTicks || now - LastTicks >
                Stopwatch.Frequency * (Last.State == "starting" ? 20L : 6L);
        }
        internal BridgeView Finish(int code, bool empty, bool preference)
        {
            if (!StopRequested || Unconfirmed || !Terminal || code != 0 || !empty)
                return BridgeView.Attention("unconfirmed", preference);
            return preference ? BridgeView.Attention("preference", true) : new BridgeView("off", false);
        }
    }
}
