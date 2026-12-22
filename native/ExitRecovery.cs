using System;

namespace ClaudeGuardNative
{
    // All state transitions occur under SessionProtection.gate. No local
    // check, network event, timer or UI action can supply an exit receipt.
    public sealed partial class SessionProtection
    {
        private const int RecoveryAgeMs = 90000;
        private bool uniqueLocalBinding;
        private const int ResultPublicationMs = 300;
        private const int RecentLocalMs = 12000;
        private const int RecoveryRestMs = 1000;

        private sealed class RecoveryWindow
        {
            internal ExitProbe.Progress Source;
            internal ExitConfirmation LastCheck;
            internal long Origin, Generation, Network, NotBefore, StopAt;
            internal bool Retrying;
        }

        private RecoveryWindow recovery;
        private Func<long> networkRevision;
        private long lastProofNetwork = -1;

        public bool ExitRetryActive
        {
            get { lock (gate) return live && !closing && failure == null && recovery != null && recovery.Retrying; }
        }

        public void ObserveConnection(NetworkChangeWatcher watcher)
        {
            if (watcher == null) return;
            lock (gate)
            {
                if (running || closing || networkRevision != null)
                    throw new InvalidOperationException("The connection observer must precede admission.");
                networkRevision = () => watcher.StabilityStamp;
            }
        }

        private long NetworkRevision()
        {
            return networkRevision == null ? -1 : networkRevision();
        }

        private bool LocalCoverageCurrent(long t)
        {
            return live && !closing && !finishRequested && failure == null && !companionInvalidated &&
                requestedAt == 0 && okCount > 0 && localCount > 0 && uniqueLocalBinding &&
                firewallSegmentsArmed && firstOk > 0 && secondOk > 0 &&
                lastProofNetwork >= 0 && lastProofNetwork == NetworkRevision() &&
                lastLocal >= lastRemote && localCompleted >= lastLocal &&
                !Expired(lastLocal, t, RecentLocalMs) &&
                !Expired(lastFirewallFirst, t, FirewallIdleMilliseconds) &&
                !Expired(lastFirewallSecond, t, FirewallIdleMilliseconds) &&
                t < LocalDue() && t < FirewallDue();
        }

        private bool ReservationCurrent(long t)
        {
            return recovery != null && recovery.Origin == lastRemote && recovery.Generation == sequence &&
                recovery.Network == lastProofNetwork && LocalCoverageCurrent(t);
        }

        // Only an in-flight final check after three identified transport
        // losses may reserve publication time. An unfinished worker can use
        // at most 300 ms past the normal limit, never the retry window.
        private string ReserveRecovery(ExitProbe.Progress round, ExitProbeResult result, long t,
            ExitConfirmation lastCheck, ExitProbeResult prior)
        {
            if (recovery != null || round == null || round != inFlight || round.Recovery ||
                round.TransportLosses != 3 || round.Unanswered != 3 || result == null || result.Attempts != 3 ||
                lastCheck == null || lastCheck.Round != round || (prior != null && !ExitProbe.NoReply(prior)) ||
                !ExitProbe.NoReply(result)) return "NotTransport";
            if (Expired(lastRemote, t)) return "PastDeadline";
            if (okCount == 0) return "FirstRound";
            long revision = NetworkRevision();
            if (revision < 0 || lastProofNetwork < 0) return "NoNotifications";
            if (lastProofNetwork != revision || requestedAt != 0) return "ConnectionEvent";
            if (!firewallSegmentsArmed || firstOk == 0 || secondOk == 0 ||
                Expired(lastFirewallFirst, t, FirewallIdleMilliseconds) ||
                Expired(lastFirewallSecond, t, FirewallIdleMilliseconds)) return "RuleAge";
            if (lastLocal < lastRemote || Expired(lastLocal, t, RecentLocalMs)) return "LocalAge";
            if (!LocalCoverageCurrent(t)) return "Unconfirmed";
            recovery = new RecoveryWindow {
                Source = round, LastCheck = lastCheck, Origin = lastRemote, Generation = sequence, Network = lastProofNetwork
            };
            return "Ready";
        }

        private long ExitDue(long t)
        {
            long due = lastRemote + Ticks(EvidenceMilliseconds);
            if (recovery == null || !ReservationCurrent(t)) return due;
            if (!recovery.Retrying) return due + Ticks(ResultPublicationMs);
            long localDue = lastLocal + Ticks(RecentLocalMs);
            long groupDue = Math.Min(lastFirewallFirst, lastFirewallSecond) + Ticks(FirewallIdleMilliseconds);
            return Math.Min(recovery.StopAt, Math.Min(localDue, groupDue));
        }

        private bool AllowRecoveryDispatch()
        {
            lock (gate)
            {
                long t = now();
                return recovery != null && recovery.Retrying && ReservationCurrent(t) &&
                    t >= recovery.NotBefore && t < ExitDue(t);
            }
        }

        private bool WaitingForFinalReturn(ExitConfirmation check, long t)
        {
            return check.Dispatched && recovery != null && !recovery.Retrying && recovery.LastCheck == check &&
                recovery.Source == check.Round && ReservationCurrent(t) &&
                t < Math.Min(check.Due + Ticks(ResultPublicationMs), ExitDue(t));
        }

        // Do not retry a worker exception, cancellation, a conflicting
        // reply or an expired positive. The next round uses fresh sockets.
        private bool StartRecovery(ExitConfirmation check, ExitProbeResult alternate, long t)
        {
            if (recovery == null || recovery.Retrying || recovery.LastCheck != check || !check.Dispatched ||
                recovery.Source != check.Round || check.Round != inFlight || !ReservationCurrent(t) ||
                !ExitProbe.NoReply(alternate) || alternate.AttemptStartedTicks < check.Queued ||
                alternate.AttemptFinishedTicks < alternate.AttemptStartedTicks ||
                alternate.AttemptFinishedTicks > t || t >= ExitDue(t) ||
                t >= check.Due + Ticks(ResultPublicationMs)) return false;
            recovery.Retrying = true;
            recovery.NotBefore = t + Ticks(RecoveryRestMs);
            // This cap cannot move with a worker, heartbeat, publication or retry.
            recovery.StopAt = recovery.Origin + Ticks(RecoveryAgeMs);
            return true;
        }
    }
}
