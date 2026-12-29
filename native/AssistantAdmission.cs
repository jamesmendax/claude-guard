using System;
using System.Globalization;
using System.Runtime.InteropServices;

namespace ClaudeGuardNative
{
    public sealed partial class SessionProtection
    {
        // This hint can only add a hold and reduce provider concurrency.
        // No alternate client, permission, receipt or deadline is introduced.
        public bool ManagedAssistant { get; private set; }

        private SessionProtection(AssociationBudget assistantBudget) : this()
        {
            FirewallAssociationBudget = assistantBudget;
            ManagedAssistant = true;
        }

        // The desktop may be opened after the assistant. Reserve room for it
        // for the whole session, even when the CLI arrived first.
        internal static SessionProtection CreateAssistant()
        {
            return new SessionProtection(new AssociationBudget(AssociationBudget.LaneLimit));
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct AssistantMemory
        {
            internal uint Size, Load;
            internal ulong Total, Available, CommitLimit, CommitAvailable;
            internal ulong Virtual, VirtualAvailable, Extended;
        }

        [DllImport("kernel32.dll", EntryPoint = "GlobalMemoryStatusEx")]
        private static extern bool ReadAssistantMemory(ref AssistantMemory value);

        internal static bool AssistantRoom(bool desktop, bool final, ulong physical, ulong commit)
        {
            const ulong unit = 1024UL * 1024;
            ulong minimum = desktop ? (final ? 2304UL : 3072UL) : 1536UL;
            return physical >= minimum * unit && commit >= 1024UL * unit;
        }

        internal const string AssistantHold = "Assistant start held to protect existing work. No task was delivered.";

        // Before slot acquisition, module load or any provider preparation.
        // Recheck after a wait and before releasing the suspended root.
        internal static bool MayPrepareAssistant()
        {
            return CheckAssistantMemory(false, "before-slots");
        }

        private static bool CheckAssistantMemory(bool final, string stage)
        {
            bool desktop = ParallelRun.DesktopPresentForUi();
            var memory = new AssistantMemory { Size = (uint)Marshal.SizeOf(typeof(AssistantMemory)) };
            bool available = ReadAssistantMemory(ref memory) &&
                AssistantRoom(desktop, final, memory.Available, memory.CommitAvailable);
            GuardRunLog.Write("Assistant.Admission", String.Format(CultureInfo.InvariantCulture,
                "stage={0} desktop={1} freeMiB={2} commitMiB={3} slots={4} available={5}",
                stage, desktop, memory.Available >> 20, memory.CommitAvailable >> 20,
                AssociationBudget.LaneLimit, available));
            return available;
        }

        public void RequireAssistantRoom(bool final)
        {
            // Never call from a live monitor. Setup and release already have
            // their independent, unchanged end-to-end freshness checks.
            if (!ManagedAssistant) throw new InvalidOperationException("Expected an assistant admission.");
            if (CheckAssistantMemory(final, final ? "before-resume" : "after-slots")) return;
            var hold = new InvalidOperationException(AssistantHold);
            hold.Data["GuardReason"] = final ? "assistant-capacity" : "capacity";
            throw hold;
        }
    }
}
