using System;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace ClaudeGuardNative
{
    internal sealed partial class GuardMainWindow
    {
        private BridgeController bridgeController;
        private BridgeView bridgeSnapshot = new BridgeView("starting", false);
        private readonly Forms.ToolStripMenuItem trayBridgeItem = new Forms.ToolStripMenuItem { Name = "trayBridgeItem" };
        private readonly Forms.ToolStripMenuItem trayBridgeToggle = new Forms.ToolStripMenuItem { Name = "trayBridgeToggle" };

        private void PaintBridgeTray()
        {
            trayBridgeItem.Text = "MCP Bridge   \u00b7   " + BridgeStateLabel();
            trayBridgeToggle.Text = bridgeSnapshot.Enabled ?
                OrbitT("Stop MCP Bridge", "\u505c\u6b62 MCP Bridge") :
                OrbitT("Enable MCP Bridge", "\u5f00\u542f MCP Bridge");
            trayBridgeToggle.Enabled = bridgeController != null && !savingBridgeSettings &&
                (BridgeInstall.Configured || bridgeSnapshot.Enabled) &&
                bridgeSnapshot.State != "starting" && bridgeSnapshot.State != "stopping";
        }
        private void OpenBridgeControls()
        {
            if (bridgeController != null) return;
            bridgeController = new BridgeController(delegate(BridgeView view)
            {
                if (Dispatcher.HasShutdownStarted) return;
                try
                {
                    Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(delegate
                    {
                        if (!IsLoaded || exitRequested || Dispatcher.HasShutdownStarted) return;
                        bridgeSnapshot = view;
                        PaintBridge();
                        PaintBridgeTray();
                    }));
                }
                catch (InvalidOperationException) { }
            });
            bridgeController.Restore();
        }

        private void RequestBridgeChange(bool enabled)
        {
            if (savingBridgeSettings || bridgeController == null || bridgeSnapshot.State == "starting" ||
                bridgeSnapshot.State == "stopping") return;
            bridgeController.Set(enabled);
        }
        private void RefreshBridgeStatus()
        {
            if (bridgeController != null) bridgeController.Refresh();
        }
    }
}
