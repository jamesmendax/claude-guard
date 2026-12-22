using System;
using System.Threading.Tasks;

namespace ClaudeGuardNative
{
    internal sealed partial class GuardMainWindow
    {
        private bool desktopUpdateBusy;
        private int? desktopUpdateOutcome;

        private bool? DesktopAutoUpdateEnabled()
        {
            try { return DesktopUpdatePolicy.ReadAutomatic(); }
            catch (Exception) { return null; }
        }

        private string DesktopUpdateStateText()
        {
            if (desktopUpdateBusy)
                return OrbitT("Checking protection. If Microsoft Store opens, choose Update on the Claude page.", "\u6b63\u5728\u6838\u5bf9\u9632\u62a4\u3002\u5982\u679c\u5fae\u8f6f\u5546\u5e97\u6253\u5f00\uff0c\u8bf7\u5728 Claude \u9875\u9762\u70b9\u300c\u66f4\u65b0\u300d\u3002");
            if (lastResult != null && (lastResult.RunningClaudeCount > 0 ||
                lastResult.VerifiedDesktopSession || lastResult.VerifiedStudioOnly))
                return OrbitT("Finish using Claude to update. Your session will stay open.", "\u8bf7\u7528\u5b8c Claude \u518d\u66f4\u65b0\u3002\u5f53\u524d\u4f1a\u8bdd\u4f1a\u4fdd\u6301\u5f00\u542f\u3002");
            switch (desktopUpdateOutcome)
            {
                case 0: return OrbitT("Desktop is up to date. Protection verified.", "\u684c\u9762\u7248\u5df2\u662f\u6700\u65b0\u7248\uff0c\u9632\u62a4\u6838\u9a8c\u901a\u8fc7\u3002");
                case 10: return OrbitT("Updated through Microsoft Store. Protection verified.", "\u5df2\u901a\u8fc7\u5fae\u8f6f\u5546\u5e97\u66f4\u65b0\uff0c\u9632\u62a4\u6838\u9a8c\u901a\u8fc7\u3002");
                case 11: return OrbitT("Automatic updates are on for this app.", "\u5df2\u5f00\u542f\u684c\u9762\u5e94\u7528\u5185\u7684\u81ea\u52a8\u66f4\u65b0\u3002");
                case 12: return OrbitT("In-app updates are off. Microsoft Store settings are unchanged.", "\u5e94\u7528\u5185\u81ea\u52a8\u66f4\u65b0\u5df2\u5173\u95ed\u3002\u5fae\u8f6f\u5546\u5e97\u7684\u66f4\u65b0\u8bbe\u7f6e\u4fdd\u6301\u4e0d\u53d8\u3002");
                case 20: return OrbitT("Windows confirmation was cancelled.", "\u5df2\u53d6\u6d88 Windows \u786e\u8ba4\u3002");
                case 21: return OrbitT("Claude is busy. Finish the session and retry.", "Claude \u6b63\u5728\u4f7f\u7528\u4e2d\u3002\u7528\u5b8c\u540e\u518d\u8bd5\u3002");
                case 22: return OrbitT("Windows could not check the Store. Try again later.", "Windows \u6682\u65f6\u65e0\u6cd5\u68c0\u67e5\u5546\u5e97\u66f4\u65b0\uff0c\u8bf7\u7a0d\u540e\u518d\u8bd5\u3002");
                case 23: return OrbitT("Check your Desktop installation. Guard will not switch editions.", "\u8bf7\u68c0\u67e5\u684c\u9762\u7248\u5b89\u88c5\u3002\u5b88\u536b\u4e0d\u4f1a\u5207\u6362\u5e94\u7528\u7248\u672c\u6765\u6e90\u3002");
                case 24: return OrbitT("Windows is still using the app. Close Claude and retry.", "Windows \u4ecd\u5728\u4f7f\u7528\u8fd9\u4e2a\u5e94\u7528\u3002\u8bf7\u9000\u51fa Claude \u540e\u518d\u8bd5\u3002");
                case 25: return OrbitT("Protection needs attention. Check the connection page before starting Claude.", "\u9632\u62a4\u672a\u6838\u5b9e\u3002\u8bf7\u5148\u5728\u8fde\u63a5\u9875\u68c0\u67e5\uff0c\u518d\u542f\u52a8 Claude\u3002");
                case 26: return OrbitT("This setting is managed outside Guard.", "\u6b64\u8bbe\u7f6e\u7531\u5b88\u536b\u4ee5\u5916\u7684\u7b56\u7565\u7ba1\u7406\u3002");
                case 27: return OrbitT("Windows could not finish the update. Retry in Microsoft Store.", "Windows \u672a\u80fd\u5b8c\u6210\u66f4\u65b0\u3002\u8bf7\u5230\u5fae\u8f6f\u5546\u5e97\u91cd\u8bd5\u3002");
                case 28: return OrbitT("Check the Cowork service before starting Claude.", "\u8bf7\u5148\u68c0\u67e5 Cowork \u670d\u52a1\uff0c\u518d\u542f\u52a8 Claude\u3002");
                case 29: return OrbitT("The setting could not be saved. Check your permissions.", "\u672a\u80fd\u4fdd\u5b58\u8bbe\u7f6e\uff0c\u8bf7\u68c0\u67e5\u6743\u9650\u3002");
            }
            return OrbitT("Updates use the same Store app. This switch controls in-app updates only.", "\u6cbf\u7528\u539f\u6765\u7684\u5546\u5e97\u7248\u3002\u5f00\u5173\u53ea\u63a7\u5236\u5e94\u7528\u5185\u7684\u81ea\u52a8\u66f4\u65b0\u3002");
        }

        private bool DesktopUpdateActionAllowed(bool manual)
        {
            if (desktopUpdateBusy || activeMode != null || pendingAutoLaunch || desktopFocusPending ||
                lastResult == null || lastResult.RunningClaudeCount != 0 || lastResult.VerifiedDesktopSession ||
                lastResult.VerifiedStudioOnly || lastResult.SessionMonitored) return false;
            return manual || DesktopAutoUpdateEnabled().HasValue;
        }

        private async void RequestDesktopUpdateAction(bool? automatic)
        {
            if (!DesktopUpdateActionAllowed(!automatic.HasValue)) return;
            desktopUpdateBusy = true;
            activeMode = "DesktopUpdate";
            desktopUpdateOutcome = null;
            try
            {
                SyncVisualState();
                OrbitUpdate();
                desktopUpdateOutcome = await Task.Run(() => DesktopMaintenance.Run(
                    automatic.HasValue ? (automatic.Value ? "allow" : "pause") : "update"));
            }
            catch (Exception) { desktopUpdateOutcome = automatic.HasValue ? 29 : 27; }
            finally
            {
                desktopUpdateBusy = false;
                activeMode = null;
                if (IsLoaded)
                {
                    SyncVisualState();
                    OrbitUpdate();
                    if (!automatic.HasValue) TriggerStatusCheck();
                }
            }
        }
    }
}
