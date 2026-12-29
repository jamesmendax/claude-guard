using System;
using System.Reflection;

internal static class OverviewChurnChecks
{
    private static Type scheduler;

    private static object Call(object instance, string method, params object[] args)
    {
        return scheduler.GetMethod(method, BindingFlags.NonPublic |
            (instance == null ? BindingFlags.Static : BindingFlags.Instance)).Invoke(instance, args);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static int Main(string[] args)
    {
        try
        {
            Assembly image = Assembly.LoadFrom(args[0]);
            scheduler = image.GetType("ClaudeGuardNative.OverviewChurn", true);
            object state = Activator.CreateInstance(scheduler, BindingFlags.NonPublic | BindingFlags.Instance,
                null, new object[] { 1000L }, null);
            var desktop = new[] { "41:501", "42:502" };
            var same = new[] { "41:501", "42:502" };

            Check(!(bool)Call(state, "TryDefer", same, 1000L, 1001L), "No full-check baseline");
            Call(state, "Reset", (object)desktop);
            Check(!(bool)Call(state, "TryDefer", null, 1000L, 1001L), "Unknown membership must refresh");
            Check(!(bool)Call(state, "TryDefer", new[] { "41:501" }, 1000L, 1001L), "Desktop member lost");
            Check(!(bool)Call(state, "TryDefer", new[] { "41:701", "42:502" }, 1000L, 1001L), "PID recycled");
            Check(!(bool)Call(state, "TryDefer", new[] { "41:501", "42:502", "43:503" }, 1000L, 1001L),
                "Desktop generation changed");

            // Studio-only changes preserve the same authenticated Desktop identities.
            Check((bool)Call(state, "TryDefer", same, 1000L, 1001L), "First authenticated change");
            Check((bool)Call(state, "TryDefer", same, 9000L, 9001L), "Later authenticated change");
            Check(!(bool)Call(state, "IsRefreshDue", 12999L), "Refresh fired early");
            Check((bool)Call(state, "IsRefreshDue", 13000L), "Original deadline moved");
            Check(!(bool)Call(state, "TryDefer", same, 13000L, 13000L), "Churn extended the deadline");

            Call(state, "Reset", (object)desktop);
            Check(!(bool)Call(state, "TryDefer", same, 20000L, 20501L), "Late proof accepted");
            Check(!(bool)Call(state, "TryDefer", same, 20000L, 19999L), "Future proof accepted");
            Check((bool)Call(state, "TryDefer", same, 20000L, 20001L), "A fresh full check must reset the deadline");
            Call(state, "Reset", new object[] { null });
            Check(!(bool)Call(state, "TryDefer", same, 21000L, 21001L), "Action should invalidate the baseline");

            Check(Call(null, "ReadDesktopRows", "41:501", 2) == null, "Roster count differs");
            Check(Call(null, "ReadDesktopRows", "41:unknown", 1) == null, "Missing creation time");
            Type peers = image.GetType("ClaudeGuardNative.ParallelRun", true);
            MethodInfo budget = peers.GetMethod("MembershipWaitMilliseconds", BindingFlags.NonPublic | BindingFlags.Static);
            Check((int)budget.Invoke(null, new object[] { null }) == 1200, "Standard pipe wait changed");
            Check((int)budget.Invoke(null, new object[] { new System.Diagnostics.Stopwatch() }) == 160,
                "Overview membership budget changed");

            Console.WriteLine("PASS overview fresh-membership desktop-continuity trailing-deadline separate-pipe-budget");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetBaseException().Message);
            return 1;
        }
    }
}
