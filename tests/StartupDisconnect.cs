// Exercise the shipped state machine and both launch gates in memory only.
// No WPF window, network request, process launch, wall-clock sleep or policy write.
using System;
using System.IO;
using System.Reflection;

internal static class StartupDisconnect
{
    const BindingFlags Flags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
    const BindingFlags Static = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
    static Type result, scheduler, window, exit;
    static int checks;

    static void Require(bool pass, string label)
    {
        if (!pass) throw new InvalidOperationException(label);
        checks++;
    }

    static object Call(object obj, string name, params object[] values)
    {
        Type type = obj as Type;
        return (type ?? obj.GetType()).GetMethod(name, type == null ? Flags : Static)
            .Invoke(type == null ? obj : null, values);
    }

    static void Set(object obj, string name, object value)
    {
        result.GetField(name, Flags).SetValue(obj, value);
    }

    // Sanitized Launch.Return and StatusOverview.Return fields from Dec 25.
    static object Loss(bool launch)
    {
        object r = Call(result, "Failure", "Test");
        Set(r, "Ok", !launch);
        Set(r, "Ready", false);
        Set(r, "StartupStage", launch ? "Exit" : "");
        Set(r, "ShutdownStatus", launch ? "NotAttempted" : "");
        Set(r, "GuardReason", launch ? "policy" : "");
        Set(r, "ExitStatus", "Probe failed");
        Set(r, "ExitFailureStage", "TLS");
        Set(r, "ExitProbeAttempts", 3);
        Set(r, "ExitAttemptHistory", launch ? "TLS.Transport,TLS.Transport,TLS.Transport" :
            "TLS.Transport,TLS.Timeout,TLS.Timeout");
        Set(r, "ExitAttemptTiming", launch ?
            "1/1:2/1/5001/-1/5966/5035,1/1:2/1/5002/-1/5969/5033,1/1:2/0/5002/-1/5968/5034" :
            "1/1:4/2/5021/-1/5908/5113,1/1:6/2/5944/-1/5937/6007,1/1:2/2/5933/-1/5916/6017");
        if (!launch)
        {
            Set(r, "DesktopReady", true);
            Set(r, "CliReady", true);
            Set(r, "Route", "VPN route verified");
            Set(r, "Firewall", "Effective blocks verified");
            Set(r, "RegionalStatus", "Allowed");
        }
        return r;
    }

    static object Good()
    {
        object r = Loss(false);
        Set(r, "Ready", true);
        Set(r, "ExitStatus", "Verified");
        Set(r, "ExitFailureStage", "");
        Set(r, "ExitAttemptHistory", "Policy.Verified");
        Set(r, "ExitProbeAttempts", 1);
        Set(r, "ExitAttemptTiming", "1/1:2/1/1582/312/5964/1930");
        Set(r, "TimeZoneStatus", "Matched");
        return r;
    }

    static object NewCheck()
    {
        return Activator.CreateInstance(scheduler, Flags, null, new object[] { 1000L }, null);
    }

    static bool Retry(object r) { return (bool)Call(scheduler, "IsRetryableFailure", r); }
    static bool Arm(object q, object r, long t) { return (bool)Call(q, "Arm", r, t); }
    static bool Start(object q, long t) { return (bool)Call(q, "TryStart", t); }
    static void Complete(object q, object r, long t) { Call(q, "Complete", r, t); }
    static bool State(object q, string property) { return (bool)scheduler.GetProperty(property, Flags).GetValue(q, null); }

    static void Gates(object r, bool eligible)
    {
        foreach (string gate in new [] { "CanOpenDesktop", "CanOpenCli" })
        {
            Require((bool)Call(window, gate, r, null, null) == eligible, gate);
            Require(!(bool)Call(window, gate, r, null, "Status"), gate + " while checking");
        }
    }

    static void Reject(string field, object value)
    {
        object r = Loss(true);
        Set(r, field, value);
        Require(!Retry(r), "Incorrect retry for " + field);
        object q = NewCheck();
        Require(!Arm(q, r, 1000L) && !Start(q, 11000L), "Incorrect scheduling for " + field);
    }

    static void Test()
    {
        object launch = Loss(true), status = Loss(false), ok = Good();
        Gates(launch, false);
        Gates(status, false);
        Gates(ok, true);
        Require(Retry(launch) && Retry(status) && !Retry(ok) && !Retry(null), "Typed evidence");
        foreach (string reason in new [] { "TLS.Transport","TLS.Reset","TLS.Timeout" })
            Require((bool)Call(exit, "IsTlsLossHistory", reason, 1), reason);
        foreach (string history in new [] { null, "", "TLS.Transport,", "TLS.Authentication",
            "TLS.Certificate", "TLS.Invalid", "tls.transport", "TLS.Transport ", "TLS.Transport\n",
            "Policy.Rejected", "Policy.Verified", "DNS.Timeout", "HTTP.Transport", "TCP.Reset",
            "TLS.Transport,TLS.Timeout,TLS.Certificate", "TLS.Transport,Policy.Rejected,TLS.Timeout",
            "TLS.Timeout,TLS.Timeout,TLS.Timeout,TLS.Timeout,TLS.Timeout,TLS.Timeout" })
            Require(!(bool)Call(exit, "IsTlsLossHistory", history, history == null ? 0 : history.Split(',').Length),
                "Incomplete or disallowed history");
        Reject("ExitFailureStage", "Deadline");
        Reject("ExitStatus", "Policy mismatch");
        Reject("ExitProbeAttempts", 2);
        Reject("ExitAttemptHistory", "TLS.Timeout,TLS.Authentication,TLS.Reset");
        Reject("ExitAttemptHistory", "TLS.Transport,TLS.Transport,Policy.Rejected");
        Reject("StartupStage", "Creation");
        Reject("TripId", "11111111111111111111111111111111");
        Reject("TripLogged", true);
        Reject("ProtectionTrip", "ExitExpired");
        Reject("SessionMonitored", true);
        Reject("AdoptedSession", true);
        Reject("VerifiedStudioOnly", true);
        Reject("VerifiedDesktopSession", true);
        Reject("RunningClaudeCount", 1);
        Reject("ProcessIdentityFailure", true);
        Reject("ShutdownStatus", "Unconfirmed");
        Reject("ShutdownStatus", "Confirmed");
        Reject("ShutdownStatus", "Pending");

        long t = 1000000000000L;
        object q = NewCheck();
        Require(!Start(q, t) && Arm(q, launch, t), "First refusal");
        Require(State(q, "Pending") && !Start(q, t + 9999), "Too early");
        Require(Start(q, t + 10000) && State(q, "InFlight"), "First due");
        Require(!Start(q, t + 11000) && !Start(q, t + 61000), "Overlapping checks");
        Complete(q, status, t + 62000);
        Require(!Start(q, t + 106999), "Delay must start at completion");
        Require(Start(q, t + 107000), "Second due");
        Complete(q, status, t + 108000);
        Require(!State(q, "Pending") && !State(q, "InFlight") && !Start(q, t + 200000), "Third check");
        Gates(status, false);

        object mismatch = Loss(false);
        Set(mismatch, "ExitFailureStage", "Policy");
        Set(mismatch, "ExitStatus", "Policy mismatch");
        Set(mismatch, "ExitAttemptHistory", "Policy.Rejected");
        Set(mismatch, "ExitProbeAttempts", 1);
        Gates(mismatch, false);
        foreach (object response in new object[] { ok, null, mismatch, launch })
        {
            q = NewCheck();
            Require(Arm(q, launch, t) && Start(q, t + 10100), "First due for completion");
            Complete(q, response, t + 32000);
            Require(!State(q, "Pending") && !State(q, "InFlight") && !Start(q, t + 77000), "Terminal response");
        }
        foreach (bool inflight in new [] { false, true })
        {
            q = NewCheck();
            Require(Arm(q, status, t), "Shortcut check refusal");
            if (inflight) Require(Start(q, t + 11000), "Before cancellation");
            Call(q, "Cancel");
            if (inflight) Complete(q, status, t + 12000);
            Require(!State(q, "Pending") && !State(q, "InFlight") && !Start(q, t + 57000), "Cancelled callback");
        }
        q = NewCheck();
        Require(Arm(q, launch, t) && Start(q, t + 10000), "Recovery");
        Complete(q, ok, t + 22000);
        Gates(launch, false);
        Gates(ok, true);
        Require(!Start(q, t + 67000), "No further work after success");
    }

    public static int Main(string[] args)
    {
        try
        {
            Assembly a = Assembly.Load(File.ReadAllBytes(args[0]));
            Require(a.GetName().Version.ToString() == "2.1.36.0", "Image version");
            result = a.GetType("ClaudeGuardNative.GuardResult", true);
            scheduler = a.GetType("ClaudeGuardNative.IdleLaunchStatusRecheck", true);
            exit = a.GetType("ClaudeGuardNative.ExitProbe", true);
            window = a.GetType("ClaudeGuardNative.GuardMainWindow", true);
            Test();
            Console.WriteLine("PASS startup disconnect checks=" + checks);
            return 0;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e.GetBaseException().Message);
            return 1;
        }
    }
}
