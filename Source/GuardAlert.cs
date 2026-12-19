using System;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace ClaudeGuardNative
{
    // Advisory only. A trip is never queued on disk or used to admit, stop or restart a session.
    internal static class GuardAlert
    {
        private const string EventPrefix = @"Local\ClaudeGuardNative-Trip-D-v1-";

        internal static void PublishTrip()
        {
            try
            {
                SecurityIdentifier user = CurrentUser();
                using (EventWaitHandle signal = EventWaitHandle.OpenExisting(EventPrefix + user.Value,
                    EventWaitHandleRights.Modify | EventWaitHandleRights.ReadPermissions))
                {
                    if (IsPrivateSignal(signal, user))
                        signal.Set();
                }
            }
            catch (Exception)
            {
                // A missing GUI, denied handle or invalid object must not affect a cutoff.
            }
        }

        internal static IDisposable Listen(Action callback)
        {
            EventWaitHandle signal = null;
            try
            {
                if (callback != null)
                {
                    SecurityIdentifier user = CurrentUser();
                    var security = new EventWaitHandleSecurity();
                    security.SetOwner(user);
                    security.SetAccessRuleProtection(true, false);
                    security.AddAccessRule(new EventWaitHandleAccessRule(user,
                        EventWaitHandleRights.FullControl, AccessControlType.Allow));

                    bool created;
                    signal = new EventWaitHandle(false, EventResetMode.AutoReset,
                        EventPrefix + user.Value, out created, security);
                    if (IsPrivateSignal(signal, user))
                        return new Listener(signal, callback);
                }
            }
            catch (Exception)
            {
                // Loss of the notification channel does not disable the Guard window.
            }

            if (signal != null)
                signal.Dispose();
            return EmptySubscription.Instance;
        }

        private static SecurityIdentifier CurrentUser()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
                return identity.User;
        }

        private static bool IsPrivateSignal(EventWaitHandle signal, SecurityIdentifier user)
        {
            EventWaitHandleSecurity security = signal.GetAccessControl();
            if (!user.Equals(security.GetOwner(typeof(SecurityIdentifier))) || !security.AreAccessRulesProtected)
                return false;

            AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
            if (rules.Count != 1)
                return false;

            var rule = rules[0] as EventWaitHandleAccessRule;
            return rule != null && !rule.IsInherited && user.Equals(rule.IdentityReference) &&
                rule.AccessControlType == AccessControlType.Allow &&
                rule.EventWaitHandleRights == EventWaitHandleRights.FullControl;
        }

        private sealed class Listener : IDisposable
        {
            private readonly EventWaitHandle signal;
            private readonly Action callback;
            private readonly RegisteredWaitHandle registration;
            private int disposed;
            private int calling;

            internal Listener(EventWaitHandle signal, Action callback)
            {
                this.signal = signal;
                this.callback = callback;
                registration = ThreadPool.RegisterWaitForSingleObject(signal, OnTrip, null, Timeout.Infinite, false);
            }

            private void OnTrip(object state, bool timedOut)
            {
                if (Thread.VolatileRead(ref disposed) != 0 || Interlocked.Exchange(ref calling, 1) != 0)
                    return;

                try
                {
                    if (Thread.VolatileRead(ref disposed) == 0)
                        callback();
                }
                catch (Exception)
                {
                    // Advisory listeners cannot affect the process doing the actual protection.
                }
                finally
                {
                    Interlocked.Exchange(ref calling, 0);
                }
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref disposed, 1) != 0)
                    return;

                try { registration.Unregister(null); }
                finally { signal.Dispose(); }
            }
        }

        private sealed class EmptySubscription : IDisposable
        {
            internal static readonly EmptySubscription Instance = new EmptySubscription();
            public void Dispose() { }
        }
    }
}
