using System;
using System.Threading;
namespace ClaudeGuardNative
{
    internal static class ManualAdmissionTest
    {
        private static readonly string Id = @"Local\GuardTest" + Guid.NewGuid().ToString("N");
        private static Mutex[] Grab(bool manual, bool cli, out EventWaitHandle[] group)
        {
            return GuardMutex.EnterConversation(Id+"Writer",Id+"Desktop",Id+"Studio","test",cli,3,0,null,
                delegate {return true;},delegate(int slot){},out group,manual);
        }
        private static void Release(Mutex[] locks, EventWaitHandle[] group)
        {
            GuardMutex.Release(locks);
            if(group != null)foreach(var h in group)h.Dispose();
        }
        private static void AssertPair(bool firstManual, bool firstCli, bool nextManual, bool nextCli, bool allowed, string label)
        {
            EventWaitHandle[] g;
            Mutex[] a=Grab(firstManual,firstCli,out g);
            if(a==null)throw new Exception("First slot unavailable");
            try
            {
                EventWaitHandle[] other;
                Mutex[] b=Grab(nextManual,nextCli,out other);
                try
                {
                    if ((b!=null)!=allowed)throw new Exception(label);
                    Console.WriteLine("PASS "+label);
                }
                finally{Release(b,other);}
            }
            finally{Release(a,g);}
        }
        public static int Main()
        {
            try
            {
                AssertPair(false,true,true,false,false,"No maintenance during CLI work");
                AssertPair(false,false,true,false,false,"No maintenance during Desktop work");
                AssertPair(true,false,false,false,false,"No Desktop session during maintenance");
                AssertPair(true,false,false,true,false,"No CLI session during maintenance");
                AssertPair(true,false,true,false,false,"No concurrent manual update");
                AssertPair(false,false,false,true,true,"Normal Desktop and CLI coexist");
                AssertPair(false,true,false,false,true,"Normal CLI and Desktop coexist");
                return 0;
            }
            catch(Exception error) {Console.Error.WriteLine(error.Message);return 1;}
        }
    }
}
