using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative
{
    // One private job per guarded CLI invocation. Windows admits the root during CreateProcess
    // and automatically admits its children. No job handle or breakaway permission is inherited.
    public sealed class CliProcessJob : IDisposable
    {
        private const int JobObjectBasicAccountingInformation = 1;
        private const int JobObjectExtendedLimitInformation = 9;
        private const int JobObjectAssociateCompletionPortInformation = 7;
        private const uint JobObjectMsgNewProcess = 6;
        private const uint JobObjectMsgExitProcess = 7;
        private const uint JobObjectMsgAbnormalExitProcess = 8;
        private const uint WaitTimeout = 258;
        private const uint KillOnJobClose = 0x2000;
        private const int JobListAttribute = 0x2000D;
        private const int HandleListAttribute = 0x20002;
        private const uint ExtendedStartupInfoPresent = 0x80000;
        private const uint CreateSuspended = 0x4;
        private const uint StartUseStdHandles = 0x100;
        private readonly SafeFileHandle job;
        private readonly SafeFileHandle port;
        private readonly Dictionary<int, SafeWaitHandle> members = new Dictionary<int, SafeWaitHandle>();
        private readonly HashSet<int> exitedProcessIds = new HashSet<int>();
        private readonly HashSet<int> arrivalIds = new HashSet<int>();
        private readonly HashSet<int> repeatedIds = new HashSet<int>();
        private readonly HashSet<int> repeatedExits = new HashSet<int>();
        private uint admissions;
        private SafeWaitHandle primaryThread;
        private bool membershipVerified;

        public Process Root { get; private set; }
        public bool CreatedRoot { get; private set; }

        public CliProcessJob()
        {
            job = CreateJobObject(IntPtr.Zero, null);
            if (job.IsInvalid) throw LastError("create the guarded CLI job");
            try
            {
                ExtendedLimits limits = new ExtendedLimits();
                limits.Basic.LimitFlags = KillOnJobClose;
                if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref limits,
                    Marshal.SizeOf(typeof(ExtendedLimits))))
                    throw LastError("set the guarded CLI job limits");
                // Subscribe while the job is empty, before Windows can admit even its first process.
                port = CreateIoCompletionPort(new IntPtr(-1), IntPtr.Zero, IntPtr.Zero, 0);
                if (port.IsInvalid) throw LastError("create the CLI job notification port");
                CompletionPort association = new CompletionPort { Key = new IntPtr(1), Port = port.DangerousGetHandle() };
                if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, ref association,
                    Marshal.SizeOf(typeof(CompletionPort))))
                    throw LastError("subscribe to CLI job process notifications");
            }
            catch { Dispose(); throw; }
        }

        public void StartSuspended(string path, string arguments, string directory){StartSuspended(path,arguments,directory,true);}
        public void StartSuspended(string path, string arguments, string directory,bool stdio)
        {
            if (CreatedRoot) throw new InvalidOperationException("The CLI job already has a root.");
            StartupInfoEx startup = new StartupInfoEx();
            startup.Info.Size = Marshal.SizeOf(typeof(StartupInfoEx));
            List<IntPtr> streams = new List<IntPtr>(3);
            IntPtr jobValue = IntPtr.Zero, streamValues = IntPtr.Zero;
            bool initialized = false;
            try
            {
                // Restrict inheritance to copies of stdin/stdout/stderr, including redirected MCP
                // pipes. No console-creation flags: an interactive child shares the caller's console.
                if(stdio)startup.Info.StdInput = CopyStandardHandle(-10, streams);
                if(stdio)startup.Info.StdOutput = CopyStandardHandle(-11, streams);
                if(stdio)startup.Info.StdError = CopyStandardHandle(-12, streams);
                bool inheritStreams = streams.Count != 0;
                int count = inheritStreams ? 2 : 1;
                IntPtr size = IntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero, count, 0, ref size);
                if (size == IntPtr.Zero || Marshal.GetLastWin32Error() != 122)
                    throw LastError("size the guarded CLI launch attributes");
                startup.Attributes = Marshal.AllocHGlobal(size);
                if (!InitializeProcThreadAttributeList(startup.Attributes, count, 0, ref size))
                    throw LastError("initialize the guarded CLI launch attributes");
                initialized = true;
                jobValue = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(jobValue, job.DangerousGetHandle());
                AddAttribute(startup.Attributes, JobListAttribute, jobValue, IntPtr.Size);
                if (inheritStreams)
                {
                    startup.Info.Flags = StartUseStdHandles;
                    streamValues = Marshal.AllocHGlobal(IntPtr.Size * streams.Count);
                    Marshal.Copy(streams.ToArray(), 0, streamValues, streams.Count);
                    AddAttribute(startup.Attributes, HandleListAttribute, streamValues, IntPtr.Size * streams.Count);
                }

                StringBuilder command = new StringBuilder("\"" + path + "\"" +
                    (String.IsNullOrEmpty(arguments) ? "" : " " + arguments));
                ProcessInformation process;
                if (!CreateProcess(path, command, IntPtr.Zero, IntPtr.Zero, inheritStreams,
                    ExtendedStartupInfoPresent | CreateSuspended, IntPtr.Zero, directory, ref startup, out process))
                    throw LastError("create the CLI inside the guarded job");
                CreatedRoot = true;
                using (SafeWaitHandle original = new SafeWaitHandle(process.Process, true))
                {
                    primaryThread = new SafeWaitHandle(process.Thread, true);
                    bool contained;
                    bool queried = IsProcessInJob(original, job, out contained);
                    if (!queried || !contained)
                    {
                        Exception failure = queried ? new InvalidOperationException("Windows did not confirm CLI job membership.")
                            : LastError("verify CLI job membership");
                        // The root has never run. Keep its original handle and stop it directly
                        // if Windows cannot establish whether closing the job will reach it.
                        if (!TerminateProcess(original, 1) || WaitForSingleObject(original, 5000) != 0)
                            throw new InvalidOperationException("Windows did not confirm the suspended CLI stopped.", failure);
                        throw failure;
                    }
                    membershipVerified = true;
                    // The original process handle pins this PID while we acquire the managed handle.
                    Root = Process.GetProcessById(process.ProcessId);
                    if (Root.Handle == IntPtr.Zero) throw new InvalidOperationException("The CLI process handle is missing.");
                }
            }
            finally
            {
                if (initialized) DeleteProcThreadAttributeList(startup.Attributes);
                Marshal.FreeHGlobal(startup.Attributes);
                Marshal.FreeHGlobal(streamValues);
                Marshal.FreeHGlobal(jobValue);
                foreach (IntPtr stream in streams) CloseHandle(stream);
                GC.KeepAlive(job);
            }
        }

        // The caller has already pinned the process object. Test membership on
        // that handle without exposing our job or reopening a numeric PID.
        private bool OwnsHandle(SafeWaitHandle process)
        {
            if (process == null || process.IsClosed || process.IsInvalid) return false;
            bool inside;
            if (!IsProcessInJob(process, job, out inside)) throw LastError("check pinned process membership");
            return inside;
        }
        public Func<SafeWaitHandle, bool> MembershipProbe { get { return OwnsHandle; } }

        // Never use a PID alone. WMI times are truncated to microseconds.
        public bool ContainsObserved(int id, long observedCreation) {
            if(id<=0 || observedCreation<=0)throw new ArgumentException("Missing process identity.");
            using(var h=OpenProcess(0x101000,false,id)){
                if(h.IsInvalid){if(Marshal.GetLastWin32Error()==87)return false;throw LastError("verify job process identity");}
                long c,e,k,u;if(!GetProcessTimes(h,out c,out e,out k,out u))throw LastError("read job process creation");
                if(c/10!=observedCreation/10)return false;
                bool member;if(!IsProcessInJob(h,job,out member))throw LastError("check ownership of process");return member;
            }
        }
        [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(SafeHandle p,out long c,out long e,out long k,out long u);
        [DllImport("kernel32.dll",SetLastError=true)]static extern bool IsProcessInJob(SafeProcessHandle p,SafeFileHandle j,out bool inside);
        public void Resume()
        {
            uint previous = ResumeThread(primaryThread);
            if (previous == UInt32.MaxValue) throw LastError("resume the verified CLI");
            if (previous != 1) throw new InvalidOperationException("The verified CLI had an unexpected suspend count.");
            primaryThread.Dispose();
            primaryThread = null;
        }

        public uint GetActiveProcessCount()
        {
            long begin = Stopwatch.GetTimestamp();
            ObserveMembers();
            Accounting totals = ReadAccounting();
            LogAccounting("Job.Census", totals, begin);
            return totals.ActiveProcesses;
        }

        private Accounting ReadAccounting()
        {
            Accounting accounting;
            if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, out accounting,
                Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero))
                throw LastError("read the guarded CLI job's active process count");
            return accounting;
        }

        // The independent deadline thread only requests termination. It never drains
        // the completion port or mutates the monitor's process identity collection.
        internal void CutOff()
        {
            if (!TerminateJobObject(job, 1))
            {
                // This private job always carries JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
                // A failed termination request must never leave a usable job alive.
                Exception failure = LastError("request emergency job shutdown");
                job.Dispose();
                throw failure;
            }
        }

        private void LogAccounting(string operation, Accounting counts, long begin)
        {
            if (!GuardRunLog.Recording) return;
            int unopened = 0, resolved = 0;
            foreach (var member in members)
                if (member.Value == null)
                {
                    ++unopened;
                    if (HasUniqueExit(member.Key)) ++resolved;
                }
            GuardRunLog.Write(operation, "active=" + counts.ActiveProcesses + " total=" + counts.TotalProcesses +
                " admissions=" + admissions + " distinctExits=" + exitedProcessIds.Count +
                " repeatedIds=" + repeatedIds.Count + " pinned=" + (members.Count - unopened) +
                " unopened=" + unopened + " uniqueReceipts=" + resolved + " ms=" +
                (Stopwatch.GetTimestamp() - begin) * 1000L / Stopwatch.Frequency);
        }

        private bool HasUniqueExit(int id)
        {
            return id > 0 && arrivalIds.Contains(id) && !repeatedIds.Contains(id) &&
                exitedProcessIds.Contains(id) && !repeatedExits.Contains(id);
        }

        private bool Settled(uint active, uint total, bool rootSignaled, int rootId, bool portDrained)
        {
            if (!portDrained || active != 0 || !rootSignaled || total == 0 || admissions > total) return false;
            if (total == admissions)
            {
                // Zero active members alone is insufficient. Each open handle
                // must signal. An unopened identity needs its own unambiguous
                // private-port exit. Reuse elsewhere is irrelevant to that proof.
                bool complete = true;
                foreach (var entry in members)
                    if (entry.Value != null || !HasUniqueExit(entry.Key)) { complete = false; break; }
                if (complete) return true;
            }
            // Retain the lost-arrival path only if distinct private-port exits
            // account for every process charged to this job, including its root.
            if (exitedProcessIds.Count != total || !exitedProcessIds.Contains(rootId)) return false;
            foreach (var member in members)
                if (member.Value != null || !exitedProcessIds.Contains(member.Key) ||
                    repeatedIds.Contains(member.Key)) return false;
            return true;
        }

        // A final read closes the gap after the last sleep. No extra stop or grace period.
        private static bool PollConfirmation(int limit, Func<long> elapsed, Action stop,
            Func<bool, bool> sample, Action<int> pause)
        {
            do
            {
                stop();
                if (sample(false)) return true;
                long left = limit - elapsed();
                if (left <= 0) break;
                pause((int)Math.Min(20L, left));
            } while (elapsed() < limit);
            return sample(true);
        }

        public void StopAndConfirm(int milliseconds)
        {
            long begin = Stopwatch.GetTimestamp();
            Stopwatch clock = Stopwatch.StartNew();
            Accounting counts = new Accounting();
            int probes = 0;
            long firstZero = -1;
            bool final = false, drained = false, rootSignaled = false;
            bool confirmed = PollConfirmation(milliseconds, () => clock.ElapsedMilliseconds, () =>
            {
                if (!TerminateJobObject(job, 1)) throw LastError("terminate the guarded CLI job");
                if (!membershipVerified) throw new InvalidOperationException("Windows did not verify CLI job membership.");
            }, last =>
            {
                final = last;
                probes++;
                drained = ObserveMembers();
                counts = ReadAccounting();
                if (counts.ActiveProcesses == 0 && firstZero < 0) firstZero = clock.ElapsedMilliseconds;
                rootSignaled = Root != null && Root.WaitForExit(0);
                return Settled(counts.ActiveProcesses, counts.TotalProcesses,
                    rootSignaled, Root == null ? 0 : Root.Id, drained);
            }, Thread.Sleep);
            if (GuardRunLog.Recording)
            {
                int waiting = 0, unique = 0;
                foreach (var member in members)
                    if (member.Value != null)
                    {
                        waiting++;
                        if (HasUniqueExit(member.Key)) unique++;
                    }
                GuardRunLog.Write("Job.ExitProof", "probes=" + probes + " final=" + final +
                    " firstZeroMs=" + firstZero + " drained=" + drained + " rootSignaled=" + rootSignaled +
                    " waitTimeouts=" + waiting + " pinnedUniqueReceipts=" + unique);
            }
            LogAccounting(confirmed ? "Job.Confirmed" : "Job.Unconfirmed", counts, begin);
            if (confirmed) return;
            throw new TimeoutException(String.Format(
                "Windows did not confirm exit of every guarded process (active={0}, total={1}, arrival notices={2}, distinct exit notices={3}, pending identities={4}).",
                counts.ActiveProcesses, counts.TotalProcesses, admissions, exitedProcessIds.Count, members.Count));
        }

        private bool ObserveMembers()
        {
            bool drained = false;
            // Cap each drain so continuous child creation cannot starve the VPN monitor.
            for (int i = 0; i < 1024; i++)
            {
                uint message;
                IntPtr key, data;
                if (!GetQueuedCompletionStatus(port, out message, out key, out data, 0))
                {
                    if (Marshal.GetLastWin32Error() == WaitTimeout) { drained = true; break; }
                    throw LastError("read guarded CLI process notifications");
                }
                if (key != new IntPtr(1)) throw new InvalidOperationException("Unexpected CLI job notification source.");
                if (message == JobObjectMsgExitProcess || message == JobObjectMsgAbnormalExitProcess)
                {
                    if (data != IntPtr.Zero && !exitedProcessIds.Add(data.ToInt32()))
                        repeatedExits.Add(data.ToInt32());
                    continue;
                }
                if (message != JobObjectMsgNewProcess) continue;
                int id = data.ToInt32();
                checked { admissions++; }
                if (!arrivalIds.Add(id)) repeatedIds.Add(id);
                if (!members.ContainsKey(id)) members.Add(id, null);
            }

            foreach (int id in new List<int>(members.Keys))
            {
                SafeWaitHandle member = members[id];
                if (member == null)
                {
                    member = OpenProcess(0x101000 /* SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION */, false, id);
                    if (member.IsInvalid)
                    {
                        int error = Marshal.GetLastWin32Error();
                        member.Dispose();
                        if (error == 87) members.Remove(id); // The PID no longer exists.
                        else if (error != 5) throw new Win32Exception(error);
                        // Access denied is inconclusive. Retry until the PID disappears or we can prove its exit.
                        continue;
                    }
                    members[id] = member;
                    bool contained;
                    if (!IsProcessInJob(member, job, out contained))
                    {
                        members[id] = null;
                        member.Dispose();
                        throw LastError("identify a guarded CLI job process");
                    }
                    if (!contained)
                    {
                        // Job associations are permanent. This PID has been reused by another process.
                        member.Dispose();
                        members.Remove(id);
                        continue;
                    }
                }
                uint wait = WaitForSingleObject(member, 0);
                if (wait == WaitTimeout) continue;
                if (wait != 0) throw LastError("wait for a guarded CLI process to exit");
                member.Dispose();
                members.Remove(id);
            }
            // Reaching the batch cap is not an empty-port observation.
            return drained;
        }

        public void Dispose()
        {
            job.Dispose(); // Kill-on-close also applies if the guarding process itself terminates.
            if (port != null) port.Dispose();
            foreach (SafeWaitHandle handle in members.Values) if (handle != null) handle.Dispose();
            members.Clear();
            if (primaryThread != null) primaryThread.Dispose();
            if (Root != null) Root.Dispose();
        }

        private static IntPtr CopyStandardHandle(int number, List<IntPtr> copies)
        {
            IntPtr source = GetStdHandle(number);
            if (source == IntPtr.Zero) return IntPtr.Zero;
            if (source == new IntPtr(-1)) throw LastError("read a CLI standard handle");
            IntPtr current = GetCurrentProcess();
            IntPtr copy;
            if (!DuplicateHandle(current, source, current, out copy, 0, true, 2 /* DUPLICATE_SAME_ACCESS */))
                throw LastError("inherit a CLI standard handle");
            copies.Add(copy);
            return copy;
        }

        private static void AddAttribute(IntPtr attributes, int key, IntPtr value, int bytes)
        {
            if (!UpdateProcThreadAttribute(attributes, 0, new IntPtr(key), value,
                new IntPtr(bytes), IntPtr.Zero, IntPtr.Zero))
                throw LastError("set the guarded CLI launch attributes");
        }

        private static Exception LastError(string operation)
        {
            Win32Exception error = new Win32Exception(Marshal.GetLastWin32Error());
            return new InvalidOperationException("Windows could not " + operation + ". " + error.Message, error);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            public long ProcessTime, JobTime;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits
        {
            public BasicLimits Basic;
            public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Accounting
        {
            public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
            public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CompletionPort { public IntPtr Key, Port; }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfo
        {
            public int Size;
            public IntPtr Reserved, Desktop, Title;
            public uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
            public ushort ShowWindow, ReservedSize;
            public IntPtr ReservedData, StdInput, StdOutput, StdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfoEx { public StartupInfo Info; public IntPtr Attributes; }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr Process, Thread;
            public int ProcessId, ThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateJobObject(IntPtr security, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref ExtendedLimits info, int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref CompletionPort info, int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeFileHandle CreateIoCompletionPort(IntPtr file, IntPtr existingPort, IntPtr key, uint concurrency);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetQueuedCompletionStatus(SafeFileHandle port, out uint message, out IntPtr key,
            out IntPtr data, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeWaitHandle OpenProcess(uint access, bool inherit, int processId);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(SafeFileHandle job, int infoClass, out Accounting info, int size, IntPtr returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(SafeFileHandle job, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(SafeWaitHandle process, SafeFileHandle job, out bool contained);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(SafeWaitHandle process, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeWaitHandle process, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(SafeWaitHandle thread);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int number);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr source, IntPtr targetProcess,
            out IntPtr target, uint access, bool inherit, uint options);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr attributes, int count, uint flags, ref IntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool UpdateProcThreadAttribute(IntPtr attributes, uint flags, IntPtr key,
            IntPtr value, IntPtr size, IntPtr previous, IntPtr previousSize);
        [DllImport("kernel32.dll")]
        private static extern void DeleteProcThreadAttributeList(IntPtr attributes);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processSecurity,
            IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment, string directory,
            ref StartupInfoEx startup, out ProcessInformation process);
    }
}
