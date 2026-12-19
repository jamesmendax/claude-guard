using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public sealed class AccountFreeProcessFixture : IDisposable
{
    private readonly SafeWaitHandle job;
    private readonly SafeWaitHandle process;
    public int Id { get; private set; }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public int Size;
        public IntPtr Reserved, Desktop, Title;
        public int X, Y, Width, Height, Columns, Rows, Fill, Flags;
        public short Show, ReservedSize;
        public IntPtr ReservedData, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process, Thread;
        public int Id, ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicJobLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcesses;
        public UIntPtr Affinity;
        public uint Priority, Scheduling;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobLimits
    {
        public BasicJobLimits Basic;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeWaitHandle CreateJobObject(IntPtr attributes, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeWaitHandle job, int kind, ref JobLimits limits, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeWaitHandle job, SafeWaitHandle process);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(string application, IntPtr commandLine, IntPtr processAttributes,
        IntPtr threadAttributes, bool inheritHandles, uint flags, IntPtr environment, string directory,
        ref StartupInfo startup, out ProcessInformation process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeWaitHandle handle, uint exitCode);

    public AccountFreeProcessFixture(string path)
    {
        job = CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid) throw LastError("CreateJobObject");
        try
        {
            const uint killOnClose = 0x2000;
            var limits = new JobLimits { Basic = new BasicJobLimits { Flags = killOnClose } };
            if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(JobLimits))))
                throw LastError("SetInformationJobObject");

            var startup = new StartupInfo { Size = Marshal.SizeOf(typeof(StartupInfo)) };
            ProcessInformation info;
            const uint suspended = 0x00000004, noWindow = 0x08000000;
            if (!CreateProcess(path, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, false, suspended | noWindow,
                IntPtr.Zero, Path.GetDirectoryName(path), ref startup, out info))
                throw LastError("CreateProcess(CREATE_SUSPENDED)");

            using (var thread = new SafeWaitHandle(info.Thread, true)) { }
            process = new SafeWaitHandle(info.Process, true);
            if (!AssignProcessToJobObject(job, process))
            {
                var failure = LastError("AssignProcessToJobObject");
                TerminateProcess(process, 1);
                WaitForSingleObject(process, 2000);
                process.Dispose();
                throw failure;
            }
            Id = info.Id;
        }
        catch
        {
            job.Dispose();
            throw;
        }
    }

    public bool IsAlive()
    {
        uint result = WaitForSingleObject(process, 0);
        if (result == 0) return false;
        if (result == 258) return true;
        throw LastError("WaitForSingleObject");
    }

    public void Dispose()
    {
        job.Dispose();
        try
        {
            if (WaitForSingleObject(process, 2000) != 0)
                throw new InvalidOperationException("Windows did not confirm fixture cleanup within two seconds.");
        }
        finally { process.Dispose(); }
    }

    private static Exception LastError(string action)
    {
        int error = Marshal.GetLastWin32Error();
        return new Win32Exception(error, action + " failed with Windows error " + error + ".");
    }
}
