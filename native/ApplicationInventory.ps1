$script:GuardObserverConfigured = $false

function Initialize-GuardApplicationInterop {
    if (-not ('ClaudeGuardNative.ApplicationInterop' -as [type])) {
    $members = @'
        private const uint QueryProcess = 0x1000;
        private const uint Terminate = 0x0001;
        private const uint Synchronize = 0x00100000;

        private static System.Action<string> processObserver;
        [System.ThreadStatic] private static bool observing;

        public static void ObserveWith(System.Action<string> observer)
        {
            if (observer != null)
                System.Threading.Interlocked.CompareExchange(ref processObserver, observer, null);
        }

        // Only emit operation names, scalar results and fixed diagnostic text.
        // No handle, resolved name, token or account value leaves this type.
        private static void Observe(string format, params object[] values)
        {
            var sink = processObserver;
            if (sink == null || observing) return;
            observing = true;
            try
            {
                sink("thread=" + System.Threading.Thread.CurrentThread.ManagedThreadId +
                    " " + string.Format(System.Globalization.CultureInfo.InvariantCulture, format, values));
            }
            catch (System.Exception) { }
            finally { observing = false; }
        }

        private static void NativeError(string operation, int code)
        {
            if (processObserver == null) return;
            try
            {
                // Format the captured number only, without application-supplied inserts.
                Observe("{0} error={1} message={2}", operation, code, new System.ComponentModel.Win32Exception(code).Message);
            }
            catch (System.Exception) { }
        }

        private static void ObserveFailure(string operation, System.Exception failure)
        {
            if (processObserver == null) return;
            try
            {
                // Only fixed application messages and OS message templates are safe.
                var native = failure as System.ComponentModel.Win32Exception;
                if (native != null) NativeError(operation, native.NativeErrorCode);
                else if (failure is System.InvalidOperationException &&
                    (failure.Message == "Windows could not verify the image of the running Claude process." ||
                     failure.Message == "Windows did not verify Claude in the current interactive session." ||
                     failure.Message == "The running Claude process belongs to another Windows user." ||
                     failure.Message == "Windows could not open the verified Claude process for shutdown." ||
                     failure.Message == "The application path did not resolve to a local volume."))
                    Observe(operation + " exception={0} message={1}", failure.GetType().Name, failure.Message);
                else Observe(operation + " exception={0} code={1}", failure.GetType().Name, failure.HResult);
            }
            catch (System.Exception) { }
        }

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct FileIdentity
        {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, AccessTime, WriteTime;
            public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct FileTimes
        {
            public long CreationTime, AccessTime, WriteTime, ChangeTime;
            public uint Attributes;
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(
            string path, uint access, uint share, System.IntPtr security, uint disposition, uint flags, System.IntPtr template);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(
            Microsoft.Win32.SafeHandles.SafeFileHandle file, System.Text.StringBuilder path, uint capacity, uint flags);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern uint GetDriveType(string root);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern uint QueryDosDevice(string name, System.Text.StringBuilder target, int capacity);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle file, uint code,
            System.IntPtr input, uint inputSize, [System.Runtime.InteropServices.Out] byte[] output,
            uint outputSize, out uint size, System.IntPtr overlapped);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle file, out FileIdentity identity);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(
            Microsoft.Win32.SafeHandles.SafeFileHandle file, int infoClass, out FileTimes times, uint size);

        [System.Runtime.InteropServices.DllImport("userenv.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
        private static extern int DeriveAppContainerSidFromAppContainerName(string name, out System.IntPtr sid);

        [System.Runtime.InteropServices.DllImport("advapi32.dll")]
        private static extern System.IntPtr FreeSid(System.IntPtr sid);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern Microsoft.Win32.SafeHandles.SafeWaitHandle OpenProcess(uint access, bool inherit, int id);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(System.IntPtr process, uint flags, System.Text.StringBuilder path, ref int capacity);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(System.IntPtr process, out long created, out long exited, out long kernel, out long user);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(int process, out int session);

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern int GetCurrentProcessId();

        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(System.IntPtr process, uint access, out System.IntPtr token);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(System.IntPtr handle);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(Microsoft.Win32.SafeHandles.SafeWaitHandle process, uint status);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(Microsoft.Win32.SafeHandles.SafeWaitHandle process, uint milliseconds);

        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenPath(string path)
        {
            // Open for attributes only and share deletes so inventory does not hold up Store updates.
            var handle = CreateFile(path, 0x80, 7, System.IntPtr.Zero, 3, 0x02000000, System.IntPtr.Zero);
            if (handle.IsInvalid)
            {
                var error = new System.ComponentModel.Win32Exception();
                handle.Dispose();
                throw error;
            }
            return handle;
        }

        public static string FinalPath(string path)
        {
            using (var handle = OpenPath(path)) return ResolvedFileName(handle);
        }

        // Avoid allocating a 64 KiB string buffer for every file in every round.
        // Long names still use the full capacity, on the very same open handle.
        private static string ResolvedFileName(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
        {
            var resolved = new System.Text.StringBuilder(512);
            uint length = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
            if (length >= resolved.Capacity)
            {
                resolved = new System.Text.StringBuilder(32768);
                length = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
            }
            if (length == 0) throw new System.ComponentModel.Win32Exception();
            if (length >= resolved.Capacity) throw new System.IO.PathTooLongException();
            string name = resolved.ToString();
            if (name.StartsWith(@"\\?\", System.StringComparison.Ordinal)) name = name.Substring(4);
            if (name.Length < 3 || !char.IsLetter(name[0]) || name[1] != ':' || name[2] != '\\')
                throw new System.InvalidOperationException("The application path did not resolve to a local volume.");
            return name;
        }

        // Always acquire a new handle at each side of the handoff. Never carry
        // a file identity from discovery into validation without reopening it.
        public static string[] ReadInventoryIdentity(string path)
        {
            using (var handle = OpenPath(path))
            {
                string resolved = ResolvedFileName(handle);
                var proof = System.Threading.Interlocked.CompareExchange(ref activeDesktop, null, null);
                string revision = proof != null && proof.Covers(path) ? proof.Verify(path) : ReadRevision(handle);
                return new string[] { resolved, revision };
            }
        }

        public static bool IsDirectFixedDrive(string root)
        {
            const uint DriveFixed = 3;
            var target = new System.Text.StringBuilder(32768);
            return QueryDosDevice(root.Substring(0, 2), target, target.Capacity) != 0 &&
                target.ToString().StartsWith(@"\Device\", System.StringComparison.OrdinalIgnoreCase) &&
                GetDriveType(root) == DriveFixed;
        }

        public static string JunctionTarget(string path)
        {
            const uint OpenReparsePointAndDirectory = 0x02200000;
            const uint GetReparsePoint = 0x000900A8;
            const uint MountPointTag = 0xA0000003;
            using (var handle = CreateFile(path, 0x80, 7, System.IntPtr.Zero, 3, OpenReparsePointAndDirectory, System.IntPtr.Zero))
            {
                var data = new byte[16384];
                uint size;
                if (handle.IsInvalid || !DeviceIoControl(handle, GetReparsePoint, System.IntPtr.Zero, 0,
                    data, (uint)data.Length, out size, System.IntPtr.Zero))
                    throw new System.ComponentModel.Win32Exception();
                if (size < 16 || System.BitConverter.ToUInt32(data, 0) != MountPointTag) return null;

                // Read the substitute name Windows uses for traversal. The display name can differ.
                int start = 16 + System.BitConverter.ToUInt16(data, 8);
                int length = System.BitConverter.ToUInt16(data, 10);
                if ((start & 1) != 0 || (length & 1) != 0 || start + length > size) return null;
                string target = System.Text.Encoding.Unicode.GetString(data, start, length);
                return target.StartsWith(@"\??\", System.StringComparison.Ordinal) ? target.Substring(4) : null;
            }
        }

        // A new NTFS ChangeTime is a reason to re-read the executable. It is not
        // evidence on its own that the bytes verified before launch changed.
        // Only the signed main Store image has a session-scoped content proof.
        private static DesktopImageProof activeDesktop;

        private static string ReadRevision(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
        {
            FileIdentity id;
            FileTimes times;
            if (!GetFileInformationByHandle(handle, out id) ||
                !GetFileInformationByHandleEx(handle, 0, out times, (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(FileTimes))))
                return null;
            return string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0}:{1}:{2}:{3}:{4}:{5}:{6}:{7}",
                id.VolumeSerial, id.IndexHigh, id.IndexLow, id.SizeHigh, id.SizeLow, times.CreationTime, times.WriteTime, times.ChangeTime);
        }

        public static string FileRevision(string path)
        {
            DesktopImageProof proof = System.Threading.Interlocked.CompareExchange(ref activeDesktop, null, null);
            if (proof != null && proof.Covers(path)) return proof.Verify(path);
            using (var handle = OpenPath(path)) return ReadRevision(handle);
        }

        public static DesktopImageProof BindDesktopImage(string alias, string actual, string signedRevision)
        {
            if (string.IsNullOrEmpty(alias) || string.IsNullOrEmpty(actual) ||
                string.IsNullOrEmpty(signedRevision) || signedRevision.Split(':').Length != 8 ||
                !actual.EndsWith(@"\app\Claude.exe", System.StringComparison.OrdinalIgnoreCase) ||
                !alias.EndsWith(@"\app\Claude.exe", System.StringComparison.OrdinalIgnoreCase))
                throw new System.InvalidOperationException("Missing signed Desktop image evidence.");
            var proof = new DesktopImageProof(alias, actual, signedRevision);
            if (System.Threading.Interlocked.CompareExchange(ref activeDesktop, proof, null) != null)
                throw new System.InvalidOperationException("A Desktop image proof is already active.");
            return proof;
        }

        public sealed class DesktopImageProof : System.IDisposable
        {
            private readonly string alias, actual, signedRevision;
            private readonly byte[] digest;
            private readonly object sync = new object();
            private string accepted;
            private volatile bool closed;
            private bool failed;

            internal DesktopImageProof(string aliasPath, string finalPath, string revision)
            {
                alias = aliasPath;
                actual = finalPath;
                signedRevision = revision;
                var watch = System.Diagnostics.Stopwatch.StartNew();
                digest = Capture(alias, revision);
                accepted = signedRevision;
                Observe("DesktopImage bound bytesVerified=True elapsedMs={0}", watch.ElapsedMilliseconds);
            }

            internal bool Covers(string path)
            {
                return string.Equals(path, alias, System.StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(path, actual, System.StringComparison.OrdinalIgnoreCase);
            }

            private void RequireBound(string path, string revision)
            {
                if (string.IsNullOrEmpty(revision) || !Covers(path) ||
                    !string.Equals(FinalPath(path), actual, System.StringComparison.OrdinalIgnoreCase))
                    throw new System.InvalidOperationException("The Desktop image no longer resolves to its signed location.");
                using (var peer = OpenPath(path))
                    if (ReadRevision(peer) != revision)
                        throw new System.InvalidOperationException("The Desktop image changed while obtaining a handle.");
            }

            private byte[] Capture(string path, string before)
            {
                using (var stream = new System.IO.FileStream(path, System.IO.FileMode.Open,
                    System.IO.FileAccess.Read, System.IO.FileShare.Read, 131072, System.IO.FileOptions.SequentialScan))
                {
                    if (ReadRevision(stream.SafeFileHandle) != before || stream.Length <= 0)
                        throw new System.InvalidOperationException("The Desktop image is not the signed file.");
                    RequireBound(alias, before);
                    RequireBound(actual, before);
                    byte[] value;
                    long size = stream.Length;
                    using (var sha = new System.Security.Cryptography.SHA256Cng())
                        value = sha.ComputeHash(stream);
                    if (stream.Position != size || stream.Length != size ||
                        ReadRevision(stream.SafeFileHandle) != before)
                        throw new System.InvalidOperationException("The Desktop image changed while verifying its contents.");
                    RequireBound(actual, before);
                    RequireBound(alias, before);
                    return value;
                }
            }

            public string Verify(string path)
            {
                lock (sync)
                {
                    if (closed || failed || !Covers(path))
                        throw new System.InvalidOperationException("The Desktop image proof is not active.");
                    try
                    {
                        string revision;
                        using (var handle = OpenPath(path))
                        {
                            revision = ReadRevision(handle);
                            if (string.IsNullOrEmpty(revision) ||
                                !string.Equals(FinalPath(path), actual, System.StringComparison.OrdinalIgnoreCase))
                                throw new System.InvalidOperationException("The verified Desktop image path changed.");
                        }
                        if (revision == accepted) return signedRevision;

                        int last = signedRevision.LastIndexOf(':');
                        if (last < 1 || revision.LastIndexOf(':') != last ||
                            string.CompareOrdinal(signedRevision, 0, revision, 0, last + 1) != 0)
                        {
                            Observe("DesktopImage difference=identityOrWrite accepted=False");
                            throw new System.InvalidOperationException("The identity, size or write time of the Desktop image changed.");
                        }
                        var watch = System.Diagnostics.Stopwatch.StartNew();
                        byte[] next = Capture(path, revision);
                        bool same = next.Length == digest.Length;
                        for (int i = 0; same && i < next.Length; ++i) same = next[i] == digest[i];
                        Observe("DesktopImage difference=metadata previous={0} observed={1} bytesMatch={2} elapsedMs={3}",
                            accepted.Substring(last + 1), revision.Substring(last + 1), same, watch.ElapsedMilliseconds);
                        if (!same) throw new System.InvalidOperationException("The signed Desktop image contents changed.");
                        // Publish the same binding to the inventory and process readers
                        // only after full-byte equality, including the signer certificate.
                        if (closed) throw new System.InvalidOperationException("The Desktop image proof expired.");
                        accepted = revision;
                        return signedRevision;
                    }
                    catch (System.Exception ex)
                    {
                        failed = true;
                        Observe("DesktopImage refused type={0} hr={1}", ex.GetType().Name, ex.HResult);
                        throw;
                    }
                }
            }

            public void Dispose()
            {
                closed = true;
                System.Threading.Interlocked.CompareExchange(ref activeDesktop, null, this);
            }
        }

        public static string PackageSid(string family)
        {
            System.IntPtr sid;
            int result = DeriveAppContainerSidFromAppContainerName(family, out sid);
            if (result != 0) System.Runtime.InteropServices.Marshal.ThrowExceptionForHR(result);
            if (sid == System.IntPtr.Zero) throw new System.InvalidOperationException("Windows returned an empty application SID.");
            try { return new System.Security.Principal.SecurityIdentifier(sid).Value; }
            finally { FreeSid(sid); }
        }

        private static string ProcessPath(System.IntPtr process)
        {
            int ignored;
            return ProcessPath(process, out ignored);
        }

        private static string ProcessPath(System.IntPtr process, out int error)
        {
            error = 0;
            var path = new System.Text.StringBuilder(512);
            int length = path.Capacity;
            Observe("QueryFullProcessImageName flags=0 capacity={0}", length);
            bool read = QueryFullProcessImageName(process, 0, path, ref length);
            if (!read)
            {
                error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                if (error != 122)
                {
                    NativeError("QueryFullProcessImageName returned=False", error);
                    return null;
                }
                path = new System.Text.StringBuilder(32768);
                length = path.Capacity;
                error = 0;
                read = QueryFullProcessImageName(process, 0, path, ref length);
            }
            if (!read)
            {
                error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                NativeError("QueryFullProcessImageName returned=False", error);
                return null;
            }
            Observe("QueryFullProcessImageName returned=True length={0}", length);
            return path.ToString();
        }

        public static string ProcessPath(System.Diagnostics.Process process)
        {
            return ProcessPath(process.Handle);
        }

        private static long ProcessCreation(System.IntPtr process)
        {
            long created, exited, kernel, user;
            Observe("GetProcessTimes");
            if (!GetProcessTimes(process, out created, out exited, out kernel, out user))
            {
                var error = new System.ComponentModel.Win32Exception();
                NativeError("GetProcessTimes returned=False", error.NativeErrorCode);
                throw error;
            }
            Observe("GetProcessTimes returned=True created={0}", created);
            return created;
        }

        public static long ProcessCreation(System.Diagnostics.Process process)
        {
            return ProcessCreation(process.Handle);
        }

        private static string ProcessOwner(System.IntPtr process)
        {
            System.IntPtr token;
            Observe("OpenProcessToken access=0x0008");
            if (!OpenProcessToken(process, 0x0008, out token)) // TOKEN_QUERY
            {
                var error = new System.ComponentModel.Win32Exception();
                NativeError("OpenProcessToken returned=False", error.NativeErrorCode);
                throw error;
            }
            try
            {
                Observe("OpenProcessToken returned=True");
                Observe("WindowsIdentity constructor");
                using (var identity = new System.Security.Principal.WindowsIdentity(token))
                {
                    Observe("WindowsIdentity constructed=True");
                    Observe("WindowsIdentity.User.Value");
                    string owner = identity.User.Value;
                    Observe("WindowsIdentity.User.Value present={0}", owner != null);
                    return owner;
                }
            }
            catch (System.Exception failure)
            {
                ObserveFailure("ProcessOwner", failure);
                throw;
            }
            finally
            {
                Observe("CloseHandle token");
                bool closed = CloseHandle(token);
                if (!closed)
                {
                    int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    NativeError("CloseHandle token returned=False", error);
                }
                else Observe("CloseHandle token returned=True");
            }
        }

        public static string ProcessOwner(System.Diagnostics.Process process)
        {
            return ProcessOwner(process.Handle);
        }

        public static Microsoft.Win32.SafeHandles.SafeWaitHandle OpenMatchingProcess(int id, long creation)
        {
            return OpenMatchingProcess(id, creation, QueryProcess | Terminate | Synchronize);
        }

        private static Microsoft.Win32.SafeHandles.SafeWaitHandle OpenMatchingProcess(int id, long creation, uint access)
        {
            Observe("OpenProcess pid={0} created={1} access=0x{2:X8} inherit=False", id, creation, access);
            var handle = OpenProcess(access, false, id);
            try
            {
                if (handle.IsInvalid)
                {
                    int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    NativeError("OpenProcess invalid=True", error);
                    if (error == 87 || error == 1168)
                    {
                        Observe("OpenMatchingProcess pid={0} returned=null", id);
                        return null;
                    }
                    throw new System.ComponentModel.Win32Exception(error);
                }
                Observe("OpenProcess pid={0} invalid=False", id);
                // CIM rounds its creation timestamp to microseconds. Match it to the native time.
                long actual = ProcessCreation(handle.DangerousGetHandle());
                bool mismatch = System.Math.Abs(actual - creation) >= 10;
                Observe("OpenMatchingProcess pid={0} created={1} expected={2} mismatch={3}", id, actual, creation, mismatch);
                if (mismatch)
                {
                    Observe("OpenMatchingProcess pid={0} returned=null", id);
                    return null;
                }
                Observe("OpenMatchingProcess pid={0} returned=handle", id);
                var matching = handle;
                handle = null;
                return matching;
            }
            finally { if (handle != null) handle.Dispose(); }
        }

        private static bool IsProcessRunning(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, uint timeout)
        {
            Observe("WaitForSingleObject timeoutMs={0}", timeout);
            uint state = WaitForSingleObject(handle, timeout);
            if (state == 0)
            {
                Observe("WaitForSingleObject returned=0 IsProcessRunning=False");
                return false;
            }
            if (state == 258)
            {
                Observe("WaitForSingleObject returned=258 IsProcessRunning=True");
                return true;
            }
            var error = new System.ComponentModel.Win32Exception();
            Observe("WaitForSingleObject returned={0}", state);
            NativeError("WaitForSingleObject", error.NativeErrorCode);
            throw error;
        }

        public static bool IsMatchingProcessRunning(int id, long creation)
        {
            using (var handle = OpenMatchingProcess(id, creation, QueryProcess | Synchronize))
                return handle != null && IsProcessRunning(handle, 0);
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, out uint exitCode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessInformation(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, int kind, out uint level, uint size);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern uint K32GetProcessImageFileNameW(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, System.Text.StringBuilder name, uint count);
        [System.Runtime.InteropServices.DllImport("kernelbase.dll", SetLastError = true)]
        private static extern bool CompareObjectHandles(Microsoft.Win32.SafeHandles.SafeWaitHandle first, Microsoft.Win32.SafeHandles.SafeWaitHandle second);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(System.IntPtr source, Microsoft.Win32.SafeHandles.SafeWaitHandle original, System.IntPtr target,
            out Microsoft.Win32.SafeHandles.SafeWaitHandle duplicate, uint access, bool inherit, uint flags);

        private sealed class ExitNotConfirmed : System.InvalidOperationException
        {
            internal ExitNotConfirmed(System.Exception error)
                : base("Windows could not confirm that the Claude process exited.", error) { }
        }

        // A name query can fail even after the limited query handle was granted.
        // Sample the same object. An exit code alone never authorizes an exit.
        private static bool ImageReadFailure(Microsoft.Win32.SafeHandles.SafeWaitHandle h, int first, int second)
        {
            uint code, level = 0;
            bool exitKnown = GetExitCodeProcess(h, out code);
            int exitError = exitKnown ? 0 : System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            bool levelKnown = GetProcessInformation(h, 7, out level, 4);
            int levelError = levelKnown ? 0 : System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            Observe("ImageReadFailure errors={0},{1} exitKnown={2} stillActive={3} exitError={4} protectionKnown={5} protectionLevel={6} levelError={7}",
                first, second, exitKnown, exitKnown && code == 259, exitError, levelKnown, level, levelError);
            return exitKnown && code != 259;
        }

        // Use the native device name only for comparison against an already
        // scoped local image. A conflicting result is never a missing result.
        private static bool CheckDeviceImage(Microsoft.Win32.SafeHandles.SafeWaitHandle h, string path)
        {
            var value = new System.Text.StringBuilder(32768);
            uint n = K32GetProcessImageFileNameW(h, value, (uint)value.Capacity);
            if (n == 0)
            {
                int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                NativeError("DeviceImage unavailable", error);
                if (error == 5) return false;
                throw new System.ComponentModel.Win32Exception(error);
            }
            if (n >= value.Capacity) throw new System.IO.PathTooLongException();
            using (var file = OpenPath(path))
            {
                var target = new System.Text.StringBuilder(32768);
                uint size = GetFinalPathNameByHandle(file, target, (uint)target.Capacity, 2);
                if (size == 0) throw new System.ComponentModel.Win32Exception();
                if (size >= target.Capacity) throw new System.IO.PathTooLongException();
                bool same = System.String.Equals(value.ToString(), target.ToString(), System.StringComparison.OrdinalIgnoreCase);
                Observe("DeviceImage match={0}", same);
                if (!same) throw new System.InvalidOperationException("Windows reported a different process image.");
                return true;
            }
        }

        // One instance per live desktop job. Only fully verified handles are
        // retained. Neither the numeric PID nor the parent alone is a receipt.
        public sealed class SessionImages : System.IDisposable
        {
            private sealed class Entry
            {
                internal Microsoft.Win32.SafeHandles.SafeWaitHandle Handle;
                internal long Created;
                internal int Parent, Session;
                internal string Path, Final, Revision;
                internal bool DirectImage;
            }
            private readonly System.Collections.Generic.Dictionary<int, Entry> entries =
                new System.Collections.Generic.Dictionary<int, Entry>();
            private readonly string owner;
            private readonly System.Func<Microsoft.Win32.SafeHandles.SafeWaitHandle, bool> member;
            private bool closed;

            // Both inventories and all children in this poll share one window.
            // This observer can consume time but cannot renew any evidence.
            private long exitRound, exitUntil;
            private System.Func<long> localLimit;
            private System.Func<bool> stopRequested;

            public void BeginExitObservation(long round, System.Func<long> limit, System.Func<bool> stop)
            {
                if (closed || round <= exitRound || limit == null) throw new System.InvalidOperationException();
                exitRound = round;
                exitUntil = 0;
                localLimit = limit;
                stopRequested = stop;
            }

            internal void ConfirmExit(Microsoft.Win32.SafeHandles.SafeWaitHandle h)
            {
                long start = System.Diagnostics.Stopwatch.GetTimestamp();
                long frequency = System.Diagnostics.Stopwatch.Frequency;
                string phase = "Initial";
                try
                {
                    bool signaled = !IsProcessRunning(h, 0);
                    if (!signaled)
                    {
                        phase = "Membership";
                        if (closed || localLimit == null || !member(h)) throw new System.InvalidOperationException();
                        if (exitUntil == 0) exitUntil = start + frequency * 5 / 2;
                    }
                    long due = exitUntil == 0 ? long.MaxValue : exitUntil;
                    for (;;)
                    {
                        phase = "Monitor";
                        if (closed || localLimit == null || (stopRequested != null && stopRequested()))
                            throw new System.OperationCanceledException();
                        due = System.Math.Min(due, localLimit());
                        long now = System.Diagnostics.Stopwatch.GetTimestamp();
                        phase = "Deadline";
                        if (now >= due) throw new System.TimeoutException();
                        if (signaled)
                        {
                            Observe("ImageExit signaled=True elapsedMs={0}", (now - start) * 1000 / frequency);
                            return;
                        }
                        long ms = System.Math.Min(100L, (due - now) * 1000 / frequency);
                        if (ms <= 0) throw new System.TimeoutException();
                        phase = "Wait";
                        signaled = !IsProcessRunning(h, (uint)ms);
                    }
                }
                catch (System.Exception error)
                {
                    Observe("ImageExit confirmed=False phase={0} error={1}", phase, error.GetType().Name);
                    throw new ExitNotConfirmed(error);
                }
            }

            internal SessionImages(string sid, System.Func<Microsoft.Win32.SafeHandles.SafeWaitHandle, bool> contains)
            {
                if (System.String.IsNullOrEmpty(sid) || contains == null) throw new System.ArgumentException();
                owner = sid;
                member = contains;
            }

            public void Dispose()
            {
                closed = true;
                localLimit = null;
                stopRequested = null;
                foreach (var item in entries.Values) item.Handle.Dispose();
                entries.Clear();
            }

            public void Reap()
            {
                var gone = new System.Collections.Generic.List<int>();
                foreach (var pair in entries)
                {
                    uint wait = WaitForSingleObject(pair.Value.Handle, 0);
                    if (wait == 0) gone.Add(pair.Key);
                    else if (wait != 258) throw new System.ComponentModel.Win32Exception();
                }
                foreach (int id in gone)
                {
                    entries[id].Handle.Dispose();
                    entries.Remove(id);
                }
            }

            // The root has already passed suspended launch, image verification
            // and job assignment. Its retained Process object is still open.
            public void BindRoot(int id, long created, int session, string path, string revision)
            {
                if (System.String.IsNullOrEmpty(revision)) return;
                try
                {
                    BindVerifiedRoot(id, created, session, path, revision);
                }
                catch (System.ComponentModel.Win32Exception error) { ObserveFailure("BindRoot", error); }
                catch (System.IO.IOException error) { ObserveFailure("BindRoot", error); }
                catch (System.UnauthorizedAccessException error) { ObserveFailure("BindRoot", error); }
            }

            private void BindVerifiedRoot(int id, long created, int session, string path, string revision)
            {
                using (var h = OpenMatchingProcess(id, created, QueryProcess | Synchronize))
                {
                    if (h == null || !IsProcessRunning(h, 0)) return;
                    if (ProcessCreation(h.DangerousGetHandle()) != created || !Current(h, id, session)) return;
                    Remember(h, id, 0, session, path, owner, revision, true);
                }
            }

            // A pin is optional after successful admission. Never mint one
            // from a later file revision or grant another process its trust.
            internal void Remember(Microsoft.Win32.SafeHandles.SafeWaitHandle h, int id, int parent, int session, string path, string sid, string revision, bool directImage)
            {
                if (closed || sid != owner || session <= 0 || System.String.IsNullOrEmpty(revision)) return;
                try { Pin(h, id, parent, session, path, revision, directImage); }
                catch (System.ComponentModel.Win32Exception error) { ObserveFailure("PinImage", error); }
                catch (System.IO.IOException error) { ObserveFailure("PinImage", error); }
                catch (System.UnauthorizedAccessException error) { ObserveFailure("PinImage", error); }
            }

            private void Pin(Microsoft.Win32.SafeHandles.SafeWaitHandle h, int id, int parent, int session, string path, string revision, bool directImage)
            {
                if (!member(h)) return;
                string final = FinalPath(path);
                if (FileRevision(path) != revision)
                    throw new System.InvalidOperationException("The signed image changed during process verification.");
                long birth = ProcessCreation(h.DangerousGetHandle());
                Microsoft.Win32.SafeHandles.SafeWaitHandle pin;
                var self = new System.IntPtr(-1);
                if (!DuplicateHandle(self, h, self, out pin, 0, false, 2))
                    throw new System.ComponentModel.Win32Exception();
                try
                {
                    Entry prior;
                    if (entries.TryGetValue(id, out prior))
                    {
                        if (IsProcessRunning(prior.Handle, 0) && !CompareObjectHandles(prior.Handle, h))
                            throw new System.InvalidOperationException("Process identity changed during verification.");
                        prior.Handle.Dispose();
                    }
                    entries[id] = new Entry { Handle=pin, Created=birth, Session=session, Parent=parent,
                        Path=path, Final=final, Revision=revision, DirectImage=directImage };
                    pin = null;
                    Observe("ImagePinned pid={0} parent={1} session={2} direct={3}", id, parent, session, directImage);
                }
                finally { if (pin != null) pin.Dispose(); }
            }

            private bool Current(Microsoft.Win32.SafeHandles.SafeWaitHandle h, int id, int session)
            {
                int actual, caller;
                if (closed || session <= 0 || !IsProcessRunning(h, 0) || !member(h)) return false;
                ObserveSession(id, out actual);
                ObserveSession(GetCurrentProcessId(), out caller);
                return actual == session && caller == session &&
                    ProcessOwner(h.DangerousGetHandle()) == owner && IsProcessRunning(h, 0);
            }

            private static bool SameImage(Entry stamp, string path)
            {
                return System.String.Equals(stamp.Path, path, System.StringComparison.OrdinalIgnoreCase) &&
                    System.String.Equals(stamp.Final, FinalPath(path), System.StringComparison.OrdinalIgnoreCase) &&
                    stamp.Revision == FileRevision(path);
            }

            internal string PreviouslyVerified(Microsoft.Win32.SafeHandles.SafeWaitHandle h, int id, int parent, int session, string[] programs)
            {
                Entry known;
                if (closed || programs == null || !entries.TryGetValue(id, out known) || known.Session != session ||
                    (known.Parent != 0 && parent != known.Parent) || !CompareObjectHandles(known.Handle, h) ||
                    known.Created != ProcessCreation(h.DangerousGetHandle())) return null;
                bool covered = false;
                foreach (string program in programs)
                    if (System.String.Equals(known.Path, program, System.StringComparison.OrdinalIgnoreCase)) { covered=true; break; }
                if (!covered || !Current(h,id,session) || !SameImage(known,known.Path)) return null;
                bool native = CheckDeviceImage(h, known.Path);
                if (!IsProcessRunning(h, 0) || !SameImage(known, known.Path)) return null;
                Observe("ImageEvidence pid={0} source=PinnedObject deviceVerified={1} job=True owner=True session=True revision=True", id, native);
                return known.Path;
            }

            // A new child needs its own OS image observation. The caller must
            // have the current Win32_Process path, a verified signature and a
            // live parent running the identical executable in the same job.
            internal bool SnapshotChild(Microsoft.Win32.SafeHandles.SafeWaitHandle h, int id, int parent, int session, string path, string sid, string revision, out bool native)
            {
                native = false;
                Entry reference;
                if (closed || sid != owner || id == parent || parent <= 0 ||
                    !entries.TryGetValue(parent, out reference) || reference.Session != session ||
                    !reference.DirectImage || reference.Revision != revision ||
                    reference.Created > ProcessCreation(h.DangerousGetHandle()) ||
                    !Current(reference.Handle, parent, session) || !Current(h, id, session) ||
                    !SameImage(reference, path)) return false;
                native = CheckDeviceImage(h, path);
                if (!IsProcessRunning(reference.Handle, 0) || !IsProcessRunning(h, 0) || !SameImage(reference, path)) return false;
                Observe("ImageEvidence pid={0} source=SignedChildSnapshot deviceVerified={1} job=True owner=True session=True revision=True", id, native);
                return true;
            }
        }

        public static SessionImages NewSessionImages(string owner, System.Func<Microsoft.Win32.SafeHandles.SafeWaitHandle, bool> member)
        {
            return new SessionImages(owner, member);
        }

        private static bool ReadPathWithExitEvidence(Microsoft.Win32.SafeHandles.SafeWaitHandle handle,
            SessionImages proof, out string path, out bool denied)
        {
            path = null;
            denied = false;
            if (handle == null || !IsProcessRunning(handle, 0)) return false;
            int first, second;
            path = ProcessPath(handle.DangerousGetHandle(), out first);
            if (System.String.IsNullOrEmpty(path))
            {
                if (!IsProcessRunning(handle, 100)) return false;
                path = ProcessPath(handle.DangerousGetHandle(), out second);
                if (System.String.IsNullOrEmpty(path))
                {
                    denied = first == 5 && second == 5;
                    if (ImageReadFailure(handle, first, second) && denied && proof != null)
                    {
                        // No path recovery from a cached image while exit is pending.
                        proof.ConfirmExit(handle);
                        return false;
                    }
                }
            }
            bool running = IsProcessRunning(handle, 0);
            Observe("ReadPathWithExitEvidence running={0} readable={1} denied={2}", running, !System.String.IsNullOrEmpty(path), denied);
            return running;
        }

        public static bool TryReadMatchingProcessPath(int id, long creation, out string path)
        {
            return TryReadMatchingProcessPath(id, creation, out path, 0, 0, null, null);
        }

        public static bool TryReadMatchingProcessPath(int id, long creation, out string path, int session,
            int parent, string[] programs, SessionImages proof)
        {
            using (var handle = OpenMatchingProcess(id, creation, QueryProcess | Synchronize))
            {
                bool denied;
                if (!ReadPathWithExitEvidence(handle, proof, out path, out denied)) return false;
                if (!denied || proof == null) return true;
                try
                {
                    path = proof.PreviouslyVerified(handle, id, parent, session, programs);
                    Observe("ImageRecovery pid={0} kind=Known proved={1}", id, !System.String.IsNullOrEmpty(path));
                    return IsProcessRunning(handle, 0);
                }
                catch (System.Exception failure)
                {
                    ObserveFailure("KnownImage", failure);
                    if (!IsProcessRunning(handle, 0)) return false;
                    throw;
                }
            }
        }

        private static string ObserveFinalPath(string path, string input)
        {
            Observe("FinalPath input={0}", input);
            string result = FinalPath(path);
            Observe("FinalPath input={0} present={1}", input, !System.String.IsNullOrEmpty(result));
            return result;
        }

        private static void ObserveSession(int pid, out int session)
        {
            Observe("ProcessIdToSessionId pid={0}", pid);
            if (!ProcessIdToSessionId(pid, out session))
            {
                var error = new System.ComponentModel.Win32Exception();
                NativeError("ProcessIdToSessionId returned=False", error.NativeErrorCode);
                throw error;
            }
            Observe("ProcessIdToSessionId returned=True session={0}", session);
        }

        public static Microsoft.Win32.SafeHandles.SafeWaitHandle OpenVerifiedSessionProcess(int id, long creation, int expectedSession,
            string expectedPath, string expectedOwner)
        {
            return OpenVerifiedSessionProcess(id, creation, expectedSession, expectedPath, expectedOwner, null, 0, false, null);
        }

        public static Microsoft.Win32.SafeHandles.SafeWaitHandle OpenVerifiedSessionProcess(int id, long creation, int expectedSession,
            string expectedPath, string expectedOwner, SessionImages proof, int parent, bool snapshotChild, string signedRevision)
        {
            // Pin the exact process from the snapshot during all checks. A recycled PID
            // or a signaled handle cannot establish a new member of the session.
            Observe("OpenVerifiedSessionProcess pid={0} created={1} expectedSession={2}", id, creation, expectedSession);
            using (var handle = OpenMatchingProcess(id, creation, QueryProcess | Synchronize))
            {
                try
                {
                    string path;
                    bool denied;
                    if (!ReadPathWithExitEvidence(handle, proof, out path, out denied))
                    {
                        Observe("OpenVerifiedSessionProcess pid={0} returned=null", id);
                        return null;
                    }
                    bool directImage = !denied;
                    if (denied && proof != null && snapshotChild)
                    {
                        bool confirmed = proof.SnapshotChild(handle, id, parent, expectedSession, expectedPath, expectedOwner, signedRevision, out directImage);
                        Observe("ImageRecovery pid={0} kind=Child proved={1}", id, confirmed);
                        if (confirmed) path = expectedPath;
                    }
                    bool different = System.String.IsNullOrEmpty(path) || System.String.IsNullOrEmpty(expectedPath) ||
                        !System.String.Equals(ObserveFinalPath(path, "observed"), ObserveFinalPath(expectedPath, "expected"),
                            System.StringComparison.OrdinalIgnoreCase);
                    Observe("FinalPath equal={0}", !different);
                    if (different)
                        throw new System.InvalidOperationException("Windows could not verify the image of the running Claude process.");
                    int session, callerSession;
                    ObserveSession(id, out session);
                    Observe("GetCurrentProcessId");
                    int caller = GetCurrentProcessId();
                    Observe("GetCurrentProcessId returned={0}", caller);
                    ObserveSession(caller, out callerSession);
                    bool wrongSession = session == 0 || session != expectedSession || session != callerSession;
                    Observe("SessionId observed={0} expected={1} caller={2} match={3}", session, expectedSession, callerSession, !wrongSession);
                    if (wrongSession)
                        throw new System.InvalidOperationException("Windows did not verify Claude in the current interactive session.");
                    Observe("ProcessOwner");
                    bool wrongOwner = ProcessOwner(handle.DangerousGetHandle()) != expectedOwner;
                    Observe("ProcessOwner equal={0}", !wrongOwner);
                    if (wrongOwner)
                        throw new System.InvalidOperationException("The running Claude process belongs to another Windows user.");
                    Observe("OpenMatchingProcess pid={0} created={1} access=0x{2:X8}", id, creation, QueryProcess | Terminate | Synchronize);
                    var stop = OpenMatchingProcess(id, creation);
                    try
                    {
                        if (stop == null && IsProcessRunning(handle, 0))
                            throw new System.InvalidOperationException("Windows could not open the verified Claude process for shutdown.");
                        if (stop == null || !IsProcessRunning(stop, 0))
                        {
                            Observe("OpenVerifiedSessionProcess pid={0} returned=null", id);
                            return null;
                        }
                        Observe("OpenVerifiedSessionProcess pid={0} returned=handle", id);
                        if (proof != null)
                        {
                            if (!CompareObjectHandles(handle, stop))
                                throw new System.InvalidOperationException("The stop handle belongs to a different process.");
                            proof.Remember(handle, id, parent, expectedSession, expectedPath, expectedOwner, signedRevision, directImage);
                        }
                        var verified = stop;
                        stop = null;
                        return verified;
                    }
                    finally { if (stop != null) stop.Dispose(); }
                }
                catch (ExitNotConfirmed) { throw; }
                catch (System.Exception failure)
                {
                    bool running = IsProcessRunning(handle, 0);
                    ObserveFailure("OpenVerifiedSessionProcess", failure);
                    if (!running)
                    {
                        Observe("OpenVerifiedSessionProcess pid={0} returned=null", id);
                        return null;
                    }
                    throw;
                }
            }
        }

        public static void StopProcess(Microsoft.Win32.SafeHandles.SafeWaitHandle handle)
        {
            const uint confirmationWaitMs = 2000;
            if (!IsProcessRunning(handle, 0)) return;
            if (!TerminateProcess(handle, 1))
            {
                int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                NativeError("TerminateProcess exitCode=1 returned=False", error);
                // Windows can deny termination during teardown. Wait on the same process object.
                if (IsProcessRunning(handle, error == 5 ? confirmationWaitMs : 0))
                    throw new System.ComponentModel.Win32Exception(error);
                return;
            }
            Observe("TerminateProcess exitCode=1 returned=True");
            if (IsProcessRunning(handle, confirmationWaitMs))
                throw new System.InvalidOperationException("Windows did not confirm that a guarded process stopped.");
        }
'@
        Add-Type -Namespace ClaudeGuardNative -Name ApplicationInterop -MemberDefinition $members -ErrorAction Stop
    }
    if ($script:GuardObserverConfigured) { return }
    try {
        if ('ClaudeGuardNative.GuardRunLog' -as [type]) {
            [ClaudeGuardNative.ApplicationInterop]::ObserveWith([ClaudeGuardNative.GuardRunLog]::ProcessObserver)
        }
        $script:GuardObserverConfigured = $true
    } catch {
        # Diagnostics are optional. All identity checks keep their original behavior.
    }
}

function Test-GuardPathWithin([string]$Path, [string]$Root) {
    $Path.StartsWith($Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Get-GuardSignaturePublisher($Signature) {
    $certificate = $Signature.SignerCertificate
    if ($Signature.Status -eq 'Valid' -and $certificate -and
        $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ceq 'Anthropic, PBC') {
        $certificate.Subject
    }
}

function Test-GuardAnthropicSignature([string]$Path, [string]$ExpectedPublisher) {
    $recordSignature = $null -ne ('ClaudeGuardNative.GuardRunLog' -as [type])
    if ($recordSignature) { [ClaudeGuardNative.GuardRunLog]::Write('Test-GuardAnthropicSignature', "requested=True publisherSpecified=$([bool]$ExpectedPublisher)") }
    if ($Path -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetExtension($Path) -ine '.exe') { return $false }
    Initialize-GuardApplicationInterop
    if (-not $script:GuardSignatureCache) { $script:GuardSignatureCache = @{} }
    try {
        $revision = [ClaudeGuardNative.ApplicationInterop]::FileRevision($Path)
        $cached = $script:GuardSignatureCache[$Path]
        if ($revision -and $cached -and $cached.Revision -ceq $revision) {
            if ($recordSignature) { [ClaudeGuardNative.GuardRunLog]::Write('SignatureCache', "hit=True valid=$([bool]$cached.Valid) publisherMatches=$(!$ExpectedPublisher -or $cached.Publisher -ceq $ExpectedPublisher)") }
            return $cached.Valid -and (!$ExpectedPublisher -or $cached.Publisher -ceq $ExpectedPublisher)
        }
        if ($recordSignature) { [ClaudeGuardNative.GuardRunLog]::Write('Get-AuthenticodeSignature', 'begin') }
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $publisher = Get-GuardSignaturePublisher $signature
        if ($recordSignature) { [ClaudeGuardNative.GuardRunLog]::Write('Get-AuthenticodeSignature', "status=$($signature.Status) knownPublisher=$([bool]$publisher) publisherMatches=$(!$ExpectedPublisher -or $publisher -ceq $ExpectedPublisher)") }
        if ($revision) {
            if ($revision -cne [ClaudeGuardNative.ApplicationInterop]::FileRevision($Path)) {
                if ($recordSignature) { [ClaudeGuardNative.GuardRunLog]::Write('FileRevision', 'unchanged=False') }
                return $false
            }
            $script:GuardSignatureCache[$Path] = @{ Revision = $revision; Valid = [bool]$publisher; Publisher = $publisher }
        }
        return $publisher -and (!$ExpectedPublisher -or $publisher -ceq $ExpectedPublisher)
    } catch {
        if ($recordSignature) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Test-GuardAnthropicSignature', $_) }
        return $false
    }
}

function Start-GuardSignatureCheck($Checks, [string]$Path) {
    if ($Checks.Unavailable -or $Checks.Pending.Count -ge 2 -or $Checks.Pending.ContainsKey($Path) -or
        $Path -notmatch '^[A-Za-z]:\\.*\.exe$') { return }
    $shell = $null
    try {
        $revision = [ClaudeGuardNative.ApplicationInterop]::FileRevision($Path)
        if (!$revision -or ($script:GuardSignatureCache -and $script:GuardSignatureCache[$Path].Revision -ceq $revision)) { return }
        if (!$Checks.Pool) {
            $state = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
            $state.Variables.Add([System.Management.Automation.Runspaces.SessionStateVariableEntry]::new('PSModuleAutoLoadingPreference', 'None', 'Load only the inbox signature module.'))
            $module = Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'
            $state.ImportPSModule([string[]]@($module))
            $Checks.Pool = [RunspaceFactory]::CreateRunspacePool(1, 2, $state, $Host)
            $Checks.Pool.Open()
        }
        $shell = [PowerShell]::Create()
        $shell.RunspacePool = $Checks.Pool
        $null = $shell.AddScript({
            param([string]$Path, [string]$Revision)
            if ([ClaudeGuardNative.ApplicationInterop]::FileRevision($Path) -cne $Revision) { return }
            $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            if ([ClaudeGuardNative.ApplicationInterop]::FileRevision($Path) -ceq $Revision) { $signature }
        }.ToString()).AddArgument($Path).AddArgument($revision)
        $Checks.Pending[$Path] = @{ Shell=$shell; Async=$shell.BeginInvoke(); Revision=$revision }
        $shell = $null
    } catch {
        if (!$Checks.Pool -or $Checks.Pool.RunspacePoolStateInfo.State -ne 'Opened') { $Checks.Unavailable = $true }
    } finally {
        if ($shell) { try { $shell.Dispose() } catch { } }
    }
}

function Receive-GuardSignatureCheck($Checks, [string]$Path) {
    $check = $Checks.Pending[$Path]
    if (!$check) { return }
    $Checks.Pending.Remove($Path)
    try {
        $result = @($check.Shell.EndInvoke($check.Async))
        if ($check.Shell.HadErrors -or $result.Count -ne 1 -or $result[0].Path -ine $Path) { return }
        $publisher = Get-GuardSignaturePublisher $result[0]
        if (!$publisher -or $check.Revision -cne [ClaudeGuardNative.ApplicationInterop]::FileRevision($Path)) { return }
        if (-not $script:GuardSignatureCache) { $script:GuardSignatureCache = @{} }
        $script:GuardSignatureCache[$Path] = @{ Revision=$check.Revision; Valid=$true; Publisher=$publisher }
    } catch {
        # Leave the existing synchronous check responsible for an unusable speculative result.
    } finally { try { $check.Shell.Dispose() } catch { } }
}

function Get-GuardInstallationExecutables([string]$Root) {
    $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
    $pending.Push([IO.DirectoryInfo]::new($Root))
    while ($pending.Count -gt 0) {
        # Include hidden and system entries. Skip reparse points before recursing.
        foreach ($item in $pending.Pop().EnumerateFileSystemInfos()) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($item -is [IO.DirectoryInfo]) {
                $pending.Push($item)
            } elseif ($item.Extension -ieq '.exe') {
                $item.FullName
            }
        }
    }
}

function Add-GuardInstallInventory([string]$Root, $Programs, $Roots) {
    $canonical = [ClaudeGuardNative.ApplicationInterop]::FinalPath($Root)
    $null = $Roots.Add($Root)
    $null = $Roots.Add($canonical)
    foreach ($path in Get-GuardInstallationExecutables $Root) {
        $resolved = [ClaudeGuardNative.ApplicationInterop]::FinalPath($path)
        if (-not (Test-GuardPathWithin $resolved $canonical)) {
            throw 'An executable resolved outside its Claude installation.'
        }
        $null = $Programs.Add($path)
        $null = $Programs.Add($resolved)
    }
}

function Get-GuardDesktopCodeJunctionTarget([string]$Path) {
    $target = [ClaudeGuardNative.ApplicationInterop]::JunctionTarget($Path)
    if ($target) { $target = $target.TrimEnd('\') }
    if ($target -notmatch '^[A-Za-z]:\\[^:/<>|?*"\x00-\x1f]+$' -or [IO.Path]::GetFullPath($target) -ine $target) {
        throw 'The Claude Desktop Code junction must point directly to a folder on a local fixed drive.'
    }
    $drive = [IO.Path]::GetPathRoot($target)
    if (-not [ClaudeGuardNative.ApplicationInterop]::IsDirectFixedDrive($drive)) {
        throw 'The Claude Desktop Code junction must point directly to a folder on a local fixed drive.'
    }

    # Inspect each component before following it. A local drive letter can still lead to another redirect.
    $directory = $drive
    foreach ($part in $target.Substring($drive.Length).Split('\')) {
        $directory = [IO.Path]::Combine($directory, $part)
        $attributes = [IO.File]::GetAttributes($directory)
        if (!($attributes -band [IO.FileAttributes]::Directory) -or ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The Claude Desktop Code junction target contains a redirected or invalid directory.'
        }
    }
    if ([ClaudeGuardNative.ApplicationInterop]::FinalPath($target) -ine $target) {
        throw 'The Claude Desktop Code junction target resolved outside its expected location.'
    }
    $target
}

function Get-GuardDesktopCodeRoot([string]$LocalAppData, [string]$PackageFamily) {
    # Each known component has a fixed meaning under the registered package's data layout.
    try { $null = Get-Item -LiteralPath $LocalAppData -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return }
    $alias = $LocalAppData
    $canonical = [ClaudeGuardNative.ApplicationInterop]::FinalPath($LocalAppData)
    $relocated = $false

    foreach ($part in @('Claude-Data', $PackageFamily, 'claude-code')) {
        $alias = Join-Path $alias $part
        $directory = Join-Path $canonical $part
        try { $attributes = [IO.File]::GetAttributes($directory) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return }
        if (!($attributes -band [IO.FileAttributes]::Directory)) { throw 'A Claude Desktop Code data path is not a directory.' }
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            if ($relocated) { throw 'The Claude Desktop Code data path contains more than one redirection.' }
            $canonical = Get-GuardDesktopCodeJunctionTarget $directory
            $relocated = $true
        } else {
            if ([ClaudeGuardNative.ApplicationInterop]::FinalPath($directory) -ine $directory) {
                throw 'The Claude Desktop Code directory resolved outside its expected location.'
            }
            $canonical = $directory
        }
    }
    [pscustomobject]@{ Alias = $alias; Canonical = $canonical }
}

function Get-GuardDesktopCodeExecutables([string]$LocalAppData, [string]$PackageFamily, $CodeRoots) {
    $root = Get-GuardDesktopCodeRoot $LocalAppData $PackageFamily
    if (!$root) { return }
    $programs = [Collections.Generic.List[string]]::new()
    foreach ($version in Get-ChildItem -LiteralPath $root.Canonical -Directory -Force -ErrorAction Stop) {
        if ($version.Name -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$') { continue }
        if ($version.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'A Claude Desktop Code version directory is a reparse point.'
        }
        foreach ($revision in Get-ChildItem -LiteralPath $version.FullName -Directory -Force -ErrorAction Stop) {
            if ($revision.Name -notmatch '^[0-9a-f]{12,64}$') { continue }
            if ($revision.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'A Claude Desktop Code revision directory is a reparse point.'
            }
            $path = Join-Path $revision.FullName 'claude.exe'
            try { $file = Get-Item -LiteralPath $path -Force -ErrorAction Stop }
            catch [System.Management.Automation.ItemNotFoundException] { continue }
            if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'The Claude Desktop Code executable path is not an ordinary file.'
            }
            $relative = Join-Path $version.Name (Join-Path $revision.Name 'claude.exe')
            $expected = Join-Path $root.Canonical $relative
            if ([ClaudeGuardNative.ApplicationInterop]::FinalPath($path) -ine $expected -or
                -not (Test-GuardAnthropicSignature $path) -or
                [ClaudeGuardNative.ApplicationInterop]::FinalPath($path) -ine $expected) {
                throw 'The Claude Desktop Code executable could not be verified at its expected path.'
            }
            $alias = Join-Path $root.Alias $relative
            $programs.Add($alias)
            if ($expected -ine $alias) { $programs.Add($expected) }
        }
    }
    $current = Get-GuardDesktopCodeRoot $LocalAppData $PackageFamily
    if (!$current -or $current.Canonical -ine $root.Canonical) {
        throw 'The Claude Desktop Code directory changed during verification.'
    }
    if ($null -ne $CodeRoots) {
        $null = $CodeRoots.Add($root.Alias)
        $null = $CodeRoots.Add($root.Canonical)
    }
    $programs
}

function Close-GuardInventoryRows($Rows) {
    foreach ($row in $Rows) {
        if ($row -is [Microsoft.Management.Infrastructure.CimInstance]) { ([IDisposable]$row).Dispose() }
    }
}

function Get-GuardRegisteredCoworkServices {
    $filter = "Name='CoworkVMServiceStore' OR Name='CoworkVMService'"
    $services = $null
    $kind = 'Management'
    $start = [Diagnostics.Stopwatch]::GetTimestamp()
    try {
        if ('ClaudeGuardNative.ServiceInventory' -as [type]) {
            try {
                $services = [ClaudeGuardNative.ServiceInventory]::Read()
                $kind = 'ServiceManager'
            } catch {
                # Failure is never evidence that a service is missing.
                $kind = 'ManagementFallback'
                if ($script:RecordGuardRun) {
                    [ClaudeGuardNative.GuardRunLog]::Write('Inventory.ServiceRetry', $_.Exception.GetBaseException().GetType().Name)
                }
            }
        }
        if ($kind -ne 'ServiceManager') {
            $null = Get-CimInstance Win32_Service -Filter $filter -ErrorAction Stop -OutVariable services
        }
        if ($script:RecordGuardRun) {
            $elapsed = [int](1000.0 * ([Diagnostics.Stopwatch]::GetTimestamp() - $start) / [Diagnostics.Stopwatch]::Frequency)
            [ClaudeGuardNative.GuardRunLog]::Write('Inventory.Services', "source=$kind ms=$elapsed rows=$(@($services).Count)")
        }
        foreach ($service in $services) {
            if ($service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')) { continue }
            if ($service.PathName -notmatch '^\s*(?:"([^"]+)"|(.+?\.exe))(?=\s|$)') { continue }
            $path = [Environment]::ExpandEnvironmentVariables($Matches[1] + $Matches[2])
            if ([IO.Path]::GetFileName($path) -ine 'cowork-svc.exe' -or -not (Test-GuardAnthropicSignature $path)) { continue }
            [pscustomobject]@{
                Name = [string]$service.Name
                Id = [int]$service.ProcessId
                Running = $service.State -eq 'Running'
                Path = $path
                ResolvedPath = [ClaudeGuardNative.ApplicationInterop]::FinalPath($path)
            }
        }
    } finally { Close-GuardInventoryRows $services }
}

function Get-GuardInventory {
    Initialize-GuardApplicationInterop
    $checks = @{ Pending=@{}; Pool=$null; Unavailable=$false }
    $clock = if (('ClaudeGuardNative.GuardRunLog' -as [type]) -and [ClaudeGuardNative.GuardRunLog]::Recording) { [Diagnostics.Stopwatch]::StartNew() }
    try { Get-GuardInventoryWithSignatures $checks }
    finally {
        foreach ($check in $checks.Pending.Values) { try { $check.Shell.Dispose() } catch { } }
        if ($checks.Pool) { try { $checks.Pool.Dispose() } catch { } }
        if ($clock) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.Full', "ms=$($clock.ElapsedMilliseconds)") }
    }
}

function Get-GuardInventoryWithSignatures($Checks) {
    $watch = if ($script:RecordGuardRun) { [Diagnostics.Stopwatch]::StartNew() }
    $earlyCli = Get-Command -Name 'claude.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($earlyCli) { Start-GuardSignatureCheck $Checks $earlyCli.Path }
    $programs = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $roots = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $desktopPaths = [Collections.Generic.List[string]]::new()
    $directDesktops = @{}
    $desktopProcessPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $desktopCodePaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $desktopCodeRoots = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $packages = [Collections.Generic.List[object]]::new()
    $local = [Environment]::GetFolderPath('LocalApplicationData')
    $directFamily = 'Claude_pzs8sxrjxfjjc'
    $directPublisher = 'C' + 'N="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US, SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US'
    $families = @('AnthropicPBC.Claude_fnn82j28hfe8t', $directFamily)
    if ($watch) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.PackageStart', "setupMs=$($watch.ElapsedMilliseconds)") }
    $registered = @(Get-AppxPackage -Name '*Claude*' -ErrorAction Stop | Where-Object PackageFamilyName -In $families)
    if ($watch) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.Packages', "elapsedMs=$($watch.ElapsedMilliseconds) rows=$($registered.Count)") }
    foreach ($package in $registered) {
        # Windows labels valid publisher-signed MSIX packages outside the Store as Developer.
        $direct = [string]$package.SignatureKind -eq 'Developer' -and $package.PackageFamilyName -ceq $directFamily -and
            $package.Publisher -ceq $directPublisher -and $package.IsDevelopmentMode -eq $false
        if (([string]$package.SignatureKind -ne 'Store' -and !$direct) -or
            $package.IsDevelopmentMode -or [string]$package.Status -ne 'Ok') {
            throw 'A known Claude package has no healthy, trusted Windows registration.'
        }
        $manifest = Get-AppxPackageManifest -Package $package.PackageFullName -ErrorAction Stop
        $entries = $manifest.Package.Applications.Application
        if ($direct) {
            if ($manifest.Package.Identity.Publisher -cne $directPublisher) {
                throw 'The registered Claude Desktop manifest publisher could not be verified.'
            }
            $entries = @($entries | Where-Object Id -CEQ 'Claude')
            if ($entries.Count -ne 1 -or $entries[0].EntryPoint -cne 'Windows.FullTrustApplication' -or
                !$entries[0].Executable -or [IO.Path]::IsPathRooted($entries[0].Executable) -or
                [IO.Path]::GetFileName($entries[0].Executable) -ine 'Claude.exe') {
                throw 'Windows did not expose a valid registered Claude Desktop launcher.'
            }
        }
        $root = [IO.Path]::GetFullPath($package.InstallLocation).TrimEnd('\')
        $resolvedRoot = [ClaudeGuardNative.ApplicationInterop]::FinalPath($root)
        Add-GuardInstallInventory $root $programs $roots
        if ($watch) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.PackageFiles', "elapsedMs=$($watch.ElapsedMilliseconds) items=$($programs.Count)") }
        $packages.Add([pscustomobject]@{
            Family = $package.PackageFamilyName
            Root = $root
            ResolvedRoot = $resolvedRoot
            Sid = [ClaudeGuardNative.ApplicationInterop]::PackageSid($package.PackageFamilyName)
        })
        foreach ($entry in $entries) {
            if (!$entry.Executable -or [IO.Path]::GetFileName($entry.Executable) -ine 'Claude.exe') { continue }
            $path = [IO.Path]::GetFullPath((Join-Path $root $entry.Executable))
            if (Test-GuardPathWithin $path $root) {
                if (-not $programs.Contains($path)) { throw 'Windows did not expose the registered Claude Desktop executable.' }
                $desktopPaths.Add($path)
                if ($direct) { $directDesktops[$path] = Join-Path $resolvedRoot $path.Substring($root.Length + 1) }
                try {
                    $resolved = [ClaudeGuardNative.ApplicationInterop]::FinalPath($path)
                    if ($programs.Contains($resolved) -and (!$direct -or $resolved -ieq $directDesktops[$path])) {
                        Start-GuardSignatureCheck $Checks $resolved
                    }
                } catch { # The later classification resolves and verifies this path independently.
                }
            } elseif ($direct) {
                throw 'The registered Claude Desktop launcher resolves outside its registered package.'
            }
        }
        foreach ($path in Get-GuardDesktopCodeExecutables $local $package.PackageFamilyName $desktopCodeRoots) {
            $null = $programs.Add($path)
            $null = $desktopCodePaths.Add($path)
        }
    }

    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $programFiles86 = [Environment]::GetFolderPath('ProgramFilesX86')
    $classicRoots = @(
        (Join-Path $local 'AnthropicClaude')
        (Join-Path $local 'Programs\Claude')
        (Join-Path $local 'Programs\Anthropic\Claude')
        (Join-Path $programFiles 'Claude')
        (Join-Path $programFiles86 'Claude')
    )
    foreach ($root in ($classicRoots | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root -PathType Container -ErrorAction Stop)) { continue }
        Add-GuardInstallInventory $root $programs $roots
        $versions = @(Get-ChildItem -LiteralPath $root -Directory -Filter 'app-*' -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending)
        foreach ($folder in (@($versions.FullName) + $root)) {
            if (!$folder) { continue }
            $path = Join-Path $folder 'Claude.exe'
            if ($programs.Contains($path)) { $desktopPaths.Add($path) }
        }
    }

    if ($watch) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.DesktopFiles', "elapsedMs=$($watch.ElapsedMilliseconds) items=$($programs.Count)") }
    foreach ($path in $desktopPaths) {
        $resolved = [ClaudeGuardNative.ApplicationInterop]::FinalPath($path)
        $registeredPath = $directDesktops[$path]
        if ($registeredPath -and $resolved -ine $registeredPath) {
            throw 'The registered Claude Desktop executable resolved outside its expected installed path.'
        }
        $publisher = if ($registeredPath) { $directPublisher }
        if ($programs.Contains($resolved)) { Receive-GuardSignatureCheck $Checks $resolved }
        if (!$programs.Contains($resolved) -or -not (Test-GuardAnthropicSignature $resolved $publisher)) {
            if ($publisher) { throw 'The registered Claude Desktop executable signature could not be verified.' }
            continue
        }
        if ([ClaudeGuardNative.ApplicationInterop]::FinalPath($path) -ine $resolved) {
            throw 'The Claude Desktop executable changed its path during verification.'
        }
        $null = $desktopProcessPaths.Add($path)
        $null = $desktopProcessPaths.Add($resolved)
    }

    $cliPath = $null
    $cliProcessPaths = @()
    $command = Get-Command -Name 'claude.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $cliDiscovery = if ($command) { 'Rejected' } else { 'Missing' }
    if ($command) { Receive-GuardSignatureCheck $Checks $command.Path }
    if ($command -and (Test-GuardAnthropicSignature $command.Path)) {
        $resolved = [ClaudeGuardNative.ApplicationInterop]::FinalPath($command.Path)
        if ($resolved -ieq $command.Path -or (Test-GuardAnthropicSignature $resolved)) {
            $cliPath = $resolved
            $cliDiscovery = 'Verified'
            $cliProcessPaths = @($command.Path, $cliPath | Sort-Object -Unique)
            $null = $programs.Add($command.Path)
            $null = $programs.Add($cliPath)
        }
    }
    if ($watch) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.PublisherChecks', "elapsedMs=$($watch.ElapsedMilliseconds) items=$($programs.Count)") }
    $services = @(Get-GuardRegisteredCoworkServices)
    foreach ($service in $services) {
        $null = $programs.Add($service.Path)
        $null = $programs.Add($service.ResolvedPath)
    }
    [pscustomobject]@{
        Programs = @($programs | Sort-Object)
        DesktopPaths = $desktopPaths.ToArray()
        DesktopProcessPaths = @($desktopProcessPaths | Sort-Object)
        DesktopCodePaths = @($desktopCodePaths | Sort-Object)
        DesktopCodeRoots = @($desktopCodeRoots | Sort-Object)
        CliPath = $cliPath
        CliDiscovery = $cliDiscovery
        CliProcessPaths = $cliProcessPaths
        Packages = $packages.ToArray()
        InstallationRoots = @($roots | Sort-Object)
        Services = $services
    }
}

function Get-GuardConcurrentInventory {
    $value = Get-GuardInventory
    $receipts = @{}
    foreach ($path in $value.Programs) {
        $identity = [ClaudeGuardNative.ApplicationInterop]::ReadInventoryIdentity($path)
        $resolved = $identity[0]
        $revision = $identity[1]
        $checked = $script:GuardSignatureCache[$path]
        if (!$revision -or !$resolved -or $value.Programs -inotcontains $resolved -or
            ($checked -and $checked.Valid -and $checked.Revision -cne $revision)) {
            if ($script:RecordGuardRun) {
                $kind = if ($path -in $value.DesktopProcessPaths) { 'Desktop' }
                    elseif ($path -in $value.DesktopCodePaths) { 'Worker' }
                    elseif ($path -in $value.CliProcessPaths) { 'Cli' } else { 'Other' }
                [ClaudeGuardNative.GuardRunLog]::Write('Inventory.Rejected', "kind=$kind revision=$([bool]$revision) resolved=$([bool]$resolved) covered=$($value.Programs -icontains $resolved) signed=$([bool]$checked.Valid) match=$($checked.Revision -ceq $revision)")
            }
            throw 'An installation identity changed during discovery.'
        }
        $receipts.Add($path, @($resolved, $revision))
    }
    [pscustomobject]@{ Inventory=$value; Files=$receipts }
}

function Assert-GuardInventoryReceipt($value) {
    if (!$value -or !$value.Inventory -or !$value.Files -or
        $value.Files.Count -ne @($value.Inventory.Programs).Count) {
        throw 'Missing file identities for the installation inventory.'
    }
    foreach ($path in $value.Inventory.Programs) {
        $pair = $value.Files[$path]
        $observed = [ClaudeGuardNative.ApplicationInterop]::ReadInventoryIdentity($path)
        if ($pair.Count -ne 2 -or !$pair[0] -or !$pair[1] -or
            $observed[0] -ine $pair[0] -or $observed[1] -cne $pair[1]) {
            throw 'An installed file changed before its inventory was accepted.'
        }
    }
}

function Get-GuardProcessTable {
    $rows = $null
    try { Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name,SessionId,CreationDate,ExecutablePath -ErrorAction Stop -OutVariable rows }
    catch { Close-GuardInventoryRows $rows; throw }
}

function Find-GuardStartingCoworkService([int]$ProcessId) {
    # App activation can expose the service process before SCM publishes its Running record.
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $services = @(Get-GuardRegisteredCoworkServices | Where-Object Id -EQ $ProcessId)
        if ($services.Count -gt 1) { return }
        if ($services.Count -eq 1 -and $services[0].Running) { return $services[0] }
        $remaining = 1500 - $clock.ElapsedMilliseconds
        if ($remaining -le 0) { return }
        Start-Sleep -Milliseconds ([Math]::Min(100, $remaining))
    } while ($clock.ElapsedMilliseconds -lt 1500)
}

function Get-GuardRunningProcesses($Inventory, [switch]$DetectNewWorkers, $SessionProof,
        $ProcessReader, [long]$ProcessRound, [switch]$ProcessRefresh, [switch]$ProcessStarted) {
    Initialize-GuardApplicationInterop
    if ($SessionProof) { $SessionProof.Reap() }
    $paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $Inventory.Programs) {
        $null = $paths.Add($path)
        $null = $names.Add([IO.Path]::GetFileName($path))
    }
    $installPrefixes = @(foreach ($root in $Inventory.InstallationRoots) { ([string]$root).TrimEnd('\') + '\' })
    $codePrefixes = @(if ($DetectNewWorkers) { foreach ($root in $Inventory.DesktopCodeRoots) { $root.TrimEnd('\') + '\' } })
    $clock = if (('ClaudeGuardNative.GuardRunLog' -as [type]) -and [ClaudeGuardNative.GuardRunLog]::Recording) { [Diagnostics.Stopwatch]::StartNew() }
    $processRows = @()
    $queryReturned = $false
    try {
        if ($ProcessReader) {
            if (!$Protection -or $ProcessRound -le 0) { throw 'A live process read requires an active poll.' }
            $Protection.EnsureHealthy()
            try {
                if (!$ProcessStarted) {
                    if ($ProcessReader.PSObject.Methods['BeginBefore'] -and $Protection.PSObject.Methods['CurrentLocalDeadline']) {
                        $ProcessReader.BeginBefore($ProcessRound, [bool]$ProcessRefresh, $Protection.CurrentLocalDeadline())
                    } else {
                        $ProcessReader.Begin($ProcessRound, [bool]$ProcessRefresh)
                    }
                }
                while (!$ProcessReader.WaitForSlice($ProcessRound)) {
                    $Protection.EnsureHealthy()
                    if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
                }
                $Protection.EnsureHealthy()
                if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
                $processRows = $ProcessReader.Receive($ProcessRound)
            } catch {
                # If the deadline crossed within the wait, report the owner's
                # controlling verdict before surfacing a provider exception.
                $Protection.EnsureHealthy()
                throw
            }
            if (!$processRows -or $processRows.Count -eq 0) { throw 'Empty live process table.' }
        } else {
            $processRows = @(Get-GuardProcessTable)
        }
        $queryReturned = $true
    } finally {
        if ($clock) {
            if ($queryReturned) {
                [ClaudeGuardNative.GuardRunLog]::Write('Inventory.ProcessQuery', "ms=$($clock.ElapsedMilliseconds) rows=$($processRows.Count) prestarted=$([bool]$ProcessStarted)")
            } else {
                [ClaudeGuardNative.GuardRunLog]::Write('Inventory.ProcessAborted', "round=$ProcessRound refresh=$([bool]$ProcessRefresh) ms=$($clock.ElapsedMilliseconds)")
            }
            $clock.Restart()
        }
    }
    try {
        foreach ($process in $processRows) {
            $path = [string]$process.ExecutablePath
            $fromTable = [bool]$path
            if (!$path -and $process.CreationDate -and $names.Contains($process.Name)) {
                $created = ([datetime]$process.CreationDate).ToFileTimeUtc()
                try {
                    if ($SessionProof -and $process.Name -ieq 'claude.exe') {
                        if (![ClaudeGuardNative.ApplicationInterop]::TryReadMatchingProcessPath(
                            [int]$process.ProcessId, $created, [ref]$path, [int]$process.SessionId,
                            [int]$process.ParentProcessId, [string[]]$Inventory.Programs, $SessionProof)) { continue }
                    } elseif (![ClaudeGuardNative.ApplicationInterop]::TryReadMatchingProcessPath([int]$process.ProcessId, $created, [ref]$path)) { continue }
                } catch [System.Management.Automation.MethodInvocationException] {
                    # A registered session-zero service may only be inspectable through its deployment record.
                    if ($process.Name -ieq 'claude.exe' -or
                        ($process.Name -ieq 'cowork-svc.exe' -and $process.SessionId -ne 0)) { throw }
                }
            }
            $knownService = $false
            if ($process.SessionId -eq 0 -and $process.Name -ieq 'cowork-svc.exe') {
                $registered = @($Inventory.Services | Where-Object { $_.Running -and $_.Id -eq $process.ProcessId })
                if (!$path -and !$registered.Count -and $names.Contains($process.Name)) {
                    $registered = @(Find-GuardStartingCoworkService ([int]$process.ProcessId))
                }
                if ($registered.Count -eq 1 -and (!$path -or $path -iin @($registered[0].Path,$registered[0].ResolvedPath))) {
                    $path = $registered[0].Path
                    $knownService = $true
                }
            }
            $protected = $knownService -or $paths.Contains($path)
            if ($path -and !$protected) {
                foreach ($prefix in $installPrefixes) {
                    if ($path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { $protected = $true; break }
                }
            }
            if ($path -and -not $protected -and $DetectNewWorkers -and $process.Name -ieq 'claude.exe') {
                foreach ($prefix in $codePrefixes) {
                    if ($path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and
                        $path.Substring($prefix.Length) -match '^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?\\[0-9a-f]{12,64}\\claude\.exe$') {
                        # A discovery hint triggers a fresh inventory and firewall check before the process can be trusted.
                        $protected = $true
                        break
                    }
                }
            }
            if (!$path -and $process.Name -iin @('claude.exe','cowork-svc.exe') -and $names.Contains($process.Name)) {
                throw 'Windows could not verify the path of a running Claude process.'
            }
            if ($protected) {
                [pscustomobject]@{
                    Id = [int]$process.ProcessId
                    ParentId = [int]$process.ParentProcessId
                    Created = if ($process.CreationDate) { ([datetime]$process.CreationDate).ToFileTimeUtc() } else { 0L }
                    ProcessName = [IO.Path]::GetFileNameWithoutExtension($process.Name)
                    SessionId = [int]$process.SessionId
                    Path = $path
                    FromProcessTable = $fromTable
                }
            }
        }
    } finally {
        Close-GuardInventoryRows $processRows
        if ($clock) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.ProcessMatch', "ms=$($clock.ElapsedMilliseconds)") }
    }
}

function Get-GuardStartedProcessIdentity([Diagnostics.Process]$Process, [string]$ExpectedPath) {
    Initialize-GuardApplicationInterop
    try {
        # Keeping this Process object alive also keeps its handle pinned until the session ends.
        $created = [ClaudeGuardNative.ApplicationInterop]::ProcessCreation($Process)
        $path = [ClaudeGuardNative.ApplicationInterop]::ProcessPath($Process)
    } catch {
        if ($Process.HasExited) { return $null }
        throw
    }
    if (!$path -and $Process.HasExited) { return $null }
    $actual = [ClaudeGuardNative.ApplicationInterop]::FinalPath($path)
    if (!$ExpectedPath -or $actual -ine [ClaudeGuardNative.ApplicationInterop]::FinalPath($ExpectedPath)) {
        throw 'Windows started a different application than the verified Claude executable.'
    }
    $session = [Diagnostics.Process]::GetCurrentProcess()
    try {
        if ($Process.SessionId -eq 0 -or $Process.SessionId -ne $session.SessionId) {
            throw 'Windows did not start Claude in the current interactive session.'
        }
        [pscustomobject]@{ Id = $Process.Id; SessionId = $Process.SessionId; Created = $created }
    } finally { $session.Dispose() }
}

function Stop-GuardRunningProcesses($Inventory, [Diagnostics.Process]$StartedProcess, $Identity,
        [Microsoft.Win32.SafeHandles.SafeWaitHandle]$VerifiedRoot) {
    if (!$Identity) {
        if ($StartedProcess.HasExited) { return }
        try { $startedPath = [ClaudeGuardNative.ApplicationInterop]::ProcessPath($StartedProcess) }
        catch {
            if ($StartedProcess.HasExited) { return }
            throw
        }
        if (!$startedPath -and $StartedProcess.HasExited) { return }
        if ($Inventory.Programs -inotcontains $startedPath -or -not (Test-GuardAnthropicSignature $startedPath)) {
            throw 'The guarded process identity is unavailable.'
        }
        $Identity = Get-GuardStartedProcessIdentity $StartedProcess $startedPath
        if (!$Identity) { return }
    }
    $verified = [Collections.Generic.Dictionary[int,long]]::new()
    $handles = [Collections.Generic.List[Microsoft.Win32.SafeHandles.SafeWaitHandle]]::new()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $root = $VerifiedRoot
        if (!$root) {
            $root = [ClaudeGuardNative.ApplicationInterop]::OpenMatchingProcess($Identity.Id, $Identity.Created)
            if (!$root) { return }
            $handles.Add($root)
        }
        # Keep the original process object alive while matching descendants by parent PID.
        $verified.Add($Identity.Id, $Identity.Created)
        [ClaudeGuardNative.ApplicationInterop]::StopProcess($root)
        do {
            $found = 0
            $processRows = @(Get-GuardProcessTable)
            try {
                $rows = $processRows | Where-Object {
                    $_.SessionId -eq $Identity.SessionId -and $_.CreationDate
                } | Sort-Object CreationDate
                foreach ($row in $rows) {
                    $id = [int]$row.ProcessId
                    $parent = [int]$row.ParentProcessId
                    $created = ([datetime]$row.CreationDate).ToFileTimeUtc()
                    if ($verified.ContainsKey($id) -or !$verified.ContainsKey($parent) -or $created + 9 -lt $verified[$parent]) { continue }
                    $handle = [ClaudeGuardNative.ApplicationInterop]::OpenMatchingProcess($id, $created)
                    if (!$handle) { continue }
                    $handles.Add($handle)
                    $verified.Add($id, $created)
                    [ClaudeGuardNative.ApplicationInterop]::StopProcess($handle)
                    $found++
                }
            } finally { Close-GuardInventoryRows $processRows }
            if ($found -eq 0) { return }
        } while ($watch.Elapsed.TotalSeconds -lt $script:GuardShutdownConfirmSeconds)
        throw 'Windows did not confirm that all guarded descendants stopped.'
    } finally {
        foreach ($handle in $handles) { $handle.Dispose() }
    }
}

function ConvertTo-GuardNativeArgument([string]$Argument) {
    if ($Argument.IndexOf([char]0) -ge 0) { throw 'A Windows command-line argument cannot contain a null character.' }
    $result = [Text.StringBuilder]::new()
    $null = $result.Append('"')
    $backslashes = 0
    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq '\') {
            $backslashes++
            continue
        }
        if ($character -eq '"') {
            $null = $result.Append([char]'\', 2 * $backslashes + 1)
        } elseif ($backslashes -gt 0) {
            $null = $result.Append([char]'\', $backslashes)
        }
        $null = $result.Append($character)
        $backslashes = 0
    }
    $null = $result.Append([char]'\', 2 * $backslashes)
    $null = $result.Append('"')
    $result.ToString()
}
