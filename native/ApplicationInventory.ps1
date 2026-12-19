function Initialize-GuardApplicationInterop {
    if ('ClaudeGuardNative.ApplicationInterop' -as [type]) { return }
    $members = @'
        private const uint QueryProcess = 0x1000;
        private const uint Terminate = 0x0001;
        private const uint Synchronize = 0x00100000;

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
            using (var handle = OpenPath(path))
            {
                var resolved = new System.Text.StringBuilder(32768);
                uint length = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
                if (length == 0) throw new System.ComponentModel.Win32Exception();
                if (length >= resolved.Capacity) throw new System.IO.PathTooLongException();
                string name = resolved.ToString();
                if (name.StartsWith(@"\\?\", System.StringComparison.Ordinal)) name = name.Substring(4);
                if (name.Length < 3 || !char.IsLetter(name[0]) || name[1] != ':' || name[2] != '\\')
                    throw new System.InvalidOperationException("The application path did not resolve to a local volume.");
                return name;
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

        public static string FileRevision(string path)
        {
            using (var handle = OpenPath(path))
            {
                FileIdentity id;
                FileTimes times;
                if (!GetFileInformationByHandle(handle, out id) ||
                    !GetFileInformationByHandleEx(handle, 0, out times, (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(FileTimes))))
                    return null;
                return string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0}:{1}:{2}:{3}:{4}:{5}:{6}:{7}",
                    id.VolumeSerial, id.IndexHigh, id.IndexLow, id.SizeHigh, id.SizeLow, times.CreationTime, times.WriteTime, times.ChangeTime);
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
            var path = new System.Text.StringBuilder(32768);
            int length = path.Capacity;
            return QueryFullProcessImageName(process, 0, path, ref length) ? path.ToString() : null;
        }

        public static string ProcessPath(System.Diagnostics.Process process)
        {
            return ProcessPath(process.Handle);
        }

        private static long ProcessCreation(System.IntPtr process)
        {
            long created, exited, kernel, user;
            if (!GetProcessTimes(process, out created, out exited, out kernel, out user))
                throw new System.ComponentModel.Win32Exception();
            return created;
        }

        public static long ProcessCreation(System.Diagnostics.Process process)
        {
            return ProcessCreation(process.Handle);
        }

        private static string ProcessOwner(System.IntPtr process)
        {
            System.IntPtr token;
            if (!OpenProcessToken(process, 0x0008, out token)) // TOKEN_QUERY
                throw new System.ComponentModel.Win32Exception();
            try
            {
                using (var identity = new System.Security.Principal.WindowsIdentity(token))
                    return identity.User.Value;
            }
            finally { CloseHandle(token); }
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
            var handle = OpenProcess(access, false, id);
            try
            {
                if (handle.IsInvalid)
                {
                    int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    if (error == 87 || error == 1168) return null; // The snapshot's process has gone.
                    throw new System.ComponentModel.Win32Exception(error);
                }
                // CIM rounds its creation timestamp to microseconds. Match it to the native time.
                if (System.Math.Abs(ProcessCreation(handle.DangerousGetHandle()) - creation) >= 10) return null;
                var matching = handle;
                handle = null;
                return matching;
            }
            finally { if (handle != null) handle.Dispose(); }
        }

        private static bool IsProcessRunning(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, uint timeout)
        {
            uint state = WaitForSingleObject(handle, timeout);
            if (state == 0) return false;
            if (state == 258) return true;
            throw new System.ComponentModel.Win32Exception();
        }

        public static bool IsMatchingProcessRunning(int id, long creation)
        {
            using (var handle = OpenMatchingProcess(id, creation, QueryProcess | Synchronize))
                return handle != null && IsProcessRunning(handle, 0);
        }

        // A process can tear down its image namespace before its wait handle signals.
        // Never turn a missing path into an admission. Give only this pinned identity
        // a bounded opportunity to complete; otherwise the caller still fails closed.
        private static bool ReadPathWithExitEvidence(Microsoft.Win32.SafeHandles.SafeWaitHandle handle,
            System.Func<System.IntPtr, string> readPath, out string path)
        {
            path = null;
            if (handle == null || !IsProcessRunning(handle, 0)) return false;
            path = readPath(handle.DangerousGetHandle());
            if (System.String.IsNullOrEmpty(path))
            {
                if (!IsProcessRunning(handle, 100)) return false;
                path = readPath(handle.DangerousGetHandle());
            }
            return IsProcessRunning(handle, 0);
        }

        public static bool TryReadMatchingProcessPath(int id, long creation, out string path)
        {
            using (var handle = OpenMatchingProcess(id, creation, QueryProcess | Synchronize))
                return ReadPathWithExitEvidence(handle, ProcessPath, out path);
        }

        public static Microsoft.Win32.SafeHandles.SafeWaitHandle OpenVerifiedSessionProcess(int id, long creation, int expectedSession,
            string expectedPath, string expectedOwner)
        {
            // Pin the exact process from the snapshot during all checks. A recycled PID
            // or a signaled handle cannot establish a new member of the session.
            using (var handle = OpenMatchingProcess(id, creation, QueryProcess | Synchronize))
            {
                try
                {
                    string path;
                    if (!ReadPathWithExitEvidence(handle, ProcessPath, out path)) return null;
                    if (System.String.IsNullOrEmpty(path) || System.String.IsNullOrEmpty(expectedPath) ||
                        !System.String.Equals(FinalPath(path), FinalPath(expectedPath), System.StringComparison.OrdinalIgnoreCase))
                        throw new System.InvalidOperationException("Windows could not verify the image of the running Claude process.");
                    int session, callerSession;
                    if (!ProcessIdToSessionId(id, out session) || !ProcessIdToSessionId(GetCurrentProcessId(), out callerSession))
                        throw new System.ComponentModel.Win32Exception();
                    if (session == 0 || session != expectedSession || session != callerSession)
                        throw new System.InvalidOperationException("Windows did not verify Claude in the current interactive session.");
                    if (ProcessOwner(handle.DangerousGetHandle()) != expectedOwner)
                        throw new System.InvalidOperationException("The running Claude process belongs to another Windows user.");
                    var stop = OpenMatchingProcess(id, creation);
                    try
                    {
                        if (stop == null && IsProcessRunning(handle, 0))
                            throw new System.InvalidOperationException("Windows could not open the verified Claude process for shutdown.");
                        if (stop == null || !IsProcessRunning(stop, 0)) return null;
                        var verified = stop;
                        stop = null;
                        return verified;
                    }
                    finally { if (stop != null) stop.Dispose(); }
                }
                catch
                {
                    if (!IsProcessRunning(handle, 0)) return null;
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
                // Windows can deny termination during teardown. Wait on the same process object.
                if (IsProcessRunning(handle, error == 5 ? confirmationWaitMs : 0))
                    throw new System.ComponentModel.Win32Exception(error);
                return;
            }
            if (IsProcessRunning(handle, confirmationWaitMs))
                throw new System.InvalidOperationException("Windows did not confirm that a guarded process stopped.");
        }
'@
    Add-Type -Namespace ClaudeGuardNative -Name ApplicationInterop -MemberDefinition $members -ErrorAction Stop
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
    if ($Path -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetExtension($Path) -ine '.exe') { return $false }
    Initialize-GuardApplicationInterop
    if (-not $script:GuardSignatureCache) { $script:GuardSignatureCache = @{} }
    try {
        $revision = [ClaudeGuardNative.ApplicationInterop]::FileRevision($Path)
        $cached = $script:GuardSignatureCache[$Path]
        if ($revision -and $cached -and $cached.Revision -ceq $revision) {
            return $cached.Valid -and (!$ExpectedPublisher -or $cached.Publisher -ceq $ExpectedPublisher)
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $publisher = Get-GuardSignaturePublisher $signature
        if ($revision) {
            if ($revision -cne [ClaudeGuardNative.ApplicationInterop]::FileRevision($Path)) { return $false }
            $script:GuardSignatureCache[$Path] = @{ Revision = $revision; Valid = [bool]$publisher; Publisher = $publisher }
        }
        return $publisher -and (!$ExpectedPublisher -or $publisher -ceq $ExpectedPublisher)
    } catch {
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
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        foreach ($item in (Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop)) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($item.PSIsContainer) {
                $pending.Push($item.FullName)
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

function Get-GuardRegisteredCoworkServices {
    $filter = "Name='CoworkVMServiceStore' OR Name='CoworkVMService'"
    foreach ($service in Get-CimInstance Win32_Service -Filter $filter -ErrorAction Stop) {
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
}

function Get-GuardInventory {
    Initialize-GuardApplicationInterop
    $checks = @{ Pending=@{}; Pool=$null; Unavailable=$false }
    try { Get-GuardInventoryWithSignatures $checks }
    finally {
        foreach ($check in $checks.Pending.Values) { try { $check.Shell.Dispose() } catch { } }
        if ($checks.Pool) { try { $checks.Pool.Dispose() } catch { } }
    }
}

function Get-GuardInventoryWithSignatures($Checks) {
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
    $directPublisher = 'CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US, SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US'
    $families = @('AnthropicPBC.Claude_fnn82j28hfe8t', $directFamily)
    foreach ($package in (Get-AppxPackage -ErrorAction Stop | Where-Object PackageFamilyName -In $families)) {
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

function Get-GuardProcessTable {
    Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name,SessionId,CreationDate,ExecutablePath -ErrorAction Stop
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

function Get-GuardRunningProcesses($Inventory, [switch]$DetectNewWorkers) {
    Initialize-GuardApplicationInterop
    $paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $Inventory.Programs) {
        $null = $paths.Add($path)
        $null = $names.Add([IO.Path]::GetFileName($path))
    }
    foreach ($process in Get-GuardProcessTable) {
        $path = [string]$process.ExecutablePath
        if (!$path -and $process.CreationDate -and $names.Contains($process.Name)) {
            $created = ([datetime]$process.CreationDate).ToFileTimeUtc()
            try {
                if (![ClaudeGuardNative.ApplicationInterop]::TryReadMatchingProcessPath([int]$process.ProcessId, $created, [ref]$path)) { continue }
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
            foreach ($root in $Inventory.InstallationRoots) {
                if (Test-GuardPathWithin $path $root) { $protected = $true; break }
            }
        }
        if ($path -and -not $protected -and $DetectNewWorkers -and $process.Name -ieq 'claude.exe') {
            foreach ($root in $Inventory.DesktopCodeRoots) {
                $prefix = $root.TrimEnd('\') + '\'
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
            }
        }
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
            $rows = Get-GuardProcessTable | Where-Object {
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
