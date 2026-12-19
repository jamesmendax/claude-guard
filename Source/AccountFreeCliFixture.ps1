function Start-GuardAccountFreeCli {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedOwnerSid
    )

    $account = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($account)
        if ($account.User.Value -cne $ExpectedOwnerSid -or
            $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Use the specified isolated Windows account without elevation.'
        }
    } finally {
        $account.Dispose()
    }

    $exe = [IO.Path]::GetFullPath($Path)
    if (-not (Test-GuardAnthropicSignature $exe)) {
        throw 'The CLI fixture must use an executable signed by Anthropic.'
    }
    $managedDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ClaudeCode'
    if ((Test-Path -LiteralPath (Join-Path $managedDir 'managed-settings.json')) -or
        (Test-Path -LiteralPath (Join-Path $managedDir 'managed-mcp.json')) -or
        (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\ClaudeCode') -or
        (Test-Path -LiteralPath 'HKCU:\SOFTWARE\Policies\ClaudeCode')) {
        throw 'Claude Code managed settings are present on the fixture account or machine.'
    }

    $tempParent = (Get-Item -LiteralPath ([IO.Path]::GetTempPath()) -ErrorAction Stop).FullName
    $root = Join-Path $tempParent ('ClaudeGuardMcpFixture-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $root -ErrorAction Stop
    $fixture = [pscustomobject]@{
        Process = $null
        Identity = $null
        ServerVersion = ''
        Protocol = ''
        TempParent = $tempParent
        Root = $root
    }
    $ready = $false
    try {
        $work = [IO.Directory]::CreateDirectory((Join-Path $root 'work')).FullName
        $profile = [IO.Directory]::CreateDirectory((Join-Path $root 'profile')).FullName
        $config = [IO.Directory]::CreateDirectory((Join-Path $root 'config')).FullName
        $local = [IO.Directory]::CreateDirectory((Join-Path $root 'local')).FullName
        $roaming = [IO.Directory]::CreateDirectory((Join-Path $root 'roaming')).FullName
        $temp = [IO.Directory]::CreateDirectory((Join-Path $root 'temp')).FullName
        [IO.File]::WriteAllText((Join-Path $config 'settings.json'), @'
{
    "disableAllHooks": true,
    "disableClaudeAiConnectors": true,
    "enabledPlugins": {},
    "permissions": { "deny": ["Bash", "PowerShell", "WebFetch", "WebSearch", "Agent"] }
}
'@)

        $start = [Diagnostics.ProcessStartInfo]::new($exe, 'mcp serve')
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.WorkingDirectory = $work
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $windowsDir = [Environment]::GetEnvironmentVariable('SystemRoot')
        $systemDir = [Environment]::SystemDirectory
        $start.EnvironmentVariables.Clear()
        $environment = @{
            SystemRoot = $windowsDir
            WINDIR = $windowsDir
            COMSPEC = Join-Path $systemDir 'cmd.exe'
            Path = $systemDir
            HOME = $profile
            USERPROFILE = $profile
            APPDATA = $roaming
            LOCALAPPDATA = $local
            CLAUDE_CONFIG_DIR = $config
            TEMP = $temp
            TMP = $temp
            TMPDIR = $temp
            CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
            DISABLE_AUTOUPDATER = '1'
            DISABLE_TELEMETRY = '1'
            DISABLE_ERROR_REPORTING = '1'
            CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS = '0'
        }
        foreach ($entry in $environment.GetEnumerator()) {
            $start.EnvironmentVariables[$entry.Key] = $entry.Value
        }

        # A UTF-8 BOM before the first JSON request prevents the CLI handshake.
        $utf8 = [Text.UTF8Encoding]::new($false)
        if ($start.PSObject.Properties['StandardInputEncoding']) {
            $start.StandardInputEncoding = $utf8
            $fixture.Process = [Diagnostics.Process]::Start($start)
        } else {
            # .NET Framework takes its redirected stdin encoding from Console.InputEncoding.
            $priorEncoding = [Console]::InputEncoding
            try {
                [Console]::InputEncoding = $utf8
                $fixture.Process = [Diagnostics.Process]::Start($start)
            } finally {
                [Console]::InputEncoding = $priorEncoding
            }
        }
        if (-not $fixture.Process) { throw 'Windows did not start the CLI fixture.' }
        $process = $fixture.Process
        $fixture.Identity = Get-GuardStartedProcessIdentity $process $exe
        if (-not $fixture.Identity -or [ClaudeGuardNative.ApplicationInterop]::ProcessOwner($process) -cne $ExpectedOwnerSid) {
            throw 'Could not verify the fixture process image, owner, creation time, and session.'
        }

        # Keep stderr drained without retaining its contents. Stdin remains open for the guard test.
        $null = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        try {
            $process.StandardInput.WriteLine('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"guard-shutdown-test","version":"1"}}}')
            $process.StandardInput.Flush()
            $hello = $process.StandardOutput.ReadLineAsync()
            if (-not $hello.Wait(12000) -or -not $hello.Result) { throw 'No response.' }
            $response = $hello.Result | ConvertFrom-Json -ErrorAction Stop
            if ($response.id -ne 1 -or $response.result.serverInfo.name -cne 'claude/tengu' -or
                $response.result.serverInfo.version -notmatch '^\d+\.\d+\.\d+(?:[-+.][a-zA-Z0-9.-]+)?$' -or
                $response.result.protocolVersion -notmatch '^\d{4}-\d{2}-\d{2}$') { throw 'Unexpected response.' }
            $process.StandardInput.WriteLine('{"jsonrpc":"2.0","method":"notifications/initialized"}')
            $process.StandardInput.Flush()
        } catch {
            throw 'The isolated Claude Code stdio handshake did not complete.'
        }
        if ($process.WaitForExit(300)) { throw 'The CLI fixture exited before it could be tested.' }
        $fixture.ServerVersion = $response.result.serverInfo.version
        $fixture.Protocol = $response.result.protocolVersion
        $ready = $true
        $fixture
    } finally {
        if (-not $ready) { Stop-GuardAccountFreeCli -Fixture $fixture }
    }
}

function Stop-GuardAccountFreeCli {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Fixture)

    $process = $Fixture.Process
    if ($process) {
        if (-not $process.HasExited) {
            try { $process.StandardInput.Close() } catch [IO.IOException] { }
            if (-not $process.WaitForExit(1500)) {
                # This is the Process object from Start, which retains the exact Windows handle.
                try { $process.Kill() } catch [InvalidOperationException] { if (-not $process.HasExited) { throw } }
                if (-not $process.WaitForExit(3000)) { throw 'Windows did not confirm the fixture exited.' }
            }
        }
        $process.Dispose()
        $Fixture.Process = $null
    }

    if (Test-Path -LiteralPath $Fixture.Root) {
        $directory = Get-Item -LiteralPath $Fixture.Root -Force -ErrorAction Stop
        if (-not $directory.PSIsContainer -or
            $directory.Parent.FullName.TrimEnd('\') -ine $Fixture.TempParent.TrimEnd('\') -or
            $directory.Name -notmatch '^ClaudeGuardMcpFixture-[0-9a-f]{32}$' -or
            ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The CLI fixture directory no longer matches its isolated temporary path.'
        }
        Remove-Item -LiteralPath $directory.FullName -Recurse -Force -ErrorAction Stop
    }
}
