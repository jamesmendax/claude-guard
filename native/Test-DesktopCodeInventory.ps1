#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
. (Join-Path $PSScriptRoot 'FirewallPolicy.ps1')

# Stub path resolution while exercising the real directory enumeration against fixture files.
if ('ClaudeGuardNative.ApplicationInterop' -as [type]) {
    throw 'Run the desktop code inventory fixture in a fresh PowerShell process.'
}
Add-Type -Namespace ClaudeGuardNative -Name ApplicationInterop -MemberDefinition @'
    public static string FixtureRoot;
    public static readonly System.Collections.Generic.Dictionary<string, string> ResolvedPaths =
        new System.Collections.Generic.Dictionary<string, string>(System.StringComparer.OrdinalIgnoreCase);
    public static readonly System.Collections.Generic.HashSet<string> CheckedPaths =
        new System.Collections.Generic.HashSet<string>(System.StringComparer.OrdinalIgnoreCase);

    public static string PackageSid(string family)
    {
        if (!string.Equals(family, "AnthropicPBC.Claude_fnn82j28hfe8t", System.StringComparison.OrdinalIgnoreCase))
            throw new System.InvalidOperationException("Unexpected inventory fixture package.");
        return "S-1-15-2-1-2-3-4-5-6-7";
    }

    public static string FinalPath(string path)
    {
        string fullPath = System.IO.Path.GetFullPath(path).TrimEnd('\\');
        if (!string.Equals(fullPath, FixtureRoot, System.StringComparison.OrdinalIgnoreCase) &&
            !fullPath.StartsWith(FixtureRoot + "\\", System.StringComparison.OrdinalIgnoreCase))
            throw new System.InvalidOperationException("Unexpected path outside the inventory fixture: " + path);
        CheckedPaths.Add(fullPath);
        string resolved;
        return ResolvedPaths.TryGetValue(fullPath, out resolved) ? resolved : fullPath;
    }
'@

$script:FixtureSignatures = @{}
function Test-GuardAnthropicSignature([string]$Path) {
    if (!$script:FixtureSignatures.ContainsKey($Path)) { throw "Unexpected signature fixture path: $Path" }
    $script:FixtureSignatures[$Path]
}

function New-FixtureWorker([string]$Root, [string]$Version, [string]$Revision, [bool]$Signed) {
    $directory = Join-Path (Join-Path $Root $Version) $Revision
    $null = [IO.Directory]::CreateDirectory($directory)
    $path = Join-Path $directory 'claude.exe'
    [IO.File]::WriteAllText($path, 'Synthetic file used to test inventory.')
    $script:FixtureSignatures[$path] = $Signed
    $path
}

function Assert-InventoryCase([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

function Assert-InventoryRejection([scriptblock]$Action, [string]$Message) {
    try { $null = & $Action } catch {
        if ($_.Exception.Message -notlike '*could not be verified at its expected path*') { throw }
        return
    }
    throw $Message
}

$tempRoot = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath()) -ErrorAction Stop).ProviderPath.TrimEnd('\')
$fixture = Join-Path $tempRoot ('desktop-code-inventory-' + [guid]::NewGuid().ToString('N'))
[ClaudeGuardNative.ApplicationInterop]::FixtureRoot = $fixture
$family = 'AnthropicPBC.Claude_fnn82j28hfe8t'
$dataRoot = Join-Path $fixture 'Claude-Data'
$workerRoot = Join-Path (Join-Path $dataRoot $family) 'claude-code'
$unrelatedRoot = Join-Path (Join-Path $dataRoot 'Unrelated.Desktop_fixture') 'claude-code'

try {
    $null = [IO.Directory]::CreateDirectory($fixture)
    Assert-InventoryCase (@(Get-GuardDesktopCodeExecutables $fixture $family).Count -eq 0) 'An absent worker tree produced a target.'
    $unrelated = New-FixtureWorker $unrelatedRoot '1.2.3' '0123456789ab' $true
    Assert-InventoryCase (@(Get-GuardDesktopCodeExecutables $fixture $family).Count -eq 0) 'A different package family supplied a worker.'

    $original = New-FixtureWorker $workerRoot '2.0.1' 'abcdef012345' $true
    $current = New-FixtureWorker $workerRoot '2.0.2' ('a' * 40) $true
    $latest = New-FixtureWorker $workerRoot '2.1.0' ('b' * 64) $true
    $programs = @(Get-GuardDesktopCodeExecutables $fixture $family)
    Assert-InventoryCase (
        $programs.Count -eq 3 -and $programs -ccontains $original -and $programs -ccontains $current -and
        $programs -ccontains $latest -and $programs -cnotcontains $unrelated
    ) 'Inventory did not return all and only the exact worker paths in the requested family.'
    foreach ($path in @($fixture, $workerRoot, $original, $current, $latest)) {
        Assert-InventoryCase ([ClaudeGuardNative.ApplicationInterop]::CheckedPaths.Contains($path)) "Inventory did not verify the canonical path of $path."
    }

    $adapters = @(
        @{ Name = 'Fixture Ethernet'; Status = 'Up'; Ipv4Present = $true }
        @{ Name = 'Fixture Wi-Fi'; Status = 'Disconnected'; Ipv4Present = $true }
        @{ Name = 'Fixture IPv6-only adapter'; Status = 'Up'; Ipv4Present = $false }
    )
    $specifications = @(Get-GuardSpecifications @{ Programs = $programs; Packages = @() } $adapters)
    Assert-InventoryCase ($specifications.Count -eq 9) 'The three workers did not each produce three rule scopes.'
    foreach ($path in $programs) {
        $scopes = @($specifications | Where-Object { $_.Program -ceq $path -and !$_.Package })
        Assert-InventoryCase ($scopes.Count -eq 3) "Expected three exact program rules for $path."
        Assert-InventoryCase (@($scopes | Where-Object { $_.Alias -ceq 'Fixture Ethernet' -and !$_.RemoteAddress -and $_.RequireEnforced }).Count -eq 1) 'An active non-VPN adapter lost its worker block.'
        Assert-InventoryCase (@($scopes | Where-Object { $_.Alias -ceq 'Fixture Wi-Fi' -and !$_.RemoteAddress -and !$_.RequireEnforced }).Count -eq 1) 'A disconnected non-VPN adapter lost its staged worker block.'
        Assert-InventoryCase (@($scopes | Where-Object { $_.Alias -ceq 'Any' -and $_.RemoteAddress -ceq $script:GuardIpv6RemoteRange -and $_.RequireEnforced }).Count -eq 1) 'The worker lost its exact program IPv6 block.'
    }

    & {
        $discoverWorkers = ${function:Get-GuardDesktopCodeExecutables}
        $installRoot = Join-Path $fixture 'Store'
        $desktop = Join-Path $installRoot 'app\Claude.exe'
        function Get-AppxPackage {
            [CmdletBinding()]
            param()
            [pscustomobject]@{ PackageFamilyName = $family; PackageFullName = 'Fixture'; SignatureKind = 'Store'
                IsDevelopmentMode = $false; Status = 'Ok'; InstallLocation = $installRoot }
        }
        function Get-AppxPackageManifest {
            [CmdletBinding()]
            param([string]$Package)
            if ($Package -ne 'Fixture') { throw 'Unexpected package manifest query.' }
            @{ Package = @{ Applications = @{ Application = @(@{ Executable = 'app\Claude.exe' }) } } }
        }
        function Add-GuardInstallInventory([string]$Root, $Programs, $Roots) {
            if ($Root -ine $installRoot) { throw 'Unexpected fixture installation root.' }
            $null = $Programs.Add($desktop)
            $null = $Roots.Add($Root)
        }
        function Get-GuardDesktopCodeExecutables([string]$LocalAppData, [string]$PackageFamily) {
            & $discoverWorkers $fixture $PackageFamily
        }
        function Test-Path {
            [CmdletBinding()]
            param([string]$LiteralPath, [string]$PathType)
            $false
        }
        function Get-Command {
            [CmdletBinding()]
            param([string]$Name, [string]$CommandType)
        }
        function Get-GuardRegisteredCoworkServices {}

        $inventory = Get-GuardInventory
        Assert-InventoryCase (
            $inventory.Programs.Count -eq 4 -and $inventory.Programs -contains $desktop -and
            $inventory.Programs -contains $original -and $inventory.Programs -contains $current -and
            $inventory.Programs -contains $latest -and $inventory.DesktopPaths.Count -eq 1 -and
            $inventory.DesktopPaths[0] -eq $desktop -and !$inventory.CliPath -and
            $inventory.InstallationRoots.Count -eq 1 -and $inventory.InstallationRoots[0] -eq $installRoot
        ) 'The Store inventory did not add the workers as exact program targets only.'
    }

    [IO.File]::Delete($original)
    $updated = New-FixtureWorker $workerRoot '2.1.1' '9876543210fe' $true
    $updatedPrograms = @(Get-GuardDesktopCodeExecutables $fixture $family)
    Assert-InventoryCase (
        $updatedPrograms.Count -eq 3 -and $updatedPrograms -ccontains $updated -and
        $updatedPrograms -ccontains $current -and $updatedPrograms -ccontains $latest -and
        $updatedPrograms -cnotcontains $original
    ) 'Inventory did not recognize the replacement version.'

    $unsigned = New-FixtureWorker $workerRoot '2.1.2' 'fedcba987654' $false
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } 'An unsigned worker did not fail inventory.'
    [IO.File]::Delete($unsigned)

    [ClaudeGuardNative.ApplicationInterop]::ResolvedPaths[$current] = $unrelated
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } 'A worker resolving outside its package directory did not fail inventory.'
    $null = [ClaudeGuardNative.ApplicationInterop]::ResolvedPaths.Remove($current)
} finally {
    if ([IO.Directory]::Exists($fixture)) {
        $cleanup = Get-Item -LiteralPath $fixture -Force -ErrorAction Stop
        if ($cleanup.FullName -ine $fixture -or $cleanup.Parent.FullName -ine $tempRoot -or
            ($cleanup.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Refusing to clean up an unexpected inventory fixture path.'
        }
        [IO.Directory]::Delete($cleanup.FullName, $true)
    }
}

Write-Output 'Offline desktop code worker inventory and firewall rule scope checks passed.'
