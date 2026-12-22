#Requires -Version 5.1
param(
    [string]$FixtureParent = [IO.Path]::GetTempPath(),
    [string]$RelocationParent = $FixtureParent
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
. (Join-Path $PSScriptRoot 'FirewallPolicy.ps1')
Initialize-GuardApplicationInterop

$script:FixtureSignatures = @{}
$script:FixtureSignerSubjects = @{}
$script:FixtureAfterSignature = $null
function Test-GuardAnthropicSignature([string]$Path, [string]$ExpectedPublisher) {
    if (!$script:FixtureSignatures.ContainsKey($Path)) { throw "Unexpected signature fixture path: $Path" }
    if ($script:FixtureAfterSignature) { & $script:FixtureAfterSignature }
    $script:FixtureSignatures[$Path] -and (!$ExpectedPublisher -or $script:FixtureSignerSubjects[$Path] -ceq $ExpectedPublisher)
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

function Assert-InventoryRejection([scriptblock]$Action, [string]$ExpectedError, [string]$Message) {
    try { $null = & $Action } catch {
        if ($_.Exception.Message -notlike $ExpectedError) { throw }
        return
    }
    throw $Message
}

$tempRoot = (Resolve-Path -LiteralPath $FixtureParent -ErrorAction Stop).ProviderPath
$relocationRoot = (Resolve-Path -LiteralPath $RelocationParent -ErrorAction Stop).ProviderPath
$fixture = Join-Path $tempRoot ('guard-inventory-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
$relocation = Join-Path $relocationRoot ('guard-relocation-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
$junctions = [Collections.Generic.List[string]]::new()
function New-FixtureJunction([string]$Path, [string]$Target) {
    $null = New-Item -Path $Path -ItemType Junction -Value $Target -ErrorAction Stop
    $junctions.Add($Path)
}

function Remove-FixtureJunction([string]$Path) {
    if (!$junctions.Contains($Path)) { throw 'Refusing to delete an untracked fixture junction.' }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.FullName -ine $Path -or $item.LinkType -ne 'Junction') {
        throw 'Refusing to delete an unexpected fixture junction.'
    }
    [IO.Directory]::Delete($Path)
    $null = $junctions.Remove($Path)
}

function Remove-InventoryFixture([string]$Path, [string]$Parent) {
    if (![IO.Directory]::Exists($Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.FullName -ine $Path -or $item.Parent.FullName.TrimEnd('\') -ine $Parent.TrimEnd('\') -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing to clean up an unexpected inventory fixture path.'
    }
    [IO.Directory]::Delete($item.FullName, $true)
}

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
        $actualInstallRoot = Join-Path $fixture 'Store Storage'
        $desktop = Join-Path $installRoot 'app\Claude.exe'
        $actualDesktop = Join-Path $actualInstallRoot 'app\Claude.exe'
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($actualDesktop))
        [IO.File]::WriteAllText($actualDesktop, 'Synthetic Desktop executable.')
        $script:FixtureSignatures[$actualDesktop] = $true
        New-FixtureJunction $installRoot $actualInstallRoot

        $commandRoot = Join-Path $fixture 'Path Commands'
        $actualCommandRoot = Join-Path $fixture 'Command Storage'
        $cli = Join-Path $commandRoot 'claude.exe'
        $actualCli = Join-Path $actualCommandRoot 'claude.exe'
        $null = [IO.Directory]::CreateDirectory($actualCommandRoot)
        [IO.File]::WriteAllText($actualCli, 'Synthetic standalone CLI executable.')
        $script:FixtureSignatures[$cli] = $true
        $script:FixtureSignatures[$actualCli] = $true
        New-FixtureJunction $commandRoot $actualCommandRoot

        $registration = [pscustomobject]@{
            PackageFamilyName = $family; PackageFullName = 'Fixture'; SignatureKind = 'Store'
            IsDevelopmentMode = $false; Status = 'Ok'; InstallLocation = $installRoot; Publisher = ''
        }
        $identity = @{ Publisher = '' }
        $entry = @{ Id = 'Claude'; Executable = 'app\Claude.exe'; EntryPoint = 'Windows.FullTrustApplication' }
        function Get-AppxPackage {
            [CmdletBinding()]
            param()
            $registration
        }
        function Get-AppxPackageManifest {
            [CmdletBinding()]
            param([string]$Package)
            if ($Package -ne 'Fixture') { throw 'Unexpected package manifest query.' }
            @{ Package = @{ Identity = $identity; Applications = @{ Application = @($entry) } } }
        }
        function Get-GuardDesktopCodeExecutables([string]$LocalAppData, [string]$PackageFamily, $CodeRoots) {
            & $discoverWorkers $fixture $PackageFamily $CodeRoots
        }
        function Test-Path {
            [CmdletBinding()]
            param([string]$LiteralPath, [string]$PathType)
            $false
        }
        function Get-Command {
            [CmdletBinding()]
            param([string]$Name, [string]$CommandType)
            if ($Name -ne 'claude.exe' -or $CommandType -ne 'Application') { throw 'Unexpected command query.' }
            [pscustomobject]@{ Path = $cli }
        }
        function Get-GuardRegisteredCoworkServices {}

        $inventory = Get-GuardInventory
        Assert-InventoryCase (
            $inventory.Programs.Count -eq 7 -and $inventory.Programs -contains $desktop -and
            $inventory.Programs -contains $actualDesktop -and $inventory.Programs -contains $cli -and
            $inventory.Programs -contains $actualCli -and $inventory.DesktopPaths.Count -eq 1 -and
            $inventory.DesktopPaths[0] -eq $desktop -and $inventory.CliPath -eq $actualCli -and
            $inventory.InstallationRoots.Count -eq 2 -and $inventory.InstallationRoots -contains $installRoot -and
            $inventory.InstallationRoots -contains $actualInstallRoot
        ) 'Inventory did not record the installed Desktop and CLI paths without widening the installation roots.'
        Assert-InventoryCase (
            $inventory.DesktopProcessPaths.Count -eq 2 -and $inventory.DesktopProcessPaths -contains $desktop -and
            $inventory.DesktopProcessPaths -contains $actualDesktop -and $inventory.CliProcessPaths.Count -eq 2 -and
            $inventory.CliProcessPaths -contains $cli -and $inventory.CliProcessPaths -contains $actualCli
        ) 'The process identities omitted a verified Desktop or CLI alias or actual path.'
        Assert-InventoryCase ($inventory.DesktopCodeRoots.Count -eq 1 -and $inventory.DesktopCodeRoots[0] -eq $workerRoot) 'The worker root did not remain separate from installation roots.'
        Assert-InventoryCase ($inventory.DesktopCodePaths.Count -eq 3) 'The Store inventory did not identify all three workers.'
        foreach ($path in @($original, $current, $latest)) {
            Assert-InventoryCase ($inventory.DesktopCodePaths -contains $path -and $inventory.Programs -contains $path) 'A verified worker lacked an exact program target or process identity.'
        }

        $script:FixtureSignatures[$actualCli] = $false
        try {
            $unsignedAlias = Get-GuardInventory
            Assert-InventoryCase (
                !$unsignedAlias.CliPath -and !$unsignedAlias.CliProcessPaths.Count -and
                $unsignedAlias.Programs -notcontains $cli -and $unsignedAlias.Programs -notcontains $actualCli
            ) 'A PATH alias supplied a CLI whose actual path failed publisher verification.'
        } finally { $script:FixtureSignatures[$actualCli] = $true }

        $publisher = ([string][char]67 + 'N="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US, SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US')
        $registration.PackageFamilyName = 'Claude_pzs8sxrjxfjjc'
        $registration.SignatureKind = 'Developer'
        $registration.Publisher = $publisher
        $identity.Publisher = $publisher
        $script:FixtureSignerSubjects[$actualDesktop] = $publisher
        $directWorkerRoot = Join-Path (Join-Path $dataRoot $registration.PackageFamilyName) 'claude-code'
        $directWorker = New-FixtureWorker $directWorkerRoot '2.1.0' '0123456789ab' $true
        $direct = Get-GuardInventory
        Assert-InventoryCase (
            $direct.Packages.Count -eq 1 -and $direct.Packages[0].Family -ceq 'Claude_pzs8sxrjxfjjc' -and
            $direct.Packages[0].Root -ieq $installRoot -and $direct.Packages[0].ResolvedRoot -ieq $actualInstallRoot -and
            $direct.Packages[0].Sid -like 'S-1-15-2-*' -and $direct.DesktopPaths.Count -eq 1 -and
            $direct.DesktopPaths[0] -ieq $desktop -and $direct.DesktopProcessPaths.Count -eq 2 -and
            $direct.DesktopProcessPaths -contains $desktop -and $direct.DesktopProcessPaths -contains $actualDesktop -and
            $direct.Programs -contains $directWorker -and $direct.DesktopCodePaths.Count -eq 1 -and
            $direct.DesktopCodeRoots.Count -eq 1 -and $direct.DesktopCodeRoots[0] -ieq $directWorkerRoot
        ) 'Official signed MSIX inventory did not cover its registered launcher, resolved executable, package SID and worker.'

        foreach ($case in @(
            @{ Property = 'SignatureKind'; Value = 'None'; Reason = 'unsigned package' }
            @{ Property = 'SignatureKind'; Value = 'Enterprise'; Reason = 'different signing class' }
            @{ Property = 'IsDevelopmentMode'; Value = $true; Reason = 'loose registration' }
            @{ Property = 'Status'; Value = 'Tampered'; Reason = 'unhealthy registration' }
            @{ Property = 'Publisher'; Value = ([string][char]67 + 'N="Anthropic, PBC", C=US'); Reason = 'different publisher subject' }
            @{ Property = 'PackageFamilyName'; Value = $family; Reason = 'different direct package family' }
        )) {
            $property = $registration.PSObject.Properties[$case.Property]
            $previous = $property.Value
            $property.Value = $case.Value
            try { Assert-InventoryRejection { Get-GuardInventory } '*trusted Windows registration*' "Inventory accepted a $($case.Reason)." }
            finally { $property.Value = $previous }
        }

        $identity.Publisher = ([string][char]67 + 'N=Unrelated')
        try { Assert-InventoryRejection { Get-GuardInventory } '*manifest publisher*' 'Inventory accepted a different manifest publisher.' }
        finally { $identity.Publisher = $publisher }

        foreach ($case in @(
            @{ Property = 'Id'; Value = 'Different'; Error = '*registered Claude Desktop launcher*' }
            @{ Property = 'EntryPoint'; Value = 'Unrelated.Application'; Error = '*registered Claude Desktop launcher*' }
            @{ Property = 'Executable'; Value = '..\Command Storage\claude.exe'; Error = '*outside its registered package*' }
            @{ Property = 'Executable'; Value = 'app\Missing\Claude.exe'; Error = '*did not expose*' }
        )) {
            $previous = $entry[$case.Property]
            $entry[$case.Property] = $case.Value
            try { Assert-InventoryRejection { Get-GuardInventory } $case.Error "Inventory accepted invalid launcher field $($case.Property)." }
            finally { $entry[$case.Property] = $previous }
        }

        $script:FixtureSignatures[$actualDesktop] = $false
        try { Assert-InventoryRejection { Get-GuardInventory } '*registered Claude Desktop executable signature*' 'Inventory accepted an unsigned MSIX launcher.' }
        finally { $script:FixtureSignatures[$actualDesktop] = $true }
        $script:FixtureSignerSubjects[$actualDesktop] = ([string][char]67 + 'N="Anthropic, PBC", C=US')
        try { Assert-InventoryRejection { Get-GuardInventory } '*registered Claude Desktop executable signature*' 'Inventory accepted a valid executable signed under a different publisher subject.' }
        finally { $null = $script:FixtureSignerSubjects.Remove($actualDesktop) }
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
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } '*could not be verified at its expected path*' 'An unsigned worker did not fail inventory.'
    [IO.File]::Delete($unsigned)

    $versionJunction = Join-Path $workerRoot '9.0.0'
    New-FixtureJunction $versionJunction ([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($unrelated)))
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } '*version directory is a reparse point*' 'A redirected worker version was accepted.'
    Remove-FixtureJunction $versionJunction

    $revisionJunction = Join-Path ([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($current))) 'abcabcabcabc'
    New-FixtureJunction $revisionJunction ([IO.Path]::GetDirectoryName($unrelated))
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } '*revision directory is a reparse point*' 'A redirected worker revision was accepted.'
    Remove-FixtureJunction $revisionJunction

    $directRoot = Join-Path $fixture 'First Worker Storage'
    $relocatedRoot = Join-Path $relocation 'Different\Nested Worker Folder'
    [IO.Directory]::Move($workerRoot, $directRoot)
    foreach ($path in @($current, $latest, $updated)) {
        $script:FixtureSignatures[$directRoot + $path.Substring($workerRoot.Length)] = $true
    }
    $secondWorker = New-FixtureWorker $relocatedRoot '3.0.0' '123456789abc' $true
    $secondAlias = $workerRoot + $secondWorker.Substring($relocatedRoot.Length)
    New-FixtureJunction $workerRoot $directRoot
    $firstPrograms = @(Get-GuardDesktopCodeExecutables $fixture $family)
    Assert-InventoryCase ($firstPrograms.Count -eq 6) 'The junction did not yield exactly two paths for each worker.'
    foreach ($path in @($current, $latest, $updated)) {
        Assert-InventoryCase ($firstPrograms -ccontains $path -and $firstPrograms -ccontains ($directRoot + $path.Substring($workerRoot.Length))) 'A relocated worker lost either its junction or actual path.'
    }

    # Reject an inventory assembled while the worker root moves again, then discover the new targets.
    $script:FixtureAfterSignature = {
        $script:FixtureAfterSignature = $null
        Remove-FixtureJunction $workerRoot
        New-FixtureJunction $workerRoot $relocatedRoot
    }
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } '*changed during verification*' 'Inventory accepted a worker from a root that moved during verification.'
    $rootHints = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $secondPrograms = @(Get-GuardDesktopCodeExecutables $fixture $family $rootHints)
    Assert-InventoryCase (
        $secondPrograms.Count -eq 2 -and $secondPrograms -ccontains $secondAlias -and $secondPrograms -ccontains $secondWorker
    ) 'Inventory did not replace its targets after a second relocation.'
    Assert-InventoryCase (
        $rootHints.Count -eq 2 -and $rootHints.Contains($workerRoot) -and $rootHints.Contains($relocatedRoot)
    ) 'The relocated worker omitted its validated alias or actual root.'
    $relocatedRules = @(Get-GuardSpecifications @{ Programs = $secondPrograms; Packages = @() } $adapters)
    Assert-InventoryCase (
        $relocatedRules.Count -eq 6 -and @($relocatedRules | Where-Object Program -CEQ $secondAlias).Count -eq 3 -and
        @($relocatedRules | Where-Object Program -CEQ $secondWorker).Count -eq 3
    ) 'The relocated worker did not receive equal firewall coverage at both paths.'

    Remove-FixtureJunction $workerRoot
    $chain = Join-Path $fixture 'Indirect Worker Storage'
    New-FixtureJunction $chain $relocation
    New-FixtureJunction $workerRoot (Join-Path $chain 'Different\Nested Worker Folder')
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } '*target contains a redirected or invalid directory*' 'A junction whose target has a redirected parent was accepted.'
    Remove-FixtureJunction $workerRoot
    Remove-FixtureJunction $chain

    $familyRoot = Split-Path -Parent $workerRoot
    [IO.Directory]::Delete($familyRoot)
    $movedFamily = Join-Path $relocation 'Package Data'
    $familyWorker = New-FixtureWorker (Join-Path $movedFamily 'claude-code') '3.0.1' '987654321abc' $true
    $familyAlias = $familyRoot + $familyWorker.Substring($movedFamily.Length)
    New-FixtureJunction $familyRoot $movedFamily
    $familyPrograms = @(Get-GuardDesktopCodeExecutables $fixture $family)
    Assert-InventoryCase (
        $familyPrograms.Count -eq 2 -and $familyPrograms -ccontains $familyAlias -and $familyPrograms -ccontains $familyWorker
    ) 'Moving the registered package data omitted either the exact worker path or its original alias.'

    $movedData = Join-Path $relocation 'Desktop Data'
    $movedDataFamily = Join-Path $movedData $family
    $dataWorker = New-FixtureWorker (Join-Path $movedDataFamily 'claude-code') '3.0.2' 'defabcdefabc' $true
    $dataAlias = $dataRoot + $dataWorker.Substring($movedData.Length)
    $anotherFamily = New-FixtureWorker (Join-Path $movedData 'Unrelated.Desktop_fixture\claude-code') '3.0.2' 'dabcabcabcab' $true
    Remove-FixtureJunction $familyRoot
    [IO.Directory]::Move($dataRoot, (Join-Path $fixture 'Original Data'))
    New-FixtureJunction $dataRoot $movedData
    $dataPrograms = @(Get-GuardDesktopCodeExecutables $fixture $family)
    Assert-InventoryCase (
        $dataPrograms.Count -eq 2 -and $dataPrograms -ccontains $dataAlias -and
        $dataPrograms -ccontains $dataWorker -and $dataPrograms -cnotcontains $anotherFamily
    ) 'Moving all Desktop data lost an expected worker or added a worker from an unrelated package family.'

    # Changing a conversation directory has no bearing on worker discovery.
    $conversation = Join-Path $fixture 'New Conversation Location'
    $null = [IO.Directory]::CreateDirectory($conversation)
    Push-Location -LiteralPath $conversation
    try {
        $fromConversation = @(Get-GuardDesktopCodeExecutables $fixture $family)
        Assert-InventoryCase (
            $fromConversation.Count -eq 2 -and $fromConversation -ccontains $dataAlias -and $fromConversation -ccontains $dataWorker
        ) 'Changing the conversation directory changed the worker inventory.'
    } finally { Pop-Location }

    $movedDataWorkerRoot = Join-Path $movedDataFamily 'claude-code'
    [IO.Directory]::Move($movedDataWorkerRoot, (Join-Path $movedDataFamily 'Original Worker'))
    New-FixtureJunction $movedDataWorkerRoot $relocatedRoot
    Assert-InventoryRejection { Get-GuardDesktopCodeExecutables $fixture $family } '*more than one redirection*' 'A second junction within the registered data layout was accepted.'
} finally {
    for ($index = $junctions.Count - 1; $index -ge 0; $index--) { Remove-FixtureJunction $junctions[$index] }
    Remove-InventoryFixture $fixture $tempRoot
    Remove-InventoryFixture $relocation $relocationRoot
}

Write-Output 'Offline desktop code worker inventory and firewall rule scope checks passed.'
