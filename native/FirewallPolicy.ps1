# Windows Firewall rules for the executable and package identities in a Claude inventory.

$script:GuardIpv6RemoteRange = '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'

function Get-GuardRules {
    param([ValidateSet('PersistentStore','ActiveStore')][string]$PolicyStore = 'PersistentStore')

    Get-NetFirewallRule -PolicyStore $PolicyStore -Name 'ClaudeGuardNative-Block-*' -ErrorAction Stop |
        Where-Object Name -CMatch '^ClaudeGuardNative-Block-[a-f0-9]{32}-[0-9]+$'
}

function Get-GuardSpecifications($Inventory, $Adapters) {
    $targets = [Collections.Generic.List[object]]::new()
    foreach ($path in @($Inventory.Programs | Sort-Object -Unique)) {
        if ($path -notmatch '^[a-z]:\\[^*?]+\.exe$') {
            throw 'The firewall inventory contains an invalid application path.'
        }
        $targets.Add([pscustomobject]@{ Program = $path; Package = $null })
    }
    foreach ($sid in @($Inventory.Packages | ForEach-Object Sid | Sort-Object -Unique)) {
        if ($sid -cnotmatch '^S-1-15-2(?:-[0-9]+){7}$') {
            throw 'The firewall inventory contains an invalid package identity.'
        }
        $targets.Add([pscustomobject]@{ Program = $null; Package = $sid })
    }
    foreach ($adapter in $Adapters) {
        if ($adapter.Ipv4Present -eq $false) { continue }
        $alias = [string]$adapter.Name
        if (!$alias -or $alias -ieq 'Any' -or $alias -match '[\x00-\x1f]') {
            throw 'A non-VPN network interface has no usable firewall alias.'
        }
        foreach ($target in $targets) {
            [pscustomobject]@{
                Alias = $alias
                Program = $target.Program
                Package = $target.Package
                RemoteAddress = $null
                RequireEnforced = $adapter.Status -ieq 'Up' -and $adapter.Ipv4Present -ne $false
            }
        }
    }
    foreach ($target in $targets) {
        [pscustomobject]@{
            Alias = 'Any'
            Program = $target.Program
            Package = $target.Package
            RemoteAddress = $script:GuardIpv6RemoteRange
            RequireEnforced = $true
        }
    }
}

function Assert-GuardProfiles {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    foreach ($name in ('Domain','Private','Public')) {
        $profile = @($profiles | Where-Object Name -EQ $name)
        if ($profile.Count -ne 1 -or [string]$profile[0].Enabled -ne 'True' -or
            [string]$profile[0].AllowLocalFirewallRules -notin ('True','NotConfigured') -or
            @($profile[0].DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' }).Count) {
            throw [IO.InvalidDataException]::new("Windows Firewall profile '$name' must be enabled and apply local rules on every interface.")
        }
    }
}

function Get-GuardFirewallFilters($Rules, [Func[bool]]$MonitorStopRequested, [switch]$Effective, [int]$Segment = 0) {
    $commands = @{
        Application = 'Get-NetFirewallApplicationFilter'
        Address = 'Get-NetFirewallAddressFilter'
        Interface = 'Get-NetFirewallInterfaceFilter'
        InterfaceType = 'Get-NetFirewallInterfaceTypeFilter'
        Port = 'Get-NetFirewallPortFilter'
        Security = 'Get-NetFirewallSecurityFilter'
        Service = 'Get-NetFirewallServiceFilter'
    }
    # Balance ordinary-user association cost: two individual queries per rule
    # in each group. Both readers must use exactly this partition.
    if ($Segment -eq 1) { foreach ($k in 'Interface','Address') { $commands.Remove($k) } }
    elseif ($Segment -eq 2) { foreach ($k in 'Application','Security','Service','Port','InterfaceType') { $commands.Remove($k) } }
    # Each active-store read is fresh. Batch the three filter classes Windows
    # exposes to an ordinary user, retaining the exact effective rule IDs only.
    # For unavailable providers keep the original per-rule association query.
    $allClasses = $false
    $bulk = $Effective -and $Rules.Count -ge 16 -and $Rules[0] -is [Microsoft.Management.Infrastructure.CimInstance] -and
        $Rules[0].CimClass.CimClassName -eq 'MSFT_NetFirewallRule'
    if ($Effective) {
        $wanted = [Collections.Generic.HashSet[string]]::new([string[]]$Rules.Name,[StringComparer]::OrdinalIgnoreCase)
        if ($wanted.Count -ne $Rules.Count) { throw [IO.InvalidDataException]::new('Unexpected duplicate firewall membership.') }
    }
    if ($bulk) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $allClasses = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } finally { $identity.Dispose() }
    }
    $filters = @{}
    $directTrace = $ExecutionContext.SessionState.PSVariable.GetValue('guardDirectTrace')
    $recordQueries = [bool]$ExecutionContext.SessionState.PSVariable.GetValue('RecordGuardRun')
    $receipt = [long]$ExecutionContext.SessionState.PSVariable.GetValue('guardDirectStarted',0L)
    # Stagger the four per-rule association streams. The first group does
    # its inexpensive bulk classes before competing for per-rule queries.
    $order = if ($Segment -eq 1) { 'Security','Service','Application','Port','InterfaceType' }
             elseif ($Segment -eq 2) { 'Interface','Address' }
             else { $commands.Keys }
    foreach ($type in $order) {
        if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
        if ($directTrace) { $directTrace.EnterFirewall('Direct' + $type) }
        $command = $commands[$type]
        $index = @{}
        $batch = $bulk -and ($allClasses -or $type -in 'Security','Application','Service')
        if ($recordQueries) {
            $queryStart = [Diagnostics.Stopwatch]::GetTimestamp()
            [ClaudeGuardNative.GuardRunLog]::Write('Filter.Start', "group=$Segment type=$type batch=$batch started=$queryStart")
        }
        if ($batch) {
            # Keep only selected rows in the result array. The provider returns
            # fresh objects for the entire store, including unrelated filters.
            try {
                $rows = @(& $command -PolicyStore ActiveStore -ErrorAction Stop | & {
                    process {
                        if ($wanted.Contains([string]$_.InstanceID)) { $_ }
                        elseif ($_ -is [Microsoft.Management.Infrastructure.CimInstance]) { $_.Dispose() }
                    }
                })
            } catch {
                $batch = $false
                if ($recordQueries) {
                    [ClaudeGuardNative.GuardRunLog]::Write('Filter.Fallback', "group=$Segment type=$type started=$queryStart hr=$($_.Exception.GetBaseException().HResult)")
                }
            }
        }
        if (!$batch) { $rows = @($Rules | & $command -ErrorAction Stop) }
        if ($recordQueries) {
            $queryEnd = [Diagnostics.Stopwatch]::GetTimestamp()
            [ClaudeGuardNative.GuardRunLog]::Write('Filter.End', "group=$Segment type=$type batch=$batch started=$queryStart ended=$queryEnd selected=$($rows.Count)")
        }
        foreach ($filter in $rows) {
            $id = [string]$filter.InstanceID
            if ($Effective -and (!$id -or !$wanted.Contains($id))) {
                throw [IO.InvalidDataException]::new('Unexpected effective firewall filter association.')
            }
            if (!$id) { continue }
            if ($Effective -and ($filter.IsNegated -or $index.ContainsKey($id))) {
                throw [IO.InvalidDataException]::new('Negated or duplicate effective firewall filter association.')
            }
            # Repair selection still evaluates each candidate independently.
            $index[$id] = if (!$index.ContainsKey($id) -and !$filter.IsNegated) { $filter }
        }
        if ($Effective -and $index.Count -ne $wanted.Count) {
            throw [IO.InvalidDataException]::new('Missing effective firewall filter association.')
        }
        $filters[$type] = $index
        if ($Effective -and $Segment -and $directTrace -and $receipt -gt 0) {
            # The class has exactly one non-negated association for each
            # expected rule. Only the later full stage can renew a proof.
            $directTrace.FirewallClassRead($Segment,$receipt)
        }
    }
    if ($directTrace) { $directTrace.EnterFirewall('DirectValidate') }
    if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
    $filters
}

function Get-GuardActiveRuleQuery([string[]]$Query, [switch]$AllowMissing) {
    if (!$AllowMissing) {
        Get-NetFirewallRule -PolicyStore ActiveStore -Name $Query -ErrorAction Stop
        return
    }

    # A deleted recorded name is recoverable. Provider failures are not.
    $queryErrors = @()
    $results = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $Query -ErrorAction SilentlyContinue -ErrorVariable queryErrors)
    foreach ($queryError in $queryErrors) {
        if ($queryError.FullyQualifiedErrorId -ne 'CmdletizationQuery_NotFound_InstanceID,Get-NetFirewallRule') {
            throw $queryError
        }
    }
    $results
}

function Get-GuardRecordedActiveRules([string[]]$Names, [Func[bool]]$MonitorStopRequested, [switch]$AllowMissing) {
    if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
    if (!$Names.Count) { return }
    $wanted = [Collections.Generic.HashSet[string]]::new($Names, [StringComparer]::OrdinalIgnoreCase)
    if ($wanted.Count -ne $Names.Count) {
        throw [IO.InvalidDataException]::new('Unexpected duplicate recorded firewall membership.')
    }
    $generations = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $Names) {
        if ($name -cnotmatch '^(ClaudeGuardNative-Block-[a-f0-9]{32})-[0-9]+$') {
            # Retain exact lookups when the recorded membership includes legacy names.
            $generations.Clear()
            break
        }
        $null = $generations.Add($Matches[1] + '-*')
    }
    if ($generations.Count -and ($AllowMissing -or $generations.Count -lt $Names.Count)) {
        # One query for one generation or for the Guard namespace. Wildcard
        # matches outside the exact recorded membership supply no evidence.
        $pattern = if ($generations.Count -gt 1) { 'ClaudeGuardNative-Block-*' } else { [string[]]$generations }
        $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $selected = [Collections.Generic.List[object]]::new()
        foreach ($rule in @(Get-GuardActiveRuleQuery $pattern -AllowMissing)) {
            $identity = [string]$rule.Name
            if (!$wanted.Contains($identity)) {
                if ($rule -is [Microsoft.Management.Infrastructure.CimInstance]) { $rule.Dispose() }
                continue
            }
            if (!$found.Add($identity)) {
                throw [IO.InvalidDataException]::new('Windows returned an ambiguous effective firewall rule.')
            }
            $selected.Add($rule)
        }
        if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
        if ($AllowMissing -or $selected.Count -eq $Names.Count) { return $selected }
    }

    # Read the complete requested membership again after an incomplete strict
    # wildcard read. Keep every provider query within its exact-name quota.
    $selected = [Collections.Generic.List[object]]::new()
    $batchSize = 16
    for ($offset = 0; $offset -lt $Names.Count; $offset += $batchSize) {
        if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
        $last = [Math]::Min($offset + $batchSize, $Names.Count) - 1
        [string[]]$batch = $Names[$offset..$last]
        $remaining = [Collections.Generic.HashSet[string]]::new($batch, [StringComparer]::OrdinalIgnoreCase)
        foreach ($rule in @(Get-GuardActiveRuleQuery $batch -AllowMissing:$AllowMissing)) {
            if (!$remaining.Remove([string]$rule.Name)) {
                throw [IO.InvalidDataException]::new('Windows returned an unexpected or ambiguous effective firewall rule.')
            }
            $selected.Add($rule)
        }
        if (!$AllowMissing -and $remaining.Count) {
            throw [IO.InvalidDataException]::new('Windows is missing a recorded firewall rule.')
        }
    }
    if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
    $selected
}

function Get-GuardFirewallKey([string]$Alias, [string]$Program, [string]$Package, [string]$RemoteAddress) {
    $separator = [string][char]31
    $Alias, $Program, $Package, $RemoteAddress -join $separator
}

function Get-GuardFirewallRequirements($Specifications) {
    $required = @{}
    foreach ($spec in $Specifications) {
        $remote = if ($spec.RemoteAddress) { [string]$spec.RemoteAddress } else { 'Any' }
        $key = Get-GuardFirewallKey $spec.Alias $spec.Program $spec.Package $remote
        if ($required.ContainsKey($key)) {
            throw 'The application inventory produced duplicate firewall scopes.'
        }
        $required[$key] = $spec.RequireEnforced -ne $false
    }
    $required
}

function Test-GuardRecordedProgramExists([string]$Program) {
    try {
        return -not ([IO.File]::GetAttributes($Program) -band [IO.FileAttributes]::Directory)
    } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
        return $false
    }
}

function Add-GuardRecordedProgramRequirements($Required, $Specifications, $Rules, $Filters) {
    # A deleted Desktop Code worker still belongs to a known tree during replacement.
    $workerPath = '\A(?<root>[a-z]:\\(?:[^\\/:*?"<>|\x00-\x1f]+\\)*claude-code)\\[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9a-z.-]+)?\\[0-9a-f]{12,64}\\claude\.exe\z'
    $workerRoots = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $known = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($spec in $Specifications) {
        $program = [string]$spec.Program
        $null = $known.Add($program)
        if ($program -match $workerPath) { $null = $workerRoots.Add($Matches.root) }
    }
    # Get-GuardSpecifications supplies the same interface and IPv6 scopes for each target.
    $first = @($Specifications)[0]
    $template = @($Specifications | Where-Object { $_.Program -ieq $first.Program -and $_.Package -ieq $first.Package })
    foreach ($rule in $Rules) {
        $program = [string]$Filters.Application[[string]$rule.Name].Program
        if ($program -notmatch '^[a-z]:\\[^*?]+\.exe$' -or !$known.Add($program)) { continue }
        $retiredWorker = $program -match $workerPath -and $workerRoots.Contains($Matches.root)
        # A separate process may have a different PATH. Still require all blocks for an
        # existing recorded program. This adds verification scopes, not launch candidates.
        if (!$retiredWorker -and !(Test-GuardRecordedProgramExists $program)) { continue }
        foreach ($spec in $template) {
            $remote = if ($spec.RemoteAddress) { [string]$spec.RemoteAddress } else { 'Any' }
            $key = Get-GuardFirewallKey $spec.Alias $program '' $remote
            $Required[$key] = $spec.RequireEnforced -ne $false
        }
    }
}

function Get-GuardEffectiveRuleKey($Rule, $Filters, $Required, [ref]$Enforced) {
    $name = [string]$Rule.Name
    $changed = ([string]$Rule.Enabled -ne 'True' -or [string]$Rule.Action -ne 'Block' -or
        [string]$Rule.Direction -ne 'Outbound' -or [string]$Rule.Profile -ne 'Any' -or
        [string]$Rule.PolicyStoreSourceType -ne 'Local' -or
        [string]$Rule.PolicyStoreSource -ne 'PersistentStore' -or
        [string]$Rule.EdgeTraversalPolicy -ne 'Block' -or
        $Rule.LooseSourceMapping -or $Rule.LocalOnlyMapping -or $Rule.Owner -or
        $Rule.PolicyAppId -or $Rule.PackageFamilyName)
    if (!$changed) {
        foreach ($platform in $Rule.Platforms) { if ($platform) { $changed = $true; break } }
    }
    if (!$changed) {
        foreach ($keyword in $Rule.RemoteDynamicKeywordAddresses) { if ($keyword) { $changed = $true; break } }
    }
    if ($changed) {
        throw [IO.InvalidDataException]::new("A recorded firewall rule has been changed: $name")
    }
    foreach ($type in $Filters.Keys) {
        if (!$Filters[$type][$name]) {
            throw [IO.InvalidDataException]::new("Windows is missing an unambiguous associated filter for rule $name.")
        }
    }
    $application = $Filters.Application[$name]
    $address = $Filters.Address[$name]
    $port = $Filters.Port[$name]
    $security = $Filters.Security[$name]
    # Check exactly one value per field without a PowerShell function call for each match.
    if (($one = @($address.LocalAddress)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($Filters.InterfaceType[$name].InterfaceType)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($Filters.Service[$name].Service)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($port.Protocol)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($port.LocalPort)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($port.RemotePort)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($port.IcmpType)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($port.DynamicTarget)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        [string]$security.Authentication -ne 'NotRequired' -or
        [string]$security.Encryption -ne 'NotRequired' -or
        [string]$security.OverrideBlockRules -ne 'False' -or
        ($one = @($security.LocalUser)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($security.RemoteUser)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
        ($one = @($security.RemoteMachine)).Count -ne 1 -or [string]$one[0] -ine 'Any') {
        throw [IO.InvalidDataException]::new("A recorded firewall rule now has a narrower match: $name")
    }

    $aliases = @($Filters.Interface[$name].InterfaceAlias)
    $addresses = @($address.RemoteAddress)
    if ($aliases.Count -ne 1 -or !$aliases[0] -or $addresses.Count -ne 1) {
        throw [IO.InvalidDataException]::new("A recorded firewall rule has an unexpected interface or address scope: $name")
    }
    $remote = [string]$addresses[0]
    if ($remote -eq '::/0') { $remote = $script:GuardIpv6RemoteRange }
    if ($remote -notin ('Any',$script:GuardIpv6RemoteRange)) {
        throw [IO.InvalidDataException]::new("A recorded firewall rule has an unexpected remote address scope: $name")
    }
    $program = [string]$application.Program
    if ($program -ieq 'Any') { $program = '' }
    $package = [string]$application.Package
    if ($package -ieq 'Any') { $package = '' }
    if ((!$program -and !$package) -or ($program -and $package)) {
        throw [IO.InvalidDataException]::new("A recorded firewall rule no longer identifies one application: $name")
    }
    $key = Get-GuardFirewallKey $aliases[0] $program $package $remote

    $enforcement = @($Rule.EnforcementStatus)
    $isEnforced = [string]$Rule.PrimaryStatus -eq 'OK' -and $enforcement -contains 'Enforced'
    $isDisconnected = [string]$Rule.PrimaryStatus -eq 'Inactive' -and $enforcement -contains 'NoInterface'
    $invalidStatus = $false
    foreach ($status in $enforcement) {
        if ($status -notin ('Enforced','ProfileInactive','NoInterface')) { $invalidStatus = $true; break }
    }
    if ($invalidStatus -or
        (!$isEnforced -and (!$isDisconnected -or $Required[$key] -ne $false))) {
        throw [IO.InvalidDataException]::new("Windows is not enforcing a recorded firewall rule: $name")
    }
    if ($null -ne $Enforced) { $Enforced.Value = [bool]$isEnforced }
    $key
}

function Get-GuardReusableRules($Specifications, [string[]]$CandidateNames) {
    $names = @($CandidateNames | Where-Object { $_ -cmatch '^[A-Za-z0-9-]{1,128}$' } | Sort-Object -Unique)
    if (!$names.Count) { return }
    $required = Get-GuardFirewallRequirements $Specifications
    if (!$required.Count) { return }

    $candidates = @(Get-GuardRecordedActiveRules $names -AllowMissing)
    if (!$candidates.Count) { return }
    $filters = Get-GuardFirewallFilters $candidates -Effective
    foreach ($rule in $candidates) {
        try {
            $key = Get-GuardEffectiveRuleKey $rule $filters $required
        } catch [IO.InvalidDataException] {
            continue
        }
        if ($required.ContainsKey($key)) {
            [pscustomobject]@{ Name = [string]$rule.Name; Key = $key }
            $required.Remove($key)
        }
    }
}

# A full proof records the exact expected rule-to-scope mapping. The first
# stage rechecks every effective rule plus application, port, security and
# service. The second requests the live interface and address associations.
# Its input identities are never used as a replacement for a filter read.
function Assert-GuardFilterStage($Rules, $Filters, $Map, [int]$Segment) {
    # The class reader already requires exactly one non-negated row for each
    # requested ID. Check the live identities against the bound map in this pass.
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $keys = $Map.KeysById
    $required = $Map.Required
    if ($Segment -eq 1) {
        if ($Filters.Count -ne 5) { throw 'Missing primary filter class.' }
        $interfaceTypes = $Filters.InterfaceType
        $applications = $Filters.Application
        $ports = $Filters.Port
        $securityFilters = $Filters.Security
        $services = $Filters.Service
    } elseif ($Segment -eq 2) {
        if ($Filters.Count -ne 2) { throw 'Missing network filter class.' }
        $addressesById = $Filters.Address
        $interfaces = $Filters.Interface
    } else { throw 'Unknown verification stage.' }

    foreach ($rule in $Rules) {
        $name = [string]$rule.Name
        if (!$seen.Add($name) -or !$keys.ContainsKey($name)) {
            throw [IO.InvalidDataException]::new('Unexpected active rule set.')
        }
        $key = $keys[$name]
        $values = $key.Split([char]31)
        if ($values.Length -ne 4) { throw 'Invalid firewall proof mapping.' }
        if ($Segment -eq 1) {
            if (($one = @($interfaceTypes[$name].InterfaceType)).Count -ne 1 -or [string]$one[0] -ine 'Any') {
                throw [IO.InvalidDataException]::new('A local network scope changed.')
            }
            $changed = ([string]$Rule.Enabled -ne 'True' -or [string]$Rule.Action -ne 'Block' -or
                [string]$Rule.Direction -ne 'Outbound' -or [string]$Rule.Profile -ne 'Any' -or
                [string]$Rule.PolicyStoreSourceType -ne 'Local' -or
                [string]$Rule.PolicyStoreSource -ne 'PersistentStore' -or
                [string]$Rule.EdgeTraversalPolicy -ne 'Block' -or
                $Rule.LooseSourceMapping -or $Rule.LocalOnlyMapping -or $Rule.Owner -or
                $Rule.PolicyAppId -or $Rule.PackageFamilyName)
            if (!$changed) {
                foreach ($platform in $Rule.Platforms) { if ($platform) { $changed = $true; break } }
            }
            if (!$changed) {
                foreach ($keyword in $Rule.RemoteDynamicKeywordAddresses) { if ($keyword) { $changed = $true; break } }
            }
            if ($changed) {
                throw [IO.InvalidDataException]::new("A recorded firewall rule has been changed: $name")
            }
            $enforcement = @($Rule.EnforcementStatus)
            $isEnforced = [string]$Rule.PrimaryStatus -eq 'OK' -and $enforcement -contains 'Enforced'
            $isDisconnected = [string]$Rule.PrimaryStatus -eq 'Inactive' -and $enforcement -contains 'NoInterface'
            $invalidStatus = $false
            foreach ($status in $enforcement) {
                if ($status -notin ('Enforced','ProfileInactive','NoInterface')) { $invalidStatus = $true; break }
            }
            if ($invalidStatus -or
                (!$isEnforced -and (!$isDisconnected -or $Required[$key] -ne $false))) {
                throw [IO.InvalidDataException]::new("Windows is not enforcing a recorded firewall rule: $name")
            }
            $application = $applications[$name]
            $port = $ports[$name]
            $security = $securityFilters[$name]
            if (($one = @($services[$name].Service)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                ($one = @($port.Protocol)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                ($one = @($port.LocalPort)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                ($one = @($port.RemotePort)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                ($one = @($port.IcmpType)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                ($one = @($port.DynamicTarget)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                [string]$security.Authentication -ne 'NotRequired' -or
                [string]$security.Encryption -ne 'NotRequired' -or
                [string]$security.OverrideBlockRules -ne 'False' -or
                ($one = @($security.LocalUser)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                ($one = @($security.RemoteUser)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
                ($one = @($security.RemoteMachine)).Count -ne 1 -or [string]$one[0] -ine 'Any') {
                throw [IO.InvalidDataException]::new("A recorded firewall rule now has a narrower match: $name")
            }
            $program = [string]$application.Program
            if ($program -ieq 'Any') { $program = '' }
            $package = [string]$application.Package
            if ($package -ieq 'Any') { $package = '' }
            if ((!$program -and !$package) -or ($program -and $package)) {
                throw [IO.InvalidDataException]::new("A recorded firewall rule no longer identifies one application: $name")
            }
            if ($values[1] -cne $program -or $values[2] -cne $package) { throw [IO.InvalidDataException]::new('The verified application scope changed.') }
        } else {
            $address = $addressesById[$name]
            if (($one = @($address.LocalAddress)).Count -ne 1 -or [string]$one[0] -ine 'Any') {
                throw [IO.InvalidDataException]::new('A local network scope changed.')
            }
            $aliases = @($interfaces[$name].InterfaceAlias)
            $addresses = @($address.RemoteAddress)
            if ($aliases.Count -ne 1 -or !$aliases[0] -or $addresses.Count -ne 1) {
                throw [IO.InvalidDataException]::new("A recorded firewall rule has an unexpected interface or address scope: $name")
            }
            $remote = [string]$addresses[0]
            if ($remote -eq '::/0') { $remote = $script:GuardIpv6RemoteRange }
            if ($remote -notin ('Any',$script:GuardIpv6RemoteRange)) {
                throw [IO.InvalidDataException]::new("A recorded firewall rule has an unexpected remote address scope: $name")
            }
            if ($values[0] -cne [string]$aliases[0] -or $values[3] -cne $remote) { throw [IO.InvalidDataException]::new('The verified interface or address scope changed.') }
        }
    }
}

function Assert-GuardCoverage($Specifications, [string[]]$RuleNames, [switch]$DuringRefresh, [switch]$IncludeEvidence,
        [Func[bool]]$MonitorStopRequested, [ValidateRange(0,2)][int]$Segment = 0, [string]$Contract) {
    if ($Segment -and ($IncludeEvidence -or $DuringRefresh -or $Contract -cnotmatch '^[A-F0-9]{64}$' -or
        !$script:GuardVerifiedRuleMap -or $script:GuardVerifiedRuleMap.Contract -cne $Contract)) {
        throw 'No full verified rule mapping for this request.'
    }
    $names = @($RuleNames | Sort-Object -Unique)
    if (!$names.Count -or $names.Count -ne $RuleNames.Count -or
        @($names | Where-Object { $_ -cnotmatch '^[A-Za-z0-9-]{1,128}$' }).Count) {
        throw 'The recorded firewall rule identities are invalid.'
    }
    $required = Get-GuardFirewallRequirements $Specifications
    if (!$required.Count -or ($DuringRefresh -and $required.Count -ne $names.Count)) {
        throw 'The recorded firewall rules do not cover the application inventory.'
    }

    $readStarted = [Diagnostics.Stopwatch]::GetTimestamp()
    $peerRefresh = $false
    if ($Segment -eq 2) {
        # During a session the owner maintains each group deadline independently, with a separate bound for an active read.
        # Supply recent, authenticated CIM identities to the association queries.
        # Never renew the clock for active rule metadata from this stage.
        $isPeer = $script:GuardVerifiedRuleMap.ContainsKey('PeerIdentityStart')
        $identityStart = if ($isPeer) { $script:GuardVerifiedRuleMap.PeerIdentityStart }
                         else { $script:GuardVerifiedRuleMap.ReadAt }
        $elapsed = $readStarted - $identityStart
        if ($elapsed -lt 0) { throw 'Firewall identities require a fresh read.' }
        if (!$script:GuardVerifiedRuleMap.Identities -or $elapsed -ge 8 * [Diagnostics.Stopwatch]::Frequency) {
            # Reacquire active identities. This cannot renew the other group's metadata.
            $peerRefresh = $isPeer
            $rules = @(Get-GuardRecordedActiveRules $names -MonitorStopRequested $MonitorStopRequested)
        } else {
            $rules = $script:GuardVerifiedRuleMap.Identities
        }
    } else {
        $rules = @(Get-GuardRecordedActiveRules $names -MonitorStopRequested $MonitorStopRequested)
    }
    if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
    if ($rules.Count -ne $names.Count) { throw [IO.InvalidDataException]::new('Windows is missing a recorded firewall rule.') }
    if ($Segment) {
        $map = $script:GuardVerifiedRuleMap
        if ($map.KeysById.Count -ne $names.Count) { throw 'Incomplete rule map.' }
        $filters = Get-GuardFirewallFilters $rules -Effective -Segment $Segment -MonitorStopRequested $MonitorStopRequested
        try {
            Assert-GuardFilterStage $rules $filters $map $Segment
        } finally {
            # Rules supply reusable association identities. These separate
            # per-read filter instances belong only to the current validation.
            foreach ($class in $filters.Values) {
                foreach ($filter in $class.Values) {
                    if ($filter -is [Microsoft.Management.Infrastructure.CimInstance]) { $filter.Dispose() }
                }
            }
        }
        if ($Segment -eq 1) {
            $map.Identities = $rules
            $map.ReadAt = $readStarted
        } elseif ($peerRefresh) {
            # Cache only the association handles in this isolated runspace.
            # A cache hit cannot reset this start or the primary proof clock.
            $map.Identities = $rules
            $map.PeerIdentityStart = $readStarted
        }
        return
    }
    $filters = Get-GuardFirewallFilters $rules -Effective -MonitorStopRequested $MonitorStopRequested
    if (!$DuringRefresh) {
        # A replacement can leave the number of required scopes unchanged.
        Add-GuardRecordedProgramRequirements $required $Specifications $rules $filters
    }
    $keyMap = @{}
    $remaining = $required.Clone()
    $recorded = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $names) { $null = $recorded.Add($name) }
    if ($IncludeEvidence) {
        $evidence = [Collections.Generic.Dictionary[string,bool]]::new([StringComparer]::Ordinal)
    }
    foreach ($rule in $rules) {
        if (!$recorded.Remove([string]$rule.Name)) {
            throw [IO.InvalidDataException]::new('Windows returned an unexpected or ambiguous effective firewall rule.')
        }
        $enforced = $false
        $key = Get-GuardEffectiveRuleKey $rule $filters $required ([ref]$enforced)
        $keyMap[[string]$rule.Name] = $key
        $remaining.Remove($key)
        if ($IncludeEvidence) {
            $canonicalKey = $key.ToUpperInvariant()
            if (!$evidence.ContainsKey($canonicalKey) -or $enforced) { $evidence[$canonicalKey] = $enforced }
        }
    }
    if ($remaining.Count -or $recorded.Count) {
        $failure = [InvalidOperationException]::new('The recorded Windows Firewall rules no longer cover every required application and interface.')
        if (!$DuringRefresh -and !$recorded.Count) {
            # Trigger automatic repair only for entirely new program paths. Never treat a
            # damaged rule, a partial rule set for an already recorded path, or a missing
            # package scope as a program update.
            $knownPrograms = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($rule in $rules) {
                $null = $knownPrograms.Add([string]$filters.Application[[string]$rule.Name].Program)
            }
            $newScopes = 0
            foreach ($spec in $Specifications) {
                if (!$spec.Program -or $knownPrograms.Contains([string]$spec.Program)) { continue }
                $remote = if ($spec.RemoteAddress) { [string]$spec.RemoteAddress } else { 'Any' }
                $key = Get-GuardFirewallKey $spec.Alias $spec.Program $spec.Package $remote
                if ($remaining.ContainsKey($key)) { $newScopes++ }
            }
            if ($newScopes -eq $remaining.Count) { $failure.Data['NewProgramCoverageMissing'] = $true }
        }
        throw $failure
    }
    if ($Contract -cmatch '^[A-F0-9]{64}$' -and !$DuringRefresh -and !$IncludeEvidence) {
        $script:GuardVerifiedRuleMap = @{
            Contract=$Contract; KeysById=$keyMap; Required=$required.Clone()
            Identities=$rules; ReadAt=$readStarted
        }
    }
    if ($IncludeEvidence) { return $evidence }
}


function Assert-GuardAdministratorDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The firewall state path must be an ordinary directory.'
    }
    $acl = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
    $sidType = [Security.Principal.SecurityIdentifier]
    $administrators = 'S-1-5-32-544'
    $system = 'S-1-5-18'
    if (!$acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -notin ($administrators,$system)) {
        throw 'The firewall state directory is not owned and protected by administrators.'
    }
    $expected = @{
        $administrators = [Security.AccessControl.FileSystemRights]::FullControl
        $system = [Security.AccessControl.FileSystemRights]::FullControl
        'S-1-5-32-545' = [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
            [Security.AccessControl.FileSystemRights]::Synchronize
    }
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($access in $acl.GetAccessRules($true, $true, $sidType)) {
        $principal = $access.IdentityReference.Value
        if (!$expected.ContainsKey($principal) -or $access.AccessControlType -ne 'Allow' -or
            $access.FileSystemRights -ne $expected[$principal] -or $access.InheritanceFlags -ne $inherit -or
            $access.PropagationFlags -ne 'None' -or $access.IsInherited) {
            throw 'The firewall state directory has unexpected Windows permissions.'
        }
        $expected.Remove($principal)
    }
    if ($expected.Count) { throw 'The firewall state directory is missing required Windows permissions.' }
}

function Initialize-GuardAdministratorDirectory([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) {
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $acl.SetOwner($admin)
        foreach ($sid in ('S-1-5-32-544','S-1-5-18','S-1-5-32-545')) {
            $rights = if ($sid -eq 'S-1-5-32-545') { 'ReadAndExecute' } else { 'FullControl' }
            $principal = [Security.Principal.SecurityIdentifier]::new($sid)
            $access = [Security.AccessControl.FileSystemAccessRule]::new($principal, $rights, $inherit, 'None', 'Allow')
            $acl.AddAccessRule($access)
        }
        $folder = [IO.DirectoryInfo]::new($Path)
        # Apply the descriptor at creation, before the directory can contain state.
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            $folder.Create($acl)
        } else {
            [IO.FileSystemAclExtensions]::Create($folder, $acl)
        }
    }
    Assert-GuardAdministratorDirectory $Path
}
