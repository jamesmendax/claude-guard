# Windows Firewall rules for the executable and package identities in a Claude inventory.

$script:GuardIpv6RemoteRange = '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
$script:GuardEffectiveRuleValidator = 'ClaudeGuardNative.EffectiveRuleValidator' -as [type]

function Get-GuardRules {
    param([ValidateSet('PersistentStore','ActiveStore')][string]$PolicyStore = 'PersistentStore')

    Get-NetFirewallRule -PolicyStore $PolicyStore -Name 'ClaudeGuardNative-Block-*' -ErrorAction Stop |
        Where-Object Name -CMatch '^ClaudeGuardNative-Block-[a-f0-9]{32}-[0-9]+$'
}

$script:GuardScopeBuilder = $null
function Get-GuardSpecifications($Inventory, $Adapters) {
    $targets = [Collections.Generic.List[object]]::new()
    $paths = @($Inventory.Programs | Sort-Object -Unique)
    $sids = @($Inventory.Packages | ForEach-Object Sid | Sort-Object -Unique)
    foreach ($path in $paths) {
        if ($path -notmatch '^[a-z]:\\[^*?]+\.exe$') {
            throw 'The firewall inventory contains an invalid application path.'
        }
        if (!$script:GuardScopeBuilder) { $targets.Add([pscustomobject]@{ Program = $path; Package = $null }) }
    }
    foreach ($sid in $sids) {
        if ($sid -cnotmatch '^S-1-15-2(?:-[0-9]+){7}$') {
            throw 'The firewall inventory contains an invalid package identity.'
        }
        if (!$script:GuardScopeBuilder) { $targets.Add([pscustomobject]@{ Program = $null; Package = $sid }) }
    }
    if ($script:GuardScopeBuilder) {
        $aliases = [Collections.Generic.List[string]]::new()
        $enforced = [Collections.Generic.List[bool]]::new()
    }
    foreach ($adapter in $Adapters) {
        if ($adapter.Ipv4Present -eq $false) { continue }
        $alias = [string]$adapter.Name
        if (!$alias -or $alias -ieq 'Any' -or $alias -match '[\x00-\x1f]') {
            throw 'A non-VPN network interface has no usable firewall alias.'
        }
        if ($script:GuardScopeBuilder) {
            $aliases.Add($alias)
            $enforced.Add($adapter.Status -ieq 'Up' -and $adapter.Ipv4Present -ne $false)
            continue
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
    if ($script:GuardScopeBuilder) {
        return $script:GuardScopeBuilder.Describe([string[]]$paths, [string[]]$sids,
            $aliases.ToArray(), $enforced.ToArray(), $script:GuardIpv6RemoteRange)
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

# A reader owns only the native rows obtained by its own provider calls.
# Other runspaces receive scalar membership, never these handles.
function Close-GuardFirewallRows($Rows) {
    foreach ($row in $Rows) {
        if ($row -is [Microsoft.Management.Infrastructure.CimInstance]) { $row.Dispose() }
    }
}

function Close-GuardFirewallFilters($Filters) {
    if ($null -ne $Filters) {
        foreach ($index in $Filters.Values) { Close-GuardFirewallRows $index.Values }
    }
}

function Clear-GuardVerifiedRuleMap {
    $map = $script:GuardVerifiedRuleMap
    $script:GuardVerifiedRuleMap = $null
    if ($map) { Close-GuardFirewallRows $map.Identities }
}

function Assert-GuardProfiles {
    $profiles = $null
    try {
        $null = Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop -OutVariable profiles
        foreach ($name in ('Domain','Private','Public')) {
            $profile = @($profiles | Where-Object Name -EQ $name)
            if ($profile.Count -ne 1 -or [string]$profile[0].Enabled -ne 'True' -or
                [string]$profile[0].AllowLocalFirewallRules -notin ('True','NotConfigured') -or
                @($profile[0].DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' }).Count) {
                throw [IO.InvalidDataException]::new("Windows Firewall profile '$name' must be enabled and apply local rules on every interface.")
            }
        }
    } finally {
        Close-GuardFirewallRows $profiles
    }
}

function Get-GuardFirewallFilters($Rules, [Func[bool]]$MonitorStopRequested, [switch]$Effective, [int]$Segment = 0, $ValidationTurn) {
    $commands = @{
        Application = 'Get-NetFirewallApplicationFilter'
        Address = 'Get-NetFirewallAddressFilter'
        Interface = 'Get-NetFirewallInterfaceFilter'
        InterfaceType = 'Get-NetFirewallInterfaceTypeFilter'
        Port = 'Get-NetFirewallPortFilter'
        Security = 'Get-NetFirewallSecurityFilter'
        Service = 'Get-NetFirewallServiceFilter'
    }
    # Keep two per-rule classes per group. The earlier deadline owns two
    # bulk classes plus enforcement metadata. B owns the third bulk class.
    if ($Segment -eq 1) { foreach ($k in 'Interface','Address','Service') { $commands.Remove($k) } }
    elseif ($Segment -eq 2) { foreach ($k in 'Application','Security','Port','InterfaceType') { $commands.Remove($k) } }
    # Restrict supported active-store queries to this application's rule
    # namespace. Legacy names and other classes keep their normal reader.
    # Only exact members of the current verified identity set can count.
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
    $order = if ($Segment -eq 1) { 'Security','Application','Port','InterfaceType' }
             elseif ($Segment -eq 2) { 'Interface','Address','Service' }
             else { $commands.Keys }
    # Keep the in-flight class separate from completed indexes. An interrupted
    # provider can emit rows before it reports a terminating error.
    $rows = $null
    $complete = $false
    $scopeReader = $scopeOptions = $null
    $scopedClasses = @{
        Application = 'MSFT_NetApplicationFilter'
        Security = 'MSFT_NetNetworkLayerSecurityFilter'
        Service = 'MSFT_NetServiceFilter'
    }
    $scoped = $bulk -and $Rules[0].GetType().FullName -ceq 'Microsoft.Management.Infrastructure.CimInstance'
    if ($scoped) {
        foreach ($id in $wanted) {
            if ($id -cnotmatch '^ClaudeGuardNative-Block-[a-f0-9]{32}-[0-9]+$') { $scoped = $false; break }
        }
    }
    $paired = $null
    try {
        # Use a private bounded collector for either live group. Each
        # group has twelve slots in total. Verify every row independently.
        if ($Segment -in 1,2 -and $scoped -and !$allClasses -and $directTrace -and
            $directTrace.GetType().FullName -ceq 'ClaudeGuardNative.SessionProtection' -and
            (($Segment -eq 1 -and $directTrace.IsStartupFilterRetry()) -or
                $directTrace.CanReadFilterPair($Segment,$receipt))) {
            if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
            $directTrace.EnsureHealthy()
            if ($Segment -eq 1) {
                $paired = [ClaudeGuardNative.FilterPipeline]::Begin($Rules,$directTrace)
            } else {
                $paired = [ClaudeGuardNative.FilterPipeline]::BeginNetwork($Rules,$directTrace)
                $order = 'Service','Interface','Address'
            }
            if ($recordQueries) {
                [ClaudeGuardNative.GuardRunLog]::Write('Filter.PairStart', "group=$Segment count=$($Rules.Count)")
            }
        }
        if ($ValidationTurn) {
            # The owner keeps its own fresh rows. The existing bounded workers
            # can read their copied identities while the owner validates metadata.
            if ($recordQueries) { $validationStarted = [Diagnostics.Stopwatch]::GetTimestamp() }
            try { $ValidationTurn.ValidateMetadata() } finally {
                if ($recordQueries) {
                    $validationEnded = [Diagnostics.Stopwatch]::GetTimestamp()
                    [ClaudeGuardNative.GuardRunLog]::Write('Filter.Metadata', "group=$Segment started=$validationStarted ended=$validationEnded paired=$([bool]$paired)")
                }
            }
        }
        foreach ($type in $order) {
            if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
            if ($directTrace) { $directTrace.EnterFirewall('Direct' + $type) }
            $command = $commands[$type]
            $index = @{}
            $restricted = $scoped -and $scopedClasses.ContainsKey($type)
            $batch = $restricted -or ($bulk -and ($allClasses -or $type -in 'Security','Application','Service'))
            $associated = $scoped -and !$batch -and $type -in 'Port','Address','Interface','InterfaceType'
            if ($recordQueries) {
                $queryStart = [Diagnostics.Stopwatch]::GetTimestamp()
                [ClaudeGuardNative.GuardRunLog]::Write('Filter.Start', "group=$Segment type=$type batch=$batch scoped=$restricted associated=$associated started=$queryStart")
            }
            if ($associated -and $paired) {
                $rows = $paired.Take($type,$MonitorStopRequested)
                if ($recordQueries) {
                    [ClaudeGuardNative.GuardRunLog]::Write('Filter.PairTake', "group=$Segment type=$type elapsedMs=$($paired.ElapsedMs)")
                }
            } elseif ($associated) {
                $rows = [ClaudeGuardNative.FirewallAssociations]::Read($Rules,$type,$MonitorStopRequested)
            } elseif ($restricted) {
                if (!$scopeReader) {
                    # An actual null computer name selects the local provider.
                    # A PowerShell null converted to an empty string is invalid.
                    $scopeReader = [Microsoft.Management.Infrastructure.CimSession]::Create([NullString]::Value)
                    $scopeOptions = [Microsoft.Management.Infrastructure.Options.CimOperationOptions]::new()
                    $scopeOptions.SetCustomOption('PolicyStore','ActiveStore',[Microsoft.Management.Infrastructure.CimType]::String,$true)
                }
                $filterClass = $scopedClasses[$type]
                $query = "SELECT * FROM " + $filterClass + " WHERE InstanceID LIKE 'ClaudeGuardNative-Block-%'"
                $rows = [Collections.Generic.List[object]]::new($Rules.Count)
                foreach ($row in $scopeReader.QueryInstances($Rules[0].CimSystemProperties.Namespace,'WQL',$query,$scopeOptions)) {
                    $kept = $false
                    try {
                        if ($row.CimSystemProperties.ClassName -ine $filterClass -or !$row.InstanceID) {
                            throw [IO.InvalidDataException]::new('Unexpected active filter row.')
                        }
                        if ($wanted.Contains([string]$row.InstanceID)) {
                            $rows.Add($row)
                            $kept = $true
                        }
                    } finally { if (!$kept) { $row.Dispose() } }
                }
            } elseif ($batch) {
                # Keep only selected rows in the result array. The provider returns
                # fresh objects for the entire store, including unrelated filters.
                try {
                    $rows = [Collections.Generic.List[object]]::new($Rules.Count)
                    & $command -PolicyStore ActiveStore -ErrorAction Stop | & {
                        process {
                            if ($wanted.Contains([string]$_.InstanceID)) { $rows.Add($_) }
                            elseif ($_ -is [Microsoft.Management.Infrastructure.CimInstance]) { $_.Dispose() }
                        }
                    }
                } catch {
                    Close-GuardFirewallRows $rows
                    $rows = $null
                    $batch = $false
                    if ($recordQueries) {
                        [ClaudeGuardNative.GuardRunLog]::Write('Filter.Fallback', "group=$Segment type=$type started=$queryStart hr=$($_.Exception.GetBaseException().HResult)")
                    }
                }
            }
            if (!$batch -and !$associated) {
                $null = $Rules | & $command -ErrorAction Stop -OutVariable rows
            }
            if ($recordQueries) {
                $queryEnd = [Diagnostics.Stopwatch]::GetTimestamp()
                [ClaudeGuardNative.GuardRunLog]::Write('Filter.End', "group=$Segment type=$type batch=$batch started=$queryStart ended=$queryEnd selected=$($rows.Count)")
            }
            if (!$Effective) { $discarded = [Collections.Generic.List[object]]::new() }
            foreach ($filter in $rows) {
                $id = [string]$filter.InstanceID
                if ($Effective) {
                    if (!$id -or !$wanted.Contains($id)) {
                        throw [IO.InvalidDataException]::new('Unexpected effective firewall filter association.')
                    }
                    if ($filter.IsNegated -or $index.ContainsKey($id)) {
                        throw [IO.InvalidDataException]::new('Negated or duplicate effective firewall filter association.')
                    }
                    $index[$id] = $filter
                } elseif (!$id) {
                    $discarded.Add($filter)
                } elseif ($index.ContainsKey($id) -or $filter.IsNegated) {
                    if ($null -ne $index[$id]) { $discarded.Add($index[$id]) }
                    $discarded.Add($filter)
                    $index[$id] = $null
                } else {
                    $index[$id] = $filter
                }
            }
            if ($Effective -and $index.Count -ne $wanted.Count) {
                throw [IO.InvalidDataException]::new('Missing effective firewall filter association.')
            }
            $filters[$type] = $index
            $rows = $null
            if (!$Effective) { Close-GuardFirewallRows $discarded }
            if ($Effective -and $Segment -and $directTrace -and $receipt -gt 0) {
                # The class has exactly one non-negated association for each
                # expected rule. Only the later full stage can renew a proof.
                $directTrace.FirewallClassRead($Segment,$receipt)
            }
        }
        if ($directTrace) { $directTrace.EnterFirewall('DirectValidate') }
        if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
        $complete = $true
        $filters
    } finally {
        try {
            if (!$complete) {
                Close-GuardFirewallRows $rows
                Close-GuardFirewallFilters $filters
            }
        } finally {
            try { if ($paired) { $paired.Dispose() } } finally {
                try { if ($scopeOptions) { $scopeOptions.Dispose() } }
                finally { if ($scopeReader) { $scopeReader.Dispose() } }
            }
        }
    }
}

function Get-GuardActiveRuleQuery([string[]]$Query, [switch]$AllowMissing) {
    $results = $null
    try {
        if (!$AllowMissing) {
            $null = Get-NetFirewallRule -PolicyStore ActiveStore -Name $Query -ErrorAction Stop -OutVariable results
        } else {
            # A deleted recorded name is recoverable. Provider failures are not.
            $queryErrors = @()
            $null = Get-NetFirewallRule -PolicyStore ActiveStore -Name $Query -ErrorAction SilentlyContinue -ErrorVariable queryErrors -OutVariable results
            foreach ($queryError in $queryErrors) {
                if ($queryError.FullyQualifiedErrorId -ne 'CmdletizationQuery_NotFound_InstanceID,Get-NetFirewallRule') {
                    throw $queryError
                }
            }
        }
    } catch {
        Close-GuardFirewallRows $results
        throw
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
    $selected = [Collections.Generic.List[object]]::new()
    $incoming = $null
    $complete = $false
    try {
        if ($generations.Count -and ($AllowMissing -or $generations.Count -lt $Names.Count)) {
            # One query for one generation or for the Guard namespace. Wildcard
            # matches outside the exact recorded membership supply no evidence.
            $pattern = if ($generations.Count -gt 1) { 'ClaudeGuardNative-Block-*' } else { [string[]]$generations }
            $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $incoming = @(Get-GuardActiveRuleQuery $pattern -AllowMissing)
            for ($i = 0; $i -lt $incoming.Count; $i++) {
                $identity = [string]$incoming[$i].Name
                if (!$wanted.Contains($identity)) { continue }
                if (!$found.Add($identity)) {
                    throw [IO.InvalidDataException]::new('Windows returned an ambiguous effective firewall rule.')
                }
                $selected.Add($incoming[$i])
                $incoming[$i] = $null
            }
            if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
            if ($AllowMissing -or $selected.Count -eq $Names.Count) {
                $complete = $true
                return $selected
            }
            Close-GuardFirewallRows $incoming
            $incoming = $null
            Close-GuardFirewallRows $selected
            $selected.Clear()
        }

        # Read the complete requested membership again after an incomplete strict
        # wildcard read. Keep every provider query within its exact-name quota.
        $batchSize = 16
        for ($offset = 0; $offset -lt $Names.Count; $offset += $batchSize) {
            if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
            $last = [Math]::Min($offset + $batchSize, $Names.Count) - 1
            [string[]]$batch = $Names[$offset..$last]
            $remaining = [Collections.Generic.HashSet[string]]::new($batch, [StringComparer]::OrdinalIgnoreCase)
            $incoming = @(Get-GuardActiveRuleQuery $batch -AllowMissing:$AllowMissing)
            for ($i = 0; $i -lt $incoming.Count; $i++) {
                if (!$remaining.Remove([string]$incoming[$i].Name)) {
                    throw [IO.InvalidDataException]::new('Windows returned an unexpected or ambiguous effective firewall rule.')
                }
                $selected.Add($incoming[$i])
                $incoming[$i] = $null
            }
            if (!$AllowMissing -and $remaining.Count) {
                throw [IO.InvalidDataException]::new('Windows is missing a recorded firewall rule.')
            }
        }
        if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
        $complete = $true
        $selected
    } finally {
        Close-GuardFirewallRows $incoming
        if (!$complete) { Close-GuardFirewallRows $selected }
    }
}

function Get-GuardFirewallKey([string]$Alias, [string]$Program, [string]$Package, [string]$RemoteAddress) {
    $separator = [string][char]31
    $Alias, $Program, $Package, $RemoteAddress -join $separator
}

function Get-GuardFirewallRequirements($Specifications) {
    $required = @{}
    # Same four typed columns as Get-GuardFirewallKey, without a function
    # invocation for each scope on both continuous readers.
    $separator = [string][char]31
    foreach ($spec in $Specifications) {
        if ($script:GuardScopeBuilder -and $spec -is [ClaudeGuardNative.FirewallScopePlan+Entry]) {
            $key = $spec.Key
        } else {
            $remote = if ($spec.RemoteAddress) { [string]$spec.RemoteAddress } else { 'Any' }
            $key = [string]$spec.Alias, [string]$spec.Program, [string]$spec.Package, $remote -join $separator
        }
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
    $filters = $null
    try {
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
    } finally {
        Close-GuardFirewallFilters $filters
        Close-GuardFirewallRows $candidates
    }
}

# A full proof records the exact expected rule-to-scope mapping. The first
# stage rechecks every effective rule, application, port, security and interface
# type. The second requests live interface, address and service associations.
# Its input identities are never used as a replacement for a filter read.
function Assert-GuardFilterStage($Rules, $Filters, $Map, [int]$Segment) {
    # The class reader already requires exactly one non-negated row for each
    # requested ID. Check the live identities against the bound map in this pass.
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $keys = $Map.KeysById
    $required = $Map.Required
    if ($Segment -eq 1) {
        if ($Filters.Count -ne 4) { throw 'Missing primary filter class.' }
        $interfaceTypes = $Filters.InterfaceType
        $applications = $Filters.Application
        $ports = $Filters.Port
        $securityFilters = $Filters.Security
    } elseif ($Segment -eq 2) {
        if ($Filters.Count -ne 3) { throw 'Missing network or service filter class.' }
        $services = $Filters.Service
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
            if (($one = @($port.Protocol)).Count -ne 1 -or [string]$one[0] -ine 'Any' -or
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
            if (($one = @($services[$name].Service)).Count -ne 1 -or [string]$one[0] -ine 'Any') {
                throw [IO.InvalidDataException]::new('A recorded firewall rule has a narrower service match.')
            }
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
    if (!$RuleNames.Count) { throw 'The recorded firewall rule identities are invalid.' }
    $unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $RuleNames) {
        if ($id -cnotmatch '^[A-Za-z0-9-]{1,128}\z' -or !$unique.Add($id)) {
            throw 'The recorded firewall rule identities are invalid.'
        }
    }
    $names = $RuleNames.Clone()
    [Array]::Sort($names, [StringComparer]::InvariantCultureIgnoreCase)
    $required = Get-GuardFirewallRequirements $Specifications
    if (!$required.Count -or ($DuringRefresh -and $required.Count -ne $names.Count)) {
        throw 'The recorded firewall rules do not cover the application inventory.'
    }

    $rules = $filters = $null
    $ownRules = $true
    try {
        $readStarted = [Diagnostics.Stopwatch]::GetTimestamp()
        $recordValidation = $Segment -and [bool]$ExecutionContext.SessionState.PSVariable.GetValue('RecordGuardRun')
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
                $ownRules = $false
            }
        } else {
            $rules = @(Get-GuardRecordedActiveRules $names -MonitorStopRequested $MonitorStopRequested)
        }
        if ($recordValidation) {
            $identityEnded = [Diagnostics.Stopwatch]::GetTimestamp()
            [ClaudeGuardNative.GuardRunLog]::Write('Filter.Identities', "group=$Segment started=$readStarted ended=$identityEnded fresh=$ownRules")
        }
        if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
        if ($rules.Count -ne $names.Count) { throw [IO.InvalidDataException]::new('Windows is missing a recorded firewall rule.') }
        if ($Segment) {
            $map = $script:GuardVerifiedRuleMap
            if ($map.KeysById.Count -ne $names.Count) { throw 'Incomplete rule map.' }
            $turn = $null
            if ($script:GuardEffectiveRuleValidator) {
                if ($recordValidation) { $bindingStarted = [Diagnostics.Stopwatch]::GetTimestamp() }
                if (!$map.StageValidation) {
                    $map.StageValidation = $script:GuardEffectiveRuleValidator::new($map.KeysById, $map.Required)
                }
                $turn = $map.StageValidation.Bind($rules, $Segment)
                if ($recordValidation) {
                    $bindingEnded = [Diagnostics.Stopwatch]::GetTimestamp()
                    [ClaudeGuardNative.GuardRunLog]::Write('Filter.Binding', "group=$Segment started=$bindingStarted ended=$bindingEnded")
                }
            }
            $filters = Get-GuardFirewallFilters $rules -Effective -Segment $Segment -MonitorStopRequested $MonitorStopRequested -ValidationTurn $turn
            if ($recordValidation) { $validationStarted = [Diagnostics.Stopwatch]::GetTimestamp() }
            try {
                if ($turn) { $turn.ValidateFilters($filters, $script:GuardIpv6RemoteRange) }
                else { Assert-GuardFilterStage $rules $filters $map $Segment }
            } finally {
                if ($recordValidation) {
                    $validationEnded = [Diagnostics.Stopwatch]::GetTimestamp()
                    [ClaudeGuardNative.GuardRunLog]::Write('Filter.Validation', "group=$Segment started=$validationStarted ended=$validationEnded")
                }
            }
            if ($Segment -eq 1 -or $peerRefresh) {
                # Transfer only validated, fresh handles to this reader.
                $previous = $map.Identities
                $map.Identities = $rules
                $ownRules = $false
                if ($Segment -eq 1) {
                    $map.ReadAt = $readStarted
                } else {
                    # A peer association refresh cannot renew the primary proof.
                    $map.PeerIdentityStart = $readStarted
                }
                Close-GuardFirewallRows $previous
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
            $previous = $script:GuardVerifiedRuleMap
            $script:GuardVerifiedRuleMap = @{
                Contract=$Contract; KeysById=$keyMap; Required=$required.Clone()
                Identities=$rules; ReadAt=$readStarted
            }
            $ownRules = $false
            if ($previous) { Close-GuardFirewallRows $previous.Identities }
        }
        if ($IncludeEvidence) { return $evidence }
    } finally {
        Close-GuardFirewallFilters $filters
        if ($ownRules) { Close-GuardFirewallRows $rules }
    }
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
