#Requires -Version 5.1
[CmdletBinding()]
param([switch]$BenchmarkLiveRead)

$ErrorActionPreference = 'Stop'
$scratchRoot = 'D:\GuardLab\Projects\temp'
$env:TEMP = $scratchRoot
$env:TMP = $scratchRoot
$env:TMPDIR = $scratchRoot
$env:DOTNET_CLI_HOME = $scratchRoot

function Assert-PrivacyCase([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw "FAIL - $Description" }
    Write-Output "PASS - $Description"
}

$scratch = Join-Path $scratchRoot ('network-privacy-test-' + [guid]::NewGuid().ToString('N'))
$assemblyPath = Join-Path $scratch 'NetworkPrivacyFixture.dll'
$oversizedPath = Join-Path $scratch 'Oversized.yaml'
$fixturePath = Join-Path $scratch 'GeneratedConfig.yaml'
$missingPath = Join-Path $scratch 'Missing.yaml'
$compiler = Join-Path ([Environment]::GetEnvironmentVariable('SystemRoot')) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source = Join-Path $PSScriptRoot 'NetworkPrivacyCheck.cs'

try {
    $null = [IO.Directory]::CreateDirectory($scratch)
    & $compiler /nologo /target:library /langversion:5 /codepage:65001 "/out:$assemblyPath" $source
    if ($LASTEXITCODE -ne 0) { throw 'The fixture assembly did not compile.' }
    $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($assemblyPath))
    $type = $assembly.GetType('ClaudeGuardNative.NetworkPrivacyCheck', $true)
    $static = [Reflection.BindingFlags]'Static, NonPublic'
    $member = [Reflection.BindingFlags]'Instance, NonPublic'
    $inspect = $type.GetMethod('Inspect', $static)
    $readFile = $type.GetMethod('ReadFile', $static)
    $liveRead = $type.GetMethod('Read', $static)

    function Get-PrivacyResult($Result) {
        $record = @{}
        foreach ($property in 'Code', 'SummaryEn', 'SummaryZh', 'DetailEn', 'DetailZh') {
            $record[$property] = $type.GetProperty($property, $member).GetValue($Result, $null)
        }
        return $record
    }

    function Read-PrivacyFile([string]$Path) {
        $arguments = [object[]]::new(1)
        $arguments[0] = $Path.PSObject.BaseObject
        return $readFile.Invoke($null, $arguments)
    }

    $baseline = @'
mode: global
ipv6: false
allow-lan: false
secret: NeverEchoFixtureSecret
dns:
  enable: true
  ipv6: false
  nameserver:
    - "https://192.0.2.42/dns-query#GLOBAL&ecs-override=false"
  proxy-server-nameserver:
    - https://192.0.2.42/dns-query#GLOBAL # Keep the URL fragment.
tun:
  enable: true
  auto-route: true
  strict-route: true
  dns-mode: hijack
  inet6-address: []
  dns-hijack:
    - any:53
    - tcp://any:53
'@

    $good = Get-PrivacyResult ($inspect.Invoke($null, @($baseline)))
    Assert-PrivacyCase ($good.Code -eq 'Observed' -and $good.DetailEn -match 'Live routing') 'Complete config is observed with a live-evidence caveat'
    Assert-PrivacyCase ($good.SummaryZh -match '[^\x00-\x7F]' -and $good.DetailZh -match '[^\x00-\x7F]') 'The diagnostic supplies Chinese summary and detail'

    $removedTcp = $baseline.Replace('    - tcp://any:53', '    # TCP entry removed')
    $missingTcp = Get-PrivacyResult ($inspect.Invoke($null, @($removedTcp)))
    Assert-PrivacyCase ($missingTcp.Code -eq 'Review' -and $missingTcp.DetailEn -match 'TCP port 53 interception entry is absent') 'Missing TCP DNS interception is a review item'

    $disabledMode = Get-PrivacyResult ($inspect.Invoke($null, @($baseline.Replace('dns-mode: hijack', 'dns-mode: native'))))
    Assert-PrivacyCase ($disabledMode.Code -eq 'Review' -and $disabledMode.DetailEn -match 'other interfaces') 'Native DNS mode differs from other-interface interception'

    $otherPath = $baseline.Replace('#GLOBAL&ecs-override=false', '#PrivateFixtureNode&ecs-override=false').Replace('allow-lan: false', 'allow-lan: true')
    $review = Get-PrivacyResult ($inspect.Invoke($null, @($otherPath)))
    Assert-PrivacyCase ($review.Code -eq 'Review' -and $review.DetailEn -match 'other than GLOBAL' -and $review.DetailEn -match 'listening addresses') 'Non-GLOBAL DNS and LAN configuration are reviewed separately'
    Assert-PrivacyCase (($review.Values -join ' ') -notmatch '192\.0\.2\.42|PrivateFixtureNode|NeverEchoFixtureSecret|[A-Z]:\\') 'Outputs do not disclose configuration addresses, names, credentials or paths'

    $policy = $baseline.Replace('  proxy-server-nameserver:', "  nameserver-policy:`r`n    '+.fixture.invalid': ['https://192.0.2.42/dns-query#RULES', 'https://192.0.2.42/dns-query#GLOBAL']`r`n  proxy-server-nameserver:")
    $policyResult = Get-PrivacyResult ($inspect.Invoke($null, @($policy)))
    Assert-PrivacyCase ($policyResult.Code -eq 'Review' -and $policyResult.DetailEn -match 'other than GLOBAL') 'Policy-specific lists can select a different route'

    $untagged = Get-PrivacyResult ($inspect.Invoke($null, @($baseline.Replace('#GLOBAL&ecs-override=false', ''))))
    Assert-PrivacyCase ($untagged.Code -eq 'Review' -and $untagged.DetailEn -match 'no explicit GLOBAL') 'Missing fragment is distinguished from a named selector'

    $ipv6 = Get-PrivacyResult ($inspect.Invoke($null, @($baseline.Replace('inet6-address: []', "inet6-address: ['2001:db8::1/126']"))))
    Assert-PrivacyCase ($ipv6.Code -eq 'Review' -and $ipv6.DetailEn -match 'IPv6 TUN address') 'Configured TUN IPv6 is reported separately from IPv6 flags'

    $unrecognized = Get-PrivacyResult ($inspect.Invoke($null, @(($baseline -replace 'allow-lan: false', "allow-lan: false`r`nallow-lan: true"))))
    Assert-PrivacyCase ($unrecognized.Code -eq 'Unavailable') 'Duplicate keys do not produce positive observations'

    $missing = Get-PrivacyResult (Read-PrivacyFile $missingPath)
    Assert-PrivacyCase ($missing.Code -eq 'Unavailable') 'Missing file is unverified'

    $oversized = [IO.File]::Open($oversizedPath, [IO.FileMode]::CreateNew)
    try { $oversized.SetLength(262145) } finally { $oversized.Dispose() }
    $limited = Get-PrivacyResult (Read-PrivacyFile $oversizedPath)
    Assert-PrivacyCase ($limited.Code -eq 'Unavailable') 'Oversized input is beyond the local read limit'

    [IO.File]::WriteAllText($fixturePath, $baseline, [Text.UTF8Encoding]::new($true))
    $fileResult = Get-PrivacyResult (Read-PrivacyFile $fixturePath)
    Assert-PrivacyCase ($fileResult.Code -eq 'Observed') 'Local read handles the generated UTF-8 byte-order mark'

    $iterations = 30
    $clock = [Diagnostics.Stopwatch]::StartNew()
    for ($index = 0; $index -lt $iterations; $index++) { $null = Read-PrivacyFile $fixturePath }
    $clock.Stop()
    Write-Output ("Fixture local read average over {0} runs is {1:N2} ms." -f $iterations, ($clock.Elapsed.TotalMilliseconds / $iterations))

    if ($BenchmarkLiveRead) {
        $live = Get-PrivacyResult ($liveRead.Invoke($null, @()))
        Assert-PrivacyCase ($live.Code -ne 'Unavailable') 'The generated FlClash configuration is readable'
        $clock.Restart()
        for ($index = 0; $index -lt $iterations; $index++) { $null = $liveRead.Invoke($null, @()) }
        $clock.Stop()
        Write-Output ("Generated configuration returned {0}. Local read average over {1} runs is {2:N2} ms." -f $live.Code, $iterations, ($clock.Elapsed.TotalMilliseconds / $iterations))
    }
} finally {
    foreach ($file in $assemblyPath, $oversizedPath, $fixturePath) { [IO.File]::Delete($file) }
    if ([IO.Directory]::Exists($scratch)) { [IO.Directory]::Delete($scratch, $false) }
}
