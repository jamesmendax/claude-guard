#Requires -Version 5.1
[CmdletBinding()]
param([string]$FixtureParent = [IO.Path]::GetTempPath())

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
Initialize-GuardApplicationInterop

function Assert-SignatureCase([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

function New-SyntheticSignature([string]$Path, [string]$Subject, [string]$Name = 'Anthropic, PBC', [string]$Status = 'Valid') {
    $certificate = [pscustomobject]@{ Subject=$Subject; SimpleName=$Name }
    $certificate | Add-Member ScriptMethod GetNameInfo { $this.SimpleName }
    [pscustomobject]@{ Path=$Path; Status=$Status; SignerCertificate=$certificate }
}

function Set-CompletedSignature($Checks, [string]$Path, [string]$Revision, $Signature, [bool]$HadErrors = $false) {
    $shell = [pscustomobject]@{ HadErrors=$HadErrors; Result=$Signature; Disposed=$false }
    $shell | Add-Member ScriptMethod EndInvoke { param($Operation) $this.Result }
    $shell | Add-Member ScriptMethod Dispose { $this.Disposed=$true }
    $Checks.Pending[$Path] = @{ Shell=$shell; Async=$null; Revision=$Revision }
    $shell
}

$parent = (Resolve-Path -LiteralPath $FixtureParent).Path
$root = Join-Path $parent ('GuardSignatureFixture-' + [guid]::NewGuid().ToString('N'))
$checks = @{ Pending=@{}; Pool=$null; Unavailable=$false }
$script:GuardSignatureCache = @{}
try {
    $null = [IO.Directory]::CreateDirectory($root)
    $first = Join-Path $root 'first.exe'
    $second = Join-Path $root 'second.exe'
    $third = Join-Path $root 'third.exe'
    foreach ($path in $first,$second,$third) { [IO.File]::WriteAllText($path, 'Unsigned local signature test fixture.') }
    Start-GuardSignatureCheck $checks $first
    Start-GuardSignatureCheck $checks $second
    Start-GuardSignatureCheck $checks $third
    Assert-SignatureCase ($checks.Pending.Count -eq 2 -and !$checks.Pending.ContainsKey($third)) 'Signature prefetch did not bound and admit exactly two real checks.'
    foreach ($path in $first,$second) {
        $pending = $checks.Pending[$path]
        $wait = $pending.Async.AsyncWaitHandle
        Assert-SignatureCase ($wait.WaitOne(20000)) 'An unsigned local fixture did not finish its signature check.'
        Assert-SignatureCase ($pending.Shell.InvocationStateInfo.State -eq 'Completed' -and !$pending.Shell.HadErrors) 'The worker did not execute the actual Windows signature cmdlet.'
        Receive-GuardSignatureCheck $checks $path
        Assert-SignatureCase (!$checks.Pending.ContainsKey($path) -and !$script:GuardSignatureCache.ContainsKey($path)) 'A real unsigned fixture entered the signature cache.'
    }

    $publisher = ([string][char]67 + 'N="Anthropic, PBC", O="Anthropic, PBC"')
    $signed = New-SyntheticSignature $first $publisher
    $revision = [ClaudeGuardNative.ApplicationInterop]::FileRevision($first)
    $receipt = Set-CompletedSignature $checks $first $revision $signed
    Receive-GuardSignatureCheck $checks $first
    Assert-SignatureCase ($receipt.Disposed -and (Test-GuardAnthropicSignature $first $publisher)) 'A same-path, same-revision, publisher-verified receipt was not consumed.'
    Assert-SignatureCase (!(Test-GuardAnthropicSignature $first ([string][char]67 + 'N=Unexpected Publisher'))) 'A prefetched signature bypassed the exact expected publisher test.'

    $script:GuardSignatureCache.Clear()
    $null = Set-CompletedSignature $checks $first $revision (New-SyntheticSignature $second $publisher)
    Receive-GuardSignatureCheck $checks $first
    Assert-SignatureCase (!$script:GuardSignatureCache.Count) 'A result for a different path entered the signature cache.'

    $null = Set-CompletedSignature $checks $first $revision $signed $true
    Receive-GuardSignatureCheck $checks $first
    Assert-SignatureCase (!$script:GuardSignatureCache.Count) 'A provider error with a seemingly valid result entered the signature cache.'

    $null = Set-CompletedSignature $checks $first $revision (New-SyntheticSignature $first $publisher 'Other Name')
    Receive-GuardSignatureCheck $checks $first
    Assert-SignatureCase (!$script:GuardSignatureCache.Count) 'A different signer simple name entered the signature cache.'

    $null = Set-CompletedSignature $checks $first $revision (New-SyntheticSignature $first $publisher 'Anthropic, PBC' 'HashMismatch')
    Receive-GuardSignatureCheck $checks $first
    Assert-SignatureCase (!$script:GuardSignatureCache.Count) 'A mismatched Windows signature entered the signature cache.'

    $null = Set-CompletedSignature $checks $first $revision $signed
    [IO.File]::AppendAllText($first, 'The file changes before the result is consumed.')
    Receive-GuardSignatureCheck $checks $first
    Assert-SignatureCase (!$script:GuardSignatureCache.Count) 'A prefetched receipt survived a file revision change.'

    $script:SignatureCalls = 0
    $script:RewriteDuringSignature = $false
    function Get-AuthenticodeSignature([string]$LiteralPath, [string]$ErrorAction) {
        $script:SignatureCalls++
        if ($script:RewriteDuringSignature) { [IO.File]::AppendAllText($LiteralPath, 'The file changes during the fallback check.') }
        New-SyntheticSignature $LiteralPath $publisher
    }
    Assert-SignatureCase ((Test-GuardAnthropicSignature $first $publisher) -and $script:SignatureCalls -eq 1) 'The changed file was not verified again through the synchronous path.'
    $script:GuardSignatureCache.Clear()
    $script:RewriteDuringSignature = $true
    Assert-SignatureCase (!(Test-GuardAnthropicSignature $first $publisher) -and !$script:GuardSignatureCache.Count) 'A changed file was accepted by the synchronous fallback.'

    $script:RewriteDuringSignature = $false
    $noRevision = [scriptblock]::Create((Get-Command Test-GuardAnthropicSignature).Definition.Replace(
        '[ClaudeGuardNative.ApplicationInterop]::FileRevision($Path)', '$null'))
    $previousCalls = $script:SignatureCalls
    Assert-SignatureCase ((& $noRevision $first $publisher) -and !(& $noRevision $first ([string][char]67 + 'N=Unexpected Publisher')) -and
        $script:SignatureCalls -eq ($previousCalls + 2) -and !$script:GuardSignatureCache.Count) 'A volume without revision support did not retain fresh synchronous signature and subject validation.'

    function Get-GuardInventoryWithSignatures($Checks) {
        $Checks.Pool = [pscustomobject]@{}
        $Checks.Pool | Add-Member ScriptMethod Dispose { throw 'Synthetic runspace cleanup failure.' }
        $shell = [pscustomobject]@{}
        $shell | Add-Member ScriptMethod Dispose { throw 'Synthetic command cleanup failure.' }
        $Checks.Pending[$first] = @{ Shell=$shell }
        'Verified inventory result'
    }
    Assert-SignatureCase ((Get-GuardInventory) -ceq 'Verified inventory result') 'A speculative cleanup failure masked the normal inventory result.'
    'Signature prefetch verified the real queue limit and rejected wrong paths, publishers, Windows verdicts, and revisions.'
} finally {
    foreach ($pending in $checks.Pending.Values) { $pending.Shell.Dispose() }
    if ($checks.Pool) { $checks.Pool.Dispose() }
    if (Test-Path -LiteralPath $root -PathType Container) {
        $resolved = (Resolve-Path -LiteralPath $root).Path
        if ($resolved -ine $root -or (Split-Path -Parent $resolved) -ine $parent -or
            $resolved -notmatch '\\GuardSignatureFixture-[0-9a-f]{32}$') { throw 'Unexpected signature fixture cleanup path.' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
