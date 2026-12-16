# Exercise actual publication code, including pre-launch rejection vs a post-launch shutdown receipt.
$ErrorActionPreference='Stop'
$kind=Add-Type -PassThru -Path (Join-Path $PSScriptRoot 'StudioCliRun.cs')
$construct=$kind.GetMethod('FromEnvironment',[Reflection.BindingFlags]'Static,NonPublic')
$publish=$kind.GetMethod('TryPublishReason',[Reflection.BindingFlags]'Instance,NonPublic')
foreach($st in 'Confirmed','Unconfirmed','NotAttempted'){
    $d=Join-Path ([IO.Path]::GetTempPath()) ('studio-claude-guard-review-'+[guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($d)
    $env:CLAUDE_GUARD_STUDIO_RUN_DIR=$d; $run=$construct.Invoke($null,$null)
    try{
        if(!$publish.Invoke($run,@($false,$st,[int]1,'policy'))){throw 'publication failed'}
        $v=Get-Content -Raw (Join-Path $d 'outcome.json') | ConvertFrom-Json
        if($v.shutdown -cne $st -or $v.ok -ne $false -or $v.exitCode -ne 1){throw 'Wrong outcome'}
        if($st -eq 'NotAttempted'){if($v.schema -ne 2 -or $v.reason -cne 'policy'){throw 'Reason lost'}}
        elseif($v.schema -ne 1 -or $v.PSObject.Properties.Name -contains 'reason'){throw 'Incompatible post-launch outcome'}
        "PASS native publisher: $st, schema $($v.schema)"
    }finally{
        $run.Dispose()
        $created = Get-Item -LiteralPath $d
        if($created.Parent.FullName.TrimEnd('\') -ine [IO.Path]::GetTempPath().TrimEnd('\') -or
           $created.FullName -notmatch '^[A-Za-z]:\\.+\\studio-claude-guard-review-[a-f0-9]{32}$' -or
           $created.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected publisher fixture path.'}
        foreach($name in 'guard.claim','outcome.json'){
            $fixtureFile=Join-Path $d $name
            if(Test-Path -LiteralPath $fixtureFile -PathType Leaf){Remove-Item -LiteralPath $fixtureFile -Force}
        }
        [IO.Directory]::Delete($created.FullName,$false)
    }
}
