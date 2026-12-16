# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
#Requires -PSEdition Desktop
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [string]$ScreenshotDirectory
)
$ErrorActionPreference = 'Stop'
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'Use a fresh powershell.exe -STA process.' }
$gui = Join-Path $BuildDirectory 'ClaudeGuardNative-2.1.2.16-x64.exe'
$console = Join-Path $BuildDirectory 'ClaudeGuardNativeConsole-2.1.2.16-x64.exe'
if ($ScreenshotDirectory) {
    $ScreenshotDirectory = [IO.Path]::GetFullPath($ScreenshotDirectory)
    $null = [IO.Directory]::CreateDirectory($ScreenshotDirectory)
}
# Read the GUI as an assembly. Do not call Main, Show, ShowDialog, or any live Guard command.
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $gui).Path)
. (Join-Path $PSScriptRoot 'SwissUiFixture.ps1')
$instance = [Reflection.BindingFlags]'Instance,NonPublic,Public'
$static = [Reflection.BindingFlags]'Static,NonPublic'
$read = $assembly.GetType('ClaudeGuardNative.GuardEngine').GetMethod('ReadResult', $static)
$script:checks = 0
$script:layouts = 0
function Assert-Ui([bool]$Test, [string]$Reason) {
    if (!$Test) { throw "FAIL $Reason" }
    $script:checks++
}
function Get-EmbeddedHash([Reflection.Assembly]$Package,[string]$Name) {
    $stream = $Package.GetManifestResourceStream($Name)
    if (!$stream) { throw "Missing embedded resource $Name." }
    try { (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
    finally { $stream.Dispose() }
}
$manifest = Get-Content -LiteralPath (Join-Path $BuildDirectory 'SHA256SUMS.txt') -Encoding Ascii
foreach ($file in $gui,$console) {
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    Assert-Ui ($manifest -ccontains "$hash  $([IO.Path]::GetFileName($file))") "Checksum of $file"
}
$companion = [Reflection.Assembly]::ReflectionOnlyLoadFrom((Resolve-Path -LiteralPath $console).Path)
foreach ($resource in 'GuardConsentBuild','NativeGuard.ps1','NetworkCore.ps1','NativeSession.ps1','NativeDns.ps1','Theme.xaml') {
    Assert-Ui ((Get-EmbeddedHash $assembly $resource) -ceq (Get-EmbeddedHash $companion $resource)) "Paired resource $resource"
}
function Get-Field($Owner, [string]$Name) {
    $field = $Owner.GetType().GetField($Name, $instance)
    if (!$field) { throw "Missing field $Name on $($Owner.GetType().Name)" }
    return ,$field.GetValue($Owner)
}
function Set-Field($Owner, [string]$Name, $Value) {
    $Owner.GetType().GetField($Name, $instance).SetValue($Owner, $Value)
}
function Invoke-UiMethod($Owner, [string]$Name, [object[]]$Values = @()) {
    $method = $Owner.GetType().GetMethod($Name, $instance)
    $result = $method.Invoke($Owner, $Values)
    if ($method.ReturnType -ne [void]) { return ,$result }
}
function Invoke-UiClick($Button) {
    $Button.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
}
function Set-Page([int]$Index) { Invoke-UiMethod $window 'SelectTab' ([object[]]@($Index)) }
function Assert-Navigation([Windows.Input.Key]$Key,[string]$Modifiers,$Expected,[bool]$Handled = $true) {
    $keys = [Enum]::Parse([Windows.Input.ModifierKeys], $Modifiers)
    $used = Invoke-UiMethod $window 'NavigateByKey' ([object[]]@($Key,$keys))
    Assert-Ui ($used -eq $Handled -and (Get-Field $window 'pageHost').Content -eq $Expected) "$Modifiers $Key navigation"
}
function Set-UiLanguage([string]$Code) {
    $button = Get-Field $window $(if ($Code -eq 'zh') { 'langZhBtn' } else { 'langEnBtn' })
    $button.IsChecked = $true
    Assert-Ui ($ui.Preferences.Language -ceq $Code) "The selected language is $Code."
}
function New-Result([hashtable]$Changes) {
    $values = @{
        Ok = $true; Ready = $true; CanConfigure = $true; CanRepair = $false; ExitCode = 0
        Route = 'VPN route verified'; VpnName = 'Studio TUN'; ProxyIssue = 'None'
        Firewall = 'Effective blocks verified'; BlockedAdapterCount = 3
        DesktopReady = $true; CliReady = $true; CliDiscovery = 'Verified'; Claude = 'Desktop verified'
        ExitStatus = 'Verified'; ExitIp = '203.0.113.42'; ExitMaskedIp = '203.0.*.*'
        ExitCountry = 'JP'; ExitColo = 'NRT'; ExitProbeAttempts = 1
        TimeZoneStatus = 'Matched'; WindowsTimeZone = 'Tokyo Standard Time'; ExitTimeZone = 'Tokyo Standard Time'
        RegionalStatus = 'Allowed'; WindowsDisplayLanguage = 'en-US'; WindowsUiResourceLanguage = 'en-US'
        WindowsHomeLocation = 'JP'; RunningClaudeCount = 0; RefreshTaskState = 'Ready'; DesktopAutoStartChecked = $true
        Message = 'The verified local route, firewall rules, and public IPv4 exit are ready for a guarded launch.'
    }
    foreach ($key in $Changes.Keys) { $values[$key] = $Changes[$key] }
    if ($values.ExitStatus -ne 'Verified') {
        if (!$Changes.ContainsKey('TimeZoneStatus')) {
            $values.TimeZoneStatus = ''; $values.WindowsTimeZone = ''; $values.ExitTimeZone = ''
        }
        if ($values.ExitStatus -ne 'Policy mismatch') {
            $values.ExitIp = ''; $values.ExitMaskedIp = ''; $values.ExitCountry = ''; $values.ExitColo = ''
        }
    }
    $read.Invoke($null, [Management.Automation.PSObject[]]@([pscustomobject]$values))
}
function Set-Snapshot($Result, [string]$Mode = '', [bool]$Companion = $true) {
    $ui.Data.ConsolePath = if ($Companion) { $console } else { $null }
    Set-Field $window 'activeMode' $(if ($Mode) { $Mode } else { $null })
    Set-Field $window 'lastResult' $Result
    Invoke-UiMethod $window 'SyncVisualState'
}
function Assert-ProtectionLogo([string]$Expected) {
    $state = Get-Field $window 'displayedIcon'
    $source = (Get-Field $window 'logoSources')[[int]$state]
    $tray = Get-Field $window 'tray'
    $trayName = @{Ready='trayIconOk';Warning='trayIconWarn';Blocked='trayIconBlocked'}[$Expected]
    Assert-Ui ($state.ToString() -ceq $Expected -and
        [object]::ReferenceEquals($source,(Get-Field $window 'titleMark').Source) -and
        [object]::ReferenceEquals($source,$window.Icon) -and
        $tray.Icon.Handle -eq (Get-Field $window $trayName).Handle -and
        (Get-Field $window 'smallIcons')[[int]$state].Handle -ne [IntPtr]::Zero) "Matching $Expected header, window and tray logos."
    $button = $window.TaskbarItemInfo
    $progress = @{Ready='None'; Warning='Paused'; Blocked='Error'}[$Expected]
    Assert-Ui ($null -ne $button -and $button.ProgressState.ToString() -ceq $progress -and
        $button.ProgressValue -eq [int]($Expected -ne 'Ready')) "Taskbar progress reflects $Expected."
    if ($Expected -eq 'Ready') {
        Assert-Ui ($null -eq $button.Overlay) 'A healthy taskbar button has no alert badge.'
    } else {
        $badge = $button.Overlay
        $color = $badge.Drawing.Children[0].Brush.Color
        $ink = $badge.Drawing.Children[1].Brush.Color
        Assert-Ui ($badge.IsFrozen -and $badge.Drawing.Children.Count -eq 3 -and
            $(if ($Expected -eq 'Blocked') { $color.R -gt 175 -and $color.G -lt 90 -and $ink.G -gt 180 }
              else { $color.R -gt 210 -and $color.G -gt 120 -and $color.B -lt 80 -and $ink.R -lt 100 })) "Distinct $Expected taskbar exclamation badge."
    }
    $bitmap = $tray.Icon.ToBitmap()
    try {
        $tile = $bitmap.GetPixel(16,4)
        $glyph = $bitmap.GetPixel(24,11)
        switch ($Expected) {
            'Ready' { $ok = $tile.R -lt 60 -and $tile.G -lt 60 -and $bitmap.GetPixel(22,16).G -gt 135 }
            'Warning' { $ok = $tile.R -gt 210 -and $tile.G -gt 120 -and $tile.B -lt 80 -and $glyph.R -lt 100 }
            'Blocked' { $ok = $tile.R -gt 175 -and $tile.G -lt 90 -and $glyph.G -gt 180 }
        }
        Assert-Ui $ok "The $Expected tile and symbol are distinguishable at native tray size."
    } finally { $bitmap.Dispose() }
}
function Assert-Snapshot([string]$Name, $Result, [string]$Headline, [string]$Readings,
        [string]$Actions, [string]$Tone, [string]$Mode = '', [bool]$Companion = $true) {
    Set-Snapshot $Result $Mode $Companion
    $title = (Get-Field $overview 'headline').Text
    $observed = @(foreach ($cell in (Get-Field $overview 'cells')) { (Get-Field $cell 'value').Text }) -join '|'
    $enabled = @(foreach ($key in 'checkBtn','stopClaudeBtn','configureBtn','openCliBtn','openDesktopBtn') {
        [int](Get-Field $overview $key).IsEnabled
    }) -join ''
    $trayEnabled = @(foreach ($key in 'trayCheckItem','trayStopClaudeItem','trayOpenCliItem','trayOpenDesktopItem') {
        [int](Get-Field $window $key).Enabled
    }) -join ''
    $actualTone = $overview.GetType().GetProperty('StatusTone', $instance).GetValue($overview, $null)
    $tray = Get-Field $window 'tray'
    Assert-Ui ($title -like $Headline) "$Name headline [$title] expected [$Headline]"
    Assert-Ui ($observed -ceq $Readings) "$Name checks [$observed] expected [$Readings]"
    Assert-Ui ($enabled -ceq $Actions) "$Name actions [$enabled] expected [$Actions]"
    Assert-Ui ($trayEnabled -ceq $Actions.Remove(2, 1)) "$Name tray actions [$trayEnabled]"
    Assert-Ui ((Get-Field $window 'trayOpenDesktopItem').Text -ceq (Get-Field $overview 'openDesktopBtn').Content -and
        (Get-Field $window 'trayOpenCliItem').Text -ceq (Get-Field $overview 'openCliBtn').Content) "$Name matching tray labels."
    Assert-Ui ($actualTone.ToString() -ceq $Tone) "$Name tone [$actualTone]"
    Assert-Ui ($tray.Text.Contains((Get-Field $overview 'statusChipText').Text) -and !$tray.Visible) "$Name tray text and isolation"
    Write-Output "PASS $Name"
}
function Save-WpfImage($Root, [int]$Width, [int]$Height, [double]$Scale, [string]$Name) {
    if (!$ScreenshotDirectory -or !$Name) { return }
    $bitmap = [Windows.Media.Imaging.RenderTargetBitmap]::new([int]($Width*$Scale), [int]($Height*$Scale),
        96*$Scale, 96*$Scale, [Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($Root)
    $encoder = [Windows.Media.Imaging.PngBitmapEncoder]::new()
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $stream = [IO.File]::Create((Join-Path $ScreenshotDirectory "$Name.png"))
    try { $encoder.Save($stream) } finally { $stream.Dispose() }
}
function Test-Layout([int]$Width, [int]$Height, [double]$Scale, [string]$Name = '') {
    $root = $window.Content
    [Windows.Media.VisualTreeHelper]::SetRootDpi($root, [Windows.DpiScale]::new($Scale, $Scale))
    # Apply deferred content/template updates (e.g. after changing languages) before measuring.
    $null = $root.Dispatcher.Invoke([Windows.Threading.DispatcherPriority]::ContextIdle, [Action]{})
    $root.Measure([Windows.Size]::new($Width, $Height))
    $root.Arrange([Windows.Rect]::new(0, 0, $Width, $Height))
    $root.UpdateLayout()
    Assert-Ui (!$window.IsLoaded -and !$window.IsVisible) 'The WPF window was never loaded or displayed.'
    Assert-Ui ([Windows.Media.VisualTreeHelper]::GetDpi($root).DpiScaleX -eq $Scale) "$Name logical DPI"
    Save-WpfImage $root $Width $Height $Scale $Name
    $stack = [Collections.Generic.Stack[Windows.DependencyObject]]::new()
    $stack.Push($root)
    while ($stack.Count) {
        $element = $stack.Pop()
        if ($element -is [Windows.UIElement] -and $element.Visibility -ne 'Visible') { continue }
        if ($element -is [Windows.Controls.TextBlock] -or $element -is [Windows.Controls.Primitives.ButtonBase]) {
            $clip = [Windows.Controls.Primitives.LayoutInformation]::GetLayoutClip($element)
            if ($clip -and ($clip.Bounds.Width + 1 -lt $element.ActualWidth -or $clip.Bounds.Height + 1 -lt $element.ActualHeight)) {
                throw "Clipped at $Name $Width x $Height ($Scale) [$($element.Text)$($element.Content)] actual $($element.RenderSize) clip $($clip.Bounds)"
            }
            if ($element -is [Windows.Controls.Primitives.ButtonBase] -and $element.IsEnabled -and $element.Focusable) {
                Assert-Ui ($null -ne $element.FocusVisualStyle) "$Name keyboard focus for $($element.Content)"
            }
        }
        for ($i=0; $i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($element); $i++) {
            $stack.Push([Windows.Media.VisualTreeHelper]::GetChild($element, $i))
        }
    }
    if ((Get-Field $window 'pageHost').Content -eq $overview) {
        foreach ($key in 'openDesktopBtn','openCliBtn','configureBtn','stopClaudeBtn') {
            $button = Get-Field $overview $key
            if ($button.Visibility -ne 'Visible') { continue }
            $pos = $button.TranslatePoint([Windows.Point]::new(0, 0), $root)
            Assert-Ui ($pos.X -ge 0 -and $pos.Y -gt 60 -and $button.ActualWidth -gt 0 -and
                $pos.X + $button.ActualWidth -le $Width+1 -and $pos.Y + $button.ActualHeight -le $Height+1) "$Name pinned $key"
        }
    }
    $script:layouts++
}
function Test-CompactScrolling([int]$Index) {
    $root = $window.Content
    $page = (Get-Field $window 'pageHost').Content
    $scroll = $page.Children | Where-Object { $_ -is [Windows.Controls.ScrollViewer] } | Select-Object -First 1
    $fixed = Get-Field $page (@('openDesktopBtn','saveBtn','quarantineBtn','limitationsBtn')[$Index])
    $last = Get-Field $page (@('showFullIpToggle','testBtn','restoreBtn','exportDiagBtn')[$Index])
    $origin = [Windows.Point]::new(0,0)
    $before = $fixed.TranslatePoint($origin, $root)
    $scroll.ScrollToBottom()
    $root.UpdateLayout()
    $null = $root.Dispatcher.Invoke([Windows.Threading.DispatcherPriority]::ContextIdle, [Action]{})
    $after = $fixed.TranslatePoint($origin, $root)
    $pos = $last.TranslatePoint($origin, $scroll)
    Assert-Ui ($before.Y -eq $after.Y -and $after.Y -gt 60 -and $after.X -ge 0 -and
        $after.X + $fixed.ActualWidth -le $root.ActualWidth+1 -and $after.Y + $fixed.ActualHeight -le $root.ActualHeight+1) "Page $Index keeps its footer accessible."
    Assert-Ui ($last.ActualWidth -gt 0 -and $pos.Y -ge -1 -and $pos.X -ge -1 -and
        $pos.Y + $last.ActualHeight -le $scroll.ActualHeight+1 -and $pos.X + $last.ActualWidth -le $scroll.ActualWidth+1 -and
        [Math]::Abs($scroll.ScrollableHeight - $scroll.VerticalOffset) -le 1) "Page $Index can scroll to the final control."
    $scroll.ScrollToTop()
    $root.UpdateLayout()
}
function Test-PrivacyWarningLayout($Result) {
    $yaml = @'
mode: global
allow-lan: true
ipv6: false
dns:
  enable: true
  ipv6: false
  nameserver: ['https://192.0.2.53/dns-query#FixtureAlternate']
tun:
  enable: true
  auto-route: true
  strict-route: true
  dns-mode: hijack
  dns-hijack: ['any:53']
'@
    $privacyType = $assembly.GetType('ClaudeGuardNative.NetworkPrivacyCheck', $true)
    $reading = $privacyType.GetMethod('Inspect', $static).Invoke($null, [object[]]@($yaml))
    Assert-Ui ($privacyType.GetProperty('Code', $instance).GetValue($reading, $null) -eq 'Review') 'Offline YAML produces a real DNS review result.'
    $arguments = [object[]]::new(2)
    $arguments[0] = $reading.PSObject.BaseObject
    $arguments[1] = [DateTime]::UtcNow
    Invoke-UiMethod $overview 'PresentPrivacyReading' $arguments
    try {
        Set-Page 0
        Set-Snapshot $Result
        $scroll = $overview.Children | Where-Object { $_ -is [Windows.Controls.ScrollViewer] } | Select-Object -First 1
        $banner = Get-Field $overview 'privacySummary'
        $headline = Get-Field $overview 'headline'
        $diagnostics = Get-Field $overview 'diagnosticText'
        $origin = [Windows.Point]::new(0, 0)
        foreach ($language in 'en','zh') {
            Set-UiLanguage $language
            foreach ($scale in 1.0,1.5,2.0) {
                $scroll.ScrollToTop()
                $file = if ($scale -eq 1.5) { "PrivacyWarning-Compact150-$language" } else { '' }
                Test-Layout 800 440 $scale $file
                $warningPosition = $banner.TranslatePoint($origin, $scroll)
                $headlinePosition = $headline.TranslatePoint($origin, $scroll)
                Assert-Ui ($banner.Visibility -eq 'Visible' -and $banner.ActualWidth -gt 0 -and $banner.ActualHeight -gt 0 -and
                    $warningPosition.X -ge -1 -and $warningPosition.Y -ge -1 -and $scroll.VerticalOffset -le 1 -and
                    $warningPosition.X + $banner.ActualWidth -le $scroll.ViewportWidth + 1 -and
                    $warningPosition.Y + $banner.ActualHeight -le $scroll.ViewportHeight + 1 -and
                    $warningPosition.Y + $banner.ActualHeight -le $headlinePosition.Y + 1) "Privacy warning is fully visible above the headline at $language $scale."
            }
            $summary = if ($language -eq 'zh') { '请核对 FlClash 的 DNS 设置' } else { 'Review FlClash DNS settings' }
            $tcp = if ($language -eq 'zh') { 'TCP 53 端口的拦截规则' } else { 'TCP port 53 interception entry is absent' }
            $route = if ($language -eq 'zh') { 'GLOBAL 以外' } else { 'other than GLOBAL' }
            Assert-Ui ($banner.Text -ceq $summary -and $banner.Foreground -eq $window.FindResource('WarnBrush') -and
                $diagnostics.Text.Contains($tcp) -and $diagnostics.Text.Contains($route) -and !$diagnostics.Text.Contains('FixtureAlternate')) `
                "Privacy warning and explanatory details are localized and safe in $language."
        }
    } finally {
        $arguments[0] = $null
        Invoke-UiMethod $overview 'PresentPrivacyReading' $arguments
    }
    Assert-Ui (!(Get-Field $overview 'privacyReadingPending') -and !$window.IsLoaded) 'Warning layout uses fixture data without an active window or local read.'
}
function Wait-TripLog {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (!$refreshLog.IsEnabled -and $clock.ElapsedMilliseconds -lt 5000) {
        $null = $window.Dispatcher.Invoke([Windows.Threading.DispatcherPriority]::ContextIdle,[Action]{})
    }
    Assert-Ui ($refreshLog.IsEnabled -and $logPanel.Visibility -eq 'Visible' -and $logText.IsReadOnly) 'The detached history read finished in a read-only panel.'
}
function Wait-PolicyProbe($Page) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ((Get-Field $Page 'testing') -and $clock.ElapsedMilliseconds -lt 5000) {
        $null = $Page.Dispatcher.Invoke([Windows.Threading.DispatcherPriority]::Background,[Action]{})
    }
    Assert-Ui (!(Get-Field $Page 'testing') -and (Get-Field $Page 'saveBtn').IsEnabled -and
        (Get-Field $Page 'testBtn').IsEnabled) 'The simulated probe completed and restored the controls.'
}
function Test-PolicyEditor {
    # Detached editor, with no PolicySaved handler that could request a Windows check.
    $data = [SwissFixtureData]::new()
    $ctor = $policy.GetType().GetConstructors($instance) | Where-Object { $_.GetParameters().Length -eq 3 }
    $editor = $ctor.Invoke([object[]]@($data.Read, $data.Check, $data.Save))
    $probe = Get-Field $editor 'testBtn'
    $save = Get-Field $editor 'saveBtn'
    $add = Get-Field $editor 'addIpBtn'
    $title = Get-Field $editor 'probeTitle'
    $detail = Get-Field $editor 'probeDetail'
    $show = Get-Field $editor 'showFullIpToggle'
    $interval = Get-Field $editor 'intervalBox'
    $countries = Get-Field $editor 'countriesBox'
    $interval.Text = 'invalid'
    Invoke-UiClick $probe
    Assert-Ui ($data.Probes -eq 0 -and $title.Text -eq 'Invalid policy input' -and !$add.IsEnabled) "Invalid interval must prevent probe, got [$($title.Text)] and $($data.Probes) calls."
    $interval.Text = '14'
    $clamped = Invoke-UiMethod $editor 'BuildDraftPolicy'
    Assert-Ui ($clamped.MonitorIntervalSeconds -eq 15) 'The existing validation clamps short intervals to 15 seconds.'
    $interval.Text = '45'
    Invoke-UiClick $probe
    Assert-Ui (!$save.IsEnabled -and !$probe.IsEnabled -and !$add.IsEnabled) 'A probe cannot be started twice.'
    $countries.Text = 'JP, DE'
    Wait-PolicyProbe $editor
    Assert-Ui ($data.Probes -eq 1 -and $title.Text -eq 'Unsaved changes' -and !$add.IsEnabled) 'An earlier draft cannot validate later edits.'
    Invoke-UiClick $probe
    Wait-PolicyProbe $editor
    Assert-Ui ($title.Text.Contains('203.0.*.*') -and $detail.Text.Contains('203.0.*.*') -and $add.IsEnabled) 'Both the probe title and diagnostic mask the IPv4 result.'
    $show.IsChecked = $true
    Set-UiLanguage 'zh'
    Invoke-UiMethod $editor 'ApplyLocalization'
    Invoke-UiMethod $editor 'LoadCurrentPolicy'
    Assert-Ui ($title.Text.Contains('203.0.113.42') -and $detail.Text.Contains('203.0.113.42') -and $countries.Text -eq 'JP, DE') 'Language and page refresh retain a matching probe and the unsaved draft.'
    $show.IsChecked = $false
    Set-UiLanguage 'en'
    Invoke-UiMethod $editor 'ApplyLocalization'
    $data.Probe.Ip = '192.0.2.11'
    $data.Probe.MaskedIp = '192.0.*.*'
    $data.Probe.Message = 'Rejected 192.0.2.11'
    $data.Probe.PolicyAllowed = $false
    Invoke-UiClick $probe
    Wait-PolicyProbe $editor
    Assert-Ui ($title.Text.StartsWith('Blocked') -and !$detail.Text.Contains('192.0.2.11') -and $add.IsEnabled) 'A reachable but rejected exit can be added explicitly.'
    Invoke-UiClick $add
    Assert-Ui ((Get-Field $editor 'rawIpv4Input').Contains('192.0.2.11') -and !$add.IsEnabled -and
        !(Get-Field $editor 'ipv4Box').Text.Contains('192.0.2.11')) 'Adding a measured address preserves masking and invalidates the old decision.'
    # Validate outside the click first so regression failures cannot open an error prompt.
    $interval.Text = '14'
    $draft = Invoke-UiMethod $editor 'BuildDraftPolicy'
    Assert-Ui ($draft.Enabled -and $draft.AllowedCountries.Length -eq 2 -and $draft.AllowedIpv4s.Length -eq 3) 'The draft passes production validation.'
    Invoke-UiClick $save
    Assert-Ui ($data.Saves -eq 1 -and $data.Policy.Policy.AllowedIpv4s -contains '192.0.2.11' -and
        $interval.Text -eq '15' -and $title.Text -eq 'Policy saved') 'Save persists once and renders the validated values.'
    Invoke-UiClick $probe
    Wait-PolicyProbe $editor
    $data.Policy.Policy.AllowedCountries = [string[]]@('JP')
    Invoke-UiMethod $editor 'LoadCurrentPolicy'
    Assert-Ui (!$add.IsEnabled -and !$title.Text.StartsWith('Blocked') -and $countries.Text -eq 'JP') 'A changed stored policy invalidates its old result.'
    Invoke-UiClick (Get-Field $editor 'resetBtn')
    Assert-Ui (!$add.IsEnabled -and $countries.Text.Length -eq 0 -and $data.Saves -eq 1) 'Reset only changes the draft.'
}

function New-DialogFixture([string]$Kind,[string]$Language) {
    $zh = $Language -eq 'zh'
    if ($Kind -eq 'RegionSettings') {
        $type = $assembly.GetType('ClaudeGuardNative.RegionalSettingsWindow')
        $form = $type.GetConstructor($instance, $null, [type[]]@([string]), $null).Invoke([object[]]@('D:\Fixtures\Browser.exe'))
        $null = (Get-Field $form 'keyboards').Handle
        $model = [Activator]::CreateInstance($type.GetNestedType('RegionalSnapshot', $instance), $true)
        $choice = $type.GetNestedType('KeyboardChoice', $instance).GetConstructors($instance)[0]
        $options = Get-Field $model 'Keyboards'
        $defaultLabel = if ($zh) { '让 Windows 从语言列表中选择' } else { 'Let Windows choose from the language list' }
        $options.Add($choice.Invoke([object[]]@('', $defaultLabel)))
        $options.Add($choice.Invoke([object[]]@('0411:00000411','Japanese  (0411:00000411)')))
        Set-Field $model 'Override' ''
        $lines = if ($zh) {
            '国家或地区 (GeoID)   122','Windows 显示语言设置   zh-SG','Windows 界面资源语言（可能为回退语言）   zh-SG',
            'Windows 国家或地区   JP','区域格式   日本语  (ja-JP)','日期和时间格式   yyyy/MM/dd  H:mm',
            '时区   (UTC+09:00) 大阪、札幌、东京','首选语言   ja, zh-Hans-SG, en-US',
            "默认输入法覆盖   $defaultLabel",'Windows 默认键盘语言   ja-JP'
        } else {
            'Country or region (GeoID)   122','Configured Windows display language   zh-SG',
            'Windows UI resource language (fallback possible)   zh-SG','Windows country or region   JP',
            'Regional format   Japanese (ja-JP)','Date and time pattern   yyyy/MM/dd  H:mm',
            'Time zone   (UTC+09:00) Osaka, Sapporo, Tokyo','Preferred languages   ja, zh-Hans-SG, en-US',
            "Default input override   $defaultLabel",'Windows default keyboard language   ja-JP'
        }
        Set-Field $model 'Summary' ($lines -join [Environment]::NewLine)
        Set-Field $model 'Message' $(if ($zh) { '已读取当前 Windows 设置。' } else { 'Current Windows settings loaded.' })
        Invoke-UiMethod $form 'PresentSnapshot' ([object[]]@($model))
        Assert-Ui (!(Get-Field $form 'apply').Enabled) 'Unchanged keyboard cannot be applied.'
        (Get-Field $form 'keyboards').SelectedIndex = 1
        Assert-Ui ((Get-Field $form 'apply').Enabled) 'A changed selection enables the existing action without applying it.'
        (Get-Field $form 'keyboards').SelectedIndex = 0
    } else {
        $form = [Activator]::CreateInstance($assembly.GetType('ClaudeGuardNative.DnsSettingsWindow'), $true)
        $null = (Get-Field $form 'resolvers').Handle
        $rows = [Collections.ObjectModel.Collection[Management.Automation.PSObject]]::new()
        $rows.Add([pscustomobject]@{Kind='Resolver'; Address='192.0.2.53'; Interfaces='Studio TUN'
            Template='https://resolver.example/dns-query'; AutoUpgrade=$false; AllowFallback=$false})
        Invoke-UiMethod $form 'PresentResolvers' ([object[]]@($rows,$null))
        Assert-Ui (!(Get-Field $form 'apply').Enabled -and !(Get-Field $form 'restore').Enabled) 'No DNS action before selection.'
        $rows.Add([pscustomobject]@{Kind='Backup';Address='192.0.2.53'})
        Invoke-UiMethod $form 'PresentResolvers' ([object[]]@($rows,'192.0.2.53'))
        Assert-Ui (!(Get-Field $form 'apply').Enabled -and (Get-Field $form 'restore').Enabled) 'A backup enables restore only.'
        $rows.RemoveAt(1)
        Invoke-UiMethod $form 'PresentResolvers' ([object[]]@($rows,'192.0.2.53'))
        Assert-Ui ((Get-Field $form 'apply').Enabled -and !(Get-Field $form 'restore').Enabled) 'An eligible selected resolver may be applied.'
    }
    return ,$form
}

function Test-DialogLayout([string]$Kind,[string]$Language,[double]$Scale) {
    $form = New-DialogFixture $Kind $Language
    if ($null -eq $form) { throw "No form created for $Kind" }
    if ($form -isnot [Windows.Forms.Form]) { throw "Unexpected output for $Kind [$($form.GetType())] $form" }
    try {
        # The hidden form never gets a Shown event. Only its client controls are rendered.
        $panel = $form.Controls[0]
        $null = $form.Handle
        $graphics = $form.CreateGraphics()
        try { $hostScale = $graphics.DpiX / 96.0 } finally { $graphics.Dispose() }
        $initial = [Drawing.Size]::new(666, $(if ($Kind -eq 'RegionSettings') { 480 } else { 426 }))
        Assert-Ui ([Math]::Abs($form.ClientSize.Width - $initial.Width * $hostScale) -le 1 -and
            [Math]::Abs($form.ClientSize.Height - $initial.Height * $hostScale) -le 1) "$Kind did not adapt its initial size to $hostScale ($($form.ClientSize))."
        # The host may already use high DPI. Scale relative to that, including the heading.
        $ratio = [single]($Scale / $hostScale)
        if ($ratio -ne 1) {
            $heading = $panel.GetControlFromPosition(0,0)
            $form.AutoScaleMode = 'None'
            $form.SuspendLayout()
            $form.Font = [Drawing.Font]::new($form.Font.FontFamily, [single]($form.Font.Size * $ratio))
            $heading.Font = [Drawing.Font]::new($heading.Font.FontFamily, [single]($heading.Font.Size * $ratio), $heading.Font.Style)
            $form.Scale([Drawing.SizeF]::new($ratio, $ratio))
            $form.ResumeLayout($true)
        }
        $stack = [Collections.Generic.Stack[Windows.Forms.Control]]::new()
        $stack.Push($panel)
        $buttons = @()
        while ($stack.Count) {
            $control = $stack.Pop()
            $null = $control.Handle
            if ($control -is [Windows.Forms.Button]) { $buttons += $control }
            if ($control -is [Windows.Forms.ComboBox]) {
                $selectorControl = $control
                $script:choicePainted = $false
                $control.add_DrawItem({param($source,$item) if ($item.Index -eq $source.SelectedIndex) { $script:choicePainted = $true } })
                Assert-Ui ($control.SelectedIndex -eq 0 -and $control.Text.Length -gt 0) "$Kind selected item is present."
            }
            for ($i = $control.Controls.Count - 1; $i -ge 0; $i--) { $stack.Push($control.Controls[$i]) }
        }
        foreach ($size in @($initial, [Drawing.Size]::new(800,440), [Drawing.Size]::new(1040,684))) {
            $form.ClientSize = [Drawing.Size]::new([int]($size.Width*$Scale),[int]($size.Height*$Scale))
            $form.PerformLayout()
            $panel.PerformLayout()
            Assert-Ui (!$form.Visible) "$Kind remained hidden."
            foreach ($button in $buttons) {
                $point = $panel.PointToClient($button.PointToScreen([Drawing.Point]::Empty))
                Assert-Ui ($button.TabStop -and $point.X -ge 0 -and $point.Y -ge 0 -and
                    $point.X+$button.Width -le $panel.Width+1 -and $point.Y+$button.Height -le $panel.Height+1) "$Kind $Scale $size unreachable [$($button.Text)] at $point $($button.Size) within $($panel.Size)"
            }
            if ($ScreenshotDirectory -and (($size.Width -eq $initial.Width -and $Scale -in 1,2) -or ($size.Width -eq 800 -and $Scale -eq 1.5))) {
                $suffix = if ($Scale -eq 1) { '' } elseif ($Scale -eq 2) { '-200' } else { '-Compact150' }
                # Native combo boxes skip WM_PRINT on an invisible Form. A detached control
                # tree is paintable without displaying a top-level window or raising Shown.
                $surface = [Windows.Forms.Panel]::new()
                $surface.Size = $panel.Size
                $surface.Font = $form.Font
                $surface.BackColor = $form.BackColor
                $surface.ForeColor = $form.ForeColor
                $surface.Controls.Add($panel)
                $surface.CreateControl()
                $surface.PerformLayout()
                $image = [Drawing.Bitmap]::new($panel.Width, $panel.Height, [Drawing.Imaging.PixelFormat]::Format24bppRgb)
                try {
                    $panel.DrawToBitmap($image, [Drawing.Rectangle]::new(0,0,$panel.Width,$panel.Height))
                    # WM_PRINT can omit the owner-drawn value on a hidden native combo.
                    # Run the control's own drawing callback with its actual selection.
                    if (!$script:choicePainted) {
                        $offset = $panel.PointToClient($selectorControl.PointToScreen([Drawing.Point]::Empty))
                        $width = $selectorControl.Width - [Windows.Forms.SystemInformation]::VerticalScrollBarWidth - 4
                        $bounds = [Drawing.Rectangle]::new($offset.X + 2, $offset.Y + 2, $width, $selectorControl.Height - 4)
                        $context = [Drawing.Graphics]::FromImage($image)
                        try {
                            $context.TextRenderingHint = [Drawing.Text.TextRenderingHint]::ClearTypeGridFit
                            $draw = [Windows.Forms.DrawItemEventArgs]::new($context, $selectorControl.Font, $bounds,
                                $selectorControl.SelectedIndex, [Windows.Forms.DrawItemState]::ComboBoxEdit,
                                $selectorControl.ForeColor, $selectorControl.BackColor)
                            Invoke-UiMethod $selectorControl 'OnDrawItem' ([object[]]@($draw))
                        } finally { $context.Dispose() }
                    }
                    Assert-Ui $script:choicePainted 'The real combo-box item renderer ran for this selection.'
                    $image.Save((Join-Path $ScreenshotDirectory "$Kind$suffix-$Language.png"), [Drawing.Imaging.ImageFormat]::Png)
                } finally {
                    $image.Dispose()
                    $form.Controls.Add($panel)
                    $surface.Dispose()
                }
            }
            if ($Kind -eq 'RegionSettings') {
                $summary = Get-Field $form 'overview'
                $selector = Get-Field $form 'keyboards'
                $apply = Get-Field $form 'apply'
                $rowHeights = $panel.GetRowHeights() -join ','
                Assert-Ui ($summary.Bottom -lt $selector.Top -and $selector.Width -gt 0 -and
                    $selector.Right -le $apply.Left) "$Kind $Scale $size summary $($summary.Bounds)/$($summary.MinimumSize), input $($selector.Bounds) apply $($apply.Bounds)/$($apply.MinimumSize), rows $rowHeights."
            }
            $script:layouts++
        }
    } finally { if ($form) { $form.Dispose() } }
}

Add-Type -AssemblyName System.Windows.Forms
[Windows.Forms.Application]::EnableVisualStyles()
$ui = New-SwissFixture -Assembly $assembly -ConsoleExe $console
$window = $ui.Window
$overview = Get-Field $window 'overviewPage'
$policy = Get-Field $window 'exitPolicyPage'
$hygiene = Get-Field $window 'hygienePage'
$system = Get-Field $window 'systemPage'
$when = [DateTime]::new(2026, 12, 14, 9, 42, 18, [DateTimeKind]::Local).ToUniversalTime()
$compatibility = [Func[string,string[]]]{
    param($tag)
    if ($tag -eq 'zh-Hans-SG') { return ,([string[]]@($tag, 'zh-SG')) }
    return ,([string[]]@($tag))
}
$region = [ClaudeGuardNative.WindowsStartupRegion]::EvaluateConfiguration('zh-SG', $true, 'zh-Hans-SG', $false,
    @('ja','zh-Hans-SG','en-US'), @('zh-SG','en-US'), $compatibility, 'JP')
Assert-Ui ($region.Status -ceq 'Allowed') 'The exact Singapore Chinese fixture must be accepted.'
$adapter = New-Result @{
    Ready = $false; Firewall = 'Setup required'; FirewallSetupReason = 'AdapterChanged'
    RegionalStatus = $region.Status; WindowsDisplayLanguage = $region.WindowsDisplayLanguage
    WindowsUiResourceLanguage = $region.WindowsUiResourceLanguage; WindowsHomeLocation = $region.WindowsHomeLocation
    RegionalMessage = $region.EnglishMessage; ExitStatus = 'Not checked'
    Message = 'The VPN changed. Confirm firewall setup for the new route before launching.'
}
$ready = New-Result @{}
$review = New-Result @{Ready=$false; ExitStatus='Not checked'; Firewall='Unverified'; GuardReason='firewall-coverage';
    Message='The recorded Windows Firewall rules no longer cover every required application and interface.'}
$desktop = New-Result @{Ready=$false; RunningClaudeCount=4; VerifiedDesktopSession=$true; CanConfigure=$false; Claude='Already running'}
$studio = New-Result @{RunningClaudeCount=2; VerifiedStudioOnly=$true; CanConfigure=$false; Claude='Already running'}
$busy = New-Result @{Ok=$false; Ready=$false; GuardReason='capacity'; Route='Not checked'; ExitStatus='Not checked'
    Firewall='Unverified'; CanConfigure=$false; DesktopReady=$false; CliReady=$false; Claude='Not checked'}
$unknown = New-Result @{Ready=$false; RunningClaudeCount=2; Claude='Already running'; CanConfigure=$false; ExitStatus='Not checked'}
$repair = New-Result @{Ready=$false; CanRepair=$true; GuardReason='firewall-coverage'; NewProgramCoverageMissing=$true
    Firewall='Repair required'; ExitStatus='Not checked'; Message='A newly discovered program requires coverage.'}
$tls = New-Result @{Ready=$false; ExitStatus='Probe failed'; ExitFailureStage='TLS'; ExitProbeAttempts=3
    ExitAttemptHistory='TLS.Timeout,TLS.Timeout,TLS.Timeout'; Message='Exit probe TLS verification failed at 203.0.113.42.'}
$proxy = New-Result @{Ready=$false; ProxyIssue='AutoDetect'; Route='Not checked'; Firewall='Unverified'
    CanConfigure=$false; ExitStatus='Not checked'; Message='Proxy conflict.'}
$blocked = New-Result @{Ready=$false; RegionalStatus='Blocked'; WindowsHomeLocation=''; ExitStatus='Not checked'
    RegionalMessage='Unsupported home region.'; Message='Unsupported home region.'}
$healthy = 'Target reached|Verified|Full tunnel verified|No conflict|Verified'
$pending = 'No active session|Not checked|Not checked|Full tunnel verified|No conflict'
try {
    Set-UiLanguage 'en'
    Test-PolicyEditor
    Assert-Navigation Tab None $overview $false
    Assert-Navigation D3 'Control,Alt' $overview $false
    Assert-Navigation Tab 'Control,Shift' $system
    Assert-Navigation Tab Control $overview
    Assert-Navigation D2 Control $policy
    Assert-Navigation D3 Control $hygiene
    Assert-Navigation D4 Control $system
    Assert-Navigation D1 Control $overview
    foreach ($item in 'navOverviewBtn','navExitBtn','navHygieneBtn','navSystemBtn','langZhBtn','langEnBtn') {
        $control = Get-Field $window $item
        Assert-Ui ($control.Focusable -and $control.FocusVisualStyle -eq $window.FindResource('GuardFocus') -and
            [Windows.Automation.AutomationProperties]::GetName($control).Length -gt 0) "$item has an accessible name and keyboard focus outline."
    }
    Invoke-UiMethod $window 'RecordCheckCompletion' ([object[]]@('Status',$adapter,$when))
    Assert-ProtectionLogo Ready
    Set-Snapshot $ready 'Status'
    Assert-ProtectionLogo Ready
    Set-Snapshot (New-Result @{ExitProbeAttempts=2; ExitAttemptHistory='TCP.Timeout,Policy.Verified'})
    Assert-ProtectionLogo Ready
    Set-Snapshot $busy
    Assert-ProtectionLogo Ready
    Set-Snapshot $repair
    Assert-ProtectionLogo Warning
    Set-Snapshot $repair 'Repair'
    Assert-ProtectionLogo Warning
    Set-Snapshot $adapter
    Assert-ProtectionLogo Blocked
    Set-Snapshot $ready 'Status'
    Assert-ProtectionLogo Blocked
    Set-Snapshot $null
    Assert-ProtectionLogo Blocked
    Set-Snapshot $ready
    Assert-ProtectionLogo Ready
    Set-Snapshot (New-Result @{Ready=$false; ExitStatus='Policy mismatch'})
    Assert-ProtectionLogo Blocked
    Set-Snapshot $ready
    # A compiled delegate can run on the background reader without a PowerShell runspace.
    # Use only fixture records and an in-memory copy target, never the real log or clipboard.
    $tripButton = Get-Field $overview 'tripLogButton'
    $trayTrip = Get-Field $window 'trayTripLogItem'
    $logPanel = Get-Field $overview 'tripLogPanel'
    $logText = Get-Field $overview 'tripLogText'
    $refreshLog = Get-Field $overview 'refreshTripLog'
    $copyLog = Get-Field $overview 'copyTripLog'
    $language = [Linq.Expressions.Expression]::Parameter([bool], 'chinese')
    $englishLog = "09:42:18  CLI  TLS timeout  203.0.113.42`r`nRoute 2s  Firewall 7s  Exit 15s`r`nShutdown confirmed"
    $localizedLog = [Linq.Expressions.Expression]::Condition($language,
        [Linq.Expressions.Expression]::Constant('09:42:18  CLI  TLS 超时  退出未确认'),
        [Linq.Expressions.Expression]::Constant($englishLog))
    $logReader = [Linq.Expressions.Expression]::Lambda([Func[bool,string]],$localizedLog,
        [Linq.Expressions.ParameterExpression[]]@($language)).Compile()
    Set-Field $overview 'readTripLog' $logReader
    Set-Field $overview 'copyLogText' ([Action[string]]{param($value) $script:copiedTrip = $value})
    Assert-Ui ($tripButton.Content -ceq 'Trip log' -and $tripButton.IsEnabled -and $trayTrip.Text -ceq 'Trip log' -and
        $logPanel.Visibility -eq 'Collapsed' -and $logText.Text.Length -eq 0) 'History is discoverable and stays closed until requested.'
    # Exercise the actual immediate event without constructing a window handle.
    $target = $window.GetType().GetField('alertTarget',$static)
    $oldTarget = $target.GetValue($null)
    try {
        $target.SetValue($null,$window)
        $null = $window.GetType().GetMethod('SignalProtectionTrip',$static).Invoke($null,$null)
        $null = $window.Dispatcher.Invoke([Windows.Threading.DispatcherPriority]::ContextIdle,[Action]{})
        Assert-ProtectionLogo Blocked
        Set-Snapshot $ready
        Assert-ProtectionLogo Blocked
        Assert-Ui ($tripButton.Content -ceq 'View trip log' -and $trayTrip.Text -ceq 'View trip log' -and
            (Get-Field $overview 'headline').Text -ceq 'Protection triggered' -and
            $logPanel.Visibility -eq 'Collapsed' -and !$logText.Text) 'A trip remains prominent without opening or reading the log.'
        Invoke-UiClick $tripButton
        Wait-TripLog
        Assert-Ui ($copyLog.IsEnabled -and $logText.Text.Contains('09:42:18  CLI  TLS timeout  203.0.*.*') -and
            $logText.Text.Contains('Route 2s  Firewall 7s  Exit 15s') -and $logText.Text.Contains('Shutdown confirmed') -and
            !$logText.Text.Contains('203.0.113.42')) 'Times, cause, proof ages and shutdown are readable without the full address.'
        Invoke-UiClick $copyLog
        Assert-Ui ($script:copiedTrip -ceq $logText.Text -and $copyLog.Content -ceq 'Copied') 'Copy uses the displayed redacted text only.'
        Test-Layout 800 440 1.5 'TripLog-en'
        Set-UiLanguage 'zh'
        Assert-Ui ($tripButton.Content -ceq '查看熔断记录' -and $trayTrip.Text -ceq '查看熔断记录' -and
            !$copyLog.IsEnabled -and $logText.Text.Contains('刷新')) 'Changing language requires an explicit new history read.'
        Invoke-UiClick $refreshLog
        Wait-TripLog
        Assert-Ui ($logText.Text.Contains('TLS 超时') -and $logText.Text.Contains('退出未确认')) 'Unknown shutdown remains explicit in Chinese.'
        Test-Layout 1040 684 1 'TripLog-zh'
        Set-UiLanguage 'en'
        Invoke-UiClick $refreshLog
        Wait-TripLog
        # Reattach the indicators as on a tray restore, still without a window handle.
        $window.TaskbarItemInfo = $null
        Invoke-UiMethod $window 'SetNativeIcons'
        Assert-ProtectionLogo Blocked
        Assert-Ui (([Windows.Interop.WindowInteropHelper]::new($window)).Handle -eq [IntPtr]::Zero) 'Taskbar checks stay detached.'
        # Simulate a fresh automatic poll, a failed manual check and another healthy poll.
        Set-Field $window 'resultVersion' (Invoke-UiMethod $window 'GetActionVersion')
        Set-Snapshot $ready
        Assert-ProtectionLogo Blocked
        Set-Field $window 'manualCheckVersion' (Get-Field $window 'tripVersion')
        Set-Field $window 'resultVersion' (Invoke-UiMethod $window 'GetActionVersion')
        Set-Field $window 'manualCheckVersion' $null
        Set-Snapshot $repair
        Assert-ProtectionLogo Blocked
        Set-Field $window 'resultVersion' (Invoke-UiMethod $window 'GetActionVersion')
        Set-Snapshot $ready
        Assert-ProtectionLogo Blocked
        Assert-Ui ($logText.Text -ceq $script:copiedTrip -and $logPanel.Visibility -eq 'Visible' -and
            $tripButton.Content -ceq 'View trip log') 'Automatic results and failed manual checks preserve the displayed trip evidence.'
        # A second trip after the manual request invalidates its otherwise healthy result.
        Set-Field $window 'manualCheckVersion' (Get-Field $window 'tripVersion')
        Set-Field $window 'resultVersion' (Invoke-UiMethod $window 'GetActionVersion')
        Set-Field $window 'manualCheckVersion' $null
        $null = $window.GetType().GetMethod('SignalProtectionTrip',$static).Invoke($null,$null)
        $null = $window.Dispatcher.Invoke([Windows.Threading.DispatcherPriority]::ContextIdle,[Action]{})
        Set-Snapshot $ready
        Assert-ProtectionLogo Blocked
        Set-Field $window 'manualCheckVersion' (Get-Field $window 'tripVersion')
        Set-Field $window 'resultVersion' (Invoke-UiMethod $window 'GetActionVersion')
        Set-Field $window 'manualCheckVersion' $null
        Assert-Ui (!$copyLog.IsEnabled -and !$logText.Text.Contains('TLS timeout') -and
            $logText.Text.Contains('new trip')) 'A second trip never inherits the earlier failure reason.'
        Invoke-UiClick (Get-Field $overview 'closeTripLog')
        Assert-Ui ($logPanel.Visibility -eq 'Collapsed' -and $tripButton.Content -ceq 'View trip log') 'Closing history does not dismiss an alert.'
        Set-Snapshot $ready 'Status'
        Assert-ProtectionLogo Blocked
        Set-Snapshot $ready
        Assert-ProtectionLogo Ready
        Set-Field $window 'resultVersion' (Invoke-UiMethod $window 'GetActionVersion')
        Set-Snapshot $ready
        Assert-ProtectionLogo Ready
        Assert-Ui ($tripButton.Content -ceq 'Trip log' -and $trayTrip.Text -ceq 'Trip log' -and
            $tripButton.IsEnabled -and (Get-Field $overview 'headline').Text -like 'Ready to launch*') 'Verified manual recovery leaves the history accessible.'
    } finally { $target.SetValue($null,$oldTarget) }
    Assert-Snapshot 'Waiting' $null 'Waiting*' 'Unchecked|Unchecked|Unchecked|Unchecked|Unchecked|Unchecked' '10000' Idle
    $checking = (@('Checking…') * 6) -join '|'
    Assert-Snapshot 'Checking' $ready 'Checking*' $checking '00000' Idle 'Status'
    Assert-Snapshot 'Ready' $ready 'Ready to launch Desktop or CLI' "No active session|$healthy" '10111' Ok
    $startup = New-Result @{DesktopAutoStart=$true}
    Assert-Snapshot 'Desktop starts at sign-in' $startup 'Ready*' "No active session|$healthy" '10111' Warn
    Assert-Ui ((Get-Field $overview 'alertButton').Content -eq 'Review Desktop startup') 'Desktop startup warning is actionable.'
    Set-Snapshot (New-Result @{DesktopAutoStartChecked=$false})
    Assert-Ui ((Get-Field $overview 'valHygieneMain').Text -eq 'Not checked') 'Task state cannot stand in for Desktop startup detection.'
    Assert-Snapshot 'Desktop observer' $desktop '*guarded by another*' "Desktop guarded|$healthy" '11011' Ok
    Assert-Ui ((Get-Field $overview 'openDesktopBtn').Content -ceq 'Show Claude Desktop') 'Focus an existing Desktop.'
    $desktop.SessionMonitored = $true
    Assert-Snapshot 'Live Desktop' $desktop 'Guarding Claude Desktop' "Monitoring|$healthy" '00011' Ok 'Launch'
    Assert-Snapshot 'Refresh with stale monitor' $desktop 'Checking firewall*' $checking '00000' Idle 'Configure'
    $stale = New-Result @{SessionMonitored=$true; RunningClaudeCount=1; Ready=$false; Firewall='Unverified'}
    Assert-Snapshot 'Unverified monitor' $stale 'Checking the running*' $checking '00000' Idle 'Adopt'
    $adopted = New-Result @{SessionMonitored=$true; AdoptedSession=$true; RunningClaudeCount=1; Ready=$false; ExitStatus='Disabled'}
    Assert-Snapshot 'Adopted, exit off' $adopted 'Guarding the existing*' 'Monitoring|Not tested|Disabled|Full tunnel verified|No conflict|Verified' '00000' Warn 'Adopt'
    $desktop.SessionMonitored = $false
    Assert-Snapshot 'Studio only' $studio 'Claude Code is guarded' "CLI guarded|$healthy" '11011' Ok
    Assert-Ui ((Get-Field $overview 'openDesktopBtn').Content -ceq 'Launch Claude Desktop') 'A Studio session permits a first Desktop.'
    $cli = New-Result @{DesktopReady=$false; Claude='Claude Code verified'}
    Assert-Snapshot 'CLI companion absent' $cli 'Guard console required' "No active session|$healthy" '10100' Warn '' $false
    Assert-Snapshot 'Busy' $busy '*another session' 'Not launched|Not checked|Not checked|Unchecked|Unknown|Unverified' '10000' Danger
    Assert-Snapshot 'Owner unknown' $unknown '*monitoring unverified' 'Not confirmed|Not checked|Not checked|Full tunnel verified|No conflict|Verified' '11000' Warn
    $unknown.ShutdownStatus = 'Unconfirmed'
    Assert-Snapshot 'Unconfirmed closure' $unknown 'Claude may still be running' 'Closure unconfirmed|Not checked|Not checked|Full tunnel verified|No conflict|Verified' '11000' Danger
    Assert-Snapshot 'Changed adapter' $adapter 'The VPN adapter changed' "$pending|Adapter changed" '10100' Warn
    Assert-Ui ((Get-Field $overview 'regionalSummary').Text -like '*Singapore Chinese*zh-Hans-SG*zh-SG*JP*') 'The accepted configuration remains visible.'
    $adapter.CanConfigure=$false
    Assert-Snapshot 'Confirmation unavailable' $adapter 'The VPN adapter changed' "$pending|Adapter changed" '10000' Warn
    Set-Page 3
    Assert-Ui (!(Get-Field $system 'fwRefreshBtn').IsEnabled -and (Get-Field $system 'fwSub').Text.Contains('saved adapter')) 'System page respects adapter confirmation eligibility.'
    Set-Page 0
    Assert-Ui ((Get-Field $overview 'configureBtn').Visibility -eq 'Collapsed' -and
        (Get-Field $overview 'alertButton').Visibility -eq 'Collapsed') 'No second or unauthorized firewall button.'
    $adapter.CanConfigure=$true
    $setup = New-Result @{Ready=$false; ExitStatus='Not checked'; Firewall='Setup required'; FirewallSetupReason='FirstSetup'; Message=$adapter.Message}
    Assert-Snapshot 'First setup, same message' $setup 'Set up the firewall' "$pending|Setup needed" '10100' Warn
    $approval = New-Result @{Ready=$false; ExitStatus='Not checked'; GuardReason='firewall-read-denied'; Firewall='Firewall verification needs Windows approval'}
    Assert-Snapshot 'Permission required' $approval 'Firewall check needs approval' "$pending|Approval needed" '10111' Warn
    Assert-Ui ((Get-Field $overview 'openDesktopBtn').Content -ceq 'Check then launch Desktop') 'Approval remains a prerequisite.'
    Assert-Snapshot 'Same VPN, new app' $repair 'New app needs firewall rules' "$pending|Repair needed" '10111' Warn
    Assert-Ui ((Get-Field $overview 'openCliBtn').Content -ceq 'Check then launch CLI') 'The CLI repair path still requires rechecking.'
    Assert-Snapshot 'Repair in progress' $repair 'Checking firewall protection' $checking '00000' Idle 'Repair'
    Assert-Snapshot 'Coverage incomplete' $review '*firewall coverage incomplete' "$pending|Coverage incomplete" '10100' Danger
    $review.Route = 'Not checked'
    Assert-Snapshot 'Coverage failed before route' $review '*firewall coverage incomplete' 'No active session|Not checked|Not checked|Unchecked|Unknown|Coverage incomplete' '10100' Danger
    $review.Route = 'VPN route verified'
    $repaired = New-Result @{Ready=$false; Ok=$false; ShutdownStatus='Confirmed'; GuardReason='firewall-coverage'; CanConfigure=$false; ExitStatus='Not checked'}
    Assert-Snapshot 'Repaired, pending fresh checks' $repaired 'Firewall rules repaired' "$pending|Verified" '10000' Warn
    Assert-Snapshot 'Verified after repair' $ready 'Ready*' "No active session|$healthy" '10111' Ok
    $route = New-Result @{Ready=$false; Route='Not checked'; Firewall='Not checked'; CanConfigure=$false; ExitStatus='Not checked'}
    Assert-Snapshot 'Unchecked route' $route 'Protection check incomplete' 'No active session|Not checked|Not checked|Unchecked|Unknown|Not checked' '10000' Warn
    $route.Route = 'Unverified'
    Assert-Snapshot 'Route failed' $route '*route could not be verified' 'No active session|Not checked|Not checked|Route unverified|Unknown|Not checked' '10000' Warn
    $route.Route = 'Disconnected'
    Assert-Snapshot 'Explicit disconnect' $route '*disconnected' 'No active session|Not checked|Not checked|Disconnected|Unknown|Not checked' '10000' Danger
    Assert-Snapshot 'Proxy' $proxy '*system proxy conflict' 'No active session|Not checked|Not checked|Unchecked|Conflict|Unverified' '10000' Danger
    Assert-Snapshot 'TLS' $tls 'Secure exit check failed' 'No active session|Probe failed|Not verified|Full tunnel verified|No conflict|Verified' '10100' Danger
    Assert-Ui ((Get-Field $overview 'diagnosticText').Text -like '*203.0.*.*' -and
        !(Get-Field $overview 'diagnosticText').Text.Contains('203.0.113.42')) 'Technical errors respect masking.'
    $rejected = New-Result @{Ready=$false; ExitStatus='Policy mismatch'}
    Assert-Snapshot 'Reachable but rejected' $rejected '*exit policy mismatch' 'No active session|Target reached|Mismatch|Full tunnel verified|No conflict|Verified' '10100' Danger
    Assert-Snapshot 'Region blocked' $blocked '*blocked by Windows*' "$pending|Verified" '10100' Danger
    $blocked.RegionalStatus = 'Unverified'
    Assert-Snapshot 'Region unverifiable' $blocked '*region could not be verified*' "$pending|Verified" '10100' Danger
    $blocked.RegionalStatus = 'Blocked'
    # Repeated changes must keep the same objects, draft, language, selection and IP preference.
    Set-Snapshot $ready
    Set-Page 1
    $countryBox = Get-Field $policy 'countriesBox'
    $countryBox.Text = 'JP, DE'
    $privacy = Get-Field $policy 'showFullIpToggle'
    $privacy.IsChecked = $true
    Assert-Ui ((Get-Field $overview 'valExitMain').Text -ceq '203.0.113.42') 'Exit policy updates Overview IPv4 visibility.'
    Set-Page 2
    $backups = Get-Field $hygiene 'backupCombo'
    $backups.SelectedIndex = 1
    foreach ($lang in 'zh','en','zh','en') {
        Set-UiLanguage $lang
        Set-Page 3
        Set-Snapshot $ready
        Set-Page 0
        Set-Page 1
        Assert-Ui ($countryBox.Text -ceq 'JP, DE' -and $privacy.IsChecked -and (Get-Field $policy 'ipv4Box').Text.Contains('203.0.113.42')) 'Refresh preserves draft and IP preference.'
        $before = $ui.Data.Scans
        Set-Page 2
        Assert-Ui ($ui.Data.Scans -eq $before+1 -and $backups.SelectedIndex -eq 1) 'One scan per navigation, retained backup selection.'
    }
    $ui.Data.ScanFails = $true
    Invoke-UiClick (Get-Field $hygiene 'refreshBtn')
    Assert-Ui ((Get-Field $hygiene 'valStartup').Text -eq 'Unavailable' -and !(Get-Field $hygiene 'quarantineBtn').IsEnabled -and
        !(Get-Field $hygiene 'restoreBtn').IsEnabled -and !$backups.IsEnabled) 'A scan error clears stale actions and readings.'
    $ui.Data.ScanFails = $false
    Invoke-UiClick (Get-Field $hygiene 'refreshBtn')
    Assert-Ui ((Get-Field $hygiene 'valMcp').Text -like '*preserved*' -and (Get-Field $hygiene 'restoreBtn').IsEnabled) 'Hygiene recovers on refresh.'
    Set-Page 0
    (Get-Field $overview 'showFullIpToggle').IsChecked = $false
    Set-Page 1
    Assert-Ui (!$privacy.IsChecked -and !(Get-Field $policy 'ipv4Box').Text.Contains('203.0.113.42')) 'Overview updates exit policy masking.'
    $countryBox.Text = 'JP, SG'
    Assert-Ui (!(Get-Field $policy 'draftEdited') -and (Get-Field $policy 'probeTitle').Text -ne 'Unsaved changes') 'Reverting an edit permits future refreshes.'
    Set-Page 0

    foreach ($lang in 'zh','en') {
        Set-UiLanguage $lang
        $adapter.RegionalMessage = if ($lang -eq 'zh') { $region.ChineseMessage } else { $region.EnglishMessage }
        Set-Snapshot $adapter
        Assert-Ui ((Get-Field $overview 'statusChipText').Text -ceq $(if ($lang -eq 'zh') { '已阻止启动' } else { 'Launch blocked' })) 'Adapter change blocks launch.'
        Assert-Ui ((Get-Field $overview 'lastCheckedText').Text.EndsWith('09:42:18')) 'Language switch preserves check time.'
        foreach ($scale in 2.0,1.0,1.25,1.5) {
            Test-DialogLayout 'RegionSettings' $lang $scale
            Test-DialogLayout 'DnsSettings' $lang $scale
            foreach ($size in @(@(1040,684),@(800,440))) {
                foreach ($index in 0..3) {
                    Set-Page $index
                    $view = @('Overview','ExitPolicy','Hygiene','System')[$index]
                    $file = if ($scale -eq 1 -and $size[0] -eq 1040) { "$view-$lang" }
                        elseif ($scale -eq 1.5 -and $size[0] -eq 800) { "$view-Compact150-$lang" }
                        else { '' }
                    Test-Layout $size[0] $size[1] $scale $file
                    if ($size[0] -eq 800) { Test-CompactScrolling $index }
                }
            }
        }
        Set-Page 0
        foreach ($state in 'Ready','Desktop','Studio','Coverage','TLS','Checking','Repair','Proxy','Region','Approval','Guarding') {
            $example = @{Ready=$ready; Desktop=$desktop; Studio=$studio; Coverage=$review; TLS=$tls; Checking=$ready
                Repair=$repair; Proxy=$proxy; Region=$blocked; Approval=$approval; Guarding=$desktop}[$state]
            $desktop.SessionMonitored = $state -eq 'Guarding'
            Set-Snapshot $example $(if ($state -eq 'Checking') { 'Status' } elseif ($state -eq 'Guarding') { 'Launch' } else { '' })
            Test-Layout 1040 684 1 "$state-$lang"
            Test-Layout 800 440 1.5
        }
        $desktop.SessionMonitored = $false
        Set-Snapshot $adapter
        Invoke-UiClick (Get-Field $overview 'detailsButton')
        Assert-Ui ((Get-Field $overview 'diagnosticText').Text.Contains($adapter.Message)) 'Exact backend message remains available in details.'
        Test-Layout 1040 684 1 "Details-$lang"
        $long = New-Result @{Ready=$false; ExitStatus='Probe failed'; ExitFailureStage='TLS'
            Message=('Transport timeout. ' * 35) + ('X' * 170); VpnName=('Synthetic long adapter label ' * 6)}
        Set-Snapshot $long
        Test-Layout 800 440 1.5
        Assert-Ui ((Get-Field $overview 'diagnosticText').Text -ceq $long.Message + [Environment]::NewLine + $(if($lang -eq 'zh'){'出口探测 · TLS  '}else{'Exit check · TLS  '})) 'Long diagnostics are complete.'
        Invoke-UiClick (Get-Field $overview 'detailsButton')
        Set-Snapshot $ready
        Assert-Ui ((Get-Field $overview 'openDesktopBtn').IsEnabled -and
            !(Get-Field $overview 'diagnosticText').Text.Contains('Transport timeout')) 'A healthy refresh clears stale failures.'
    }
    Test-PrivacyWarningLayout $adapter
    Set-UiLanguage 'en'
    $timed = New-Result @{SessionMonitored=$true; RunningClaudeCount=1; ExitProbeAttempts=2
        ExitCheckedUtc=[DateTime]::UtcNow.AddSeconds(-31).ToString('o')}
    Set-Snapshot $timed 'Launch'
    $sample = Get-Field $overview 'exitProbeSummary'
    Assert-Ui ($sample.Text.Contains('2 attempts') -and $sample.Text.Contains('s ago') -and
        $sample.ToolTip.Contains('30 seconds') -and $sample.Foreground -eq $window.FindResource('WarnBrush')) `
        'Only a direct Guard-owned session shows overdue sample age and its evidence cutoff.'
    $timed.AdoptedSession = $true
    Set-Snapshot $timed 'Adopt'
    Assert-Ui ($sample.Text.Contains('2 attempts') -and !$sample.Text.Contains('s ago') -and !$sample.ToolTip -and
        (Get-Field $overview 'subtitle').Text.Contains('processes it identified')) `
        'Adopted sessions retain sample history and explain their limited process scope.'
    Set-Snapshot $ready
    Assert-Ui ($ui.Data.Saves -eq 0 -and $ui.Data.Probes -eq 0) 'Navigation and refresh never save a policy or check the network.'
    Assert-Ui (!(Get-Field $window 'sessionPoll').IsEnabled -and !(Get-Field $window 'tray').Visible) 'The fixture never started polling or installed a tray icon.'
} finally {
    Set-Field $window 'activeMode' $null
    $window.Close()
}
"PASS $script:checks UI assertions and $script:layouts layouts."
