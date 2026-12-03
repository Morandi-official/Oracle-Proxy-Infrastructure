param([Parameter(Mandatory=$true)][string]$Origin)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GITHUB_REF -ne 'refs/heads/main' -or !$env:RUNNER_TEMP -or
    [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0 -or ![Environment]::UserInteractive) {
    throw 'MAIN_HOSTED_WINDOWS_DESKTOP_REQUIRED'
}
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (!$identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'HOSTED_WINDOWS_ADMIN_REQUIRED'
}

Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class FlClashLabInput {
    [DllImport("user32.dll")] private static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll")] private static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] private static extern void mouse_event(uint flags, uint x, uint y, uint data, UIntPtr extra);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr childAfter, string className, string title);
    public static void ToggleRunning() {
        byte[] keys = { 0x11, 0x10, 0x78 }; // Ctrl+Shift+F9, set in the fixture's FlClash preferences.
        foreach (byte key in keys) keybd_event(key, 0, 0, UIntPtr.Zero);
        for (int i = keys.Length - 1; i >= 0; i--) keybd_event(keys[i], 0, 2, UIntPtr.Zero);
    }
    public static void Click(int x, int y) {
        if (!SetCursorPos(x, y)) throw new System.InvalidOperationException("Cannot position the desktop pointer");
        mouse_event(2, 0, 0, 0, UIntPtr.Zero);
        mouse_event(4, 0, 0, 0, UIntPtr.Zero);
    }
}
'@

$serviceName = 'FlClashHelperService'
$tunName = 'FlClashStockLab'
$target = '198.18.0.2'
$protocols = @('clash', 'clashmeta', 'flclash') | ForEach-Object { "HKCU:\Software\Classes\$_" }
if ((Get-Service $serviceName -ErrorAction SilentlyContinue) -or
    (Get-Process 'FlClash','FlClashCore','FlClashHelperService' -ErrorAction SilentlyContinue) -or
    (Get-NetAdapter -IncludeHidden -Name $tunName -ErrorAction SilentlyContinue) -or
    ($protocols | Where-Object { Test-Path -LiteralPath $_ })) {
    throw 'EXISTING_FLCLASH_STATE'
}

function Wait-For([string]$failure, [int]$seconds, [scriptblock]$check) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $found = & $check
        if ($found) { return $found }
        Start-Sleep -Milliseconds 300
    } while ($timer.Elapsed.TotalSeconds -lt $seconds)
    throw $failure
}

function Target-Route {
    $routes = @(Find-NetRoute -RemoteIPAddress $target | Where-Object DestinationPrefix)
    if ($routes.Count -ne 1) { throw 'BENCHMARK_TARGET_ROUTE_AMBIGUOUS' }
    return $routes[0]
}

function Route-Identity($route) {
    return "$($route.InterfaceIndex)|$($route.DestinationPrefix)|$($route.NextHop)"
}

function Default-Routes {
    return @(Get-NetRoute -PolicyStore ActiveStore |
        Where-Object DestinationPrefix -in '0.0.0.0/0','::/0' |
        ForEach-Object { Route-Identity $_ } | Sort-Object) -join ','
}

function Get-LocalJson([string]$url) {
    if ($url -notmatch '^http://127\.0\.0\.1:[0-9]{1,5}/status$') {
        throw 'LOOPBACK_CONTROL_URL_INVALID'
    }
    $reply = & curl.exe --disable --ipv4 --noproxy '*' --silent --fail --max-time 3 --max-filesize 4096 $url
    if ($LASTEXITCODE -ne 0) { throw 'LOOPBACK_CONTROL_UNAVAILABLE' }
    return ($reply -join "`n") | ConvertFrom-Json
}

function Confirm-Import($app) {
    $button = Wait-For 'STOCK_PROFILE_CONFIRMATION_UNAVAILABLE' 35 {
        $app.Refresh()
        if ($app.HasExited) { throw 'STOCK_FLCLASH_EXITED' }
        if ($app.MainWindowHandle -eq [IntPtr]::Zero) { return }
        try {
            $view = [FlClashLabInput]::FindWindowEx($app.MainWindowHandle, [IntPtr]::Zero, 'FLUTTERVIEW', $null)
            $name = [Windows.Automation.PropertyCondition]::new(
                [Windows.Automation.AutomationElement]::NameProperty, 'Confirm')
            foreach ($handle in @($view, $app.MainWindowHandle) | Where-Object { $_ -ne [IntPtr]::Zero }) {
                $window = [Windows.Automation.AutomationElement]::FromHandle($handle)
                $control = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $name)
                if ($control -and $control.Current.IsEnabled -and !$control.Current.IsOffscreen) { return $control }
            }
        } catch [Windows.Automation.ElementNotAvailableException] { return }
    }
    $pattern = $null
    if ($button.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
        ([Windows.Automation.InvokePattern]$pattern).Invoke()
    } else {
        $bounds = $button.Current.BoundingRectangle
        if ($bounds.IsEmpty -or $bounds.Width -lt 1 -or $bounds.Height -lt 1) {
            throw 'STOCK_PROFILE_CONFIRMATION_NOT_CLICKABLE'
        }
        [FlClashLabInput]::Click([int]($bounds.Left + $bounds.Width / 2), [int]($bounds.Top + $bounds.Height / 2))
    }
}

function Measure-Transfer([string]$direction, [int]$round) {
    $selected = Target-Route
    if ($selected.InterfaceAlias -ne $tunName) { throw 'WIN_TUN_ROUTE_CHANGED' }

    $body = Join-Path $scratch "$direction.body"
    $curlOptions = @('--disable','--ipv4','--noproxy','*','--silent','--fail','--proto','=http',
        '--connect-timeout','4','--max-time','20','--write-out','%{json}','--output',$body)
    if ($direction -eq 'down') {
        $curlOptions += @('--max-filesize',"$($fixture.download_bytes)",$fixture.download_url)
    } else {
        $curlOptions += @('--max-filesize','512','--header','Expect:','--data-binary',"@$uploadFile",$fixture.upload_url)
    }
    $report = & curl.exe @curlOptions
    if ($LASTEXITCODE -ne 0) { throw "STOCK_WIN_TUN_TRANSFER_FAILED_$direction" }
    $result = ($report -join "`n") | ConvertFrom-Json
    $tunAddresses = @(Get-NetIPAddress -InterfaceIndex $selected.InterfaceIndex -AddressFamily IPv4 |
        Select-Object -ExpandProperty IPAddress)
    if ($result.http_code -ne 200 -or $result.remote_ip -ne $target -or $result.remote_port -ne 18090 -or
        $result.num_redirects -ne 0 -or $result.time_total -le 0 -or $result.local_ip -notin $tunAddresses) {
        throw 'FIXED_ORIGIN_TRANSFER_UNVERIFIED'
    }
    if ($direction -eq 'down') {
        $count = $fixture.download_bytes
        if ($result.size_download -ne $count -or (Get-Item $body).Length -ne $count -or
            (Get-FileHash -LiteralPath $body).Hash -ne $fixture.download_sha256) {
            throw 'FIXED_ORIGIN_DOWNLOAD_DIGEST_MISMATCH'
        }
    } else {
        $count = $fixture.upload_bytes
        $receipt = Get-Content -Raw -LiteralPath $body | ConvertFrom-Json
        if ($result.size_upload -ne $count -or $receipt.bytes -ne $count -or
            $receipt.sha256 -ne $uploadDigest -or $receipt.source -ne '198.18.0.1') {
            throw 'FIXED_ORIGIN_UPLOAD_ACK_MISMATCH'
        }
    }
    $sample = [ordered]@{
        round = $round; direction = $direction; bytes = $count
        mbps = [Math]::Round($count * 8 / $result.time_total / 1e6, 2)
        setup_ms = [Math]::Round($result.time_connect * 1000, 2)
        ttfb_ms = [Math]::Round($result.time_starttransfer * 1000, 2)
    }
    Write-Output ('FLCLASH_STOCK_WINDOWS_SAMPLE=' + (ConvertTo-Json -InputObject $sample -Compress))
}

$baselineRoute = Route-Identity (Target-Route)
$baselineDefault = Default-Routes
$scratch = Join-Path $env:RUNNER_TEMP ('flclash-stock-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$package = Join-Path $scratch 'FlClash.zip'
$bundle = Join-Path $scratch 'bundle'
$profileFile = Join-Path $scratch 'profile.json'
$readyFile = Join-Path $scratch 'ready.json'
$app = $null
$peer = $null
$helper = $null
$appPath = $null
$ownedAppData = @()
$stage = 'PACKAGE'
try {
    $release = 'https://github.com/chen08209/FlClash/releases/download/v0.8.96/FlClash-0.8.96-windows-amd64.zip'
    & curl.exe --disable --ipv4 --noproxy '*' --fail --silent --location --max-redirs 3 --proto '=https' `
        --proto-redir '=https' --max-time 120 --max-filesize 157286400 --output $package $release
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $package).Hash -ne
        '94a6683558e5dda46559b30f06730a71cb8a0dfb812e70288fde2be9a96fda70') {
        throw 'STOCK_FLCLASH_PACKAGE_DIGEST_MISMATCH'
    }
    Expand-Archive -LiteralPath $package -DestinationPath $bundle
    $apps = @(Get-ChildItem -LiteralPath $bundle -Recurse -File -Filter 'FlClash.exe')
    if ($apps.Count -ne 1) { throw 'STOCK_FLCLASH_APPLICATION_MISSING' }
    $binary = $apps[0]
    $appPath = $binary.FullName
    $core = Join-Path $binary.DirectoryName 'FlClashCore.exe'
    $helper = Join-Path $binary.DirectoryName "$serviceName.exe"
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $binary.DirectoryName 'manifest.json') | ConvertFrom-Json
    $coreDigest = (Get-FileHash -LiteralPath $core).Hash.ToLowerInvariant()
    if ($coreDigest -ne $manifest.coreSha256 -or !(Test-Path -LiteralPath $helper -PathType Leaf)) {
        throw 'STOCK_FLCLASH_HELPER_CORE_MISMATCH'
    }
    Write-Output "FLCLASH_STOCK_WINDOWS_VERSION=0.8.96;CORE_SHA256=$coreDigest"

    $stage = 'PREFERENCES'
    $appVersion = $binary.VersionInfo
    if ($appVersion.CompanyName -ne 'com.follow' -or $appVersion.ProductName -ne 'clash') {
        throw 'STOCK_FLCLASH_PROFILE_PATH_UNEXPECTED'
    }
    $supportDir = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'com.follow\clash'
    $cacheDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'com.follow\clash'
    if ((Test-Path -LiteralPath $supportDir) -or (Test-Path -LiteralPath $cacheDir)) {
        throw 'EXISTING_FLCLASH_PROFILE_DIRECTORY'
    }
    $config = @{
        appSettingProps = @{ locale = 'en'; autoCheckUpdate = $false; disclaimerAccepted = $true; minimizeOnExit = $false }
        networkProps = @{ systemProxy = $false }
        patchClashConfig = @{ tun = @{ enable = $true; device = $tunName; 'dns-hijack' = @() } }
        hotKeyActions = @(@{ action = 'start'; key = 458818; modifiers = @('control', 'shift') })
    }
    $preferences = ConvertTo-Json -Depth 10 -Compress -InputObject @{
        'flutter.version' = 1
        'flutter.config' = (ConvertTo-Json -Depth 10 -Compress -InputObject $config)
    }
    foreach ($directory in @($supportDir, $cacheDir) | Select-Object -Unique) {
        New-Item -ItemType Directory -Path $directory | Out-Null
        $ownedAppData += $directory
    }
    [IO.File]::WriteAllText((Join-Path $supportDir 'shared_preferences.json'), $preferences)

    $stage = 'ORIGIN'
    $peerOutput = Join-Path $scratch 'origin.stdout'
    $peer = Start-Process -FilePath $Origin -PassThru -ArgumentList @('-profile', ('"' + $profileFile + '"'),
        '-ready', ('"' + $readyFile + '"')) -RedirectStandardOutput $peerOutput `
        -RedirectStandardError (Join-Path $scratch 'origin.stderr')
    $null = Wait-For 'DISPOSABLE_ORIGIN_NOT_READY' 15 {
        if ($peer.HasExited) { throw 'DISPOSABLE_ORIGIN_EXITED' }
        $readiness = [string](Get-Content -LiteralPath $peerOutput -Raw)
        (Test-Path -LiteralPath $readyFile -PathType Leaf) -and
        $readiness.Trim() -ceq 'WINDOWS_STOCK_ORIGIN_READY=1'
    }
    $fixture = Get-Content -Raw -LiteralPath $readyFile | ConvertFrom-Json
    if ($fixture.subscription_url -notmatch '^http://127\.0\.0\.1:[0-9]{1,5}/[a-z0-9._/-]+$' -or
        $fixture.download_url -cne 'http://198.18.0.2:18090/download' -or
        $fixture.upload_url -cne 'http://198.18.0.2:18090/upload' -or
        $fixture.download_bytes -ne 4194304 -or $fixture.upload_bytes -ne 1048576 -or
        $fixture.download_sha256 -notmatch '^[a-f0-9]{64}$' -or
        $fixture.status_url -cne ([Uri]::new([Uri]$fixture.subscription_url, '/status')).AbsoluteUri) {
        throw 'DISPOSABLE_ORIGIN_RECEIPT_INVALID'
    }
    $initial = Get-LocalJson $fixture.status_url
    if ($initial.subscription_hits -ne 0 -or $initial.last_handshake_time_sec -ne 0 -or
        $initial.download_requests -ne 0 -or $initial.upload_requests -ne 0) {
        throw 'DISPOSABLE_ORIGIN_INITIAL_STATE_UNEXPECTED'
    }

    $stage = 'HELPER'
    $install = Start-Process -FilePath $helper -ArgumentList 'install' -PassThru -Wait
    if ($install.ExitCode -ne 0 -or (Get-Service $serviceName).Status -ne 'Running') {
        throw 'STOCK_FLCLASH_HELPER_NOT_RUNNING'
    }

    $stage = 'IMPORT'
    $link = 'flclash://install-config?url=' + [Uri]::EscapeDataString($fixture.subscription_url)
    $app = Start-Process -FilePath $appPath -WorkingDirectory $binary.DirectoryName -PassThru -ArgumentList $link `
        -RedirectStandardOutput (Join-Path $scratch 'app.stdout') -RedirectStandardError (Join-Path $scratch 'app.stderr')
    Confirm-Import $app
    $null = Wait-For 'STOCK_FLCLASH_PROFILE_NOT_IMPORTED' 20 {
        $directory = Join-Path $supportDir 'profiles'
        if (Test-Path -LiteralPath $directory) {
            $profiles = @(Get-ChildItem -LiteralPath $directory -File -Filter '*.yaml')
            $profiles.Count -eq 1 -and $profiles[0].Length -eq (Get-Item -LiteralPath $profileFile).Length
        }
    }
    $imported = Get-LocalJson $fixture.status_url
    if ($imported.subscription_hits -ne 1 -or $imported.subscription_user_agent -cne
        'FlClash/v0.8.96 clash-verge Platform/windows') { throw 'STOCK_FLCLASH_SUBSCRIPTION_USER_AGENT_UNVERIFIED' }
    Write-Output 'FLCLASH_STOCK_WINDOWS_REMOTE_IMPORT=PASS'

    $stage = 'TUN'
    [FlClashLabInput]::ToggleRunning()
    $null = Wait-For 'STOCK_WIN_TUN_ROUTE_UNAVAILABLE' 25 { (Target-Route).InterfaceAlias -eq $tunName }
    if ((Default-Routes) -cne $baselineDefault) { throw 'STOCK_WIN_TUN_CHANGED_DEFAULT_ROUTES' }
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    $launchedCore = @(Get-CimInstance Win32_Process -Filter "Name='FlClashCore.exe'" |
        Where-Object { $_.ExecutablePath -ieq $core -and $_.ParentProcessId -eq $service.ProcessId })
    if ($launchedCore.Count -ne 1) { throw 'STOCK_FLCLASH_HELPER_CORE_NOT_ATTESTED' }
    Write-Output 'FLCLASH_STOCK_WINDOWS_TUN_ROUTE=PASS'

    $stage = 'TRANSFERS'
    $uploadFile = Join-Path $scratch 'upload.bin'
    $payload = New-Object byte[] $fixture.upload_bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($payload) } finally { $rng.Dispose() }
    [IO.File]::WriteAllBytes($uploadFile, $payload)
    $uploadDigest = (Get-FileHash -LiteralPath $uploadFile).Hash
    foreach ($round in 1..3) {
        $directions = if ($round -eq 2) { 'up','down' } else { 'down','up' }
        foreach ($direction in $directions) { Measure-Transfer $direction $round }
    }
    $final = Get-LocalJson $fixture.status_url
    if ($final.last_handshake_time_sec -le $initial.last_handshake_time_sec -or
        $final.rx_bytes -le ($initial.rx_bytes + 2 * $fixture.upload_bytes) -or
        $final.tx_bytes -le ($initial.tx_bytes + 2 * $fixture.download_bytes) -or
        $final.upload_requests -ne 3 -or $final.download_requests -ne 3 -or
        $final.upload_bytes -ne 3 * $fixture.upload_bytes -or $final.download_bytes -ne 3 * $fixture.download_bytes) {
        throw 'DISPOSABLE_WIREGUARD_PEER_COUNTERS_MISSING'
    }
    Write-Output 'FLCLASH_STOCK_WINDOWS_WIREGUARD_COUNTERS=PASS'

    $stage = 'NORMAL_STOP'
    [FlClashLabInput]::ToggleRunning()
    $null = Wait-For 'STOCK_WIN_TUN_ROUTE_DID_NOT_RESTORE' 15 {
        (Route-Identity (Target-Route)) -ceq $baselineRoute -and (Default-Routes) -ceq $baselineDefault
    }
    Write-Output 'FLCLASH_STOCK_WINDOWS_NORMAL_STOP=PASS'
} catch {
    Write-Output "FLCLASH_STOCK_WINDOWS_FAILURE_STAGE=$stage"
    throw
} finally {
    if ($app -and !$app.HasExited) {
        $null = $app.CloseMainWindow()
        if (!$app.WaitForExit(5000)) { Stop-Process -Id $app.Id; $null = $app.WaitForExit(5000) }
    }
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if ($service) {
            if (!$helper -or $service.PathName.Trim('"') -ine $helper) { throw 'STOCK_HELPER_CLEANUP_SCOPE_MISMATCH' }
            $uninstall = Start-Process -FilePath $helper -ArgumentList 'uninstall' -PassThru -Wait
            if ($uninstall.ExitCode -ne 0 -or (Get-Service $serviceName -ErrorAction SilentlyContinue)) {
                throw 'STOCK_FLCLASH_HELPER_CLEANUP_FAILED'
            }
        }
    } finally {
        if ($peer -and !$peer.HasExited) { Stop-Process -Id $peer.Id; $null = $peer.WaitForExit(5000) }
        foreach ($protocol in $protocols) {
            $command = Get-Item -LiteralPath "$protocol\shell\open\command" -ErrorAction SilentlyContinue
            if ($command -and $command.GetValue('') -ceq ('"' + $appPath + '" "%1"')) {
                Remove-Item -LiteralPath $protocol -Recurse -Force
            }
        }
        foreach ($directory in $ownedAppData) { Remove-Item -LiteralPath $directory -Recurse -Force }
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
    $null = Wait-For 'STOCK_WINDOWS_NETWORK_RESTORE_FAILED' 15 {
        (Route-Identity (Target-Route)) -ceq $baselineRoute -and (Default-Routes) -ceq $baselineDefault -and
        !(Get-NetAdapter -IncludeHidden -Name $tunName -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up')
    }
    Write-Output 'FLCLASH_STOCK_WINDOWS_CLEANUP=PASS'
}
