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

Add-Type -AssemblyName Accessibility,System.Drawing
Add-Type -Path (Join-Path $PSScriptRoot 'StockUi.cs') -ReferencedAssemblies 'Accessibility.dll','System.Drawing.dll'

$serviceName = 'FlClashHelperService'
$tunName = 'FlClashStockLab'
$target = '198.18.0.2'
$stockUserAgent = 'FlClash/v0.8.96 clash-verge Platform/windows'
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

function Get-StockControls($app) {
    $app.Refresh()
    if ($app.HasExited) { throw 'STOCK_FLCLASH_EXITED' }
    if ($app.MainWindowHandle -ne [IntPtr]::Zero) { [FlClashLabInput]::Controls($app.MainWindowHandle) }
}

function Find-StockControl($controls, [string]$label, [int]$role = 0) {
    $controls | Where-Object {
        (!$role -or $_.Role -eq $role) -and (($_.Name -split '[\r\n]', 2)[0].Trim() -ieq $label)
    } | Sort-Object @{Expression = 'HasAction'; Descending = $true} | Select-Object -First 1
}

function Find-StockUrlField($controls) {
    if (Find-StockControl $controls 'Submit') {
        $namedField = Find-StockControl $controls 'URL' 42
        if ($namedField) { return $namedField }
        $textFields = @($controls | Where-Object Role -eq 42)
        if ($textFields.Count -eq 1) { return $textFields[0] }
    }
}

function Invoke-StockImport($app, [string]$url) {
    $onboarding = @{ Disclaimer = $false; DataNotice = $false }
    $profiles = Wait-For 'STOCK_FLCLASH_PROFILES_UNAVAILABLE' 45 {
        $controls = @(Get-StockControls $app)
        $agree = Find-StockControl $controls 'Agree'
        if ($agree) {
            if (!$onboarding.Disclaimer) {
                [FlClashLabInput]::Invoke($app.MainWindowHandle, $agree)
                $onboarding.Disclaimer = $true
            }
            return
        }
        if (Find-StockControl $controls 'Data Collection Notice') {
            $confirm = Find-StockControl $controls 'Confirm'
            if ($confirm -and !$onboarding.DataNotice) {
                [FlClashLabInput]::Invoke($app.MainWindowHandle, $confirm)
                $onboarding.DataNotice = $true
            }
            return
        }
        Find-StockControl $controls 'Profiles'
    }
    [FlClashLabInput]::Invoke($app.MainWindowHandle, $profiles)
    $add = Wait-For 'STOCK_FLCLASH_ADD_PROFILE_UNAVAILABLE' 15 {
        Find-StockControl @(Get-StockControls $app) 'Add Profile'
    }
    [FlClashLabInput]::Invoke($app.MainWindowHandle, $add)
    $urlItem = Wait-For 'STOCK_FLCLASH_URL_IMPORT_UNAVAILABLE' 15 {
        Find-StockControl @(Get-StockControls $app) 'URL'
    }
    [FlClashLabInput]::Invoke($app.MainWindowHandle, $urlItem)
    $field = Wait-For 'STOCK_FLCLASH_URL_FIELD_UNAVAILABLE' 15 {
        Find-StockUrlField @(Get-StockControls $app)
    }
    [FlClashLabInput]::Invoke($app.MainWindowHandle, $field)
    Start-Sleep -Milliseconds 350
    $field = Find-StockUrlField @(Get-StockControls $app)
    if (!$field) { throw 'STOCK_FLCLASH_URL_FIELD_LOST' }
    if (!$field.Focused) { [FlClashLabInput]::Click($app.MainWindowHandle, $field) }
    $null = Wait-For 'STOCK_FLCLASH_FOREGROUND_UNAVAILABLE' 4 {
        [FlClashLabInput]::OwnsForeground($app.MainWindowHandle)
    }
    Start-Sleep -Milliseconds 350
    $field = Find-StockUrlField @(Get-StockControls $app)
    if (!$field -or $field.Value) { throw 'STOCK_FLCLASH_URL_FIELD_NOT_EMPTY' }
    [FlClashLabInput]::TypeText($app.MainWindowHandle, $url)
    $null = Wait-For 'STOCK_FLCLASH_URL_INPUT_NOT_VERIFIED' 8 {
        $current = Find-StockUrlField @(Get-StockControls $app)
        $current -and $current.Value -ceq $url
    }
    Write-Output 'FLCLASH_STOCK_WINDOWS_URL_INPUT=PASS'

    $submit = Find-StockControl @(Get-StockControls $app) 'Submit'
    if (!$submit) { throw 'STOCK_FLCLASH_URL_SUBMIT_UNAVAILABLE' }
    [FlClashLabInput]::Click($app.MainWindowHandle, $submit)
    Start-Sleep -Milliseconds 900
    $controls = @(Get-StockControls $app)
    $stillOpen = Find-StockControl $controls 'Submit'
    $stillFilled = Find-StockUrlField $controls
    if ($stillOpen -and $stillFilled -and $stillFilled.Value -ceq $url) {
        [FlClashLabInput]::Invoke($app.MainWindowHandle, $stillOpen)
    }
    $null = Wait-For 'STOCK_FLCLASH_URL_DIALOG_DID_NOT_CLOSE' 8 {
        $controls = @(Get-StockControls $app)
        $controls.Count -gt 0 -and !(Find-StockControl $controls 'Submit')
    }
    Write-Output 'FLCLASH_STOCK_WINDOWS_URL_SUBMIT=PASS'
}

function Write-StockImportDiagnostic($fixture, [int]$expectedBytes) {
    $receipt = Get-LocalJson $fixture.status_url
    $matchesUA = $receipt.subscription_user_agent -ceq $stockUserAgent
    Write-Output "FLCLASH_STOCK_SUBSCRIPTION=gets:$($receipt.subscription_hits);sent_bytes:$($receipt.subscription_bytes);expected_bytes:$expectedBytes;stock_ua:$matchesUA"
}

function Write-StockUiDiagnostic($app) {
    if (!$app -or $app.HasExited) { return }
    $app.Refresh()
    $window = $app.MainWindowHandle
    if ($window -eq [IntPtr]::Zero) { Write-Output 'FLCLASH_STOCK_WINDOW=missing'; return }
    $controls = @(Get-StockControls $app)
    $labels = @('Dashboard','Profiles','Add Profile','URL','Submit','Agree','Data Collection Notice',
        'Confirm','Disclaimer','Startup failed','Import from URL') | Where-Object { Find-StockControl $controls $_ }
    $roles = @($controls | Group-Object Role | ForEach-Object { "$($_.Name):$($_.Count)" }) -join ','
    $title = if ($app.MainWindowTitle -eq 'FlClash') { 'FlClash' } else { 'other' }
    $foreground = [FlClashLabInput]::OwnsForeground($window)
    $visible = [FlClashLabInput]::IsVisible($window)
    Write-Output "FLCLASH_STOCK_WINDOW=title:$title;foreground:$foreground;visible:$visible;msaa:$($controls.Count);roles:$roles;labels:$($labels -join ',')"
    $imagePath = Join-Path $env:RUNNER_TEMP 'flclash-stock-ui-failure.png'
    if ([FlClashLabInput]::Capture($window, $imagePath)) { Write-Output 'FLCLASH_STOCK_WINDOW_CAPTURE=PASS' }
}

function Write-TransferDiagnostic([string]$route, [string]$direction, [int]$curlExit, $result) {
    $diagnostic = [ordered]@{
        route = $route; direction = $direction; curl_exit = $curlExit; http = $result.http_code
        uploaded = $result.size_upload; downloaded = $result.size_download
        connect_s = $result.time_connect; first_byte_s = $result.time_starttransfer; total_s = $result.time_total
    }
    try {
        $peerStatus = Get-LocalJson $fixture.status_url
        $diagnostic.rx_bytes = $peerStatus.rx_bytes
        $diagnostic.tx_bytes = $peerStatus.tx_bytes
        $diagnostic.udp_datagrams = $peerStatus.udp_datagrams
        $diagnostic.udp_read_bytes = $peerStatus.udp_read_bytes
        $diagnostic.udp_read_errors = $peerStatus.udp_read_errors
        $diagnostic.upload_requests = $peerStatus.upload_requests
        $diagnostic.upload_declared_bytes = $peerStatus.upload_declared_bytes
        $diagnostic.upload_stream_bytes = $peerStatus.upload_stream_bytes
        $diagnostic.upload_acks = $peerStatus.upload_acks
    } catch { $diagnostic.origin_status = 'unavailable' }
    Write-Output ('FLCLASH_STOCK_WINDOWS_TRANSFER_DIAGNOSTIC=' + (ConvertTo-Json -InputObject $diagnostic -Compress))
}

function Upload-Options {
    @('--max-filesize','512','--http1.1','--request','POST','--upload-file',$uploadFile,
        '--header','Content-Type:application/octet-stream','--header','Expect:100-continue',
        '--expect100-timeout','2',$fixture.upload_url)
}

function Test-UploadReceipt($result, [string]$body) {
    if ($result.http_code -ne 200 -or $result.size_upload -ne $fixture.upload_bytes -or
        !(Test-Path -LiteralPath $body -PathType Leaf)) { return $false }
    $receipt = Get-Content -Raw -LiteralPath $body | ConvertFrom-Json
    return $receipt.bytes -eq $fixture.upload_bytes -and $receipt.sha256 -eq $uploadDigest -and
        $receipt.source -eq '198.18.0.1'
}

function Measure-StockProxyUpload {
    $listener = @(Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue |
        Where-Object OwningProcess -eq $launchedCore[0].ProcessId)
    if ($listener.Count -ne 1) { Write-Output 'FLCLASH_STOCK_WINDOWS_PROXY_CONTROL=missing_owned_listener'; return }
    $body = Join-Path $scratch 'proxy-upload.body'
    $options = @('--disable','--ipv4','--proxy','http://127.0.0.1:7890','--noproxy','localhost',
        '--proxytunnel','--silent','--fail','--proto','=http','--connect-timeout','4','--max-time','15',
        '--write-out','%{json}','--output',$body) + (Upload-Options)
    $raw = & curl.exe @options
    $curlExit = $LASTEXITCODE
    $result = if ($raw) { ($raw -join "`n") | ConvertFrom-Json }
    Write-TransferDiagnostic 'loopback_proxy' 'up' $curlExit $result
    $verified = $curlExit -eq 0 -and $result.remote_ip -eq '127.0.0.1' -and $result.remote_port -eq 7890 -and
        $result.http_connect -eq 200 -and (Test-UploadReceipt $result $body)
    Write-Output "FLCLASH_STOCK_WINDOWS_PROXY_UPLOAD_ACK=$verified"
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
        $curlOptions += Upload-Options
    }
    $report = & curl.exe @curlOptions
    $curlExit = $LASTEXITCODE
    $result = if ($report) { ($report -join "`n") | ConvertFrom-Json }
    if ($curlExit -ne 0 -or !$result) {
        Write-TransferDiagnostic 'wintun' $direction $curlExit $result
        if ($direction -eq 'up') {
            try { Measure-StockProxyUpload }
            catch { Write-Output 'FLCLASH_STOCK_WINDOWS_PROXY_CONTROL=unavailable' }
        }
        throw "STOCK_WIN_TUN_TRANSFER_FAILED_$direction"
    }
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
        if (!(Test-UploadReceipt $result $body)) {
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
        appSettingProps = @{ locale = 'en'; autoCheckUpdate = $false; minimizeOnExit = $false; showLabel = $true }
        networkProps = @{ systemProxy = $false }
        windowProps = @{ width = 960; height = 640 }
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
    if ($fixture.subscription_url -notmatch '^http://127\.0\.0\.1:[0-9]{1,5}/profile\.yaml$' -or
        $fixture.download_url -cne 'http://198.18.0.2:18090/download' -or
        $fixture.upload_url -cne 'http://198.18.0.2:18090/upload' -or
        $fixture.download_bytes -ne 4194304 -or $fixture.upload_bytes -ne 1048576 -or
        $fixture.download_sha256 -notmatch '^[a-f0-9]{64}$' -or
        $fixture.status_url -cne ([Uri]::new([Uri]$fixture.subscription_url, '/status')).AbsoluteUri) {
        throw 'DISPOSABLE_ORIGIN_RECEIPT_INVALID'
    }
    $expectedProfileBytes = (Get-Item -LiteralPath $profileFile).Length
    $expectedProfileDigest = (Get-FileHash -LiteralPath $profileFile).Hash
    $initial = Get-LocalJson $fixture.status_url
    Write-Output "FLCLASH_STOCK_WINDOWS_FIXTURE_UDP_RCVBUF=requested:$($initial.udp_rcvbuf_requested_bytes);effective:$($initial.udp_rcvbuf_effective_bytes)"
    if ($initial.subscription_hits -ne 0 -or $initial.subscription_bytes -ne 0 -or $initial.last_handshake_time_sec -ne 0 -or
        $initial.download_requests -ne 0 -or $initial.upload_requests -ne 0) {
        throw 'DISPOSABLE_ORIGIN_INITIAL_STATE_UNEXPECTED'
    }

    $stage = 'HELPER'
    $install = Start-Process -FilePath $helper -ArgumentList 'install' -PassThru -Wait
    if ($install.ExitCode -ne 0 -or (Get-Service $serviceName).Status -ne 'Running') {
        throw 'STOCK_FLCLASH_HELPER_NOT_RUNNING'
    }

    $stage = 'IMPORT'
    $app = Start-Process -FilePath $appPath -WorkingDirectory $binary.DirectoryName -PassThru `
        -RedirectStandardOutput (Join-Path $scratch 'app.stdout') -RedirectStandardError (Join-Path $scratch 'app.stderr')
    Invoke-StockImport $app $fixture.subscription_url
    $null = Wait-For 'STOCK_FLCLASH_SUBSCRIPTION_REQUEST_NOT_OBSERVED' 12 {
        $receipt = Get-LocalJson $fixture.status_url
        if ($receipt.subscription_hits -gt 1) { throw 'STOCK_FLCLASH_SUBSCRIPTION_REPEAT_REQUEST' }
        if ($receipt.subscription_hits -eq 1 -and $receipt.subscription_user_agent -cne $stockUserAgent) {
            throw 'STOCK_FLCLASH_SUBSCRIPTION_USER_AGENT_UNVERIFIED'
        }
        $receipt.subscription_hits -eq 1
    }
    $null = Wait-For 'STOCK_FLCLASH_SUBSCRIPTION_RESPONSE_INCOMPLETE' 5 {
        $receipt = Get-LocalJson $fixture.status_url
        $receipt.subscription_hits -eq 1 -and $receipt.subscription_bytes -eq $expectedProfileBytes
    }
    Write-StockImportDiagnostic $fixture $expectedProfileBytes
    $null = Wait-For 'STOCK_FLCLASH_PROFILE_NOT_IMPORTED' 20 {
        $directory = Join-Path $supportDir 'profiles'
        if (Test-Path -LiteralPath $directory) {
            $profiles = @(Get-ChildItem -LiteralPath $directory -File -Filter '*.yaml')
            $profiles.Count -eq 1 -and $profiles[0].Length -eq $expectedProfileBytes -and
            (Get-FileHash -LiteralPath $profiles[0].FullName).Hash -ceq $expectedProfileDigest
        }
    }
    Write-Output 'FLCLASH_STOCK_WINDOWS_REMOTE_IMPORT=PASS'

    $stage = 'TUN'
    [FlClashLabInput]::ToggleRunning()
    $null = Wait-For 'STOCK_WIN_TUN_ROUTE_UNAVAILABLE' 25 { (Target-Route).InterfaceAlias -eq $tunName }
    if ((Default-Routes) -cne $baselineDefault) { throw 'STOCK_WIN_TUN_CHANGED_DEFAULT_ROUTES' }
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    $launchedCore = @(Get-CimInstance Win32_Process -Filter "Name='FlClashCore.exe'" |
        Where-Object { $_.ExecutablePath -ieq $core -and $_.ParentProcessId -eq $service.ProcessId })
    if ($launchedCore.Count -ne 1) { throw 'STOCK_FLCLASH_HELPER_CORE_NOT_ATTESTED' }
    $tunMtu = (Get-NetIPInterface -InterfaceAlias $tunName -AddressFamily IPv4).NlMtu
    Write-Output 'FLCLASH_STOCK_WINDOWS_TUN_ROUTE=PASS'
    Write-Output "FLCLASH_STOCK_WINDOWS_TUN_IPV4_MTU=$tunMtu"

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
        $final.upload_acks -ne 3 -or $final.upload_declared_bytes -ne $fixture.upload_bytes -or
        $final.upload_stream_bytes -ne 3 * $fixture.upload_bytes -or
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
    if ($stage -eq 'IMPORT') {
        try { Write-StockImportDiagnostic $fixture $expectedProfileBytes }
        catch { Write-Output 'FLCLASH_STOCK_SUBSCRIPTION_DIAGNOSTIC=unavailable' }
    }
    if ($stage -in 'IMPORT','TUN','NORMAL_STOP') {
        try { Write-StockUiDiagnostic $app }
        catch { Write-Output "FLCLASH_STOCK_WINDOW_DIAGNOSTIC=$($_.Exception.GetType().Name)" }
    }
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
