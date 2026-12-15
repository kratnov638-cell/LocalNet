[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$binary = Join-Path $root 'target\latest\localnet-web-relay.exe'
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Build the current LocalNet bundle first.' }
$logBase = Join-Path ([IO.Path]::GetTempPath()) ('localnet-relay-smoke-' + [Guid]::NewGuid().ToString('N'))
$logs = @("$logBase.out", "$logBase.err")
$oldHost = $env:LOCALNET_RELAY_HOST_TOKEN
$oldPhone = $env:LOCALNET_RELAY_PHONE_TOKEN
$p = $null
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
function New-TestToken {
    $b = [byte[]]::new(32)
    $rng.GetBytes($b)
    return ([BitConverter]::ToString($b)).Replace('-','').ToLowerInvariant()
}
try {
    $hostToken = New-TestToken
    $phoneToken = New-TestToken
    $env:LOCALNET_RELAY_HOST_TOKEN = $hostToken
    $env:LOCALNET_RELAY_PHONE_TOKEN = $phoneToken
    try {
        $p = Start-Process -FilePath $binary -ArgumentList @('-listen','127.0.0.1:0','-pilot-mib','1') -WindowStyle Hidden -PassThru -RedirectStandardOutput $logs[0] -RedirectStandardError $logs[1]
    } finally {
        $env:LOCALNET_RELAY_HOST_TOKEN = $oldHost
        $env:LOCALNET_RELAY_PHONE_TOKEN = $oldPhone
    }
    $origin = $null
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $line = Get-Content -LiteralPath $logs[1] -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($line -match 'LocalNet web relay origin ready on (127\.0\.0\.1:\d+)') {
            $origin = 'http://' + $Matches[1]
            break
        }
        Start-Sleep -Milliseconds 100
    } while (!$p.HasExited -and $clock.Elapsed.TotalSeconds -lt 6)
    if (!$origin) { throw 'Cannot start local test relay.' }
    $health = Invoke-WebRequest -UseBasicParsing -Uri "$origin/healthz" -TimeoutSec 5
    if ($health.StatusCode -ne 200 -or $health.Content.Trim() -ne 'LOCALNET_WEB_RELAY_READY') {
        throw 'Relay health check did not match.'
    }
    $path = "$origin/localnet/v1/datagram"
    try {
        $null = Invoke-WebRequest -UseBasicParsing -Uri $path -Method Head -TimeoutSec 4
        throw 'Anonymous access should be denied.'
    } catch {
        if (!$_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 401) { throw }
    }
    $auth = @(
        @{ Authorization = "Bearer $hostToken" },
        @{ Authorization = "Bearer $phoneToken" }
    )
    for ($i=0; $i -lt 2; $i++) {
        $head = Invoke-WebRequest -UseBasicParsing -Uri $path -Method Head -Headers $auth[$i] -TimeoutSec 4
        if ($head.StatusCode -ne 204) { throw 'Assigned role was not accepted.' }
        $bytes = [byte[]]@(4, 97, $i, 255)
        $post = Invoke-WebRequest -UseBasicParsing -Uri $path -Method Post -Headers $auth[$i] -Body $bytes -ContentType 'application/octet-stream' -TimeoutSec 4
        if ($post.StatusCode -ne 204) { throw 'Relay did not accept packet.' }
        $get = Invoke-WebRequest -UseBasicParsing -Uri $path -Method Get -Headers $auth[1-$i] -TimeoutSec 5
        $actual = ([BitConverter]::ToString($get.RawContentStream.ToArray()))
        if ($get.StatusCode -ne 200 -or $actual -ne ([BitConverter]::ToString($bytes))) { throw 'Relay data differed.' }
    }
    'Packaged web relay: health OK, anonymous denied and two-way datagrams verified on localhost.'
} finally {
    $rng.Dispose()
    if ($p -and !$p.HasExited) { Stop-Process -Id $p.Id -ErrorAction SilentlyContinue }
    foreach ($file in $logs) {
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
    }
}
