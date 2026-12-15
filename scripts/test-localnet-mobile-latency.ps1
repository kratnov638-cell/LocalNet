[CmdletBinding()]
param([string]$Peer = '10.77.0.6',[ValidateRange(1,60)][int]$Samples = 30,[ValidateRange(500,5000)][int]$TimeoutMs = 1200)
$ErrorActionPreference = 'Stop'
if ($Peer -notmatch '^10\.77\.0\.(?:[2-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-4])$') {
    throw 'Expected an existing LocalNet peer in 10.77.0.2-254.'
}
function Assert-LocalNetRoute {
    $items = @(Find-NetRoute -RemoteIPAddress $Peer)
    $route = $items | Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | Select-Object -First 1
    $source = $items | Where-Object { $_.PSObject.Properties['IPAddress'] } | Select-Object -First 1
    if (!$route -or $route.InterfaceAlias -ne 'LocalNet' -or !$source -or $source.IPAddress -ne '10.77.0.1') {
        throw 'Expected LocalNet route and source address 10.77.0.1; no further probes sent.'
    }
}
function Report-Rtt([string]$Label, [int]$Sent, [long[]]$Rtt) {
    $ordered = @($Rtt | Sort-Object)
    $n = $ordered.Count
    if (!$n) { return "$Label sent=$Sent replies=0 no_reply=$Sent" }
    $median = ($ordered[[int][math]::Floor(($n-1)/2)] + $ordered[[int][math]::Ceiling(($n-1)/2)]) / 2
    $p95 = $ordered[[int][math]::Ceiling($n*0.95)-1]
    return "$Label sent=$Sent replies=$n no_reply=$($Sent-$n) min_ms=$($ordered[0]) median_ms=$median p95_ms=$p95 max_ms=$($ordered[$n-1])"
}
Assert-LocalNetRoute
$ping = [Net.NetworkInformation.Ping]::new()
$rows = @()
$ip = [Net.IPAddress]::Parse($Peer)
$options = [Net.NetworkInformation.PingOptions]::new(64,$true)
$packets = @{32=[byte[]]::new(32);1200=[byte[]]::new(1200)}
try {
    for ($i=0; $i -lt 3; $i++) {
        $null = $ping.Send($ip,$TimeoutMs,$packets[32],$options)
        Start-Sleep -Milliseconds 250
    }
    for ($i=0; $i -lt $Samples; $i++) {
        if ($i % 5 -eq 0) { Assert-LocalNetRoute }
        $size = if ($i % 3 -eq 0) { 1200 } else { 32 }
        $reply = $ping.Send($ip,$TimeoutMs,$packets[$size],$options)
        $rows += [pscustomobject]@{Size=$size;Status=$reply.Status;Ms=$reply.RoundtripTime}
        Start-Sleep -Milliseconds 650
    }
    Assert-LocalNetRoute
} finally { $ping.Dispose() }
$passed = @($rows | Where-Object Status -eq 'Success')
Report-Rtt 'OVERALL' $rows.Count @($passed | Select-Object -ExpandProperty Ms)
foreach ($bytes in @(32,1200)) {
    Report-Rtt "PAYLOAD_$($bytes)B" @($rows | Where-Object Size -eq $bytes).Count @($passed | Where-Object Size -eq $bytes | Select-Object -ExpandProperty Ms)
}
$rows | Where-Object Status -ne 'Success' | Group-Object Status | ForEach-Object { "PING_STATUS $($_.Name)=$($_.Count)" }
