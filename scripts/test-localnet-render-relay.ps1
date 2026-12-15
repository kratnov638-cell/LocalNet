[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Origin,
    [Parameter(Mandatory=$true)][string]$HostToken,
    [Parameter(Mandatory=$true)][string]$PhoneToken
)
$ErrorActionPreference = 'Stop'
if ($HostToken -cnotmatch '^[0-9a-f]{64}$' -or $PhoneToken -cnotmatch '^[0-9a-f]{64}$' -or
    $HostToken -ceq $PhoneToken) {
    throw 'The original PowerShell window must contain two different 64-character relay keys.'
}
$uri = [Uri]$Origin
if ($uri.Scheme -ne 'https' -or $uri.Host -cnotmatch '^[a-z0-9-]+[.]onrender[.]com$' -or
    !$uri.IsDefaultPort -or $uri.AbsolutePath -ne '/' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment) {
    throw 'Expected a Render HTTPS origin with no path.'
}
$relay = $uri.GetLeftPart([UriPartial]::Authority) + '/localnet/v1/datagram'
$health = $uri.GetLeftPart([UriPartial]::Authority) + '/healthz'
try {
    $reply = Invoke-WebRequest -UseBasicParsing -Uri $health -MaximumRedirection 0 -TimeoutSec 45
    if ($reply.StatusCode -ne 200 -or $reply.Content.Trim() -ne 'LOCALNET_WEB_RELAY_READY') {
        throw 'Relay health did not match.'
    }
} catch {
    throw 'Health check failed. Verify the service is Live and try again after it wakes.'
}
$auth = @(
    @{Authorization="Bearer $HostToken"},
    @{Authorization="Bearer $PhoneToken"}
)
function Invoke-RelayRequest($Method, $Role, $Body) {
    try {
        $params = @{Uri=$relay; Method=$Method; Headers=$auth[$Role]; UseBasicParsing=$true; MaximumRedirection=0; TimeoutSec=22; ErrorAction='Stop'}
        if ($null -ne $Body) { $params['Body']=$Body; $params['ContentType']='application/octet-stream' }
        return Invoke-WebRequest @params
    } catch {
        $code = 'network failure'
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode) { $code = 'HTTP ' + [int]$_.Exception.Response.StatusCode }
        $roleName = @('PC','phone')[$Role]
        throw "$Method for $roleName failed: $code."
    }
}
foreach ($role in 0,1) {
    if ((Invoke-RelayRequest Head $role $null).StatusCode -ne 204) { throw 'A relay key was not accepted.' }
}
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    foreach ($role in 0,1) {
        $payload = [byte[]]::new(24)
        $rng.GetBytes($payload)
        $payload[0] = 0xfe
        if ((Invoke-RelayRequest Post $role $payload).StatusCode -ne 204) { throw 'Relay did not accept the test datagram.' }
        $reply = Invoke-RelayRequest Get (1-$role) $null
        if ($reply.StatusCode -ne 200 -or [BitConverter]::ToString($reply.RawContentStream.ToArray()) -ne [BitConverter]::ToString($payload)) {
            throw 'Relay did not return the same test datagram; do not install the new client yet.'
        }
    }
} finally {
    $rng.Dispose()
}
Write-Output 'LOCALNET_RENDER_RELAY_OK: both keys accepted; two-way test datagrams matched.'
