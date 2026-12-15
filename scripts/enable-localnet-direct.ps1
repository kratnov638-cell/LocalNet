[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$StunEndpoint,
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
if ($StunEndpoint -cnotmatch '^(?<ip>(?:[0-9]{1,3}\.){3}[0-9]{1,3}):(?<port>[0-9]{1,5})$') {
    throw 'Expected a numeric IPv4 STUN endpoint with port.'
}
$ip = $null
$port = [int]$Matches.port
if (![Net.IPAddress]::TryParse($Matches.ip,[ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or
    $ip.ToString() -cne $Matches.ip -or $port -notin 1..65535) { throw 'Invalid IPv4 STUN endpoint.' }
$octets = $ip.GetAddressBytes()
$a,$b,$c,$unused = $octets
if ($a -in @(0,10,127) -or $a -ge 224 -or ($a -eq 100 -and $b -in 64..127) -or
    ($a -eq 169 -and $b -eq 254) -or ($a -eq 172 -and $b -in 16..31) -or
    ($a -eq 192 -and (($b -eq 168) -or ($b -eq 0 -and $c -in 0,2) -or ($b -eq 88 -and $c -eq 99))) -or
    ($a -eq 198 -and (($b -in 18..19) -or ($b -eq 51 -and $c -eq 100))) -or
    ($a -eq 203 -and $b -eq 0 -and $c -eq 113)) { throw 'STUN must have a public IPv4 address.' }
$endpoint = "$($ip.ToString()):$port"
if (!$PSCmdlet.ShouldProcess('LocalNet coordinator configuration', $(if($Remove){'Remove matching HTTPS-assisted STUN mode'}else{'Enable HTTPS-assisted STUN mode'}))) {return}
$p = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open PowerShell as Administrator. No changes were made.' }
$base = [IO.Path]::GetFullPath($env:ProgramData)
$dir = Join-Path $base 'LocalNet'
foreach($folder in @($base,$dir)){
    $item = Get-Item -LiteralPath $folder -Force
    if(!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Unexpected LocalNet configuration directory.'
    }
}
$id = [Guid]::NewGuid().ToString('N')
$task = "LocalNetDirectSetup-$id"
$work = Join-Path $base "LocalNetDirectSetup-$id"
New-Item -ItemType Directory -Path $work | Out-Null
$registered = $false
try {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    Set-Acl -LiteralPath $work -AclObject $acl
    $scriptPath = Join-Path $work 'worker.ps1'
    $receipt = Join-Path $work 'result.txt'
    $worker = @'
param([string]$ConfigRoot,[string]$Endpoint,[switch]$Remove)
$ErrorActionPreference = 'Stop'
function Test-SystemOnly([Security.AccessControl.FileSecurity]$Acl) {
    $sddl = $Acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    # Windows may add an auto-inheritance marker to a protected DACL.
    $sddl = $sddl -creplace '^D:PAI\(', 'D:P('
    return ($Acl.AreAccessRulesProtected -and
        $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-18' -and
        $sddl -ceq 'D:P(A;;FA;;;SY)')
}
$finished = Join-Path $PSScriptRoot 'result.txt'
$temporary = Join-Path $PSScriptRoot 'coordinator-tmp.conf'
$file = Join-Path $ConfigRoot 'coordinator.conf'
$stage = "check-directory"
try {
    $current = Get-Item -LiteralPath $ConfigRoot -Force
    if(!$current.PSIsContainer -or ($current.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid config directory'}
    $expected = "stun $Endpoint"
    if (Test-Path -LiteralPath $file) {
        $stage = "check-existing"
        $old = Get-Item -LiteralPath $file -Force
        if($old.PSIsContainer -or $old.Length -gt 64 -or ($old.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Existing configuration preserved'}
        $oldAcl = Get-Acl -LiteralPath $file
        if (!(Test-SystemOnly $oldAcl) -or
            [IO.File]::ReadAllText($file).Trim() -cne $expected) { throw 'Existing configuration preserved' }
        if($Remove) { [IO.File]::Delete($file) }
    } elseif (!$Remove) {
        $stage = "create-staging-file"
        [IO.File]::WriteAllText($temporary,$expected,[Text.Encoding]::ASCII)
        $acl = New-Object Security.AccessControl.FileSecurity
        $acl.SetSecurityDescriptorSddlForm('O:SYD:P(A;;FA;;;SY)')
        $stage = "set-protected-acl"
        Set-Acl -LiteralPath $temporary -AclObject $acl
        $stage = "verify-protected-acl"
        $check = Get-Acl -LiteralPath $temporary
        if (!(Test-SystemOnly $check)) {throw 'Protected ACL verification failed'}
        $stage = "publish-config"
        [IO.File]::Move($temporary,$file)
    }
    $result = if($Remove){'LOCALNET_DIRECT_MODE_REMOVED'}else{'LOCALNET_DIRECT_MODE_READY'}
} catch {
    $result = "LOCALNET_DIRECT_MODE_NOT_CHANGED: $stage ($($_.Exception.GetType().Name))"
} finally {
    if(Test-Path -LiteralPath $temporary -PathType Leaf){[IO.File]::Delete($temporary)}
    [IO.File]::WriteAllText($finished,$result,[Text.Encoding]::ASCII)
}
'@
    [IO.File]::WriteAllText($scriptPath,$worker,[Text.UTF8Encoding]::new($true))
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $scriptPath +
        '" -ConfigRoot "' + $dir + '" -Endpoint ' + $endpoint
    if($Remove){$arguments += ' -Remove'}
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments
    Register-ScheduledTask -TaskName $task -Action $action -User 'SYSTEM' -RunLevel Highest | Out-Null
    $registered = $true
    Start-ScheduledTask -TaskName $task
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $receipt -PathType Leaf) -and $clock.Elapsed.TotalSeconds -lt 12) { Start-Sleep -Milliseconds 200 }
    if (!(Test-Path -LiteralPath $receipt -PathType Leaf)) { throw 'LocalNet direct configuration did not report completion.' }
    $result = [IO.File]::ReadAllText($receipt)
    if ($result -cnotmatch '^LOCALNET_DIRECT_MODE_(READY|REMOVED)$') { throw $result }
    $result
} finally {
    if($registered){
        Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    }
    foreach($name in @('worker.ps1','result.txt')) {
        $item = Join-Path $work $name
        if(Test-Path -LiteralPath $item -PathType Leaf){[IO.File]::Delete($item)}
    }
    if(@(Get-ChildItem -LiteralPath $work -Force).Count -eq 0){[IO.Directory]::Delete($work)}
}
