[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    [switch]$IsolatedVm
)
$ErrorActionPreference='Stop'
if(!$IsolatedVm){throw 'Run only in a clean, disposable Windows guest. Pass -IsolatedVm to confirm.'}
$model=(Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Model
if($model -notmatch 'Virtual Machine|VirtualBox|VMware Virtual Platform|KVM|QEMU'){
    throw 'Refusing to run the clean-install test on a non-guest system.'
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if(!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
    throw 'Open PowerShell as Administrator inside the disposable guest.'
}
$state=Join-Path $env:ProgramData 'LocalNet'
$installDir=Join-Path $env:ProgramFiles 'LocalNet'
if((Get-Service LocalNet -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $state) -or
   (Test-Path -LiteralPath $installDir)){
    throw 'This guest already has LocalNet state. Refusing to modify it.'
}
$path=(Resolve-Path -LiteralPath $Installer).Path
if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){
    throw 'Installer must be a regular file.'
}
if((Split-Path $path -Leaf) -ine 'LocalNet-Windows-x64-Setup.exe'){throw 'Expected the release setup EXE.'}
$manifestPath=Join-Path (Split-Path $path -Parent) 'SHA256SUMS.txt'
$expected=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()+'  LocalNet-Windows-x64-Setup.exe'
if($expected -cnotin @(Get-Content -LiteralPath $manifestPath)){throw 'Installer checksum mismatch.'}
$log=Join-Path $env:TEMP ('LocalNetInstallQA-'+[guid]::NewGuid().ToString('N')+'.log')
function Invoke-Setup([string]$Binary,[string[]]$Arguments){
    $proc=Start-Process -FilePath $Binary -ArgumentList $Arguments -WindowStyle Hidden -Wait -PassThru
    if($proc.ExitCode -ne 0){throw "Installer exit code: $($proc.ExitCode) (local guest log: $log)"}
}
function Read-Full([IO.Stream]$Pipe,[byte[]]$Buffer) {
    $pos=0
    while($pos -lt $Buffer.Length) {
        $deadline=[Threading.CancellationTokenSource]::new(5000)
        try { $n=$Pipe.ReadAsync($Buffer,$pos,$Buffer.Length-$pos,$deadline.Token).GetAwaiter().GetResult() }
        finally { $deadline.Dispose() }
        if($n -le 0){throw 'Unexpected IPC end of data.'}
        $pos+=$n
    }
}
function Send-LocalNet([string]$Operation){
    $stream=[IO.Pipes.NamedPipeClientStream]::new(
      '.', 'LocalNet.Control.v1', [IO.Pipes.PipeDirection]::InOut,
      [IO.Pipes.PipeOptions]::Asynchronous,
      [Security.Principal.TokenImpersonationLevel]::Impersonation
    )
    try {
        $stream.Connect(4000)
        $req=[Text.Encoding]::UTF8.GetBytes('{"version":1,"request_id":7,"command":{"op":"'+$Operation+'"}}')
        $prefix=[BitConverter]::GetBytes([uint32]$req.Length)
        $stream.Write($prefix,0,4)
        $stream.Write($req,0,$req.Length)
        $stream.Flush()
        $prefix=[byte[]]::new(4)
        Read-Full $stream $prefix
        $size=[BitConverter]::ToUInt32($prefix,0)
        if($size -lt 2 -or $size -gt 65536){throw 'Unexpected IPC frame size.'}
        $response=[byte[]]::new($size)
        Read-Full $stream $response
        $result=[Text.Encoding]::UTF8.GetString($response)|ConvertFrom-Json
        if($result.request_id -ne 7 -or $result.result.status -ne 'ok'){
            throw "LocalNet operation failed: $Operation ($($result.result.code))"
        }
        return $result.result.data
    } finally { $stream.Dispose() }
}
function Wait-Tunnel([bool]$Up) {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    do {
        $status=(Send-LocalNet 'get_status').status
        if(($status.adapter -eq 'up') -eq $Up){return}
        Start-Sleep -Milliseconds 250
    } while($clock.Elapsed.TotalSeconds -lt 15)
    throw 'LocalNet adapter did not reach the expected state.'
}
$wasInstalled=$false
$completed=$false
try {
    Invoke-Setup $path @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',('/LOG="'+$log+'"'))
    $wasInstalled=$true
    (Get-Service LocalNet).WaitForStatus('Running',[TimeSpan]::FromSeconds(15))
    $svc=Get-CimInstance Win32_Service -Filter "Name='LocalNet'"
    $helper=Join-Path $installDir 'localnet-service-next.exe'
    if($svc.PathName.Trim('"') -ine $helper -or $svc.StartName -ne 'LocalSystem' -or $svc.StartMode -ne 'Auto'){
        throw 'Unexpected LocalNet service configuration.'
    }
    foreach($name in @('LocalNet.exe','localnet-service-next.exe','wintun.dll','licenses\wintun-LICENSE.txt')){
        if(!(Test-Path -LiteralPath (Join-Path $installDir $name) -PathType Leaf)){throw "Not installed: $name"}
    }
    'WINDOWS_INSTALL_SCM_AND_FILES_OK'
    $status=(Send-LocalNet 'get_status').status
    if($status.state -ne 'ready'){throw 'Installed service did not report Ready.'}
    $null=Send-LocalNet 'create_network'
    $net=Send-LocalNet 'get_network'
    if(!$net.local_overlay_ipv4){throw 'Fresh network missing local overlay address.'}
    $null=Send-LocalNet 'start_tunnel'
    Wait-Tunnel $true
    $null=Send-LocalNet 'stop_tunnel'
    Wait-Tunnel $false
    'WINDOWS_IPC_NETWORK_AND_TUNNEL_OK'
    $completed=$true
} finally {
    # Never invoke an uninstaller from an installation we did not start or own.
    $uninstaller=Join-Path $installDir 'unins000.exe'
    if($wasInstalled -and (Test-Path -LiteralPath $uninstaller -PathType Leaf)){
        Invoke-Setup $uninstaller @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
        if((Get-Service LocalNet -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath (Join-Path $installDir 'LocalNet.exe'))){
            throw 'Windows uninstall left service or application files installed.'
        }
        'WINDOWS_UNINSTALL_OK'
    } elseif($wasInstalled) {throw 'Expected installer-owned uninstaller not found.'}
}
if($completed){'WINDOWS_CLEAN_INSTALL_SMOKE_OK'}
