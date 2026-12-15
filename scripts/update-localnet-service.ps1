[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CurrentHash,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$NewHash
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell as Administrator. No changes were made.'
}
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$source = Join-Path $root 'target\latest\localnet-service-next.exe'
$dest = Join-Path $root 'target\release\localnet-service-next.exe'
$svc = Get-CimInstance Win32_Service -Filter "Name='LocalNet'"
if (!$svc -or $svc.StartName -ne 'LocalSystem' -or $svc.PathName.Trim('"') -ine $dest -or $svc.State -ne 'Running') {
    throw 'Unexpected LocalNet service configuration. No changes were made.'
}
function Assert-Build([string]$Path, [string]$Hash) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Hash) {
        throw 'Unexpected LocalNet executable or checksum.'
    }
}
foreach ($directory in @($root,(Join-Path $root 'target'),(Split-Path $source),(Split-Path $dest))) {
    $item = Get-Item -LiteralPath $directory -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected LocalNet build directory.'
    }
}
Assert-Build $source $NewHash
Assert-Build $dest $CurrentHash
if ($NewHash -ieq $CurrentHash) { throw 'The requested build is already installed.' }

$backupDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'LocalNet-RepositoryArchive'
[IO.Directory]::CreateDirectory($backupDir) | Out-Null
if ((Get-Item -LiteralPath $backupDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Unexpected LocalNet backup directory.'
}
$id = [guid]::NewGuid().ToString('N')
$backup = Join-Path $backupDir "LocalNet-before-service-update-$id.exe"
$staged = Join-Path (Split-Path $dest) "localnet-service-update-$id.tmp"
[IO.File]::Copy($dest,$backup,$false)
Assert-Build $backup $CurrentHash

function Wait-LocalNet([string]$State) {
    (Get-Service LocalNet).WaitForStatus($State,[TimeSpan]::FromSeconds(15))
}
function Start-LocalNet {
    Start-Service LocalNet
    Wait-LocalNet Running
    Start-Sleep -Seconds 2
    if ((Get-Service LocalNet).Status -ne 'Running') { throw 'LocalNet did not remain running.' }
}
$stoppedForUpdate = $false
$replaced = $false
try {
    [IO.File]::Copy($source,$staged,$false)
    Assert-Build $staged $NewHash
    $stoppedForUpdate = $true
    Stop-Service LocalNet
    Wait-LocalNet Stopped
    [IO.File]::Replace($staged,$dest,[NullString]::Value)
    $replaced = $true
    Assert-Build $dest $NewHash
    Start-LocalNet
    'LOCALNET_SERVICE_UPDATE_OK'
} catch {
    $original = $_
    if ($stoppedForUpdate) {
        try {
            if ($replaced) {
                if ((Get-Service LocalNet).Status -ne 'Stopped') { Stop-Service LocalNet; Wait-LocalNet Stopped }
                Assert-Build $backup $CurrentHash
                [IO.File]::Copy($backup,$dest,$true)
                Assert-Build $dest $CurrentHash
            }
            if ((Get-Service LocalNet).Status -ne 'Running') { Start-LocalNet }
        } catch { throw "LOCALNET_UPDATE_NEEDS_ATTENTION: $backup" }
        throw "LOCALNET_UPDATE_ROLLED_BACK: $($original.Exception.Message)"
    }
    throw $original
} finally {
    if (Test-Path -LiteralPath $staged -PathType Leaf) { Remove-Item -LiteralPath $staged -Force }
}
