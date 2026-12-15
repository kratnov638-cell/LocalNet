[CmdletBinding()]
param(
    [string]$DestinationDirectory = (Join-Path $PSScriptRoot '..\target\release')
)

$ErrorActionPreference = 'Stop'

$version = '0.14.1'
$archiveUrl = "https://www.wintun.net/builds/wintun-$version.zip"
$archiveSha256 = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
$dllSha256 = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
$destination = [System.IO.Path]::GetFullPath($DestinationDirectory)
$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) "localnet-wintun-$version-$PID"
$archivePath = Join-Path $temporaryRoot "wintun-$version.zip"

if (Test-Path -LiteralPath $temporaryRoot) {
    throw "Temporary extraction directory already exists; refusing to overwrite: $temporaryRoot"
}

try {
    New-Item -ItemType Directory -Path $temporaryRoot | Out-Null
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing

    $actualArchiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
    if ($actualArchiveHash -ne $archiveSha256) {
        throw "Official Wintun archive SHA-256 mismatch: $actualArchiveHash"
    }

    $extractPath = Join-Path $temporaryRoot 'extracted'
    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractPath
    $sourceDll = Join-Path $extractPath 'wintun\bin\amd64\wintun.dll'
    $sourceLicense = Join-Path $extractPath 'wintun\LICENSE.txt'
    if (!(Test-Path -LiteralPath $sourceDll -PathType Leaf) -or !(Test-Path -LiteralPath $sourceLicense -PathType Leaf)) {
        throw 'The verified Wintun archive does not contain the expected amd64 DLL and license.'
    }

    $actualDllHash = (Get-FileHash -LiteralPath $sourceDll -Algorithm SHA256).Hash
    if ($actualDllHash -ne $dllSha256) {
        throw "Wintun amd64 DLL SHA-256 mismatch: $actualDllHash"
    }
    $signature = Get-AuthenticodeSignature -FilePath $sourceDll
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $signature.SignerCertificate.Subject -notmatch 'CN=WireGuard LLC') {
        throw "Wintun DLL signature is not validly signed by WireGuard LLC: $($signature.Status)"
    }
    $fileVersion = (Get-Item -LiteralPath $sourceDll).VersionInfo.FileVersion
    if ($fileVersion -ne $version) {
        throw "Unexpected Wintun DLL file version: $fileVersion"
    }

    New-Item -ItemType Directory -Path $destination -Force | Out-Null
    $destinationDll = Join-Path $destination 'wintun.dll'
    $destinationLicense = Join-Path $destination 'wintun-LICENSE.txt'
    if (Test-Path -LiteralPath $destinationDll -PathType Leaf) {
        $existingHash = (Get-FileHash -LiteralPath $destinationDll -Algorithm SHA256).Hash
        if ($existingHash -ne $dllSha256) {
            throw "Refusing to overwrite an unrecognized existing wintun.dll: $destinationDll"
        }
    } else {
        Copy-Item -LiteralPath $sourceDll -Destination $destinationDll
    }
    if (!(Test-Path -LiteralPath $destinationLicense -PathType Leaf)) {
        Copy-Item -LiteralPath $sourceLicense -Destination $destinationLicense
    }

    Write-Output "Staged official Wintun $version amd64 runtime: $destinationDll"
    Write-Output "Archive SHA-256: $actualArchiveHash"
    Write-Output "DLL SHA-256: $actualDllHash"
    Write-Output "Authenticode: $($signature.Status) ($($signature.SignerCertificate.Subject))"
    Write-Warning 'Staging does not install a driver. WintunCreateAdapter may update an older installed Wintun driver to this DLL version and temporarily cycle existing Wintun adapters; obtain explicit approval before starting a tunnel when the installed driver is older.'
} finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}
