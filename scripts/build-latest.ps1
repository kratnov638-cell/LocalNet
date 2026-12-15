[CmdletBinding()]
param([switch]$Offline)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$output = Join-Path $root 'target\latest'
$stage = Join-Path $root ('target\.latest-' + [Guid]::NewGuid().ToString('N'))
$files = @('LocalNet.exe', 'localnet-service-next.exe', 'localnet-relay.exe', 'localnet-relay-linux-amd64', 'localnet-rendezvous.exe', 'localnet-rendezvous-linux-amd64', 'localnet-rendezvous-linux-arm64', 'localnet-web-relay.exe', 'localnet-web-relay-linux-amd64', 'LocalNet-Android-debug.apk', 'wintun.dll', 'wintun-LICENSE.txt', 'SHA256SUMS.txt')
function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed ($LASTEXITCODE)." }
}
if (-not $env:JAVA_HOME -or -not ($env:ANDROID_HOME -or $env:ANDROID_SDK_ROOT)) {
    throw 'Set JAVA_HOME to JDK 17 and ANDROID_HOME (or ANDROID_SDK_ROOT) to an Android SDK with platform 37.'
}
$oldGoOs = $env:GOOS; $oldGoArch = $env:GOARCH; $oldCgo = $env:CGO_ENABLED; $oldProxy = $env:GOPROXY
New-Item -ItemType Directory -Path $stage | Out-Null
Push-Location $root
try {
    $cargoArgs = @('build', '--locked', '--release', '-p', 'localnet-ui')
    if ($Offline) { $cargoArgs += '--offline'; $env:GOPROXY = 'off' }
    Invoke-Checked 'cargo' $cargoArgs
    Copy-Item -LiteralPath 'target/release/localnet.exe' -Destination (Join-Path $stage 'LocalNet.exe')

    Set-Location 'windows/service'
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-service-next.exe'), '.')
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-relay.exe'), './cmd/localnet-relay')
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-rendezvous.exe'), './cmd/localnet-rendezvous')
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-web-relay.exe'), './cmd/localnet-web-relay')
    $env:GOOS = 'linux'
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-relay-linux-amd64'), './cmd/localnet-relay')
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-rendezvous-linux-amd64'), './cmd/localnet-rendezvous')
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-web-relay-linux-amd64'), './cmd/localnet-web-relay')
    $env:GOARCH = 'arm64'
    Invoke-Checked 'go' @('build', '-mod=readonly', '-trimpath', '-o', (Join-Path $stage 'localnet-rendezvous-linux-arm64'), './cmd/localnet-rendezvous')

    Set-Location (Join-Path $root 'android')
    $gradleArgs = @('--no-daemon', 'assembleDebug')
    if ($Offline) { $gradleArgs += '--offline' }
    Invoke-Checked '.\gradlew.bat' $gradleArgs
    Copy-Item -LiteralPath 'app/build/outputs/apk/debug/app-debug.apk' -Destination (Join-Path $stage 'LocalNet-Android-debug.apk')

    Set-Location $root
    $runtime = Join-Path $root 'target\release'
    if ((Test-Path -LiteralPath (Join-Path $runtime 'wintun.dll') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $runtime 'wintun-LICENSE.txt') -PathType Leaf)) {
        Copy-Item -LiteralPath (Join-Path $runtime 'wintun.dll'), (Join-Path $runtime 'wintun-LICENSE.txt') -Destination $stage
    } elseif ($Offline) {
        throw 'Offline build requires the verified Wintun runtime in target\release. Run scripts\fetch-wintun.ps1 first.'
    } else {
        & (Join-Path $PSScriptRoot 'fetch-wintun.ps1') -DestinationDirectory $stage
    }
    $wintunHash = @{'wintun.dll'='E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE';'wintun-LICENSE.txt'='183ADAC21E7D96C508C8FD34D394B7B6708BC81564AD1BAD61AB66143A008CD2'}
    foreach ($name in $wintunHash.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $stage $name)).Hash -ne $wintunHash[$name]) { throw "Unexpected Wintun file: $name" }
    }
    $hashLines = foreach ($name in $files) {
        if ($name -ne 'SHA256SUMS.txt') { '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $stage $name)).Hash.ToLowerInvariant(),$name }
    }
    Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Value $hashLines -Encoding ASCII

    if (Test-Path -LiteralPath $output) {
        $dir = Get-Item -LiteralPath $output -Force
        if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'target\latest must be a regular directory.'
        }
        foreach ($item in (Get-ChildItem -LiteralPath $output -Force)) {
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Name -notin $files) {
                throw "Refusing to overwrite an unmanaged item: $($item.Name)"
            }
        }
        foreach ($name in $files) {
            Move-Item -LiteralPath (Join-Path $stage $name) -Destination (Join-Path $output $name) -Force
        }
    } else {
        Rename-Item -LiteralPath $stage -NewName 'latest'
    }
    Write-Output "Latest developer builds: $output (not installed)"
} finally {
    Pop-Location
    $env:GOOS = $oldGoOs; $env:GOARCH = $oldGoArch; $env:CGO_ENABLED = $oldCgo; $env:GOPROXY = $oldProxy
    if (Test-Path -LiteralPath $stage -PathType Container) {
        foreach ($name in $files) {
            $file = Join-Path $stage $name
            if (Test-Path -LiteralPath $file -PathType Leaf) { [IO.File]::Delete($file) }
        }
        [IO.Directory]::Delete($stage)
    }
}
