[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$latest = Join-Path $root 'target\latest'
$coordinator = Join-Path $latest 'localnet-rendezvous.exe'
$apk = Join-Path $latest 'LocalNet-Android-debug.apk'

if (!(Test-Path -LiteralPath $coordinator -PathType Leaf) -or !(Test-Path -LiteralPath $apk -PathType Leaf)) {
    throw 'Build the current bundle with scripts\build-latest.ps1 before running this check.'
}
$index = @{}
foreach ($line in (Get-Content -LiteralPath (Join-Path $latest 'SHA256SUMS.txt'))) {
    if ($line -notmatch '^([A-Fa-f0-9]{64})  ([A-Za-z0-9._-]+)$' -or $index.ContainsKey($Matches[2])) {
        throw 'Invalid checksum manifest.'
    }
    $index[$Matches[2]] = $Matches[1]
}
foreach ($asset in @('localnet-rendezvous.exe','localnet-service-next.exe','LocalNet-Android-debug.apk')) {
    if ((Get-FileHash -LiteralPath (Join-Path $latest $asset)).Hash -ne $index[$asset]) {
        throw "Checksums do not match for $asset."
    }
}

$oldPath = $env:LOCALNET_TEST_COORD_EXE
$oldGoProxy = $env:GOPROXY
$oldAndroidHome = $env:ANDROID_HOME
Push-Location (Join-Path $root 'windows\service')
try {
    $env:GOPROXY = 'off'
    & go test -mod=readonly -count=1 -run 'TestCoordinatorObservesTheActualWindowsWireGuardBind|TestWireGuardEndToEndOverTLSRelay' -v .
    if ($LASTEXITCODE -ne 0) { throw 'Windows Bind or WireGuard relay test failed.' }

    Set-Location (Join-Path $root 'android')
    $env:LOCALNET_TEST_COORD_EXE = $coordinator
    if (!$env:ANDROID_HOME -and !$env:ANDROID_SDK_ROOT) {
        $defaultSdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
        if (Test-Path -LiteralPath (Join-Path $defaultSdk 'platforms') -PathType Container) {
            $env:ANDROID_HOME = $defaultSdk
        }
    }
    & .\gradlew.bat --offline --no-daemon testDebugUnitTest --rerun --tests 'net.localnet.android.core.PackagedCoordinatorTest'
    if ($LASTEXITCODE -ne 0) { throw 'Packaged coordinator integration failed.' }
    $report = Join-Path (Get-Location).Path 'app\build\test-results\testDebugUnitTest\TEST-net.localnet.android.core.PackagedCoordinatorTest.xml'
    [xml] $result = Get-Content -LiteralPath $report
    if ($result.testsuite.tests -ne '1' -or $result.testsuite.failures -ne '0' -or
        $result.testsuite.errors -ne '0' -or $result.testsuite.skipped -ne '0') {
        throw 'The packaged coordinator test did not complete successfully.'
    }
    Write-Output 'LocalNet verified: packaged Go coordinator to Android transport; Windows WireGuard Bind and TLS fallback tests passed.'
} finally {
    $env:LOCALNET_TEST_COORD_EXE = $oldPath
    $env:GOPROXY = $oldGoProxy
    $env:ANDROID_HOME = $oldAndroidHome
    Pop-Location
}
