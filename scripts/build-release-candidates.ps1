[CmdletBinding()]
param(
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$Version = '0.2.0',
    [string]$InnoCompiler,
    [switch]$Offline,
    [switch]$RequireAndroidSigning
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$output = Join-Path $root 'target\release-candidate'
$latest = Join-Path $root 'target\latest'
$android = Join-Path $root 'android'
if(!$env:JAVA_HOME) {
    $java = Get-Command java.exe -ErrorAction SilentlyContinue
    if($java){$env:JAVA_HOME=Split-Path (Split-Path $java.Source)}
}
if(!$env:ANDROID_HOME -and !$env:ANDROID_SDK_ROOT) {
    $fallback=Join-Path $env:LOCALAPPDATA 'Android\Sdk'
    if(Test-Path -LiteralPath (Join-Path $fallback 'platforms') -PathType Container){$env:ANDROID_HOME=$fallback}
}
$androidSdk=if($env:ANDROID_HOME){$env:ANDROID_HOME}else{$env:ANDROID_SDK_ROOT}
if(!$androidSdk){throw 'Set ANDROID_HOME to the Android SDK.'}
if(!$InnoCompiler) {
    $inno=Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if($inno){$InnoCompiler=$inno.Source}
    else {
        $InnoCompiler=@(
            (Join-Path $env:LOCALAPPDATA 'LocalNetBuildTools\InnoSetup6\ISCC.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
            (Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 7\ISCC.exe')
        ) | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
    }
}
if(!$InnoCompiler -or !(Test-Path -LiteralPath $InnoCompiler -PathType Leaf)){throw 'Set -InnoCompiler to the official Inno Setup ISCC.exe.'}
$store=$env:LOCALNET_ANDROID_KEYSTORE
$alias=$env:LOCALNET_ANDROID_KEY_ALIAS
$hasSigning=$store -and $alias -and $env:LOCALNET_ANDROID_STORE_PASSWORD -and $env:LOCALNET_ANDROID_KEY_PASSWORD
if(($RequireAndroidSigning -or $store -or $alias) -and !$hasSigning) {
    throw 'Set all four LOCALNET_ANDROID signing environment variables. Do not put credentials in the repository.'
}
$apksigner=$null
if($hasSigning) {
    $store=(Resolve-Path -LiteralPath $store).Path
    if($store.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Keep the Android keystore outside the Git workspace.'
    }
    $bt=Get-ChildItem (Join-Path $androidSdk 'build-tools') -Directory | Sort-Object Name -Descending |
        Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'apksigner.bat') -PathType Leaf} | Select-Object -First 1
    if(!$bt){throw 'Android Build Tools with apksigner are required.'}
    $apksigner=Join-Path $bt.FullName 'apksigner.bat'
}
$versionCheck='versionName\s*=\s*"'+[regex]::Escape($Version)+'"'
if(!(Select-String -LiteralPath (Join-Path $android 'app\build.gradle.kts') -Pattern $versionCheck -Quiet)) {
    throw 'Android and Windows release version must match.'
}
function Invoke-Verified([string]$Exe,[string[]]$Arguments){
    & $Exe @Arguments
    if($LASTEXITCODE -ne 0){throw "Build step failed: $([IO.Path]::GetFileName($Exe)) (exit $LASTEXITCODE)"}
}
$buildArgs=@()
if($Offline){$buildArgs += '-Offline'}
$null=New-Item -ItemType Directory -Force -Path $output
if((Get-Item -LiteralPath $output -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected release output path.'}
$windowsOut=Join-Path $output 'LocalNet-Windows-x64-Setup.exe'
$unsigned=Join-Path $output 'LocalNet-Android-unsigned.apk'
$signed=Join-Path $output 'LocalNet-Android.apk'
$manifest=Join-Path $output 'SHA256SUMS.txt'
# Clear prior outputs before building so a failed run cannot masquerade as success.
foreach($path in @($manifest,$windowsOut,$signed,$signed+'.idsig',$unsigned)) {
    if(Test-Path -LiteralPath $path -PathType Leaf) {
        if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected artifact link.'}
        Remove-Item -LiteralPath $path -Force
    }
}
Invoke-Verified 'powershell.exe' (@('-NoProfile','-ExecutionPolicy','RemoteSigned','-File',(Join-Path $PSScriptRoot 'build-latest.ps1'))+$buildArgs)
$expected=@{}
foreach($line in Get-Content -LiteralPath (Join-Path $latest 'SHA256SUMS.txt')){
    if($line -cnotmatch '^([a-f0-9]{64})  ([a-zA-Z0-9._-]+)$' -or $expected.ContainsKey($Matches[2])){throw 'Invalid developer manifest.'}
    $expected[$Matches[2]]=$Matches[1]
}
foreach($name in @('LocalNet.exe','localnet-service-next.exe','wintun.dll','wintun-LICENSE.txt')){
    if((Get-FileHash -LiteralPath (Join-Path $latest $name)).Hash -ine $expected[$name]){throw "Staged artifact changed: $name"}
}
Invoke-Verified $InnoCompiler @('/Qp',('/DReleaseVersion='+$Version),(Join-Path $root 'windows\installer\LocalNet.iss'))
if(!(Test-Path -LiteralPath $windowsOut -PathType Leaf)){throw 'Setup executable missing.'}
Push-Location $android
try {
    $gradle=@('--no-daemon','assembleRelease')
    if($Offline){$gradle+='--offline'}
    Invoke-Verified (Join-Path $android 'gradlew.bat') $gradle
} finally {Pop-Location}
$unsignedSource=Join-Path $android 'app\build\outputs\apk\release\app-release-unsigned.apk'
if(!(Test-Path -LiteralPath $unsignedSource -PathType Leaf)){throw 'Expected unsigned release APK missing.'}
if($hasSigning){
    Invoke-Verified $apksigner @('sign','--ks',$store,'--ks-key-alias',$alias,
        '--ks-pass','env:LOCALNET_ANDROID_STORE_PASSWORD','--key-pass','env:LOCALNET_ANDROID_KEY_PASSWORD',
        '--v4-signing-enabled','false','--out',$signed,$unsignedSource)
    Invoke-Verified $apksigner @('verify',$signed)
    $apk=$signed
} else {
    Copy-Item -LiteralPath $unsignedSource -Destination $unsigned
    $apk=$unsigned
    Write-Warning 'Android artifact is unsigned and must not be distributed or installed.'
}
$lines=@($windowsOut,$apk) | ForEach-Object {'{0}  {1}' -f (Get-FileHash -LiteralPath $_).Hash.ToLowerInvariant(),(Split-Path $_ -Leaf)}
[IO.File]::WriteAllLines($manifest,$lines,[Text.Encoding]::ASCII)
Write-Output "CANDIDATE_READY $output"
