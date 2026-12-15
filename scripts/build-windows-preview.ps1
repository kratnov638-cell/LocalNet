[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$Version,
    [string]$InnoCompiler
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$target=Join-Path $root 'target'
$staging=Join-Path $target "windows-$Version-payload"
$out=Join-Path $target "windows-$Version-preview"
$latest=Join-Path $target 'latest'
foreach($dir in @($target,$latest,$staging,$out)){
    if(!(Test-Path -LiteralPath $dir -PathType Container)){$null=New-Item -ItemType Directory -Path $dir}
    if((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected Windows build staging path.'}
}
if(!$InnoCompiler){
    $installed=Get-Command ISCC.exe -ErrorAction SilentlyContinue
    $InnoCompiler=if($installed){$installed.Source}else{Join-Path $env:LOCALAPPDATA 'LocalNetBuildTools\InnoSetup6\ISCC.exe'}
}
if(!(Test-Path -LiteralPath $InnoCompiler -PathType Leaf)){throw 'Supply -InnoCompiler with the path to the official ISCC.exe.'}
$stem="LocalNet-$Version-Windows-x64-Setup"
$setup=Join-Path $out ($stem+'.exe')
$manifest=Join-Path $out 'SHA256SUMS.txt'
if((Test-Path -LiteralPath $setup) -or (Test-Path -LiteralPath $manifest)){throw 'A preview with that version already exists; choose a fresh version.'}

function Invoke-Verified([string]$Exe,[string[]]$Arguments){
    & $Exe @Arguments
    if($LASTEXITCODE -ne 0){throw "Build step failed: $([IO.Path]::GetFileName($Exe)) (exit $LASTEXITCODE)"}
}

Push-Location $root
try {
    Invoke-Verified 'cargo' @('test','--locked','--offline','-p','localnet-ui','-p','localnet-ipc')
    Invoke-Verified 'cargo' @('build','--locked','--offline','--release','-p','localnet-ui')
    Copy-Item -LiteralPath (Join-Path $target 'release\localnet.exe') -Destination (Join-Path $staging 'LocalNet.exe') -Force
    $oldProxy=$env:GOPROXY
    $oldCgo=$env:CGO_ENABLED
    try {
        $env:GOPROXY='off';$env:CGO_ENABLED='0'
        Set-Location (Join-Path $root 'windows\service')
        Invoke-Verified 'go' @('test','-mod=readonly','./...')
        Invoke-Verified 'go' @('build','-mod=readonly','-trimpath','-o',(Join-Path $staging 'localnet-service-next.exe'),'.')
    } finally { $env:GOPROXY=$oldProxy;$env:CGO_ENABLED=$oldCgo }
    $expected=@{'wintun.dll'='E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE';'wintun-LICENSE.txt'='183ADAC21E7D96C508C8FD34D394B7B6708BC81564AD1BAD61AB66143A008CD2'}
    foreach($name in $expected.Keys){
        $src=Join-Path $latest $name
        if((Get-FileHash -LiteralPath $src).Hash -cne $expected[$name]){throw "Unexpected Wintun payload: $name"}
        Copy-Item -LiteralPath $src -Destination $staging -Force
    }
    Invoke-Verified $InnoCompiler @('/Qp',('/DReleaseVersion='+$Version),('/DBuildRoot='+$staging),('/O'+$out),('/F'+$stem),(Join-Path $root 'windows\installer\LocalNet.iss'))
    $meta=Get-Item -LiteralPath $setup
    if($meta.VersionInfo.ProductVersion.Trim() -cne $Version){throw 'Windows installer reports an unexpected version.'}
    $sha=(Get-FileHash -LiteralPath $setup).Hash.ToLowerInvariant()
    [IO.File]::WriteAllLines($manifest,@($sha+'  '+$meta.Name),[Text.Encoding]::ASCII)
    "WINDOWS_PREVIEW_READY file=$($meta.Name) bytes=$($meta.Length) version=$Version sha256=$sha"
} finally {Pop-Location}
