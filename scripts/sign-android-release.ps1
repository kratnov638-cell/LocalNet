[CmdletBinding()]
param([switch]$CreateKey,[string]$BackupTo)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$base=[IO.Path]::GetFullPath($env:LOCALAPPDATA)
$dir=Join-Path $base 'LocalNet-ReleaseSigning'
$alias='localnet-android-release'
$keyName='LocalNet-Android-Release.p12'
$secretName='android-release-password.dpapi'
$me=([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
$keytool=(Get-Command keytool.exe -ErrorAction Stop).Source
$key=Join-Path $dir $keyName
$sealed=Join-Path $dir $secretName

function Assert-PlainPath([string]$Path,[bool]$Directory) {
    $item=Get-Item -LiteralPath $Path -Force
    if($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Unexpected signing path.'
    }
}
function Assert-PrivateDirectory([string]$Path) {
    Assert-PlainPath $Path $true
    $acl=Get-Acl -LiteralPath $Path
    $allowed=@($me,'S-1-5-18')
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if(!$acl.AreAccessRulesProtected -or $rules.Count -ne 2 -or
       $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $me){
        throw 'Signing directory is not private to this Windows account.'
    }
    foreach($r in $rules){
        if($r.IsInherited -or $r.AccessControlType -ne 'Allow' -or
           $r.IdentityReference.Value -notin $allowed -or $r.FileSystemRights -ne 'FullControl') {
            throw 'Unexpected signing directory permissions.'
        }
    }
    if(@($rules | ForEach-Object {$_.IdentityReference.Value} | Sort-Object -Unique).Count -ne 2){
        throw 'Unexpected signing directory principals.'
    }
}
Assert-PlainPath $base $true
if($CreateKey) {
    if(Test-Path -LiteralPath $dir){throw 'Signing directory already exists. Refusing to replace your release key.'}
    $temp=Join-Path $base ('LocalNet-ReleaseSigning-New-'+[Guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $temp
    $private=[Security.AccessControl.DirectorySecurity]::new()
    $private.SetSecurityDescriptorSddlForm("O:$($me)D:P(A;OICI;FA;;;$me)(A;OICI;FA;;;SY)")
    Set-Acl -LiteralPath $temp -AclObject $private
    Assert-PrivateDirectory $temp
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    $random=[byte[]]::new(32)
    $text=$null
    $buffer=$null
    try {
        $rng.GetBytes($random)
        $text=[Convert]::ToBase64String($random)
        $buffer=[Text.Encoding]::ASCII.GetBytes($text)
        $env:LOCALNET_ANDROID_EPHEMERAL_PASSWORD=$text
        & $keytool -genkeypair -storetype PKCS12 -keystore (Join-Path $temp $keyName) -alias $alias -keyalg RSA -keysize 3072 -validity 10000 -storepass:env LOCALNET_ANDROID_EPHEMERAL_PASSWORD -dname 'CN=LocalNet Android Release'
        if($LASTEXITCODE -ne 0){throw 'Key generation did not finish.'}
        $encrypted=[Security.Cryptography.ProtectedData]::Protect($buffer,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
        [IO.File]::WriteAllBytes((Join-Path $temp $secretName),$encrypted)
        [IO.Directory]::Move($temp,$dir)
        'LOCALNET_ANDROID_RELEASE_KEY_CREATED'
    } finally {
        $rng.Dispose()
        $env:LOCALNET_ANDROID_EPHEMERAL_PASSWORD=$null
        if($buffer){[Array]::Clear($buffer,0,$buffer.Length)}
        [Array]::Clear($random,0,$random.Length)
        $text=$null
        if(Test-Path -LiteralPath $temp -PathType Container){
            foreach($name in @($keyName,$secretName)){
                $f=Join-Path $temp $name
                if(Test-Path -LiteralPath $f -PathType Leaf){[IO.File]::Delete($f)}
            }
            [IO.Directory]::Delete($temp)
        }
    }
}
Assert-PrivateDirectory $dir
Assert-PlainPath $key $false
Assert-PlainPath $sealed $false
$raw=$null
$backupPassword=$null
try {
    $raw=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($sealed),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    $env:LOCALNET_ANDROID_EPHEMERAL_PASSWORD=[Text.Encoding]::ASCII.GetString($raw)
    if($BackupTo) {
        $dest=[IO.Path]::GetFullPath($BackupTo)
        if($dest.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or
            [IO.Path]::GetExtension($dest) -ine '.p12' -or (Test-Path -LiteralPath $dest)) {
            throw 'Choose a new .p12 backup path outside the repository.'
        }
        Assert-PlainPath (Split-Path $dest) $true
        $first=Read-Host 'Backup password (minimum 12 characters; save in your password manager)' -AsSecureString
        $second=Read-Host 'Confirm backup password' -AsSecureString
        $backupPassword=[Net.NetworkCredential]::new('',$first).Password
        if($backupPassword.Length -lt 12 -or $backupPassword -cne [Net.NetworkCredential]::new('',$second).Password) {
            throw 'Backup passwords must match and be at least 12 characters.'
        }
        $env:LOCALNET_ANDROID_EPHEMERAL_BACKUP=$backupPassword
        & $keytool -importkeystore -noprompt -srckeystore $key -srcstoretype PKCS12 -srcalias $alias -srcstorepass:env LOCALNET_ANDROID_EPHEMERAL_PASSWORD -destkeystore $dest -deststoretype PKCS12 -deststorepass:env LOCALNET_ANDROID_EPHEMERAL_BACKUP -destkeypass:env LOCALNET_ANDROID_EPHEMERAL_BACKUP
        if($LASTEXITCODE){throw 'Key backup failed.'}
        & $keytool -certreq -keystore $dest -alias $alias -storepass:env LOCALNET_ANDROID_EPHEMERAL_BACKUP -keypass:env LOCALNET_ANDROID_EPHEMERAL_BACKUP | Out-Null
        if($LASTEXITCODE){throw 'Backup verification failed.'}
        'LOCALNET_ANDROID_RELEASE_BACKUP_VERIFIED'
        return
    }

    $sdk=if($env:ANDROID_HOME){$env:ANDROID_HOME}elseif($env:ANDROID_SDK_ROOT){$env:ANDROID_SDK_ROOT}else{Join-Path $base 'Android\Sdk'}
    $bt=Get-ChildItem (Join-Path $sdk 'build-tools') -Directory | Sort-Object Name -Descending |
        Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'apksigner.bat') -PathType Leaf} | Select-Object -First 1
    if(!$bt){throw 'Android Build Tools with apksigner are required.'}
    $signer=Join-Path $bt.FullName 'apksigner.bat'
    $output=Join-Path $root 'target\release-candidate'
    Assert-PlainPath (Join-Path $root 'target') $true
    Assert-PlainPath $output $true
    $unsigned=Join-Path $output 'LocalNet-Android-unsigned.apk'
    $win=Join-Path $output 'LocalNet-Windows-x64-Setup.exe'
    $list=Join-Path $output 'SHA256SUMS.txt'
    $signed=Join-Path $output 'LocalNet-Android.apk'
    foreach($f in @($unsigned,$win,$list)){Assert-PlainPath $f $false}
    if(Test-Path -LiteralPath $signed){throw 'Signed output already exists. Refusing to overwrite it.'}
    $lineA=(Get-FileHash -LiteralPath $unsigned).Hash.ToLowerInvariant()+'  LocalNet-Android-unsigned.apk'
    $lineW=(Get-FileHash -LiteralPath $win).Hash.ToLowerInvariant()+'  LocalNet-Windows-x64-Setup.exe'
    if($lineA -cnotin @(Get-Content -LiteralPath $list) -or $lineW -cnotin @(Get-Content -LiteralPath $list)){
        throw 'Staged artifacts do not match checksums.'
    }
    $id=[Guid]::NewGuid().ToString('N')
    $staged=Join-Path $output ("signing-$id.apk")
    $manifest=Join-Path $output ("checksums-$id.tmp")
    try {
        & $signer sign --ks $key --ks-key-alias $alias --ks-pass env:LOCALNET_ANDROID_EPHEMERAL_PASSWORD --key-pass env:LOCALNET_ANDROID_EPHEMERAL_PASSWORD --v4-signing-enabled false --out $staged $unsigned
        if($LASTEXITCODE){throw 'APK signing failed.'}
        & $signer verify --print-certs $staged
        if($LASTEXITCODE){throw 'APK signature could not be verified.'}
        $hash=(Get-FileHash -LiteralPath $staged).Hash.ToLowerInvariant()+'  LocalNet-Android.apk'
        [IO.File]::WriteAllLines($manifest,@($lineW,$hash),[Text.Encoding]::ASCII)
        [IO.File]::Move($staged,$signed)
        [IO.File]::Replace($manifest,$list,[NullString]::Value)
        [IO.File]::Delete($unsigned)
        'LOCALNET_ANDROID_RELEASE_APK_VERIFIED'
    } finally {
        foreach($f in @($staged,$manifest)){if(Test-Path -LiteralPath $f -PathType Leaf){[IO.File]::Delete($f)}}
    }
} finally {
    $env:LOCALNET_ANDROID_EPHEMERAL_PASSWORD=$null
    $env:LOCALNET_ANDROID_EPHEMERAL_BACKUP=$null
    if($raw){[Array]::Clear($raw,0,$raw.Length)}
    $backupPassword=$null
}
