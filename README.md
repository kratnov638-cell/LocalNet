# LocalNet

LocalNet connects a Windows PC and an Android phone over a private WireGuard
network. Each device gets a virtual IP address. For example, Moonlight on your
phone can reach Sunshine on your PC without exposing Sunshine's ports to the
internet.

| Use case | What you need |
| --- | --- |
| PC and phone on the same home network | Windows installer and signed Android APK |
| Phone on 4G/5G or another network | The same apps, a reachable LocalNet coordination server, and a STUN server for direct UDP |
| Developing or building LocalNet | Source code and the [build tools](#build-from-source) |

You don't need the source code, PowerShell, or development tools to install and
run the apps. Internet access requires a one-time network setup by whoever runs
the coordination server. The release does not include a shared public server,
tokens, or a preconfigured account.

## Quick start on your home network

1. Download both files for the same version from **Releases**:
   `LocalNet-<version>-Windows-x64-Setup.exe` and the signed `LocalNet-Android.apk`.
   The Windows release targets Windows 10 (1809 or later) or Windows 11 x64 with
   Direct3D 12. The Android release requires Android 8.0 or later.
   You can verify downloads against `SHA256SUMS.txt`.
2. Run the EXE on Windows and approve the administrator prompt. The installer
   adds the app, the LocalNet service, and Wintun. Open **LocalNet** from the Start
   menu. If you manage the PC through Remote Desktop (RDP), explicitly enable
   **Remote Desktop access** («Доступ через удалённый рабочий стол») for your
   Windows account in the installer. Then open LocalNet under that same account.
3. Connect the phone to the same local network. In the Windows app, choose
   **Create network** («Создать сеть») and turn it on. Choose **Add phone**
   («Добавить телефон») to create a pairing QR code.
4. Install the APK, open LocalNet on the phone, and choose **Scan QR code**
   («Сканировать QR-код»). Compare the fingerprint on both devices, approve
   the request on Windows, then tap **Connect** («Подключить») on Android.
   On the first connection, approve Android's VPN prompt.
5. Check that the connection is confirmed. To use Moonlight, add the PC manually
   using the **LocalNet IP address** shown in the Windows app, not the router's
   address. Sunshine and Moonlight are installed separately. If Moonlight shows
   a PIN, enter it in Sunshine.

Keep pairing and configuration QR codes private. If a previously paired phone
cannot connect, check the Windows service and device status before pairing it
again. Switching networks does not require a new pairing QR code.

## Connect over the internet or 4G/5G

A phone paired on Wi-Fi stays paired. For remote connections, configure how the
devices find each other. STUN discovers each device's public-facing UDP endpoint,
and the LocalNet coordination server exchanges those endpoints. If direct UDP
works, traffic goes directly between the devices. Otherwise, LocalNet can fall
back to a secure WebSocket (WSS) relay. WireGuard keeps traffic encrypted on both
paths.

### 1. Set up a public coordination server

Deploy the LocalNet server from
[`deploy/web-relay.Dockerfile`](deploy/web-relay.Dockerfile) on a publicly reachable
HTTPS host. This example assumes a Linux host with Docker and an HTTPS reverse
proxy running on the same machine. Create the environment file described below
before starting the container, then run these commands from the repository root:

```sh
docker build -f deploy/web-relay.Dockerfile -t localnet-web-relay .
docker run -d --name localnet-web-relay --restart unless-stopped \
  --env-file /etc/localnet/relay.env \
  -p 127.0.0.1:10000:10000 localnet-web-relay
```

Create `/etc/localnet/relay.env` in advance and restrict access to it
(for example, mode `0600`). Set **`LOCALNET_RELAY_HOST_TOKEN`** for Windows and
**`LOCALNET_RELAY_PHONE_TOKEN`** for Android. Use a different random
64-character hexadecimal value for each role (for example, generate each value
separately with `openssl rand -hex 32`). Keep tokens in a secret store or in the
protected environment file. Do not commit them to Git or share them in chat.

The reverse proxy must forward HTTPS requests and support WebSocket upgrades to
`127.0.0.1:10000`. The public hostname must have a valid TLS certificate.
Check that `GET /healthz` returns `200` and an empty, unauthenticated
`POST /localnet/v3/direct` returns `401`. This checks endpoint availability
and access control, not whether VPN traffic is getting through.

Each server is intended for one pair of devices. Do not reuse the same tokens
for multiple users. Do not open inbound ports to Sunshine.
See [protocol and limitations](docs/udp-rendezvous.md#stun-and-https-signaling-017).

### 2. Configure Windows

1. Install LocalNet, open it once, and create the network.
2. Create `%ProgramData%\LocalNet\relay.conf`. Put the server's HTTPS origin
   **without a path** on the first line (for example, `https://relay.example.org`)
   and the **HOST** token on the second. The file must be owned by
   **LocalSystem** (`SYSTEM`), with inheritance disabled and full control granted
   only to SYSTEM (`D:P(A;;FA;;;SY)`). The service rejects a regular text file
   with the current user's default permissions. See the example below.
3. For direct UDP, choose a STUN server that both devices can reach. From the
   repository root in an administrator PowerShell window, run this command,
   replacing the example with your endpoint. The script creates a protected
   `coordinator.conf` without overwriting an existing configuration:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\scripts\enable-localnet-direct.ps1 -StunEndpoint 'PUBLIC_IPV4:PORT'
```

Use a numeric IPv4 address and port, not a hostname. If Windows already uses a
different coordinator, don't overwrite it blindly. Windows attempts the direct
connection through the physical Ethernet interface. After changing these
settings, turn the network off and back on in LocalNet on the PC. Do not revoke
the phone's pairing.

<details>
<summary>Example: create relay.conf in PowerShell as LocalSystem</summary>

This is a one-time administrator setup step, not a command for everyday use.
Run it in a trusted LocalSystem PowerShell session. Opening PowerShell as an
administrator is not enough for this example. The script will not replace an
existing file.

```powershell
$ErrorActionPreference = 'Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') {
    throw 'This command must run as LocalSystem.'
}

$root = Join-Path $env:ProgramData 'LocalNet'
$item = Get-Item -LiteralPath $root -Force
if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected LocalNet configuration directory.'
}
$file = Join-Path $root 'relay.conf'
$origin = (Read-Host 'HTTPS address of the LocalNet node, without a path').Trim()
$uri = $null
if (![Uri]::TryCreate($origin, [UriKind]::Absolute, [ref]$uri) -or
    $uri.Scheme -ne 'https' -or !$uri.Host -or $uri.UserInfo -or
    $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment) {
    throw 'Expected an HTTPS origin without a path, query or credentials.'
}

$credential = Read-Host 'HOST token (hidden)' -AsSecureString
$token = [Net.NetworkCredential]::new('', $credential).Password.Trim()
if ($token -notmatch '^[0-9a-f]{64}$' -or $token -eq ('0' * 64)) {
    throw 'Expected a nonzero 64-character hexadecimal HOST token.'
}
$created = $false
try {
    $stream = [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    $created = $true
    $stream.Dispose()
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:SYD:P(A;;FA;;;SY)')
    Set-Acl -LiteralPath $file -AclObject $acl
    $actual = Get-Acl -LiteralPath $file
    $access = $actual.GetSecurityDescriptorSddlForm(
        [Security.AccessControl.AccessControlSections]::Access
    ) -creplace '^D:PAI\(', 'D:P('
    if (!$actual.AreAccessRulesProtected -or $access -cne 'D:P(A;;FA;;;SY)' -or
        $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-18') {
        throw 'LocalSystem-only permissions were not verified.'
    }
    [IO.File]::WriteAllLines($file, @($uri.GetLeftPart([UriPartial]::Authority), $token), [Text.Encoding]::ASCII)
    'LOCALNET_RELAY_CONFIG_READY'
} catch {
    if ($created) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    throw
} finally {
    $token = $null
    if ($credential) { $credential.Dispose() }
}
```

</details>

### 3. Configure Android

1. Disconnect the LocalNet VPN. Open **Connection settings** («Настройки
   подключения») → **LocalNet relay** («Реле LocalNet»). Enter the same HTTPS
   origin and the **PHONE** token. If the administrator supplied a separate
   relay settings QR code, scan it with the app's QR scanner instead of
   entering the values manually. This is not the pairing QR code.
2. Open **Connection settings → Direct UDP · STUN** («Прямой UDP · STUN»).
   Enter `stun:PUBLIC_IPV4:PORT` using the address from the Windows step.
   This field does not require another token.
3. Turn off Wi-Fi on the phone, leave mobile data on, and tap **Connect**
   («Подключить»). Check the route in LocalNet: **Direct UDP through NAT**
   («прямой UDP через NAT») means the devices are communicating directly;
   **WebSocket (WSS)** means the fallback relay is in use. First try reaching a
   service on the PC by its LocalNet IP, then try Moonlight.

An active VPN interface alone does not mean that the PC is reachable. A recent
WireGuard handshake confirms that the peers exchanged packets, but it does not
measure streaming quality. The WSS fallback is not designed for sustained
high-bitrate traffic. If direct UDP is unavailable, streaming requires a relay
with suitable latency and throughput.

## Troubleshooting

- **Wi-Fi works, but 4G/5G doesn't:** Make sure the phone is actually using mobile
  data and LocalNet is enabled on the PC. On a fresh Android install, configure
  the relay and STUN separately. Don't re-pair just because you switched networks.
- **The Windows app opens, but the service is unavailable:** Check whether the
  installer completed. If you're on RDP, use the same Windows account you
  explicitly authorized. See [Windows service management](docs/windows-service-management.md).
- **The APK won't install over an older build:** Android only allows an in-place
  update when both APKs use the same signing key. Debug and release builds may
  use different keys. Don't uninstall a working build until you're ready to
  pair the phone again and re-enter its connection settings.
- **LocalNet is connected, but Moonlight can't find the PC:** Add the PC manually
  by its LocalNet IP. Make sure Sunshine is running and the Windows Firewall
  allows it on the applicable network profile. Don't expose those ports to the
  internet.

## Build from source

On Windows x64, install Rust and Cargo (see `rust-toolchain.toml`), the MSVC
build tools and Windows SDK (including `rc.exe`), Go 1.26 or later, JDK 17,
Android SDK Platform 37, and Android Build Tools. Set `JAVA_HOME` and
`ANDROID_HOME`. Building the Windows installer also requires Inno Setup.
Specify the path to `ISCC.exe` if the build script can't find it.
From the repository root:

```powershell
.\scripts\build-latest.ps1
.\scripts\build-release-candidates.ps1 -Version 0.2.2
```

The first script builds developer artifacts in `target\latest`, including a
debug-signed APK. The second builds the installer and the release APK in
`target\release-candidate`. Without a release key, the release APK is
**unsigned**. To sign it with your own release key after building, use
`scripts/sign-android-release.ps1`. Use `-CreateKey` only to create your first
release key, not for updates. See the [release checklist](docs/RELEASE.md)
for signing setup, backups, and verification. For an offline build, first
make sure the dependencies and a verified copy of Wintun are available
([fetch Wintun](scripts/fetch-wintun.ps1)).

Source code: [Windows service and server](windows/service/),
[Windows UI and shared crates](crates/), and [Android app](android/).

For GitHub, keep source code in the repository and attach the installer,
signed APK, and checksums to **GitHub Releases**. Do not commit `target/`,
private keys, relay configuration files, logs, or device data.
