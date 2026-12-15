# LocalNet release procedure

## Prerequisites for maintainers

Windows x64, Rust/Cargo, Go, JDK 17, Android SDK 37 with Build Tools, and an
official Inno Setup compiler. These are build tools, not end-user requirements.
Set JAVA_HOME and ANDROID_HOME as needed. On a new machine fetch the pinned
Wintun runtime with scripts/fetch-wintun.ps1 before using the offline build.
Review the project's chosen license and dependency notices before publishing.

```powershell
.\scripts\build-release-candidates.ps1 -Version 0.2.0 -Offline
```

The build produces a single Windows installer, an Android APK, and a checksum
manifest in target/release-candidate. The installer is compiled, not run; it
refuses to take over an existing development service from another path.
It installs only LocalNet and does not change any other VPN, router, or
Sunshine settings. On a clean test machine check install, launch, pairing,
relaunch, upgrade/repair, uninstall, state preservation, and installer status.

The Windows smoke test is scripts/test-windows-clean-install.ps1. Run it as
Administrator inside a clean disposable Windows guest, not on a PC with a
working LocalNet pair. Copy the setup, SHA256SUMS.txt and the script into one
folder; invoke the script with -Installer pointing at that setup and
-IsolatedVm. It verifies the checksum, installer-owned service and files,
local IPC, fresh network creation, adapter start/stop, and uninstall. Use the
return marker WINDOWS_CLEAN_INSTALL_SMOKE_OK as evidence of completion. QR on
another device, installer upgrade, and real mobile traffic are separate tests.

## Android signing and Windows trust

For a distributable APK, set LOCALNET_ANDROID_KEYSTORE to a protected keystore
outside the checkout and LOCALNET_ANDROID_KEY_ALIAS to its key alias. Set
LOCALNET_ANDROID_STORE_PASSWORD and LOCALNET_ANDROID_KEY_PASSWORD in your local
process or CI secret store, then build with -RequireAndroidSigning. The passwords
are not on the command line, and the script verifies the finished APK.
Keep reliable private backups of the release key. An unsigned APK is deliberately
named *unsigned* and is not installable. A new release key cannot upgrade a
debug-signed installation with the same package name. Do not uninstall a
working pilot installation without a planned migration or re-pairing.

A maintainer on Windows can also keep a LocalNet signing key under the current
Windows account, outside Git, protected by DPAPI. After building an unsigned
candidate, run scripts/sign-android-release.ps1; use -CreateKey only for the
first release. For recovery on a different PC, use the same script with
-BackupTo and an external .p12 path, then choose a strong backup password at
its hidden prompt. Keep the encrypted backup separate from that password.
A backup of the DPAPI files alone may be unusable on another Windows profile.

A setup EXE without a publisher signature might be flagged by Windows. If an
Authenticode certificate is available, sign the shipped EXEs and regenerate
SHA256SUMS.txt after signing. Do not advise users to bypass endpoint security.

## Internet onboarding and final acceptance

Each installation pair needs a reachable LocalNet coordination service,
per-role credentials, and a reachable STUN endpoint as described in
[direct UDP setup](udp-rendezvous.md#stun-and-https-signaling-017). The
release candidate does not include credentials and does not host a public
coordinator. Verify the setup comes up on a second clean pair and that the
client still uses end-to-end WireGuard; never publish Sunshine or management
ports. Test mobile data with Wi-Fi off, confirm direct UDP, then run a
10-minute interactive Moonlight session. Pilot latency alone is not release
acceptance. Store GitHub assets separately from source. Do not publish until
the clean install, signed package, and license review are complete.
