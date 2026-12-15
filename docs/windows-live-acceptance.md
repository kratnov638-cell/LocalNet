# Windows live acceptance checklist

**Status:** partially executed (updated 2026-12-13). The LocalSystem/Automatic service is running, its SYSTEM DPAPI identity and protected transaction journal load successfully, startup recovery is clean, and real Rust named-pipe IPC passes. The host network `10.77.0.0/24` is live on LocalNet as `10.77.0.1/24`, interface index 48, address state Preferred, with the exact connected route present and no DNS servers assigned to the adapter. A live Start/Stop/Start cycle succeeded. A same-LAN Windows↔Android emulator test verified an authenticated WireGuard handshake and bidirectional overlay IPv4 traffic. The verified official Wintun 0.14.1 DLL is staged beside the service. The shared kernel driver remains 0.14.0 because the same package is in use by Tailscale and sing-tun; no global driver update was forced.

## Preconditions

- Authorization recorded for this host: SCM registration/start as LocalSystem, LocalSystem DPAPI identity creation, production transaction-journal writes, Wintun adapter creation, virtual IPv4 assignment, the exact OS-derived connected-route lifecycle, and a Wintun 0.14.0→0.14.1 update are authorized. The 0.14.1 DLL is staged and works with the existing 0.14.0 driver. The kernel driver was not globally replaced because the same package is actively used by Tailscale and sing-tun; forcing the update would interrupt those adapters. HAPP settings changes, router changes and external UDP/NAT experiments remain separately gated.
- Prefer a disposable Windows 10/11 x64 VM or a dedicated spare PC with a recoverable snapshot. Do not use the user's normal workstation as the first destructive/recovery test target.
- Record Windows build, architecture, Wintun driver version, LocalNet binary hashes, active adapters/routes, and HAPP version/policy before testing. Keep a rollback/recovery path independent of LocalNet.
- Keep Android, Relay, public STUN and external UDP experiments out of scope unless separately approved. No result from loopback or fake backends is evidence of NAT traversal.
- Do not manually edit the transaction journal, delete a Wintun adapter, or delete a connected route. LocalNet must remove an owned address and observe Windows remove its derived connected route.

## Phase A — packaged UI and user-session behavior

- [ ] Extract the three preview executables together and verify `SHA256SUMS.txt` before launch.
- [ ] Launch `localnet.exe` as a standard user; normal mode should request UAC only when SCM provisioning is needed. Verify Overview, Devices, Pairing and Diagnostics render after provisioning.
- [ ] Exercise create/join network, copy/import invitation, fingerprint confirmation, approve/reject/revoke, and per-peer connect/disconnect UI against a disposable profile and a second portable instance.
- [ ] Launch `localnet.exe --portable-preview` to exercise the opt-in management-only mode; confirm it clearly reports tunnel backend unavailable and never claims to carry traffic.
- [ ] Close/reopen the UI repeatedly; verify child process exits, profile state persists, and no duplicate child remains. Verify the kill-on-close Job Object terminates the child even if the UI process exits during an in-flight request.
- [ ] In normal mode, confirm absent/stopped SCM triggers the elevated installer and no second portable identity is created. In portable-preview mode, confirm fallback starts only when SCM is absent. With transient pipe failure, confirm normal mode does not restart a running service or fall back.
- [ ] Force a non-responsive test child/pipe in a disposable test harness; confirm the 8-second I/O deadline / 10-second watchdog returns control and shutdown completes.

## Phase B — SCM installation and identity

> LocalSystem service start, identity creation and production journal access are authorized and have been exercised. Uninstall remains outside the current approval.

- [x] Register the exact Go host as `LocalNet`, LocalSystem, immediate Automatic startup; read-only status and `sc qc` confirm image path `C:\LocalNet\target\release\localnet-service-next.exe` and account.
- [x] Verify configured failure actions (restart after 5 seconds, then 30 seconds, then no further restart until the one-hour reset period) and non-crash failure policy with sc qfailure LocalNet and sc qfailureflag LocalNet.
- [x] Start the service and verify its process token is `S-1-5-18`; service diagnostics report LocalSystem identity verification.
- [x] Verify `--service-status-json` and `sc query LocalNet` report the expected installed/RUNNING state; `sc qc` reports LocalSystem and immediate Automatic startup.
- [x] Verify LocalSystem DPAPI identity load/create and protected transaction journal load under the service token.
- [x] Verify service startup completes journal recovery before the control pipe accepts requests; the live recovery gate reported `clean`.
- [x] Verify the protected control pipe is created for the active console user and a real Rust IPC client successfully requests status, identity, network and peer list. The Rust client ACL validator was corrected to accept Windows' mapped `FILE_ALL_ACCESS` representation while retaining exact owner/DACL/ACE checks.
- [x] Verify automatic service startup after Windows reboot and delayed pipe creation after interactive logon.
- [ ] Inject an unreadable/corrupt DPAPI journal in a disposable environment and confirm Start remains blocked without deleting or overwriting evidence.

## Phase C — Wintun and IP Helper lifecycle

> Adapter creation, IPv4 assignment and the exact derived connected-route lifecycle are authorized and exercised. The Wintun 0.14.1 runtime DLL is staged. The shared kernel driver remains 0.14.0 because Tailscale and sing-tun are actively using the same package.

- [x] Read-only inspection found the WireGuard LLC Wintun driver package installed as version 0.14.0; it is shared by the Tailscale, sing-tun and LocalNet tunnel adapters.
- [x] The first live Start correctly failed closed when the side-by-side DLL was absent. The verified official 0.14.1 DLL was then staged; archive SHA-256, amd64 DLL SHA-256 and WireGuard LLC Authenticode signature passed.
- [x] Fixed the shared WireGuard UDP Bind lifecycle: WireGuard UAPI's `listen_port=0` configuration closes the bind before the engine is brought Up, so the wrapper must support a subsequent Open. The old one-shot Close caused `use of closed network connection`; regression tests now cover reopen and engine Up after UAPI Close.
- [x] Started the LocalSystem tunnel with no peers. The Wintun factory verified the requested adapter GUID against its LUID; IP Helper reports LocalNet interface index 48.
- [x] Verified `10.77.0.1/24` is Preferred and Windows created the exact `10.77.0.0/24` connected route on interface 48 (`NextHop=0.0.0.0`, `Protocol=Local`, metric 256).
- [x] Read-only checks show no LocalNet default route and no DNS server addresses. No Firewall, unrelated adapter, HAPP or router policy was changed.
- [x] Stopped normally and confirmed the LocalNet address and connected route disappeared; started again and confirmed the adapter, Preferred address and route returned. The current tunnel is Up.
- [ ] Test address conflicts, duplicate DAD, changed ifIndex, GUID/LUID mismatch, pre-existing address/route and ambiguous ownership; every ambiguous case must fail closed and preserve unrelated resources.
- [ ] Test address conflicts, duplicate DAD, changed ifIndex, GUID/LUID mismatch, pre-existing address/route and ambiguous ownership; every ambiguous case must fail closed and preserve unrelated resources.
- [ ] In a disposable snapshot, interrupt the service at each journal boundary. Restart and verify write-ahead recovery is idempotent; `route_remove_failed` may retry observation, while `tun_stop_failed` must not be retried by a recovery runner without a live handle.

## Local LAN peer acceptance — completed 2026-12-13

- [x] Created the Windows invitation after `StartTunnel` so its host candidate matched the live UDP bind (`192.168.1.139:54815`). An invitation created before tunnel start advertised a stale port and was not a valid test setup.
- [x] Imported the fresh invitation into the API 37 Android Studio emulator, reconfirmed the displayed Windows fingerprint, and connected Android `VpnService` using `10.77.0.2/32` with only the Windows host `/32` routed.
- [x] Verified Windows `ListPeers` reported the exact approved device as `Connected` with a fresh authenticated handshake. It remained `Connected` across repeated reconciliation checks more than six seconds apart.
- [x] Verified Windows→Android ping 3/3 and Android→Windows ping 3/3 with 0% packet loss; Android RX/TX counters increased and handshake age was fresh.
- [x] Stopped the Android emulator VPN after the test and verified `tun0` disappeared. The Windows LocalNet service and tunnel were left running.

## Phase D — HAPP egress and external-network traffic

> Requires separate explicit approval for HAPP policy changes and external network traffic. Do not run public STUN or external UDP tests under the standing restriction.

- [ ] Add the exact LocalNet Go service executable to HAPP's per-application DIRECT/bypass policy; verify actual egress on the physical adapter rather than inferring it from a route query.
- [ ] Capture traffic on the physical interface and verify the service's outer UDP does not re-enter HAPP/sing-box TUN.
- [ ] On two controlled Windows devices, exchange a fresh v2 invitation, approve the exact fingerprint, verify authenticated WireGuard handshake and bidirectional overlay IPv4 packets.
- [ ] Repeat across approved Wi-Fi/Ethernet/mobile-hotspot networks. Record NAT type, endpoint candidates, handshake age, loss and reconnect behavior. Do not claim universal NAT traversal from a single successful path.
- [ ] Verify revoke removes the exact peer from the live WireGuard configuration and that no stale snapshot/probe can re-add it.
- [ ] Relay fallback/return-to-direct is not an acceptance item: relay data plane is not implemented.

## Evidence record

Current live evidence (2026-12-13): installed service image SHA-256 `AB99E34B3D3A6B500C8D15DE5CF5DF5FE78BFD37848CE46EAFCAD2869DE5FBF3` (6,708,224 bytes); UI image SHA-256 `251181CE9B373A2E48A4374B70C0DAE2C01CBF0640E96CE074F14DCFD23D7015` (7,281,152 bytes); SCM state `RUNNING`, account `LocalSystem`, start type `AUTO_START`; real IPC reports `Ready/Up`; during the same-LAN acceptance window one approved peer was observed `Connected` with a fresh authenticated handshake. LocalNet adapter is Up at index 48, `10.77.0.1/24` is Preferred, and `10.77.0.0/24` is present as a Local connected route on that interface. `Get-DnsClientServerAddress` reports no IPv4 DNS servers on LocalNet. A Stop confirmed the address and connected route disappear; a subsequent Start restored them. The diagnostic false-positive where LocalNet's own connected route was reported as an external overlay conflict was fixed by excluding only the matching LocalNet LUID/address from the current-prefix conflict check; a live diagnostic now reports `current_overlay_conflicts=false`. Wintun driver package remains `0.14.0` and is shared by active Tailscale and sing-tun adapters. Official Wintun 0.14.1 archive SHA-256 is `07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51`; amd64 DLL SHA-256 is `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`, Authenticode `Valid`, signer `WireGuard LLC`; the DLL is staged beside the installed service. The shared kernel driver was not forcibly replaced to avoid interrupting Tailscale/sing-tun. No HAPP settings, DNS, Firewall, router or public STUN/UDP changes were made.

For every checked item, record host/build, binary SHA-256, exact action, timestamp, logs or packet evidence, expected result, actual result and cleanup/recovery result. Separate outcomes into:

1. source implemented;
2. fake/in-memory or loopback verified;
3. Windows build/package verified;
4. real Windows API/SCM/LocalSystem tested;
5. real traffic between two devices tested.

Do not mark Windows application acceptance complete until the relevant live phases pass. The current portable preview is a management preview, not a tunnel installer or a full accepted release.
