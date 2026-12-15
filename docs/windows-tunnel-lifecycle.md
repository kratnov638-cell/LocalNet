# Windows tunnel lifecycle and rollback design

**Status (updated 2026-12-13):** transactional Windows tunnel lifecycle, Wintun factory, IPv4 assignment and connected-route verification are implemented and have passed a live LocalSystem Start/Stop/Start cycle. The SCM service is running with a clean recovery gate; LocalSystem DPAPI identity and protected transaction journal load successfully; live Rust IPC status/identity/network/peer requests pass. The host network `10.77.0.0/24` is active as `10.77.0.1/24` on LocalNet interface 48, address state Preferred, with the exact connected route present. The verified official Wintun 0.14.1 DLL is staged beside the service. The shared kernel driver remains 0.14.0 because the same package is in use by Tailscale and sing-tun; no global driver replacement was forced. A same-LAN Windows↔Android emulator handshake and bidirectional overlay traffic test passed on 2026-12-13.
**Date:** 2026-12-13

## Non-negotiable boundary

The portable UI/Go user-session host remains read-only with respect to Windows networking. The LocalSystem SCM service has a production tunnel backend wired to typed Start/Stop and is installed as LocalSystem with immediate Automatic startup. The user has authorized service start, LocalSystem DPAPI identity creation, production transaction-journal writes, Wintun adapter creation, virtual IPv4 assignment, the exact OS-derived connected-route lifecycle and Wintun 0.14.0→0.14.1 updating. The 0.14.1 DLL is active, but the shared kernel driver remains 0.14.0 to avoid interrupting Tailscale and sing-tun adapters using the same package. Live Wintun/IP Helper tunnel mutation, address assignment, connected route and cleanup have been verified. HAPP settings changes, router changes and external STUN/UDP tests remain separately gated.

Privileged mutations belong only in the separately installed LocalSystem service, behind the transaction runner and exact typed operations. The UI must never receive an arbitrary command, adapter name, address, route, PowerShell fragment or filesystem path to execute. The production path has been exercised against the live SCM/LocalSystem token and Wintun adapter on the development host; broader conflict/rollback fault injection remains covered by fake/in-memory tests and awaits a disposable Windows acceptance target.

## Pinned WireGuard/Wintun behavior verified from source

The pinned `wireguard-go` Windows `tun.CreateTUNWithRequestedGUID` calls `wintun.CreateAdapter(name, tunnelType, requestedGUID)`. Its source explicitly says an existing Wintun adapter with the same name is reused. It then starts a Wintun ring session. `NativeTun.LUID()` exposes the interface LUID; `NativeTun.Close` ends the ring session and closes the adapter handle. The LocalNet factory verifies the requested GUID against `MibIfRow2.InterfaceGuid` returned for that LUID and requires a nonzero interface index.

The pinned `golang.zx2c4.com/wintun` module exposes `CreateAdapter`, `OpenAdapter`, `Adapter.Close`, and `Uninstall`; it does not expose a per-adapter `DeleteAdapter` operation. `Uninstall` deletes the Wintun driver package globally when possible and is not an acceptable per-LocalNet adapter cleanup mechanism. Therefore:

- Never treat successful `CreateTUNWithRequestedGUID` as proof that a newly owned adapter was created; it may reuse an existing adapter and exposes no create-vs-reuse result. LocalNet therefore records `AdapterCreatedByLocalNet=false` even after a successful verified open and never deletes the adapter during rollback.
- Never call `wintun.Uninstall()` as tunnel teardown or rollback.
- `Close()` is a handle/session close, not adapter removal.
- If adapter creation succeeded but a later step failed, the adapter may remain installed. Rollback removes only a durably owned address, verifies the OS-generated connected route disappears with that address, closes the session/handle and retains the adapter as unowned. Reuse requires exact GUID/LUID verification. Do not mark it as a LocalNet-owned orphan.

## Identity and ownership

Friendly name and interface index alone are insufficient ownership keys. Interface indexes can change, and aliases can be reused. The protected transaction record now stores:

- Wintun adapter GUID (generated once and persisted before first use);
- interface LUID and current interface index after creation;
- transaction/network identity, overlay prefix and local address;
- adapter GUID, LUID and current interface index;
- adapter ownership evidence (conservatively unowned when Wintun does not prove creation);
- address and connected-route pre-existing/owned state, including route metric/protocol/origin;
- schema version and monotonic lifecycle phase.

At startup, resolve the saved adapter and verify its stable identity (GUID/LUID) against Windows IP Helper data. A friendly-name match with a different GUID/LUID is a hard conflict. Do not silently adopt or reconfigure it. A saved LUID mismatch requires a read-only re-discovery and explicit reconciliation; never guess based on alias alone.

Read-only diagnostics and recovery observations include interface GUID/LUID/index, IPv4 addresses and IPv4 route tuples. A GUID/LUID match after a crash is not proof of adapter ownership; a matching adapter remains unowned. Interface index is volatile: recovery may refresh it only after the same persisted GUID and LUID are verified, and the protected store accepts that refresh only during rollback.

## Transaction phases

The current source implements the following write-ahead lifecycle. Every journal transition is persisted before the corresponding OS mutation:

1. **Preflight (read-only):** resolve the exact adapter GUID/LUID/index, observe the exact local IPv4/prefix and the connected route for the overlay prefix. Reject same-prefix route conflicts, more-specific routes inside the overlay prefix that escape through another interface or next hop, address conflicts, identity mismatches and ambiguous observations.
2. **Write-ahead journal:** persist the planned transaction and adapter-create intent before opening Wintun. Persist the verified adapter identity and TUN-session phase before address assignment.
3. **Resolve adapter/TUN:** open with the transaction's pre-generated GUID using `CreateTUNWithRequestedGUID`; verify `NativeTun.LUID()` and `MibIfRow2.InterfaceGuid/InterfaceIndex`. Because the API cannot prove create-vs-reuse, record the adapter as unowned. Close is session/handle close only.
4. **Observe connected route:** before address assignment, persist whether the exact on-link connected route already exists and its metric/protocol/origin. A same-prefix route on another interface or with a nonzero next hop is a conflict.
5. **Assign the local overlay address:** persist address intent, then use `InitializeUnicastIpAddressEntry` + `CreateUnicastIpAddressEntry` on the exact interface LUID/index. If the exact address already exists, preserve it as pre-existing. Verify exact address/prefix and DAD Preferred state.
6. **Verify the connected route:** Windows creates the connected subnet route as a side effect of assigning the address. Observe it with `GetIpForwardTable2`; persist its exact LUID/index, next hop, metric, protocol and origin. If it was absent before and appears as the Windows local on-link route after a LocalNet-owned address assignment, record it as a derived resource. LocalNet deliberately does not call `CreateIpForwardEntry2` or `DeleteIpForwardEntry2`: that would duplicate or independently delete the OS-managed connected route.
7. **Start/configure WireGuard:** apply the validated peer configuration only after the address and connected route are verified. No default route, split default, DNS, proxy or Firewall mutation is performed.
8. **Commit:** persist WireGuard-started and committed phases. This does not prove NAT traversal, HAPP DIRECT/bypass or physical egress.

## Rollback and recovery

Rollback is write-ahead, ownership-aware and idempotent:

1. Stop the WireGuard engine.
2. Remove only the exact unicast address recorded as created by this transaction, matching address, prefix and interface LUID. If the address pre-existed, leave it untouched. Keep the historical address-ownership bit persisted until dependent route cleanup is verified.
3. Re-query the connected route. If LocalNet owned the address, the OS-generated route must disappear with it. If the route remains or becomes ambiguous, preserve it and enter `needs_recovery`; never independently delete a connected route. Release the address-ownership bit only after the derived route is absent or a pre-existing route has been preserved.
4. Close the Wintun ring session/adapter handle. Do not uninstall the Wintun driver or attempt per-adapter deletion.
5. Persist final state. Any unresolved ownership or cleanup failure keeps Start blocked. Never clear the journal while owned OS state may remain.

The adapter remains installed but unconfigured after rollback because the pinned Wintun API does not provide reliable create-vs-reuse evidence. It is retained as unowned and can be reopened only after GUID/LUID verification. A separate adapter-removal feature would require a reviewed SetupAPI/PnP removal design and its own approval; it must not be implemented via global driver uninstall.

## Failure matrix

| Failure point | Required result |
|---|---|
| Preflight conflict or stale route snapshot | No mutation; return conflict and a fresh read-only snapshot |
| Existing alias with mismatched identity | No mutation; report identity collision |
| Adapter create succeeds, TUN session fails | Close handle; leave unconfigured adapter recorded as orphaned; no address/route |
| Address assignment fails | Stop/close TUN; remove only transaction-created address/route state; retain journal if rollback is incomplete |
| WireGuard config/start fails | Stop engine; reverse only journaled route/address changes; leave adapter unconfigured |
| Rollback API fails | Keep `needs_recovery`; block future Start; show exact remaining owned state |
| Process/service crash | Recover from durable write-ahead journal before accepting another Start |
| User disconnects normally | Stop engine, remove only LocalNet-owned address/route state, keep verified adapter installed for reuse |

## Acceptance gates before implementation

- Unit-test the transaction planner and every rollback branch using injected API doubles.
- Add crash-recovery tests for failure between every journal write and OS operation.
- Verify exact address/route ownership by LUID, not alias/index alone.
- Verify the service runs under the intended LocalSystem identity and pipe ACLs end-to-end before privileged operations are exposed.
- Review Windows 10 support, Wintun driver distribution/signature and installation policy.
- Run a controlled test only after explicit user approval, with a pre-recorded route/address snapshot and a tested recovery path.
- Verify HAPP DIRECT/bypass using a packet-capture/physical-egress test as a separate approval gate. Route-table inspection is not evidence of physical egress.

Until these gates are met, the portable build must continue to provide read-only diagnostics and fail-closed Start/Connect responses.

## Pure transaction journal state machine implemented

`windows/service/network_transaction.go` implements the metadata-only transaction state machine and strict bounded JSON codec. It models adapter-create intent, verified adapter identity, TUN session, connected-route preflight/identity, address intent/presence/ownership, WireGuard start/commit, rollback, recovery-required and rolled-back states. Adapter and address intent flags survive journal encode/decode so recovery cannot silently skip a crash between an OS operation and the next journal update.

Recovery must explicitly resolve an interrupted adapter-create intent by a read-only scan of the persisted GUID and resulting LUID, or prove the adapter is absent. **Finding the requested GUID after a crash does not prove LocalNet created it:** `CreateTUNWithRequestedGUID` can reuse a pre-existing adapter, and the crash may have occurred before the ownership result was persisted. The recovery-only `ResolveAdapterCreateFound` therefore records the observed LUID/index but deliberately leaves `AdapterCreatedByLocalNet=false`; the adapter is retained untouched as unowned. Only the normal, uninterrupted creation path may record creation ownership from evidence obtained at the operation boundary.

An interrupted address intent is resolved only when the exact address/prefix is absent, or when the journal had already recorded that the address pre-existed and the exact tuple is still present on the same GUID/LUID. If an address appears after an intent that recorded it as not pre-existing, post-crash presence cannot distinguish LocalNet's operation from an external actor; mark `address_ownership_ambiguous` and block Start. The historical address-ownership bit remains set after address removal until the dependent connected route is verified. If the address was durably recorded as LocalNet-owned but the crash occurred before the connected route was journaled, recovery may attribute the exact `MIB_IPPROTO_LOCAL`/manual-origin on-link route to that owned address; it never creates or deletes the route independently. A transaction cannot finish rollback while owned address or derived route state is unresolved. The adapter is retained as unowned after rollback.

The pure state machine is implemented in `network_transaction.go`; `network_transaction_store_windows.go` now adds a bounded `LNTX` DPAPI envelope and a persistence coordinator. The production loader targets `%ProgramData%\LocalNet\tunnel-transaction.dpapi`, reuses the existing SYSTEM-owned directory, SYSTEM-only DACL verification and atomic protected-file replacement, and uses the existing DPAPI helper under the calling security principal (which will be LocalSystem only when invoked by the future LocalSystem service). The store enforces transaction-ID continuity, immutable identity fields and monotonic phase transitions. Tests use an in-memory storage double and real in-memory DPAPI protect/unprotect calls under the current test account, not a LocalSystem token; they do not create files or modify the host.

The LocalSystem SCM process loads the protected DPAPI transaction store during startup, performs recovery before exposing the control pipe, and creates a fresh transaction runner when a user requests Start. The runner persists the adapter/TUN/address/connected-route/WireGuard lifecycle. Stop and SCM shutdown run journal-aware rollback. The portable user-session host never calls the LocalSystem loader and still has no TUN factory. No production journal was written to ProgramData in this development session. Fake tests use an in-memory journal/resource backend; they do not execute privileged network mutations. The store is tested for ownership invariants, crash recovery, strict decoding, DPAPI envelope integrity, persistence failure, phase regression and incomplete rollback.

## SCM startup transaction recovery

`service_windows.go` first verifies the SCM process token's user SID is LocalSystem (`S-1-5-18`), then loads the protected journal before loading service identity/state or exposing the user control pipe. The SCM path uses the writable `loadNetworkTransactionStore` only inside the verified LocalSystem service; it checks/creates the protected ProgramData directory as needed, verifies the SYSTEM-only DACL, reads the bounded journal and validates the DPAPI envelope and strict journal codec. A missing journal is a clean state and does not create a transaction file. Access, ACL, DPAPI or decode errors fail closed as `corrupt`. A non-LocalSystem service process stops with `ERROR_ACCESS_DENIED` before loading DPAPI state.

No journal and a fully rolled-back transaction are `clean`. For every other valid transaction, startup constructs a recovery-only runner that cannot create/open a TUN device and performs conservative rollback before opening the control pipe. It persists `rollback_pending` before cleanup, verifies the exact adapter GUID/LUID and refreshes a changed ifIndex only after that identity check, treats an adapter found after an interrupted create intent as unowned, removes only an address whose ownership was durably recorded, and waits for the OS-derived connected route to disappear. It never independently deletes that route or removes the Wintun adapter. A `route_remove_failed` state is retryable: while the service remains running, the recovery loop re-observes the route every five seconds and finishes only after it is absent; startup also retries pending state. Ambiguous adapter/address/route identity, unreadable state or a non-retryable recovery code remains `recovery_required`; Start is rejected before entering the tunnel controller. When rollback succeeds, the journal is durably `rolled_back` and Start is allowed. `get_status` reports service/adapter error while blocked, and Start returns the typed `recovery_required` error with a diagnostic message. The Rust IPC decoder recognizes that error. The desktop UI prefers the SCM named-pipe client; it launches the portable child only when the pipe is missing and a read-only SCM query confirms that the LocalNet service is not installed. An installed-but-stopped service or a transient pipe outage does not silently switch to a separate user identity. It does not fall back if pipe security, protocol or other errors occur. The portable user-session host does not load the LocalSystem journal and remains a separate unprivileged process.

The recovery executor uses only the injected Windows resource backend and the same exact ownership checks as normal rollback. Its fake-backend tests cover interrupted committed transactions, interface-index drift, adapter LUID mismatch (which must preserve all resources), route-only retry after Windows convergence, empty journals and the existing journal-write failure boundaries. A corrupt journal keeps the SCM service running only to expose diagnostics, but all tunnel Start attempts remain blocked. These tests do not prove LocalSystem-token DPAPI behavior, actual ProgramData ACL behavior in SCM, named-pipe ACL under a live service, or real process-crash/restart behavior; no service was installed or started during development.

### Read-only adapter/address reconciliation observations

For a readable non-clean journal, SCM startup performs read-only adapter, IPv4 unicast and IPv4 route scans. Adapter GUID is read from `MibIfRow2.InterfaceGuid` for the observed LUID; the assessment compares persisted GUID + LUID and treats interface index as volatile. Address comparison uses the exact local IPv4/prefix on that identity. Route comparison uses destination prefix, interface LUID/index, on-link next hop, and persisted metric/protocol/origin. Findings include adapter, address, route and index-drift states.

The startup recovery runner uses adapter observations to verify GUID/LUID identity and safely refresh a volatile ifIndex before address/route operations. The diagnostic planner and observation reducer remain pure; they do not call Set* APIs or independently create/remove adapters, addresses or routes. The runner does not delete a connected route; it re-observes the exact tuple until Windows removes it with the address or leaves the transaction blocked. Tests cover exact matches, absence, GUID/LUID mismatch, duplicate identities, changed interface index, address on another adapter, prefix mismatch and route tuple conflicts; no development-host network mutation was performed.

### Typed recovery planner and ownership hardening

`network_transaction_recovery_plan.go` adds a pure typed decision model (`clean`, `rollback_plan`, `manual_review`, `corrupt`) and enumerated proposed actions. It handles adapter-create intent found/absent/ambiguous, address-create intent absent/pre-existing/ownership-ambiguous, exact connected-route identity, committed transactions, owned-address rollback, dead prior-process WireGuard/TUN sessions and conservative adapter retention. The planner remains diagnostic and never invokes Windows APIs, writes DPAPI state, removes addresses or closes handles. The production SCM startup recovery runner performs the actual ownership-checked rollback and persists each transition; every non-clean state remains blocked until that executor succeeds.

The recovery API was tightened after review: `ResolveAdapterCreateFound` never marks an adapter as LocalNet-created after a crash; the store accepts only the conservative unowned resolution. `ResolveAddressIntentAbsent` preserves historical pre-existing evidence. A zero-value/unevaluated recovery gate fails closed. Connected-route ownership is derived only from a persisted LocalNet-owned address and the exact Windows local/on-link route. If a route remains after address removal, LocalNet never deletes it independently; it persists `route_remove_failed` and retries a read-only observation every five seconds while the service remains running.

`tun_stop_failed` is intentionally excluded from the periodic/startup recovery retry allowlist. It records a failed close of the original in-process Wintun handle; a recovery-only runner has no such handle and must not open a new one and misrepresent that as retrying the failed close. While the owning service process and transaction runner remain alive, a subsequent explicit Stop can retry `Close()` on the retained original handle. If that process exits, the journal remains blocked for manual recovery; no automatic post-process-exit resolution is inferred.

`reconcileNetworkTransactionObservation` reduces a completed-process observation into a candidate journal record in memory. It resolves adapter intent to absent or found-unowned, address intent to absent or recorded-pre-existing, attributes a connected route only to a durably owned address, stops prior-process WireGuard/TUN metadata, and finishes rollback only after the owned address is absent and its derived connected route is verified absent. It advances one metadata transition per call so a caller can persist each step. The production SCM startup path uses the dedicated recovery runner, which persists each write-ahead transition before resource cleanup; the pure reducer remains for diagnostics/tests and waits without releasing ownership while the derived route remains present. Tests exercise both candidate transitions and the recovery executor against in-memory stores/resource doubles only.

## Listen-only bootstrap and desktop service management

The Go service supports `--install-and-start-service`, which registers the exact executable as an automatic-start LocalSystem service (without replacing a different existing registration) and then starts it. Normal desktop UI launch performs a read-only SCM status check and requests UAC to install/start the service when absent or stopped; it verifies the exact image path and LocalSystem account. A running service is not restarted on transient pipe failure. Portable management preview is opt-in via `localnet.exe --portable-preview`. SCM image paths are quoted to support installation directories containing spaces.

WireGuard startup no longer requires a peer endpoint to exist first. An owner can start a listen-only tunnel with no configured peers; later peer synchronization adds peers as endpoint candidates arrive and clears stale peer entries when none remain. This is the bootstrap prerequisite for exchanging endpoint candidates in a subsequent implementation step. This change is source/build/fake-test validated only; no live service, adapter, route, UDP socket or external traffic was exercised.

## Peer connect/disconnect and revocation serialization

The live tunnel controller now exposes typed `connect_peer` and `disconnect_peer` operations:

- `connect_peer` accepts only an owner-approved peer with at least one usable candidate, restores it to the full WireGuard peer snapshot, and sends an overlay-bound UDP trigger from the assigned local overlay IPv4 to the peer's overlay IPv4. This causes the local WireGuard engine to initiate the handshake at the currently selected endpoint. The trigger does not provide endpoint or identity evidence; only a fresh authenticated handshake in the exact UAPI peer stanza can enroll the peer.
- `disconnect_peer` removes the peer from the current WireGuard configuration without revoking its approval or deleting its pairing record. The state is session-local and resets on tunnel stop/restart. Reconnect restores the approved peer and triggers a new handshake.
- The desktop UI exposes Connect for approved/offline peers and Disconnect plus Revoke for connected peers. Portable mode still has no TUN factory, so these operations fail closed as `not_ready` until the LocalSystem service is installed and running.

`peerManager.dataPlaneMu` serializes the authorization boundary with live data-plane operations. Start holds it from the initial approved-peer snapshot through engine configuration/start and handshake-source attachment; Stop holds it while detaching the source and tearing down the engine; `syncPeersLocked` and `sendPendingPeerPunchesLocked` hold it while taking snapshots and applying configuration/sending probes; `Reject` holds it while persisting revocation and removing the exact peer. The lock order is `session.mu -> dataPlaneMu -> peerManager.mu` for session operations, while Reject takes `dataPlaneMu -> peerManager.mu` and never takes `session.mu`. Fake concurrency tests cover revocation during a probe and during Start; they use `Mutex.TryLock` to assert lock ownership rather than scheduler delays. The Go race detector remains unavailable in the CGO-disabled build.

## Rollback journal retry hardening

If persisting `rollback_pending` or resuming `needs_recovery` fails, the runner restores the exact previous in-memory transaction phase and closes the runtime, but performs no address/route cleanup. A later retry re-enters the transition and persists it before cleanup. If the in-memory phase is already `rollback_pending`, the runner re-persists that phase before every retry's resource operations. This closes the retry path where a failed journal save could otherwise leave only an in-memory rollback phase. Tests cover failed initial rollback intent, failed recovery resume, retry completion, and the engine-owned TUN close path (the retained TUN interface returns `os.ErrClosed` after `device.Device.Close`).

Address DAD tests now cover Preferred, Duplicate, Invalid, Deprecated, unknown state, API query failure, Tentative timeout and Tentative→Preferred transitions. These remain fake IP Helper tests; no address was assigned on the development host.

## Validation boundary

Latest source checks are recorded in `.agent-notes/PROJECT_STATE.md` and `docs/windows-live-acceptance.md`. Go tests use in-memory WireGuard TUN/bind doubles and fake Windows IP Helper/resource APIs; the live Windows Start/Stop/Start cycle separately verifies real SCM/LocalSystem, Wintun, IP Helper address assignment, DAD Preferred, the OS-derived connected route and cleanup. Rust workspace tests and builds are local. Live LocalSystem service start, DPAPI identity, protected journal load, clean startup recovery, active-user named pipe and real Rust IPC requests have been verified. The official Wintun 0.14.1 DLL archive SHA-256, amd64 DLL SHA-256 and WireGuard LLC Authenticode signature are verified and the DLL is staged beside the service. The shared kernel driver remains 0.14.0 because Tailscale and sing-tun use the same package; no global driver update was forced. A real Windows↔Android emulator peer completed an authenticated handshake and bidirectional overlay traffic on the same LAN; HAPP physical egress and real NAT traversal remain unverified. No HAPP setting was changed and no public STUN, external-network UDP or NAT traversal test was run. Same-LAN two-device overlay traffic was verified as recorded above; HAPP physical egress and real NAT traversal remain unverified.
