# LocalNet control protocol v1

The desktop UI communicates with its unprivileged Go child host over inherited stdin/stdout in portable mode. The same framed protocol is also used by the optional, uninstalled Windows SCM/named-pipe prototype. This is the application-control plane only; it is not the peer data plane and it does not carry tunnel packets.

## Framing

- One request and one response per named-pipe connection; the portable inherited-stdio transport carries multiple framed request/response pairs over one child-process lifetime.
- Four-byte unsigned little-endian payload length, followed by exactly that many UTF-8 JSON bytes.
- Maximum JSON payload: 65,536 bytes. Reject zero length, oversized frames, truncated frames, trailing bytes, malformed JSON and unsupported versions before dispatch.
- Protocol version is `1`; request IDs are nonzero `u64` values and are echoed in the response.
- Unknown fields and unknown operations are rejected. No shell, PowerShell, arbitrary path, route, firewall or process-execution operation exists in this protocol.

## Request envelope

```json
{"version":1,"request_id":7,"command":{"op":"get_status"}}
```

Operations:

| Operation | Fields | Meaning |
|---|---|---|
| `get_status` | none | Read service/adapter/peer counts |
| `get_identity` | none | Read public local identity only |
| `get_network` | none | Read local network ID, overlay prefix and local overlay address |
| `create_network` | none | Create and persist a new logical network; does not assign an address to Windows |
| `join_network` | `share_code` | Join the invitation's logical network, choose a local overlay address after read-only route preflight, and add the inviter as a pending peer |
| `list_peers` | none | List known peer summaries |
| `create_qr_enrollment_offer` | optional `stun_server` (numeric `IPv4:port`) | Create a five-minute QR offer on the running tunnel. Explicit STUN uses the WireGuard socket. Discovery failure returns an error before creating or replacing an offer. |
| `create_invitation` | `lifetime_seconds` (30–900), optional `stun_server` (`IPv4:port`) | Create a short-lived pairing invitation. STUN is used only when explicitly supplied and only while the tunnel is running; discovery uses WireGuard's existing UDP Bind. |
| `import_pairing_invitation` | `share_code` | Import a v2 invitation into an existing network as a pending peer; not authorization |
| `approve_peer` | `device_id`, `fingerprint` | Explicitly approve a pending peer after human fingerprint verification |
| `reject_peer` | `device_id` | Reject a pending peer |
| `connect_peer` | `device_id` | Restore an already approved peer in the live WireGuard configuration and send an overlay-bound handshake trigger; requires a running tunnel and at least one usable endpoint candidate |
| `disconnect_peer` | `device_id` | Remove an approved peer from the live WireGuard configuration for the current tunnel session without revoking its approval; it can be reconnected or returns on the next tunnel start |
| `start_tunnel` | none | Explicitly start the service-owned Wintun/WireGuard session through the journaled network transaction |
| `stop_tunnel` | none | Stop the session and roll back LocalNet-owned address/connected-route resources |
| `get_network_diagnostics` | none | Read-only adapter, IPv4 address and route snapshot; no mutation |

Device IDs are 32 hexadecimal characters. Public keys are 64 hexadecimal characters. Fingerprints are exactly 32 lowercase hexadecimal characters: the first 16 bytes (128 bits) of SHA-256(public key). This is a human comparison value, not proof of possession or authentication. `get_identity` returns only public metadata (`device_id`, `public_key`, `fingerprint`, optional `overlay_ipv4`); private keys never cross the pipe. The imported v2 invitation is bounded to 159 binary bytes / 337 text characters and contains public identity/network metadata, up to eight typed IPv4 endpoint candidates and a random 128-bit invitation ID. The optional `stun_server` accepts only a numeric usable IPv4 address and nonzero port; hostnames are rejected. The receiver persists consumed IDs and rejects replay on that device. Successful parsing/import is not proof of key possession and does not authorize traffic.

Peer summaries may report `connected` only when the optional handshake source is attached to a TUN-backed `wireguard-go` device and reports a fresh authenticated handshake for that exact approved public key. `connected` is a derived status, not a persisted peer-store state. Owner approval installs only the exact assigned overlay `/32` for that peer so an initial packet can trigger the handshake; WireGuard still authenticates the peer key before accepting inner traffic. Pending and revoked peers remain absent. The service serializes approved-peer snapshots, probes and revocation so a stale snapshot cannot re-add or probe a peer after revocation completes. Manual disconnect is session-local and does not change owner approval. The portable user-session host does not create a TUN or attach a handshake source, so approved peers remain `offline` and connect/disconnect return `not_ready` in portable mode.

## Response envelope

Success:

```json
{"version":1,"request_id":7,"result":{"status":"ok","data":{"kind":"status","status":{"state":"ready","adapter":"down","connected_peers":0,"pending_approvals":1}}}}
```

Errors use `result.status = "error"`, a stable `code`, a `retryable` boolean and a bounded non-secret `message`. Successful data kinds are `status`, `identity`, `network`, `peers`, `pairing_invitation` and `operation_accepted`. Peer states currently used by the service are `pending_approval`, `offline` (owner-approved but not connected) and `revoked`.

## Security boundary

The codec validates structure, size, version and field bounds only. It does **not** authenticate the caller. In portable mode the child inherits the IPC handles directly from the UI parent; no listening endpoint is opened. The optional SCM named pipe must have an explicit restrictive DACL, reject remote clients, and impersonate each client before authorization. The service must fail closed if impersonation or token inspection fails. The UI must verify the server pipe owner/security descriptor when that transport is used. See `.agent-notes/SECURITY.md` and `.agent-notes/DECISIONS.md`.

The Go Windows pipe prototype uses `go-winio` with an explicit protected DACL granting the active console user's SID only read/write data rights (`0x0012019B`, deliberately excluding `FILE_CREATE_PIPE_INSTANCE`) and SYSTEM full control. `go-winio` creates the first pipe instance with create semantics and sets `FILE_PIPE_REJECT_REMOTE_CLIENTS`. The server locks the goroutine to its OS thread, calls `ImpersonateNamedPipeClient` from Advapi32, opens the impersonation token, reads both user SID and session ID, compares them with the active console identity, and always attempts `RevertToSelf`. The Rust client opens with `SECURITY_IMPERSONATION`, checks the pipe owner and exact protected DACL through `GetSecurityInfo(SE_KERNEL_OBJECT)`, and fails closed before sending if they differ. `go-winio`'s ordinary `DialPipeContext` defaults to anonymous impersonation and is therefore unsuitable for this server. The current prototype supports the active console session only; service session-change handling and multi-session/RDP support remain pending.

The service dispatch layer must independently authorize every operation. In particular, a valid `approve_peer` request is not sufficient unless the peer is pending, the fingerprint matches the pending record, the invitation is live and unused, and the user explicitly confirmed the displayed fingerprint. Approval moves the peer to `offline` and authorizes only its exact overlay `/32`; the peer becomes `enrolled` only after the exact key completes an authenticated WireGuard handshake. Endpoint candidates and STUN results are untrusted hints. Endpoint updates are read only from the exact peer's authenticated UAPI stanza. The optional STUN transaction is sent over the running WireGuard UDP Bind, not a second outer socket. `connect_peer` and `disconnect_peer` never approve or revoke identity; they only alter the live peer snapshot. `start_tunnel`/`stop_tunnel` are privileged operations handled by the journaled SCM host; the portable child has no TUN factory and returns `NotReady` for Start or peer connect/disconnect. `get_network_diagnostics` is read-only. No tunnel start/stop, adapter/address/route mutation, or external network operation was performed during the development validation described in the project notes.

## Golden interoperability fixtures

Shared Rust/Go fixtures cover status, identity, network, invitation creation/import/join, peer listing and approval. The v2 invitation binary golden fixture is `protocol/pairing-invitation-v2.golden.hex`. The four-byte length prefix is added by each implementation and is not stored in the JSON files.
