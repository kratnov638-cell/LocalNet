# LocalNet QR enrollment v1

## Goal

Replace the two-way manual invitation exchange with one Windows-generated QR
code. The QR code is a short-lived bearer capability for *requesting* one peer
enrollment; it is not peer approval and it never contains a private key.

## Updating endpoints

With an explicit STUN server, Windows queries the running WireGuard UDP socket
for a mapped address before issuing the QR. Without a server, discovery stays
local. The mapping is a snapshot and may expire or vary by destination.

An approved Android device can select **Обновить адреса** after scanning a fresh
offer for the same host and network. Android keeps its original registration,
key, address, and secret. It checks status using the original credentials
against the new candidates and saves only the candidate list on approval.
The fresh offer remains unclaimed until expiry or replacement. The phone
uses the endpoint that authenticated its latest approval check when starting
WireGuard. Status and WireGuard use different Android UDP sockets, so the
handshake and overlay traffic must still be verified independently.
There is no automatic rendezvous, NAT keepalive before connection, or relay.

## Trust and state transitions

1. Windows creates and durably stores an offer bound to its current network,
   host public key, selected overlay address, endpoint candidates, random offer
   ID, 256-bit secret, and expiry (maximum 5 minutes).
2. Android scans the QR, validates the host fingerprint, creates/loads its own
   WireGuard key in Android Keystore-backed storage, and sends a registration
   request authenticated with HMAC-SHA-256(secret, canonical request bytes).
3. Windows verifies the offer, expiry, HMAC, network binding, key and device ID.
   The first valid identity claims the offer. An identical retry is idempotent;
   a different identity cannot take over the offer. Windows persists the peer
   as PendingApproval. Pending peers are never applied to WireGuard.
4. Android polls using a separate HMAC domain (`status-v1`) and the same secret.
   Every poll carries a strictly increasing nonzero nonce; the authenticated
   response echoes it. Android rejects a response with a stale or unexpected
   nonce. It reports Pending, Approved, Rejected, or Expired and includes the
   assigned overlay address.
5. Only an explicit Windows owner approval adds the exact public key and
   overlay /32 to WireGuard. Android starts its tunnel only after receiving an
   authenticated Approved response. A fresh WireGuard handshake remains the
   sole proof of tunnel peer authentication and connectivity.

## Security properties

- The QR secret is 32 bytes from the OS CSPRNG. Store only in the DPAPI-protected
  Windows peer store and Android's AES-GCM/Android Keystore protected state.
- The QR secret is a bearer secret. Display a short expiry countdown and warn
  that anyone who photographs the QR can submit a *pending* device. Owner
  approval remains mandatory.
- HMAC comparisons must be constant-time. Use distinct domain strings for
  `register-v1` and `status-v1`; MAC the complete canonical packet except its
  MAC field. Never accept unauthenticated status responses.
- Bind each offer to one claimed `(device_id, public_key)` pair. Retries from
  that exact pair are idempotent. Conflicting claims fail closed.
- Offer creation and claim must be persisted before reporting success. Expired
  offers are rejected even if their ID and MAC are otherwise valid.
- Registration packets are bounded, versioned, fixed-layout binary datagrams.
  Unknown versions, lengths, operations, reserved bits, zero IDs/keys, invalid
  overlay addresses and malformed MACs are rejected before state mutation.
- The existing WireGuard UDP bind is reused. No new listening port, firewall
  rule, route, DNS, HAPP or router change is part of enrollment.
- Registration datagrams are demultiplexed before WireGuard. All other packets
  continue unchanged to the WireGuard engine; STUN response demultiplexing must
  retain its existing source/transaction checks.
- A bounded queue, fixed-size/opcode validation, and per-source rate limit protect the WireGuard receive loop
  from disk I/O and registration floods. Queue saturation drops enrollment
  packets without delaying or consuming WireGuard packets.
- A pending peer receives no data-plane access. Approval is bound to the exact
  fingerprint shown in Windows. Rejection/revocation is terminal for that offer.
- The registration UDP source endpoint is not trusted as a WireGuard endpoint.
  The phone initiates WireGuard after approval; the authenticated WireGuard
  UAPI endpoint is learned only after a real handshake.

## Failure handling

- QR expiry, malformed QR, wrong host fingerprint, invalid HMAC, offer replay,
  conflicting claim, address exhaustion, and persistence failure are distinct
  errors shown to the user. Never silently fall back to manual peer approval.
- If Windows restarts, persisted offers and claims remain authoritative. If the
  offer expires before approval, the user must generate a new QR.
- If the approval response is lost, Android keeps polling with the authenticated
  status operation. It does not create another device identity or another peer.
- If the owner rejects the request, Android receives an HMAC-authenticated Rejected
  status and must require a newly generated QR to retry.

- Once claimed, the status secret and host key are stored in the DPAPI-protected
  peer record. The original QR share-code record is removed after expiry plus a
  24-hour retry window; status and revocation checks continue using the peer's
  protected credential.

## Implementation boundary

The protocol is deliberately separate from the existing `localnet-invite-v2`
public metadata format. Existing invitations remain readable during migration;
QR enrollment is a new, explicit versioned flow. Do not overload the old
invitation ID as a secret or treat its random ID as authentication.

## UDP wire layout (big-endian)

- QR payload: `LNQR`, version, network ID (16), host device ID (16), host
  WireGuard public key (32), overlay network IPv4 (4) and prefix length (1),
  host overlay IPv4 (4), reserved client overlay IPv4 (4), expiry Unix seconds
  (8), offer ID (16), secret (32), candidate count (1), then 7-byte IPv4/port
  candidates. The textual form is `localnet-enroll-v1:` plus unpadded base64url.
- Register request: 110 bytes: `LNER`, version, opcode 1, offer ID (16), device
  ID (16), device WireGuard public key (32), nonzero request nonce (8), HMAC
  (32).
- Status request: 78 bytes: `LNER`, version, opcode 2, offer ID (16), device ID
  (16), nonzero request nonce (8), HMAC (32).
- Response: 114 bytes: `LNES`, version, state, offer ID (16), device ID (16),
  assigned overlay IPv4 (4), host public key (32), echoed request nonce (8),
  HMAC (32). Both registration and status responses echo the request nonce.
- MAC inputs are the complete packet prefix before the MAC, preceded by the
  respective NUL-terminated domain string. Register, status and response use
  distinct domains.

## Verification and remaining acceptance

- Go/Kotlin golden vectors cover the QR payload and all UDP datagrams. Rust/Go
  control IPC has a shared fixture for creating and returning the QR offer.
- HMAC valid/invalid, wrong domain, tamper, malformed length, unsupported
  version, zero identity, expiry, replay, idempotent retry, conflicting claim.
- DPAPI-backed persistence, restart recovery, claim replay, offer cleanup and
  status after cleanup are covered by service tests. Persistence failure paths
  still require a dedicated fault-injection test.
- UDP demultiplexer validates fixed sizes/opcodes, rate-limits and consumes
  LocalNet enrollment packets;
  ordinary WireGuard and unrelated STUN traffic retain existing behavior.
- A pending peer cannot pass traffic; an approved peer can handshake; Android
  does not start WireGuard before authenticated approval. Full emulator E2E for
  the new QR flow remains to be run before calling this feature complete.
