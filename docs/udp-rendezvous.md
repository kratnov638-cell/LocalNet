# LocalNet UDP rendezvous prototype

Current scope: one Windows host and one Android client behind NAT. The
coordinator exchanges short-lived observed addresses; it never handles
WireGuard payloads. Both devices must be able to reach it. This is a LocalNet
protocol, not ICE/STUN interoperability.

## Implemented

- Go UDP coordinator and Android client, plus support for sending and receiving the
  exchange and a bounded outbound UDP probe burst on the Windows WireGuard socket. Android keeps its original underlay socket for probes, authenticated QR and WireGuard traffic. Neither side trusts a probe as evidence of peer identity.
- Separate 32-byte role tokens, distinct from relay and WireGuard keys.
  Signed requests first get a challenge bound to their source IP and port.
  Only a fresh signed confirmation from that exact tuple publishes the
  address. Packets have fixed size; the server does not amplify or forward.
  Endpoints expire after 12 seconds. The exchange is authenticated but not
  encrypted; it exposes candidate address metadata.
- Local tests exercise two-way direct datagrams after stopping the
  coordinator. They do not model mobile carrier filtering or prove that a
  direct WireGuard tunnel will succeed across two real NATs.

## Wire format (v1)

88 bytes, network byte order. Bytes 0–3: ASCII LNC followed by 0x01.
Byte 4: hello (1), challenge (2), confirm (3), result (4). Byte 5: host
(0) or phone (1). Bytes 6–7 are zero. Bytes 8–23 carry a fresh 16-byte
random nonce. Bytes 24–55 carry zeroes on hello, a server-issued opaque
challenge in challenge/confirm, or four IPv4 bytes plus two port bytes
and zero padding in result (all zeroes if no fresh peer). Bytes 56–87
are HMAC-SHA-256 of ASCII localnet-rendezvous-frame-v1 followed by
bytes 0–55, keyed by the role token. Check source, operation, role, nonce,
length and HMAC. The coordinator's challenge is valid for eight seconds.

## Optional setup

Windows: the LocalSystem service reads %ProgramData%\LocalNet\coordinator.conf
at tunnel startup if present. First line: numeric coordinator IPv4:port.
Second line: host credential as 64 hex characters. Protect it exactly like
relay.conf (owner SYSTEM, DACL D:P(A;;FA;;;SY)). The Windows probe worker starts
only when the service can bind its outer UDP socket to a physical Ethernet
interface. No system routes, HAPP settings or firewall rules are changed.

Android: open **Настроить UDP-координатор** and enter the same numeric
IPv4:port and the separate phone credential. The order for QR approval and
connection is ordinary direct candidates, coordinated direct UDP, then the
optional TLS relay. An authenticated rejection never triggers fallbacks.
No public server is configured by default. Local tests do not establish that
real carrier NATs permit the coordinated path. The current mode is one
pair, IPv4 only, no automatic live roaming.

The executable defaults to 127.0.0.1:8444 and is available as
cmd/localnet-rendezvous in the Go module. It reads
LOCALNET_COORD_HOST_TOKEN and LOCALNET_COORD_PHONE_TOKEN as separate hex
values from the process environment. Never commit tokens. An actual mobile
test will need a UDP-reachable coordinator even in cases where neither peer
needs a data relay. A hard NAT that cannot open a direct path still needs
the reachable data relay.

## STUN and HTTPS signaling (0.1.7)

This is opt-in. The existing HTTPS origin accepts authenticated POST requests at
/localnet/v3/direct. Each role publishes only one short-lived public IPv4:port
learned over STUN. The origin only swaps candidate addresses (12-second lifetime),
not game or VPN packets. Requests reuse the two role credentials already supplied
to the relay. The origin does not contact candidates or log them. There is a
500 ms per-role publication interval, a strictly bounded body, and no redirect,
browser origins, private/link-local/CGNAT candidate or unsolicited initiation.
Windows signals over the same physical Ethernet as the bound WireGuard socket.
Android uses the STUN socket for the direct WireGuard carrier.

Only after an authorized HTTPS origin supports this route, choose an authorized
public IPv4 STUN endpoint. On Windows, provision the existing LocalSystem-only
coordinator.conf as "stun IPv4:port" and keep relay.conf unchanged; relinquish or
restore any existing UDP coordinator configuration deliberately. On Android,
select the LocalNet UDP coordinator settings and enter "stun:IPv4:port". Leave
the coordinator token field blank for this mode, as the existing relay profile
provides the role credential. Don't re-pair. Confirm the application reports
direct UDP and a fresh WireGuard handshake before running Moonlight. The legacy
standalone UDP coordinator mode remains available as before. If no direct path
can be established, the existing relay remains a fallback; a symmetric NAT or
carrier that filters UDP may still require an appropriately located relay.
