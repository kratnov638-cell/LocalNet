# LocalNet overlay roadmap

**Acceptance:** with Wi-Fi off on Android and HAPP running on Windows, the phone completes a fresh WireGuard handshake and both peers independently send and receive traffic over their virtual IPs (Windows defaults to 10.77.0.1). Application-level streaming is not part of this milestone. Do not change HAPP or router settings.

1. **Self-hosted pilot:** run the one-pair TLS relay on an Internet-reachable machine, configure separate credentials on each end, and record a LAN baseline and bidirectional overlay traffic over 4G/5G. Both peers dial out; the Windows PC remains the application server. Do not commit credentials. No relay host, domain, account or paid VPS is provisioned by this repository.
2. **Direct UDP with coordination:** the [authenticated IPv4 coordinator](udp-rendezvous.md) is integrated as an opt-in path between ordinary direct and TLS relay. Both peers probe from the sockets that carry WireGuard; the Android app still requires a genuine WireGuard handshake. Remaining: real cellular validation, roaming and IPv6 endpoints.
3. **Datagram relay and failover:** add a UDP-capable transport, such as QUIC DATAGRAM, to avoid TCP head-of-line delays for video. Retain the current TLS relay as a fallback for networks where UDP is blocked. Test bounded queues, quotas, reconnection, replay rejection and path transitions before defaulting to automatic failover.
4. **Mesh:** implement network membership, peer discovery, address conflict handling and revocation for more than two nodes. Continue using standard WireGuard encryption; only LocalNet's coordination and relay are custom.

If neither peer can accept incoming traffic nor form a direct path, a reachable third point is required. That point can run LocalNet code without using a commercial tunneling service; it still has to run somewhere.
