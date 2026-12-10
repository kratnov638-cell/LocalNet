# LocalNet

LocalNet is a planned private IPv4 overlay network for Windows and Android. It is designed to use direct encrypted peer connectivity when possible, with a VPS-assisted coordination service and an opaque encrypted UDP relay fallback.

## Current status

The repository currently contains platform-independent Rust core primitives. The stable Rust toolchain is installed per-user; formatting, checks, Clippy, debug/release builds and all 22 debug/release unit tests passed on Windows x64.

Implemented source:

- `crates/localnet-core` — opaque device/network IDs, canonical IPv4 prefix checks, validated IPv4 packet views, bounded opaque tunnel datagrams, peer path state machine and a protocol-engine adapter contract.

The IPv4 parser validates version, header length, total length and exposes source/destination, protocol, TTL and fragmentation metadata. It deliberately does not validate checksums, reassemble fragments or enforce address policy.

Not implemented yet: concrete WireGuard integration, cryptographic key management, UDP sockets, NAT traversal, relay, control plane, Windows Wintun/service, Android `VpnService`, UI or deployment.

## Build and test

The repository's `rust-toolchain.toml` selects stable Rust with rustfmt and Clippy. Run from the repository root:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

Do not install drivers or alter host routes/firewall as part of core unit testing.

## Engineering notes

Private development handoff notes are kept in `.agent-notes/` and excluded from Git. Read `.agent-notes/PROJECT_STATE.md` and `.agent-notes/README.md` before continuing development.
