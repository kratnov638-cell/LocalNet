//! Platform-independent primitives for the LocalNet overlay network.
//!
//! This crate deliberately does not implement cryptography, a WireGuard
//! protocol, sockets, operating-system routes, or TUN/Wintun interfaces.
//! Those responsibilities belong to reviewed tunnel implementations and
//! platform adapters. The types here validate the boundaries between them.

#![forbid(unsafe_code)]

mod identity;
mod ipv4;
mod packet;
mod peer;
mod prefix;
mod tunnel;

pub use identity::{DeviceId, NetworkId};
pub use ipv4::{Ipv4Packet, Ipv4PacketError, IPV4_MAX_HEADER_SIZE, IPV4_MIN_HEADER_SIZE};
pub use packet::{DatagramError, TunnelDatagram, MAX_TUNNEL_DATAGRAM_SIZE};
pub use peer::{ActivePath, PeerEvent, PeerState, PeerStateMachine, StateTransitionError};
pub use prefix::{Ipv4Prefix, PrefixError};
pub use tunnel::{TunnelEngine, TunnelOutput};
