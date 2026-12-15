//! Platform-independent primitives for the LocalNet overlay network.
//!
//! This crate deliberately does not implement cryptography, a WireGuard
//! protocol, sockets, operating-system routes, or TUN/Wintun interfaces.
//! Those responsibilities belong to reviewed tunnel implementations and
//! platform adapters. The types here validate the boundaries between them.

#![forbid(unsafe_code)]

mod control;
mod enrollment;
mod identity;
mod ipam;
mod ipv4;
mod packet;
mod pairing;
mod peer;
mod prefix;
mod stun;
mod tunnel;

pub use control::{
    decode_control_request, decode_control_response, encode_control_request,
    encode_control_response, AdapterDiagnostic, AdapterState, ControlCodecError, ControlCommand,
    ControlData, ControlErrorCode, ControlRequest, ControlResponse, ControlResult, PeerSummary,
    PeerSummaryState, RouteDiagnostic, ServiceState, ServiceStatus, CONTROL_PROTOCOL_VERSION,
    MAX_CONTROL_FRAME_SIZE, MAX_CONTROL_MESSAGE_SIZE,
};
pub use enrollment::{
    EnrollmentContext, EnrollmentError, EnrollmentState, PeerEnrollment,
    DEFAULT_PAIRING_LIFETIME_SECS,
};
pub use identity::{DeviceId, NetworkId};
pub use ipam::{Ipv4Pool, Ipv4PoolError};
pub use ipv4::{Ipv4Packet, Ipv4PacketError, IPV4_MAX_HEADER_SIZE, IPV4_MIN_HEADER_SIZE};
pub use packet::{DatagramError, TunnelDatagram, MAX_TUNNEL_DATAGRAM_SIZE};
pub use pairing::{
    PairingBundle, PairingCandidate, PairingCandidateKind, PairingError, PairingInvitation,
    MAX_PAIRING_BUNDLE_SIZE, MAX_PAIRING_CANDIDATES, MAX_PAIRING_INVITATION_SIZE,
    PAIRING_BUNDLE_VERSION, PAIRING_INVITATION_VERSION,
};
pub use peer::{ActivePath, PeerEvent, PeerState, PeerStateMachine, StateTransitionError};
pub use prefix::{Ipv4Prefix, PrefixError};
pub use stun::{
    build_stun_binding_request, parse_stun_binding_response, StunError, STUN_BINDING_REQUEST_SIZE,
};
pub use tunnel::{TunnelEngine, TunnelOutput};
