use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::TunnelDatagram;

/// One action produced by a per-peer tunnel engine.
///
/// The returned byte slice borrows the caller-provided output buffer and must
/// be consumed before that buffer is reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunnelOutput<'a> {
    Done,
    SendDatagram(&'a [u8]),
    InjectIpv4 {
        packet: &'a [u8],
        destination: Ipv4Addr,
    },
    InjectIpv6 {
        packet: &'a [u8],
        destination: Ipv6Addr,
    },
}

/// Adapter contract for a reviewed, per-peer encrypted tunnel implementation.
///
/// This trait intentionally owns no sockets, timers, queues or OS interfaces.
/// `None` passed to `decapsulate` means "drain pending engine output"; it is
/// distinct from a network datagram, which must be non-empty and size checked.
pub trait TunnelEngine {
    type Error;

    /// Encrypt one IP packet read from the local TUN/Wintun interface.
    fn encapsulate<'a>(
        &mut self,
        packet: &[u8],
        output: &'a mut [u8],
    ) -> Result<TunnelOutput<'a>, Self::Error>;

    /// Process one received encrypted datagram, or drain pending output when
    /// `datagram` is `None`.
    fn decapsulate<'a>(
        &mut self,
        source: Option<IpAddr>,
        datagram: Option<TunnelDatagram<'_>>,
        output: &'a mut [u8],
    ) -> Result<TunnelOutput<'a>, Self::Error>;

    /// Advance protocol timers and return any datagram that must be sent.
    fn update_timers<'a>(&mut self, output: &'a mut [u8]) -> Result<TunnelOutput<'a>, Self::Error>;
}
