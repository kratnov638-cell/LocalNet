//! IPv4 UDP transport primitives for LocalNet.
//!
//! This crate deliberately does not choose routes, alter firewall policy,
//! perform NAT traversal, or implement a cryptographic protocol. The process
//! hosting these sockets must be the dedicated Windows service executable so
//! that HAPP can apply its per-application DIRECT/bypass rule to that process.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use localnet_core::{
    build_stun_binding_request, parse_stun_binding_response, DatagramError, StunError,
    TunnelDatagram, MAX_TUNNEL_DATAGRAM_SIZE,
};

const MAX_STUN_RESPONSE_SIZE: usize = 2048;

/// A UDP socket restricted to IPv4 endpoints and bounded tunnel datagrams.
#[derive(Debug)]
pub struct UdpTransport {
    socket: UdpSocket,
}

/// A received, non-empty tunnel datagram and its IPv4 source endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivedDatagram<'a> {
    pub source: SocketAddrV4,
    pub datagram: TunnelDatagram<'a>,
}

#[derive(Debug)]
pub enum UdpTransportError {
    Io(io::Error),
    Datagram(DatagramError),
    BufferTooSmall {
        size: usize,
        minimum: usize,
    },
    NonIpv4Endpoint,
    PartialDatagram {
        expected: usize,
        sent: usize,
    },
    Stun(StunError),
    Randomness(getrandom::Error),
    UnexpectedStunSource {
        expected: SocketAddrV4,
        actual: SocketAddr,
    },
    StunResponseTooLarge,
}

impl std::fmt::Display for UdpTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "UDP socket error: {error}"),
            Self::Datagram(error) => write!(f, "invalid UDP tunnel datagram: {error}"),
            Self::BufferTooSmall { size, minimum } => write!(
                f,
                "receive buffer size {size} is below required maximum datagram size {minimum}"
            ),
            Self::NonIpv4Endpoint => f.write_str("LocalNet initial transport supports IPv4 only"),
            Self::PartialDatagram { expected, sent } => write!(
                f,
                "UDP socket reported a partial datagram send: expected {expected}, sent {sent}"
            ),
            Self::Stun(error) => write!(f, "invalid STUN response: {error}"),
            Self::Randomness(error) => write!(f, "could not generate STUN transaction ID: {error}"),
            Self::UnexpectedStunSource { expected, actual } => write!(
                f,
                "STUN response source {actual} does not match configured server {expected}"
            ),
            Self::StunResponseTooLarge => {
                f.write_str("STUN response reached the maximum receive buffer and may be truncated")
            }
        }
    }
}

impl std::error::Error for UdpTransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Datagram(error) => Some(error),
            Self::Stun(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for UdpTransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<DatagramError> for UdpTransportError {
    fn from(error: DatagramError) -> Self {
        Self::Datagram(error)
    }
}

impl UdpTransport {
    /// Bind an IPv4 UDP socket to the explicitly supplied local address.
    pub fn bind(local: SocketAddrV4) -> Result<Self, UdpTransportError> {
        let socket = UdpSocket::bind(SocketAddr::V4(local))?;
        Ok(Self { socket })
    }

    pub fn local_addr(&self) -> Result<SocketAddrV4, UdpTransportError> {
        match self.socket.local_addr()? {
            SocketAddr::V4(address) => Ok(address),
            SocketAddr::V6(_) => Err(UdpTransportError::NonIpv4Endpoint),
        }
    }

    /// Report the local IPv4 address selected by the OS for this peer route.
    /// This is useful diagnostics, but does not prove bypass of third-party
    /// WFP/TUN filters such as HAPP.
    pub fn route_selected_local_addr(
        &self,
        peer: SocketAddrV4,
    ) -> Result<SocketAddrV4, UdpTransportError> {
        self.socket.connect(SocketAddr::V4(peer))?;
        self.local_addr()
    }

    pub fn send_to(
        &self,
        datagram: TunnelDatagram<'_>,
        peer: SocketAddrV4,
    ) -> Result<(), UdpTransportError> {
        let bytes = datagram.as_bytes();
        let sent = self.socket.send_to(bytes, SocketAddr::V4(peer))?;
        if sent != bytes.len() {
            return Err(UdpTransportError::PartialDatagram {
                expected: bytes.len(),
                sent,
            });
        }
        Ok(())
    }

    /// Performs exactly one IPv4 STUN Binding transaction using this socket.
    ///
    /// The socket remains bound to the same local port so a later peer check
    /// can reuse its NAT mapping. The read timeout is set before sending and is
    /// left configured on the socket. No retry or peer-path activation occurs.
    pub fn discover_mapped_address(
        &self,
        server: SocketAddrV4,
        timeout: Duration,
    ) -> Result<SocketAddrV4, UdpTransportError> {
        // Validate the timeout before emitting any network traffic. In
        // particular, std rejects a zero read timeout on supported platforms.
        self.socket.set_read_timeout(Some(timeout))?;
        let mut transaction_id = [0_u8; 12];
        getrandom::fill(&mut transaction_id).map_err(UdpTransportError::Randomness)?;
        let request = build_stun_binding_request(transaction_id);
        let sent = self.socket.send_to(&request, SocketAddr::V4(server))?;
        if sent != request.len() {
            return Err(UdpTransportError::PartialDatagram {
                expected: request.len(),
                sent,
            });
        }

        let mut buffer = [0_u8; MAX_STUN_RESPONSE_SIZE];
        let (size, source) = self.socket.recv_from(&mut buffer)?;
        if source != SocketAddr::V4(server) {
            return Err(UdpTransportError::UnexpectedStunSource {
                expected: server,
                actual: source,
            });
        }
        if size == buffer.len() {
            return Err(UdpTransportError::StunResponseTooLarge);
        }
        parse_stun_binding_response(&buffer[..size], transaction_id)
            .map_err(UdpTransportError::Stun)
    }

    /// Receive one datagram. The buffer must hold the full UDP payload limit
    /// to avoid accepting a potentially truncated packet as a valid tunnel
    /// datagram. Empty UDP payloads are rejected.
    pub fn recv_from<'a>(
        &self,
        buffer: &'a mut [u8],
    ) -> Result<ReceivedDatagram<'a>, UdpTransportError> {
        if buffer.len() < MAX_TUNNEL_DATAGRAM_SIZE {
            return Err(UdpTransportError::BufferTooSmall {
                size: buffer.len(),
                minimum: MAX_TUNNEL_DATAGRAM_SIZE,
            });
        }
        let (size, source) = self.socket.recv_from(buffer)?;
        let source = match source {
            SocketAddr::V4(address) => address,
            SocketAddr::V6(_) => return Err(UdpTransportError::NonIpv4Endpoint),
        };
        let datagram = TunnelDatagram::new(&buffer[..size])?;
        Ok(ReceivedDatagram { source, datagram })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), UdpTransportError> {
        self.socket.set_read_timeout(timeout)?;
        Ok(())
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> Result<(), UdpTransportError> {
        self.socket.set_write_timeout(timeout)?;
        Ok(())
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), UdpTransportError> {
        self.socket.set_nonblocking(nonblocking)?;
        Ok(())
    }
}

/// The unspecified IPv4 bind address, useful when the OS should choose the
/// interface according to its current route table.
#[must_use]
pub const fn wildcard_bind_address() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)
}

#[cfg(test)]
mod tests {
    use super::{wildcard_bind_address, UdpTransport, UdpTransportError};
    use localnet_core::TunnelDatagram;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::thread;
    use std::time::Duration;

    fn loopback() -> Ipv4Addr {
        Ipv4Addr::LOCALHOST
    }

    #[test]
    fn sends_and_receives_opaque_datagram_over_loopback() {
        let receiver = UdpTransport::bind(SocketAddrV4::new(loopback(), 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sender = UdpTransport::bind(wildcard_bind_address()).unwrap();
        let payload = [0xA5; 64];
        let datagram = TunnelDatagram::new(&payload).unwrap();

        sender
            .send_to(datagram, receiver.local_addr().unwrap())
            .unwrap();

        let mut buffer = vec![0; localnet_core::MAX_TUNNEL_DATAGRAM_SIZE];
        let received = receiver.recv_from(&mut buffer).unwrap();
        assert_eq!(*received.source.ip(), loopback());
        assert_eq!(received.datagram.as_bytes(), payload);
    }

    #[test]
    fn rejects_receive_buffer_that_could_truncate_a_datagram() {
        let socket = UdpTransport::bind(SocketAddrV4::new(loopback(), 0)).unwrap();
        let mut buffer = [0; 128];
        assert!(matches!(
            socket.recv_from(&mut buffer),
            Err(UdpTransportError::BufferTooSmall { size: 128, .. })
        ));
    }

    #[test]
    fn rejects_empty_udp_payload() {
        let receiver = UdpTransport::bind(SocketAddrV4::new(loopback(), 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sender = UdpSocket::bind(SocketAddrV4::new(loopback(), 0)).unwrap();
        sender.send_to(&[], receiver.local_addr().unwrap()).unwrap();

        let mut buffer = vec![0; localnet_core::MAX_TUNNEL_DATAGRAM_SIZE];
        assert!(matches!(
            receiver.recv_from(&mut buffer),
            Err(UdpTransportError::Datagram(
                localnet_core::DatagramError::Empty
            ))
        ));
    }

    #[test]
    fn route_selected_address_uses_loopback_peer_route() {
        let socket = UdpTransport::bind(wildcard_bind_address()).unwrap();
        let selected = socket
            .route_selected_local_addr(SocketAddrV4::new(loopback(), 9))
            .unwrap();
        assert_eq!(*selected.ip(), loopback());
    }

    #[test]
    fn performs_one_stun_binding_transaction_over_loopback() {
        let server = UdpSocket::bind(SocketAddrV4::new(loopback(), 0)).unwrap();
        let server_address = match server.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            std::net::SocketAddr::V6(_) => unreachable!(),
        };
        let expected = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), 52_345);

        let server_thread = thread::spawn(move || {
            let mut request = [0_u8; 64];
            let (size, source) = server.recv_from(&mut request).unwrap();
            assert_eq!(size, 20);
            assert_eq!(&request[0..2], &0x0001_u16.to_be_bytes());

            let mut response = vec![0_u8; 32];
            response[0..2].copy_from_slice(&0x0101_u16.to_be_bytes());
            response[2..4].copy_from_slice(&12_u16.to_be_bytes());
            response[4..8].copy_from_slice(&0x2112_A442_u32.to_be_bytes());
            response[8..20].copy_from_slice(&request[8..20]);
            response[20..22].copy_from_slice(&0x0020_u16.to_be_bytes());
            response[22..24].copy_from_slice(&8_u16.to_be_bytes());
            response[25] = 1;
            response[26..28].copy_from_slice(&(expected.port() ^ 0x2112).to_be_bytes());
            for (index, byte) in expected.ip().octets().iter().enumerate() {
                response[28 + index] = byte ^ [0x21, 0x12, 0xA4, 0x42][index];
            }
            server.send_to(&response, source).unwrap();
        });

        let client = UdpTransport::bind(wildcard_bind_address()).unwrap();
        assert_eq!(
            client
                .discover_mapped_address(server_address, Duration::from_secs(1))
                .unwrap(),
            expected
        );
        server_thread.join().unwrap();
    }

    #[test]
    fn rejects_zero_stun_timeout_before_sending_request() {
        let server = UdpSocket::bind(SocketAddrV4::new(loopback(), 0)).unwrap();
        server.set_nonblocking(true).unwrap();
        let server_address = match server.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            std::net::SocketAddr::V6(_) => unreachable!(),
        };
        let client = UdpTransport::bind(wildcard_bind_address()).unwrap();

        assert!(matches!(
            client.discover_mapped_address(server_address, Duration::ZERO),
            Err(UdpTransportError::Io(_))
        ));
        let mut buffer = [0_u8; 64];
        assert!(matches!(
            server.recv_from(&mut buffer),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }
}
