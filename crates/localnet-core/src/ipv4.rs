use core::fmt;
use std::net::Ipv4Addr;

pub const IPV4_MIN_HEADER_SIZE: usize = 20;
pub const IPV4_MAX_HEADER_SIZE: usize = 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4PacketError {
    TruncatedHeader {
        actual: usize,
    },
    InvalidVersion {
        version: u8,
    },
    InvalidHeaderLength {
        actual: usize,
    },
    TruncatedOptions {
        header_length: usize,
        actual: usize,
    },
    InvalidTotalLength {
        total_length: usize,
        header_length: usize,
        actual: usize,
    },
}

impl fmt::Display for Ipv4PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { actual } => {
                write!(f, "IPv4 header is truncated: {actual} bytes available")
            }
            Self::InvalidVersion { version } => {
                write!(f, "invalid IP version {version}; expected IPv4")
            }
            Self::InvalidHeaderLength { actual } => {
                write!(f, "invalid IPv4 header length {actual} bytes")
            }
            Self::TruncatedOptions { header_length, actual } => write!(
                f,
                "IPv4 options are truncated: header requires {header_length} bytes, {actual} available"
            ),
            Self::InvalidTotalLength { total_length, header_length, actual } => write!(
                f,
                "invalid IPv4 total length {total_length} (header {header_length}, packet buffer {actual})"
            ),
        }
    }
}

impl std::error::Error for Ipv4PacketError {}

/// A borrowed IPv4 packet with validated version, header and total lengths.
///
/// This parser does not verify the IPv4 header checksum, transport checksums,
/// fragmentation reassembly or source/destination policy. Those belong to
/// later packet-processing and platform layers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Packet<'a> {
    bytes: &'a [u8],
    header_length: usize,
    total_length: usize,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    ttl: u8,
    fragment_field: u16,
}

impl<'a> Ipv4Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Ipv4PacketError> {
        if bytes.len() < IPV4_MIN_HEADER_SIZE {
            return Err(Ipv4PacketError::TruncatedHeader {
                actual: bytes.len(),
            });
        }

        let version = bytes[0] >> 4;
        if version != 4 {
            return Err(Ipv4PacketError::InvalidVersion { version });
        }

        let header_length = usize::from(bytes[0] & 0x0f) * 4;
        if !(IPV4_MIN_HEADER_SIZE..=IPV4_MAX_HEADER_SIZE).contains(&header_length) {
            return Err(Ipv4PacketError::InvalidHeaderLength {
                actual: header_length,
            });
        }
        if bytes.len() < header_length {
            return Err(Ipv4PacketError::TruncatedOptions {
                header_length,
                actual: bytes.len(),
            });
        }

        let total_length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if total_length < header_length || total_length > bytes.len() {
            return Err(Ipv4PacketError::InvalidTotalLength {
                total_length,
                header_length,
                actual: bytes.len(),
            });
        }

        let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
        let fragment_field = u16::from_be_bytes([bytes[6], bytes[7]]);

        Ok(Self {
            bytes: &bytes[..total_length],
            header_length,
            total_length,
            source,
            destination,
            protocol: bytes[9],
            ttl: bytes[8],
            fragment_field,
        })
    }

    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }

    #[must_use]
    pub const fn header_length(self) -> usize {
        self.header_length
    }

    #[must_use]
    pub const fn total_length(self) -> usize {
        self.total_length
    }

    #[must_use]
    pub const fn source(self) -> Ipv4Addr {
        self.source
    }

    #[must_use]
    pub const fn destination(self) -> Ipv4Addr {
        self.destination
    }

    #[must_use]
    pub const fn protocol(self) -> u8 {
        self.protocol
    }

    #[must_use]
    pub const fn ttl(self) -> u8 {
        self.ttl
    }

    #[must_use]
    pub const fn fragment_offset(self) -> u16 {
        self.fragment_field & 0x1fff
    }

    #[must_use]
    pub const fn more_fragments(self) -> bool {
        self.fragment_field & 0x2000 != 0
    }

    #[must_use]
    pub const fn is_fragmented(self) -> bool {
        self.fragment_offset() != 0 || self.more_fragments()
    }

    #[must_use]
    pub fn payload(self) -> &'a [u8] {
        &self.bytes[self.header_length..self.total_length]
    }
}

#[cfg(test)]
mod tests {
    use super::{Ipv4Packet, Ipv4PacketError, IPV4_MIN_HEADER_SIZE};
    use std::net::Ipv4Addr;

    fn packet_with(header_words: u8, total_length: u16) -> Vec<u8> {
        let header_length = usize::from(header_words) * 4;
        let mut bytes = vec![0u8; header_length.max(IPV4_MIN_HEADER_SIZE) + 4];
        bytes[0] = 0x40 | header_words;
        bytes[2..4].copy_from_slice(&total_length.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&[10, 203, 0, 1]);
        bytes[16..20].copy_from_slice(&[10, 203, 0, 2]);
        bytes
    }

    #[test]
    fn parses_ipv4_fields_and_payload() {
        let mut bytes = packet_with(5, 24);
        bytes[20..24].copy_from_slice(&[1, 2, 3, 4]);
        let packet = Ipv4Packet::parse(&bytes).unwrap();

        assert_eq!(packet.header_length(), 20);
        assert_eq!(packet.total_length(), 24);
        assert_eq!(packet.source(), Ipv4Addr::new(10, 203, 0, 1));
        assert_eq!(packet.destination(), Ipv4Addr::new(10, 203, 0, 2));
        assert_eq!(packet.protocol(), 17);
        assert_eq!(packet.ttl(), 64);
        assert_eq!(packet.payload(), &[1, 2, 3, 4]);
        assert_eq!(packet.as_bytes().len(), 24);
    }

    #[test]
    fn accepts_header_with_options() {
        let bytes = packet_with(6, 24);
        let packet = Ipv4Packet::parse(&bytes).unwrap();
        assert_eq!(packet.header_length(), 24);
        assert!(packet.payload().is_empty());
    }

    #[test]
    fn reports_fragment_state() {
        let mut bytes = packet_with(5, 20);
        bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let packet = Ipv4Packet::parse(&bytes).unwrap();
        assert!(packet.more_fragments());
        assert!(packet.is_fragmented());

        bytes[6..8].copy_from_slice(&3u16.to_be_bytes());
        let packet = Ipv4Packet::parse(&bytes).unwrap();
        assert_eq!(packet.fragment_offset(), 3);
        assert!(packet.is_fragmented());
    }

    #[test]
    fn rejects_short_base_header() {
        assert_eq!(
            Ipv4Packet::parse(&[0u8; 19]),
            Err(Ipv4PacketError::TruncatedHeader { actual: 19 })
        );
    }

    #[test]
    fn rejects_non_ipv4_version() {
        let mut bytes = packet_with(5, 20);
        bytes[0] = 0x60;
        assert_eq!(
            Ipv4Packet::parse(&bytes),
            Err(Ipv4PacketError::InvalidVersion { version: 6 })
        );
    }

    #[test]
    fn rejects_invalid_header_lengths() {
        for words in [0, 4] {
            let mut bytes = packet_with(5, 20);
            bytes[0] = 0x40 | words;
            let parsed = Ipv4Packet::parse(&bytes);
            assert!(matches!(
                parsed,
                Err(Ipv4PacketError::InvalidHeaderLength { .. })
            ));
        }
    }

    #[test]
    fn rejects_truncated_options() {
        let mut bytes = packet_with(6, 24);
        bytes.truncate(22);
        assert_eq!(
            Ipv4Packet::parse(&bytes),
            Err(Ipv4PacketError::TruncatedOptions {
                header_length: 24,
                actual: 22
            })
        );
    }

    #[test]
    fn rejects_total_length_shorter_than_header_or_longer_than_buffer() {
        let bytes = packet_with(5, 19);
        assert!(matches!(
            Ipv4Packet::parse(&bytes),
            Err(Ipv4PacketError::InvalidTotalLength {
                total_length: 19,
                ..
            })
        ));

        let bytes = packet_with(5, 100);
        assert!(matches!(
            Ipv4Packet::parse(&bytes),
            Err(Ipv4PacketError::InvalidTotalLength {
                total_length: 100,
                ..
            })
        ));
    }
}
