use core::fmt;

/// Conservative maximum UDP payload accepted by the initial IPv4 transport.
pub const MAX_TUNNEL_DATAGRAM_SIZE: usize = 65_507;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramError {
    Empty,
    TooLarge { size: usize, maximum: usize },
}

impl fmt::Display for DatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("tunnel datagram is empty"),
            Self::TooLarge { size, maximum } => {
                write!(f, "tunnel datagram size {size} exceeds maximum {maximum}")
            }
        }
    }
}

impl std::error::Error for DatagramError {}

/// Borrowed, size-checked opaque tunnel datagram.
///
/// Contents are intentionally not parsed here: after encryption they belong
/// to the selected tunnel implementation and must remain opaque to relays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunnelDatagram<'a>(&'a [u8]);

impl<'a> TunnelDatagram<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, DatagramError> {
        if bytes.is_empty() {
            return Err(DatagramError::Empty);
        }
        if bytes.len() > MAX_TUNNEL_DATAGRAM_SIZE {
            return Err(DatagramError::TooLarge {
                size: bytes.len(),
                maximum: MAX_TUNNEL_DATAGRAM_SIZE,
            });
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{DatagramError, TunnelDatagram, MAX_TUNNEL_DATAGRAM_SIZE};

    #[test]
    fn accepts_nonempty_datagrams_within_limit() {
        let bytes = [0x5a; 128];
        let packet = TunnelDatagram::new(&bytes).unwrap();
        assert_eq!(packet.as_bytes(), &bytes);
        assert_eq!(packet.len(), bytes.len());
    }

    #[test]
    fn rejects_empty_and_oversized_datagrams() {
        assert_eq!(TunnelDatagram::new(&[]), Err(DatagramError::Empty));
        let bytes = vec![0; MAX_TUNNEL_DATAGRAM_SIZE + 1];
        assert_eq!(
            TunnelDatagram::new(&bytes),
            Err(DatagramError::TooLarge {
                size: MAX_TUNNEL_DATAGRAM_SIZE + 1,
                maximum: MAX_TUNNEL_DATAGRAM_SIZE,
            })
        );
    }
}
