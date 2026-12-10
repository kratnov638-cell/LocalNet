use core::fmt;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixError {
    PrefixLengthOutOfRange,
    HostBitsSet,
}

impl fmt::Display for PrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrefixLengthOutOfRange => f.write_str("IPv4 prefix length must be 0..=32"),
            Self::HostBitsSet => f.write_str("IPv4 network address has host bits set"),
        }
    }
}

impl std::error::Error for PrefixError {}

/// Canonical IPv4 network prefix. Construction rejects non-network addresses
/// rather than silently masking caller input.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Ipv4Prefix {
    network: Ipv4Addr,
    length: u8,
}

impl Ipv4Prefix {
    pub fn new(network: Ipv4Addr, length: u8) -> Result<Self, PrefixError> {
        if length > 32 {
            return Err(PrefixError::PrefixLengthOutOfRange);
        }
        let mask = mask_for(length);
        if u32::from(network) & !mask != 0 {
            return Err(PrefixError::HostBitsSet);
        }
        Ok(Self { network, length })
    }

    #[must_use]
    pub const fn network(self) -> Ipv4Addr {
        self.network
    }

    #[must_use]
    pub const fn length(self) -> u8 {
        self.length
    }

    #[must_use]
    pub fn contains(self, address: Ipv4Addr) -> bool {
        let mask = mask_for(self.length);
        u32::from(address) & mask == u32::from(self.network)
    }

    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        if self.length <= other.length {
            self.contains(other.network)
        } else {
            other.contains(self.network)
        }
    }
}

fn mask_for(length: u8) -> u32 {
    match length {
        0 => 0,
        1..=31 => u32::MAX << (32 - length),
        _ => u32::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::{Ipv4Prefix, PrefixError};
    use std::net::Ipv4Addr;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    #[test]
    fn validates_prefix_length_and_canonical_network() {
        assert_eq!(
            Ipv4Prefix::new(ip(10, 0, 0, 0), 33),
            Err(PrefixError::PrefixLengthOutOfRange)
        );
        assert_eq!(
            Ipv4Prefix::new(ip(10, 0, 0, 1), 24),
            Err(PrefixError::HostBitsSet)
        );
        assert!(Ipv4Prefix::new(ip(10, 0, 0, 0), 24).is_ok());
    }

    #[test]
    fn contains_and_overlap_are_correct_at_boundaries() {
        let a = Ipv4Prefix::new(ip(10, 20, 0, 0), 16).unwrap();
        let b = Ipv4Prefix::new(ip(10, 20, 4, 0), 24).unwrap();
        let c = Ipv4Prefix::new(ip(10, 21, 0, 0), 16).unwrap();
        assert!(a.contains(ip(10, 20, 255, 255)));
        assert!(!a.contains(ip(10, 21, 0, 0)));
        assert!(a.overlaps(b));
        assert!(!a.overlaps(c));
    }

    #[test]
    fn zero_and_full_length_prefixes_work() {
        let default = Ipv4Prefix::new(ip(0, 0, 0, 0), 0).unwrap();
        let host = Ipv4Prefix::new(ip(192, 0, 2, 1), 32).unwrap();
        assert!(default.contains(ip(203, 0, 113, 9)));
        assert!(host.contains(ip(192, 0, 2, 1)));
        assert!(!host.contains(ip(192, 0, 2, 2)));
    }
}
