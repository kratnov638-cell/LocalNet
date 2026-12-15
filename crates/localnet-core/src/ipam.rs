use core::fmt;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use crate::{DeviceId, Ipv4Prefix};

/// Errors returned by the in-memory IPv4 address allocator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4PoolError {
    NotPrivateAddressSpace,
    PrefixTooSmall,
    AddressOutsidePool,
    AddressNotAssignable,
    AddressAlreadyReserved,
    AddressAlreadyLeased,
    OverlapsExistingRoute,
    PoolExhausted,
    DeviceNotLeased,
}

impl fmt::Display for Ipv4PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPrivateAddressSpace => {
                f.write_str("IPv4 allocation pool must be wholly inside RFC 1918 space")
            }
            Self::PrefixTooSmall => f.write_str("IPv4 allocation pool must be between /8 and /30"),
            Self::AddressOutsidePool => f.write_str("IPv4 address is outside the allocation pool"),
            Self::AddressNotAssignable => {
                f.write_str("IPv4 address is the network or broadcast address")
            }
            Self::AddressAlreadyReserved => f.write_str("IPv4 address is already reserved"),
            Self::AddressAlreadyLeased => f.write_str("IPv4 address is already leased"),
            Self::OverlapsExistingRoute => {
                f.write_str("IPv4 allocation pool overlaps an existing route")
            }
            Self::PoolExhausted => f.write_str("IPv4 allocation pool has no free addresses"),
            Self::DeviceNotLeased => f.write_str("device has no IPv4 lease"),
        }
    }
}

impl std::error::Error for Ipv4PoolError {}

/// Deterministic, in-memory IPv4 lease allocator for one private overlay pool.
///
/// The allocator is deliberately not persistent and does not authenticate
/// device ownership. A control plane must persist leases and authorize callers
/// before exposing this primitive to remote clients.
#[derive(Debug)]
pub struct Ipv4Pool {
    prefix: Ipv4Prefix,
    first_host: u64,
    last_host: u64,
    next_candidate: u64,
    leases_by_device: HashMap<DeviceId, Ipv4Addr>,
    devices_by_address: HashMap<Ipv4Addr, DeviceId>,
    reserved: HashSet<Ipv4Addr>,
}

impl Ipv4Pool {
    /// Creates a pool wholly contained in one of the RFC 1918 ranges.
    ///
    /// `/31` and `/32` are rejected because this allocator uses conventional
    /// subnet network/broadcast reservations rather than point-to-point rules.
    pub fn new(prefix: Ipv4Prefix) -> Result<Self, Ipv4PoolError> {
        Self::new_excluding_routes(prefix, &[])
    }

    /// Creates a pool only if no overlapping non-default route exists.
    ///
    /// The caller must provide a current route snapshot from the platform.
    /// This is a pure preflight check: it neither reads nor changes host routes,
    /// and a later route-table change can invalidate the result. The default
    /// route (`/0`) and split-default routes (`/1`) are allowed; all other
    /// overlapping routes are rejected to avoid stealing addresses from an
    /// existing LAN or VPN, regardless of longest-prefix-match behavior.
    pub fn new_excluding_routes(
        prefix: Ipv4Prefix,
        existing_routes: &[Ipv4Prefix],
    ) -> Result<Self, Ipv4PoolError> {
        if !(8..=30).contains(&prefix.length()) {
            return Err(Ipv4PoolError::PrefixTooSmall);
        }

        let network = u32::from(prefix.network());
        let host_bits = 32 - u32::from(prefix.length());
        let size = 1_u64 << host_bits;
        let last = u64::from(network) + size - 1;
        let last_u32 = u32::try_from(last).expect("IPv4 prefix cannot exceed address space");
        let broadcast = Ipv4Addr::from(last_u32);

        if !is_rfc1918(prefix.network()) || !is_rfc1918(broadcast) {
            return Err(Ipv4PoolError::NotPrivateAddressSpace);
        }
        if existing_routes
            .iter()
            .any(|route| route.length() > 1 && prefix.overlaps(*route))
        {
            return Err(Ipv4PoolError::OverlapsExistingRoute);
        }

        let first_host = u64::from(network) + 1;
        let last_host = last - 1;

        Ok(Self {
            prefix,
            first_host,
            last_host,
            next_candidate: first_host,
            leases_by_device: HashMap::new(),
            devices_by_address: HashMap::new(),
            reserved: HashSet::new(),
        })
    }

    #[must_use]
    pub const fn prefix(&self) -> Ipv4Prefix {
        self.prefix
    }

    /// Reserves a usable address, for example for a virtual gateway.
    pub fn reserve(&mut self, address: Ipv4Addr) -> Result<(), Ipv4PoolError> {
        self.validate_assignable(address)?;
        if self.devices_by_address.contains_key(&address) {
            return Err(Ipv4PoolError::AddressAlreadyLeased);
        }
        if !self.reserved.insert(address) {
            return Err(Ipv4PoolError::AddressAlreadyReserved);
        }
        Ok(())
    }

    /// Returns the existing lease or allocates the lowest available address
    /// from the current deterministic scan position.
    pub fn allocate(&mut self, device: DeviceId) -> Result<Ipv4Addr, Ipv4PoolError> {
        if let Some(address) = self.leases_by_device.get(&device) {
            return Ok(*address);
        }

        let capacity = self.last_host - self.first_host + 1;
        if (self.leases_by_device.len() + self.reserved.len()) as u64 >= capacity {
            return Err(Ipv4PoolError::PoolExhausted);
        }
        let mut candidate = self.next_candidate;

        for _ in 0..capacity {
            let address = Ipv4Addr::from(
                u32::try_from(candidate).expect("candidate is within IPv4 address space"),
            );

            if !self.reserved.contains(&address) && !self.devices_by_address.contains_key(&address)
            {
                self.leases_by_device.insert(device, address);
                self.devices_by_address.insert(address, device);
                self.next_candidate = if candidate == self.last_host {
                    self.first_host
                } else {
                    candidate + 1
                };
                return Ok(address);
            }

            candidate = if candidate == self.last_host {
                self.first_host
            } else {
                candidate + 1
            };
        }

        Err(Ipv4PoolError::PoolExhausted)
    }

    /// Releases a device's lease and returns the address that became free.
    pub fn release(&mut self, device: DeviceId) -> Result<Ipv4Addr, Ipv4PoolError> {
        let address = self
            .leases_by_device
            .remove(&device)
            .ok_or(Ipv4PoolError::DeviceNotLeased)?;
        self.devices_by_address.remove(&address);
        Ok(address)
    }

    #[must_use]
    pub fn address_of(&self, device: DeviceId) -> Option<Ipv4Addr> {
        self.leases_by_device.get(&device).copied()
    }

    #[must_use]
    pub fn device_at(&self, address: Ipv4Addr) -> Option<DeviceId> {
        self.devices_by_address.get(&address).copied()
    }

    #[must_use]
    pub fn lease_count(&self) -> usize {
        self.leases_by_device.len()
    }

    fn validate_assignable(&self, address: Ipv4Addr) -> Result<(), Ipv4PoolError> {
        if !self.prefix.contains(address) {
            return Err(Ipv4PoolError::AddressOutsidePool);
        }
        let value = u64::from(u32::from(address));
        if value < self.first_host || value > self.last_host {
            return Err(Ipv4PoolError::AddressNotAssignable);
        }
        Ok(())
    }
}

fn is_rfc1918(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    (value & 0xff00_0000) == 0x0a00_0000
        || (value & 0xfff0_0000) == 0xac10_0000
        || (value & 0xffff_0000) == 0xc0a8_0000
}

#[cfg(test)]
mod tests {
    use super::{Ipv4Pool, Ipv4PoolError};
    use crate::{DeviceId, Ipv4Prefix};
    use std::net::Ipv4Addr;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn device(value: u8) -> DeviceId {
        DeviceId::from_bytes([value; 16])
    }

    fn pool(a: u8, b: u8, c: u8, d: u8, length: u8) -> Ipv4Pool {
        Ipv4Pool::new(Ipv4Prefix::new(ip(a, b, c, d), length).unwrap()).unwrap()
    }

    #[test]
    fn allocates_unique_addresses_and_supports_reverse_lookup() {
        let mut pool = pool(10, 20, 30, 0, 29);
        let first = pool.allocate(device(1)).unwrap();
        let second = pool.allocate(device(2)).unwrap();

        assert_eq!(first, ip(10, 20, 30, 1));
        assert_eq!(second, ip(10, 20, 30, 2));
        assert_eq!(pool.address_of(device(1)), Some(first));
        assert_eq!(pool.device_at(second), Some(device(2)));
        assert_eq!(pool.lease_count(), 2);
    }

    #[test]
    fn allocating_same_device_is_idempotent() {
        let mut pool = pool(10, 0, 0, 0, 24);
        let first = pool.allocate(device(1)).unwrap();
        assert_eq!(pool.allocate(device(1)), Ok(first));
        assert_eq!(pool.lease_count(), 1);
    }

    #[test]
    fn reserves_gateway_and_skips_it_during_allocation() {
        let mut pool = pool(10, 0, 0, 0, 29);
        pool.reserve(ip(10, 0, 0, 1)).unwrap();
        assert_eq!(pool.allocate(device(1)), Ok(ip(10, 0, 0, 2)));
    }

    #[test]
    fn rejects_non_rfc1918_pools() {
        let prefix = Ipv4Prefix::new(ip(192, 0, 2, 0), 24).unwrap();
        assert_eq!(
            Ipv4Pool::new(prefix).err(),
            Some(Ipv4PoolError::NotPrivateAddressSpace)
        );
    }

    #[test]
    fn accepts_each_rfc1918_range() {
        assert!(Ipv4Pool::new(Ipv4Prefix::new(ip(10, 0, 0, 0), 8).unwrap()).is_ok());
        assert!(Ipv4Pool::new(Ipv4Prefix::new(ip(172, 16, 0, 0), 12).unwrap()).is_ok());
        assert!(Ipv4Pool::new(Ipv4Prefix::new(ip(192, 168, 0, 0), 16).unwrap()).is_ok());
    }

    #[test]
    fn rejects_prefixes_outside_supported_host_subnet_sizes() {
        for (address, length) in [
            (ip(10, 0, 0, 0), 7),
            (ip(10, 0, 0, 0), 31),
            (ip(10, 0, 0, 1), 32),
        ] {
            let prefix = Ipv4Prefix::new(address, length).unwrap();
            assert_eq!(
                Ipv4Pool::new(prefix).err(),
                Some(Ipv4PoolError::PrefixTooSmall)
            );
        }
    }

    #[test]
    fn rejects_prefix_that_crosses_rfc1918_boundary() {
        let prefix = Ipv4Prefix::new(ip(172, 0, 0, 0), 11).unwrap();
        assert_eq!(
            Ipv4Pool::new(prefix).err(),
            Some(Ipv4PoolError::NotPrivateAddressSpace)
        );
    }

    #[test]
    fn rejects_any_overlapping_non_default_route() {
        let pool_prefix = Ipv4Prefix::new(ip(10, 20, 0, 0), 16).unwrap();
        let more_specific = Ipv4Prefix::new(ip(10, 20, 4, 0), 24).unwrap();
        let equal = Ipv4Prefix::new(ip(10, 20, 0, 0), 16).unwrap();
        let broader = Ipv4Prefix::new(ip(10, 0, 0, 0), 8).unwrap();

        assert_eq!(
            Ipv4Pool::new_excluding_routes(pool_prefix, &[more_specific]).err(),
            Some(Ipv4PoolError::OverlapsExistingRoute)
        );
        assert_eq!(
            Ipv4Pool::new_excluding_routes(pool_prefix, &[equal]).err(),
            Some(Ipv4PoolError::OverlapsExistingRoute)
        );
        assert_eq!(
            Ipv4Pool::new_excluding_routes(pool_prefix, &[broader]).err(),
            Some(Ipv4PoolError::OverlapsExistingRoute)
        );
    }

    #[test]
    fn accepts_pool_when_existing_routes_are_disjoint() {
        let pool_prefix = Ipv4Prefix::new(ip(10, 20, 0, 0), 16).unwrap();
        let disjoint = Ipv4Prefix::new(ip(10, 21, 0, 0), 16).unwrap();
        assert!(Ipv4Pool::new_excluding_routes(pool_prefix, &[disjoint]).is_ok());
    }

    #[test]
    fn default_and_split_default_routes_do_not_conflict_with_overlay_pool() {
        let pool_prefix = Ipv4Prefix::new(ip(10, 20, 0, 0), 16).unwrap();
        let default_route = Ipv4Prefix::new(ip(0, 0, 0, 0), 0).unwrap();
        let lower_half = Ipv4Prefix::new(ip(0, 0, 0, 0), 1).unwrap();
        let upper_half = Ipv4Prefix::new(ip(128, 0, 0, 0), 1).unwrap();
        assert!(Ipv4Pool::new_excluding_routes(pool_prefix, &[default_route]).is_ok());
        assert!(Ipv4Pool::new_excluding_routes(pool_prefix, &[lower_half, upper_half]).is_ok());
    }

    #[test]
    fn rejects_network_broadcast_and_outside_reservations() {
        let mut pool = pool(10, 0, 0, 0, 30);
        assert_eq!(
            pool.reserve(ip(10, 0, 0, 0)),
            Err(Ipv4PoolError::AddressNotAssignable)
        );
        assert_eq!(
            pool.reserve(ip(10, 0, 0, 3)),
            Err(Ipv4PoolError::AddressNotAssignable)
        );
        assert_eq!(
            pool.reserve(ip(10, 0, 1, 1)),
            Err(Ipv4PoolError::AddressOutsidePool)
        );
    }

    #[test]
    fn rejects_duplicate_reservations_and_leased_addresses() {
        let mut pool = pool(10, 0, 0, 0, 29);
        pool.reserve(ip(10, 0, 0, 1)).unwrap();
        assert_eq!(
            pool.reserve(ip(10, 0, 0, 1)),
            Err(Ipv4PoolError::AddressAlreadyReserved)
        );
        let leased = pool.allocate(device(1)).unwrap();
        assert_eq!(
            pool.reserve(leased),
            Err(Ipv4PoolError::AddressAlreadyLeased)
        );
    }

    #[test]
    fn reports_pool_exhaustion_without_duplicate_leases() {
        let mut pool = pool(10, 0, 0, 0, 30);
        assert_eq!(pool.allocate(device(1)), Ok(ip(10, 0, 0, 1)));
        assert_eq!(pool.allocate(device(2)), Ok(ip(10, 0, 0, 2)));
        assert_eq!(pool.allocate(device(3)), Err(Ipv4PoolError::PoolExhausted));
        assert_eq!(pool.lease_count(), 2);
    }

    #[test]
    fn released_address_can_be_reallocated_after_scan_wraps() {
        let mut pool = pool(10, 0, 0, 0, 30);
        let first = pool.allocate(device(1)).unwrap();
        let second = pool.allocate(device(2)).unwrap();
        pool.release(device(1)).unwrap();
        assert_eq!(pool.allocate(device(3)), Ok(first));
        assert_ne!(pool.address_of(device(3)), Some(second));
    }

    #[test]
    fn release_updates_both_lookup_directions() {
        let mut pool = pool(10, 0, 0, 0, 29);
        let address = pool.allocate(device(1)).unwrap();
        assert_eq!(pool.release(device(1)), Ok(address));
        assert_eq!(pool.address_of(device(1)), None);
        assert_eq!(pool.device_at(address), None);
        assert_eq!(pool.release(device(1)), Err(Ipv4PoolError::DeviceNotLeased));
    }

    #[test]
    fn allocator_wraps_and_skips_reserved_addresses() {
        let mut pool = pool(10, 0, 0, 0, 30);
        pool.reserve(ip(10, 0, 0, 1)).unwrap();
        assert_eq!(pool.allocate(device(1)), Ok(ip(10, 0, 0, 2)));
        pool.release(device(1)).unwrap();
        assert_eq!(pool.allocate(device(2)), Ok(ip(10, 0, 0, 2)));
    }
}
