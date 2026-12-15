//! Authorization state for enrolling a manually introduced peer.
//!
//! This module does not implement a handshake or cryptography. The caller may
//! report `authenticated_handshake` only after the reviewed WireGuard engine
//! reports an authenticated handshake for the exact expected public key.
//! Routes and peer traffic must remain disabled until `Enrolled`.

use std::net::Ipv4Addr;

use crate::{
    DeviceId, Ipv4Pool, Ipv4PoolError, Ipv4Prefix, NetworkId, PairingError, PairingInvitation,
};

/// Maximum default lifetime for a manually exchanged pairing descriptor.
pub const DEFAULT_PAIRING_LIFETIME_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentState {
    AwaitingApproval,
    Approved,
    HandshakeAuthenticated,
    Enrolled,
    Rejected,
    Revoked,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentError {
    Pairing(PairingError),
    NetworkMismatch,
    OverlayPrefixMismatch,
    InvitationReplay,
    SelfPeer,
    OverlayAddressCollision,
    OverlayAddressOutsidePool,
    OverlayAddressNotAssignable,
    InvalidOverlayPool(Ipv4PoolError),
    FingerprintMismatch,
    PublicKeyMismatch,
    InvalidTransition(EnrollmentState),
}

impl core::fmt::Display for EnrollmentError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pairing(error) => write!(formatter, "invalid peer descriptor: {error}"),
            Self::NetworkMismatch => {
                formatter.write_str("peer belongs to a different overlay network")
            }
            Self::OverlayPrefixMismatch => {
                formatter.write_str("peer invitation uses a different overlay prefix")
            }
            Self::InvitationReplay => {
                formatter.write_str("this one-time pairing invitation has already been consumed")
            }
            Self::SelfPeer => formatter.write_str("a device cannot enroll itself as a peer"),
            Self::OverlayAddressCollision => {
                formatter.write_str("local and remote overlay IPv4 addresses must differ")
            }
            Self::OverlayAddressOutsidePool => {
                formatter.write_str("peer overlay IPv4 address is outside the network prefix")
            }
            Self::OverlayAddressNotAssignable => {
                formatter.write_str("local or peer overlay IPv4 address is reserved by the subnet")
            }
            Self::InvalidOverlayPool(error) => write!(formatter, "invalid overlay pool: {error}"),
            Self::FingerprintMismatch => {
                formatter.write_str("the confirmed peer fingerprint does not match the descriptor")
            }
            Self::PublicKeyMismatch => formatter
                .write_str("the authenticated WireGuard key does not match the approved peer"),
            Self::InvalidTransition(state) => {
                write!(
                    formatter,
                    "enrollment transition is invalid from state {state:?}"
                )
            }
        }
    }
}

impl std::error::Error for EnrollmentError {}

impl From<PairingError> for EnrollmentError {
    fn from(error: PairingError) -> Self {
        Self::Pairing(error)
    }
}

/// Local network and route-table context used to validate an imported peer.
#[derive(Clone, Copy, Debug)]
pub struct EnrollmentContext<'a> {
    pub local_network_id: NetworkId,
    pub local_device_id: DeviceId,
    pub local_overlay_ip: Ipv4Addr,
    pub local_overlay_prefix: Ipv4Prefix,
    pub existing_routes: &'a [Ipv4Prefix],
    pub consumed_invitation_ids: &'a [[u8; 16]],
    pub now_unix_secs: u64,
    pub max_lifetime_secs: u64,
}

/// A peer descriptor held pending explicit fingerprint confirmation and an
/// authenticated WireGuard handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerEnrollment {
    local_device_id: DeviceId,
    local_overlay_ip: Ipv4Addr,
    local_overlay_prefix: Ipv4Prefix,
    peer: PairingInvitation,
    state: EnrollmentState,
}

impl PeerEnrollment {
    pub fn new(
        context: EnrollmentContext<'_>,
        peer: PairingInvitation,
    ) -> Result<Self, EnrollmentError> {
        peer.validate_time(context.now_unix_secs, context.max_lifetime_secs)?;
        if peer.bundle().network_id() != context.local_network_id {
            return Err(EnrollmentError::NetworkMismatch);
        }
        if peer.overlay_prefix() != context.local_overlay_prefix {
            return Err(EnrollmentError::OverlayPrefixMismatch);
        }
        if context
            .consumed_invitation_ids
            .iter()
            .any(|used| used == peer.invitation_id())
        {
            return Err(EnrollmentError::InvitationReplay);
        }
        if peer.bundle().device_id() == context.local_device_id {
            return Err(EnrollmentError::SelfPeer);
        }
        if !context
            .local_overlay_prefix
            .contains(context.local_overlay_ip)
            || !context
                .local_overlay_prefix
                .contains(peer.bundle().overlay_ip())
        {
            return Err(EnrollmentError::OverlayAddressOutsidePool);
        }
        let mut pool =
            Ipv4Pool::new_excluding_routes(context.local_overlay_prefix, context.existing_routes)
                .map_err(EnrollmentError::InvalidOverlayPool)?;
        pool.reserve(context.local_overlay_ip)
            .map_err(|_| EnrollmentError::OverlayAddressNotAssignable)?;
        if peer.bundle().overlay_ip() == context.local_overlay_ip {
            return Err(EnrollmentError::OverlayAddressCollision);
        }
        pool.reserve(peer.bundle().overlay_ip())
            .map_err(|error| match error {
                Ipv4PoolError::AddressAlreadyReserved | Ipv4PoolError::AddressAlreadyLeased => {
                    EnrollmentError::OverlayAddressCollision
                }
                Ipv4PoolError::AddressOutsidePool => EnrollmentError::OverlayAddressOutsidePool,
                Ipv4PoolError::AddressNotAssignable => EnrollmentError::OverlayAddressNotAssignable,
                other => EnrollmentError::InvalidOverlayPool(other),
            })?;
        Ok(Self {
            local_device_id: context.local_device_id,
            local_overlay_ip: context.local_overlay_ip,
            local_overlay_prefix: context.local_overlay_prefix,
            peer,
            state: EnrollmentState::AwaitingApproval,
        })
    }

    #[must_use]
    pub const fn state(&self) -> EnrollmentState {
        self.state
    }

    #[must_use]
    pub const fn peer_device_id(&self) -> DeviceId {
        self.peer.bundle().device_id()
    }

    #[must_use]
    pub const fn peer_overlay_ip(&self) -> Ipv4Addr {
        self.peer.bundle().overlay_ip()
    }

    #[must_use]
    pub const fn peer_public_key(&self) -> &[u8; 32] {
        self.peer.bundle().tunnel_public_key()
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.peer.bundle().fingerprint()
    }

    #[must_use]
    pub const fn peer(&self) -> &PairingInvitation {
        &self.peer
    }

    /// Approve only the exact fingerprint shown by the application.
    pub fn approve(
        &mut self,
        confirmed_fingerprint: &str,
        now_unix_secs: u64,
    ) -> Result<(), EnrollmentError> {
        if self.state != EnrollmentState::AwaitingApproval {
            return Err(EnrollmentError::InvalidTransition(self.state));
        }
        self.ensure_not_expired(now_unix_secs)?;
        if confirmed_fingerprint != self.peer.bundle().fingerprint() {
            return Err(EnrollmentError::FingerprintMismatch);
        }
        self.state = EnrollmentState::Approved;
        Ok(())
    }

    /// Reject a pending peer before it is enrolled.
    pub fn reject(&mut self) -> Result<(), EnrollmentError> {
        if matches!(
            self.state,
            EnrollmentState::Enrolled
                | EnrollmentState::Rejected
                | EnrollmentState::Revoked
                | EnrollmentState::Expired
        ) {
            return Err(EnrollmentError::InvalidTransition(self.state));
        }
        self.state = EnrollmentState::Rejected;
        Ok(())
    }

    /// Revoke an approved, handshake-authenticated, or enrolled peer.
    /// Revocation is terminal and must be paired with removal from the live
    /// WireGuard device before any further overlay traffic is authorized.
    pub fn revoke(&mut self) -> Result<(), EnrollmentError> {
        if matches!(
            self.state,
            EnrollmentState::AwaitingApproval
                | EnrollmentState::Approved
                | EnrollmentState::HandshakeAuthenticated
                | EnrollmentState::Enrolled
        ) {
            self.state = EnrollmentState::Revoked;
            return Ok(());
        }
        Err(EnrollmentError::InvalidTransition(self.state))
    }

    /// Record a successful WireGuard handshake for the exact approved key.
    /// This must never be called merely because a UDP candidate responded.
    pub fn authenticated_handshake(
        &mut self,
        remote_public_key: &[u8; 32],
        now_unix_secs: u64,
    ) -> Result<(), EnrollmentError> {
        if self.state != EnrollmentState::Approved {
            return Err(EnrollmentError::InvalidTransition(self.state));
        }
        self.ensure_not_expired(now_unix_secs)?;
        if remote_public_key != self.peer.bundle().tunnel_public_key() {
            return Err(EnrollmentError::PublicKeyMismatch);
        }
        self.state = EnrollmentState::HandshakeAuthenticated;
        Ok(())
    }

    /// Mark the peer eligible for overlay routing after the authenticated
    /// handshake has been observed and the owner has approved its fingerprint.
    pub fn mark_enrolled(&mut self, now_unix_secs: u64) -> Result<(), EnrollmentError> {
        if self.state != EnrollmentState::HandshakeAuthenticated {
            return Err(EnrollmentError::InvalidTransition(self.state));
        }
        self.ensure_not_expired(now_unix_secs)?;
        self.state = EnrollmentState::Enrolled;
        Ok(())
    }

    fn ensure_not_expired(&mut self, now_unix_secs: u64) -> Result<(), EnrollmentError> {
        if now_unix_secs >= self.peer.bundle().expires_at_unix_secs() {
            self.state = EnrollmentState::Expired;
            return Err(EnrollmentError::InvalidTransition(EnrollmentState::Expired));
        }
        Ok(())
    }

    /// Expire any not-yet-enrolled peer when its descriptor lifetime ends.
    pub fn expire(&mut self, now_unix_secs: u64) -> bool {
        if now_unix_secs >= self.peer.bundle().expires_at_unix_secs()
            && !matches!(
                self.state,
                EnrollmentState::Enrolled
                    | EnrollmentState::Rejected
                    | EnrollmentState::Revoked
                    | EnrollmentState::Expired
            )
        {
            self.state = EnrollmentState::Expired;
            return true;
        }
        false
    }

    #[must_use]
    pub const fn local_device_id(&self) -> DeviceId {
        self.local_device_id
    }

    #[must_use]
    pub const fn local_overlay_ip(&self) -> Ipv4Addr {
        self.local_overlay_ip
    }

    #[must_use]
    pub const fn local_overlay_prefix(&self) -> Ipv4Prefix {
        self.local_overlay_prefix
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{
        EnrollmentContext, EnrollmentError, EnrollmentState, PeerEnrollment,
        DEFAULT_PAIRING_LIFETIME_SECS,
    };
    use crate::{DeviceId, Ipv4PoolError, Ipv4Prefix, NetworkId, PairingBundle, PairingInvitation};

    const NOW: u64 = 1_800_000_000;
    const NETWORK: NetworkId = NetworkId::from_bytes([1; 16]);
    const LOCAL_DEVICE: DeviceId = DeviceId::from_bytes([2; 16]);
    const PEER_DEVICE: DeviceId = DeviceId::from_bytes([3; 16]);
    const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
    const PEER_KEY: [u8; 32] = [4; 32];

    fn prefix() -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(10, 77, 0, 0), 24).unwrap()
    }

    fn context(existing_routes: &[Ipv4Prefix]) -> EnrollmentContext<'_> {
        EnrollmentContext {
            local_network_id: NETWORK,
            local_device_id: LOCAL_DEVICE,
            local_overlay_ip: LOCAL_IP,
            local_overlay_prefix: prefix(),
            existing_routes,
            consumed_invitation_ids: &[],
            now_unix_secs: NOW,
            max_lifetime_secs: DEFAULT_PAIRING_LIFETIME_SECS,
        }
    }

    fn invitation(
        network: NetworkId,
        device: DeviceId,
        overlay_ip: Ipv4Addr,
        expires_at: u64,
    ) -> Result<PairingInvitation, crate::PairingError> {
        let bundle = PairingBundle::new(
            network,
            device,
            PEER_KEY,
            overlay_ip,
            expires_at,
            Vec::new(),
        )
        .unwrap();
        PairingInvitation::new(bundle, prefix(), [9; 16])
    }

    fn bundle(
        network: NetworkId,
        device: DeviceId,
        overlay_ip: Ipv4Addr,
        expires_at: u64,
    ) -> PairingInvitation {
        invitation(network, device, overlay_ip, expires_at).unwrap()
    }

    fn pending() -> PeerEnrollment {
        PeerEnrollment::new(
            context(&[]),
            bundle(NETWORK, PEER_DEVICE, PEER_IP, NOW + 600),
        )
        .unwrap()
    }

    #[test]
    fn requires_matching_network_unique_device_and_overlay_address() {
        assert_eq!(
            PeerEnrollment::new(
                EnrollmentContext {
                    local_network_id: NetworkId::from_bytes([9; 16]),
                    ..context(&[])
                },
                bundle(NETWORK, PEER_DEVICE, PEER_IP, NOW + 600),
            ),
            Err(EnrollmentError::NetworkMismatch)
        );
        assert_eq!(
            PeerEnrollment::new(
                context(&[]),
                bundle(NETWORK, LOCAL_DEVICE, PEER_IP, NOW + 600),
            ),
            Err(EnrollmentError::SelfPeer)
        );
        assert_eq!(
            PeerEnrollment::new(
                context(&[]),
                bundle(NETWORK, PEER_DEVICE, LOCAL_IP, NOW + 600),
            ),
            Err(EnrollmentError::OverlayAddressCollision)
        );
    }

    #[test]
    fn peer_overlay_address_must_be_assignable_inside_the_network_prefix() {
        assert_eq!(
            invitation(NETWORK, PEER_DEVICE, Ipv4Addr::new(10, 77, 1, 2), NOW + 600,),
            Err(crate::PairingError::InvalidOverlayAddress)
        );
        assert_eq!(
            invitation(NETWORK, PEER_DEVICE, Ipv4Addr::new(10, 77, 0, 0), NOW + 600,),
            Err(crate::PairingError::InvalidOverlayAddress)
        );
        assert_eq!(
            invitation(
                NETWORK,
                PEER_DEVICE,
                Ipv4Addr::new(10, 77, 0, 255),
                NOW + 600,
            ),
            Err(crate::PairingError::InvalidOverlayAddress)
        );
    }

    #[test]
    fn requires_matching_overlay_prefix_and_rejects_replayed_invitation_ids() {
        let other_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 78, 0, 0), 24).unwrap();
        let other_bundle = PairingBundle::new(
            NETWORK,
            PEER_DEVICE,
            PEER_KEY,
            Ipv4Addr::new(10, 78, 0, 2),
            NOW + 600,
            Vec::new(),
        )
        .unwrap();
        let other_invitation = PairingInvitation::new(other_bundle, other_prefix, [8; 16]).unwrap();
        assert_eq!(
            PeerEnrollment::new(context(&[]), other_invitation),
            Err(EnrollmentError::OverlayPrefixMismatch)
        );

        let replayed_id = [9; 16];
        let consumed = [replayed_id];
        let replay_context = EnrollmentContext {
            consumed_invitation_ids: &consumed,
            ..context(&[])
        };
        assert_eq!(
            PeerEnrollment::new(
                replay_context,
                bundle(NETWORK, PEER_DEVICE, PEER_IP, NOW + 600),
            ),
            Err(EnrollmentError::InvitationReplay)
        );
    }

    #[test]
    fn route_snapshot_rejects_more_specific_routes_but_allows_default_route() {
        let more_specific = Ipv4Prefix::new(Ipv4Addr::new(10, 77, 0, 128), 25).unwrap();
        assert_eq!(
            PeerEnrollment::new(
                context(&[more_specific]),
                bundle(NETWORK, PEER_DEVICE, PEER_IP, NOW + 600),
            ),
            Err(EnrollmentError::InvalidOverlayPool(
                Ipv4PoolError::OverlapsExistingRoute
            ))
        );

        let default_route = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap();
        assert!(PeerEnrollment::new(
            context(&[default_route]),
            bundle(NETWORK, PEER_DEVICE, PEER_IP, NOW + 600),
        )
        .is_ok());
    }

    #[test]
    fn rejects_expired_and_overlong_descriptors() {
        assert_eq!(
            PeerEnrollment::new(context(&[]), bundle(NETWORK, PEER_DEVICE, PEER_IP, NOW),),
            Err(EnrollmentError::Pairing(crate::PairingError::Expired))
        );
        assert_eq!(
            PeerEnrollment::new(
                context(&[]),
                bundle(
                    NETWORK,
                    PEER_DEVICE,
                    PEER_IP,
                    NOW + DEFAULT_PAIRING_LIFETIME_SECS + 1
                ),
            ),
            Err(EnrollmentError::Pairing(crate::PairingError::ExpiryTooFar))
        );
    }

    #[test]
    fn approval_requires_the_exact_public_key_fingerprint() {
        let mut enrollment = pending();
        let expected = enrollment.fingerprint();
        assert_eq!(expected.len(), 32);
        assert_eq!(enrollment.state(), EnrollmentState::AwaitingApproval);
        assert_eq!(
            enrollment.approve("0000000000000000", NOW),
            Err(EnrollmentError::FingerprintMismatch)
        );
        assert_eq!(enrollment.state(), EnrollmentState::AwaitingApproval);
        enrollment.approve(&expected, NOW).unwrap();
        assert_eq!(enrollment.state(), EnrollmentState::Approved);
    }

    #[test]
    fn authenticated_handshake_must_match_approved_key_before_enrollment() {
        let mut enrollment = pending();
        assert_eq!(
            enrollment.authenticated_handshake(&PEER_KEY, NOW),
            Err(EnrollmentError::InvalidTransition(
                EnrollmentState::AwaitingApproval
            ))
        );
        let fingerprint = enrollment.fingerprint();
        enrollment.approve(&fingerprint, NOW).unwrap();
        assert_eq!(
            enrollment.authenticated_handshake(&[5; 32], NOW),
            Err(EnrollmentError::PublicKeyMismatch)
        );
        assert_eq!(enrollment.state(), EnrollmentState::Approved);
        enrollment.authenticated_handshake(&PEER_KEY, NOW).unwrap();
        assert_eq!(enrollment.state(), EnrollmentState::HandshakeAuthenticated);
        enrollment.mark_enrolled(NOW).unwrap();
        assert_eq!(enrollment.state(), EnrollmentState::Enrolled);
    }

    #[test]
    fn expiry_and_rejection_are_terminal_before_enrollment() {
        let mut expired = pending();
        assert!(expired.expire(NOW + 600));
        assert_eq!(expired.state(), EnrollmentState::Expired);
        let expired_fingerprint = expired.fingerprint();
        assert_eq!(
            expired.approve(&expired_fingerprint, NOW + 600),
            Err(EnrollmentError::InvalidTransition(EnrollmentState::Expired))
        );

        let mut rejected = pending();
        rejected.reject().unwrap();
        assert_eq!(rejected.state(), EnrollmentState::Rejected);
        let rejected_fingerprint = rejected.fingerprint();
        assert_eq!(
            rejected.approve(&rejected_fingerprint, NOW),
            Err(EnrollmentError::InvalidTransition(
                EnrollmentState::Rejected
            ))
        );
    }

    #[test]
    fn enrolled_peer_can_be_revoked_and_revocation_is_terminal() {
        let mut enrollment = pending();
        let fingerprint = enrollment.fingerprint();
        enrollment.approve(&fingerprint, NOW).unwrap();
        enrollment.authenticated_handshake(&PEER_KEY, NOW).unwrap();
        enrollment.mark_enrolled(NOW).unwrap();
        enrollment.revoke().unwrap();
        assert_eq!(enrollment.state(), EnrollmentState::Revoked);
        assert_eq!(
            enrollment.revoke(),
            Err(EnrollmentError::InvalidTransition(EnrollmentState::Revoked))
        );
        assert!(!enrollment.expire(NOW + 1_000));
    }

    #[test]
    fn expiry_is_checked_again_at_approval_and_handshake_time() {
        let mut approval = pending();
        let fingerprint = approval.fingerprint();
        assert_eq!(
            approval.approve(&fingerprint, NOW + 600),
            Err(EnrollmentError::InvalidTransition(EnrollmentState::Expired))
        );
        assert_eq!(approval.state(), EnrollmentState::Expired);

        let mut handshake = pending();
        let fingerprint = handshake.fingerprint();
        handshake.approve(&fingerprint, NOW).unwrap();
        assert_eq!(
            handshake.authenticated_handshake(&PEER_KEY, NOW + 600),
            Err(EnrollmentError::InvalidTransition(EnrollmentState::Expired))
        );
        assert_eq!(handshake.state(), EnrollmentState::Expired);
    }
}
