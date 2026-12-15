//! Bounded, versioned peer descriptor exchange for manual LocalNet pairing.
//!
//! This format carries public peer metadata only. It is not a signature,
//! authentication proof, authorization decision, or encrypted tunnel.

use core::fmt;
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::{DeviceId, Ipv4Pool, Ipv4Prefix, NetworkId};

const MAGIC: [u8; 4] = *b"LNPB";
const SHARE_CODE_PREFIX: &str = "localnet-pair-v1:";
const HEADER_SIZE: usize = 82;
const CANDIDATE_SIZE: usize = 7;
const INVITATION_MAGIC: [u8; 4] = *b"LNPI";
const INVITATION_SHARE_CODE_PREFIX: &str = "localnet-invite-v2:";
const INVITATION_HEADER_SIZE: usize = 103;
pub const PAIRING_BUNDLE_VERSION: u8 = 1;
pub const PAIRING_INVITATION_VERSION: u8 = 2;
pub const MAX_PAIRING_CANDIDATES: usize = 8;
pub const MAX_PAIRING_BUNDLE_SIZE: usize = HEADER_SIZE + CANDIDATE_SIZE * MAX_PAIRING_CANDIDATES;
pub const MAX_PAIRING_INVITATION_SIZE: usize =
    INVITATION_HEADER_SIZE + CANDIDATE_SIZE * MAX_PAIRING_CANDIDATES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PairingCandidateKind {
    Host = 0,
    ServerReflexive = 1,
    PeerReflexive = 2,
}

impl TryFrom<u8> for PairingCandidateKind {
    type Error = PairingError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Host),
            1 => Ok(Self::ServerReflexive),
            2 => Ok(Self::PeerReflexive),
            _ => Err(PairingError::InvalidCandidateKind(value)),
        }
    }
}

/// A candidate endpoint that may be tested during later NAT traversal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairingCandidate {
    kind: PairingCandidateKind,
    endpoint: SocketAddrV4,
}

impl PairingCandidate {
    pub fn new(kind: PairingCandidateKind, endpoint: SocketAddrV4) -> Result<Self, PairingError> {
        validate_candidate(endpoint)?;
        Ok(Self { kind, endpoint })
    }

    #[must_use]
    pub const fn kind(self) -> PairingCandidateKind {
        self.kind
    }

    #[must_use]
    pub const fn endpoint(self) -> SocketAddrV4 {
        self.endpoint
    }
}

/// Public metadata used to introduce one device to another out of band.
///
/// The bundle intentionally contains no private key or bearer secret. Its
/// contents remain untrusted until a future authenticated handshake and
/// explicit owner approval bind the advertised identity to a real peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingBundle {
    network_id: NetworkId,
    device_id: DeviceId,
    tunnel_public_key: [u8; 32],
    overlay_ip: Ipv4Addr,
    expires_at_unix_secs: u64,
    candidates: Vec<PairingCandidate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingError {
    TooShort,
    TooLarge,
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidLength,
    InvalidIdentity,
    InvalidPublicKey,
    InvalidOverlayAddress,
    InvalidOverlayPrefix,
    InvalidInvitationId,
    TooManyCandidates,
    InvalidCandidateKind(u8),
    InvalidCandidateAddress,
    InvalidCandidatePort,
    DuplicateCandidate,
    Expired,
    ExpiryTooFar,
    InvalidShareCodePrefix,
    InvalidShareCodeEncoding,
}

impl fmt::Display for PairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("pairing bundle is shorter than its header"),
            Self::TooLarge => f.write_str("pairing bundle exceeds the maximum encoded size"),
            Self::InvalidMagic => f.write_str("pairing bundle magic is invalid"),
            Self::UnsupportedVersion(version) => {
                write!(f, "pairing bundle version {version} is not supported")
            }
            Self::InvalidLength => {
                f.write_str("pairing bundle length does not match its candidate count")
            }
            Self::InvalidIdentity => {
                f.write_str("pairing bundle contains an empty device or network ID")
            }
            Self::InvalidPublicKey => f.write_str("pairing bundle contains an empty public key"),
            Self::InvalidOverlayAddress => {
                f.write_str("overlay address must be an RFC 1918 unicast IPv4 address")
            }
            Self::InvalidOverlayPrefix => {
                f.write_str("overlay prefix must be a canonical assignable RFC 1918 subnet")
            }
            Self::InvalidInvitationId => {
                f.write_str("pairing invitation ID must be a nonzero 128-bit value")
            }
            Self::TooManyCandidates => write!(
                f,
                "pairing bundle exceeds {MAX_PAIRING_CANDIDATES} candidates"
            ),
            Self::InvalidCandidateKind(kind) => write!(f, "candidate kind {kind} is not supported"),
            Self::InvalidCandidateAddress => {
                f.write_str("candidate address is not a usable unicast IPv4 address")
            }
            Self::InvalidCandidatePort => f.write_str("candidate UDP port must not be zero"),
            Self::DuplicateCandidate => {
                f.write_str("pairing bundle contains a duplicate candidate")
            }
            Self::Expired => f.write_str("pairing bundle has expired"),
            Self::ExpiryTooFar => {
                f.write_str("pairing bundle expiry exceeds the permitted lifetime")
            }
            Self::InvalidShareCodePrefix => f.write_str("pairing share code has an invalid prefix"),
            Self::InvalidShareCodeEncoding => {
                f.write_str("pairing share code is not valid bounded hexadecimal")
            }
        }
    }
}

impl std::error::Error for PairingError {}

impl PairingBundle {
    pub fn new(
        network_id: NetworkId,
        device_id: DeviceId,
        tunnel_public_key: [u8; 32],
        overlay_ip: Ipv4Addr,
        expires_at_unix_secs: u64,
        candidates: Vec<PairingCandidate>,
    ) -> Result<Self, PairingError> {
        let bundle = Self {
            network_id,
            device_id,
            tunnel_public_key,
            overlay_ip,
            expires_at_unix_secs,
            candidates,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    #[must_use]
    pub const fn network_id(&self) -> NetworkId {
        self.network_id
    }

    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn tunnel_public_key(&self) -> &[u8; 32] {
        &self.tunnel_public_key
    }

    /// 128-bit human-checkable fingerprint of the public tunnel key.
    /// This is a comparison aid, not a signature or authentication proof.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.tunnel_public_key);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut fingerprint = String::with_capacity(32);
        for byte in &digest[..16] {
            fingerprint.push(char::from(HEX[usize::from(byte >> 4)]));
            fingerprint.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        fingerprint
    }

    #[must_use]
    pub const fn overlay_ip(&self) -> Ipv4Addr {
        self.overlay_ip
    }

    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    #[must_use]
    pub fn candidates(&self) -> &[PairingCandidate] {
        &self.candidates
    }

    /// Check time bounds at the point where an invitation is accepted.
    /// `max_lifetime_secs` is supplied by policy rather than encoded by peer.
    pub fn validate_time(
        &self,
        now_unix_secs: u64,
        max_lifetime_secs: u64,
    ) -> Result<(), PairingError> {
        if self.expires_at_unix_secs <= now_unix_secs {
            return Err(PairingError::Expired);
        }
        if self.expires_at_unix_secs - now_unix_secs > max_lifetime_secs {
            return Err(PairingError::ExpiryTooFar);
        }
        Ok(())
    }

    /// Encode a canonical, bounded binary bundle. No secret material is added.
    pub fn encode(&self) -> Result<Vec<u8>, PairingError> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(HEADER_SIZE + self.candidates.len() * CANDIDATE_SIZE);
        bytes.extend_from_slice(&MAGIC);
        bytes.push(PAIRING_BUNDLE_VERSION);
        bytes.extend_from_slice(self.network_id.as_bytes());
        bytes.extend_from_slice(self.device_id.as_bytes());
        bytes.extend_from_slice(&self.tunnel_public_key);
        bytes.extend_from_slice(&self.overlay_ip.octets());
        bytes.extend_from_slice(&self.expires_at_unix_secs.to_be_bytes());
        bytes.push(self.candidates.len() as u8);
        for candidate in &self.candidates {
            bytes.push(candidate.kind as u8);
            bytes.extend_from_slice(&candidate.endpoint.ip().octets());
            bytes.extend_from_slice(&candidate.endpoint.port().to_be_bytes());
        }
        Ok(bytes)
    }

    /// Return a copy/paste and QR-friendly representation of this bundle.
    /// The payload is lowercase hexadecimal with a versioned textual prefix.
    pub fn to_share_code(&self) -> Result<String, PairingError> {
        let bytes = self.encode()?;
        let mut output = String::with_capacity(SHARE_CODE_PREFIX.len() + bytes.len() * 2);
        output.push_str(SHARE_CODE_PREFIX);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in bytes {
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(output)
    }

    /// Parse the bounded text form used for manual copy/paste or QR transfer.
    pub fn from_share_code(value: &str) -> Result<Self, PairingError> {
        let Some(hex) = value.strip_prefix(SHARE_CODE_PREFIX) else {
            return Err(PairingError::InvalidShareCodePrefix);
        };
        if hex.len() % 2 != 0
            || hex.len() < HEADER_SIZE * 2
            || hex.len() > MAX_PAIRING_BUNDLE_SIZE * 2
        {
            return Err(PairingError::InvalidShareCodeEncoding);
        }
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        let (hex_pairs, _) = hex.as_bytes().as_chunks::<2>();
        for pair in hex_pairs {
            let high = decode_hex_digit(pair[0]).ok_or(PairingError::InvalidShareCodeEncoding)?;
            let low = decode_hex_digit(pair[1]).ok_or(PairingError::InvalidShareCodeEncoding)?;
            bytes.push((high << 4) | low);
        }
        Self::decode(&bytes)
    }

    /// Decode with strict size, version, length and address validation.
    pub fn decode(bytes: &[u8]) -> Result<Self, PairingError> {
        if bytes.len() < HEADER_SIZE {
            return Err(PairingError::TooShort);
        }
        if bytes.len() > MAX_PAIRING_BUNDLE_SIZE {
            return Err(PairingError::TooLarge);
        }
        if bytes[..4] != MAGIC {
            return Err(PairingError::InvalidMagic);
        }
        if bytes[4] != PAIRING_BUNDLE_VERSION {
            return Err(PairingError::UnsupportedVersion(bytes[4]));
        }
        let candidate_count = usize::from(bytes[81]);
        if candidate_count > MAX_PAIRING_CANDIDATES {
            return Err(PairingError::TooManyCandidates);
        }
        let expected_len = HEADER_SIZE + candidate_count * CANDIDATE_SIZE;
        if bytes.len() != expected_len {
            return Err(PairingError::InvalidLength);
        }

        let network_id = NetworkId::from_bytes(bytes[5..21].try_into().expect("fixed slice"));
        let device_id = DeviceId::from_bytes(bytes[21..37].try_into().expect("fixed slice"));
        let tunnel_public_key = bytes[37..69].try_into().expect("fixed slice");
        let overlay_ip = Ipv4Addr::new(bytes[69], bytes[70], bytes[71], bytes[72]);
        let expires_at_unix_secs =
            u64::from_be_bytes(bytes[73..81].try_into().expect("fixed slice"));
        let mut candidates = Vec::with_capacity(candidate_count);
        let (encoded_candidates, _) = bytes[HEADER_SIZE..].as_chunks::<CANDIDATE_SIZE>();
        for encoded in encoded_candidates {
            let kind = PairingCandidateKind::try_from(encoded[0])?;
            let ip = Ipv4Addr::new(encoded[1], encoded[2], encoded[3], encoded[4]);
            let port = u16::from_be_bytes([encoded[5], encoded[6]]);
            candidates.push(PairingCandidate::new(kind, SocketAddrV4::new(ip, port))?);
        }

        Self::new(
            network_id,
            device_id,
            tunnel_public_key,
            overlay_ip,
            expires_at_unix_secs,
            candidates,
        )
    }

    fn validate(&self) -> Result<(), PairingError> {
        if self.network_id.as_bytes().iter().all(|byte| *byte == 0)
            || self.device_id.as_bytes().iter().all(|byte| *byte == 0)
        {
            return Err(PairingError::InvalidIdentity);
        }
        if self.tunnel_public_key.iter().all(|byte| *byte == 0) {
            return Err(PairingError::InvalidPublicKey);
        }
        if !self.overlay_ip.is_private() {
            return Err(PairingError::InvalidOverlayAddress);
        }
        if self.candidates.len() > MAX_PAIRING_CANDIDATES {
            return Err(PairingError::TooManyCandidates);
        }
        for (index, candidate) in self.candidates.iter().enumerate() {
            validate_candidate(candidate.endpoint)?;
            if self.candidates[..index]
                .iter()
                .any(|existing| existing.endpoint == candidate.endpoint)
            {
                return Err(PairingError::DuplicateCandidate);
            }
        }
        Ok(())
    }
}

/// Version-2 invitation metadata. The random invitation ID is a one-time
/// replay key, not a secret or an authentication credential. Importers must
/// persist consumed IDs, require owner approval of the public-key fingerprint,
/// and wait for an authenticated WireGuard handshake before enrolling a peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingInvitation {
    bundle: PairingBundle,
    overlay_prefix: Ipv4Prefix,
    invitation_id: [u8; 16],
}

impl PairingInvitation {
    pub fn new(
        bundle: PairingBundle,
        overlay_prefix: Ipv4Prefix,
        invitation_id: [u8; 16],
    ) -> Result<Self, PairingError> {
        let invitation = Self {
            bundle,
            overlay_prefix,
            invitation_id,
        };
        invitation.validate()?;
        Ok(invitation)
    }

    #[must_use]
    pub const fn bundle(&self) -> &PairingBundle {
        &self.bundle
    }

    #[must_use]
    pub const fn overlay_prefix(&self) -> Ipv4Prefix {
        self.overlay_prefix
    }

    #[must_use]
    pub const fn invitation_id(&self) -> &[u8; 16] {
        &self.invitation_id
    }

    pub fn validate_time(
        &self,
        now_unix_secs: u64,
        max_lifetime_secs: u64,
    ) -> Result<(), PairingError> {
        self.bundle.validate_time(now_unix_secs, max_lifetime_secs)
    }

    /// Encode the v2 invitation. The format is public metadata and is not
    /// signed; the random ID is used by the receiver for replay detection.
    pub fn encode(&self) -> Result<Vec<u8>, PairingError> {
        self.validate()?;
        let bundle = self.bundle.encode()?;
        let mut bytes = Vec::with_capacity(
            INVITATION_HEADER_SIZE + self.bundle.candidates.len() * CANDIDATE_SIZE,
        );
        bytes.extend_from_slice(&INVITATION_MAGIC);
        bytes.push(PAIRING_INVITATION_VERSION);
        bytes.extend_from_slice(&bundle[5..69]);
        bytes.extend_from_slice(&self.overlay_prefix.network().octets());
        bytes.push(self.overlay_prefix.length());
        bytes.extend_from_slice(&bundle[69..81]);
        bytes.extend_from_slice(&self.invitation_id);
        bytes.extend_from_slice(&bundle[81..]);
        Ok(bytes)
    }

    pub fn to_share_code(&self) -> Result<String, PairingError> {
        let bytes = self.encode()?;
        let mut output =
            String::with_capacity(INVITATION_SHARE_CODE_PREFIX.len() + bytes.len() * 2);
        output.push_str(INVITATION_SHARE_CODE_PREFIX);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in bytes {
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(output)
    }

    pub fn from_share_code(value: &str) -> Result<Self, PairingError> {
        let Some(hex) = value.strip_prefix(INVITATION_SHARE_CODE_PREFIX) else {
            return Err(PairingError::InvalidShareCodePrefix);
        };
        if hex.len() % 2 != 0
            || hex.len() < INVITATION_HEADER_SIZE * 2
            || hex.len() > MAX_PAIRING_INVITATION_SIZE * 2
        {
            return Err(PairingError::InvalidShareCodeEncoding);
        }
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        let (hex_pairs, _) = hex.as_bytes().as_chunks::<2>();
        for pair in hex_pairs {
            let high = decode_hex_digit(pair[0]).ok_or(PairingError::InvalidShareCodeEncoding)?;
            let low = decode_hex_digit(pair[1]).ok_or(PairingError::InvalidShareCodeEncoding)?;
            bytes.push((high << 4) | low);
        }
        Self::decode(&bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PairingError> {
        if bytes.len() < INVITATION_HEADER_SIZE {
            return Err(PairingError::TooShort);
        }
        if bytes.len() > MAX_PAIRING_INVITATION_SIZE {
            return Err(PairingError::TooLarge);
        }
        if bytes[..4] != INVITATION_MAGIC {
            return Err(PairingError::InvalidMagic);
        }
        if bytes[4] != PAIRING_INVITATION_VERSION {
            return Err(PairingError::UnsupportedVersion(bytes[4]));
        }
        let candidate_count = usize::from(bytes[102]);
        if candidate_count > MAX_PAIRING_CANDIDATES {
            return Err(PairingError::TooManyCandidates);
        }
        let expected_len = INVITATION_HEADER_SIZE + candidate_count * CANDIDATE_SIZE;
        if bytes.len() != expected_len {
            return Err(PairingError::InvalidLength);
        }

        let mut bundle_bytes = Vec::with_capacity(HEADER_SIZE + candidate_count * CANDIDATE_SIZE);
        bundle_bytes.extend_from_slice(&MAGIC);
        bundle_bytes.push(PAIRING_BUNDLE_VERSION);
        bundle_bytes.extend_from_slice(&bytes[5..69]);
        bundle_bytes.extend_from_slice(&bytes[74..86]);
        bundle_bytes.push(bytes[102]);
        bundle_bytes.extend_from_slice(&bytes[103..]);
        let bundle = PairingBundle::decode(&bundle_bytes)?;

        let prefix_network = Ipv4Addr::new(bytes[69], bytes[70], bytes[71], bytes[72]);
        let overlay_prefix = Ipv4Prefix::new(prefix_network, bytes[73])
            .map_err(|_| PairingError::InvalidOverlayPrefix)?;
        let invitation_id = bytes[86..102].try_into().expect("fixed slice");
        Self::new(bundle, overlay_prefix, invitation_id)
    }

    fn validate(&self) -> Result<(), PairingError> {
        self.bundle.validate()?;
        if self.invitation_id.iter().all(|byte| *byte == 0) {
            return Err(PairingError::InvalidInvitationId);
        }
        let mut pool =
            Ipv4Pool::new(self.overlay_prefix).map_err(|_| PairingError::InvalidOverlayPrefix)?;
        pool.reserve(self.bundle.overlay_ip())
            .map_err(|_| PairingError::InvalidOverlayAddress)?;
        Ok(())
    }
}

fn decode_hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn validate_candidate(endpoint: SocketAddrV4) -> Result<(), PairingError> {
    let ip = endpoint.ip();
    let octets = ip.octets();
    if endpoint.port() == 0 {
        return Err(PairingError::InvalidCandidatePort);
    }
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_link_local()
        || ip.is_broadcast()
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 192 && octets[1] == 0 && (octets[2] == 0 || octets[2] == 2))
        || (octets[0] == 192 && octets[1] == 31 && octets[2] == 196)
        || (octets[0] == 192 && octets[1] == 52 && octets[2] == 193)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 192 && octets[1] == 175 && octets[2] == 48)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    {
        return Err(PairingError::InvalidCandidateAddress);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        PairingBundle, PairingCandidate, PairingCandidateKind as Kind, PairingError,
        PairingInvitation, INVITATION_SHARE_CODE_PREFIX, MAX_PAIRING_BUNDLE_SIZE,
        MAX_PAIRING_CANDIDATES, MAX_PAIRING_INVITATION_SIZE,
    };
    use crate::{DeviceId, Ipv4Prefix, NetworkId};
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn candidate(kind: Kind, ip: [u8; 4], port: u16) -> PairingCandidate {
        PairingCandidate::new(kind, SocketAddrV4::new(Ipv4Addr::from(ip), port)).unwrap()
    }

    fn bundle() -> PairingBundle {
        PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            2_000_000_000,
            vec![
                candidate(Kind::Host, [192, 168, 10, 25], 51_820),
                candidate(Kind::ServerReflexive, [8, 8, 8, 8], 3_478),
            ],
        )
        .unwrap()
    }

    fn invitation() -> PairingInvitation {
        PairingInvitation::new(
            bundle(),
            Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24).unwrap(),
            [9; 16],
        )
        .unwrap()
    }

    #[test]
    fn public_key_fingerprint_matches_the_go_identity_contract() {
        assert_eq!(bundle().fingerprint(), "648aa5c579fb30f38af744d97d6ec840");
    }

    #[test]
    fn pairing_bundle_round_trips_canonically() {
        let original = bundle();
        let encoded = original.encode().unwrap();
        let decoded = PairingBundle::decode(&encoded).unwrap();
        assert_eq!(decoded, original);
        assert_eq!(decoded.encode().unwrap(), encoded);
    }

    #[test]
    fn zero_candidate_encoding_matches_version_one_golden_fixture() {
        let value = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            0x0102_0304_0506_0708,
            Vec::new(),
        )
        .unwrap();
        let mut expected = b"LNPB\x01".to_vec();
        expected.extend_from_slice(&[1; 16]);
        expected.extend_from_slice(&[2; 16]);
        expected.extend_from_slice(&[3; 32]);
        expected.extend_from_slice(&[10, 203, 0, 2]);
        expected.extend_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
        expected.push(0);
        assert_eq!(value.encode().unwrap(), expected);
    }

    #[test]
    fn share_code_round_trips_for_copy_or_qr_transport() {
        let original = bundle();
        let share_code = original.to_share_code().unwrap();
        assert!(share_code.starts_with("localnet-pair-v1:"));
        assert_eq!(
            PairingBundle::from_share_code(&share_code).unwrap(),
            original
        );
    }

    #[test]
    fn rejects_invalid_share_code_prefix_and_hex() {
        assert_eq!(
            PairingBundle::from_share_code("other:abcd"),
            Err(PairingError::InvalidShareCodePrefix)
        );
        assert_eq!(
            PairingBundle::from_share_code("localnet-pair-v1:0"),
            Err(PairingError::InvalidShareCodeEncoding)
        );
        let mut invalid = bundle().to_share_code().unwrap();
        invalid.replace_range(invalid.len() - 1.., "z");
        assert_eq!(
            PairingBundle::from_share_code(&invalid),
            Err(PairingError::InvalidShareCodeEncoding)
        );
    }

    #[test]
    fn encoded_bundle_is_bounded() {
        let encoded = bundle().encode().unwrap();
        assert!(encoded.len() <= MAX_PAIRING_BUNDLE_SIZE);
        assert_eq!(MAX_PAIRING_BUNDLE_SIZE, 138);
    }

    #[test]
    fn maximum_candidate_bundle_fits_share_code_limit() {
        let candidates = (0..MAX_PAIRING_CANDIDATES)
            .map(|index| {
                candidate(
                    Kind::Host,
                    [192, 168, 1, (20 + index) as u8],
                    45_000 + index as u16,
                )
            })
            .collect();
        let value = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            2_000_000_000,
            candidates,
        )
        .unwrap();
        assert_eq!(value.encode().unwrap().len(), MAX_PAIRING_BUNDLE_SIZE);
        assert_eq!(value.to_share_code().unwrap().len(), 293);
    }

    #[test]
    fn peer_reflexive_candidate_kind_round_trips() {
        let peer_reflexive = PairingCandidate::new(
            Kind::PeerReflexive,
            SocketAddrV4::new(Ipv4Addr::new(100, 64, 10, 2), 51_820),
        )
        .unwrap();
        let value = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            2_000_000_000,
            vec![peer_reflexive],
        )
        .unwrap();
        let decoded = PairingBundle::decode(&value.encode().unwrap()).unwrap();
        assert_eq!(decoded.candidates(), &[peer_reflexive]);
    }

    #[test]
    fn rejects_truncated_and_trailing_data() {
        let encoded = bundle().encode().unwrap();
        assert_eq!(
            PairingBundle::decode(&encoded[..81]),
            Err(PairingError::TooShort)
        );
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            PairingBundle::decode(&trailing),
            Err(PairingError::InvalidLength)
        );
    }

    #[test]
    fn rejects_bad_magic_and_unknown_version() {
        let mut encoded = bundle().encode().unwrap();
        encoded[0] = b'X';
        assert_eq!(
            PairingBundle::decode(&encoded),
            Err(PairingError::InvalidMagic)
        );
        let mut encoded = bundle().encode().unwrap();
        encoded[4] = 99;
        assert_eq!(
            PairingBundle::decode(&encoded),
            Err(PairingError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn rejects_candidate_count_over_limit_before_allocation() {
        let mut encoded = bundle().encode().unwrap();
        encoded[81] = (MAX_PAIRING_CANDIDATES + 1) as u8;
        assert_eq!(
            PairingBundle::decode(&encoded),
            Err(PairingError::TooManyCandidates)
        );
    }

    #[test]
    fn rejects_non_private_overlay_addresses() {
        let result = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(8, 8, 8, 8),
            2_000_000_000,
            Vec::new(),
        );
        assert_eq!(result, Err(PairingError::InvalidOverlayAddress));
    }

    #[test]
    fn rejects_zero_port_and_unusable_candidate_addresses() {
        assert_eq!(
            PairingCandidate::new(Kind::Host, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234)),
            Err(PairingError::InvalidCandidateAddress)
        );
        assert_eq!(
            PairingCandidate::new(
                Kind::Host,
                SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 2), 0)
            ),
            Err(PairingError::InvalidCandidatePort)
        );
    }

    #[test]
    fn rejects_special_use_ipv4_but_keeps_carrier_nat_candidates() {
        for address in [
            [0, 1, 2, 3],
            [192, 0, 0, 1],
            [192, 0, 2, 1],
            [192, 31, 196, 1],
            [192, 52, 193, 1],
            [192, 88, 99, 1],
            [192, 175, 48, 1],
            [198, 18, 0, 1],
            [198, 51, 100, 1],
            [203, 0, 113, 1],
            [240, 0, 0, 1],
        ] {
            assert_eq!(
                PairingCandidate::new(
                    Kind::ServerReflexive,
                    SocketAddrV4::new(address.into(), 3478)
                ),
                Err(PairingError::InvalidCandidateAddress)
            );
        }
        for address in [[100, 64, 0, 1], [100, 127, 255, 254], [8, 8, 8, 8]] {
            assert!(PairingCandidate::new(
                Kind::ServerReflexive,
                SocketAddrV4::new(address.into(), 3478)
            )
            .is_ok());
        }
    }

    #[test]
    fn rejects_duplicate_candidates() {
        let duplicate = candidate(Kind::Host, [192, 168, 1, 20], 45_000);
        let result = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            2_000_000_000,
            vec![duplicate, duplicate],
        );
        assert_eq!(result, Err(PairingError::DuplicateCandidate));

        let same_endpoint_different_kind = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            2_000_000_000,
            vec![
                duplicate,
                candidate(Kind::ServerReflexive, [192, 168, 1, 20], 45_000),
            ],
        );
        assert_eq!(
            same_endpoint_different_kind,
            Err(PairingError::DuplicateCandidate)
        );
    }

    #[test]
    fn validates_invitation_expiry_at_acceptance_time() {
        let invitation = bundle();
        assert_eq!(
            invitation.validate_time(2_000_000_000, 900),
            Err(PairingError::Expired)
        );
        assert_eq!(
            invitation.validate_time(1_999_999_000, 900),
            Err(PairingError::ExpiryTooFar)
        );
        assert_eq!(invitation.validate_time(1_999_999_500, 900), Ok(()));
    }

    #[test]
    fn rejects_zero_ids_and_zero_public_key() {
        assert_eq!(
            PairingBundle::new(
                NetworkId::from_bytes([0; 16]),
                DeviceId::from_bytes([2; 16]),
                [3; 32],
                Ipv4Addr::new(10, 203, 0, 2),
                2_000_000_000,
                Vec::new(),
            ),
            Err(PairingError::InvalidIdentity)
        );
        assert_eq!(
            PairingBundle::new(
                NetworkId::from_bytes([1; 16]),
                DeviceId::from_bytes([2; 16]),
                [0; 32],
                Ipv4Addr::new(10, 203, 0, 2),
                2_000_000_000,
                Vec::new(),
            ),
            Err(PairingError::InvalidPublicKey)
        );
    }

    #[test]
    fn v2_invitation_round_trips_prefix_nonce_and_bundle() {
        let original = invitation();
        let encoded = original.encode().unwrap();
        assert_eq!(&encoded[..5], b"LNPI\x02");
        assert_eq!(&encoded[69..74], &[10, 203, 0, 0, 24]);
        assert_eq!(&encoded[86..102], &[9; 16]);
        let decoded = PairingInvitation::decode(&encoded).unwrap();
        assert_eq!(decoded, original);
        assert_eq!(decoded.encode().unwrap(), encoded);
    }

    #[test]
    fn v2_invitation_matches_shared_go_golden_fixture() {
        let bundle = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            0x0102_0304_0506_0708,
            vec![
                candidate(Kind::Host, [192, 168, 10, 25], 51_820),
                candidate(Kind::ServerReflexive, [8, 8, 8, 8], 3_478),
            ],
        )
        .unwrap();
        let invitation = PairingInvitation::new(
            bundle,
            Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24).unwrap(),
            [9; 16],
        )
        .unwrap();
        let expected = include_str!("../../../protocol/pairing-invitation-v2.golden.hex").trim();
        let encoded = invitation.encode().unwrap();
        let decoded = PairingInvitation::decode(&encoded).unwrap();
        assert_eq!(decoded, invitation);
        assert_eq!(
            decoded.bundle().candidates(),
            &[
                candidate(Kind::Host, [192, 168, 10, 25], 51_820),
                candidate(Kind::ServerReflexive, [8, 8, 8, 8], 3_478),
            ]
        );
        assert_eq!(decoded.encode().unwrap(), encoded);
        let actual = invitation
            .to_share_code()
            .unwrap()
            .strip_prefix(INVITATION_SHARE_CODE_PREFIX)
            .unwrap()
            .to_owned();
        assert_eq!(actual, expected);
    }

    #[test]
    fn v2_invitation_share_code_round_trips_for_manual_exchange() {
        let original = invitation();
        let code = original.to_share_code().unwrap();
        assert!(code.starts_with("localnet-invite-v2:"));
        assert_eq!(PairingInvitation::from_share_code(&code).unwrap(), original);
    }

    #[test]
    fn v2_invitation_rejects_zero_nonce_and_invalid_overlay_prefix() {
        assert_eq!(
            PairingInvitation::new(
                bundle(),
                Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24).unwrap(),
                [0; 16],
            ),
            Err(PairingError::InvalidInvitationId)
        );
        assert_eq!(
            PairingInvitation::new(
                bundle(),
                Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 31).unwrap(),
                [9; 16],
            ),
            Err(PairingError::InvalidOverlayPrefix)
        );
        assert_eq!(
            PairingInvitation::new(
                bundle(),
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap(),
                [9; 16],
            ),
            Err(PairingError::InvalidOverlayPrefix)
        );
    }

    #[test]
    fn v2_invitation_rejects_overlay_ip_outside_prefix_and_reserved_addresses() {
        let outside = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 204, 0, 2),
            2_000_000_000,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            PairingInvitation::new(
                outside,
                Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24).unwrap(),
                [9; 16],
            ),
            Err(PairingError::InvalidOverlayAddress)
        );

        let network_address = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 0),
            2_000_000_000,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            PairingInvitation::new(
                network_address,
                Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24).unwrap(),
                [9; 16],
            ),
            Err(PairingError::InvalidOverlayAddress)
        );
    }

    #[test]
    fn v2_invitation_decode_rejects_tampered_nonce_and_prefix() {
        let encoded = invitation().encode().unwrap();
        let mut zero_nonce = encoded.clone();
        zero_nonce[86..102].fill(0);
        assert_eq!(
            PairingInvitation::decode(&zero_nonce),
            Err(PairingError::InvalidInvitationId)
        );

        let mut invalid_prefix = encoded;
        invalid_prefix[73] = 31;
        assert_eq!(
            PairingInvitation::decode(&invalid_prefix),
            Err(PairingError::InvalidOverlayPrefix)
        );
    }

    #[test]
    fn v2_invitation_encoded_size_is_bounded() {
        let candidates = (0..MAX_PAIRING_CANDIDATES)
            .map(|index| {
                candidate(
                    Kind::Host,
                    [192, 168, 1, (20 + index) as u8],
                    45_000 + index as u16,
                )
            })
            .collect();
        let full_bundle = PairingBundle::new(
            NetworkId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            2_000_000_000,
            candidates,
        )
        .unwrap();
        let value = PairingInvitation::new(
            full_bundle,
            Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24).unwrap(),
            [9; 16],
        )
        .unwrap();
        assert_eq!(value.encode().unwrap().len(), MAX_PAIRING_INVITATION_SIZE);
        assert_eq!(MAX_PAIRING_INVITATION_SIZE, 159);
        assert_eq!(value.to_share_code().unwrap().len(), 19 + 159 * 2);
    }
}
