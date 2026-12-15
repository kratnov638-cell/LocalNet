use core::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};

use crate::{Ipv4Pool, Ipv4Prefix, PairingCandidate, PairingCandidateKind, PairingInvitation};

pub const CONTROL_PROTOCOL_VERSION: u16 = 1;
pub const MAX_CONTROL_MESSAGE_SIZE: usize = 64 * 1024;
pub const MAX_CONTROL_FRAME_SIZE: usize = MAX_CONTROL_MESSAGE_SIZE + 4;
const MAX_ERROR_MESSAGE_LENGTH: usize = 512;
const MAX_PEERS_IN_RESPONSE: usize = 256;
const MAX_DIAGNOSTIC_ADAPTERS: usize = 64;
const MAX_DIAGNOSTIC_ROUTES: usize = 256;
const MAX_DIAGNOSTIC_ADDRESSES: usize = 8;
const MAX_DEVICE_ID_LENGTH: usize = 32;
const MAX_PUBLIC_KEY_LENGTH: usize = 64;
const FINGERPRINT_LENGTH: usize = 32;
const MAX_OVERLAY_ADDRESS_LENGTH: usize = 18;
const MAX_OVERLAY_PREFIX_LENGTH: usize = 18;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub version: u16,
    pub request_id: u64,
    pub command: ControlCommand,
}

impl ControlRequest {
    #[must_use]
    pub const fn new(request_id: u64, command: ControlCommand) -> Self {
        Self {
            version: CONTROL_PROTOCOL_VERSION,
            request_id,
            command,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlCommand {
    GetStatus,
    GetIdentity,
    GetNetwork,
    CreateNetwork,
    #[serde(rename = "create_qr_enrollment_offer")]
    CreateQREnrollmentOffer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stun_server: Option<String>,
    },
    JoinNetwork {
        share_code: String,
    },
    ListPeers,
    CreateInvitation {
        lifetime_seconds: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stun_server: Option<String>,
    },
    ImportPairingInvitation {
        share_code: String,
    },
    ApprovePeer {
        device_id: String,
        fingerprint: String,
    },
    RejectPeer {
        device_id: String,
    },
    ConnectPeer {
        device_id: String,
    },
    DisconnectPeer {
        device_id: String,
    },
    StartTunnel,
    StopTunnel,
    GetNetworkDiagnostics,
}

impl ControlCommand {
    fn validate(&self) -> Result<(), ControlCodecError> {
        match self {
            Self::GetStatus
            | Self::GetIdentity
            | Self::GetNetwork
            | Self::CreateNetwork
            | Self::ListPeers
            | Self::StartTunnel
            | Self::StopTunnel => Ok(()),
            Self::GetNetworkDiagnostics => Ok(()),
            Self::JoinNetwork { share_code } => PairingInvitation::from_share_code(share_code)
                .map(|_| ())
                .map_err(|_| ControlCodecError::InvalidField),
            Self::CreateInvitation {
                lifetime_seconds, ..
            } if !(30..=900).contains(lifetime_seconds) => Err(ControlCodecError::InvalidField),
            Self::CreateInvitation { stun_server, .. }
            | Self::CreateQREnrollmentOffer { stun_server } => {
                if let Some(server) = stun_server {
                    let endpoint = server
                        .parse::<SocketAddrV4>()
                        .map_err(|_| ControlCodecError::InvalidField)?;
                    PairingCandidate::new(PairingCandidateKind::ServerReflexive, endpoint)
                        .map_err(|_| ControlCodecError::InvalidField)?;
                }
                Ok(())
            }
            Self::ImportPairingInvitation { share_code } => {
                PairingInvitation::from_share_code(share_code)
                    .map(|_| ())
                    .map_err(|_| ControlCodecError::InvalidField)
            }
            Self::ApprovePeer {
                device_id,
                fingerprint,
            } => {
                validate_hex(device_id, MAX_DEVICE_ID_LENGTH)?;
                validate_fingerprint(fingerprint)
            }
            Self::RejectPeer { device_id }
            | Self::ConnectPeer { device_id }
            | Self::DisconnectPeer { device_id } => validate_hex(device_id, MAX_DEVICE_ID_LENGTH),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Starting,
    Ready,
    Stopping,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterState {
    NotCreated,
    Down,
    Up,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerSummaryState {
    PendingApproval,
    Offline,
    Discovering,
    Connecting,
    Connected,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStatus {
    pub state: ServiceState,
    pub adapter: AdapterState,
    pub connected_peers: u16,
    pub pending_approvals: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSummary {
    pub device_id: String,
    pub fingerprint: String,
    pub overlay_ipv4: String,
    pub state: PeerSummaryState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterDiagnostic {
    pub index: u32,
    pub luid: String,
    pub name: String,
    pub description: String,
    #[serde(rename = "type")]
    pub interface_type: String,
    pub oper_status: String,
    pub mtu: u32,
    pub ipv4_addresses: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDiagnostic {
    pub prefix: String,
    pub interface_index: u32,
    pub interface_luid: String,
    pub next_hop: String,
    pub metric: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlData {
    Status {
        status: ServiceStatus,
    },
    Identity {
        device_id: String,
        public_key: String,
        fingerprint: String,
        overlay_ipv4: Option<String>,
    },
    Network {
        network_id: String,
        overlay_prefix: String,
        local_overlay_ipv4: String,
    },
    Peers {
        peers: Vec<PeerSummary>,
    },
    PairingInvitation {
        share_code: String,
        expires_at_unix: u64,
    },
    #[serde(rename = "qr_enrollment_offer")]
    QREnrollmentOffer {
        share_code: String,
        expires_at_unix: u64,
    },
    OperationAccepted {
        operation_id: u64,
    },
    NetworkDiagnostics {
        captured_at_unix: u64,
        adapters: Vec<AdapterDiagnostic>,
        routes: Vec<RouteDiagnostic>,
        recommended_overlay_prefix: Option<String>,
        current_overlay_prefix: Option<String>,
        current_overlay_conflicts: Option<bool>,
    },
}

impl ControlData {
    fn validate(&self) -> Result<(), ControlCodecError> {
        match self {
            Self::Status { .. } => Ok(()),
            Self::Identity {
                device_id,
                public_key,
                fingerprint,
                overlay_ipv4,
            } => {
                validate_hex(device_id, MAX_DEVICE_ID_LENGTH)?;
                validate_hex(public_key, MAX_PUBLIC_KEY_LENGTH)?;
                validate_identity_fingerprint(fingerprint)?;
                if let Some(address) = overlay_ipv4 {
                    validate_overlay_address(address)?;
                }
                Ok(())
            }
            Self::Network {
                network_id,
                overlay_prefix,
                local_overlay_ipv4,
            } => {
                validate_hex(network_id, MAX_DEVICE_ID_LENGTH)?;
                validate_network_prefix(overlay_prefix, local_overlay_ipv4)
            }
            Self::Peers { peers } => {
                if peers.len() > MAX_PEERS_IN_RESPONSE {
                    return Err(ControlCodecError::InvalidField);
                }
                for peer in peers {
                    validate_hex(&peer.device_id, MAX_DEVICE_ID_LENGTH)?;
                    validate_fingerprint(&peer.fingerprint)?;
                    validate_overlay_address(&peer.overlay_ipv4)?;
                }
                Ok(())
            }
            Self::PairingInvitation { share_code, .. } => {
                PairingInvitation::from_share_code(share_code)
                    .map(|_| ())
                    .map_err(|_| ControlCodecError::InvalidField)
            }
            Self::QREnrollmentOffer {
                share_code,
                expires_at_unix,
            } if share_code.starts_with("localnet-enroll-v1:")
                && share_code.len() <= 2048
                && *expires_at_unix != 0 =>
            {
                Ok(())
            }
            Self::QREnrollmentOffer { .. } => Err(ControlCodecError::InvalidField),
            Self::OperationAccepted { operation_id } if *operation_id != 0 => Ok(()),
            Self::OperationAccepted { .. } => Err(ControlCodecError::InvalidField),
            Self::NetworkDiagnostics {
                captured_at_unix,
                adapters,
                routes,
                recommended_overlay_prefix,
                current_overlay_prefix,
                current_overlay_conflicts,
            } => {
                if *captured_at_unix == 0
                    || adapters.len() > MAX_DIAGNOSTIC_ADAPTERS
                    || routes.len() > MAX_DIAGNOSTIC_ROUTES
                    || current_overlay_prefix.is_some() != current_overlay_conflicts.is_some()
                {
                    return Err(ControlCodecError::InvalidField);
                }
                for adapter in adapters {
                    if adapter.index == 0
                        || !validate_luid(&adapter.luid)
                        || adapter.name.is_empty()
                        || adapter.name.len() > 128
                        || adapter.description.len() > 128
                        || adapter.ipv4_addresses.len() > MAX_DIAGNOSTIC_ADDRESSES
                        || !valid_interface_type(&adapter.interface_type)
                        || !valid_interface_status(&adapter.oper_status)
                    {
                        return Err(ControlCodecError::InvalidField);
                    }
                    for address in &adapter.ipv4_addresses {
                        validate_ipv4_interface_address(address)?;
                    }
                }
                for route in routes {
                    validate_ipv4_prefix(&route.prefix)?;
                    if route.interface_index == 0
                        || !validate_luid(&route.interface_luid)
                        || !route.next_hop.parse::<std::net::Ipv4Addr>().is_ok()
                    {
                        return Err(ControlCodecError::InvalidField);
                    }
                }
                if let Some(prefix) = recommended_overlay_prefix {
                    let (address, prefix_len) = validate_ipv4_prefix(prefix)?;
                    if prefix_len != 24 || !address.is_private() {
                        return Err(ControlCodecError::InvalidField);
                    }
                }
                if let Some(prefix) = current_overlay_prefix {
                    let (address, prefix_len) = validate_ipv4_prefix(prefix)?;
                    if !(8..=30).contains(&prefix_len) || !address.is_private() {
                        return Err(ControlCodecError::InvalidField);
                    }
                }
                Ok(())
            }
        }
    }
}

fn validate_ipv4_prefix(value: &str) -> Result<(Ipv4Addr, u8), ControlCodecError> {
    if value.len() > 18 {
        return Err(ControlCodecError::InvalidField);
    }
    let (address, length) = value
        .split_once('/')
        .ok_or(ControlCodecError::InvalidField)?;
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    let length = length
        .parse::<u8>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    if length > 32 {
        return Err(ControlCodecError::InvalidField);
    }
    let mask = if length == 0 {
        0
    } else {
        u32::MAX << (32 - length)
    };
    if u32::from(address) & mask != u32::from(address) {
        return Err(ControlCodecError::InvalidField);
    }
    Ok((address, length))
}

fn validate_ipv4_interface_address(value: &str) -> Result<(), ControlCodecError> {
    if value.len() > 18 {
        return Err(ControlCodecError::InvalidField);
    }
    let (address, length) = value
        .split_once('/')
        .ok_or(ControlCodecError::InvalidField)?;
    address
        .parse::<Ipv4Addr>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    let prefix_len = length
        .parse::<u8>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    if prefix_len > 32 {
        return Err(ControlCodecError::InvalidField);
    }
    Ok(())
}

fn valid_interface_type(value: &str) -> bool {
    matches!(
        value,
        "ethernet" | "wifi" | "ppp" | "loopback" | "tunnel" | "other"
    )
}

fn valid_interface_status(value: &str) -> bool {
    matches!(
        value,
        "up" | "down" | "testing" | "unknown" | "dormant" | "not_present" | "lower_layer_down"
    )
}

fn validate_luid(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(is_lower_hex) && value.bytes().any(|byte| byte != b'0')
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    InvalidRequest,
    UnsupportedVersion,
    Unauthorized,
    NotReady,
    NotFound,
    Expired,
    Conflict,
    RecoveryRequired,
    NetworkUnreachable,
    Internal,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlResult {
    Ok {
        data: ControlData,
    },
    Error {
        code: ControlErrorCode,
        retryable: bool,
        message: String,
    },
}

impl ControlResult {
    fn validate(&self) -> Result<(), ControlCodecError> {
        match self {
            Self::Ok { data } => data.validate(),
            Self::Error { message, .. }
                if !message.is_empty()
                    && message.len() <= MAX_ERROR_MESSAGE_LENGTH
                    && !message.chars().any(char::is_control) =>
            {
                Ok(())
            }
            Self::Error { .. } => Err(ControlCodecError::InvalidField),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlResponse {
    pub version: u16,
    pub request_id: u64,
    pub result: ControlResult,
}

impl ControlResponse {
    #[must_use]
    pub const fn new(request_id: u64, result: ControlResult) -> Self {
        Self {
            version: CONTROL_PROTOCOL_VERSION,
            request_id,
            result,
        }
    }
}

#[derive(Debug)]
pub enum ControlCodecError {
    FrameTooShort,
    FrameTooLarge,
    InvalidLength,
    InvalidJson(serde_json::Error),
    UnsupportedVersion(u16),
    InvalidRequestId,
    InvalidField,
}

impl fmt::Display for ControlCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooShort => formatter.write_str("control frame is too short"),
            Self::FrameTooLarge => formatter.write_str("control frame exceeds the size limit"),
            Self::InvalidLength => formatter.write_str("control frame length is inconsistent"),
            Self::InvalidJson(_) => formatter.write_str("control frame contains invalid JSON"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported control protocol version {version}")
            }
            Self::InvalidRequestId => formatter.write_str("control request ID must be nonzero"),
            Self::InvalidField => formatter.write_str("control message contains an invalid field"),
        }
    }
}

impl std::error::Error for ControlCodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidJson(error) => Some(error),
            _ => None,
        }
    }
}

pub fn encode_control_request(request: &ControlRequest) -> Result<Vec<u8>, ControlCodecError> {
    validate_envelope(request.version, request.request_id)?;
    request.command.validate()?;
    encode_frame(request)
}

pub fn decode_control_request(frame: &[u8]) -> Result<ControlRequest, ControlCodecError> {
    let payload = decode_payload(frame)?;
    let value: serde_json::Value =
        serde_json::from_slice(payload).map_err(ControlCodecError::InvalidJson)?;
    validate_object_fields(&value, &["version", "request_id", "command"], &[])?;
    let command = value
        .get("command")
        .ok_or(ControlCodecError::InvalidField)?;
    let operation = command
        .get("op")
        .and_then(serde_json::Value::as_str)
        .ok_or(ControlCodecError::InvalidField)?;
    match operation {
        "get_status"
        | "get_identity"
        | "get_network"
        | "get_network_diagnostics"
        | "create_network"
        | "create_qr_enrollment_offer"
        | "list_peers"
        | "start_tunnel"
        | "stop_tunnel" => {
            validate_object_fields(command, &["op"], &[])?;
        }
        "join_network" => {
            validate_object_fields(command, &["op", "share_code"], &[])?;
        }
        "create_invitation" => {
            validate_object_fields(command, &["op", "lifetime_seconds"], &[])?;
        }
        "import_pairing_invitation" => {
            validate_object_fields(command, &["op", "share_code"], &[])?;
        }
        "approve_peer" => {
            validate_object_fields(command, &["op", "device_id", "fingerprint"], &[])?;
        }
        "reject_peer" | "connect_peer" | "disconnect_peer" => {
            validate_object_fields(command, &["op", "device_id"], &[])?;
        }
        _ => return Err(ControlCodecError::InvalidField),
    }
    let request: ControlRequest =
        serde_json::from_value(value).map_err(ControlCodecError::InvalidJson)?;
    validate_envelope(request.version, request.request_id)?;
    request.command.validate()?;
    Ok(request)
}

pub fn encode_control_response(response: &ControlResponse) -> Result<Vec<u8>, ControlCodecError> {
    validate_envelope(response.version, response.request_id)?;
    response.result.validate()?;
    encode_frame(response)
}

pub fn decode_control_response(frame: &[u8]) -> Result<ControlResponse, ControlCodecError> {
    let payload = decode_payload(frame)?;
    let value: serde_json::Value =
        serde_json::from_slice(payload).map_err(ControlCodecError::InvalidJson)?;
    validate_object_fields(&value, &["version", "request_id", "result"], &[])?;
    let result = value.get("result").ok_or(ControlCodecError::InvalidField)?;
    match result
        .get("status")
        .and_then(serde_json::Value::as_str)
        .ok_or(ControlCodecError::InvalidField)?
    {
        "ok" => {
            validate_object_fields(result, &["status", "data"], &[])?;
            let data = result.get("data").ok_or(ControlCodecError::InvalidField)?;
            match data
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .ok_or(ControlCodecError::InvalidField)?
            {
                "status" => {
                    validate_object_fields(data, &["kind", "status"], &[])?;
                    validate_object_fields(
                        data.get("status").ok_or(ControlCodecError::InvalidField)?,
                        &["state", "adapter", "connected_peers", "pending_approvals"],
                        &[],
                    )?;
                }
                "identity" => {
                    validate_object_fields(
                        data,
                        &["kind", "device_id", "public_key", "fingerprint"],
                        &["overlay_ipv4"],
                    )?;
                }
                "network" => {
                    validate_object_fields(
                        data,
                        &["kind", "network_id", "overlay_prefix", "local_overlay_ipv4"],
                        &[],
                    )?;
                }
                "peers" => {
                    validate_object_fields(data, &["kind", "peers"], &[])?;
                    let peers = data
                        .get("peers")
                        .and_then(serde_json::Value::as_array)
                        .ok_or(ControlCodecError::InvalidField)?;
                    if peers.len() > MAX_PEERS_IN_RESPONSE {
                        return Err(ControlCodecError::InvalidField);
                    }
                    for peer in peers {
                        validate_object_fields(
                            peer,
                            &["device_id", "fingerprint", "overlay_ipv4", "state"],
                            &[],
                        )?;
                    }
                }
                "pairing_invitation" => {
                    validate_object_fields(data, &["kind", "share_code", "expires_at_unix"], &[])?;
                }
                "qr_enrollment_offer" => {
                    validate_object_fields(data, &["kind", "share_code", "expires_at_unix"], &[])?;
                }
                "operation_accepted" => {
                    validate_object_fields(data, &["kind", "operation_id"], &[])?;
                }
                "network_diagnostics" => {
                    validate_object_fields(
                        data,
                        &["kind", "captured_at_unix", "adapters", "routes"],
                        &[
                            "recommended_overlay_prefix",
                            "current_overlay_prefix",
                            "current_overlay_conflicts",
                        ],
                    )?;
                }
                _ => return Err(ControlCodecError::InvalidField),
            }
        }
        "error" => {
            validate_object_fields(result, &["status", "code", "retryable", "message"], &[])?;
        }
        _ => return Err(ControlCodecError::InvalidField),
    }
    let response: ControlResponse =
        serde_json::from_value(value).map_err(ControlCodecError::InvalidJson)?;
    validate_envelope(response.version, response.request_id)?;
    response.result.validate()?;
    Ok(response)
}

fn validate_envelope(version: u16, request_id: u64) -> Result<(), ControlCodecError> {
    if version != CONTROL_PROTOCOL_VERSION {
        return Err(ControlCodecError::UnsupportedVersion(version));
    }
    if request_id == 0 {
        return Err(ControlCodecError::InvalidRequestId);
    }
    Ok(())
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ControlCodecError> {
    let payload = serde_json::to_vec(value).map_err(ControlCodecError::InvalidJson)?;
    if payload.len() > MAX_CONTROL_MESSAGE_SIZE {
        return Err(ControlCodecError::FrameTooLarge);
    }
    let payload_length =
        u32::try_from(payload.len()).map_err(|_| ControlCodecError::FrameTooLarge)?;
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.extend_from_slice(&payload_length.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn decode_payload(frame: &[u8]) -> Result<&[u8], ControlCodecError> {
    if frame.len() < 4 {
        return Err(ControlCodecError::FrameTooShort);
    }
    if frame.len() > MAX_CONTROL_FRAME_SIZE {
        return Err(ControlCodecError::FrameTooLarge);
    }
    let payload_length =
        u32::from_le_bytes(frame[..4].try_into().expect("four-byte header")) as usize;
    if payload_length > MAX_CONTROL_MESSAGE_SIZE {
        return Err(ControlCodecError::FrameTooLarge);
    }
    if payload_length == 0 || frame.len() != payload_length + 4 {
        return Err(ControlCodecError::InvalidLength);
    }
    Ok(&frame[4..])
}

fn validate_object_fields(
    value: &serde_json::Value,
    required: &[&str],
    optional: &[&str],
) -> Result<(), ControlCodecError> {
    let object = value.as_object().ok_or(ControlCodecError::InvalidField)?;
    if required.iter().any(|field| !object.contains_key(*field))
        || object
            .keys()
            .any(|field| !required.contains(&field.as_str()) && !optional.contains(&field.as_str()))
    {
        return Err(ControlCodecError::InvalidField);
    }
    Ok(())
}

fn validate_hex(value: &str, expected_length: usize) -> Result<(), ControlCodecError> {
    if value.len() != expected_length
        || !value.bytes().all(is_lower_hex)
        || value.bytes().all(|byte| byte == b'0')
    {
        return Err(ControlCodecError::InvalidField);
    }
    Ok(())
}

fn validate_fingerprint(value: &str) -> Result<(), ControlCodecError> {
    if value.len() != FINGERPRINT_LENGTH
        || !value.bytes().all(is_lower_hex)
        || value.bytes().all(|byte| byte == b'0')
    {
        return Err(ControlCodecError::InvalidField);
    }
    Ok(())
}

fn validate_identity_fingerprint(value: &str) -> Result<(), ControlCodecError> {
    if value.len() != FINGERPRINT_LENGTH
        || !value.bytes().all(is_lower_hex)
        || value.bytes().all(|byte| byte == b'0')
    {
        return Err(ControlCodecError::InvalidField);
    }
    Ok(())
}

const fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (byte >= b'a' && byte <= b'f')
}

fn validate_overlay_address(value: &str) -> Result<(), ControlCodecError> {
    if value.len() > MAX_OVERLAY_ADDRESS_LENGTH {
        return Err(ControlCodecError::InvalidField);
    }
    let address = value
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    if !address.is_private() || address.is_broadcast() || address.is_unspecified() {
        return Err(ControlCodecError::InvalidField);
    }
    Ok(())
}

fn validate_network_prefix(
    prefix_value: &str,
    local_overlay_ipv4: &str,
) -> Result<(), ControlCodecError> {
    if prefix_value.len() > MAX_OVERLAY_PREFIX_LENGTH {
        return Err(ControlCodecError::InvalidField);
    }
    let (network_value, length_value) = prefix_value
        .split_once('/')
        .ok_or(ControlCodecError::InvalidField)?;
    let network = network_value
        .parse::<Ipv4Addr>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    let length = length_value
        .parse::<u8>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    let prefix = Ipv4Prefix::new(network, length).map_err(|_| ControlCodecError::InvalidField)?;
    if prefix.network() != network {
        return Err(ControlCodecError::InvalidField);
    }
    let mut pool = Ipv4Pool::new(prefix).map_err(|_| ControlCodecError::InvalidField)?;
    let local_address = local_overlay_ipv4
        .parse::<Ipv4Addr>()
        .map_err(|_| ControlCodecError::InvalidField)?;
    pool.reserve(local_address)
        .map_err(|_| ControlCodecError::InvalidField)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        decode_control_request, decode_control_response, encode_control_request,
        encode_control_response, AdapterDiagnostic, AdapterState, ControlCodecError,
        ControlCommand, ControlData, ControlErrorCode, ControlRequest, ControlResponse,
        ControlResult, PeerSummary, PeerSummaryState, RouteDiagnostic, ServiceState, ServiceStatus,
        CONTROL_PROTOCOL_VERSION, MAX_CONTROL_FRAME_SIZE, MAX_CONTROL_MESSAGE_SIZE,
    };
    use crate::{
        Ipv4Prefix, PairingBundle, PairingCandidate, PairingCandidateKind, PairingInvitation,
    };
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn pairing_code() -> String {
        let bundle = PairingBundle::new(
            crate::NetworkId::from_bytes([1; 16]),
            crate::DeviceId::from_bytes([2; 16]),
            [3; 32],
            Ipv4Addr::new(10, 203, 0, 2),
            2_000_000_000,
            vec![PairingCandidate::new(
                PairingCandidateKind::Host,
                SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 45_000),
            )
            .unwrap()],
        )
        .unwrap();
        PairingInvitation::new(
            bundle,
            Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24).unwrap(),
            [9; 16],
        )
        .unwrap()
        .to_share_code()
        .unwrap()
    }

    #[test]
    fn request_frame_round_trips_with_versioned_length_prefix() {
        let request = ControlRequest::new(
            42,
            ControlCommand::ImportPairingInvitation {
                share_code: pairing_code(),
            },
        );
        let frame = encode_control_request(&request).unwrap();
        assert_eq!(
            u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize,
            frame.len() - 4
        );
        assert_eq!(decode_control_request(&frame).unwrap(), request);
    }

    #[test]
    fn request_encoding_matches_shared_go_interop_fixture() {
        let request = ControlRequest::new(7, ControlCommand::GetStatus);
        let frame = encode_control_request(&request).unwrap();
        let expected = include_str!("../../../protocol/control-v1-get-status.request.json").trim();
        assert_eq!(&frame[4..], expected.as_bytes());
        assert_eq!(decode_control_request(&frame).unwrap(), request);
    }

    #[test]
    fn identity_request_encoding_matches_shared_go_interop_fixture() {
        let request = ControlRequest::new(8, ControlCommand::GetIdentity);
        let frame = encode_control_request(&request).unwrap();
        let expected =
            include_str!("../../../protocol/control-v1-get-identity.request.json").trim();
        assert_eq!(&frame[4..], expected.as_bytes());
        assert_eq!(decode_control_request(&frame).unwrap(), request);
    }

    #[test]
    fn tunnel_lifecycle_commands_round_trip_without_peer_parameters() {
        for command in [
            ControlCommand::StartTunnel,
            ControlCommand::StopTunnel,
            ControlCommand::GetNetworkDiagnostics,
        ] {
            let request = ControlRequest::new(77, command);
            let frame = encode_control_request(&request).unwrap();
            assert_eq!(decode_control_request(&frame).unwrap(), request);
        }
    }

    #[test]
    fn network_diagnostics_response_round_trips_and_rejects_bad_route_prefixes() {
        let response = ControlResponse::new(
            78,
            ControlResult::Ok {
                data: ControlData::NetworkDiagnostics {
                    captured_at_unix: 1_800_000_000,
                    adapters: vec![AdapterDiagnostic {
                        index: 12,
                        luid: "000000000000000c".to_owned(),
                        name: "Ethernet".to_owned(),
                        description: "Test adapter".to_owned(),
                        interface_type: "ethernet".to_owned(),
                        oper_status: "up".to_owned(),
                        mtu: 1500,
                        ipv4_addresses: vec!["192.168.1.10/24".to_owned()],
                    }],
                    routes: vec![RouteDiagnostic {
                        prefix: "0.0.0.0/0".to_owned(),
                        interface_index: 12,
                        interface_luid: "000000000000000c".to_owned(),
                        next_hop: "192.168.1.1".to_owned(),
                        metric: 25,
                    }],
                    recommended_overlay_prefix: Some("10.77.0.0/24".to_owned()),
                    current_overlay_prefix: None,
                    current_overlay_conflicts: None,
                },
            },
        );
        let frame = encode_control_response(&response).unwrap();
        assert_eq!(decode_control_response(&frame).unwrap(), response);

        let invalid = ControlResponse::new(
            79,
            ControlResult::Ok {
                data: ControlData::NetworkDiagnostics {
                    captured_at_unix: 1_800_000_000,
                    adapters: vec![],
                    routes: vec![RouteDiagnostic {
                        prefix: "10.77.0.1/24".to_owned(),
                        interface_index: 12,
                        interface_luid: "000000000000000c".to_owned(),
                        next_hop: "192.168.1.1".to_owned(),
                        metric: 25,
                    }],
                    recommended_overlay_prefix: None,
                    current_overlay_prefix: None,
                    current_overlay_conflicts: None,
                },
            },
        );
        assert!(encode_control_response(&invalid).is_err());

        let invalid_luid = ControlResponse::new(
            80,
            ControlResult::Ok {
                data: ControlData::NetworkDiagnostics {
                    captured_at_unix: 1_800_000_000,
                    adapters: vec![AdapterDiagnostic {
                        index: 12,
                        luid: "0000000000000000".to_owned(),
                        name: "Ethernet".to_owned(),
                        description: "Test adapter".to_owned(),
                        interface_type: "ethernet".to_owned(),
                        oper_status: "up".to_owned(),
                        mtu: 1500,
                        ipv4_addresses: vec![],
                    }],
                    routes: vec![],
                    recommended_overlay_prefix: None,
                    current_overlay_prefix: None,
                    current_overlay_conflicts: None,
                },
            },
        );
        assert!(encode_control_response(&invalid_luid).is_err());
    }

    #[test]
    fn network_requests_match_shared_go_interop_fixtures() {
        for (request, fixture) in [
            (
                ControlRequest::new(9, ControlCommand::GetNetwork),
                include_str!("../../../protocol/control-v1-get-network.request.json").trim(),
            ),
            (
                ControlRequest::new(10, ControlCommand::CreateNetwork),
                include_str!("../../../protocol/control-v1-create-network.request.json").trim(),
            ),
        ] {
            let frame = encode_control_request(&request).unwrap();
            assert_eq!(&frame[4..], fixture.as_bytes());
            assert_eq!(decode_control_request(&frame).unwrap(), request);
        }
    }

    #[test]
    fn pairing_requests_match_shared_go_interop_fixtures() {
        let invitation_hex =
            include_str!("../../../protocol/pairing-invitation-v2.golden.hex").trim();
        let invitation_code = format!("localnet-invite-v2:{invitation_hex}");
        for (request, fixture) in [
            (
                ControlRequest::new(
                    11,
                    ControlCommand::CreateInvitation {
                        lifetime_seconds: 600,
                        stun_server: None,
                    },
                ),
                include_str!("../../../protocol/control-v1-create-invitation.request.json").trim(),
            ),
            (
                ControlRequest::new(
                    12,
                    ControlCommand::ImportPairingInvitation {
                        share_code: invitation_code.clone(),
                    },
                ),
                include_str!("../../../protocol/control-v1-import-pairing-invitation.request.json")
                    .trim(),
            ),
            (
                ControlRequest::new(13, ControlCommand::ListPeers),
                include_str!("../../../protocol/control-v1-list-peers.request.json").trim(),
            ),
            (
                ControlRequest::new(
                    16,
                    ControlCommand::CreateQREnrollmentOffer { stun_server: None },
                ),
                include_str!(
                    "../../../protocol/control-v1-create-qr-enrollment-offer.request.json"
                )
                .trim(),
            ),
            (
                ControlRequest::new(
                    14,
                    ControlCommand::ApprovePeer {
                        device_id: "02".repeat(16),
                        fingerprint: "648aa5c579fb30f38af744d97d6ec840".to_owned(),
                    },
                ),
                include_str!("../../../protocol/control-v1-approve-peer.request.json").trim(),
            ),
            (
                ControlRequest::new(
                    15,
                    ControlCommand::JoinNetwork {
                        share_code: invitation_code,
                    },
                ),
                include_str!("../../../protocol/control-v1-join-network.request.json").trim(),
            ),
        ] {
            let frame = encode_control_request(&request).unwrap();
            assert_eq!(&frame[4..], fixture.as_bytes());
            assert_eq!(decode_control_request(&frame).unwrap(), request);
        }
    }

    #[test]
    fn response_frame_round_trips_typed_status_and_peer_data() {
        let response = ControlResponse::new(
            9,
            ControlResult::Ok {
                data: ControlData::Peers {
                    peers: vec![PeerSummary {
                        device_id: "ab".repeat(16),
                        fingerprint: "cd".repeat(16),
                        overlay_ipv4: "10.203.0.2".to_owned(),
                        state: PeerSummaryState::Connected,
                    }],
                },
            },
        );
        let frame = encode_control_response(&response).unwrap();
        assert_eq!(decode_control_response(&frame).unwrap(), response);

        let qr_offer = ControlResponse::new(
            17,
            ControlResult::Ok {
                data: ControlData::QREnrollmentOffer {
                    share_code: "localnet-enroll-v1:Zm9v".to_owned(),
                    expires_at_unix: 1_800_000_000,
                },
            },
        );
        let qr_frame = encode_control_response(&qr_offer).unwrap();
        assert_eq!(decode_control_response(&qr_frame).unwrap(), qr_offer);

        let status = ControlResponse::new(
            10,
            ControlResult::Ok {
                data: ControlData::Status {
                    status: ServiceStatus {
                        state: ServiceState::Ready,
                        adapter: AdapterState::Down,
                        connected_peers: 0,
                        pending_approvals: 1,
                    },
                },
            },
        );
        assert_eq!(
            decode_control_response(&encode_control_response(&status).unwrap()).unwrap(),
            status
        );
    }

    #[test]
    fn recovery_required_error_round_trips_over_control_protocol() {
        let response = ControlResponse::new(
            96,
            ControlResult::Error {
                code: ControlErrorCode::RecoveryRequired,
                retryable: false,
                message: "previous tunnel transaction requires recovery".to_owned(),
            },
        );
        let frame = encode_control_response(&response).unwrap();
        assert_eq!(decode_control_response(&frame).unwrap(), response);
    }

    #[test]
    fn response_encoding_matches_shared_go_interop_fixture() {
        let response = ControlResponse::new(
            7,
            ControlResult::Ok {
                data: ControlData::Status {
                    status: ServiceStatus {
                        state: ServiceState::Ready,
                        adapter: AdapterState::Down,
                        connected_peers: 0,
                        pending_approvals: 1,
                    },
                },
            },
        );
        let frame = encode_control_response(&response).unwrap();
        let expected = include_str!("../../../protocol/control-v1-status.response.json").trim();
        assert_eq!(&frame[4..], expected.as_bytes());
        assert_eq!(decode_control_response(&frame).unwrap(), response);
    }

    #[test]
    fn pairing_responses_match_shared_go_interop_fixtures() {
        let invitation_hex =
            include_str!("../../../protocol/pairing-invitation-v2.golden.hex").trim();
        let invitation_code = format!("localnet-invite-v2:{invitation_hex}");
        let invitation_response = ControlResponse::new(
            11,
            ControlResult::Ok {
                data: ControlData::PairingInvitation {
                    share_code: invitation_code,
                    expires_at_unix: 0x0102_0304_0506_0708,
                },
            },
        );
        let invitation_frame = encode_control_response(&invitation_response).unwrap();
        let expected_invitation =
            include_str!("../../../protocol/control-v1-pairing-invitation.response.json").trim();
        assert_eq!(&invitation_frame[4..], expected_invitation.as_bytes());
        assert_eq!(
            decode_control_response(&invitation_frame).unwrap(),
            invitation_response
        );

        let peers_response = ControlResponse::new(
            13,
            ControlResult::Ok {
                data: ControlData::Peers {
                    peers: vec![PeerSummary {
                        device_id: "02".repeat(16),
                        fingerprint: "648aa5c579fb30f38af744d97d6ec840".to_owned(),
                        overlay_ipv4: "10.203.0.2".to_owned(),
                        state: PeerSummaryState::PendingApproval,
                    }],
                },
            },
        );
        let peers_frame = encode_control_response(&peers_response).unwrap();
        let expected_peers =
            include_str!("../../../protocol/control-v1-peers.response.json").trim();
        assert_eq!(&peers_frame[4..], expected_peers.as_bytes());
        assert_eq!(
            decode_control_response(&peers_frame).unwrap(),
            peers_response
        );
    }

    #[test]
    fn identity_response_encoding_matches_shared_go_interop_fixture() {
        let response = ControlResponse::new(
            8,
            ControlResult::Ok {
                data: ControlData::Identity {
                    device_id: "01".repeat(16),
                    public_key: "03".repeat(32),
                    fingerprint: "aabbccddeeff00112233445566778899".to_owned(),
                    overlay_ipv4: None,
                },
            },
        );
        let frame = encode_control_response(&response).unwrap();
        let expected = include_str!("../../../protocol/control-v1-identity.response.json").trim();
        assert_eq!(&frame[4..], expected.as_bytes());
        assert_eq!(decode_control_response(&frame).unwrap(), response);
    }

    #[test]
    fn network_response_matches_shared_go_interop_fixture() {
        let response = ControlResponse::new(
            9,
            ControlResult::Ok {
                data: ControlData::Network {
                    network_id: "01".repeat(16),
                    overlay_prefix: "10.77.0.0/24".to_owned(),
                    local_overlay_ipv4: "10.77.0.1".to_owned(),
                },
            },
        );
        let frame = encode_control_response(&response).unwrap();
        let expected = include_str!("../../../protocol/control-v1-network.response.json").trim();
        assert_eq!(&frame[4..], expected.as_bytes());
        assert_eq!(decode_control_response(&frame).unwrap(), response);
    }

    #[test]
    fn network_response_rejects_noncanonical_or_unassignable_addresses() {
        for (prefix, local_ip) in [
            ("10.77.0.0/24", "10.77.0.0"),
            ("10.77.0.0/24", "10.77.0.255"),
            ("10.77.0.0/24", "10.77.1.1"),
            ("8.8.8.0/24", "8.8.8.1"),
            ("10.77.0.1/24", "10.77.0.2"),
        ] {
            let response = ControlResponse::new(
                9,
                ControlResult::Ok {
                    data: ControlData::Network {
                        network_id: "01".repeat(16),
                        overlay_prefix: prefix.to_owned(),
                        local_overlay_ipv4: local_ip.to_owned(),
                    },
                },
            );
            assert!(matches!(
                encode_control_response(&response),
                Err(ControlCodecError::InvalidField)
            ));
        }
    }

    #[test]
    fn rejects_zero_request_id_and_unsupported_version() {
        let zero = ControlRequest {
            version: CONTROL_PROTOCOL_VERSION,
            request_id: 0,
            command: ControlCommand::GetStatus,
        };
        assert!(matches!(
            encode_control_request(&zero),
            Err(ControlCodecError::InvalidRequestId)
        ));

        let unsupported = ControlRequest {
            version: 99,
            request_id: 1,
            command: ControlCommand::GetStatus,
        };
        assert!(matches!(
            encode_control_request(&unsupported),
            Err(ControlCodecError::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn rejects_invalid_peer_id_and_expiry() {
        let invalid_id = ControlRequest::new(
            1,
            ControlCommand::ConnectPeer {
                device_id: "not-an-id".to_owned(),
            },
        );
        assert!(matches!(
            encode_control_request(&invalid_id),
            Err(ControlCodecError::InvalidField)
        ));

        let invalid_expiry = ControlRequest::new(
            2,
            ControlCommand::CreateInvitation {
                lifetime_seconds: 901,
                stun_server: None,
            },
        );
        assert!(matches!(
            encode_control_request(&invalid_expiry),
            Err(ControlCodecError::InvalidField)
        ));
    }

    #[test]
    fn create_invitation_accepts_only_an_explicit_usable_ipv4_stun_server() {
        assert!(ControlCommand::CreateInvitation {
            lifetime_seconds: 600,
            stun_server: None,
        }
        .validate()
        .is_ok());
        assert!(ControlCommand::CreateInvitation {
            lifetime_seconds: 600,
            stun_server: Some("8.8.8.8:3478".to_owned()),
        }
        .validate()
        .is_ok());
        assert!(ControlCommand::CreateQREnrollmentOffer {
            stun_server: Some("8.8.8.8:3478".into())
        }
        .validate()
        .is_ok());
        for server in [
            "stun.example.net:3478",
            "8.8.8.8:0",
            "127.0.0.1:3478",
            "203.0.113.1:3478",
            "8.8.8.8",
        ] {
            assert!(ControlCommand::CreateQREnrollmentOffer {
                stun_server: Some(server.into())
            }
            .validate()
            .is_err());
            assert!(
                ControlCommand::CreateInvitation {
                    lifetime_seconds: 600,
                    stun_server: Some(server.to_owned()),
                }
                .validate()
                .is_err(),
                "accepted invalid STUN server {server}"
            );
        }
    }

    #[test]
    fn rejects_unknown_fields_and_unknown_operations() {
        let unknown_field =
            br#"{"version":1,"request_id":1,"command":{"op":"get_status","extra":true}}"#;
        let unknown_operation = br#"{"version":1,"request_id":1,"command":{"op":"run_shell"}}"#;
        for payload in [unknown_field.as_slice(), unknown_operation.as_slice()] {
            let mut frame = Vec::with_capacity(payload.len() + 4);
            frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            frame.extend_from_slice(payload);
            assert!(matches!(
                decode_control_request(&frame),
                Err(ControlCodecError::InvalidField)
            ));
        }
    }

    #[test]
    fn rejects_unknown_fields_in_control_responses() {
        let payload = br#"{"version":1,"request_id":1,"result":{"status":"ok","data":{"kind":"status","status":{"state":"ready","adapter":"down","connected_peers":0,"pending_approvals":0,"unexpected":true}}}}"#;
        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        assert!(matches!(
            decode_control_response(&frame),
            Err(ControlCodecError::InvalidField)
        ));
    }

    #[test]
    fn rejects_inconsistent_and_oversized_frames() {
        assert!(matches!(
            decode_control_request(&[1, 2, 3]),
            Err(ControlCodecError::FrameTooShort)
        ));
        assert!(matches!(
            decode_control_request(&[0, 0, 0, 0]),
            Err(ControlCodecError::InvalidLength)
        ));

        let mut too_large = Vec::with_capacity(MAX_CONTROL_FRAME_SIZE + 1);
        too_large.extend_from_slice(&((MAX_CONTROL_MESSAGE_SIZE + 1) as u32).to_le_bytes());
        too_large.resize(MAX_CONTROL_FRAME_SIZE + 1, 0);
        assert!(matches!(
            decode_control_request(&too_large),
            Err(ControlCodecError::FrameTooLarge)
        ));
    }

    #[test]
    fn rejects_invalid_response_identity_and_error_message() {
        let invalid_identity = ControlResponse::new(
            1,
            ControlResult::Ok {
                data: ControlData::Identity {
                    device_id: "00".repeat(16),
                    public_key: "ab".repeat(32),
                    fingerprint: "cd".repeat(16),
                    overlay_ipv4: None,
                },
            },
        );
        assert!(matches!(
            encode_control_response(&invalid_identity),
            Err(ControlCodecError::InvalidField)
        ));

        let short_fingerprint = ControlResponse::new(
            3,
            ControlResult::Ok {
                data: ControlData::Identity {
                    device_id: "01".repeat(16),
                    public_key: "ab".repeat(32),
                    fingerprint: "cd".repeat(4),
                    overlay_ipv4: None,
                },
            },
        );
        assert!(matches!(
            encode_control_response(&short_fingerprint),
            Err(ControlCodecError::InvalidField)
        ));

        let invalid_error = ControlResponse::new(
            2,
            ControlResult::Error {
                code: ControlErrorCode::Internal,
                retryable: false,
                message: "unsafe\nmessage".to_owned(),
            },
        );
        assert!(matches!(
            encode_control_response(&invalid_error),
            Err(ControlCodecError::InvalidField)
        ));
    }
}
