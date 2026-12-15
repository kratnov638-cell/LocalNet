use core::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const STUN_BINDING_REQUEST_SIZE: usize = 20;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StunError {
    TruncatedHeader,
    InvalidMessageType,
    InvalidMessageLength,
    InvalidMagicCookie,
    TransactionIdMismatch,
    TruncatedAttribute,
    InvalidAttributePadding,
    InvalidAddressAttributeLength,
    InvalidReservedByte,
    UnsupportedAddressFamily,
    DuplicateMappedAddress,
    MissingMappedAddress,
}

impl fmt::Display for StunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TruncatedHeader => "STUN header is truncated",
            Self::InvalidMessageType => "STUN message is not a Binding success response",
            Self::InvalidMessageLength => "STUN message length is invalid",
            Self::InvalidMagicCookie => "STUN magic cookie is invalid",
            Self::TransactionIdMismatch => "STUN transaction ID does not match the request",
            Self::TruncatedAttribute => "STUN attribute is truncated",
            Self::InvalidAttributePadding => "STUN attribute padding is truncated",
            Self::InvalidAddressAttributeLength => {
                "IPv4 mapped-address attribute has an invalid length"
            }
            Self::InvalidReservedByte => "STUN mapped-address reserved byte is not zero",
            Self::UnsupportedAddressFamily => "STUN mapped-address family is not IPv4",
            Self::DuplicateMappedAddress => {
                "STUN response contains a duplicate mapped-address attribute"
            }
            Self::MissingMappedAddress => "STUN response has no mapped-address attribute",
        };
        f.write_str(message)
    }
}

impl std::error::Error for StunError {}

/// Builds an RFC 5389/8489 IPv4 Binding Request with a caller-provided
/// transaction ID. The caller must use a fresh, unpredictable ID per request.
#[must_use]
pub fn build_stun_binding_request(transaction_id: [u8; 12]) -> [u8; STUN_BINDING_REQUEST_SIZE] {
    let mut request = [0_u8; STUN_BINDING_REQUEST_SIZE];
    request[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    request[2..4].copy_from_slice(&0_u16.to_be_bytes());
    request[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    request[8..20].copy_from_slice(&transaction_id);
    request
}

/// Parses a Binding Success Response and returns its externally observed IPv4
/// endpoint. XOR-MAPPED-ADDRESS is preferred over legacy MAPPED-ADDRESS.
/// The response must match the request transaction ID exactly.
pub fn parse_stun_binding_response(
    packet: &[u8],
    expected_transaction_id: [u8; 12],
) -> Result<SocketAddrV4, StunError> {
    if packet.len() < STUN_BINDING_REQUEST_SIZE {
        return Err(StunError::TruncatedHeader);
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != BINDING_SUCCESS_RESPONSE {
        return Err(StunError::InvalidMessageType);
    }

    let message_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if message_length % 4 != 0 || packet.len() != STUN_BINDING_REQUEST_SIZE + message_length {
        return Err(StunError::InvalidMessageLength);
    }
    if u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) != STUN_MAGIC_COOKIE {
        return Err(StunError::InvalidMagicCookie);
    }
    if packet[8..20] != expected_transaction_id {
        return Err(StunError::TransactionIdMismatch);
    }

    let mut mapped_address = None;
    let mut xor_mapped_address = None;
    let mut offset = STUN_BINDING_REQUEST_SIZE;
    while offset < packet.len() {
        if packet.len() - offset < 4 {
            return Err(StunError::TruncatedAttribute);
        }
        let attribute_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attribute_length =
            usize::from(u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]));
        let value_start = offset + 4;
        let value_end = value_start
            .checked_add(attribute_length)
            .ok_or(StunError::TruncatedAttribute)?;
        if value_end > packet.len() {
            return Err(StunError::TruncatedAttribute);
        }
        let padded_length = attribute_length
            .checked_add(3)
            .ok_or(StunError::InvalidAttributePadding)?
            & !3;
        let next_offset = value_start
            .checked_add(padded_length)
            .ok_or(StunError::InvalidAttributePadding)?;
        if next_offset > packet.len() {
            return Err(StunError::InvalidAttributePadding);
        }

        let value = &packet[value_start..value_end];
        match attribute_type {
            ATTR_MAPPED_ADDRESS => {
                if mapped_address.is_some() {
                    return Err(StunError::DuplicateMappedAddress);
                }
                mapped_address = Some(parse_address(value, false)?);
            }
            ATTR_XOR_MAPPED_ADDRESS => {
                if xor_mapped_address.is_some() {
                    return Err(StunError::DuplicateMappedAddress);
                }
                xor_mapped_address = Some(parse_address(value, true)?);
            }
            _ => {}
        }
        offset = next_offset;
    }

    xor_mapped_address
        .or(mapped_address)
        .ok_or(StunError::MissingMappedAddress)
}

fn parse_address(value: &[u8], xor: bool) -> Result<SocketAddrV4, StunError> {
    if value.len() != 8 {
        return Err(StunError::InvalidAddressAttributeLength);
    }
    if value[0] != 0 {
        return Err(StunError::InvalidReservedByte);
    }
    if value[1] != 0x01 {
        return Err(StunError::UnsupportedAddressFamily);
    }

    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    let mut address = [value[4], value[5], value[6], value[7]];
    if xor {
        port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
        for (byte, mask) in address.iter_mut().zip(cookie) {
            *byte ^= mask;
        }
    }
    Ok(SocketAddrV4::new(Ipv4Addr::from(address), port))
}

#[cfg(test)]
mod tests {
    use super::{
        build_stun_binding_request, parse_stun_binding_response, StunError,
        STUN_BINDING_REQUEST_SIZE,
    };
    use std::net::{Ipv4Addr, SocketAddrV4};

    const TRANSACTION_ID: [u8; 12] = [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 1, 2, 3, 4];

    fn xor_mapped_response(address: SocketAddrV4) -> Vec<u8> {
        let mut response = vec![0_u8; 32];
        response[0..2].copy_from_slice(&0x0101_u16.to_be_bytes());
        response[2..4].copy_from_slice(&12_u16.to_be_bytes());
        response[4..8].copy_from_slice(&0x2112_A442_u32.to_be_bytes());
        response[8..20].copy_from_slice(&TRANSACTION_ID);
        response[20..22].copy_from_slice(&0x0020_u16.to_be_bytes());
        response[22..24].copy_from_slice(&8_u16.to_be_bytes());
        response[24] = 0;
        response[25] = 1;
        let port = address.port() ^ 0x2112;
        response[26..28].copy_from_slice(&port.to_be_bytes());
        let ip = address.ip().octets();
        for index in 0..4 {
            response[28 + index] = ip[index] ^ [0x21, 0x12, 0xA4, 0x42][index];
        }
        response
    }

    #[test]
    fn builds_binding_request_with_expected_header_and_transaction_id() {
        let request = build_stun_binding_request(TRANSACTION_ID);
        assert_eq!(request.len(), STUN_BINDING_REQUEST_SIZE);
        assert_eq!(&request[0..2], &0x0001_u16.to_be_bytes());
        assert_eq!(&request[2..4], &[0, 0]);
        assert_eq!(&request[4..8], &0x2112_A442_u32.to_be_bytes());
        assert_eq!(&request[8..20], &TRANSACTION_ID);
    }

    #[test]
    fn parses_xor_mapped_ipv4_endpoint() {
        let expected = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 54321);
        let response = xor_mapped_response(expected);
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Ok(expected)
        );
    }

    #[test]
    fn rejects_truncated_header_and_wrong_transaction_id() {
        assert_eq!(
            parse_stun_binding_response(&[0; 19], TRANSACTION_ID),
            Err(StunError::TruncatedHeader)
        );
        let response = xor_mapped_response(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        assert_eq!(
            parse_stun_binding_response(&response, [0; 12]),
            Err(StunError::TransactionIdMismatch)
        );
    }

    #[test]
    fn rejects_wrong_type_cookie_and_message_length() {
        let mut response = xor_mapped_response(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        response[1] = 0;
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Err(StunError::InvalidMessageType)
        );
        response = xor_mapped_response(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        response[4] ^= 1;
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Err(StunError::InvalidMagicCookie)
        );
        response = xor_mapped_response(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        response[3] = 9;
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Err(StunError::InvalidMessageLength)
        );
    }

    #[test]
    fn rejects_truncated_attribute() {
        let mut response = xor_mapped_response(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        response[23] = 9;
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Err(StunError::TruncatedAttribute)
        );
    }

    #[test]
    fn rejects_invalid_address_fields_and_missing_mapping() {
        let mut response = xor_mapped_response(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        response[24] = 1;
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Err(StunError::InvalidReservedByte)
        );
        response[24] = 0;
        response[25] = 2;
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Err(StunError::UnsupportedAddressFamily)
        );
        response[25] = 1;
        response[23] = 7;
        assert_eq!(
            parse_stun_binding_response(&response, TRANSACTION_ID),
            Err(StunError::InvalidAddressAttributeLength)
        );
        let mut empty = vec![0_u8; 20];
        empty[0..2].copy_from_slice(&0x0101_u16.to_be_bytes());
        empty[4..8].copy_from_slice(&0x2112_A442_u32.to_be_bytes());
        empty[8..20].copy_from_slice(&TRANSACTION_ID);
        assert_eq!(
            parse_stun_binding_response(&empty, TRANSACTION_ID),
            Err(StunError::MissingMappedAddress)
        );
    }
}
