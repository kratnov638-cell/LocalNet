use core::fmt;

/// Opaque 128-bit identifier for a device. It is not an authentication token.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DeviceId([u8; 16]);

/// Opaque 128-bit identifier for a virtual network.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NetworkId([u8; 16]);

macro_rules! impl_id {
    ($name:ident) => {
        impl $name {
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(", stringify!($name))?;
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    };
}

impl_id!(DeviceId);
impl_id!(NetworkId);

#[cfg(test)]
mod tests {
    use super::{DeviceId, NetworkId};

    #[test]
    fn identifiers_have_stable_hex_display() {
        let id = DeviceId::from_bytes([0xab; 16]);
        assert_eq!(id.to_string(), "abababababababababababababababab");
        assert_eq!(
            format!("{id:?}"),
            "DeviceId(abababababababababababababababab)"
        );
        assert_eq!(id.as_bytes(), &[0xab; 16]);
    }

    #[test]
    fn device_and_network_ids_are_distinct_types() {
        let network = NetworkId::from_bytes([1; 16]);
        assert_eq!(network.as_bytes(), &[1; 16]);
    }
}
