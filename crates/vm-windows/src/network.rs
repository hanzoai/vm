use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

pub struct FileHandleNetworkAttachment {
    pub(crate) fd: i32,
}

impl FileHandleNetworkAttachment {
    /// Creates a network attachment from a connected datagram handle/fd.
    pub fn new(fd: i32) -> Self {
        FileHandleNetworkAttachment { fd }
    }
}

/// Host TAP/virtual-switch interface attachment.
pub struct TapNetworkAttachment {
    pub(crate) iface: String,
}

impl TapNetworkAttachment {
    pub fn new(iface: impl Into<String>) -> Self {
        TapNetworkAttachment {
            iface: iface.into(),
        }
    }
}

pub struct MACAddress {
    pub(crate) bytes: [u8; 6],
}

impl MACAddress {
    pub fn new() -> Self {
        MACAddress { bytes: [0; 6] }
    }

    pub fn from_bytes(bytes: [u8; 6]) -> Self {
        MACAddress { bytes }
    }

    /// Generate a random locally-administered unicast MAC address using std's
    /// OS-seeded `RandomState` (zero external dependencies).
    pub fn random_local() -> Self {
        let mut h = RandomState::new().hash_one(std::time::Instant::now());
        let mut bytes = [0u8; 6];
        for b in &mut bytes {
            *b = (h & 0xff) as u8;
            h = h.rotate_right(8) ^ 0x9e37_79b9_7f4a_7c15;
        }
        bytes[0] = (bytes[0] & 0xFC) | 0x02;
        MACAddress { bytes }
    }
}

impl Default for MACAddress {
    fn default() -> Self {
        Self::new()
    }
}

pub struct VirtioNetworkDevice {
    pub(crate) fd: Option<i32>,
    pub(crate) tap: Option<String>,
    pub(crate) mac: Cell<[u8; 6]>,
}

impl VirtioNetworkDevice {
    pub fn new() -> Self {
        VirtioNetworkDevice {
            fd: None,
            tap: None,
            mac: Cell::new([0; 6]),
        }
    }

    pub fn new_with_attachment(attachment: &FileHandleNetworkAttachment) -> Self {
        VirtioNetworkDevice {
            fd: Some(attachment.fd),
            tap: None,
            mac: Cell::new([0; 6]),
        }
    }

    pub fn new_with_tap(attachment: &TapNetworkAttachment) -> Self {
        VirtioNetworkDevice {
            fd: None,
            tap: Some(attachment.iface.clone()),
            mac: Cell::new([0; 6]),
        }
    }

    pub fn set_attachment(&mut self, attachment: &FileHandleNetworkAttachment) {
        self.fd = Some(attachment.fd);
        self.tap = None;
    }

    pub fn set_mac_address(&self, address: &MACAddress) {
        self.mac.set(address.bytes);
    }

    pub(crate) fn mac_bytes(&self) -> [u8; 6] {
        self.mac.get()
    }
}

impl Default for VirtioNetworkDevice {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_local_mac_sets_locally_administered_unicast_bits() {
        let mac = MACAddress::random_local();
        assert_eq!(mac.bytes[0] & 0x03, 0x02);
    }
}
