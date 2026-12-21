use std::cell::Cell;
use std::os::unix::io::RawFd;

use crate::error::{Result, VzError};

pub struct FileHandleNetworkAttachment {
    pub(crate) fd: RawFd,
}

impl FileHandleNetworkAttachment {
    /// Creates a network attachment from a connected datagram socket fd.
    /// The fd should be one end of `socketpair(AF_UNIX, SOCK_DGRAM)`.
    pub fn new(fd: RawFd) -> Self {
        FileHandleNetworkAttachment { fd }
    }
}

/// A pre-created persistent TAP, named for the VMM to open. The VMM attaches
/// it itself, with the offloads it negotiates with the guest; a TAP has one
/// queue and one opener, so this process must not hold it too.
pub struct TapNetworkAttachment {
    pub(crate) name: String,
}

impl TapNetworkAttachment {
    /// `iface` must already exist. It is never created here.
    pub fn new(iface: &str) -> Result<Self> {
        if iface.is_empty() || iface.len() >= libc::IFNAMSIZ || iface.bytes().any(|b| b == 0) {
            return Err(VzError::new(format!(
                "{iface:?} is not an interface name (1 to {} bytes)",
                libc::IFNAMSIZ - 1
            )));
        }
        let name = std::ffi::CString::new(iface)
            .map_err(|_| VzError::new(format!("{iface:?} is not an interface name")))?;
        // SAFETY: `name` is a NUL-terminated interface name.
        if unsafe { libc::if_nametoindex(name.as_ptr()) } == 0 {
            return Err(VzError::new(format!(
                "no interface {iface}: create it once as root with `ip tuntap add dev {iface} mode tap user $USER`"
            )));
        }
        Ok(TapNetworkAttachment {
            name: iface.to_string(),
        })
    }
}

pub struct MACAddress {
    pub(crate) bytes: [u8; 6],
}

impl MACAddress {
    pub fn new() -> Self {
        MACAddress { bytes: [0; 6] }
    }

    /// The address a guest's NIC must have, whatever the host picks.
    pub fn new_with_bytes(bytes: [u8; 6]) -> Self {
        MACAddress { bytes }
    }

    /// Generate a random locally-administered MAC address.
    pub fn random_local() -> Self {
        let mut bytes = [0u8; 6];
        let fd = unsafe { libc::open(c"/dev/urandom".as_ptr(), libc::O_RDONLY) };
        if fd >= 0 {
            unsafe {
                libc::read(fd, bytes.as_mut_ptr() as *mut libc::c_void, 6);
                libc::close(fd);
            }
        }
        // Set locally administered + unicast bits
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
    pub(crate) fd: Option<RawFd>,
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
            tap: Some(attachment.name.clone()),
            mac: Cell::new([0; 6]),
        }
    }

    pub fn set_attachment(&mut self, attachment: &FileHandleNetworkAttachment) {
        self.fd = Some(attachment.fd);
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
    fn an_interface_that_does_not_exist_is_refused_not_created() {
        let err = TapNetworkAttachment::new("hvnone0").err().unwrap();
        assert!(err.to_string().contains("no interface hvnone0"), "{err}");
    }

    #[test]
    fn a_name_the_kernel_would_truncate_is_refused() {
        for bad in ["", "1234567890123456", "tap\0x"] {
            assert!(TapNetworkAttachment::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_tap_is_named_and_holds_no_descriptor() {
        // The loopback interface exists everywhere; naming it opens nothing.
        let tap = TapNetworkAttachment::new("lo").unwrap();
        let device = VirtioNetworkDevice::new_with_tap(&tap);
        assert_eq!(device.tap.as_deref(), Some("lo"));
        assert_eq!(device.fd, None);
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        device.set_mac_address(&MACAddress::new_with_bytes(mac));
        assert_eq!(device.mac_bytes(), mac);
    }
}
