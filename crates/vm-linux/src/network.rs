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

/// A pre-created persistent TAP, opened without privilege. The VM holds the
/// descriptor until the process exits, as it holds the proxy socket: it is the
/// guest's NIC for as long as the guest runs.
pub struct TapNetworkAttachment {
    pub(crate) fd: RawFd,
}

impl TapNetworkAttachment {
    /// Attach `iface`, which must already exist and be owned by this user.
    /// Frames are raw Ethernet, one per read and write, with no packet-info
    /// header. A TAP that does not exist is an error here; it is never created.
    pub fn new(iface: &str) -> Result<Self> {
        let name = ifname(iface)?;
        // SAFETY: `name` is a NUL-terminated interface name.
        if unsafe { libc::if_nametoindex(name.as_ptr()) } == 0 {
            return Err(VzError::new(format!(
                "no interface {iface}: create it once as root with `ip tuntap add dev {iface} mode tap user $USER`"
            )));
        }
        // SAFETY: the path is a NUL-terminated constant.
        let fd = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(VzError::new(format!(
                "/dev/net/tun: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: an all-zero ifreq is valid; the flags field is the one the
        // TUNSETIFF request reads, and `fd` is the descriptor just opened.
        let attached = unsafe {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name[..name.len()].copy_from_slice(&name);
            ifr.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
            libc::ioctl(fd, libc::TUNSETIFF as _, &mut ifr)
        };
        if attached < 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `fd` is open and nothing else holds it.
            unsafe { libc::close(fd) };
            return Err(VzError::new(format!("attach {iface}: {err}")));
        }
        Ok(TapNetworkAttachment { fd })
    }
}

/// `iface` as the kernel's NUL-terminated, at most 15-byte interface name.
fn ifname(iface: &str) -> Result<Vec<libc::c_char>> {
    if iface.is_empty() || iface.len() >= libc::IFNAMSIZ || iface.bytes().any(|b| b == 0) {
        return Err(VzError::new(format!(
            "{iface:?} is not an interface name (1 to {} bytes)",
            libc::IFNAMSIZ - 1
        )));
    }
    Ok(iface
        .bytes()
        .chain(std::iter::once(0))
        .map(|b| b as libc::c_char)
        .collect())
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
    pub(crate) mac: Cell<[u8; 6]>,
}

impl VirtioNetworkDevice {
    pub fn new() -> Self {
        VirtioNetworkDevice {
            fd: None,
            mac: Cell::new([0; 6]),
        }
    }

    pub fn new_with_attachment(attachment: &FileHandleNetworkAttachment) -> Self {
        VirtioNetworkDevice {
            fd: Some(attachment.fd),
            mac: Cell::new([0; 6]),
        }
    }

    pub fn new_with_tap(attachment: &TapNetworkAttachment) -> Self {
        VirtioNetworkDevice {
            fd: Some(attachment.fd),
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
    fn an_interface_name_is_what_the_kernel_takes() {
        let name = ifname("hvtap0").unwrap();
        assert_eq!(name.len(), 7);
        assert_eq!(name[6], 0);
        assert!(ifname("123456789012345").is_ok());
        for bad in ["", "1234567890123456", "tap\0x"] {
            assert!(ifname(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_interface_that_does_not_exist_is_refused_not_created() {
        let err = TapNetworkAttachment::new("hvnone0").err().unwrap();
        assert!(err.to_string().contains("no interface hvnone0"), "{err}");
    }

    #[test]
    fn a_guests_mac_is_the_one_it_was_given() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let device = VirtioNetworkDevice::new();
        device.set_mac_address(&MACAddress::new_with_bytes(mac));
        assert_eq!(device.mac_bytes(), mac);
    }
}
