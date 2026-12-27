//! Windows Hypervisor Platform (WHPX) VMM implementation.
//!
//! `ffi`, `boot`, `mmio`, and `devices` are platform-neutral so ABI layouts,
//! x86_64 long-mode boot setup, virtio-mmio v2 transport, and device backends
//! compile and run unit tests on non-Windows hosts as well.

pub mod boot;
pub mod devices;
pub mod ffi;
pub mod mmio;
pub mod vcpu;
