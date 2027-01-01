//! `hanzo-container`: native microVM container runtime for Kubernetes and
//! native binary ZAP microVM container runtime (`RuntimeClass: hanzo-vm`, platform-agnostic across Linux KVM, macOS Virtualization.framework, and Windows WHP).
//!
//! Built directly on `hanzoai/vm` (`vm-core`, `vm-proto`, `vm-measure`,
//! `vm-store`), providing:
//! - OCI bundle (`config.json` / `spec.json`) parsing & HIP-1146 policy enforcement
//! - Real OCI Distribution v2 image pull, SHA-256 verification, and whiteout layer unpack
//! - Real CNI plugin networking (`ADD`/`DEL`) & TAP interface wiring validation
//! - CRI Pod Sandbox & multi-container lifecycle management over `zap+vsock://`
//! - Native `vm-store` AES-256-GCM sealed checkpoints & local memory snapshot restore
//! - Complete 18-method Task RPC contract over native ZAP binary framing (`zap-v1` / `zap+unix://`)

#![deny(unsafe_code)]

pub mod capabilities;
pub mod checks;
pub mod cri;
#[cfg(target_os = "linux")]
mod linux_cgroup;
pub mod linux_process;
pub mod netns;
pub mod oci;
mod process_memory;
pub mod protocol;
pub mod runtime;
mod tasks;

/// Take a lock even after a request panicked holding it: that panic fails its
/// own request, not every later one.
pub(crate) trait Held<T> {
    fn held(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> Held<T> for std::sync::Mutex<T> {
    fn held(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub use capabilities::{current_capabilities, Hip1146Features, RuntimeCapabilities, VmmBackend};
pub use cri::{
    CniAttachment, CniConfig, CniManager, CredentialProviderAuthConfig, CredentialProviderOptions,
    CredentialProviderRequest, CredentialProviderResponse, CriAuthConfig, CriContainer,
    CriContainerConfig, CriContainerFilter, CriContainerMetadata, CriContainerState,
    CriContainerStatus, CriContainerStatusResult, CriCreateContainerResult, CriDnsConfig,
    CriExecSyncResult, CriFilesystemIdentifier, CriFilesystemUsage, CriImage, CriImageFilter,
    CriImageFsInfoResult, CriImageSpec, CriImageStatusResult, CriKeyValue, CriLinuxContainerConfig,
    CriLinuxContainerSecurityContext, CriLinuxPodSandboxConfig, CriLinuxResources,
    CriListContainersResult, CriListImagesResult, CriListPodSandboxResult, CriMount, CriPodSandbox,
    CriPodSandboxConfig, CriPodSandboxFilter, CriPodSandboxMetadata, CriPodSandboxNetworkStatus,
    CriPodSandboxState, CriPodSandboxStatus, CriPodSandboxStatusResult, CriPullImageResult,
    CriRunPodSandboxResult, CriRuntimeCondition, CriService, CriStatusResult, CriVersionResult,
    IamToken, IamTransport, ImageStore, ManagedNetns, OciImageConfig, OciImageRef, PulledOciImage,
    CREDENTIAL_PROVIDER_API_VERSION, CRI_API_VERSION, CRI_RUNTIME_API_VERSION, OCI_LOCAL_SCHEME,
};
pub use netns::{NetworkAttachmentPlan, NetworkPolicy, NetworkTeardownPlan, TapConfig};
pub use oci::{
    parse_vfs_cache_annotation, resolve_mount_cache_mode, wants_vfs_shared_cache, ContainerRole,
    OciSpec, ProcessPlan, SeccompMode, SecurityPolicy, SharedMount, TranslatedMounts, VmAssets,
    VmPlan, HANZO_VFS_CACHE_PATH, VFS_CACHE, VFS_SHARED_CACHE, WRITEBACK_DEFAULT_NAMESPACES,
};
pub use vm::VirtioFsCacheMode;
pub use protocol::{
    bind_tcp_socket, bind_unix_socket, decode_zap_payload, derive_abstract_socket_name,
    derive_socket_path, encode_zap_payload, format_zap_tcp_address, format_zap_unix_address,
    format_zap_vsock_address, load_pq_tls_client_config, load_pq_tls_server_config,
    parse_zap_tcp_address, parse_zap_unix_address, pq_tls_provider, read_zap_request_frame,
    read_zap_response_frame, serve_zap_tcp_listener, serve_zap_unix_listener,
    write_zap_request_frame, write_zap_response_frame, RpcCode, TaskRpcRequest, TaskRpcResponse,
    TaskRpcResult, TaskService, ZapFrameHeader, ZapOpcode, ZapTcpClient, ZapUnixClient,
    MAX_ZAP_FRAME_BYTES, RUNTIME_TYPE, RUNTIME_TYPE_V2, TASK_API_VERSION, ZAP_FLAG_ERROR,
    ZAP_FLAG_REQUEST, ZAP_FLAG_RESPONSE, ZAP_FLAG_TCP, ZAP_FLAG_VSOCK, ZAP_HEADER_LEN, ZAP_MAGIC,
    ZAP_TCP_TRANSPORT, ZAP_UNIX_TRANSPORT, ZAP_VERSION, ZAP_VSOCK_TRANSPORT, ZAP_WIRE_PROTOCOL,
};
pub use linux_process::LinuxProcessHypervisor;
pub use runtime::{
    CheckpointParams, CheckpointReceipt, ContainerStats, CreateParams, ExecParams, ExitOutcome,
    MicroVmInstance, NativeVmHypervisor, ProcessInfo, RestoreParams, RuntimeConfig, RuntimeManager,
    SandboxHypervisor, SandboxState, SimulatedHypervisor, StdioSpec, TaskState, TaskStatus,
    UpdateResourcesParams,
};
