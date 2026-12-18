//! `hanzo-container`: native microVM container runtime for Kubernetes and
//! containerd (`RuntimeClass: kvm`, `runtime_type = "io.containerd.kvm.v2"`).
//!
//! Built directly on `hanzoai/vm` (`vm-core`, `vm-proto`, `vm-measure`,
//! `vm-store`), providing:
//! - OCI bundle (`config.json` / `spec.json`) parsing & HIP-1146 policy enforcement
//! - CNI network namespace & TAP interface wiring validation
//! - CRI Pod Sandbox & multi-container lifecycle management over `vm-proto` vsock
//! - Native `vm-store` AES-256-GCM sealed checkpoints & local memory snapshot restore
//! - Complete 17-method containerd Runtime v2 Task RPC contract

#![deny(unsafe_code)]

pub mod capabilities;
pub mod netns;
pub mod oci;
pub mod protocol;
pub mod runtime;

pub use capabilities::{current_capabilities, Hip1146Features, RuntimeCapabilities, VmmBackend};
pub use netns::{NetworkAttachmentPlan, NetworkPolicy, NetworkTeardownPlan, TapConfig};
pub use oci::{
    ContainerRole, OciSpec, ProcessPlan, SeccompMode, SecurityPolicy, SharedMount,
    TranslatedMounts, VmAssets, VmPlan,
};
pub use protocol::{
    bind_unix_socket, derive_abstract_socket_name, derive_socket_path, format_unix_address,
    serve_unix_listener, RpcCode, TaskRpcRequest, TaskRpcResponse, TaskRpcResult, TaskService,
    UnixRpcClient, RUNTIME_TYPE_V2, TASK_API_VERSION,
};
pub use runtime::{
    CheckpointParams, CheckpointReceipt, ContainerStats, CreateParams, ExecParams, ExitOutcome,
    MicroVmInstance, NativeVmHypervisor, ProcessInfo, RestoreParams, RuntimeConfig, RuntimeManager,
    SandboxHypervisor, SandboxState, SimulatedHypervisor, StdioSpec, TaskState, TaskStatus,
    UpdateResourcesParams,
};
