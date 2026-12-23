//! End-to-end native binary ZAP CRI (`RuntimeService` + `ImageService`) tests.
//!
//! Exercises all 19 Kubelet CRI operations over real `ZAP\x01` binary framing on
//! `zap+unix://` (zero `ttrpc`, zero `protobuf`, zero `containerd`).

use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hanzo_container::{
    bind_unix_socket, format_zap_unix_address, serve_zap_unix_listener, CriContainerConfig,
    CriContainerFilter, CriContainerMetadata, CriContainerState, CriImageFilter, CriImageSpec,
    CriKeyValue, CriLinuxContainerConfig, CriLinuxPodSandboxConfig, CriLinuxResources,
    CriPodSandboxConfig, CriPodSandboxFilter, CriPodSandboxMetadata, CriPodSandboxState, RpcCode,
    RuntimeConfig, RuntimeManager, TaskRpcRequest, TaskRpcResult, TaskService, VmAssets,
    ZapOpcode, ZapUnixClient, CRI_API_VERSION, CRI_RUNTIME_API_VERSION, RUNTIME_TYPE,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_hanzo-container")
}

fn simulated_service(state_dir: &std::path::Path) -> Arc<TaskService> {
    let cfg = RuntimeConfig {
        assets: VmAssets {
            kernel_path: state_dir.join("sim-Image"),
            rootfs_image_path: state_dir.join("sim-rootfs.ext4"),
            initrd_path: None,
            nbd_uri: None,
            verbose_console: false,
        },
        digest_cache_path: None,
        ..Default::default()
    };
    let rt = Arc::new(RuntimeManager::simulated(cfg));
    Arc::new(TaskService::with_state_dir(rt, state_dir.to_path_buf()))
}

#[test]
fn zap_cri_full_19_method_lifecycle_over_unix_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("cri-zap.sock");
    let listener = bind_unix_socket(&sock_path).unwrap();
    let svc = simulated_service(tmp.path());

    let server_svc = Arc::clone(&svc);
    let handle = std::thread::spawn(move || serve_zap_unix_listener(listener, server_svc).unwrap());

    let addr = format_zap_unix_address(&sock_path);
    let mut client = ZapUnixClient::connect_address(&addr).unwrap();

    // 1. CriVersion
    let resp = client
        .call(&TaskRpcRequest::CriVersion {
            version: CRI_API_VERSION.into(),
        })
        .unwrap();
    assert_eq!(resp.code, RpcCode::Ok);
    match resp.result {
        Some(TaskRpcResult::CriVersion(v)) => {
            assert_eq!(v.runtime_name, RUNTIME_TYPE);
            assert_eq!(v.version, CRI_API_VERSION);
            assert_eq!(v.runtime_api_version, CRI_RUNTIME_API_VERSION);
        }
        other => panic!("unexpected CriVersion result: {other:?}"),
    }

    // 2. CriStatus (verbose)
    let resp = client
        .call(&TaskRpcRequest::CriStatus { verbose: true })
        .unwrap();
    assert_eq!(resp.code, RpcCode::Ok);
    match resp.result {
        Some(TaskRpcResult::CriStatus(s)) => {
            assert!(s
                .conditions
                .iter()
                .any(|c| c.condition_type == "RuntimeReady" && c.status));
            assert!(s
                .conditions
                .iter()
                .any(|c| c.condition_type == "NetworkReady" && c.status));
            assert_eq!(s.info.get("runtime").map(String::as_str), Some(RUNTIME_TYPE));
        }
        other => panic!("unexpected CriStatus result: {other:?}"),
    }

    // 3. CriPullImage + CriListImages + CriImageStatus + CriImageFsInfo
    let pull_resp = client
        .call(&TaskRpcRequest::CriPullImage {
            image: CriImageSpec {
                image: "busybox:1.36".into(),
                annotations: BTreeMap::new(),
            },
            auth: None,
            sandbox_config: None,
        })
        .unwrap();
    assert_eq!(pull_resp.code, RpcCode::Ok);
    let image_ref = match pull_resp.result {
        Some(TaskRpcResult::CriPullImage(p)) => {
            assert!(p.image_ref.starts_with("sha256:"));
            p.image_ref
        }
        other => panic!("unexpected CriPullImage result: {other:?}"),
    };

    let list_img = client
        .call(&TaskRpcRequest::CriListImages {
            filter: Some(CriImageFilter {
                image: Some(CriImageSpec {
                    image: "busybox:1.36".into(),
                    annotations: BTreeMap::new(),
                }),
            }),
        })
        .unwrap();
    match list_img.result {
        Some(TaskRpcResult::CriListImages(l)) => {
            assert_eq!(l.images.len(), 1);
            assert_eq!(l.images[0].id, image_ref);
            assert_eq!(l.images[0].repo_tags, vec!["docker.io/library/busybox:1.36"]);
        }
        other => panic!("unexpected CriListImages result: {other:?}"),
    }

    let img_st = client
        .call(&TaskRpcRequest::CriImageStatus {
            image: CriImageSpec {
                image: image_ref.clone(),
                annotations: BTreeMap::new(),
            },
            verbose: true,
        })
        .unwrap();
    match img_st.result {
        Some(TaskRpcResult::CriImageStatus(st)) => {
            assert_eq!(st.image.unwrap().id, image_ref);
            assert!(st.info.contains_key("store"));
        }
        other => panic!("unexpected CriImageStatus result: {other:?}"),
    }

    let fs_resp = client.call(&TaskRpcRequest::CriImageFsInfo).unwrap();
    match fs_resp.result {
        Some(TaskRpcResult::CriImageFsInfo(fs)) => {
            assert_eq!(fs.image_filesystems.len(), 1);
            assert!(fs.image_filesystems[0].used_bytes > 0);
        }
        other => panic!("unexpected CriImageFsInfo result: {other:?}"),
    }

    // 4. CriRunPodSandbox + CriPodSandboxStatus + CriListPodSandbox
    let mut pod_labels = BTreeMap::new();
    pod_labels.insert("app".into(), "zap-demo".into());
    let sb_resp = client
        .call(&TaskRpcRequest::CriRunPodSandbox {
            config: CriPodSandboxConfig {
                metadata: CriPodSandboxMetadata {
                    name: "demo-pod".into(),
                    uid: "uid-1".into(),
                    namespace: "default".into(),
                    attempt: 0,
                },
                hostname: "demo-pod".into(),
                labels: pod_labels.clone(),
                linux: Some(CriLinuxPodSandboxConfig {
                    resources: Some(CriLinuxResources {
                        cpu_period: 100_000,
                        cpu_quota: 200_000,
                        cpu_shares: 1024,
                        memory_limit_in_bytes: 512 * 1024 * 1024,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            runtime_handler: RUNTIME_TYPE.into(),
        })
        .unwrap();
    assert_eq!(sb_resp.code, RpcCode::Ok);
    let sandbox_id = match sb_resp.result {
        Some(TaskRpcResult::CriRunPodSandbox(r)) => r.pod_sandbox_id,
        other => panic!("unexpected CriRunPodSandbox result: {other:?}"),
    };

    let sb_status = client
        .call(&TaskRpcRequest::CriPodSandboxStatus {
            pod_sandbox_id: sandbox_id.clone(),
            verbose: true,
        })
        .unwrap();
    match sb_status.result {
        Some(TaskRpcResult::CriPodSandboxStatus(s)) => {
            assert_eq!(s.status.id, sandbox_id);
            assert_eq!(s.status.state, CriPodSandboxState::SandboxReady);
            assert_eq!(s.status.metadata.name, "demo-pod");
            assert!(s.info.contains_key("pid"));
        }
        other => panic!("unexpected CriPodSandboxStatus result: {other:?}"),
    }

    let sb_list = client
        .call(&TaskRpcRequest::CriListPodSandbox {
            filter: Some(CriPodSandboxFilter {
                id: String::new(),
                state: Some(CriPodSandboxState::SandboxReady),
                label_selector: pod_labels.clone(),
            }),
        })
        .unwrap();
    match sb_list.result {
        Some(TaskRpcResult::CriListPodSandbox(l)) => {
            assert_eq!(l.items.len(), 1);
            assert_eq!(l.items[0].id, sandbox_id);
        }
        other => panic!("unexpected CriListPodSandbox result: {other:?}"),
    }

    // 5. CriCreateContainer + CriStartContainer + CriContainerStatus + CriListContainers + CriExecSync
    let ctr_resp = client
        .call(&TaskRpcRequest::CriCreateContainer {
            pod_sandbox_id: sandbox_id.clone(),
            config: CriContainerConfig {
                metadata: CriContainerMetadata {
                    name: "app".into(),
                    attempt: 0,
                },
                image: CriImageSpec {
                    image: "busybox:1.36".into(),
                    annotations: BTreeMap::new(),
                },
                command: vec!["/bin/sh".into()],
                args: vec!["-c".into(), "sleep 60".into()],
                envs: vec![CriKeyValue {
                    key: "MODE".into(),
                    value: "zap".into(),
                }],
                labels: pod_labels.clone(),
                linux: Some(CriLinuxContainerConfig {
                    resources: Some(CriLinuxResources {
                        memory_limit_in_bytes: 256 * 1024 * 1024,
                        ..Default::default()
                    }),
                }),
                ..Default::default()
            },
            sandbox_config: None,
        })
        .unwrap();
    assert_eq!(ctr_resp.code, RpcCode::Ok);
    let container_id = match ctr_resp.result {
        Some(TaskRpcResult::CriCreateContainer(c)) => c.container_id,
        other => panic!("unexpected CriCreateContainer result: {other:?}"),
    };

    let start_resp = client
        .call(&TaskRpcRequest::CriStartContainer {
            container_id: container_id.clone(),
        })
        .unwrap();
    assert_eq!(start_resp.code, RpcCode::Ok);

    let ctr_status = client
        .call(&TaskRpcRequest::CriContainerStatus {
            container_id: container_id.clone(),
            verbose: true,
        })
        .unwrap();
    match ctr_status.result {
        Some(TaskRpcResult::CriContainerStatus(s)) => {
            assert_eq!(s.status.state, CriContainerState::ContainerRunning);
            assert_eq!(s.status.image_ref, image_ref);
            assert!(s.status.started_at > 0);
        }
        other => panic!("unexpected CriContainerStatus result: {other:?}"),
    }

    let ctr_list = client
        .call(&TaskRpcRequest::CriListContainers {
            filter: Some(CriContainerFilter {
                pod_sandbox_id: sandbox_id.clone(),
                state: Some(CriContainerState::ContainerRunning),
                ..Default::default()
            }),
        })
        .unwrap();
    match ctr_list.result {
        Some(TaskRpcResult::CriListContainers(l)) => {
            assert_eq!(l.containers.len(), 1);
            assert_eq!(l.containers[0].id, container_id);
        }
        other => panic!("unexpected CriListContainers result: {other:?}"),
    }

    let exec_resp = client
        .call(&TaskRpcRequest::CriExecSync {
            container_id: container_id.clone(),
            cmd: vec!["echo".into(), "hello-zap".into()],
            timeout: 5,
        })
        .unwrap();
    assert_eq!(exec_resp.code, RpcCode::Ok);
    match exec_resp.result {
        Some(TaskRpcResult::CriExecSync(r)) => {
            assert_eq!(r.exit_code, 0);
            let out = String::from_utf8_lossy(&r.stdout);
            assert!(out.contains("echo hello-zap"), "stdout was: {out}");
        }
        other => panic!("unexpected CriExecSync result: {other:?}"),
    }

    // 6. Stop + Remove container, Stop + Remove sandbox, Remove image
    assert_eq!(
        client
            .call(&TaskRpcRequest::CriStopContainer {
                container_id: container_id.clone(),
                timeout: 1,
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );
    assert_eq!(
        client
            .call(&TaskRpcRequest::CriRemoveContainer {
                container_id: container_id.clone(),
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );
    assert_eq!(
        client
            .call(&TaskRpcRequest::CriStopPodSandbox {
                pod_sandbox_id: sandbox_id.clone(),
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );
    assert_eq!(
        client
            .call(&TaskRpcRequest::CriRemovePodSandbox {
                pod_sandbox_id: sandbox_id.clone(),
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );
    assert_eq!(
        client
            .call(&TaskRpcRequest::CriRemoveImage {
                image: CriImageSpec {
                    image: "busybox:1.36".into(),
                    annotations: BTreeMap::new(),
                },
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );

    // Verify clean removal
    match client
        .call(&TaskRpcRequest::CriListImages { filter: None })
        .unwrap()
        .result
    {
        Some(TaskRpcResult::CriListImages(l)) => assert!(l.images.is_empty()),
        other => panic!("unexpected CriListImages after remove: {other:?}"),
    }

    // Clean shutdown
    assert_eq!(
        client
            .call(&TaskRpcRequest::Shutdown {
                id: "cri".into(),
                now: true,
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );
    handle.join().unwrap();
}

#[test]
fn zap_cri_opcodes_roundtrip_and_cli_accepts_zap_unix_scheme() {
    for raw in 32u16..=50u16 {
        let op = ZapOpcode::try_from(raw).expect("CRI opcode must decode");
        assert_eq!(op.as_u16(), raw);
    }
    assert!(ZapOpcode::try_from(31).is_err());
    assert!(ZapOpcode::try_from(51).is_err());

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("cli-cri.sock");
    let zap_uri = format_zap_unix_address(&sock_path);

    let mut child = Command::new(bin())
        .arg("--simulate")
        .arg("--state-dir")
        .arg(tmp.path())
        .arg("serve")
        .arg("--socket")
        .arg(&zap_uri)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut client = loop {
        if let Ok(c) = ZapUnixClient::connect_address(&zap_uri) {
            break c;
        }
        assert!(Instant::now() < deadline, "hanzo-container serve did not bind {zap_uri}");
        std::thread::sleep(Duration::from_millis(20));
    };

    // Also verify a second concurrent connection works while `client` stays open.
    let mut client2 = ZapUnixClient::connect_address(&zap_uri).unwrap();
    let v1 = client
        .call(&TaskRpcRequest::CriVersion {
            version: CRI_API_VERSION.into(),
        })
        .unwrap();
    let v2 = client2
        .call(&TaskRpcRequest::CriStatus { verbose: false })
        .unwrap();
    assert_eq!(v1.code, RpcCode::Ok);
    assert_eq!(v2.code, RpcCode::Ok);

    drop(client2);
    let _ = client.call(&TaskRpcRequest::Shutdown {
        id: "cli".into(),
        now: true,
    });
    let status = child.wait().unwrap();
    assert!(status.success(), "hanzo-container serve exited with {status}");
}
