//! End-to-end native binary ZAP CRI (`RuntimeService` + `ImageService`) tests.
//!
//! Exercises all 19 Kubelet CRI operations over real `ZAP1` binary framing on
//! `zap+unix://` (zero `ttrpc`, zero `protobuf`, zero `containerd`), plus real
//! OCI Distribution v2 pulls (Bearer auth + multi-arch index + whiteouts + image
//! defaults + K8s bind mounts) and CNI plugin chaining (`ADD` + reverse `DEL`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use flate2::write::GzEncoder;
use flate2::Compression;
use hanzo_container::cri::oci::{current_oci_arch, parse_image_ref};
use hanzo_container::runtime::GuestProcessHandle;
use hanzo_container::{
    bind_unix_socket, format_zap_unix_address, load_pq_tls_server_config, serve_zap_unix_listener,
    CniManager, CriAuthConfig, CriContainerConfig, CriContainerFilter, CriContainerMetadata,
    CriContainerState, CriImageFilter, CriImageSpec, CriKeyValue, CriLinuxContainerConfig,
    CriLinuxPodSandboxConfig, CriLinuxResources, CriMount, CriPodSandboxConfig,
    CriPodSandboxFilter, CriPodSandboxMetadata, CriPodSandboxState, CriService, MicroVmInstance,
    OciSpec, ProcessPlan, RpcCode, RuntimeConfig, RuntimeManager, SandboxHypervisor, StdioSpec,
    TaskRpcRequest, TaskRpcResult, TaskService, VmAssets, VmPlan, ZapOpcode,
    ZapUnixClient, CRI_API_VERSION, CRI_RUNTIME_API_VERSION, RUNTIME_TYPE,
};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use rustls::{ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_hanzo-container")
}

fn simulated_runtime(state_dir: &std::path::Path) -> Arc<RuntimeManager> {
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
    Arc::new(RuntimeManager::simulated(cfg))
}

fn simulated_service(state_dir: &std::path::Path) -> Arc<TaskService> {
    Arc::new(TaskService::with_state_dir(
        simulated_runtime(state_dir),
        state_dir.to_path_buf(),
    ))
}

fn build_gzip_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (path, data) in entries {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, *path, *data).unwrap();
        }
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).unwrap();
    gz.finish().unwrap()
}

fn shared_pq_tls_server_config() -> Arc<rustls::ServerConfig> {
    static PQ_TLS: std::sync::OnceLock<(tempfile::TempDir, Arc<rustls::ServerConfig>)> =
        std::sync::OnceLock::new();
    Arc::clone(
        &PQ_TLS
            .get_or_init(|| {
                let dir = tempfile::tempdir().unwrap();
                let mut ca_params = CertificateParams::default();
                ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                ca_params.distinguished_name = DistinguishedName::new();
                ca_params
                    .distinguished_name
                    .push(DnType::CommonName, "Hanzo PQ CRI Test CA");
                let ca_key = KeyPair::generate().unwrap();
                let ca_cert = ca_params.self_signed(&ca_key).unwrap();

                let mut srv_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
                srv_params.distinguished_name = DistinguishedName::new();
                srv_params
                    .distinguished_name
                    .push(DnType::CommonName, "localhost");
                let srv_key = KeyPair::generate().unwrap();
                let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

                let ca_pem_path = dir.path().join("pq-ca.crt");
                let srv_cert_path = dir.path().join("pq-srv.crt");
                let srv_key_path = dir.path().join("pq-srv.key");
                fs::write(&ca_pem_path, ca_cert.pem()).unwrap();
                fs::write(
                    &srv_cert_path,
                    format!("{}{}", srv_cert.pem(), ca_cert.pem()),
                )
                .unwrap();
                fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();
                std::env::set_var("HANZO_PQ_CA_CERT", &ca_pem_path);

                let tls_cfg =
                    load_pq_tls_server_config(&srv_cert_path, &srv_key_path, None).unwrap();
                (dir, tls_cfg)
            })
            .1,
    )
}

#[test]
fn zap_cri_full_20_method_lifecycle_over_unix_socket() {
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
            assert_eq!(s.info.get("reopen_container_log").unwrap(), "v1");
            assert!(s
                .conditions
                .iter()
                .any(|c| c.condition_type == "RuntimeReady" && c.status));
            assert!(s
                .conditions
                .iter()
                .any(|c| c.condition_type == "NetworkReady" && c.status));
            assert_eq!(
                s.info.get("runtime").map(String::as_str),
                Some(RUNTIME_TYPE)
            );
        }
        other => panic!("unexpected CriStatus result: {other:?}"),
    }

    // 3. CriPullImage (explicit offline oci-local://) + CriListImages + CriImageStatus + CriImageFsInfo
    let pull_resp = client
        .call(&TaskRpcRequest::CriPullImage {
            image: CriImageSpec {
                image: "oci-local://busybox:1.36".into(),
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
            assert_eq!(
                l.images[0].repo_tags,
                vec!["docker.io/library/busybox:1.36"]
            );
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
                    security_context: None,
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
    // A simulated backend must not acknowledge a writer swap. Verify a
    // real framed rejection without breaking subsequent RPCs on this socket.
    let reopen = client
        .call(&TaskRpcRequest::CriReopenContainerLog {
            container_id: container_id.clone(),
        })
        .unwrap();
    assert_ne!(reopen.code, RpcCode::Ok);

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

    // A simulated long-running exec has no exit outcome. An RPC error
    // must not be confused with a successful probe or a completed failure.
    let unfinished = client
        .call(&TaskRpcRequest::CriExecSync {
            container_id: container_id.clone(),
            cmd: vec!["sleep".into(), "60".into()],
            timeout: 1,
        })
        .unwrap();
    assert_ne!(unfinished.code, RpcCode::Ok);
    assert!(unfinished.result.is_none());
    assert_eq!(svc.runtime().pids(&container_id).unwrap().len(), 1);
    let exec_files = std::fs::read_dir(tmp.path().join("cri/exec")).unwrap();
    assert_eq!(exec_files.count(), 0);

    let failed = client
        .call(&TaskRpcRequest::CriExecSync {
            container_id: container_id.clone(),
            cmd: vec!["false".into()],
            timeout: 1,
        })
        .unwrap();
    assert_eq!(failed.code, RpcCode::Ok);
    match failed.result {
        Some(TaskRpcResult::CriExecSync(r)) => assert_eq!(r.exit_code, 1),
        other => panic!("expected a completed probe failure, got {other:?}"),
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

    match client
        .call(&TaskRpcRequest::CriListImages { filter: None })
        .unwrap()
        .result
    {
        Some(TaskRpcResult::CriListImages(l)) => assert!(l.images.is_empty()),
        other => panic!("unexpected CriListImages after remove: {other:?}"),
    }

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
fn zap_cri_real_oci_pull_whiteout_defaults_and_mounts_e2e() {
    let layer1 = build_gzip_tar(&[
        ("app/config.yaml", b"mode: old\n"),
        ("app/deleted.txt", b"must-vanish\n"),
        ("bin/demo", b"#!/bin/sh\necho ok\n"),
    ]);
    let layer1_dig = format!("sha256:{:x}", Sha256::digest(&layer1));

    let layer2 = build_gzip_tar(&[
        ("app/config.yaml", b"mode: live\n"),
        ("app/.wh.deleted.txt", b""),
    ]);
    let layer2_dig = format!("sha256:{:x}", Sha256::digest(&layer2));

    let arch = current_oci_arch();
    let cfg_bytes = serde_json::to_vec(&serde_json::json!({
        "architecture": arch,
        "os": "linux",
        "config": {
            "Entrypoint": ["/bin/demo"],
            "Cmd": ["--port", "8080"],
            "Env": ["PATH=/bin:/usr/bin", "APP_MODE=from-image", "KEEP=yes"],
            "WorkingDir": "/app",
            "User": "1001:1001"
        }
    }))
    .unwrap();
    let cfg_dig = format!("sha256:{:x}", Sha256::digest(&cfg_bytes));

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_dig,
            "size": cfg_bytes.len()
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer1_dig,
                "size": layer1.len()
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer2_dig,
                "size": layer2.len()
            }
        ]
    }))
    .unwrap();
    let manifest_dig = format!("sha256:{:x}", Sha256::digest(&manifest_bytes));

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_dig,
            "size": manifest_bytes.len(),
            "platform": { "architecture": arch, "os": "linux" }
        }]
    }))
    .unwrap();
    let index_dig = format!("sha256:{:x}", Sha256::digest(&index_bytes));

    // Production (`not(test)`) library build rejects ALL plaintext http:// OCI references,
    // including loopback http://127.0.0.1!
    assert!(parse_image_ref("http://127.0.0.1:5000/hanzo/api:v2").is_err());
    assert!(parse_image_ref("http://oci.hanzo.ai/hanzo/api:v2").is_err());
    assert_eq!(
        parse_image_ref("127.0.0.1:5000/hanzo/api:v2").unwrap().scheme,
        "https"
    );

    let tmp = tempfile::tempdir().unwrap();
    let tls_cfg = shared_pq_tls_server_config();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_port = listener.local_addr().unwrap().port();
    let token_val = "cri-e2e-bearer-tok";
    let expected_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("z:pass123")
    );

    let m_dig = manifest_dig.clone();
    let c_dig = cfg_dig.clone();
    let l1_d = layer1_dig.clone();
    let l2_d = layer2_dig.clone();

    let reg_thread = std::thread::spawn(move || {
        let mut first_layer_gets = 0;
        let mut second_layer_gets = 0;
        for tcp in listener.incoming().flatten() {
            let conn = ServerConnection::new(Arc::clone(&tls_cfg)).unwrap();
            let mut s = StreamOwned::new(conn, tcp);
            let mut req_buf = Vec::new();
            let mut byte = [0u8; 1];
            while s.read(&mut byte).unwrap_or(0) == 1 {
                req_buf.push(byte[0]);
                if req_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            if req_buf.is_empty() {
                continue;
            }
            assert_eq!(
                s.conn.negotiated_key_exchange_group().map(|g| g.name()),
                Some(rustls::NamedGroup::MLKEM1024)
            );
            let req_text = String::from_utf8_lossy(&req_buf);
            let mut lines = req_text.lines();
            let req_line = lines.next().unwrap_or("");
            let path = req_line.split_whitespace().nth(1).unwrap_or("");
            let mut auth_hdr = String::new();
            for line in lines {
                if line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("authorization") {
                        auth_hdr = v.trim().to_string();
                    }
                }
            }
            if path.starts_with("/auth/token") {
                assert_eq!(auth_hdr, expected_basic);
                let body = format!(r#"{{"access_token":"{token_val}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                continue;
            }
            if auth_hdr != format!("Bearer {token_val}") {
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"https://localhost:{reg_port}/auth/token\",service=\"test-reg\",scope=\"repository:hanzo/api:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                continue;
            }
            let (ct, body): (&str, &[u8]) = if path == "/v2/hanzo/api/manifests/v2" {
                ("application/vnd.oci.image.index.v1+json", &index_bytes)
            } else if path == format!("/v2/hanzo/api/manifests/{m_dig}") {
                (
                    "application/vnd.oci.image.manifest.v1+json",
                    &manifest_bytes,
                )
            } else if path == format!("/v2/hanzo/api/blobs/{c_dig}") {
                ("application/vnd.oci.image.config.v1+json", &cfg_bytes)
            } else if path == format!("/v2/hanzo/api/blobs/{l1_d}") {
                first_layer_gets += 1;
                ("application/vnd.oci.image.layer.v1.tar+gzip", &layer1)
            } else if path == format!("/v2/hanzo/api/blobs/{l2_d}") {
                second_layer_gets += 1;
                if second_layer_gets == 1 {
                    s.write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                    let _ = s.flush();
                    continue;
                }
                ("application/vnd.oci.image.layer.v1.tar+gzip", &layer2)
            } else {
                let _ = s.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = s.flush();
                continue;
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            if path == format!("/v2/hanzo/api/blobs/{l2_d}") && second_layer_gets == 2 {
                // Drop a successful response mid-stream, after the 502 retry.
                s.write_all(&body[..body.len() / 2]).unwrap();
                let _ = s.flush();
                continue;
            }
            let _ = s.write_all(body);
            let _ = s.flush();
            if first_layer_gets == 1 && second_layer_gets == 3 {
                break;
            }
        }
    });

    let host_data = tmp.path().join("host-vol");
    fs::create_dir_all(&host_data).unwrap();

    let cri = CriService::with_cni(
        simulated_runtime(tmp.path()),
        tmp.path().to_path_buf(),
        CniManager::new(
            tmp.path().join("no-cni"),
            Vec::new(),
            tmp.path().join("netns"),
            tmp.path().join("records"),
        ),
    );

    // Plaintext http:// image ref is rejected by CriService::pull_image
    assert!(cri
        .pull_image(
            CriImageSpec {
                image: format!("http://localhost:{reg_port}/hanzo/api:v2"),
                annotations: BTreeMap::new(),
            },
            None,
            None,
        )
        .is_err());

    let img_ref_str = format!("localhost:{reg_port}/hanzo/api:v2");
    let pulled = cri
        .pull_image(
            CriImageSpec {
                image: img_ref_str.clone(),
                annotations: BTreeMap::new(),
            },
            Some(CriAuthConfig {
                username: "z".into(),
                password: "pass123".into(),
                ..Default::default()
            }),
            None,
        )
        .unwrap();
    reg_thread.join().unwrap();

    let pulled_id = match pulled {
        TaskRpcResult::CriPullImage(r) => r.image_ref,
        other => panic!("unexpected pull result: {other:?}"),
    };
    assert_eq!(pulled_id, cfg_dig);

    // Both top-level OCI Image Index digest and child manifest digest must be cached in repo_digests
    // so subsequent pulls by `@index_dig` or `:v2@index_dig` hit the cache with zero network traffic,
    // while `:v2@<different_sha256>` does NOT false-match the stale tag!
    let cached_by_index = cri
        .pull_image(
            CriImageSpec {
                image: format!("localhost:{reg_port}/hanzo/api:v2@{index_dig}"),
                annotations: BTreeMap::new(),
            },
            None,
            None,
        )
        .unwrap();
    match cached_by_index {
        TaskRpcResult::CriPullImage(r) => assert_eq!(r.image_ref, cfg_dig),
        other => panic!("unexpected cached index pull result: {other:?}"),
    }

    let stale_check = cri
        .image_status(
            CriImageSpec {
                image: format!(
                    "localhost:{reg_port}/hanzo/api:v2@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                ),
                annotations: BTreeMap::new(),
            },
            false,
        )
        .unwrap();
    match stale_check {
        TaskRpcResult::CriImageStatus(st) => assert!(
            st.image.is_none(),
            "stale :v2 tag must not match a different @sha256 digest"
        ),
        other => panic!("unexpected status result: {other:?}"),
    }

    let sb_id = match cri
        .run_pod_sandbox(
            CriPodSandboxConfig {
                metadata: CriPodSandboxMetadata {
                    name: "api-pod".into(),
                    uid: "u-api".into(),
                    namespace: "default".into(),
                    attempt: 0,
                },
                ..Default::default()
            },
            RUNTIME_TYPE.into(),
        )
        .unwrap()
    {
        TaskRpcResult::CriRunPodSandbox(r) => r.pod_sandbox_id,
        other => panic!("unexpected sandbox result: {other:?}"),
    };

    // Create container omitting command/args/working_dir so OCI image defaults apply,
    // overriding APP_MODE env and attaching a K8s bind mount.
    let ctr_id = match cri
        .create_container(
            sb_id.clone(),
            CriContainerConfig {
                metadata: CriContainerMetadata {
                    name: "api".into(),
                    attempt: 0,
                },
                image: CriImageSpec {
                    image: img_ref_str,
                    annotations: BTreeMap::new(),
                },
                envs: vec![CriKeyValue {
                    key: "APP_MODE".into(),
                    value: "from-pod".into(),
                }],
                mounts: vec![CriMount {
                    container_path: "/data".into(),
                    host_path: host_data.display().to_string(),
                    readonly: true,
                }],
                ..Default::default()
            },
            None,
        )
        .unwrap()
    {
        TaskRpcResult::CriCreateContainer(r) => r.container_id,
        other => panic!("unexpected create container result: {other:?}"),
    };

    let bundle_dir = cri.container_bundle_dir(&ctr_id).unwrap();
    // Verify container rootfs was populated from pulled OCI layers with whiteouts applied!
    assert_eq!(
        fs::read_to_string(bundle_dir.join("rootfs/app/config.yaml")).unwrap(),
        "mode: live\n"
    );
    assert!(!bundle_dir.join("rootfs/app/deleted.txt").exists());
    assert!(bundle_dir.join("rootfs/bin/demo").is_file());

    // Verify OCI config.json picked up image Entrypoint + Cmd + Env + WorkingDir + User + Mounts!
    let spec: OciSpec =
        serde_json::from_slice(&fs::read(bundle_dir.join("config.json")).unwrap()).unwrap();
    let proc = spec.process.unwrap();
    assert_eq!(proc.args, vec!["/bin/demo", "--port", "8080"]);
    assert_eq!(proc.cwd, "/app");
    assert_eq!(proc.user.uid, 1001);
    assert_eq!(proc.user.gid, 1001);
    assert!(proc.env.contains(&"KEEP=yes".to_string()));
    assert!(proc.env.contains(&"APP_MODE=from-pod".to_string()));
    assert!(!proc.env.contains(&"APP_MODE=from-image".to_string()));
    assert_eq!(spec.mounts.len(), 1);
    assert_eq!(spec.mounts[0].destination, "/data");
    assert_eq!(spec.mounts[0].source, host_data.display().to_string());
    assert!(spec.mounts[0].options.contains(&"ro".to_string()));

    cri.remove_pod_sandbox(&sb_id).unwrap();
}

#[cfg(unix)]
#[test]
fn zap_cri_cni_add_del_plugin_chain_and_pod_ip_e2e() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let conf_dir = tmp.path().join("cni-net.d");
    let bin_dir = tmp.path().join("cni-bin");
    let netns_dir = tmp.path().join("cni-netns");
    let trace_file = tmp.path().join("cni.trace");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let p1 = bin_dir.join("hanzo-bridge");
    fs::write(
        &p1,
        format!(
            "#!/bin/sh\nset -e\ncat > /dev/null\necho \"bridge:$CNI_COMMAND\" >> \"{}\"\nif [ \"$CNI_COMMAND\" = \"ADD\" ]; then\n  printf '{{\"cniVersion\":\"1.0.0\",\"ips\":[{{\"address\":\"10.42.1.23/24\",\"gateway\":\"10.42.1.1\"}},{{\"address\":\"fd00:42::23/64\"}}]}}'\nfi\n",
            trace_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&p1, fs::Permissions::from_mode(0o755)).unwrap();

    let p2 = bin_dir.join("hanzo-firewall");
    fs::write(
        &p2,
        format!(
            "#!/bin/sh\nset -e\nSTDIN=$(cat)\necho \"firewall:$CNI_COMMAND\" >> \"{}\"\nif [ \"$CNI_COMMAND\" = \"ADD\" ]; then\n  echo \"$STDIN\" | grep -q '\"prevResult\"'\n  printf '{{\"cniVersion\":\"1.0.0\",\"ips\":[{{\"address\":\"10.42.1.23/24\",\"gateway\":\"10.42.1.1\"}},{{\"address\":\"fd00:42::23/64\"}}]}}'\nfi\n",
            trace_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&p2, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        conf_dir.join("10-hanzo.conflist"),
        serde_json::to_vec(&serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "hanzo-cluster",
            "plugins": [
                { "type": "hanzo-bridge", "bridge": "cni0" },
                { "type": "hanzo-firewall" }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let cri = CriService::with_cni(
        simulated_runtime(tmp.path()),
        tmp.path().to_path_buf(),
        CniManager::new(
            conf_dir,
            vec![bin_dir],
            netns_dir,
            tmp.path().join("records"),
        ),
    );

    let sb_id = match cri
        .run_pod_sandbox(
            CriPodSandboxConfig {
                metadata: CriPodSandboxMetadata {
                    name: "net-pod".into(),
                    uid: "uid-net".into(),
                    namespace: "kube-system".into(),
                    attempt: 0,
                },
                ..Default::default()
            },
            RUNTIME_TYPE.into(),
        )
        .unwrap()
    {
        TaskRpcResult::CriRunPodSandbox(r) => r.pod_sandbox_id,
        other => panic!("unexpected sandbox result: {other:?}"),
    };

    match cri.pod_sandbox_status(&sb_id, false).unwrap() {
        TaskRpcResult::CriPodSandboxStatus(st) => {
            assert_eq!(st.status.network.ip, "10.42.1.23");
            assert_eq!(st.status.network.additional_ips, vec!["fd00:42::23"]);
        }
        other => panic!("unexpected sandbox status: {other:?}"),
    }

    cri.stop_pod_sandbox(&sb_id).unwrap();
    cri.remove_pod_sandbox(&sb_id).unwrap();

    // Also verify host_network=true skips CNI completely.
    let host_sb = match cri
        .run_pod_sandbox(
            CriPodSandboxConfig {
                metadata: CriPodSandboxMetadata {
                    name: "host-pod".into(),
                    uid: "uid-host".into(),
                    namespace: "kube-system".into(),
                    attempt: 0,
                },
                linux: Some(CriLinuxPodSandboxConfig {
                    host_network: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            RUNTIME_TYPE.into(),
        )
        .unwrap()
    {
        TaskRpcResult::CriRunPodSandbox(r) => r.pod_sandbox_id,
        other => panic!("unexpected host sandbox result: {other:?}"),
    };
    match cri.pod_sandbox_status(&host_sb, false).unwrap() {
        TaskRpcResult::CriPodSandboxStatus(st) => assert!(st.status.network.ip.is_empty()),
        other => panic!("unexpected host sandbox status: {other:?}"),
    }
    cri.remove_pod_sandbox(&host_sb).unwrap();

    let events: Vec<String> = fs::read_to_string(&trace_file)
        .unwrap()
        .lines()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        events,
        vec!["bridge:ADD", "firewall:ADD", "firewall:DEL", "bridge:DEL",]
    );
}

#[test]
fn zap_cri_opcodes_roundtrip_and_cli_accepts_zap_unix_scheme() {
    for raw in 32u8..=51u8 {
        let op = ZapOpcode::try_from(raw).expect("CRI opcode must decode");
        assert_eq!(op.as_u8(), raw);
    }
    assert!(ZapOpcode::try_from(31u8).is_err());
    assert_eq!(
        ZapOpcode::try_from(51u8).unwrap(),
        ZapOpcode::CriReopenContainerLog
    );
    assert!(ZapOpcode::try_from(52u8).is_err());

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
        assert!(
            Instant::now() < deadline,
            "hanzo-container serve did not bind {zap_uri}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };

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
    assert!(
        status.success(),
        "hanzo-container serve exited with {status}"
    );
}

#[test]
fn slow_pull_image_never_blocks_concurrent_or_multiplexed_cri_rpcs() {
    use hanzo_container::{
        read_zap_response_frame, write_zap_request_frame, ZAP_UNIX_TRANSPORT,
    };
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};

    // Build a tiny valid OCI image served by a local HTTP server that holds the layer
    // response on a Condvar gate until all concurrent/multiplexed CRI RPCs finish.
    let slow_layer = build_gzip_tar(&[("etc/slow.txt", b"slow-image-ok\n")]);
    let slow_layer_dig = format!("sha256:{:x}", Sha256::digest(&slow_layer));
    let cfg_bytes = serde_json::to_vec(&serde_json::json!({
        "architecture": current_oci_arch(),
        "os": "linux",
        "config": {}
    }))
    .unwrap();
    let cfg_dig = format!("sha256:{:x}", Sha256::digest(&cfg_bytes));
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_dig,
            "size": cfg_bytes.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": slow_layer_dig,
            "size": slow_layer.len()
        }]
    }))
    .unwrap();

    let tls_cfg = shared_pq_tls_server_config();
    let reg_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let reg_port = reg_addr.port();
    let reg_stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&reg_stop);
    let pull_started = Arc::new(std::sync::Barrier::new(2));
    let srv_pull_started = Arc::clone(&pull_started);
    let release_pull = Arc::new((Mutex::new(false), Condvar::new()));
    let srv_release_pull = Arc::clone(&release_pull);
    let c_dig = cfg_dig.clone();
    let l_dig = slow_layer_dig.clone();
    let reg_thread = std::thread::spawn(move || {
        let mut conns = Vec::new();
        for stream in reg_listener.incoming().flatten() {
            if srv_stop.load(Ordering::Acquire) {
                break;
            }
            let tls_cfg = Arc::clone(&tls_cfg);
            let c_dig = c_dig.clone();
            let l_dig = l_dig.clone();
            let cfg = cfg_bytes.clone();
            let manifest = manifest_bytes.clone();
            let layer = slow_layer.clone();
            let started_barrier = Arc::clone(&srv_pull_started);
            let release_gate = Arc::clone(&srv_release_pull);
            conns.push(std::thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(tls_cfg) else {
                    return;
                };
                let mut s = StreamOwned::new(conn, stream);
                let mut req_buf = Vec::new();
                let mut byte = [0u8; 1];
                while s.read(&mut byte).unwrap_or(0) == 1 {
                    req_buf.push(byte[0]);
                    if req_buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if req_buf.is_empty() {
                    return;
                }
                let req_text = String::from_utf8_lossy(&req_buf);
                let req_line = req_text.lines().next().unwrap_or("");
                let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                let (ct, body): (&str, &[u8]) = if path == "/v2/hanzo/slow/manifests/v1" {
                    ("application/vnd.oci.image.manifest.v1+json", &manifest)
                } else if path == format!("/v2/hanzo/slow/blobs/{c_dig}") {
                    ("application/vnd.oci.image.config.v1+json", &cfg)
                } else if path == format!("/v2/hanzo/slow/blobs/{l_dig}") {
                    started_barrier.wait();
                    let (lock, cvar) = &*release_gate;
                    let mut released = lock.lock().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !*released {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let (guard, _) = cvar.wait_timeout(released, rem).unwrap();
                        released = guard;
                    }
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &layer)
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = s.flush();
                    return;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
                let _ = s.flush();
            }));
        }
        for h in conns {
            let _ = h.join();
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("cri-hol.sock");
    let listener = bind_unix_socket(&sock_path).unwrap();
    let svc = simulated_service(tmp.path());
    let server_svc = Arc::clone(&svc);
    let server = std::thread::spawn(move || serve_zap_unix_listener(listener, server_svc).unwrap());

    // Pre-cache a fast local image and create a sandbox so CreateContainer/StartContainer
    // can run while the slow OCI image pull is in flight.
    let mut setup_client = ZapUnixClient::connect(&sock_path).unwrap();
    assert_eq!(
        setup_client
            .call(&TaskRpcRequest::CriPullImage {
                image: CriImageSpec {
                    image: "oci-local://cached-app:1.0".into(),
                    annotations: BTreeMap::new(),
                },
                auth: None,
                sandbox_config: None,
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );
    let sb_id = match setup_client
        .call(&TaskRpcRequest::CriRunPodSandbox {
            config: CriPodSandboxConfig {
                metadata: CriPodSandboxMetadata {
                    name: "hol-pod".into(),
                    uid: "uid-hol".into(),
                    namespace: "default".into(),
                    attempt: 0,
                },
                ..Default::default()
            },
            runtime_handler: RUNTIME_TYPE.into(),
        })
        .unwrap()
        .result
    {
        Some(TaskRpcResult::CriRunPodSandbox(r)) => r.pod_sandbox_id,
        other => panic!("unexpected sandbox result: {other:?}"),
    };

    // Open ONE single persistent ZAP Unix socket and multiplex:
    //   req_id=1: gated CriPullImage (held mid-HTTP until req_id=2,3,4 return!)
    //   req_id=2: CriCreateContainer on the already-cached image
    //   req_id=3: CriStatus
    //   req_id=4: CriListPodSandbox
    let mut mux_stream = UnixStream::connect(&sock_path).unwrap();
    mux_stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let pull_req = TaskRpcRequest::CriPullImage {
        image: CriImageSpec {
            image: format!("localhost:{reg_port}/hanzo/slow:v1"),
            annotations: BTreeMap::new(),
        },
        auth: None,
        sandbox_config: None,
    };
    write_zap_request_frame(&mut mux_stream, ZAP_UNIX_TRANSPORT, 1, &pull_req).unwrap();

    // Synchronize until the server's CriPullImage worker is actively blocked inside the
    // HTTP layer download.
    pull_started.wait();

    // Now send 3 more requests on the EXACT SAME multiplexed connection AND also fire a
    // concurrent CriListPodSandbox on a second connection.
    let create_req = TaskRpcRequest::CriCreateContainer {
        pod_sandbox_id: sb_id.clone(),
        config: CriContainerConfig {
            metadata: CriContainerMetadata {
                name: "fast-ctr".into(),
                attempt: 0,
            },
            image: CriImageSpec {
                image: "cached-app:1.0".into(),
                annotations: BTreeMap::new(),
            },
            ..Default::default()
        },
        sandbox_config: None,
    };
    write_zap_request_frame(&mut mux_stream, ZAP_UNIX_TRANSPORT, 2, &create_req).unwrap();
    write_zap_request_frame(
        &mut mux_stream,
        ZAP_UNIX_TRANSPORT,
        3,
        &TaskRpcRequest::CriStatus { verbose: false },
    )
    .unwrap();
    write_zap_request_frame(
        &mut mux_stream,
        ZAP_UNIX_TRANSPORT,
        4,
        &TaskRpcRequest::CriListPodSandbox { filter: None },
    )
    .unwrap();

    // Verify a separate connection completes CriListPodSandbox while CriPullImage is held.
    let separate_resp = setup_client
        .call(&TaskRpcRequest::CriListPodSandbox { filter: None })
        .unwrap();
    assert_eq!(separate_resp.code, RpcCode::Ok);

    // Read the 3 fast responses from the SINGLE multiplexed stream WHILE req_id=1 is STILL
    // held at the Condvar gate — causally impossible if there were any head-of-line blocking!
    let mut seen_fast = std::collections::BTreeSet::new();
    let mut created_ctr_id = None;
    for _ in 0..3 {
        let (hdr, resp) = read_zap_response_frame(&mut mux_stream, ZAP_UNIX_TRANSPORT)
            .unwrap()
            .expect("expected fast multiplexed ZAP response while pull is held");
        assert_eq!(
            resp.code,
            RpcCode::Ok,
            "req_id={} failed: {:?}",
            hdr.request_id,
            resp.error
        );
        assert_ne!(
            hdr.request_id, 1,
            "pull req_id=1 must still be blocked until released"
        );
        seen_fast.insert(hdr.request_id);
        if hdr.request_id == 2 {
            if let Some(TaskRpcResult::CriCreateContainer(c)) = resp.result {
                created_ctr_id = Some(c.container_id);
            }
        }
    }
    assert_eq!(seen_fast, [2, 3, 4].into_iter().collect());
    assert!(created_ctr_id.is_some(), "CreateContainer did not return an ID");

    // Now release the gated HTTP layer response and read req_id=1's CriPullImage reply.
    {
        let (lock, cvar) = &*release_pull;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    let (pull_hdr, pull_resp) = read_zap_response_frame(&mut mux_stream, ZAP_UNIX_TRANSPORT)
        .unwrap()
        .expect("expected CriPullImage response after gate release");
    assert_eq!(pull_hdr.request_id, 1);
    assert_eq!(pull_resp.code, RpcCode::Ok, "pull failed: {:?}", pull_resp.error);

    // Clean shutdown.
    reg_stop.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(reg_addr);
    reg_thread.join().unwrap();

    drop(mux_stream);
    assert_eq!(
        setup_client
            .call(&TaskRpcRequest::Shutdown {
                id: "hol".into(),
                now: true,
            })
            .unwrap()
            .code,
        RpcCode::Ok
    );
    drop(setup_client);
    server.join().unwrap();
}

/// A backend whose next signal or status read panics, or whose processes have gone.
#[derive(Default)]
struct Faults {
    signal: AtomicBool,
    status: AtomicBool,
    gone: AtomicBool,
}

struct Faulty(Arc<Faults>);

struct Task {
    faults: Arc<Faults>,
    signalled: AtomicBool,
}

impl GuestProcessHandle for Task {
    fn pid(&self) -> u32 {
        4000
    }

    fn send_signal(&self, _signal: u32) -> anyhow::Result<()> {
        assert!(!self.faults.signal.swap(false, SeqCst), "signal fault");
        self.signalled.store(true, SeqCst);
        Ok(())
    }

    fn resize_pty(&self, _rows: u16, _cols: u16) -> anyhow::Result<()> {
        Ok(())
    }

    fn close_stdin(&self) -> anyhow::Result<()> {
        Ok(())
    }

    fn try_exit_status(&self) -> Option<(u32, u64)> {
        assert!(!self.faults.status.swap(false, SeqCst), "status fault");
        let over = self.signalled.load(SeqCst) || self.faults.gone.load(SeqCst);
        over.then_some((143, 1))
    }
}

impl MicroVmInstance for Faulty {
    fn start(&self) -> anyhow::Result<()> {
        Ok(())
    }

    fn wait_ready(&self) -> anyhow::Result<()> {
        Ok(())
    }

    fn pause(&self) -> anyhow::Result<()> {
        Ok(())
    }

    fn resume(&self) -> anyhow::Result<()> {
        Ok(())
    }

    fn snapshot(&self, _dir: &Path) -> anyhow::Result<bool> {
        Ok(false)
    }

    fn stop(&self) -> anyhow::Result<()> {
        Ok(())
    }

    fn spawn_process(
        &self,
        _process: &ProcessPlan,
        _stdio: &StdioSpec,
    ) -> anyhow::Result<Arc<dyn GuestProcessHandle>> {
        Ok(Arc::new(Task {
            faults: Arc::clone(&self.0),
            signalled: AtomicBool::new(false),
        }))
    }
}

impl SandboxHypervisor for Faulty {
    fn create_vm(
        &self,
        _plan: &VmPlan,
        _assets: &VmAssets,
        _restore_snapshot_dir: Option<&Path>,
    ) -> anyhow::Result<Arc<dyn MicroVmInstance>> {
        Ok(Arc::new(Faulty(Arc::clone(&self.0))))
    }
}

/// A served runtime on the faulty backend, with one running container.
struct Node {
    _tmp: tempfile::TempDir,
    faults: Arc<Faults>,
    svc: Arc<TaskService>,
    client: ZapUnixClient,
    server: std::thread::JoinHandle<()>,
    container: String,
}

impl Node {
    fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let faults = Arc::new(Faults::default());
        let config = RuntimeConfig {
            assets: VmAssets {
                kernel_path: tmp.path().join("sim-Image"),
                rootfs_image_path: tmp.path().join("sim-rootfs.ext4"),
                initrd_path: None,
                nbd_uri: None,
                verbose_console: false,
            },
            digest_cache_path: None,
            ..Default::default()
        };
        let runtime = Arc::new(RuntimeManager::new(
            config,
            Arc::new(Faulty(Arc::clone(&faults))),
        ));
        let svc = Arc::new(TaskService::with_state_dir(
            runtime,
            tmp.path().to_path_buf(),
        ));
        let sock = tmp.path().join("fault.sock");
        let listener = bind_unix_socket(&sock).unwrap();
        let server_svc = Arc::clone(&svc);
        let server =
            std::thread::spawn(move || serve_zap_unix_listener(listener, server_svc).unwrap());
        let address = format_zap_unix_address(&sock);
        let mut client = ZapUnixClient::connect_address(&address).unwrap();
        client.set_timeout(Duration::from_secs(10)).unwrap();

        let sandbox = client
            .call(&TaskRpcRequest::CriRunPodSandbox {
                config: CriPodSandboxConfig {
                    metadata: CriPodSandboxMetadata {
                        name: "fault".into(),
                        uid: "uid-fault".into(),
                        namespace: "default".into(),
                        attempt: 0,
                    },
                    ..Default::default()
                },
                runtime_handler: RUNTIME_TYPE.into(),
            })
            .unwrap();
        let pod_sandbox_id = match sandbox.result {
            Some(TaskRpcResult::CriRunPodSandbox(r)) => r.pod_sandbox_id,
            other => panic!("unexpected CriRunPodSandbox result: {other:?}"),
        };
        let pulled = client
            .call(&TaskRpcRequest::CriPullImage {
                image: CriImageSpec {
                    image: "oci-local://fault:1".into(),
                    ..Default::default()
                },
                auth: None,
                sandbox_config: None,
            })
            .unwrap();
        assert_eq!(pulled.code, RpcCode::Ok, "{:?}", pulled.error);
        let created = client
            .call(&TaskRpcRequest::CriCreateContainer {
                pod_sandbox_id,
                config: CriContainerConfig {
                    metadata: CriContainerMetadata {
                        name: "app".into(),
                        attempt: 0,
                    },
                    image: CriImageSpec {
                        image: "fault:1".into(),
                        ..Default::default()
                    },
                    command: vec!["/bin/sh".into()],
                    ..Default::default()
                },
                sandbox_config: None,
            })
            .unwrap();
        let container = match created.result {
            Some(TaskRpcResult::CriCreateContainer(c)) => c.container_id,
            other => panic!("unexpected CriCreateContainer result: {other:?}"),
        };
        let started = client
            .call(&TaskRpcRequest::CriStartContainer {
                container_id: container.clone(),
            })
            .unwrap();
        assert_eq!(started.code, RpcCode::Ok, "{:?}", started.error);

        Self {
            _tmp: tmp,
            faults,
            svc,
            client,
            server,
            container,
        }
    }

    fn stop(&mut self) -> RpcCode {
        let request = TaskRpcRequest::CriStopContainer {
            container_id: self.container.clone(),
            timeout: 1,
        };
        self.client.call(&request).unwrap().code
    }

    fn status(&mut self) -> (RpcCode, Option<(CriContainerState, i32)>) {
        let request = TaskRpcRequest::CriContainerStatus {
            container_id: self.container.clone(),
            verbose: false,
        };
        let response = self.client.call(&request).unwrap();
        let state = match response.result {
            Some(TaskRpcResult::CriContainerStatus(s)) => {
                Some((s.status.state, s.status.exit_code))
            }
            _ => None,
        };
        (response.code, state)
    }

    fn shutdown(mut self) {
        let request = TaskRpcRequest::Shutdown {
            id: "fault".into(),
            now: true,
        };
        assert_eq!(self.client.call(&request).unwrap().code, RpcCode::Ok);
        self.server.join().unwrap();
    }
}

#[test]
fn zap_cri_panic_fails_only_its_own_request() {
    let mut node = Node::start();

    // On a dispatch worker.
    node.faults.signal.store(true, SeqCst);
    assert_eq!(node.stop(), RpcCode::Internal);
    assert_eq!(node.stop(), RpcCode::Ok);

    // On the connection's own thread, while the task table is locked.
    node.faults.status.store(true, SeqCst);
    assert_eq!(node.status().0, RpcCode::Internal);
    assert_eq!(
        node.status(),
        (RpcCode::Ok, Some((CriContainerState::ContainerExited, 143)))
    );
    node.shutdown();
}

#[test]
fn zap_cri_stop_of_an_exited_container_succeeds() {
    let mut node = Node::start();
    node.faults.gone.store(true, SeqCst);
    assert_eq!(node.stop(), RpcCode::Ok);
    assert_eq!(
        node.status(),
        (RpcCode::Ok, Some((CriContainerState::ContainerExited, 143)))
    );
    node.shutdown();
}

#[test]
fn zap_cri_stop_succeeds_without_its_bundle() {
    let mut node = Node::start();
    let cri = node.svc.cri();
    let bundle = cri.container_bundle_dir(&node.container).unwrap();
    fs::remove_dir_all(bundle).unwrap();
    assert_eq!(node.stop(), RpcCode::Ok);
    node.shutdown();
}
