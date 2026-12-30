//! End-to-end CLI & daemon integration tests for `hanzo-container`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;

use hanzo_container::oci::{
    OciLinux, OciMount, OciNamespace, OciProcess, OciRoot, OciSpec, CRI_CONTAINER_TYPE,
    CRI_SANDBOX_ID,
};
use hanzo_container::{
    derive_socket_path, CreateParams, RpcCode, StdioSpec, TaskRpcRequest, TaskRpcResult,
    TaskStatus, ZapUnixClient,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_hanzo-container")
}

fn write_bundle(dir: &Path, spec: &OciSpec) {
    std::fs::create_dir_all(dir.join("rootfs")).unwrap();
    std::fs::write(
        dir.join("config.json"),
        serde_json::to_vec_pretty(spec).unwrap(),
    )
    .unwrap();
}

fn valid_sandbox_spec() -> OciSpec {
    let mut annotations = BTreeMap::new();
    annotations.insert(CRI_CONTAINER_TYPE.into(), "sandbox".into());
    annotations.insert(
        "io.katacontainers.config.hypervisor.kernel".into(),
        "/tmp/untrusted".into(),
    );
    OciSpec {
        oci_version: "1.1.0".into(),
        hostname: Some("k8s-pod-demo".into()),
        root: Some(OciRoot {
            path: "rootfs".into(),
            readonly: true,
        }),
        process: Some(OciProcess {
            args: vec!["/pause".into()],
            cwd: "/".into(),
            no_new_privileges: true,
            ..Default::default()
        }),
        mounts: vec![OciMount {
            destination: "/workspace".into(),
            mount_type: "virtiofs".into(),
            source: "/var/lib/hanzo/disks/pvc-123".into(),
            options: vec!["rw".into()],
        }],
        linux: Some(OciLinux {
            namespaces: vec![
                OciNamespace {
                    ns_type: "pid".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "ipc".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "network".into(),
                    path: Some("/var/run/netns/cni-int-test".into()),
                },
            ],
            ..Default::default()
        }),
        annotations,
    }
}

#[test]
fn cli_version_and_capabilities_emit_expected_contract() {
    let ver = Command::new(bin()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_str.contains("hanzo-container"));
    assert!(ver_str.contains("hanzo-vm"));

    let caps = Command::new(bin()).arg("capabilities").output().unwrap();
    assert!(caps.status.success());
    let json: serde_json::Value = serde_json::from_slice(&caps.stdout).unwrap();
    assert_eq!(json["runtime"], "hanzo-vm");
    assert_eq!(json["runtime_type"], "hanzo-vm");
    assert_eq!(json["protocol"], "zap-v1");
    assert_eq!(json["transport"], "zap+unix");
    assert_eq!(json["guest_transport"], "zap+vsock");
    assert_eq!(
        json["containerd_discovery_symlink"],
        "hanzo-vm -> hanzo-container"
    );
    assert_eq!(json["hip_1146"]["cri_sandbox"], true);
    assert_eq!(json["hip_1146"]["guest_seccomp"], true);
    assert_eq!(json["hip_1146"]["measured_boot"], true);
    assert_eq!(json["hip_1146"]["aes256_gcm_s3_suspend"], true);
}

#[test]
fn cli_validate_accepts_clean_bundle_and_rejects_docker_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let ok_dir = tmp.path().join("ok-bundle");
    write_bundle(&ok_dir, &valid_sandbox_spec());

    let out = Command::new(bin())
        .args(["validate", ok_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["role"], "sandbox");
    assert_eq!(plan["stripped_annotations"].as_array().unwrap().len(), 1);

    // Now add a forbidden docker.sock bind mount
    let bad_dir = tmp.path().join("bad-bundle");
    let mut bad_spec = valid_sandbox_spec();
    bad_spec.mounts.push(OciMount {
        destination: "/var/run/docker.sock".into(),
        mount_type: "bind".into(),
        source: "/var/run/docker.sock".into(),
        options: vec!["bind".into(), "rw".into()],
    });
    write_bundle(&bad_dir, &bad_spec);

    let bad_out = Command::new(bin())
        .args(["validate", bad_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("HIP-1146"));
}

#[test]
fn cli_start_daemon_serves_multi_container_pod_and_delete_cleans_up() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let sb_bundle = tmp.path().join("sb-bundle");
    let app_bundle = tmp.path().join("app-bundle");

    write_bundle(&sb_bundle, &valid_sandbox_spec());

    let mut app_annotations = BTreeMap::new();
    app_annotations.insert(CRI_CONTAINER_TYPE.into(), "container".into());
    app_annotations.insert(CRI_SANDBOX_ID.into(), "pod-live-1".into());
    let app_spec = OciSpec {
        oci_version: "1.1.0".into(),
        root: Some(OciRoot {
            path: "rootfs".into(),
            readonly: true,
        }),
        process: Some(OciProcess {
            args: vec!["/bin/sh".into(), "-c".into(), "echo hello".into()],
            cwd: "/workspace".into(),
            no_new_privileges: true,
            ..Default::default()
        }),
        linux: Some(OciLinux {
            namespaces: vec![
                OciNamespace {
                    ns_type: "pid".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "ipc".into(),
                    path: None,
                },
            ],
            ..Default::default()
        }),
        annotations: app_annotations,
        ..Default::default()
    };
    write_bundle(&app_bundle, &app_spec);

    // 1. Start runtime daemon via containerd v2 `start` contract
    let start_out = Command::new(bin())
        .args([
            "--namespace",
            "k8s.io",
            "--id",
            "pod-live-1",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--simulate",
            "start",
        ])
        .output()
        .unwrap();
    assert!(
        start_out.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );
    let addr = String::from_utf8_lossy(&start_out.stdout).to_string();
    assert!(addr.starts_with("zap+unix://"), "got addr: {addr}");

    let sock_path = derive_socket_path(&state_dir, "k8s.io", "pod-live-1");
    assert!(sock_path.exists());

    // 1b. Non-ZAP1 frames (legacy length-prefixed JSON and old ZAP\x01 header) must be rejected cleanly
    for bad in [
        b"\x00\x00\x00\x0d{\"legacy\":1}".as_slice(),
        b"ZAP\x01\x00\x01\x00\x10\x00\x00\x00\x01\x00\x00\x00\x01x".as_slice(),
    ] {
        let mut raw = UnixStream::connect(&sock_path).unwrap();
        raw.write_all(bad).unwrap();
        let _ = raw.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        match raw.read_to_end(&mut resp) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("unexpected error reading rejected non-ZAP1 stream: {e}"),
        }
        assert!(resp.is_empty(), "daemon must reject non-ZAP1 frames cleanly");
    }

    // 2. Drive pod sandbox + workload container over native ZAP (`zap+unix://`) RPC
    {
        let mut client = ZapUnixClient::connect_address(&addr).unwrap();
        assert_eq!(
            client
                .call(&TaskRpcRequest::Create(CreateParams {
                    id: "pod-live-1".into(),
                    bundle: sb_bundle,
                    stdio: StdioSpec::default(),
                    restore_snapshot_dir: None,
                    restore_checkpoint_path: None,
                    sealing_key: None,
                }))
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Start {
                    id: "pod-live-1".into(),
                    exec_id: String::new(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Create(CreateParams {
                    id: "app-1".into(),
                    bundle: app_bundle,
                    stdio: StdioSpec::default(),
                    restore_snapshot_dir: None,
                    restore_checkpoint_path: None,
                    sealing_key: None,
                }))
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Start {
                    id: "app-1".into(),
                    exec_id: String::new(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        match client
            .call(&TaskRpcRequest::State {
                id: "app-1".into(),
                exec_id: String::new(),
            })
            .unwrap()
            .result
            .unwrap()
        {
            TaskRpcResult::State(st) => assert_eq!(st.status, TaskStatus::Running),
            other => panic!("unexpected state: {other:?}"),
        }
    }

    // An attached workload must block sandbox deletion without forcing shutdown.
    let delete = || delete_runtime(&state_dir, "pod-live-1");
    let refused = delete();
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Delete"));
    assert!(sock_path.with_extension("sock.owner").exists());
    let mut client = ZapUnixClient::connect(&sock_path).unwrap();
    for request in [
        TaskRpcRequest::Kill {
            id: "app-1".into(),
            exec_id: String::new(),
            signal: 9,
            all: true,
        },
        TaskRpcRequest::Wait {
            id: "app-1".into(),
            exec_id: String::new(),
        },
        TaskRpcRequest::Delete {
            id: "app-1".into(),
            exec_id: String::new(),
        },
    ] {
        assert_eq!(client.call(&request).unwrap().code, RpcCode::Ok);
    }
    drop(client);

    let del_out = delete();
    assert!(del_out.status.success());
    let exit: serde_json::Value = serde_json::from_slice(&del_out.stdout).unwrap();
    assert_eq!(exit["exit_status"], 137);
    assert!(!sock_path.exists());
    assert!(!sock_path.with_extension("sock.owner").exists());
    assert!(delete().status.success());
}

fn delete_runtime(state: &Path, id: &str) -> std::process::Output {
    Command::new(bin())
        .args(["--id", id, "--state-dir"])
        .arg(state)
        .arg("delete")
        .output()
        .unwrap()
}

#[test]
fn cli_delete_reports_refused_shutdown_and_unresolved_owner() {
    let dir = tempfile::tempdir().unwrap();
    let path = derive_socket_path(dir.path(), "k8s.io", "owner");
    let start = Command::new(bin())
        .args(["--id", "owner", "--state-dir"])
        .arg(dir.path())
        .args(["--simulate", "start"])
        .output()
        .unwrap();
    assert!(start.status.success());
    let mut client = ZapUnixClient::connect(&path).unwrap();
    for id in ["owner", "other"] {
        let bundle = dir.path().join(id);
        write_bundle(&bundle, &valid_sandbox_spec());
        let create = TaskRpcRequest::Create(CreateParams {
            id: id.into(),
            bundle,
            stdio: StdioSpec::default(),
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        });
        assert_eq!(client.call(&create).unwrap().code, RpcCode::Ok);
    }

    // Deleting the unstarted owner is valid, shutting down the other pod is not.
    let refused = delete_runtime(dir.path(), "owner");
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Shutdown"));
    let other = TaskRpcRequest::State {
        id: "other".into(),
        exec_id: String::new(),
    };
    assert_eq!(client.call(&other).unwrap().code, RpcCode::Ok);
    let force = TaskRpcRequest::Shutdown {
        id: "other".into(),
        now: true,
    };
    assert_eq!(client.call(&force).unwrap().code, RpcCode::Ok);
    assert!(!path.exists());
    let unresolved = delete_runtime(dir.path(), "owner");
    assert!(!unresolved.status.success());
    assert!(unresolved.stdout.is_empty());
    assert!(path.with_extension("sock.owner").exists());
}

#[test]
fn cli_start_acknowledges_only_its_own_listener_and_allows_clean_restart() {
    let dir = tempfile::tempdir().unwrap();
    let start = || {
        Command::new(bin())
            .args(["--id", "owner", "--state-dir"])
            .arg(dir.path())
            .args(["--simulate", "start"])
            .output()
            .unwrap()
    };
    let path = derive_socket_path(dir.path(), "k8s.io", "owner");
    for _ in 0..2 {
        assert!(start().status.success());
        let duplicate = start();
        assert!(!duplicate.status.success());
        assert!(duplicate.stdout.is_empty());
        let mut client = ZapUnixClient::connect(&path).unwrap();
        let response = client
            .call(&TaskRpcRequest::Shutdown {
                id: "owner".into(),
                now: false,
            })
            .unwrap();
        assert_eq!(response.code, RpcCode::Ok);
        assert!(!path.exists());
    }
}

#[test]
fn cli_serve_listen_without_tls_certs_fails_closed() {
    let out = Command::new(bin())
        .args(["serve", "--listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--tls-cert") && stderr.contains("ML-KEM-1024"),
        "unexpected stderr: {stderr}"
    );

    let tmp = tempfile::tempdir().unwrap();
    let cert = tmp.path().join("srv.crt");
    let key = tmp.path().join("srv.key");
    std::fs::write(&cert, "dummy").unwrap();
    std::fs::write(&key, "dummy").unwrap();
    let no_ca_out = Command::new(bin())
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--tls-cert",
            cert.to_str().unwrap(),
            "--tls-key",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_ca_out.status.success());
    let no_ca_stderr = String::from_utf8_lossy(&no_ca_out.stderr);
    assert!(
        no_ca_stderr.contains("--tls-client-ca") && no_ca_stderr.contains("ML-KEM-1024"),
        "unexpected stderr without --tls-client-ca: {no_ca_stderr}"
    );
}
