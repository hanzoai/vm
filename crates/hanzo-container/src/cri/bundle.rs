//! OCI runtime bundle (`config.json` + `rootfs/`) synthesis from CRI PodSandbox and Container configs.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};

use crate::cri::oci::OciImageConfig;
use crate::cri::types::{
    CriContainerConfig, CriKeyValue, CriLinuxResources, CriPodSandboxConfig,
};
use crate::oci::{
    OciCpu, OciLinux, OciMemory, OciMount, OciNamespace, OciProcess, OciResources, OciRoot,
    OciSpec, OciUser, CRI_CONTAINER_NAME, CRI_CONTAINER_TYPE, CRI_IMAGE_NAME, CRI_SANDBOX_ID,
    CRI_SANDBOX_NAME, CRI_SANDBOX_NAMESPACE, CRI_SANDBOX_UID,
};

pub(crate) fn is_host_network(config: &CriPodSandboxConfig) -> bool {
    if config
        .annotations
        .get("io.kubernetes.cri.host-network")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    config.linux.as_ref().is_some_and(|l| {
        l.host_network
            || l.net_namespace.trim() == "/proc/1/ns/net"
            || l.net_namespace.trim().eq_ignore_ascii_case("host")
    })
}

pub(crate) fn build_sandbox_oci_spec(
    name: &str,
    namespace: &str,
    config: &CriPodSandboxConfig,
    netns_override: Option<String>,
) -> OciSpec {
    let mut annotations = config.annotations.clone();
    annotations.insert(CRI_CONTAINER_TYPE.into(), "sandbox".into());
    annotations.insert(CRI_SANDBOX_NAME.into(), name.into());
    annotations.insert(CRI_SANDBOX_NAMESPACE.into(), namespace.into());

    let net_path = netns_override.or_else(|| {
        config
            .linux
            .as_ref()
            .map(|l| l.net_namespace.trim())
            .filter(|s| {
                !s.is_empty() && *s != "/proc/1/ns/net" && !s.eq_ignore_ascii_case("host")
            })
            .map(ToString::to_string)
    });

    let resources = config
        .linux
        .as_ref()
        .and_then(|l| l.resources.as_ref())
        .and_then(to_oci_resources);

    OciSpec {
        oci_version: "1.1.0".into(),
        hostname: Some(if config.hostname.is_empty() {
            name.to_string()
        } else {
            config.hostname.clone()
        }),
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
                    path: net_path,
                },
            ],
            resources,
            ..Default::default()
        }),
        annotations,
        ..Default::default()
    }
}

pub(crate) fn build_container_oci_spec(
    pod_sandbox_id: &str,
    sandbox_uid: Option<&str>,
    container_name: &str,
    config: &CriContainerConfig,
    image_cfg: Option<&OciImageConfig>,
    netns_override: Option<String>,
) -> OciSpec {
    let mut annotations = config.annotations.clone();
    annotations.insert(CRI_CONTAINER_TYPE.into(), "container".into());
    annotations.insert(CRI_SANDBOX_ID.into(), pod_sandbox_id.into());
    if let Some(uid) = sandbox_uid.filter(|u| !u.is_empty()) {
        annotations.insert(CRI_SANDBOX_UID.into(), uid.into());
    }
    annotations.insert(CRI_CONTAINER_NAME.into(), container_name.into());
    if !config.image.image.is_empty() {
        annotations.insert(CRI_IMAGE_NAME.into(), config.image.image.clone());
    }

    // Standard CRI/OCI Entrypoint/Cmd precedence:
    // 1. config.command non-empty -> command + args
    // 2. config.args non-empty -> image.entrypoint + args
    // 3. otherwise -> image.entrypoint + image.cmd
    let mut args = if !config.command.is_empty() {
        let mut v = config.command.clone();
        v.extend(config.args.iter().cloned());
        v
    } else if !config.args.is_empty() {
        let mut v = image_cfg
            .map(|c| c.entrypoint.clone())
            .unwrap_or_default();
        v.extend(config.args.iter().cloned());
        v
    } else if let Some(img) = image_cfg {
        let mut v = img.entrypoint.clone();
        v.extend(img.cmd.iter().cloned());
        v
    } else {
        Vec::new()
    };
    if args.is_empty() {
        args.push("/bin/sh".into());
    }

    let env = merge_env(
        image_cfg.map(|c| c.env.as_slice()).unwrap_or(&[]),
        &config.envs,
    );

    let cwd = if !config.working_dir.is_empty() {
        config.working_dir.clone()
    } else if let Some(img_wd) = image_cfg
        .map(|c| c.working_dir.trim())
        .filter(|s| !s.is_empty())
    {
        img_wd.to_string()
    } else {
        "/".to_string()
    };

    let mut user = image_cfg
        .map(|c| parse_oci_user(&c.user))
        .unwrap_or_default();
    if let Some(sc) = config
        .linux
        .as_ref()
        .and_then(|l| l.security_context.as_ref())
    {
        if let Some(uid) = sc.run_as_user.filter(|&u| u >= 0) {
            user.uid = uid as u32;
        }
        if let Some(gid) = sc.run_as_group.filter(|&g| g >= 0) {
            user.gid = gid as u32;
        }
        for &g in &sc.supplemental_groups {
            if g >= 0 {
                let g_u32 = g as u32;
                if !user.additional_gids.contains(&g_u32) {
                    user.additional_gids.push(g_u32);
                }
            }
        }
    }

    let mounts: Vec<OciMount> = config
        .mounts
        .iter()
        .filter(|m| !m.container_path.is_empty() && !m.host_path.is_empty())
        .map(|m| OciMount {
            destination: m.container_path.clone(),
            mount_type: "bind".into(),
            source: m.host_path.clone(),
            options: vec![
                "bind".into(),
                if m.readonly { "ro".into() } else { "rw".into() },
            ],
        })
        .collect();
    let resources = config
        .linux
        .as_ref()
        .and_then(|l| l.resources.as_ref())
        .and_then(to_oci_resources);

    let mut namespaces = vec![
        OciNamespace {
            ns_type: "pid".into(),
            path: None,
        },
        OciNamespace {
            ns_type: "ipc".into(),
            path: None,
        },
    ];
    if let Some(netns_path) = netns_override.filter(|p| !p.trim().is_empty()) {
        namespaces.push(OciNamespace {
            ns_type: "network".into(),
            path: Some(netns_path),
        });
    }

    OciSpec {
        oci_version: "1.1.0".into(),
        root: Some(OciRoot {
            path: "rootfs".into(),
            readonly: false,
        }),
        process: Some(OciProcess {
            terminal: config.tty,
            user,
            args,
            env,
            cwd,
            no_new_privileges: true,
            ..Default::default()
        }),
        mounts,
        linux: Some(OciLinux {
            namespaces,
            resources,
            ..Default::default()
        }),
        annotations,
        ..Default::default()
    }
}

fn merge_env(image_env: &[String], cri_envs: &[CriKeyValue]) -> Vec<String> {
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for entry in image_env {
        if let Some((k, v)) = entry.split_once('=') {
            if !merged.contains_key(k) {
                order.push(k.to_string());
            }
            merged.insert(k.to_string(), v.to_string());
        }
    }
    for kv in cri_envs {
        if kv.key.is_empty() {
            continue;
        }
        if !merged.contains_key(&kv.key) {
            order.push(kv.key.clone());
        }
        merged.insert(kv.key.clone(), kv.value.clone());
    }
    order
        .into_iter()
        .filter_map(|k| merged.remove(&k).map(|v| format!("{k}={v}")))
        .collect()
}

fn parse_oci_user(raw: &str) -> OciUser {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return OciUser::default();
    }
    let (u_str, g_str) = match trimmed.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (trimmed, None),
    };
    let uid = u_str.parse::<u32>().unwrap_or(0);
    let gid = g_str.and_then(|g| g.parse::<u32>().ok()).unwrap_or(0);
    OciUser {
        uid,
        gid,
        additional_gids: Vec::new(),
    }
}

fn to_oci_resources(res: &CriLinuxResources) -> Option<OciResources> {
    let cpu = if res.cpu_quota > 0 || res.cpu_period > 0 || res.cpu_shares > 0 {
        Some(OciCpu {
            quota: (res.cpu_quota > 0).then_some(res.cpu_quota),
            period: (res.cpu_period > 0).then_some(res.cpu_period as u64),
            shares: (res.cpu_shares > 0).then_some(res.cpu_shares as u64),
            ..Default::default()
        })
    } else {
        None
    };
    let memory = (res.memory_limit_in_bytes > 0).then_some(OciMemory {
        limit: Some(res.memory_limit_in_bytes),
        ..Default::default()
    });
    if cpu.is_none() && memory.is_none() {
        None
    } else {
        Some(OciResources { cpu, memory })
    }
}

pub(crate) fn write_oci_bundle(bundle_dir: &Path, spec: &OciSpec) -> Result<()> {
    let rootfs = bundle_dir.join("rootfs");
    std::fs::create_dir_all(&rootfs)
        .with_context(|| format!("creating OCI bundle {}", bundle_dir.display()))?;
    if let Some(parent) = bundle_dir.parent() {
        crate::cri::layers::set_dir_0755(parent);
    }
    crate::cri::layers::set_dir_0755(bundle_dir);
    crate::cri::layers::set_dir_0755(&rootfs);
    let raw = serde_json::to_vec_pretty(spec).context("serializing OCI spec")?;
    std::fs::write(bundle_dir.join("config.json"), raw)
        .with_context(|| format!("writing OCI config.json in {}", bundle_dir.display()))?;
    Ok(())
}

pub(crate) fn labels_match(
    labels: &BTreeMap<String, String>,
    selector: &BTreeMap<String, String>,
) -> bool {
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cri::types::{CriLinuxContainerConfig, CriLinuxContainerSecurityContext};

    #[test]
    fn security_context_overrides_image_user() {
        let cfg = CriContainerConfig {
            linux: Some(CriLinuxContainerConfig {
                resources: None,
                security_context: Some(Box::new(CriLinuxContainerSecurityContext {
                    run_as_user: Some(1000),
                    run_as_group: Some(1000),
                    supplemental_groups: vec![1000, 2000],
                })),
            }),
            ..Default::default()
        };
        let img = OciImageConfig {
            user: "0:0".into(),
            ..Default::default()
        };
        let spec = build_container_oci_spec(
            "sb",
            Some("uid"),
            "sql",
            &cfg,
            Some(&img),
            Some("/var/run/netns/hanzo-sb".into()),
        );
        let user = spec.process.unwrap().user;
        assert_eq!(user.uid, 1000);
        assert_eq!(user.gid, 1000);
        assert_eq!(user.additional_gids, vec![1000, 2000]);
        let net_ns = spec
            .linux
            .unwrap()
            .namespaces
            .into_iter()
            .find(|n| n.ns_type == "network")
            .expect("workload container should inherit sandbox network namespace");
        assert_eq!(net_ns.path.as_deref(), Some("/var/run/netns/hanzo-sb"));
    }

    #[test]
    fn private_worker_requires_read_only_pod_source_from_cri() {
        use crate::cri::types::CriMount;
        use crate::oci::{SecurityPolicy, VmPlan};
        let dir = tempfile::tempdir().unwrap();
        let volume = |name: &str, dst: &str, readonly| CriMount {
            host_path: format!("/var/lib/kubelet/pods/uid/volumes/kubernetes.io~empty-dir/{name}"),
            container_path: dst.into(),
            readonly,
        };
        let mut cfg = CriContainerConfig {
            command: ["/usr/local/bin/runner", "checks-source", "hanzoai/git", "abc", "12", "1", "3"]
                .into_iter().map(String::from).collect(),
            envs: vec![CriKeyValue {
                key: "HANZO_FACTORY_CHECKS_WORKER".into(),
                value: "source-v1".into(),
            }],
            mounts: vec![
                volume("source", "/run/hanzo-checks", true),
                volume("scratch", "/tmp", false),
            ],
            linux: Some(CriLinuxContainerConfig {
                resources: None,
                security_context: Some(Box::new(CriLinuxContainerSecurityContext {
                    run_as_user: Some(1000),
                    run_as_group: Some(1000),
                    supplemental_groups: vec![1000],
                })),
            }),
            ..Default::default()
        };
        let plan = |cfg: &CriContainerConfig| {
            let spec = build_container_oci_spec(
                "sb", Some("uid"), "runner", cfg, None, Some("/var/run/netns/hanzo-sb".into()),
            );
            write_oci_bundle(dir.path(), &spec).unwrap();
            VmPlan::from_bundle_dir("worker", dir.path(), &SecurityPolicy::hip1146_strict())
        };
        let p = plan(&cfg).unwrap();
        assert!(p.process.readonly_rootfs && p.mounts.rootfs.readonly);
        assert!(p.process.mounts[0].read_only);
        cfg.mounts[0].readonly = false;
        assert!(plan(&cfg).is_err());
    }
}
