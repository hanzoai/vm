//! Opt-in Hanzo IAM direct OCI pulls over Pure-PQ TLS 1.3 (ML-KEM-1024 + ML-DSA-65/87).
//!
//! Supports:
//! - Exact pinned repository (`HANZO_OCI_CLOUD_IAM=oci.hanzo.ai/hanzo-inc/cloud`): strict
//!   digest-only pulls under the exact repository and `https://oci.hanzo.ai/v2/<repo>` address.
//! - Prefix opt-in (`HANZO_OCI_CLOUD_IAM=oci.hanzo.ai/hanzo-inc/*` or `oci.hanzo.ai/hanzoai/*`):
//!   all repositories under the opted-in namespace on `oci.hanzo.ai`.
//! - Registry-wide opt-in (`HANZO_OCI_CLOUD_IAM=oci.hanzo.ai` or `oci.hanzo.ai/*`): all valid
//!   repositories under `oci.hanzo.ai`.
//!
//! The credential proves nothing here. Git verifies the IAM grant for every object,
//! including HEAD on a cache hit.

use super::{CriAuthConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_GLOBAL_TIMEOUT};
use crate::cri::oci::OciImageRef;
use anyhow::{ensure, Context, Result};
use rustls::crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::SignatureScheme;
use std::{path::Path, sync::Arc};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use webpki::aws_lc_rs::{ML_DSA_65, ML_DSA_87};

const REGISTRY: &str = "oci.hanzo.ai";
const ORIGIN: &str = "https://oci.hanzo.ai";
const V2_PREFIX: &str = "https://oci.hanzo.ai/v2";
const V2_SLASH: &str = "https://oci.hanzo.ai/v2/";
const CLOUD_MARKER_USERNAME: &str = "hanzo-cloud-iam-v1";

fn digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|v| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

pub(crate) fn is_valid_repository(repo: &str) -> bool {
    !repo.is_empty()
        && !repo.starts_with('/')
        && !repo.ends_with('/')
        && repo.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
                })
        })
}

fn is_valid_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub(crate) fn is_valid_jwt_format(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 16 << 10
        && token.split('.').count() == 3
        && token.split('.').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

fn is_cloud_server_address(addr: &str) -> bool {
    addr == ORIGIN
        || addr == V2_PREFIX
        || addr.strip_prefix(V2_SLASH).is_some_and(is_valid_repository)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CloudIamScope {
    /// Registry-wide opt-in (`HANZO_OCI_CLOUD_IAM=oci.hanzo.ai` or `oci.hanzo.ai/*`).
    Registry,
    /// Namespace/prefix opt-in (`HANZO_OCI_CLOUD_IAM=oci.hanzo.ai/<prefix>/*`).
    Prefix(String),
    /// Exact repository opt-in (`HANZO_OCI_CLOUD_IAM=oci.hanzo.ai/<repo>`).
    Exact(String),
}

impl CloudIamScope {
    fn parse(raw: &std::ffi::OsStr) -> Result<Self> {
        let s = raw
            .to_str()
            .context("HANZO_OCI_CLOUD_IAM must be valid UTF-8")?;
        if s == REGISTRY || s == "oci.hanzo.ai/*" {
            return Ok(Self::Registry);
        }
        let rest = s
            .strip_prefix("oci.hanzo.ai/")
            .context("HANZO_OCI_CLOUD_IAM must target oci.hanzo.ai")?;
        if let Some(prefix) = rest.strip_suffix("/*") {
            ensure!(
                is_valid_repository(prefix),
                "invalid HANZO_OCI_CLOUD_IAM repository prefix"
            );
            return Ok(Self::Prefix(prefix.to_string()));
        }
        ensure!(
            is_valid_repository(rest),
            "invalid HANZO_OCI_CLOUD_IAM repository"
        );
        Ok(Self::Exact(rest.to_string()))
    }

    fn matches_repo(&self, repo: &str) -> bool {
        if !is_valid_repository(repo) {
            return false;
        }
        match self {
            Self::Registry => true,
            Self::Prefix(prefix) => repo
                .strip_prefix(prefix.as_str())
                .is_some_and(|tail| tail.starts_with('/') && tail.len() > 1),
            Self::Exact(exact) => repo == exact,
        }
    }

    fn requires_digest_only(&self) -> bool {
        matches!(self, Self::Exact(_))
    }

    fn accepts_server_address(&self, addr: &str, repo: &str) -> bool {
        if addr == format!("{V2_SLASH}{repo}") {
            return true;
        }
        !matches!(self, Self::Exact(_)) && (addr == ORIGIN || addr == V2_PREFIX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedDigest<'a> {
    Exact(&'a str),
    AnyCanonical,
}

pub(crate) fn marked(a: &CriAuthConfig) -> bool {
    is_cloud_server_address(&a.server_address) || a.username == CLOUD_MARKER_USERNAME
}

pub(crate) fn credential<'a>(
    image: &OciImageRef,
    auth: Option<&'a CriAuthConfig>,
) -> Result<Option<&'a str>> {
    let mode = std::env::var_os("HANZO_OCI_CLOUD_IAM");
    select(image, auth, mode.as_deref())
}

fn select<'a>(
    image: &OciImageRef,
    auth: Option<&'a CriAuthConfig>,
    mode: Option<&std::ffi::OsStr>,
) -> Result<Option<&'a str>> {
    let is_marked = auth.is_some_and(marked);
    let on_registry = image.registry == REGISTRY;
    let scope = match mode {
        None => {
            if is_marked {
                anyhow::bail!("Cloud IAM requires HANZO_OCI_CLOUD_IAM to be enabled");
            }
            return Ok(None);
        }
        Some(raw) => match CloudIamScope::parse(raw) {
            Ok(scope) => scope,
            Err(err) => {
                if on_registry || is_marked {
                    return Err(err);
                }
                return Ok(None);
            }
        },
    };

    let target = on_registry && scope.matches_repo(&image.repository);
    if !(target || is_marked) {
        return Ok(None);
    }
    ensure!(
        target && image.scheme == "https" && image.api_host == REGISTRY,
        "Cloud IAM requires the exact enabled origin and a valid oci.hanzo.ai repository"
    );
    if scope.requires_digest_only() {
        ensure!(
            image.digest.as_deref().is_some_and(digest),
            "Cloud IAM requires the exact enabled origin and a sha256 digest"
        );
    } else {
        match image.digest.as_deref() {
            Some(d) => ensure!(digest(d), "invalid Cloud IAM sha256 digest"),
            None => ensure!(
                is_valid_tag(image.manifest_reference()),
                "invalid Cloud IAM image reference"
            ),
        }
    }
    let a = auth.context("Cloud IAM provider required")?;
    ensure!(
        scope.accepts_server_address(&a.server_address, &image.repository)
            && a.username.is_empty()
            && a.password.is_empty()
            && a.auth.is_empty()
            && a.identity_token.is_empty(),
        "Cloud IAM requires an exclusive CRI registry token"
    );
    let token = &a.registry_token;
    ensure!(
        is_valid_jwt_format(token),
        "invalid Cloud IAM credential format"
    );
    Ok(Some(token))
}

fn provider() -> CryptoProvider {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
    p.cipher_suites
        .retain(|s| s.version() == &rustls::version::TLS13);
    static ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
        all: &[ML_DSA_65, ML_DSA_87],
        mapping: &[(SignatureScheme::ML_DSA_65, &[ML_DSA_65])],
    };
    p.signature_verification_algorithms = ALGORITHMS;
    p
}

pub(crate) fn agent() -> Result<ureq::Agent> {
    let path = std::env::var_os("HANZO_OCI_CLOUD_IAM_CA").context("missing Cloud OCI CA pin")?;
    let path = Path::new(&path);
    ensure!(
        path.is_absolute(),
        "Cloud OCI CA pin requires an absolute path"
    );
    let cert = Certificate::from_pem(&std::fs::read(path)?)?;
    client(cert)
}

fn client(cert: Certificate<'_>) -> Result<ureq::Agent> {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(provider()))
        .root_certs(RootCerts::new_with_certs(&[cert.to_owned()]))
        .build();
    Ok(ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(DEFAULT_CONNECT_TIMEOUT))
        .timeout_global(Some(DEFAULT_GLOBAL_TIMEOUT))
        .max_idle_connections_per_host(8)
        .build()
        .new_agent())
}

fn active_scope() -> Result<CloudIamScope> {
    let mode = std::env::var_os("HANZO_OCI_CLOUD_IAM")
        .context("Cloud IAM requires HANZO_OCI_CLOUD_IAM")?;
    CloudIamScope::parse(&mode)
}

fn object_for<'a>(
    url: &'a str,
    scope: &CloudIamScope,
    server_address: Option<&str>,
) -> Result<ExpectedDigest<'a>> {
    let rest = url
        .strip_prefix(V2_SLASH)
        .context("Cloud OCI origin mismatch")?;
    let (repo_and_kind, value) = rest.rsplit_once('/').context("Cloud OCI route mismatch")?;
    let (repo, kind) = repo_and_kind
        .rsplit_once('/')
        .context("Cloud OCI route mismatch")?;
    let is_blob = match kind {
        "manifests" => false,
        "blobs" => true,
        _ => anyhow::bail!("Cloud OCI route mismatch"),
    };
    ensure!(scope.matches_repo(repo), "Cloud OCI repository mismatch");
    if let Some(addr) = server_address {
        ensure!(
            scope.accepts_server_address(addr, repo),
            "Cloud OCI server address mismatch"
        );
    }
    if is_blob || scope.requires_digest_only() || value.starts_with("sha256:") {
        ensure!(digest(value), "invalid Cloud OCI object digest");
        Ok(ExpectedDigest::Exact(value))
    } else {
        ensure!(is_valid_tag(value), "invalid Cloud OCI manifest tag");
        Ok(ExpectedDigest::AnyCanonical)
    }
}

fn check<T>(resp: &ureq::http::Response<T>, expected: ExpectedDigest<'_>) -> Result<()> {
    ensure!(
        resp.status() == 200,
        "Cloud OCI refused request with status {}",
        resp.status().as_u16()
    );
    let mut h = resp.headers().get_all("docker-content-digest").iter();
    let first = h
        .next()
        .and_then(|v| v.to_str().ok())
        .context("Cloud OCI response digest mismatch")?;
    ensure!(h.next().is_none(), "Cloud OCI response digest mismatch");
    match expected {
        ExpectedDigest::Exact(want) => {
            ensure!(first == want, "Cloud OCI response digest mismatch")
        }
        ExpectedDigest::AnyCanonical => {
            ensure!(digest(first), "Cloud OCI response digest mismatch")
        }
    }
    Ok(())
}

pub(crate) fn cached(token: &str, image: &OciImageRef, auth: &CriAuthConfig) -> Result<()> {
    let scope = active_scope()?;
    let url = format!(
        "{V2_SLASH}{}/manifests/{}",
        image.repository,
        image.manifest_reference()
    );
    let expected = object_for(&url, &scope, Some(&auth.server_address))?;
    let response = agent()?
        .head(&url)
        .header("Authorization", format!("Bearer {token}"))
        .call()?;
    check(&response, expected)
}

pub(crate) fn get(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    from: u64,
    auth: &CriAuthConfig,
) -> Result<ureq::http::Response<ureq::Body>> {
    let scope = active_scope()?;
    let expected = object_for(url, &scope, Some(&auth.server_address))?;
    let mut request = agent
        .get(url)
        .header("Authorization", format!("Bearer {}", auth.registry_token));
    if !accept.is_empty() {
        request = request.header("Accept", accept)
    }
    if from > 0 {
        request = request.header("Range", format!("bytes={from}-"))
    }
    let response = request.call()?;
    if from > 0 && response.status() == 206 {
        return Ok(response); // the rest of an object whose whole digest its reader checks
    }
    check(&response, expected)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cri::oci::parse_image_ref;

    const IMAGE: &str = "oci.hanzo.ai/hanzo-inc/cloud";
    const ADDRESS: &str = "https://oci.hanzo.ai/v2/hanzo-inc/cloud";

    fn test_digest() -> String {
        format!("sha256:{}", "d".repeat(64))
    }

    fn object(url: &str) -> Result<&str> {
        let scope = CloudIamScope::Exact("hanzo-inc/cloud".to_string());
        match object_for(url, &scope, None)? {
            ExpectedDigest::Exact(d) => Ok(d),
            ExpectedDigest::AnyCanonical => unreachable!("exact scope always requires a digest"),
        }
    }

    #[test]
    fn only_the_pinned_credential_and_image_can_select_the_cloud_lane() {
        let raw = format!("{IMAGE}:sha-release@{}", test_digest());
        let image = parse_image_ref(&raw).unwrap();
        let mut a = CriAuthConfig {
            server_address: ADDRESS.to_string(),
            registry_token: "synthetic.invalid.fixture".into(),
            ..Default::default()
        };
        let on = Some(std::ffi::OsStr::new(IMAGE));
        assert!(select(&image, Some(&a), on).unwrap().is_some());
        assert!(select(&image, None, None).unwrap().is_none());
        assert!(select(&image, Some(&a), None).is_err());
        assert!(select(&image, None, on).is_err());
        assert!(select(&image, Some(&a), Some("typo".as_ref())).is_err());
        for wrong in [
            raw.replace("hanzo-inc/", "other/"),
            raw.replace("cloud:", "cloud/sub:"),
            raw.replace("oci.hanzo.ai", "oci.hanzo.ai.other"),
            format!("{IMAGE}:latest"),
            format!("{IMAGE}@sha256:{}", "z".repeat(64)),
        ] {
            assert!(select(&parse_image_ref(&wrong).unwrap(), Some(&a), on).is_err());
        }
        let unrelated = parse_image_ref("docker.io/library/alpine").unwrap();
        assert!(select(&unrelated, None, on).unwrap().is_none());
        a.username = "hanzo-cloud-iam-v1".into();
        assert!(select(&image, Some(&a), on).is_err());
        a.username.clear();
        a.password = "must-not-leak".into();
        let err = select(&image, Some(&a), on).unwrap_err();
        assert!(!err.to_string().contains(&a.password));
        a.password.clear();
        a.registry_token = "opaque".into();
        assert!(select(&image, Some(&a), on).is_err());
    }

    #[test]
    fn registry_wide_and_prefix_opt_in_accept_oci_hanzo_repos_and_fail_closed_elsewhere() {
        let d = test_digest();
        let registry_auth = CriAuthConfig {
            server_address: ORIGIN.to_string(),
            registry_token: "synthetic.invalid.fixture".into(),
            ..Default::default()
        };
        let v2_auth = CriAuthConfig {
            server_address: V2_PREFIX.to_string(),
            registry_token: "synthetic.invalid.fixture".into(),
            ..Default::default()
        };

        for mode_str in ["oci.hanzo.ai", "oci.hanzo.ai/*"] {
            let mode = Some(std::ffi::OsStr::new(mode_str));
            for img_str in [
                format!("oci.hanzo.ai/hanzo-inc/cloud@{d}"),
                "oci.hanzo.ai/hanzo-inc/platform:1.4.2".to_string(),
                "oci.hanzo.ai/hanzoai/vm:2.2.24".to_string(),
                format!("oci.hanzo.ai/hanzoai/kv:9.2.2@{d}"),
            ] {
                let img = parse_image_ref(&img_str).unwrap();
                assert_eq!(
                    select(&img, Some(&registry_auth), mode).unwrap(),
                    Some("synthetic.invalid.fixture")
                );
                assert_eq!(
                    select(&img, Some(&v2_auth), mode).unwrap(),
                    Some("synthetic.invalid.fixture")
                );
                let repo_pinned = CriAuthConfig {
                    server_address: format!("{V2_SLASH}{}", img.repository),
                    registry_token: "synthetic.invalid.fixture".into(),
                    ..Default::default()
                };
                assert_eq!(
                    select(&img, Some(&repo_pinned), mode).unwrap(),
                    Some("synthetic.invalid.fixture")
                );
                // Missing provider fails closed when opted in.
                assert!(select(&img, None, mode).is_err());
            }

            // Repo-pinned credential for one repository cannot be reused on another repository.
            let vm_img = parse_image_ref("oci.hanzo.ai/hanzoai/vm:2.2.24").unwrap();
            let cloud_only_auth = CriAuthConfig {
                server_address: ADDRESS.to_string(),
                registry_token: "synthetic.invalid.fixture".into(),
                ..Default::default()
            };
            assert!(select(&vm_img, Some(&cloud_only_auth), mode).is_err());

            // Non-oci.hanzo.ai registries without marked auth bypass the cloud lane;
            // WITH marked auth they fail closed so tokens never leak to external hosts.
            for external in [
                "docker.io/library/alpine:latest",
                "ghcr.io/hanzoai/vm:2.2.24",
                "oci.hanzo.ai.evil.example/hanzoai/vm:2.2.24",
            ] {
                let ext = parse_image_ref(external).unwrap();
                assert!(select(&ext, None, mode).unwrap().is_none());
                assert!(select(&ext, Some(&registry_auth), mode).is_err());
            }
        }

        // Namespace prefix opt-in enforces strict `/` segment boundaries.
        let prefix_mode = Some(std::ffi::OsStr::new("oci.hanzo.ai/hanzo-inc/*"));
        let inc_img = parse_image_ref("oci.hanzo.ai/hanzo-inc/platform:1.0.0").unwrap();
        assert!(select(&inc_img, Some(&registry_auth), prefix_mode)
            .unwrap()
            .is_some());

        let lookalike = parse_image_ref("oci.hanzo.ai/hanzo-inc-evil/platform:1.0.0").unwrap();
        assert!(select(&lookalike, None, prefix_mode).unwrap().is_none());
        assert!(select(&lookalike, Some(&registry_auth), prefix_mode).is_err());

        let other_org = parse_image_ref("oci.hanzo.ai/hanzoai/vm:2.2.24").unwrap();
        assert!(select(&other_org, None, prefix_mode).unwrap().is_none());
        assert!(select(&other_org, Some(&registry_auth), prefix_mode).is_err());

        // Exact mode still rejects registry-scoped server_address.
        let exact_mode = Some(std::ffi::OsStr::new(IMAGE));
        let pinned_img = parse_image_ref(&format!("{IMAGE}@{d}")).unwrap();
        assert!(select(&pinned_img, Some(&registry_auth), exact_mode).is_err());
    }

    #[test]
    fn every_cloud_object_requires_a_canonical_digest() {
        let d = test_digest();
        for kind in ["manifests", "blobs"] {
            let url = format!("{ADDRESS}/{kind}/{d}");
            assert_eq!(object(&url).unwrap(), d);
            for wrong in [
                url.replace("https:", "http:"),
                url.replace("oci.hanzo.ai", "mirror.zt"),
                url.replace("/cloud/", "/cloud.child/"),
                format!("{url}?q"),
                format!("{url}/../{d}"),
                url.replace(&d, "latest"),
                url.replace(&d, &d.to_uppercase()),
            ] {
                assert!(object(&wrong).is_err());
            }
        }
    }

    #[test]
    fn registry_scope_allows_tagged_manifests_and_still_requires_canonical_blob_digests() {
        let d = test_digest();
        let scope = CloudIamScope::Registry;
        assert_eq!(
            object_for(
                "https://oci.hanzo.ai/v2/hanzoai/vm/manifests/2.2.24",
                &scope,
                Some(ORIGIN),
            )
            .unwrap(),
            ExpectedDigest::AnyCanonical
        );
        assert_eq!(
            object_for(
                &format!("https://oci.hanzo.ai/v2/hanzoai/vm/manifests/{d}"),
                &scope,
                Some(ORIGIN),
            )
            .unwrap(),
            ExpectedDigest::Exact(d.as_str())
        );
        assert_eq!(
            object_for(
                &format!("https://oci.hanzo.ai/v2/hanzo-inc/cloud/blobs/{d}"),
                &scope,
                Some(V2_PREFIX),
            )
            .unwrap(),
            ExpectedDigest::Exact(d.as_str())
        );

        // Blobs must ALWAYS carry a canonical sha256 digest; non-oci hosts and mismatched
        // repo-pinned server addresses must fail closed.
        for wrong in [
            "https://oci.hanzo.ai/v2/hanzoai/vm/blobs/2.2.24",
            "https://oci.hanzo.ai/v2/hanzoai/vm/manifests/sha256:nothex",
            "http://oci.hanzo.ai/v2/hanzoai/vm/manifests/2.2.24",
            "https://ghcr.io/v2/hanzoai/vm/manifests/2.2.24",
            "https://oci.hanzo.ai/v2/hanzoai/../evil/manifests/2.2.24",
        ] {
            assert!(
                object_for(wrong, &scope, Some(ORIGIN)).is_err(),
                "expected error for {wrong}"
            );
        }
        assert!(object_for(
            "https://oci.hanzo.ai/v2/hanzoai/vm/manifests/2.2.24",
            &scope,
            Some(ADDRESS),
        )
        .is_err());
    }

    #[test]
    fn no_challenges_redirects_or_ambiguous_digests() {
        let d = test_digest();
        for code in [200, 204, 206, 302, 307, 401, 403, 502] {
            let response = ureq::http::Response::builder()
                .status(code)
                .header("Location", "https://other.invalid")
                .header("WWW-Authenticate", "Basic")
                .header("Docker-Content-Digest", &d)
                .body(())
                .unwrap();
            assert_eq!(
                check(&response, ExpectedDigest::Exact(&d)).is_ok(),
                code == 200
            );
            assert_eq!(
                check(&response, ExpectedDigest::AnyCanonical).is_ok(),
                code == 200
            );
            assert!(check(&response, ExpectedDigest::Exact("invalid")).is_err());
        }
        let bad_digest_resp = ureq::http::Response::builder()
            .status(200)
            .header("Docker-Content-Digest", "sha256:not-a-digest")
            .body(())
            .unwrap();
        assert!(check(&bad_digest_resp, ExpectedDigest::AnyCanonical).is_err());

        let twice = ureq::http::Response::builder()
            .header("Docker-Content-Digest", &d)
            .header("Docker-Content-Digest", &d)
            .body(())
            .unwrap();
        assert!(check(&twice, ExpectedDigest::Exact(&d)).is_err());
        assert!(check(&ureq::http::Response::new(()), ExpectedDigest::Exact(&d)).is_err());
    }

    #[test]
    fn cloud_client_pins_pq_without_redirect_or_proxy() {
        let p = provider();
        assert_eq!(p.kx_groups.len(), 1);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::MLKEM1024);
        assert!(p
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13));
        assert_eq!(
            p.signature_verification_algorithms.supported_schemes(),
            vec![SignatureScheme::ML_DSA_65]
        );
        assert_eq!(p.signature_verification_algorithms.all.len(), 2);
        let a = client(Certificate::from_der(b"fixture")).unwrap();
        assert!(a.config().https_only());
        assert_eq!(a.config().max_redirects(), 0);
        assert!(a.config().proxy().is_none());
    }
}
