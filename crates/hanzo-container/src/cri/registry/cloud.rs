//! Opt-in, digest-only Hanzo Cloud pulls. The credential proves nothing here.
//! Git verifies the IAM grant for every object, including HEAD on a cache hit.

use super::{CriAuthConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_GLOBAL_TIMEOUT};
use crate::cri::oci::OciImageRef;
use anyhow::{ensure, Context, Result};
use rustls::crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::SignatureScheme;
use std::{path::Path, sync::Arc};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use webpki::aws_lc_rs::{ML_DSA_65, ML_DSA_87};

const IMAGE: &str = "oci.hanzo.ai/hanzo-inc/cloud";
const ADDRESS: &str = "https://oci.hanzo.ai/v2/hanzo-inc/cloud";

fn digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|v| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

pub(crate) fn marked(a: &CriAuthConfig) -> bool {
    a.server_address == ADDRESS || a.username == "hanzo-cloud-iam-v1"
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
    let target = image.display_repo() == IMAGE;
    if !(target && mode.is_some() || auth.is_some_and(marked)) {
        return Ok(None);
    }
    ensure!(
        target
            && mode == Some(IMAGE.as_ref())
            && image.scheme == "https"
            && image.api_host == "oci.hanzo.ai"
            && image.digest.as_deref().is_some_and(digest),
        "Cloud IAM requires the exact enabled origin and a sha256 digest"
    );
    let a = auth.context("Cloud IAM provider required")?;
    ensure!(
        a.server_address == ADDRESS
            && a.username.is_empty()
            && a.password.is_empty()
            && a.auth.is_empty()
            && a.identity_token.is_empty(),
        "Cloud IAM requires an exclusive CRI registry token"
    );
    let token = &a.registry_token;
    ensure!(
        !token.is_empty()
            && token.len() <= 16 << 10
            && token.split('.').count() == 3
            && token.split('.').all(|s| !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')),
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

fn object(url: &str) -> Result<&str> {
    let path = url
        .strip_prefix(ADDRESS)
        .context("Cloud OCI origin mismatch")?;
    let value = path
        .strip_prefix("/manifests/")
        .or_else(|| path.strip_prefix("/blobs/"))
        .context("Cloud OCI route mismatch")?;
    ensure!(digest(value), "invalid Cloud OCI object digest");
    Ok(value)
}

fn check<T>(resp: &ureq::http::Response<T>, expected: &str) -> Result<()> {
    ensure!(
        resp.status() == 200,
        "Cloud OCI refused request with status {}",
        resp.status().as_u16()
    );
    let mut h = resp.headers().get_all("docker-content-digest").iter();
    ensure!(
        h.next()
            .is_some_and(|v| v.as_bytes() == expected.as_bytes())
            && h.next().is_none(),
        "Cloud OCI response digest mismatch"
    );
    Ok(())
}

pub(crate) fn cached(token: &str, image: &OciImageRef) -> Result<()> {
    let url = format!("{ADDRESS}/manifests/{}", image.manifest_reference());
    let expected = object(&url)?;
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
    token: &str,
) -> Result<ureq::http::Response<ureq::Body>> {
    let expected = object(url)?;
    let mut request = agent
        .get(url)
        .header("Authorization", format!("Bearer {token}"));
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

    fn test_digest() -> String {
        format!("sha256:{}", "d".repeat(64))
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
            assert_eq!(check(&response, &d).is_ok(), code == 200);
            assert!(check(&response, "invalid").is_err());
        }
        let twice = ureq::http::Response::builder()
            .header("Docker-Content-Digest", &d)
            .header("Docker-Content-Digest", &d)
            .body(())
            .unwrap();
        assert!(check(&twice, &d).is_err());
        assert!(check(&ureq::http::Response::new(()), &d).is_err());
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
