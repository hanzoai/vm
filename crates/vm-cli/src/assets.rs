use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::Archive;

const GITHUB_REPO: &str = "hanzoai/vm";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Check if OS image assets exist and match the expected version.
pub fn assets_ready(data_dir: &str) -> bool {
    let kernel = format!("{}/Image", data_dir);
    let rootfs = format!("{}/rootfs.ext4", data_dir);
    let initramfs = format!("{}/initramfs.cpio.gz", data_dir);

    if !Path::new(&kernel).exists()
        || !Path::new(&rootfs).exists()
        || !Path::new(&initramfs).exists()
        || !crate::stamp::granted(&rootfs)
    {
        return false;
    }

    let version_file = format!("{}/VERSION", data_dir);
    match fs::read_to_string(&version_file) {
        Ok(v) => v.trim() == CURRENT_VERSION,
        Err(_) => false,
    }
}

/// Download and extract OS image assets from GitHub Releases.
///
/// Streams directly: HTTP → gzip decompress → tar extract → a staging
/// directory inside the data directory. Only when the whole download matches
/// the digest the release publishes does anything move into place.
pub fn download_os_image(data_dir: &str) -> Result<()> {
    download_os_image_version(data_dir, CURRENT_VERSION)
}

fn download_os_image_version(data_dir: &str, version: &str) -> Result<()> {
    let tag = format!("v{}", version);
    let tarball_name = format!("hanzo-vm-os-{}-{}.tar.gz", tag, std::env::consts::ARCH);
    let url = format!(
        "https://github.com/{}/releases/download/{}/{}",
        GITHUB_REPO, tag, tarball_name
    );

    fs::create_dir_all(data_dir)
        .with_context(|| format!("failed to create data directory: {}", data_dir))?;
    let stage = Path::new(data_dir).join(".download");
    let _ = fs::remove_dir_all(&stage);
    vm::private_dir(&stage).context("failed to create the download directory")?;

    eprintln!("hanzo-vm: downloading OS image ({})...", tag);
    eprintln!("hanzo-vm: {}", url);

    let unpacked = download_verified(&url, |body| {
        Archive::new(GzDecoder::new(body))
            .unpack(&stage)
            .context("failed to extract OS image")
    })
    .with_context(|| format!("could not download and verify the OS image for {tag}"))
    .and_then(|()| promote(&stage, Path::new(data_dir)));
    let _ = fs::remove_dir_all(&stage);
    unpacked?;

    // Write VERSION file
    let version_file = format!("{}/VERSION", data_dir);
    fs::write(&version_file, format!("{}\n", version)).context("failed to write VERSION file")?;

    // Measure the images while they are fresh on disk, so the first boot from
    // them reads a digest rather than a gigabyte.
    for image in ["Image", "rootfs.ext4"] {
        crate::measure::warm(&format!("{}/{}", data_dir, image));
    }

    eprintln!("hanzo-vm: OS image ready ({})", version);
    Ok(())
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
}

fn cli_tarball_name(version: &str) -> Result<String> {
    let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-aarch64",
        ("linux", "aarch64") => "linux-aarch64",
        ("linux", "x86_64") => "linux-x86_64",
        (os, arch) => bail!("automatic upgrade is not supported on {}-{}", os, arch),
    };

    Ok(format!("hanzo-vm-v{}-{}.tar.gz", version, platform))
}

/// Check for a newer release and upgrade the CLI binary + OS image.
pub fn upgrade(data_dir: &str) -> Result<()> {
    if let Ok(exe) = std::env::current_exe() {
        if exe.to_string_lossy().contains("/.cargo/bin/") {
            bail!("This copy was installed with cargo. Run `cargo install hanzo-vm` instead");
        }
    }

    eprintln!("hanzo-vm: checking for updates...");

    let api_url = format!(
        "https://api.github.com/repos/{}/releases/latest",
        GITHUB_REPO
    );

    let response = ureq::get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "hanzo-vm")
        .call()
        .context("failed to check for updates")?;

    let release: GithubRelease = response
        .into_body()
        .read_json()
        .context("failed to parse release info")?;

    let latest = release
        .tag_name
        .strip_prefix('v')
        .unwrap_or(&release.tag_name);

    if latest == CURRENT_VERSION {
        eprintln!("hanzo-vm: already on latest version ({})", CURRENT_VERSION);
        return Ok(());
    }

    eprintln!("hanzo-vm: upgrading {} -> {}", CURRENT_VERSION, latest);

    // Update CLI binary
    let cli_tarball = cli_tarball_name(latest)?;
    let cli_url = format!(
        "https://github.com/{}/releases/download/v{}/{}",
        GITHUB_REPO, latest, cli_tarball
    );

    let current_exe = std::env::current_exe().context("failed to determine current binary path")?;

    eprintln!("hanzo-vm: downloading CLI ({})...", latest);
    eprintln!("hanzo-vm: {}", cli_url);

    // Extract to a temp file next to the current binary; it is installed only
    // once the whole download matches the digest the release publishes.
    let tmp_path = current_exe.with_extension("new");
    let _ = fs::remove_file(&tmp_path);
    let fetched = download_verified(&cli_url, |body| {
        let mut archive = Archive::new(GzDecoder::new(body));
        for entry in archive.entries().context("failed to read CLI archive")? {
            let mut entry = entry.context("failed to read archive entry")?;
            if entry.path()?.to_str() == Some("hanzo-vm") {
                let mut out =
                    fs::File::create(&tmp_path).context("failed to create temp binary")?;
                io::copy(&mut entry, &mut out)?;
                break;
            }
        }
        Ok(())
    })
    .with_context(|| format!("failed to download CLI v{}", latest));
    if let Err(e) = fetched {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if !tmp_path.exists() {
        bail!("'hanzo-vm' binary not found in CLI archive");
    }

    // Set executable permission
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
    }

    // Atomic-ish replace: rename current -> .old, rename new -> current, remove .old
    let old_path = current_exe.with_extension("old");
    let _ = fs::remove_file(&old_path);
    fs::rename(&current_exe, &old_path).with_context(|| {
        format!(
            "failed to move current binary {} (install hanzo-vm in a user-writable path such as ~/.local/bin owned by the hanzo user)",
            current_exe.display()
        )
    })?;
    if let Err(e) = fs::rename(&tmp_path, &current_exe) {
        // Rollback
        let _ = fs::rename(&old_path, &current_exe);
        return Err(e).context("failed to install new binary");
    }
    let _ = fs::remove_file(&old_path);

    eprintln!("hanzo-vm: CLI updated to {}", latest);

    // Update OS image
    download_os_image_version(data_dir, latest)?;

    eprintln!("hanzo-vm: upgrade complete ({})", latest);
    Ok(())
}

/// Fetch `url`, give its body to `extract`, and check the whole body, read to
/// its end, against the SHA-256 the release publishes beside it (`<url>.sha256`).
/// Whatever `extract` wrote is not to be used when this returns an error.
fn download_verified(url: &str, extract: impl FnOnce(&mut dyn Read) -> Result<()>) -> Result<()> {
    let digest_url = format!("{url}.sha256");
    let sidecar = ureq::get(&digest_url)
        .call()
        .with_context(|| format!("no published digest for {url}"))?
        .into_body()
        .read_to_string()
        .context("failed to read the published digest")?;
    let expected = published_digest(&sidecar)?;

    let response = ureq::get(url).call()?;
    let total_bytes = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let mut body = Hashed {
        inner: ProgressReader::new(response.into_body().into_reader(), total_bytes),
        digest: Sha256::new(),
    };

    extract(&mut body)?;
    // The archive ends before the stream does.
    io::copy(&mut body, &mut io::sink())?;
    eprintln!(); // newline after progress

    let got = hex(&body.digest.finalize());
    if got != expected {
        bail!("{url} has sha256 {got}, but the release publishes {expected}");
    }
    Ok(())
}

/// The digest a `sha256sum` sidecar file names: its first word, 64 hex digits.
fn published_digest(sidecar: &str) -> Result<String> {
    let word = sidecar.split_whitespace().next().unwrap_or("");
    if word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(word.to_ascii_lowercase())
    } else {
        bail!("the published digest is not a sha256")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Move what a verified download unpacked into `data_dir`, replacing what was there.
fn promote(stage: &Path, data_dir: &Path) -> Result<()> {
    for entry in fs::read_dir(stage)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::rename(entry.path(), data_dir.join(entry.file_name()))
                .with_context(|| format!("failed to install {}", entry.file_name().display()))?;
        }
    }
    Ok(())
}

/// Hashes everything read through it.
struct Hashed<R> {
    inner: R,
    digest: Sha256,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.digest.update(&buf[..n]);
        Ok(n)
    }
}

/// Wraps a reader to print download progress to stderr.
struct ProgressReader<R> {
    inner: R,
    bytes_read: u64,
    total_bytes: Option<u64>,
    last_printed_mb: u64,
}

impl<R> ProgressReader<R> {
    fn new(inner: R, total_bytes: Option<u64>) -> Self {
        Self {
            inner,
            bytes_read: 0,
            total_bytes,
            last_printed_mb: u64::MAX, // force first print
        }
    }
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read += n as u64;

        let current_mb = self.bytes_read / (1024 * 1024);
        if current_mb != self.last_printed_mb {
            self.last_printed_mb = current_mb;
            let mut stderr = io::stderr().lock();
            if let Some(total) = self.total_bytes {
                let total_mb = total / (1024 * 1024);
                let _ = write!(
                    stderr,
                    "\rhanzo-vm: downloaded {} / {} MB",
                    current_mb, total_mb
                );
            } else {
                let _ = write!(stderr, "\rhanzo-vm: downloaded {} MB", current_mb);
            }
            let _ = stderr.flush();
        }

        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_published_digest_is_the_first_word_of_the_sidecar() {
        let hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(
            published_digest(&format!("{hex}  hanzo-vm-os-v2.2.1-aarch64.tar.gz\n")).unwrap(),
            hex
        );
        assert_eq!(
            published_digest(&format!("{}\n", hex.to_uppercase())).unwrap(),
            hex
        );
        let long = format!("{hex}0");
        for bad in ["", "not a digest\n", &hex[..63], long.as_str()] {
            assert!(published_digest(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn everything_read_through_the_wrapper_is_hashed() {
        let mut body = Hashed {
            inner: &b"abc"[..],
            digest: Sha256::new(),
        };
        io::copy(&mut body, &mut io::sink()).unwrap();
        assert_eq!(
            hex(&body.digest.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn promoting_moves_the_files_into_place_over_what_was_there() {
        let data = tempfile::tempdir().unwrap();
        let stage = data.path().join(".download");
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join("Image"), b"new").unwrap();
        fs::create_dir(stage.join("not-a-file")).unwrap();
        fs::write(data.path().join("Image"), b"old").unwrap();
        promote(&stage, data.path()).unwrap();
        assert_eq!(fs::read(data.path().join("Image")).unwrap(), b"new");
        assert!(!data.path().join("not-a-file").exists());
        assert!(!stage.join("Image").exists());
    }
}
