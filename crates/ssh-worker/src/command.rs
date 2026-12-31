//! Strict zero-shell Git-only SSH command parser and allowlist.
//!
//! Accepts ONLY exact `git-upload-pack`, `git-receive-pack`, and `git-upload-archive`
//! commands targeting validated `<org>/<repo>` or `<org>/<project>/<repo>` paths.
//! Interactive shells, extra flags, path traversal, and shell metacharacters fail closed.

#![forbid(unsafe_code)]

use std::fmt;

use git_worker::protocol::GitOp;

/// Maximum accepted length of an SSH `exec` command string.
pub const MAX_COMMAND_LEN: usize = 512;

/// Maximum accepted length of a `GIT_PROTOCOL` environment variable value.
pub const MAX_GIT_PROTOCOL_LEN: usize = 128;

/// Allowed Git SSH commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitCommandKind {
    UploadPack,
    ReceivePack,
    UploadArchive,
}

impl GitCommandKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
            Self::UploadArchive => "git-upload-archive",
        }
    }

    pub const fn to_git_op(self) -> GitOp {
        match self {
            Self::UploadPack => GitOp::UploadPack,
            Self::ReceivePack => GitOp::ReceivePack,
            Self::UploadArchive => GitOp::Archive,
        }
    }

    pub const fn is_write(self) -> bool {
        matches!(self, Self::ReceivePack)
    }
}

impl fmt::Display for GitCommandKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated, shell-free Git SSH exec command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGitCommand {
    pub kind: GitCommandKind,
    pub org: String,
    pub project: String,
    pub repo: String,
}

impl ParsedGitCommand {
    /// Canonical repository key `<org>/<project_or_underscore>/<repo>` matching
    /// `hanzoai/cloud/apps/git/storage.go` (`projectDir("") == "_"`).
    pub fn repo_key(&self) -> String {
        let proj = if self.project.is_empty() {
            "_"
        } else {
            self.project.as_str()
        };
        format!("{}/{}/{}", self.org, proj, self.repo)
    }
}

/// Error returned when an SSH `exec` command violates the Git-only allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandError {
    pub message: &'static str,
}

impl CommandError {
    const fn new(message: &'static str) -> Self {
        Self { message }
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for CommandError {}

/// Strictly parse an SSH `exec` command payload with zero shell interpretation.
///
/// Accepted forms:
/// - `git-upload-pack 'org/repo.git'`
/// - `git-upload-pack '/org/repo.git'`
/// - `git-upload-pack 'org/project/repo.git'`
/// - `git-receive-pack 'org/repo.git'`
/// - `git-receive-pack 'org/project/repo.git'`
/// - `git-upload-archive 'org/repo.git'`
pub fn parse_git_command(raw: &str) -> Result<ParsedGitCommand, CommandError> {
    if raw.is_empty() || raw.len() > MAX_COMMAND_LEN {
        return Err(CommandError::new("invalid git exec command length"));
    }
    if raw.bytes().any(is_disallowed_shell_byte) {
        return Err(CommandError::new(
            "disallowed character in git exec command",
        ));
    }

    let (svc, arg) = raw
        .split_once(' ')
        .ok_or_else(|| CommandError::new("malformed git exec command"))?;
    if arg.is_empty() {
        return Err(CommandError::new("missing repository path"));
    }
    if arg.contains(' ') || arg.contains('\t') {
        return Err(CommandError::new(
            "unexpected arguments in git exec command",
        ));
    }

    let kind = match svc {
        "git-upload-pack" => GitCommandKind::UploadPack,
        "git-receive-pack" => GitCommandKind::ReceivePack,
        "git-upload-archive" => GitCommandKind::UploadArchive,
        _ => return Err(CommandError::new("unsupported ssh command")),
    };

    let unwrapped = if arg.len() >= 2 && arg.starts_with('\'') && arg.ends_with('\'') {
        &arg[1..arg.len() - 1]
    } else if arg.len() >= 2 && arg.starts_with('"') && arg.ends_with('"') {
        &arg[1..arg.len() - 1]
    } else {
        arg
    };

    if unwrapped.contains('\'') || unwrapped.contains('"') {
        return Err(CommandError::new("invalid quotes in repository path"));
    }

    // Strip at most one leading '/' (OpenSSH scp-style vs ssh:// URLs).
    let path = unwrapped.strip_prefix('/').unwrap_or(unwrapped);
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains("..")
    {
        return Err(CommandError::new("invalid repository path"));
    }

    let mut parts = path.split('/');
    let p0 = parts
        .next()
        .ok_or_else(|| CommandError::new("invalid repository path"))?;
    let p1 = parts
        .next()
        .ok_or_else(|| CommandError::new("repository path must be <org>/<repo>"))?;
    let (org, project, raw_repo) = match (parts.next(), parts.next()) {
        (None, _) => (p0, "", p1),
        (Some(p2), None) => {
            if p1.is_empty() {
                return Err(CommandError::new("invalid project identifier"));
            }
            (p0, p1, p2)
        }
        (Some(_), Some(_)) => {
            return Err(CommandError::new(
                "repository path must be <org>/<repo> or <org>/<project>/<repo>",
            ));
        }
    };

    let repo = raw_repo.strip_suffix(".git").unwrap_or(raw_repo);
    if !is_valid_org(org) {
        return Err(CommandError::new("invalid org identifier"));
    }
    if !project.is_empty() && !is_valid_project(project) {
        return Err(CommandError::new("invalid project identifier"));
    }
    if !is_valid_repo(repo) {
        return Err(CommandError::new("invalid repo identifier"));
    }

    Ok(ParsedGitCommand {
        kind,
        org: org.to_string(),
        project: project.to_string(),
        repo: repo.to_string(),
    })
}

/// Validate a `GIT_PROTOCOL` value (e.g. `version=2`).
pub fn is_safe_git_protocol(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_GIT_PROTOCOL_LEN
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'=' | b':' | b',' | b'.' | b'_' | b'-')
        })
}

/// Validate an org slug (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
pub fn is_valid_org(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|&b| is_ident_rest(b))
}

/// Validate a project slug (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).
pub fn is_valid_project(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|&b| is_ident_rest(b))
}

/// Validate a repository name (`^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}|\.[A-Za-z0-9][A-Za-z0-9._-]{0,62})$`).
pub fn is_valid_repo(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if bytes[0] == b'.' {
        return bytes.len() >= 2
            && bytes[1].is_ascii_alphanumeric()
            && bytes[2..].iter().all(|&b| is_ident_rest(b));
    }
    bytes[0].is_ascii_alphanumeric() && bytes[1..].iter().all(|&b| is_ident_rest(b))
}

#[inline]
fn is_ident_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

#[inline]
fn is_disallowed_shell_byte(b: u8) -> bool {
    b < 0x20
        || b == 0x7f
        || matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'$'
                | b'`'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'\\'
                | b'*'
                | b'?'
                | b'['
                | b']'
                | b'!'
                | b'{'
                | b'}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_git_commands() {
        let cases = [
            (
                "git-upload-pack 'acme/widgets.git'",
                GitCommandKind::UploadPack,
                "acme",
                "",
                "widgets",
                "acme/_/widgets",
            ),
            (
                "git-upload-pack '/acme/widgets.git'",
                GitCommandKind::UploadPack,
                "acme",
                "",
                "widgets",
                "acme/_/widgets",
            ),
            (
                "git-upload-pack 'acme/web/site.git'",
                GitCommandKind::UploadPack,
                "acme",
                "web",
                "site",
                "acme/web/site",
            ),
            (
                "git-receive-pack \"hanzo/cloud.git\"",
                GitCommandKind::ReceivePack,
                "hanzo",
                "",
                "cloud",
                "hanzo/_/cloud",
            ),
            (
                "git-receive-pack hanzo/core/cloud",
                GitCommandKind::ReceivePack,
                "hanzo",
                "core",
                "cloud",
                "hanzo/core/cloud",
            ),
            (
                "git-upload-archive 'hanzo/.github.git'",
                GitCommandKind::UploadArchive,
                "hanzo",
                "",
                ".github",
                "hanzo/_/.github",
            ),
        ];

        for (raw, kind, org, proj, repo, key) in cases {
            let parsed = parse_git_command(raw).unwrap_or_else(|e| panic!("failed {raw:?}: {e}"));
            assert_eq!(parsed.kind, kind);
            assert_eq!(parsed.org, org);
            assert_eq!(parsed.project, proj);
            assert_eq!(parsed.repo, repo);
            assert_eq!(parsed.repo_key(), key);
        }
    }

    #[test]
    fn rejects_shell_traversal_and_injection() {
        let bad = [
            "",
            "sh",
            "sh -c id",
            "/bin/bash -i",
            "git-shell",
            "git-upload-pack",
            "git-upload-pack ",
            "git-upload-pack 'acme/widgets.git'; id",
            "git-upload-pack 'acme/widgets.git' && id",
            "git-upload-pack 'acme/widgets.git' | cat /etc/passwd",
            "git-upload-pack 'acme/widgets.git' --extra",
            "git-upload-pack '../etc/passwd'",
            "git-upload-pack 'acme/../other/repo.git'",
            "git-upload-pack '//acme/repo.git'",
            "git-upload-pack 'acme//repo.git'",
            "git-receive-pack 'acme//repo.git'",
            "git-upload-pack 'acme/repo.git/'",
            "git-upload-pack 'acme/a/b/c.git'",
            "git-upload-pack 'acme/$(whoami).git'",
            "git-upload-pack 'acme/`id`.git'",
            "git-upload-pack 'acme/repo.git\nid'",
            "git-upload-pack 'acme/repo.git\0'",
            "git-upload-pack 'acme/repo.git\"",
            "git-upload-pack '.hiddenorg/repo.git'",
            "git-receive-pack 'acme'",
            "git-receive-pack 'acme/..'",
            "git-receive-pack 'acme/.'",
            "git-receive-pack 'acme/.git'",
        ];

        for raw in bad {
            assert!(
                parse_git_command(raw).is_err(),
                "expected rejection for {raw:?}"
            );
        }
    }

    #[test]
    fn validates_git_protocol_env() {
        assert!(is_safe_git_protocol("version=2"));
        assert!(is_safe_git_protocol("version=2:foo=bar_1.0"));
        assert!(!is_safe_git_protocol(""));
        assert!(!is_safe_git_protocol("version=2;id"));
        assert!(!is_safe_git_protocol("version=2\n"));
        assert!(!is_safe_git_protocol(&"a".repeat(MAX_GIT_PROTOCOL_LEN + 1)));
    }
}
