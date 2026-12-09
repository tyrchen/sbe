use std::{
    collections::BTreeSet,
    fmt::Write,
    path::{Path, PathBuf},
};

use crate::{
    config::{PathKind, SandboxPath},
    error::CoreError,
    profile::{NetworkMode, SandboxProfile},
    sandbox::SecurityMode,
};

/// Generate a Seatbelt Profile Language (SBPL) policy string from a `SandboxProfile`.
///
/// The profile follows a deny-by-default philosophy:
/// - All writes denied except explicit allowlist
/// - All reads allowed except explicit denylist (secrets)
/// - All network denied except proxy/localhost
/// - All risky process-exec denied
pub fn generate(
    profile: &SandboxProfile,
    proxy_port: Option<u16>,
    security_mode: SecurityMode,
) -> Result<String, CoreError> {
    let mut sb = String::with_capacity(4096);

    if profile.name.chars().any(char::is_control) {
        return Err(CoreError::ProfileLint(
            "profile name contains control characters".to_owned(),
        ));
    }

    writeln!(sb, "(version 1)").ok();
    writeln!(sb).ok();
    writeln!(sb, ";; sbe sandbox profile: {}", profile.name).ok();
    writeln!(sb, ";; Policy: deny by default, allow explicit exceptions").ok();
    writeln!(sb, "(deny default)").ok();
    writeln!(sb).ok();

    section_process(&mut sb, profile)?;
    section_file_read(&mut sb, profile)?;
    section_file_write(&mut sb, profile)?;
    section_network(&mut sb, profile, proxy_port, security_mode)?;
    section_misc(&mut sb);

    Ok(sb)
}

/// Shared temporary roots on macOS. Writes are never granted here by default;
/// the run's private root (`TMPDIR`) is the only writable temp location.
const SHARED_TEMP_ROOTS: [&str; 3] = ["/private/tmp", "/private/var/tmp", "/private/var/folders"];

/// SBPL filter matching `/private/tmp/claude-*` and everything below it.
const CLAUDE_TEMP_FILTER: &str = "(regex #\"^/private/tmp/claude-[^/]*(/|$)\")";

/// Paths under `root` that the caller or the runtime explicitly granted for
/// reading, writing or executing; they win over the shared-temp read deny.
fn shared_temp_read_exceptions<'a>(profile: &'a SandboxProfile, root: &str) -> BTreeSet<&'a Path> {
    profile
        .allow_read
        .iter()
        .chain(&profile.allow_write)
        .chain(&profile.allow_exec)
        .map(|sandbox_path| sandbox_path.path.as_path())
        .chain(profile.ephemeral_write_exec.iter().map(PathBuf::as_path))
        .filter(|path| path.starts_with(root))
        .collect()
}

/// Emit `(deny <operation> (require-all <filter> (require-not (subpath ..))...))`.
fn write_shared_temp_deny(
    sb: &mut String,
    operation: &str,
    filter: &str,
    exceptions: &BTreeSet<&Path>,
) -> Result<(), CoreError> {
    writeln!(sb, "(deny {operation}").ok();
    writeln!(sb, "    (require-all").ok();
    writeln!(sb, "        {filter}").ok();
    for exception in exceptions {
        let exception = validated_sbpl_path(exception)?;
        writeln!(sb, "        (require-not (subpath \"{exception}\"))").ok();
    }
    writeln!(sb, "    )").ok();
    writeln!(sb, ")").ok();
    Ok(())
}

fn section_process(sb: &mut String, profile: &SandboxProfile) -> Result<(), CoreError> {
    writeln!(sb, ";; Process control").ok();
    writeln!(sb, "(allow process-fork)").ok();
    writeln!(sb, "(allow process-exec").ok();

    for sp in &profile.allow_exec {
        write_sandbox_path(sb, sp, "    ")?;
    }

    writeln!(sb, ")").ok();

    // Shared temporary roots never host executables: a download-then-run
    // chain inside the sandbox must fail. This rule comes after the allow
    // above (later rules win). Only the run's own private root and explicit
    // exec grants are carved back, because build tools legitimately execute
    // artifacts from there (e.g. Cargo build scripts in CARGO_TARGET_DIR).
    for shared in SHARED_TEMP_ROOTS {
        let exceptions: BTreeSet<&Path> = profile
            .allow_exec
            .iter()
            .map(|sandbox_path| sandbox_path.path.as_path())
            .chain(profile.ephemeral_write_exec.iter().map(PathBuf::as_path))
            .filter(|path| path.starts_with(shared))
            .collect();
        write_shared_temp_deny(
            sb,
            "process-exec",
            &format!("(subpath \"{shared}\")"),
            &exceptions,
        )?;
    }

    if !profile.deny_exec.is_empty() {
        writeln!(sb, "(deny process-exec").ok();
        for sp in &profile.deny_exec {
            write_sandbox_path(sb, sp, "    ")?;
        }
        writeln!(sb, ")").ok();
    }

    writeln!(sb).ok();
    Ok(())
}

fn section_file_read(sb: &mut String, profile: &SandboxProfile) -> Result<(), CoreError> {
    writeln!(sb, ";; File reads: allow most, deny secrets").ok();
    writeln!(sb, "(allow file-read*)").ok();

    // `/private/tmp` and `/private/var/tmp` are readable, except the Claude
    // Code state under `/private/tmp/claude-*` (scratchpads, tool outputs and
    // agent transcripts). Metadata stays readable there so that `fstat` of a
    // redirected stdout still works: runtimes such as Node abort on any
    // inherited-stdio error other than EBADF.
    let claude_exceptions = shared_temp_read_exceptions(profile, "/private/tmp");
    write_shared_temp_deny(sb, "file-read-data", CLAUDE_TEMP_FILTER, &claude_exceptions)?;

    // `/private/var/folders` holds every same-user process's per-user temp and
    // cache data. Deny contents (data and listings) while carving back this
    // invocation's private root and explicit read grants. Metadata stays
    // readable for the same reason as above.
    let folders_exceptions = shared_temp_read_exceptions(profile, "/private/var/folders");
    write_shared_temp_deny(
        sb,
        "file-read-data",
        "(subpath \"/private/var/folders\")",
        &folders_exceptions,
    )?;

    if !profile.deny_read.is_empty() {
        writeln!(sb, "(deny file-read*").ok();
        for sp in &profile.deny_read {
            write_sandbox_path(sb, sp, "    ")?;
            if let Some(resolved) = resolved_deny_read_path(sp)? {
                write_sandbox_path(sb, &resolved, "    ")?;
            }
        }
        writeln!(sb, ")").ok();
    }

    writeln!(sb).ok();
    Ok(())
}

#[allow(
    clippy::disallowed_methods,
    reason = "SBPL is synchronous and must canonicalize denyRead aliases before launch"
)]
fn resolved_deny_read_path(path: &SandboxPath) -> Result<Option<SandboxPath>, CoreError> {
    let resolved = match std::fs::canonicalize(&path.path) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(CoreError::ProfileLint(format!(
                "cannot resolve denyRead path '{}': {error}",
                path.path.display()
            )));
        }
    };
    Ok((resolved != path.path).then_some(SandboxPath {
        path: resolved,
        kind: path.kind,
    }))
}

fn section_file_write(sb: &mut String, profile: &SandboxProfile) -> Result<(), CoreError> {
    writeln!(sb, ";; File writes: deny all, allow specific paths").ok();
    writeln!(sb, "(deny file-write*)").ok();

    if !profile.allow_write.is_empty() {
        writeln!(sb, "(allow file-write*").ok();
        for sp in &profile.allow_write {
            write_sandbox_path(sb, sp, "    ")?;
        }
        // /dev/null and /dev/zero — used by Stdio::null() in build scripts
        writeln!(sb, "    (literal \"/dev/null\")").ok();
        writeln!(sb, "    (literal \"/dev/zero\")").ok();
        writeln!(sb, ")").ok();
    }

    writeln!(sb).ok();
    Ok(())
}

fn section_network(
    sb: &mut String,
    profile: &SandboxProfile,
    proxy_port: Option<u16>,
    security_mode: SecurityMode,
) -> Result<(), CoreError> {
    writeln!(sb, ";; Network").ok();

    match profile.network_mode {
        NetworkMode::AllowAll => {
            writeln!(sb, "(allow network*)").ok();
        }
        NetworkMode::DenyAll => {
            writeln!(sb, "(deny network*)").ok();
        }
        NetworkMode::Proxy => {
            let port = proxy_port.ok_or_else(|| {
                CoreError::Backend("proxy network mode has no live proxy port".to_owned())
            })?;
            writeln!(sb, "(deny network*)").ok();
            writeln!(sb, "(allow network-outbound").ok();
            writeln!(sb, "    (remote tcp \"localhost:{port}\")").ok();
            if !security_mode.is_strict() {
                writeln!(sb, "    (remote ip \"localhost:*\")").ok();
            }
            writeln!(sb, ")").ok();
            if !security_mode.is_strict() {
                writeln!(sb, "(allow network-inbound (local ip \"localhost:*\"))").ok();
            }
        }
        NetworkMode::DirectHttps443 => {
            writeln!(sb, "(deny network*)").ok();
            writeln!(sb, "(allow network-outbound").ok();
            writeln!(sb, "    (remote tcp \"*:443\")").ok();
            if !security_mode.is_strict() {
                writeln!(sb, "    (remote ip \"localhost:*\")").ok();
            }
            writeln!(sb, "    (literal \"/private/var/run/mDNSResponder\")").ok();
            writeln!(sb, ")").ok();
            if !security_mode.is_strict() {
                writeln!(sb, "(allow network-inbound (local ip \"localhost:*\"))").ok();
            }
        }
    }

    if !security_mode.is_strict() && profile.network_mode != NetworkMode::DenyAll {
        // Standard mode intentionally trusts ordinary same-user local build
        // services. Keep IP traffic constrained by the mode-specific rules
        // above while allowing pathname Unix-domain clients and servers.
        writeln!(
            sb,
            "(allow network-bind network-inbound (local unix-socket))"
        )
        .ok();
        writeln!(sb, "(allow network-outbound (remote unix-socket))").ok();
    }

    writeln!(sb).ok();
    Ok(())
}

fn section_misc(sb: &mut String) {
    writeln!(sb, ";; Miscellaneous required permissions").ok();
    writeln!(sb, "(allow sysctl-read)").ok();
    writeln!(sb, "(allow mach-lookup").ok();
    writeln!(sb, "    (global-name \"com.apple.system.logger\")").ok();
    writeln!(
        sb,
        "    (global-name \"com.apple.system.notification_center\")"
    )
    .ok();
    writeln!(
        sb,
        "    (global-name \"com.apple.CoreServices.coreservicesd\")"
    )
    .ok();
    writeln!(
        sb,
        "    (global-name \"com.apple.distributed_notifications@Mu\")"
    )
    .ok();
    writeln!(
        sb,
        "    (global-name-regex #\"^com\\.apple\\.cfprefsd\\.\")"
    )
    .ok();
    writeln!(sb, "    (global-name-regex #\"^com\\.apple\\.lsd\\.\")").ok();
    writeln!(sb, ")").ok();
    // A sandboxed process must be able to tear down workers and other
    // descendants it created. Target-scoping keeps the capability narrow:
    // it does not authorize signals to the parent, siblings, or unrelated
    // same-user processes.
    writeln!(sb, "(allow signal (target self) (target children))").ok();
}

/// Write an SBPL path filter from a `SandboxPath`.
///
/// - `Subpath` → `(subpath "/path")` (matches directory and all contents)
/// - `Literal` → `(literal "/path")` (exact file match only)
/// - `Regex`   → `(regex #"pattern")` (regex match against absolute path)
fn write_sandbox_path(sb: &mut String, sp: &SandboxPath, indent: &str) -> Result<(), CoreError> {
    let encoded = validated_sbpl_path(&sp.path)?;
    match sp.kind {
        PathKind::Subpath => {
            writeln!(sb, "{indent}(subpath \"{encoded}\")").ok();
        }
        PathKind::Literal => {
            writeln!(sb, "{indent}(literal \"{encoded}\")").ok();
        }
        PathKind::Regex => {
            writeln!(sb, "{indent}(regex #\"{encoded}\")").ok();
        }
    }
    Ok(())
}

fn validated_sbpl_path(path: &Path) -> Result<String, CoreError> {
    let raw = path.to_str().ok_or_else(|| {
        CoreError::ProfileLint(format!(
            "macOS SBPL does not support non-UTF-8 path: {:?}",
            path
        ))
    })?;
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(CoreError::ProfileLint(format!(
            "SBPL path contains a control character: {:?}",
            path
        )));
    }
    Ok(encode_sbpl_string(raw))
}

fn encode_sbpl_string(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => encoded.push_str("\\\\"),
            '"' => encoded.push_str("\\\""),
            _ => encoded.push(ch),
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt, path::PathBuf};

    use super::*;
    use crate::detect::Ecosystem;

    const fn strict_options() -> SecurityMode {
        SecurityMode::Strict
    }

    #[test]
    fn test_should_generate_valid_sbpl_for_node() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        assert!(sbpl.contains("(version 1)"));
        assert!(sbpl.contains("(deny default)"));
        assert!(sbpl.contains("(allow process-fork)"));
        assert!(sbpl.contains("(allow file-read*)"));
        assert!(sbpl.contains("(deny file-write*)"));
        assert!(sbpl.contains("(deny file-read*"));
        // Directories use subpath
        assert!(sbpl.contains("(subpath \"/Users/test/.ssh\")"));
        // Only expected build outputs, not the project root, are writable.
        assert!(sbpl.contains("(subpath \"/Users/test/project/node_modules\")"));
        assert!(!sbpl.contains("(subpath \"/Users/test/project\")"));
        // Files use literal
        assert!(sbpl.contains("(literal \"/usr/bin/osascript\")"));
    }

    #[test]
    fn test_should_generate_proxy_network_rules() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        assert!(sbpl.contains("(remote tcp \"localhost:12345\")"));
        assert!(!sbpl.contains("remote ip \"localhost:*\""));
    }

    #[test]
    fn standard_proxy_mode_allows_local_build_services() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Rust, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), SecurityMode::Standard).unwrap();

        assert!(sbpl.contains("(remote tcp \"localhost:12345\")"));
        assert!(sbpl.contains("(remote ip \"localhost:*\")"));
        assert!(sbpl.contains("(allow network-inbound (local ip \"localhost:*\"))"));
        assert!(sbpl.contains("(allow network-bind network-inbound (local unix-socket))"));
        assert!(sbpl.contains("(allow network-outbound (remote unix-socket))"));
    }

    #[test]
    fn strict_proxy_mode_does_not_allow_ambient_unix_sockets() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Rust, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), SecurityMode::Strict).unwrap();

        assert!(!sbpl.contains("(local unix-socket)"));
        assert!(!sbpl.contains("(remote unix-socket)"));
    }

    #[test]
    fn test_should_generate_allow_all_network() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let mut profile = SandboxProfile::for_ecosystem(Ecosystem::Rust, &home, &pwd);
        profile.allow_all_network = true;
        profile.recompute_network_mode();
        let sbpl = generate(&profile, None, strict_options()).unwrap();

        assert!(sbpl.contains("(allow network*)"));
        assert!(!sbpl.contains("(deny network*)"));
    }

    #[test]
    fn test_should_only_include_private_temp_in_write_allow() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let mut profile = SandboxProfile::for_ecosystem(Ecosystem::Python, &home, &pwd);
        profile
            .allow_write
            .push(SandboxPath::dir(PathBuf::from("/private/tmp/sbe-private")));
        profile
            .ephemeral_write_exec
            .push(PathBuf::from("/private/tmp/sbe-private"));
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        assert!(sbpl.contains("/private/tmp/sbe-private"));
        // The private root is carved out of the exec deny for /private/tmp only.
        assert!(sbpl.contains(
            "(deny process-exec\n    (require-all\n        (subpath \"/private/tmp\")\n        \
             (require-not (subpath \"/private/tmp/sbe-private\"))"
        ));
        assert!(sbpl.contains(
            "(deny process-exec\n    (require-all\n        (subpath \"/private/var/tmp\")\n    )"
        ));
        let expected_var_folders = concat!(
            "(deny process-exec\n",
            "    (require-all\n",
            "        (subpath \"/private/var/folders\")\n",
            "    )"
        );
        assert!(sbpl.contains(expected_var_folders));
    }

    #[test]
    fn test_should_deny_exec_in_shared_temp_after_exec_allow() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        let allow = sbpl.find("(allow process-exec").unwrap();
        let deny = sbpl.find("(deny process-exec").unwrap();
        assert!(
            allow < deny,
            "later deny must override the broad exec allow"
        );
        assert_eq!(
            sbpl.matches("(deny process-exec\n    (require-all").count(),
            3
        );
    }

    #[test]
    fn test_should_allow_tmp_reads_but_deny_claude_state_and_var_folders_contents() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let mut profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        profile
            .allow_read
            .push(SandboxPath::dir(PathBuf::from("/private/tmp/claude-501")));
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        // No blanket read deny: /private/tmp and /private/var/tmp stay readable.
        assert!(!sbpl.contains("(deny file-read*\n    (require-all"));
        assert!(!sbpl.contains(
            "(deny file-read-data\n    (require-all\n        (subpath \"/private/tmp\")"
        ));
        // Claude state is content-denied (metadata allowed), with explicit grants winning.
        assert!(sbpl.contains(
            "(deny file-read-data\n    (require-all\n        (regex \
             #\"^/private/tmp/claude-[^/]*(/|$)\")\n        (require-not (subpath \
             \"/private/tmp/claude-501\"))"
        ));
        assert!(sbpl.contains(
            "(deny file-read-data\n    (require-all\n        (subpath \"/private/var/folders\")"
        ));
    }

    #[test]
    fn test_should_generate_no_proxy_mode() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let mut profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        profile.enable_proxy = false;
        profile.recompute_network_mode();
        let sbpl = generate(&profile, None, strict_options()).unwrap();

        assert!(sbpl.contains("(remote tcp \"*:443\")"));
        assert!(!sbpl.contains("(remote ip \"localhost:*\")"));
        assert!(!sbpl.contains("(remote tcp \"localhost:"));
    }

    #[test]
    fn test_should_deny_network_when_no_domains_and_no_allow_all() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let mut profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        profile.allow_domains.clear();
        profile.recompute_network_mode();
        let sbpl = generate(&profile, None, strict_options()).unwrap();

        assert!(sbpl.contains("(deny network*)"));
        assert!(!sbpl.contains("(remote tcp \"*:443\")"));
        assert!(!sbpl.contains("(local unix-socket)"));
        assert!(!sbpl.contains("(remote unix-socket)"));

        let standard = generate(&profile, None, SecurityMode::Standard).unwrap();
        assert!(standard.contains("(deny network*)"));
        assert!(!standard.contains("(local unix-socket)"));
        assert!(!standard.contains("(remote unix-socket)"));
    }

    #[test]
    fn test_should_generate_for_all_ecosystems() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");

        for eco in Ecosystem::ALL {
            let profile = SandboxProfile::for_ecosystem(eco, &home, &pwd);
            let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();
            assert!(sbpl.contains("(version 1)"), "missing version for {eco}");
            assert!(
                sbpl.contains("(deny default)"),
                "missing deny default for {eco}"
            );
        }
    }

    #[test]
    fn test_should_use_literal_for_files_and_subpath_for_dirs() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Rust, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        // Individual binaries should be literal
        assert!(sbpl.contains("(literal \"/bin/sh\")"));
        assert!(sbpl.contains("(literal \"/usr/bin/cc\")"));
        // Directories should be subpath
        assert!(sbpl.contains("(subpath \"/Users/test/.cargo/bin\")"));
        assert!(sbpl.contains("(subpath \"/Users/test/.rustup/toolchains\")"));
    }

    #[test]
    fn test_should_scope_mach_lookup() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        // Should have scoped mach-lookup, not blanket allow
        assert!(sbpl.contains("(allow mach-lookup"));
        assert!(sbpl.contains("global-name"));
        assert!(!sbpl.contains("(allow mach-lookup)"));
        assert!(!sbpl.contains("com.apple.SecurityServer"));
        assert!(!sbpl.contains("ipc-posix-shm"));
    }

    #[test]
    fn test_should_scope_signals_to_self_and_children() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        assert!(sbpl.contains("(allow signal (target self) (target children))"));
        assert!(!sbpl.contains("(allow signal*)"));
        assert!(!sbpl.contains("(allow signal)"));
    }

    #[test]
    fn test_should_escape_sbpl_path_syntax() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let mut profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        profile
            .allow_write
            .push(SandboxPath::file(PathBuf::from("/tmp/a\"b\\c")));
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();
        assert!(sbpl.contains("(literal \"/tmp/a\\\"b\\\\c\")"));
    }

    #[test]
    fn test_should_reject_control_characters_in_paths() {
        let home = PathBuf::from("/Users/test");
        let pwd = PathBuf::from("/Users/test/project");
        let mut profile = SandboxProfile::for_ecosystem(Ecosystem::Node, &home, &pwd);
        profile
            .allow_write
            .push(SandboxPath::file(PathBuf::from("/tmp/a\nb")));
        assert!(generate(&profile, Some(12345), strict_options()).is_err());
    }

    #[test]
    fn test_should_reject_non_utf8_paths() {
        let path = PathBuf::from(OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]));
        assert!(validated_sbpl_path(&path).is_err());
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "synchronous filesystem setup is isolated to this SBPL regression test"
    )]
    fn deny_read_includes_resolved_symlink_target() {
        let directory = tempfile::tempdir().unwrap();
        let protected = directory.path().join("dotfiles/ssh");
        std::fs::create_dir_all(&protected).unwrap();
        let canonical_protected = std::fs::canonicalize(&protected).unwrap();
        let alias = directory.path().join(".ssh");
        std::os::unix::fs::symlink(&protected, &alias).unwrap();

        let mut profile =
            SandboxProfile::for_ecosystem(Ecosystem::Rust, directory.path(), directory.path());
        profile.deny_read = vec![SandboxPath::dir(alias.clone())];
        let sbpl = generate(&profile, Some(12345), strict_options()).unwrap();

        assert!(sbpl.contains(&format!("(subpath \"{}\")", alias.display())));
        assert!(sbpl.contains(&format!("(subpath \"{}\")", canonical_protected.display())));
    }
}
