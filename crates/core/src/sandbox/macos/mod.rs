//! macOS sandbox backend — `sandbox-exec` / Seatbelt Profile Language.

mod exec;
pub mod sbpl;

use std::{collections::HashMap, path::Path, process::ExitStatus};

use crate::{
    error::CoreError,
    profile::SandboxProfile,
    sandbox::{BackendFeatures, BackendInfo, BackendOptions, SandboxBackend, SecurityMode},
};

/// macOS backend wrapping `/usr/bin/sandbox-exec`.
#[derive(Debug)]
pub struct MacosSandbox {
    info: BackendInfo,
    security_mode: SecurityMode,
}

impl MacosSandbox {
    /// Construct the backend after verifying `sandbox-exec` is available.
    pub fn new() -> Result<Self, CoreError> {
        Self::new_with_options(BackendOptions::default())
    }

    /// Constructor variant that takes [`BackendOptions`]; macOS ignores
    /// `allow_degraded` because there is no degraded path on this platform.
    pub fn new_with_options(options: BackendOptions) -> Result<Self, CoreError> {
        Self::new_with_mode(options, SecurityMode::Standard)
    }

    /// Constructor variant that selects the product-level security contract.
    pub fn new_with_mode(
        _options: BackendOptions,
        security_mode: SecurityMode,
    ) -> Result<Self, CoreError> {
        if !Path::new("/usr/bin/sandbox-exec").exists() {
            return Err(CoreError::BackendUnavailable {
                reason: "sandbox-exec not found at /usr/bin/sandbox-exec; this may indicate \
                         System Integrity Protection (SIP) issues or a non-standard macOS \
                         installation"
                    .to_owned(),
            });
        }

        let kernel = kernel_version();
        let info = BackendInfo {
            name: "sandbox-exec",
            kernel,
            features: BackendFeatures {
                fs_write: true,
                fs_read: true,
                exec_allowlist: true,
                net_port_filter: true,
                // Modern macOS does not guarantee that Seatbelt denials are
                // emitted to a process-correlatable public log stream. Merely
                // finding `/usr/bin/log` is not evidence of that capability.
                audit_stream: false,
            },
        };
        Ok(Self {
            info,
            security_mode,
        })
    }
}

impl SandboxBackend for MacosSandbox {
    fn name(&self) -> &'static str {
        self.info.name
    }

    fn info(&self) -> &BackendInfo {
        &self.info
    }

    fn render_policy(
        &self,
        profile: &SandboxProfile,
        proxy_port: Option<u16>,
    ) -> Result<String, CoreError> {
        sbpl::generate(profile, proxy_port, self.security_mode)
    }

    fn run(
        &self,
        profile: &SandboxProfile,
        proxy_port: Option<u16>,
        command: &[String],
        extra_env: &HashMap<String, String>,
        pid_tx: Option<tokio::sync::oneshot::Sender<u32>>,
    ) -> impl std::future::Future<Output = Result<ExitStatus, CoreError>> + Send {
        exec::run_sandboxed(
            profile,
            proxy_port,
            command,
            extra_env,
            self.security_mode,
            pid_tx,
        )
    }
}

fn kernel_version() -> String {
    // Query the kernel directly via uname(3) instead of spawning an external
    // `uname` binary through PATH.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } == 0 {
        // SAFETY: POSIX guarantees `sysname` and `release` are NUL-terminated.
        let sysname = unsafe { std::ffi::CStr::from_ptr(uts.sysname.as_ptr()) }.to_string_lossy();
        let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy();
        let combined = format!("{} {}", sysname.trim(), release.trim());
        if !combined.trim().is_empty() {
            return combined;
        }
    }
    "Darwin (unknown)".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_report_darwin_kernel_via_uname() {
        let version = kernel_version();
        assert!(
            version.starts_with("Darwin "),
            "unexpected kernel version: {version}"
        );
    }
}
