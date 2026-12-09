use std::{ops::Deref, path::PathBuf};

use clap::{Args, Parser, Subcommand};

/// sbe — Run commands in a kernel-enforced sandbox with supply chain attack
/// protection.
///
/// Wraps any command in `sandbox-exec` (macOS) or Landlock + seccomp (Linux)
/// with sensible defaults per language ecosystem (Node.js, Rust, Python,
/// Elixir, Java).
#[derive(Debug, Parser)]
#[command(name = "sbe", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Execute a command inside the sandbox.
    Run(RunArgs),

    /// Print resolved config and the policy that would be installed
    /// (SBPL on macOS, Landlock+seccomp YAML on Linux) without executing.
    Inspect(InspectArgs),

    /// List available profiles and their defaults.
    Profiles,
}

/// Policy and environment flags shared between `run` and `inspect`.
#[derive(Debug, Clone, Args)]
pub struct CommonArgs {
    /// Require the fail-closed 0.4 security boundary. The default standard
    /// mode favors compatibility while preserving core host protections.
    #[arg(long)]
    pub strict: bool,

    /// Use a specific profile (overrides auto-detect).
    #[arg(short = 'p', long)]
    pub profile: Option<String>,

    /// Add domain to network allowlist (repeatable).
    #[arg(short = 'n', long = "allow-domain", action = clap::ArgAction::Append)]
    pub allow_domain: Vec<String>,

    /// Remove domain from network allowlist (repeatable).
    #[arg(short = 'N', long = "deny-domain", action = clap::ArgAction::Append)]
    pub deny_domain: Vec<String>,

    /// Add writable path (repeatable).
    #[arg(short = 'w', long = "allow-write", action = clap::ArgAction::Append)]
    pub allow_write: Vec<PathBuf>,

    /// Add readable path (repeatable). Built-in secret denials still win.
    #[arg(long = "allow-read", action = clap::ArgAction::Append)]
    pub allow_read: Vec<PathBuf>,

    /// Add read-denied path (repeatable).
    #[arg(short = 'r', long = "deny-read", action = clap::ArgAction::Append)]
    pub deny_read: Vec<PathBuf>,

    /// Allow execution of binary (repeatable).
    #[arg(short = 'e', long = "allow-exec", action = clap::ArgAction::Append)]
    pub allow_exec: Vec<PathBuf>,

    /// Deny execution of binary (repeatable).
    #[arg(short = 'E', long = "deny-exec", action = clap::ArgAction::Append)]
    pub deny_exec: Vec<PathBuf>,

    /// Allow build-time downloads from a domain (enables curl/wget, adds to proxy allowlist).
    #[arg(short = 'f', long = "allow-fetch", action = clap::ArgAction::Append)]
    pub allow_fetch: Vec<String>,

    /// Disable network sandboxing entirely.
    #[arg(long)]
    pub allow_all_network: bool,

    /// Disable the proxy and allow direct TCP only on port 443.
    #[arg(long)]
    pub no_proxy: bool,

    /// Legacy alias for --allow-insecure-linux-network.
    #[arg(long, hide = true)]
    pub allow_degraded: bool,

    /// Opt in to Linux's destination-port-only network compatibility mode.
    /// This does not provide strict domain confinement against malicious code.
    #[arg(long)]
    pub allow_insecure_linux_network: bool,

    /// Trust an automatically discovered project `.sbe.yaml` to add
    /// filesystem, execution, environment, or broad-network grants.
    /// Standard mode already accepts project network requirements.
    #[arg(long)]
    pub trust_project_config: bool,

    /// Preserve one variable from the parent environment (repeatable).
    #[arg(long = "keep-env", action = clap::ArgAction::Append)]
    pub keep_env: Vec<String>,

    /// Set one child environment variable as NAME=VALUE (repeatable).
    #[arg(long = "env", action = clap::ArgAction::Append)]
    pub env: Vec<String>,

    /// Use specific config file.
    #[arg(short = 'c', long)]
    pub config: Option<PathBuf>,

    /// The command and arguments to run or inspect inside the sandbox.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

/// Arguments for `sbe run`.
#[derive(Debug, Parser)]
pub struct RunArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Request correlated violation streaming; fails when the backend reports it unavailable.
    #[arg(long)]
    pub audit: bool,

    /// Request a private violation log; fails when correlated auditing is unavailable.
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Print resolved policy to stdout, do not execute.
    #[arg(long)]
    pub dry_run: bool,

    /// Verbose output.
    #[arg(short = 'v', long)]
    pub verbose: bool,
}

impl Deref for RunArgs {
    type Target = CommonArgs;

    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

/// Arguments for `sbe inspect`.
#[derive(Debug, Parser)]
pub struct InspectArgs {
    #[command(flatten)]
    pub common: CommonArgs,
}

impl InspectArgs {
    /// Convert inspect args into equivalent run args for profile resolution.
    pub fn as_run_args(&self) -> RunArgs {
        RunArgs {
            common: self.common.clone(),
            audit: false,
            audit_log: None,
            dry_run: true,
            verbose: false,
        }
    }
}
