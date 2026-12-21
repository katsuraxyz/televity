use std::fs;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;

use crate::agy::{AgyClient, AgyModelInfo};
use crate::config::is_running_as_root;
use crate::env_store::{detect_preferred_agy_bin, is_executable_file, PRODUCTION_ENV_PATH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warning,
    Failed,
}

impl CheckStatus {
    pub fn badge(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warning => "WARNING",
            CheckStatus::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreflightCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SystemPreflightReport {
    pub distro: String,
    pub arch: String,
    pub ram_summary: String,
    pub disk_summary: String,
    pub active_user: String,
    pub is_root: bool,
    pub sudo_available: bool,
    pub systemd_available: bool,
    pub service_active: bool,
    pub existing_env_found: bool,
    pub checks: Vec<PreflightCheck>,
}

impl SystemPreflightReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Failed)
    }

    pub fn warning_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warning)
            .count()
    }
}

/// Run Step 1 System Preflight checks (read-only; never modifies production files or services).
pub fn run_system_preflight(target_env_path: &Path) -> SystemPreflightReport {
    let distro = detect_linux_distro();
    let arch = std::env::consts::ARCH.to_string();
    let ram_summary = detect_ram_summary();
    let disk_summary = detect_disk_summary(Path::new("/"));
    let active_user = detect_active_user();
    let is_root = is_running_as_root();
    let sudo_available = command_exists("sudo");
    let systemd_available =
        Path::new("/run/systemd/system").is_dir() && command_exists("systemctl");
    let service_active = systemd_available && is_systemd_service_active("televity");
    let existing_env_found = target_env_path.exists() || Path::new(PRODUCTION_ENV_PATH).exists();

    let mut checks = Vec::new();

    checks.push(PreflightCheck {
        name: "Linux Distro & OS".to_string(),
        status: if cfg!(target_os = "linux") {
            CheckStatus::Pass
        } else {
            CheckStatus::Warning
        },
        detail: distro.clone(),
        remediation: None,
    });

    checks.push(PreflightCheck {
        name: "CPU Architecture".to_string(),
        status: CheckStatus::Pass,
        detail: arch.clone(),
        remediation: None,
    });

    checks.push(PreflightCheck {
        name: "RAM & Disk".to_string(),
        status: CheckStatus::Pass,
        detail: format!("RAM: {ram_summary} | Disk (/): {disk_summary}"),
        remediation: None,
    });

    checks.push(PreflightCheck {
        name: "Active User & Privilege".to_string(),
        status: if is_root || sudo_available {
            CheckStatus::Pass
        } else {
            CheckStatus::Warning
        },
        detail: format!(
            "user={active_user}, root={}, sudo={}",
            if is_root { "yes" } else { "no" },
            if sudo_available {
                "available"
            } else {
                "missing"
            }
        ),
        remediation: if !is_root && !sudo_available {
            Some(
                "Install `sudo` or run installer with root privileges for systemd management."
                    .to_string(),
            )
        } else {
            None
        },
    });

    checks.push(PreflightCheck {
        name: "Systemd Availability".to_string(),
        status: if systemd_available {
            CheckStatus::Pass
        } else {
            CheckStatus::Warning
        },
        detail: if systemd_available {
            "systemd active (/run/systemd/system)".to_string()
        } else {
            "systemd not active (foreground run only)".to_string()
        },
        remediation: None,
    });

    let dns_ok = check_dns_resolution("api.telegram.org:443");
    checks.push(PreflightCheck {
        name: "Network & DNS".to_string(),
        status: if dns_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Warning
        },
        detail: if dns_ok {
            "api.telegram.org resolved".to_string()
        } else {
            "Could not resolve api.telegram.org (offline or DNS restricted)".to_string()
        },
        remediation: if !dns_ok {
            Some("Check VPS DNS (/etc/resolv.conf) and outbound HTTPS (port 443).".to_string())
        } else {
            None
        },
    });

    let missing_deps = check_required_dependencies(&["tar", "curl"]);
    checks.push(PreflightCheck {
        name: "Dependencies (tar, curl)".to_string(),
        status: if missing_deps.is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Failed
        },
        detail: if missing_deps.is_empty() {
            "All core tools present".to_string()
        } else {
            format!("Missing: {}", missing_deps.join(", "))
        },
        remediation: if !missing_deps.is_empty() {
            Some(format!(
                "apt-get update && apt-get install -y {}",
                missing_deps.join(" ")
            ))
        } else {
            None
        },
    });

    checks.push(PreflightCheck {
        name: "Existing Installation".to_string(),
        status: if existing_env_found {
            CheckStatus::Warning
        } else {
            CheckStatus::Pass
        },
        detail: if existing_env_found {
            format!(
                "Existing config detected (target: {}; prod: {})",
                target_env_path.display(),
                PRODUCTION_ENV_PATH
            )
        } else {
            "Fresh installation (no existing config)".to_string()
        },
        remediation: None,
    });

    checks.push(PreflightCheck {
        name: "Service & Polling Conflict".to_string(),
        status: if service_active {
            CheckStatus::Warning
        } else {
            CheckStatus::Pass
        },
        detail: if service_active {
            "televity.service is ACTIVE — do not run a second dispatcher with the same Telegram token".to_string()
        } else {
            "No conflicting televity.service active".to_string()
        },
        remediation: if service_active {
            Some("Stop existing service only during planned deployment or use an isolated test bot token.".to_string())
        } else {
            None
        },
    });

    SystemPreflightReport {
        distro,
        arch,
        ram_summary,
        disk_summary,
        active_user,
        is_root,
        sudo_available,
        systemd_available,
        service_active,
        existing_env_found,
        checks,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgyCliStatus {
    Ready,
    MissingBinary,
    NotExecutable,
    NotAuthenticated,
    ExecutionError(String),
}

#[derive(Debug, Clone)]
pub struct AgyCliProbeReport {
    pub binary_path: PathBuf,
    pub status: AgyCliStatus,
    pub version: Option<String>,
    pub authenticated: bool,
    pub models: Vec<AgyModelInfo>,
    pub detail: String,
    pub guidance: Option<String>,
}

/// Step 2 — Thoroughly detect and verify the Antigravity CLI (`agy`) BEFORE Telegram setup.
/// Never assumes the CLI is ready merely because a file exists at the path.
pub async fn probe_antigravity_cli(custom_bin: Option<&Path>) -> AgyCliProbeReport {
    let bin = custom_bin
        .map(Path::to_path_buf)
        .unwrap_or_else(detect_preferred_agy_bin);

    if !bin.exists() {
        return AgyCliProbeReport {
            binary_path: bin.clone(),
            status: AgyCliStatus::MissingBinary,
            version: None,
            authenticated: false,
            models: Vec::new(),
            detail: format!("Antigravity CLI binary not found at {}", bin.display()),
            guidance: Some(
                "Install the official Antigravity CLI (e.g. `curl -fsSL https://antigravity.google/install.sh | sh`) or specify a custom binary path."
                    .to_string(),
            ),
        };
    }

    if !is_executable_file(&bin) {
        return AgyCliProbeReport {
            binary_path: bin.clone(),
            status: AgyCliStatus::NotExecutable,
            version: None,
            authenticated: false,
            models: Vec::new(),
            detail: format!("File exists at {} but is not executable", bin.display()),
            guidance: Some(format!(
                "Run `chmod +x {}` or check ACL permissions.",
                bin.display()
            )),
        };
    }

    let client = AgyClient::new(bin.clone(), PathBuf::from("/tmp"), Duration::from_secs(15));
    let version = match client.version().await {
        Ok(v) => v,
        Err(err) => {
            return AgyCliProbeReport {
                binary_path: bin,
                status: AgyCliStatus::ExecutionError(err.to_string()),
                version: None,
                authenticated: false,
                models: Vec::new(),
                detail: format!("Binary found, but `--version` failed: {err}"),
                guidance: Some(
                    "Verify the binary is a valid official Antigravity CLI installation."
                        .to_string(),
                ),
            };
        }
    };

    match client.list_models().await {
        Ok(models) if !models.is_empty() => AgyCliProbeReport {
            binary_path: bin,
            status: AgyCliStatus::Ready,
            version: Some(version.clone()),
            authenticated: true,
            models: models.clone(),
            detail: format!(
                "Antigravity CLI v{version} ready — authenticated, {} model(s) discovered",
                models.len()
            ),
            guidance: None,
        },
        Ok(_) => AgyCliProbeReport {
            binary_path: bin,
            status: AgyCliStatus::NotAuthenticated,
            version: Some(version),
            authenticated: false,
            models: Vec::new(),
            detail: "CLI executable works, but `agy models` returned no available models (likely not signed in)."
                .to_string(),
            guidance: Some(
                "Run `agy login` via the official Antigravity CLI auth flow, then press 'r' to re-check."
                    .to_string(),
            ),
        },
        Err(err) => {
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            let is_auth = lower.contains("auth")
                || lower.contains("login")
                || lower.contains("sign in")
                || lower.contains("credential")
                || lower.contains("unauthenticated");
            AgyCliProbeReport {
                binary_path: bin,
                status: if is_auth {
                    AgyCliStatus::NotAuthenticated
                } else {
                    AgyCliStatus::ExecutionError(msg.clone())
                },
                version: Some(version),
                authenticated: false,
                models: Vec::new(),
                detail: if is_auth {
                    format!("CLI requires Google authentication: {msg}")
                } else {
                    format!("`agy models` failed: {msg}")
                },
                guidance: Some(
                    "Run `agy login` using the official Antigravity CLI login flow, then re-probe."
                        .to_string(),
                ),
            }
        }
    }
}

pub fn is_systemd_service_active(service: &str) -> bool {
    StdCommand::new("systemctl")
        .args(["is-active", "--quiet", service])
        .status()
        .is_ok_and(|s| s.success())
}

fn command_exists(name: &str) -> bool {
    StdCommand::new("sh")
        .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
        .status()
        .is_ok_and(|s| s.success())
}

fn check_required_dependencies(deps: &[&str]) -> Vec<String> {
    deps.iter()
        .filter(|d| !command_exists(d))
        .map(|d| (*d).to_string())
        .collect()
}

fn check_dns_resolution(host_port: &str) -> bool {
    host_port
        .to_socket_addrs()
        .is_ok_and(|mut it| it.next().is_some())
}

fn detect_linux_distro() -> String {
    if let Ok(raw) = fs::read_to_string("/etc/os-release") {
        for line in raw.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return val.trim_matches('"').to_string();
            }
        }
    }
    std::env::consts::OS.to_string()
}

fn detect_ram_summary() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
        }
        if total_kb > 0 {
            return format!(
                "{:.1} GiB free / {:.1} GiB total",
                avail_kb as f64 / 1_048_576.0,
                total_kb as f64 / 1_048_576.0
            );
        }
    }
    "unknown".to_string()
}

fn detect_disk_summary(path: &Path) -> String {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
            let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: valid NUL-terminated path passed to statvfs.
            let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
            if rc == 0 {
                // SAFETY: statvfs succeeded and initialized `stat`.
                let st = unsafe { stat.assume_init() };
                let frsize = st.f_frsize as f64;
                let total_gb = (st.f_blocks as f64 * frsize) / 1_073_741_824.0;
                let avail_gb = (st.f_bavail as f64 * frsize) / 1_073_741_824.0;
                return format!("{avail_gb:.1} GiB free / {total_gb:.1} GiB total");
            }
        }
    }
    "unknown".to_string()
}

fn detect_active_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| {
            if is_running_as_root() {
                "root".to_string()
            } else {
                "unknown".to_string()
            }
        })
}
