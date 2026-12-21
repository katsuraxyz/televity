use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use tracing::info;

use crate::approval::{ApprovalPolicyMode, CustomApprovalRules};
use crate::security::{is_sensitive_credential_path, validate_model_id};

pub const DEFAULT_AGY_BIN: &str = "/root/.local/bin/agy";
pub const DEFAULT_ADMIN_HELPER_BIN: &str = "/usr/local/libexec/televity-admin-helper";
pub const DEFAULT_MODEL_FALLBACK: &str = "gemini-4-carbon-medium";
pub const DEFAULT_AVAILABLE_MODELS: &str = "gemini-4-carbon-medium,gemini-4-neon-high";
pub const DEFAULT_TASK_TIMEOUT_SECS: u64 = 0; // 0 = unlimited (no fixed wall-clock timeout)
pub const DEFAULT_MAX_CONCURRENT_TASKS: usize = 2;
pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: usize = 15;
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 120;
pub const DEFAULT_PROTECTED_SERVICES: &str = "";

const FORBIDDEN_DEFAULT_WORKSPACES: &[&str] =
    &["/proc", "/sys", "/dev", "/etc/televity", "/etc/sudoers.d"];

/// Wrapper for secret values so they are never accidentally formatted in logs or debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingVar(&'static str),

    #[error("invalid value for {var}: {reason}")]
    InvalidVar { var: &'static str, reason: String },

    #[error(
        "refusing to run as root user (UID 0). Run this bridge under a dedicated non-root user \
         with scoped sudo privilege escalation (see README.md), or set ALLOW_ROOT=true ONLY for \
         temporary non-production testing"
    )]
    RunningAsRoot,

    #[error("unsafe workspace directory '{path}': {reason}")]
    UnsafeWorkspace { path: PathBuf, reason: String },

    #[error("failed to prepare directory '{path}': {source}")]
    DirectorySetup {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct Config {
    pub telegram_bot_token: SecretString,
    pub allowed_user_ids: HashSet<u64>,
    pub agy_bin: PathBuf,
    pub workspace_dir: PathBuf,
    pub allowed_project_roots: Vec<PathBuf>,
    pub data_dir: PathBuf,
    pub admin_helper_bin: PathBuf,
    pub admin_use_sudo: bool,
    pub approval_policy: ApprovalPolicyMode,
    pub custom_approval_rules: CustomApprovalRules,
    pub approval_ttl: Duration,
    pub protected_services: Vec<String>,
    pub default_model: String,
    pub available_models: Vec<String>,
    /// Optional total wall-clock limit for an Antigravity turn (`None` = unlimited / no fixed timeout).
    /// Network timeouts and approval TTL remain independently enforced.
    pub task_timeout: Option<Duration>,
    pub max_concurrent_tasks: usize,
    pub rate_limit_max_requests: usize,
    pub rate_limit_window: Duration,
    pub allow_root: bool,
    /// Explicit toggle for Antigravity CLI terminal sandbox (`AGY_TERMINAL_SANDBOX`).
    /// Decoupled from approval/permission rules: when `false`, `agy` runs in standard mode
    /// (`agentMode: ""`, no `--mode auto`, no `--sandbox`, `enableTerminalSandbox: false`)
    /// while preserving all `permissions` allow/ask/deny rules and Telegram `/approve`.
    pub terminal_sandbox_enabled: bool,
}

impl Config {
    /// Load `.env` (only when `TELEGRAM_BOT_TOKEN` is not already injected by systemd
    /// `EnvironmentFile` or the caller's environment), warn on loose `.env` permissions,
    /// and parse environment config. This prevents accidentally loading unrelated project
    /// `.env` files (e.g. `/root/src/.env`) when `WorkingDirectory` points to a project root.
    pub fn load() -> Result<Self, ConfigError> {
        let env_already_configured = std::env::var("TELEGRAM_BOT_TOKEN")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);

        if !env_already_configured {
            let env_path = Path::new(".env");
            if env_path.exists() {
                check_env_file_permissions(env_path);
                let _ = dotenvy::from_path(env_path);
            } else {
                let _ = dotenvy::dotenv();
            }
        }

        let cfg = Self::parse_from(|key| std::env::var(key).ok())?;
        cfg.enforce_runtime_guards()?;
        cfg.prepare_directories()?;
        Ok(cfg)
    }

    /// Parse configuration from an arbitrary lookup closure (used for clean unit testing).
    pub fn parse_from<F>(get: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_token = get("TELEGRAM_BOT_TOKEN")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::MissingVar("TELEGRAM_BOT_TOKEN"))?;

        if raw_token.contains("REPLACE_WITH_YOUR_BOTFATHER_TOKEN") || !raw_token.contains(':') {
            return Err(ConfigError::InvalidVar {
                var: "TELEGRAM_BOT_TOKEN",
                reason: "must be a valid BotFather token in the format '<bot_id>:<secret>'"
                    .to_string(),
            });
        }

        let raw_allowed = get("ALLOWED_TELEGRAM_USER_IDS")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::MissingVar("ALLOWED_TELEGRAM_USER_IDS"))?;

        let mut allowed_user_ids = HashSet::new();
        for part in raw_allowed.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let uid: u64 = trimmed.parse().map_err(|_| ConfigError::InvalidVar {
                var: "ALLOWED_TELEGRAM_USER_IDS",
                reason: format!("'{trimmed}' is not a valid numeric Telegram user ID"),
            })?;
            if uid == 0 {
                return Err(ConfigError::InvalidVar {
                    var: "ALLOWED_TELEGRAM_USER_IDS",
                    reason: "user ID 0 is not valid".to_string(),
                });
            }
            allowed_user_ids.insert(uid);
        }
        if allowed_user_ids.is_empty() {
            return Err(ConfigError::InvalidVar {
                var: "ALLOWED_TELEGRAM_USER_IDS",
                reason: "at least one allowed Telegram user ID must be configured".to_string(),
            });
        }

        let agy_bin_raw = get("AGY_BIN")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_AGY_BIN.to_string());
        if agy_bin_raw.contains('\0') {
            return Err(ConfigError::InvalidVar {
                var: "AGY_BIN",
                reason: "contains invalid NUL byte".to_string(),
            });
        }
        let agy_bin = PathBuf::from(agy_bin_raw);

        let workspace_raw = get("WORKSPACE_DIR")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "./workspace".to_string());
        let workspace_dir = PathBuf::from(workspace_raw);

        let allowed_project_roots = parse_path_list(
            get("ALLOWED_PROJECT_ROOTS").as_deref(),
            "ALLOWED_PROJECT_ROOTS",
            vec![PathBuf::from("/")],
        )?;

        let data_raw = get("DATA_DIR")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "./data".to_string());
        let data_dir = PathBuf::from(data_raw);

        let admin_helper_raw = get("ADMIN_HELPER_BIN")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_ADMIN_HELPER_BIN.to_string());
        if admin_helper_raw.contains('\0') {
            return Err(ConfigError::InvalidVar {
                var: "ADMIN_HELPER_BIN",
                reason: "contains invalid NUL byte".to_string(),
            });
        }
        let admin_helper_bin = PathBuf::from(admin_helper_raw);

        let admin_use_sudo = get("ADMIN_USE_SUDO")
            .map(|s| !matches!(s.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);

        let approval_ttl_secs = parse_u64_var(
            &get,
            "APPROVAL_TTL_SECS",
            DEFAULT_APPROVAL_TTL_SECS,
            30,
            900,
        )?;

        let protected_services = parse_string_list(
            get("PROTECTED_SERVICES").as_deref(),
            DEFAULT_PROTECTED_SERVICES,
        );

        let available_raw = get("AVAILABLE_MODELS")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_AVAILABLE_MODELS.to_string());

        let mut available_models = Vec::new();
        for part in available_raw.split(',') {
            let model = part.trim();
            if model.is_empty() {
                continue;
            }
            if !validate_model_id(model) {
                return Err(ConfigError::InvalidVar {
                    var: "AVAILABLE_MODELS",
                    reason: format!("invalid model identifier '{model}'"),
                });
            }
            if !available_models.iter().any(|m| m == model) {
                available_models.push(model.to_string());
            }
        }
        if available_models.is_empty() {
            return Err(ConfigError::InvalidVar {
                var: "AVAILABLE_MODELS",
                reason: "at least one valid model must be configured".to_string(),
            });
        }

        let default_model = get("DEFAULT_MODEL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_MODEL_FALLBACK.to_string());

        if !validate_model_id(&default_model) {
            return Err(ConfigError::InvalidVar {
                var: "DEFAULT_MODEL",
                reason: format!("invalid model identifier '{default_model}'"),
            });
        }
        if !available_models.iter().any(|m| m == &default_model) {
            return Err(ConfigError::InvalidVar {
                var: "DEFAULT_MODEL",
                reason: format!(
                    "default model '{default_model}' must also be listed in AVAILABLE_MODELS"
                ),
            });
        }

        let task_timeout = parse_optional_task_timeout(&get)?;
        let max_concurrent_tasks = parse_usize_var(
            &get,
            "MAX_CONCURRENT_TASKS",
            DEFAULT_MAX_CONCURRENT_TASKS,
            1,
            16,
        )?;
        let rate_limit_max_requests = parse_usize_var(
            &get,
            "RATE_LIMIT_MAX_REQUESTS",
            DEFAULT_RATE_LIMIT_MAX_REQUESTS,
            1,
            1000,
        )?;
        let rate_limit_window_secs = parse_u64_var(
            &get,
            "RATE_LIMIT_WINDOW_SECS",
            DEFAULT_RATE_LIMIT_WINDOW_SECS,
            1,
            3600,
        )?;

        let allow_root = get("ALLOW_ROOT")
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        if let Some(svc_user) = get("SERVICE_USER")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            if svc_user == "root" && !allow_root {
                return Err(ConfigError::InvalidVar {
                    var: "SERVICE_USER",
                    reason: "SERVICE_USER=root contradicts ALLOW_ROOT=false".to_string(),
                });
            }
            if svc_user != "root" && allow_root {
                return Err(ConfigError::InvalidVar {
                    var: "ALLOW_ROOT",
                    reason: format!(
                        "ALLOW_ROOT=true cannot elevate non-root SERVICE_USER='{svc_user}' to root"
                    ),
                });
            }
        }

        let raw_perm_mode = get("AGY_PERMISSION_MODE")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get("APPROVAL_POLICY").filter(|s| !s.trim().is_empty()));
        let approval_policy =
            ApprovalPolicyMode::parse(raw_perm_mode.as_deref()).map_err(|reason| {
                ConfigError::InvalidVar {
                    var: "AGY_PERMISSION_MODE",
                    reason,
                }
            })?;

        let custom_approval_rules = CustomApprovalRules::from_raw_csv(
            get("CUSTOM_ALLOW_RULES").as_deref(),
            get("CUSTOM_ASK_RULES").as_deref(),
            get("CUSTOM_DENY_RULES").as_deref(),
        );
        if approval_policy == ApprovalPolicyMode::Custom || !custom_approval_rules.is_empty() {
            let rule_errs = custom_approval_rules.validate(&protected_services);
            if !rule_errs.is_empty() {
                return Err(ConfigError::InvalidVar {
                    var: "CUSTOM_ALLOW_RULES",
                    reason: rule_errs.join("; "),
                });
            }
        }

        let explicit_sandbox = get("AGY_TERMINAL_SANDBOX")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let terminal_sandbox_enabled = match explicit_sandbox {
            Some(val) => match val.as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => {
                    return Err(ConfigError::InvalidVar {
                        var: "AGY_TERMINAL_SANDBOX",
                        reason: format!("expected 'true' or 'false', got '{val}'"),
                    });
                }
            },
            // Safe default: disabled in YOLO or explicit Root VPS Admin mode; enabled in non-root normal mode.
            None => !allow_root && !approval_policy.is_yolo(),
        };

        if approval_policy.is_yolo() && terminal_sandbox_enabled {
            return Err(ConfigError::InvalidVar {
                var: "AGY_TERMINAL_SANDBOX",
                reason: "YOLO mode (AGY_PERMISSION_MODE=yolo) cannot be combined with AGY_TERMINAL_SANDBOX=true"
                    .to_string(),
            });
        }

        Ok(Self {
            telegram_bot_token: SecretString::new(raw_token),
            allowed_user_ids,
            agy_bin,
            workspace_dir,
            allowed_project_roots,
            data_dir,
            admin_helper_bin,
            admin_use_sudo,
            approval_policy,
            custom_approval_rules,
            approval_ttl: Duration::from_secs(approval_ttl_secs),
            protected_services,
            default_model,
            available_models,
            task_timeout,
            max_concurrent_tasks,
            rate_limit_max_requests,
            rate_limit_window: Duration::from_secs(rate_limit_window_secs),
            allow_root,
            terminal_sandbox_enabled,
        })
    }

    pub fn enforce_runtime_guards(&self) -> Result<(), ConfigError> {
        if is_running_as_root() {
            if !self.allow_root {
                return Err(ConfigError::RunningAsRoot);
            }
            info!(
                "Running in explicit Root VPS Administrator mode (ALLOW_ROOT=true); \
                 whitelist, private-chat-only, credential redaction, audit logging, \
                 explicit /approve for destructive/credential actions, and protected-service guards remain active"
            );
        }
        Ok(())
    }

    pub fn prepare_directories(&self) -> Result<(), ConfigError> {
        validate_workspace_path(&self.workspace_dir)?;
        if !self.workspace_dir.exists() {
            ensure_dir_restricted(&self.workspace_dir, 0o700)?;
        }
        let canonical_ws = fs::canonicalize(&self.workspace_dir).map_err(|source| {
            ConfigError::DirectorySetup {
                path: self.workspace_dir.clone(),
                source,
            }
        })?;
        validate_workspace_path(&canonical_ws)?;

        ensure_dir_restricted(&self.data_dir, 0o700)?;
        Ok(())
    }

    /// Resolve a user-supplied model name or short alias (e.g., `carbon`, `neon`) against configured models.
    pub fn resolve_model_choice(&self, input: &str) -> Option<&str> {
        let needle = input.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return None;
        }

        // Exact match first (case-insensitive)
        if let Some(exact) = self
            .available_models
            .iter()
            .find(|m| m.eq_ignore_ascii_case(&needle))
        {
            return Some(exact.as_str());
        }

        // Friendly aliases for Carbon and Neon if a unique match exists in configured models
        let matches: Vec<&String> = self
            .available_models
            .iter()
            .filter(|m| m.to_ascii_lowercase().contains(&needle))
            .collect();
        if matches.len() == 1 {
            return Some(matches[0].as_str());
        }

        None
    }
}

pub fn validate_workspace_path(path: &Path) -> Result<(), ConfigError> {
    let path_str = path.to_string_lossy();
    let trimmed = path_str.trim_end_matches('/');
    let normalized = if trimmed.is_empty() { "/" } else { trimmed };

    for forbidden in FORBIDDEN_DEFAULT_WORKSPACES {
        if normalized == *forbidden || normalized.starts_with(&format!("{forbidden}/")) {
            return Err(ConfigError::UnsafeWorkspace {
                path: path.to_path_buf(),
                reason: "cannot use a virtual kernel filesystem or internal secret directory as workspace".to_string(),
            });
        }
    }

    if is_sensitive_credential_path(path) {
        return Err(ConfigError::UnsafeWorkspace {
            path: path.to_path_buf(),
            reason: "cannot use a credential directory as workspace".to_string(),
        });
    }

    Ok(())
}

pub fn ensure_dir_restricted(path: &Path, mode: u32) -> Result<(), ConfigError> {
    if !path.exists() {
        fs::create_dir_all(path).map_err(|source| ConfigError::DirectorySetup {
            path: path.to_path_buf(),
            source,
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(mode);
        fs::set_permissions(path, perms).map_err(|source| ConfigError::DirectorySetup {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

pub fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid() is an async-signal-safe POSIX call with no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn check_env_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{mode:o}"),
                    ".env file has overly permissive permissions; run `chmod 600 .env` to protect your bot token"
                );
            }
        }
    }
}

fn parse_path_list(
    raw: Option<&str>,
    var: &'static str,
    default: Vec<PathBuf>,
) -> Result<Vec<PathBuf>, ConfigError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p.contains('\0') {
            return Err(ConfigError::InvalidVar {
                var,
                reason: "contains invalid NUL byte".to_string(),
            });
        }
        let pb = PathBuf::from(p);
        if !pb.is_absolute() {
            return Err(ConfigError::InvalidVar {
                var,
                reason: format!("root path '{p}' must be an absolute path starting with '/'"),
            });
        }
        if !out.iter().any(|existing| existing == &pb) {
            out.push(pb);
        }
    }
    if out.is_empty() {
        return Ok(default);
    }
    Ok(out)
}

fn parse_string_list(raw: Option<&str>, default: &str) -> Vec<String> {
    let src = match raw {
        Some(v) => v,
        None => default,
    };
    let mut out = Vec::new();
    for part in src.split(',') {
        let item = part.trim().to_ascii_lowercase();
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn parse_optional_task_timeout<F>(get: &F) -> Result<Option<Duration>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match get("TASK_TIMEOUT_SECS")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        None => {
            if DEFAULT_TASK_TIMEOUT_SECS == 0 {
                Ok(None)
            } else {
                Ok(Some(Duration::from_secs(DEFAULT_TASK_TIMEOUT_SECS)))
            }
        }
        Some(raw)
            if matches!(
                raw.as_str(),
                "0" | "unlimited" | "none" | "off" | "disabled"
            ) =>
        {
            Ok(None)
        }
        Some(raw) => {
            let val: u64 = raw.parse().map_err(|_| ConfigError::InvalidVar {
                var: "TASK_TIMEOUT_SECS",
                reason: format!("'{raw}' is not a valid integer or '0'/'unlimited'"),
            })?;
            if !(10..=86400).contains(&val) {
                return Err(ConfigError::InvalidVar {
                    var: "TASK_TIMEOUT_SECS",
                    reason: format!(
                        "value {val} is out of range (use 0 for unlimited, or 10..=86400 seconds)"
                    ),
                });
            }
            Ok(Some(Duration::from_secs(val)))
        }
    }
}

fn parse_u64_var<F>(
    get: &F,
    var: &'static str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match get(var)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        None => Ok(default),
        Some(raw) => {
            let val: u64 = raw.parse().map_err(|_| ConfigError::InvalidVar {
                var,
                reason: format!("'{raw}' is not a valid integer"),
            })?;
            if val < min || val > max {
                return Err(ConfigError::InvalidVar {
                    var,
                    reason: format!("must be between {min} and {max}"),
                });
            }
            Ok(val)
        }
    }
}

fn parse_usize_var<F>(
    get: &F,
    var: &'static str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match get(var)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        None => Ok(default),
        Some(raw) => {
            let val: usize = raw.parse().map_err(|_| ConfigError::InvalidVar {
                var,
                reason: format!("'{raw}' is not a valid integer"),
            })?;
            if val < min || val > max {
                return Err(ConfigError::InvalidVar {
                    var,
                    reason: format!("must be between {min} and {max}"),
                });
            }
            Ok(val)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn base_env() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("TELEGRAM_BOT_TOKEN", "123456:ABCDEF_test_token"),
            ("ALLOWED_TELEGRAM_USER_IDS", "111222333, 444555666"),
        ])
    }

    #[test]
    fn secret_string_redacts_in_debug_and_display() {
        let secret = SecretString::new("999:super_secret_token");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.expose(), "999:super_secret_token");
    }

    #[test]
    fn parses_valid_config_with_vps_admin_defaults() {
        let env = base_env();
        let cfg = Config::parse_from(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(cfg.agy_bin, PathBuf::from("/root/.local/bin/agy"));
        assert_eq!(cfg.allowed_project_roots, vec![PathBuf::from("/")]);
        assert_eq!(
            cfg.admin_helper_bin,
            PathBuf::from("/usr/local/libexec/televity-admin-helper")
        );
        assert!(cfg.admin_use_sudo);
        assert_eq!(cfg.approval_ttl, Duration::from_secs(120));
        assert!(cfg.protected_services.is_empty());
        assert_eq!(cfg.default_model, "gemini-4-carbon-medium");
        assert_eq!(
            cfg.available_models,
            vec!["gemini-4-carbon-medium", "gemini-4-neon-high"]
        );
        assert!(cfg.allowed_user_ids.contains(&111222333));
        assert!(cfg.allowed_user_ids.contains(&444555666));
        assert!(!cfg.allow_root);
        assert!(cfg.terminal_sandbox_enabled);

        // Explicit Root VPS Admin mode defaults terminal_sandbox_enabled to false,
        // and explicit AGY_TERMINAL_SANDBOX overrides work independently of ALLOW_ROOT.
        let mut root_env = env.clone();
        root_env.insert("ALLOW_ROOT", "true");
        let root_cfg = Config::parse_from(|k| root_env.get(k).map(|v| (*v).to_string())).unwrap();
        assert!(root_cfg.allow_root);
        assert!(!root_cfg.terminal_sandbox_enabled);

        let mut root_sandbox_on = root_env.clone();
        root_sandbox_on.insert("AGY_TERMINAL_SANDBOX", "true");
        let root_on_cfg =
            Config::parse_from(|k| root_sandbox_on.get(k).map(|v| (*v).to_string())).unwrap();
        assert!(root_on_cfg.allow_root);
        assert!(root_on_cfg.terminal_sandbox_enabled);

        let mut nonroot_sandbox_off = env.clone();
        nonroot_sandbox_off.insert("AGY_TERMINAL_SANDBOX", "false");
        let nonroot_off_cfg =
            Config::parse_from(|k| nonroot_sandbox_off.get(k).map(|v| (*v).to_string())).unwrap();
        assert!(!nonroot_off_cfg.allow_root);
        assert!(!nonroot_off_cfg.terminal_sandbox_enabled);

        let mut bad_sandbox = env.clone();
        bad_sandbox.insert("AGY_TERMINAL_SANDBOX", "invalid");
        assert!(Config::parse_from(|k| bad_sandbox.get(k).map(|v| (*v).to_string())).is_err());
    }

    #[test]
    fn rejects_missing_allowed_users() {
        let env = HashMap::from([("TELEGRAM_BOT_TOKEN", "123456:ABCDEF_test_token")]);
        let err = Config::parse_from(|k| env.get(k).map(|v| (*v).to_string())).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::MissingVar("ALLOWED_TELEGRAM_USER_IDS")
        ));
    }

    #[test]
    fn rejects_default_model_not_in_available_list() {
        let mut env = base_env();
        env.insert("DEFAULT_MODEL", "gemini-4-neon-xhigh");
        let err = Config::parse_from(|k| env.get(k).map(|v| (*v).to_string())).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidVar {
                var: "DEFAULT_MODEL",
                ..
            }
        ));
    }

    #[test]
    fn rejects_pseudo_fs_and_secret_workspace_paths_but_allows_vps_projects() {
        assert!(validate_workspace_path(Path::new("/proc")).is_err());
        assert!(validate_workspace_path(Path::new("/sys/fs")).is_err());
        assert!(validate_workspace_path(Path::new("/etc/televity")).is_err());
        assert!(validate_workspace_path(Path::new("/home/user/.ssh")).is_err());
        assert!(validate_workspace_path(Path::new("/srv/my-app")).is_ok());
        assert!(validate_workspace_path(Path::new("/opt/services")).is_ok());
        assert!(validate_workspace_path(Path::new("/etc/nginx")).is_ok());
        assert!(validate_workspace_path(Path::new("/var/lib/televity/workspace")).is_ok());
    }

    #[test]
    fn resolves_model_exact_and_alias() {
        let env = base_env();
        let cfg = Config::parse_from(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(
            cfg.resolve_model_choice("carbon"),
            Some("gemini-4-carbon-medium")
        );
        assert_eq!(cfg.resolve_model_choice("neon"), Some("gemini-4-neon-high"));
        assert_eq!(
            cfg.resolve_model_choice("gemini-4-neon-high"),
            Some("gemini-4-neon-high")
        );
        assert_eq!(cfg.resolve_model_choice("nonexistent"), None);
    }

    #[test]
    fn parses_unlimited_and_configured_task_timeout_cleanly() {
        // Default unset -> None (unlimited)
        let env = base_env();
        let cfg = Config::parse_from(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(cfg.task_timeout, None);

        // Explicit 0 or "unlimited" -> None
        for val in ["0", "unlimited", "none", "off"] {
            let mut e = base_env();
            e.insert("TASK_TIMEOUT_SECS", val);
            let parsed = Config::parse_from(|k| e.get(k).map(|v| (*v).to_string())).unwrap();
            assert_eq!(parsed.task_timeout, None, "failed for {val}");
        }

        // Explicit positive duration (e.g. 1800s = 30m)
        let mut e_30m = base_env();
        e_30m.insert("TASK_TIMEOUT_SECS", "1800");
        let parsed_30m = Config::parse_from(|k| e_30m.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(parsed_30m.task_timeout, Some(Duration::from_secs(1800)));

        // Out of range (1..=9 or >86400) -> rejected
        let mut e_bad = base_env();
        e_bad.insert("TASK_TIMEOUT_SECS", "5");
        assert!(Config::parse_from(|k| e_bad.get(k).map(|v| (*v).to_string())).is_err());
    }
}
