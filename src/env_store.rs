use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

use crate::agy::AgySandboxConfig;
use crate::approval::{ApprovalPolicyMode, CustomApprovalRules};
use crate::config::{
    DEFAULT_ADMIN_HELPER_BIN, DEFAULT_AGY_BIN, DEFAULT_APPROVAL_TTL_SECS, DEFAULT_AVAILABLE_MODELS,
    DEFAULT_MAX_CONCURRENT_TASKS, DEFAULT_MODEL_FALLBACK, DEFAULT_PROTECTED_SERVICES,
    DEFAULT_RATE_LIMIT_MAX_REQUESTS, DEFAULT_RATE_LIMIT_WINDOW_SECS, DEFAULT_TASK_TIMEOUT_SECS,
};

pub const PRODUCTION_ENV_PATH: &str = "/etc/televity/env";
static ENV_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const ORDERED_KEYS: &[&str] = &[
    "TELEGRAM_BOT_TOKEN",
    "OWNER_TELEGRAM_USER_ID",
    "ALLOWED_TELEGRAM_USER_IDS",
    "PRIVATE_CHAT_ONLY",
    "AGY_BIN",
    "WORKSPACE_DIR",
    "ALLOWED_PROJECT_ROOTS",
    "EXTRA_DIRS",
    "WORKDIR_POLICY",
    "DATA_DIR",
    "BACKUP_DIR",
    "BACKUP_POLICY",
    "BACKUP_RETENTION",
    "ADMIN_HELPER_BIN",
    "ADMIN_USE_SUDO",
    "ALLOW_ROOT",
    "AGY_TERMINAL_SANDBOX",
    "AGY_PERMISSION_MODE",
    "APPROVAL_POLICY",
    "CUSTOM_ALLOW_RULES",
    "CUSTOM_ASK_RULES",
    "CUSTOM_DENY_RULES",
    "APPROVAL_TTL_SECS",
    "PROTECTED_SERVICES",
    "DEFAULT_MODEL",
    "AVAILABLE_MODELS",
    "TASK_TIMEOUT_SECS",
    "MAX_CONCURRENT_TASKS",
    "SESSION_PERSISTENCE",
    "SESSION_HISTORY_RETENTION",
    "TOPICS_ENABLED",
    "TOPIC_AUTO_NAME",
    "RATE_LIMIT_MAX_REQUESTS",
    "RATE_LIMIT_WINDOW_SECS",
    "SYSTEMD_AUTO_START",
    "SYSTEMD_RESTART_POLICY",
    "SYSTEMD_MEMORY_LIMIT",
    "SERVICE_HEALTH_CHECK",
    "SERVICE_USER",
    "RUST_LOG",
];

pub const DEFAULT_BACKUP_DIR: &str = "/var/backups/televity";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiffEntry {
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl ConfigDiffEntry {
    pub fn format_line(&self) -> String {
        let before = self.before.as_deref().unwrap_or("(unset)");
        let after = self.after.as_deref().unwrap_or("(removed)");
        format!("{}: {} -> {}", self.key, before, after)
    }
}

fn mask_if_secret_key(key: &str, val: Option<&str>) -> Option<String> {
    let raw = val?;
    let upper = key.to_ascii_uppercase();
    if upper.contains("TOKEN") || upper.contains("SECRET") || upper.contains("PASSWORD") {
        Some(mask_telegram_token(Some(raw)))
    } else {
        Some(raw.to_string())
    }
}

#[derive(Debug, Error)]
pub enum EnvStoreError {
    #[error("failed reading config file '{path}': {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed writing config file '{path}': {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid configuration value: {0}")]
    InvalidValue(String),
}

/// Safe `.env` key-value store that preserves existing settings and writes atomically with `0600`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvConfigFile {
    values: BTreeMap<String, String>,
}

impl EnvConfigFile {
    /// Load an existing `.env` file if it exists, or return an empty map for first-time setup.
    pub fn load_if_exists(path: &Path) -> Result<(Self, bool), EnvStoreError> {
        if !path.exists() {
            return Ok((Self::default(), false));
        }
        let raw = fs::read_to_string(path).map_err(|source| EnvStoreError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Ok((Self::parse_str(&raw), true))
    }

    pub fn parse_str(raw: &str) -> Self {
        let mut values = BTreeMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let body = trimmed.strip_prefix("export ").unwrap_or(trimmed);
            let Some((raw_key, raw_val)) = body.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            if key.is_empty() {
                continue;
            }
            let val = unquote_env_value(raw_val.trim());
            values.insert(key.to_string(), val);
        }
        Self { values }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    pub fn set(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), EnvStoreError> {
        let k = key.into();
        let v = value.into();
        if k.is_empty() || k.contains(['=', '\n', '\r', '\0']) {
            return Err(EnvStoreError::InvalidValue(format!(
                "invalid environment variable name '{k}'"
            )));
        }
        if v.contains(['\n', '\r', '\0']) {
            return Err(EnvStoreError::InvalidValue(format!(
                "value for '{k}' cannot contain newlines or NUL bytes"
            )));
        }
        self.values.insert(k, v);
        Ok(())
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.values.remove(key)
    }

    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(raw) => matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ),
            None => default,
        }
    }

    pub fn set_bool(&mut self, key: impl Into<String>, value: bool) -> Result<(), EnvStoreError> {
        self.set(key, if value { "true" } else { "false" })
    }

    /// Read the active permission mode raw value (`AGY_PERMISSION_MODE` preferred, falling back
    /// to legacy `APPROVAL_POLICY` so existing configs keep their exact behavior).
    pub fn permission_mode_raw(&self) -> Option<&str> {
        self.get("AGY_PERMISSION_MODE")
            .or_else(|| self.get("APPROVAL_POLICY"))
    }

    /// Persist the active permission mode cleanly under `AGY_PERMISSION_MODE`, clearing any
    /// legacy `APPROVAL_POLICY` key to avoid contradictions. Selecting YOLO also disables
    /// `AGY_TERMINAL_SANDBOX` so Sandboxed and YOLO never conflict.
    pub fn set_permission_mode(&mut self, mode: ApprovalPolicyMode) {
        let _ = self.set("AGY_PERMISSION_MODE", mode.as_str());
        self.remove("APPROVAL_POLICY");
        if mode.is_yolo() {
            let _ = self.set_bool("AGY_TERMINAL_SANDBOX", false);
        }
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.values
    }

    /// Compute a secret-safe diff between `self` (before) and `other` (after).
    /// Secret values such as `TELEGRAM_BOT_TOKEN` are always masked.
    pub fn diff(&self, other: &Self) -> Vec<ConfigDiffEntry> {
        let mut all_keys: Vec<String> = self
            .values
            .keys()
            .chain(other.values.keys())
            .cloned()
            .collect();
        all_keys.sort();
        all_keys.dedup();

        let mut changes = Vec::new();
        for key in all_keys {
            let before_raw = self.values.get(&key).map(String::as_str);
            let after_raw = other.values.get(&key).map(String::as_str);
            if before_raw != after_raw {
                changes.push(ConfigDiffEntry {
                    before: mask_if_secret_key(&key, before_raw),
                    after: mask_if_secret_key(&key, after_raw),
                    key,
                });
            }
        }
        changes
    }

    /// Validate all required configuration fields before saving/applying.
    /// Returns a list of human-readable validation errors (empty when valid).
    pub fn validate_for_apply(&self) -> Vec<String> {
        let mut errors = Vec::new();

        match self.get("TELEGRAM_BOT_TOKEN") {
            Some(tok) => {
                if let Err(err) = validate_telegram_token_format(tok) {
                    errors.push(format!("TELEGRAM_BOT_TOKEN: {err}"));
                }
            }
            None => errors.push("TELEGRAM_BOT_TOKEN is required".to_string()),
        }

        match self.get("ALLOWED_TELEGRAM_USER_IDS") {
            Some(uids) => {
                if let Err(err) = parse_allowed_user_ids(uids) {
                    errors.push(format!("ALLOWED_TELEGRAM_USER_IDS: {err}"));
                }
            }
            None => errors.push("ALLOWED_TELEGRAM_USER_IDS is required".to_string()),
        }

        if let Some(owner) = self.get("OWNER_TELEGRAM_USER_ID") {
            if let Err(err) = parse_allowed_user_ids(owner) {
                errors.push(format!("OWNER_TELEGRAM_USER_ID: {err}"));
            }
        }

        if self.get("DEFAULT_MODEL").is_none() {
            errors.push("DEFAULT_MODEL cannot be empty".to_string());
        }

        if let Some(ws) = self.get("WORKSPACE_DIR") {
            if ws.trim().is_empty() {
                errors.push("WORKSPACE_DIR cannot be empty".to_string());
            }
        } else {
            errors.push("WORKSPACE_DIR is required".to_string());
        }

        if let Some(raw) = self.get("TASK_TIMEOUT_SECS") {
            let trimmed = raw.trim().to_ascii_lowercase();
            let valid_unlimited = matches!(
                trimmed.as_str(),
                "" | "0" | "unlimited" | "none" | "off" | "disabled"
            );
            if !valid_unlimited {
                match trimmed.parse::<u64>() {
                    Ok(v) if (10..=86400).contains(&v) => {}
                    _ => errors.push(
                        "TASK_TIMEOUT_SECS must be 0 (unlimited) or an integer between 10 and 86400"
                            .to_string(),
                    ),
                }
            }
        }

        for (key, min, max) in [
            ("MAX_CONCURRENT_TASKS", 1u64, 16u64),
            ("APPROVAL_TTL_SECS", 30u64, 3600u64),
        ] {
            if let Some(raw) = self.get(key) {
                match raw.trim().parse::<u64>() {
                    Ok(v) if (min..=max).contains(&v) => {}
                    _ => errors.push(format!("{key} must be an integer between {min} and {max}")),
                }
            }
        }

        let exec_eff = EffectiveExecutionConfig::from_env(self);
        errors.extend(exec_eff.validation_errors);

        let appr_eff = EffectiveApprovalConfig::from_env(self);
        errors.extend(appr_eff.validation_errors);

        errors
    }

    /// Populate recommended defaults for any unset keys without overwriting existing user values.
    pub fn fill_missing_defaults(&mut self, is_production_path: bool) {
        let default_ws = if is_production_path {
            "/var/lib/televity/workspace"
        } else {
            "./workspace"
        };
        let default_data = if is_production_path {
            "/var/lib/televity/data"
        } else {
            "./data"
        };
        let default_agy = detect_preferred_agy_bin();

        let existing_allow_root = self.get_bool("ALLOW_ROOT", false);
        let existing_yolo =
            ApprovalPolicyMode::from_env_or_default(self.permission_mode_raw()).is_yolo();
        let default_service_user = if existing_allow_root {
            "root"
        } else {
            "televity"
        };
        let default_admin_use_sudo = if existing_allow_root { "false" } else { "true" };
        let default_sandbox = if existing_allow_root || existing_yolo {
            "false"
        } else {
            "true"
        };

        let defaults: &[(&str, String)] = &[
            ("AGY_BIN", default_agy.to_string_lossy().into_owned()),
            ("WORKSPACE_DIR", default_ws.to_string()),
            ("ALLOWED_PROJECT_ROOTS", "/".to_string()),
            ("WORKDIR_POLICY", "workspace_and_roots".to_string()),
            ("DATA_DIR", default_data.to_string()),
            ("BACKUP_DIR", DEFAULT_BACKUP_DIR.to_string()),
            ("BACKUP_POLICY", "auto".to_string()),
            ("BACKUP_RETENTION", "10".to_string()),
            ("ADMIN_HELPER_BIN", DEFAULT_ADMIN_HELPER_BIN.to_string()),
            ("ADMIN_USE_SUDO", default_admin_use_sudo.to_string()),
            ("ALLOW_ROOT", "false".to_string()),
            ("AGY_TERMINAL_SANDBOX", default_sandbox.to_string()),
            ("APPROVAL_TTL_SECS", DEFAULT_APPROVAL_TTL_SECS.to_string()),
            ("PROTECTED_SERVICES", DEFAULT_PROTECTED_SERVICES.to_string()),
            ("DEFAULT_MODEL", DEFAULT_MODEL_FALLBACK.to_string()),
            ("AVAILABLE_MODELS", DEFAULT_AVAILABLE_MODELS.to_string()),
            ("TASK_TIMEOUT_SECS", DEFAULT_TASK_TIMEOUT_SECS.to_string()),
            (
                "MAX_CONCURRENT_TASKS",
                DEFAULT_MAX_CONCURRENT_TASKS.to_string(),
            ),
            ("PRIVATE_CHAT_ONLY", "true".to_string()),
            ("SESSION_PERSISTENCE", "true".to_string()),
            ("SESSION_HISTORY_RETENTION", "keep_all".to_string()),
            ("TOPICS_ENABLED", "true".to_string()),
            ("TOPIC_AUTO_NAME", "true".to_string()),
            ("SYSTEMD_AUTO_START", "true".to_string()),
            ("SYSTEMD_RESTART_POLICY", "on-failure".to_string()),
            ("SYSTEMD_MEMORY_LIMIT", "1G".to_string()),
            ("SERVICE_HEALTH_CHECK", "true".to_string()),
            ("SERVICE_USER", default_service_user.to_string()),
            (
                "RATE_LIMIT_MAX_REQUESTS",
                DEFAULT_RATE_LIMIT_MAX_REQUESTS.to_string(),
            ),
            (
                "RATE_LIMIT_WINDOW_SECS",
                DEFAULT_RATE_LIMIT_WINDOW_SECS.to_string(),
            ),
            ("RUST_LOG", "televity=info,teloxide=warn".to_string()),
        ];

        for (k, v) in defaults {
            if self.get(k).is_none() {
                self.values.insert((*k).to_string(), v.clone());
            }
        }
        if self.permission_mode_raw().is_none() {
            self.values
                .insert("AGY_PERMISSION_MODE".to_string(), "balanced".to_string());
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::from(
            "# ==============================================================================\n\
             # Televity Configuration (managed by `televity setup`)\n\
             # File permissions MUST remain 0600. Never commit or share this file.\n\
             # ==============================================================================\n\n",
        );

        for key in ORDERED_KEYS {
            if let Some(val) = self.values.get(*key) {
                out.push_str(&format!("{key}={}\n", format_env_value(val)));
            }
        }

        // Preserve any extra custom keys the user may have added manually.
        let mut extras: Vec<(&String, &String)> = self
            .values
            .iter()
            .filter(|(k, _)| !ORDERED_KEYS.contains(&k.as_str()))
            .collect();
        extras.sort_by(|a, b| a.0.cmp(b.0));
        if !extras.is_empty() {
            out.push_str("\n# Custom settings\n");
            for (k, v) in extras {
                out.push_str(&format!("{k}={}\n", format_env_value(v)));
            }
        }

        out
    }

    /// Atomically write the `.env` file with strict `0600` permissions (never leaving a world-readable
    /// temp file behind) and preserve existing file ownership when updating as root.
    pub fn save_atomic(&self, path: &Path) -> Result<(), EnvStoreError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|source| EnvStoreError::Write {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        // Capture existing owner/group so `sudo televity setup` preserves `televity:televity`.
        #[cfg(unix)]
        let prev_owner: Option<(u32, u32)> = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(path).ok().map(|m| (m.uid(), m.gid()))
        };

        let seq = ENV_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".env.tmp.{}.{seq}", std::process::id());
        let tmp_path = parent.join(tmp_name);
        let content = self.render();

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|source| EnvStoreError::Write {
                path: tmp_path.clone(),
                source,
            })?;

        if let Err(source) = file
            .write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(EnvStoreError::Write {
                path: tmp_path,
                source,
            });
        }
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(source) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(EnvStoreError::Write {
                    path: tmp_path,
                    source,
                });
            }
            if let Some((uid, gid)) = prev_owner {
                // Best-effort ownership preservation (only takes effect when running as root).
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                if let Ok(c_path) = CString::new(tmp_path.as_os_str().as_bytes()) {
                    // SAFETY: valid NUL-terminated path passed to POSIX chown.
                    unsafe {
                        let _ = libc::chown(c_path.as_ptr(), uid, gid);
                    }
                }
            }
        }

        fs::rename(&tmp_path, path).map_err(|source| {
            let _ = fs::remove_file(&tmp_path);
            EnvStoreError::Write {
                path: path.to_path_buf(),
                source,
            }
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
                EnvStoreError::Write {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
        }

        Ok(())
    }
}

fn looks_like_bridge_env(path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let parsed = EnvConfigFile::parse_str(&content);
    parsed.get("AGY_BIN").is_some()
        || parsed.get("ALLOWED_TELEGRAM_USER_IDS").is_some()
        || parsed.get("AGY_PERMISSION_MODE").is_some()
        || parsed.get("AGY_TERMINAL_SANDBOX").is_some()
}

/// Resolve which `.env` file path setup/settings/doctor/rollback should target by default.
/// Prefers a local `./.env` ONLY when it is actually an Televity config; otherwise
/// prefers `/etc/televity/env` if present (preventing unrelated `./.env` files such
/// as `/root/.env` from hijacking production commands).
pub fn resolve_default_env_path(override_path: Option<&Path>) -> PathBuf {
    if let Some(p) = override_path {
        return p.to_path_buf();
    }
    let prod = Path::new(PRODUCTION_ENV_PATH);
    let local = Path::new(".env");
    if local.exists() && looks_like_bridge_env(local) {
        return local.to_path_buf();
    }
    if prod.exists() {
        return prod.to_path_buf();
    }
    local.to_path_buf()
}

/// Detect the preferred installed `agy` binary path, prioritizing the non-root-accessible
/// bind/hardlink `/usr/local/lib/antigravity/agy` (mapped from `/root/.local/bin/agy` by
/// `deploy/install.sh`) before falling back to `/root/.local/bin/agy`.
pub fn detect_preferred_agy_bin() -> PathBuf {
    let candidates = if crate::config::is_running_as_root() {
        [
            "/root/.local/bin/agy",
            "/usr/local/lib/antigravity/agy",
            "/usr/local/bin/agy",
        ]
    } else {
        [
            "/usr/local/lib/antigravity/agy",
            "/usr/local/bin/agy",
            "/root/.local/bin/agy",
        ]
    };
    for c in candidates {
        let p = Path::new(c);
        if is_executable_file(p) {
            return p.to_path_buf();
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let home_agy = PathBuf::from(home).join(".local/bin/agy");
        if is_executable_file(&home_agy) {
            return home_agy;
        }
    }
    PathBuf::from(DEFAULT_AGY_BIN)
}

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Validate BotFather token syntax (`<bot_id>:<secret>`) without revealing its value.
pub fn validate_telegram_token_format(token: &str) -> Result<(), String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("Telegram Bot Token cannot be empty".to_string());
    }
    if trimmed.contains("REPLACE_WITH_YOUR_BOTFATHER_TOKEN") {
        return Err("Please enter your real BotFather token (not the placeholder)".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c == '\0') {
        return Err("Token cannot contain spaces, newlines, or NUL bytes".to_string());
    }
    let Some((bot_id, secret)) = trimmed.split_once(':') else {
        return Err("Token must match BotFather format '<numeric_bot_id>:<secret>'".to_string());
    };
    if !(5..=15).contains(&bot_id.len()) || !bot_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Bot ID prefix before ':' must be 5–15 digits".to_string());
    }
    if secret.len() < 20
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("Token secret portion after ':' looks malformed or too short".to_string());
    }
    Ok(())
}

/// Safely mask a Telegram bot token for summary displays (never exposes the secret half).
pub fn mask_telegram_token(token: Option<&str>) -> String {
    let Some(raw) = token.map(str::trim).filter(|s| !s.is_empty()) else {
        return "(not set)".to_string();
    };
    if raw.contains("REPLACE_WITH_YOUR_BOTFATHER_TOKEN") {
        return "(placeholder — not configured)".to_string();
    }
    if let Some((bot_id, _)) = raw.split_once(':') {
        if bot_id.bytes().all(|b| b.is_ascii_digit()) && !bot_id.is_empty() {
            return format!("{bot_id}:******** [REDACTED]");
        }
    }
    "[REDACTED]".to_string()
}

/// Parse and validate one or more numeric Telegram User IDs for `ALLOWED_TELEGRAM_USER_IDS`.
pub fn parse_allowed_user_ids(raw: &str) -> Result<Vec<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("At least one numeric Telegram User ID is required".to_string());
    }
    let mut ids = Vec::new();
    for part in trimmed.split([',', ' ', '\t']) {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if token.starts_with('-') || token.starts_with('@') {
            return Err(format!(
                "'{token}' is not a valid personal numeric User ID (use your numeric ID from @userinfobot, not a @username or negative group ID)"
            ));
        }
        let uid: u64 = token
            .parse()
            .map_err(|_| format!("'{token}' is not a valid positive integer Telegram User ID"))?;
        if uid == 0 {
            return Err("Telegram User ID 0 is not valid".to_string());
        }
        if !ids.contains(&uid) {
            ids.push(uid);
        }
    }
    if ids.is_empty() {
        return Err("At least one numeric Telegram User ID is required".to_string());
    }
    Ok(ids)
}

fn unquote_env_value(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

fn format_env_value(val: &str) -> String {
    if val.contains([' ', '\t', '#', '"', '\'']) {
        let escaped = val.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        val.to_string()
    }
}

/// Single source of truth for effective execution, privilege, and terminal sandbox configuration.
/// Used identically by Quick Setup, Advanced Setup, Settings Manager, Review & Install, and `.env` validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveExecutionConfig {
    pub service_user: String,
    pub allow_root: bool,
    pub admin_use_sudo: bool,
    pub sandbox: AgySandboxConfig,
    pub approval_policy: ApprovalPolicyMode,
    pub validation_errors: Vec<String>,
}

impl EffectiveExecutionConfig {
    pub fn from_env(draft: &EnvConfigFile) -> Self {
        let mut validation_errors = Vec::new();
        let allow_root = draft.get_bool("ALLOW_ROOT", false);
        let explicit_user = draft
            .get("SERVICE_USER")
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        let service_user = explicit_user
            .clone()
            .unwrap_or_else(|| if allow_root { "root" } else { "televity" }.to_string());

        let is_root_user = service_user == "root";
        if explicit_user.is_some() {
            if is_root_user && !allow_root {
                validation_errors.push(
                    "Contradictory execution config: SERVICE_USER=root cannot run with ALLOW_ROOT=false (the bridge refuses UID 0 unless ALLOW_ROOT=true)."
                        .to_string(),
                );
            } else if !is_root_user && allow_root {
                validation_errors.push(format!(
                    "Contradictory execution config: ALLOW_ROOT=true does not elevate non-root service account '{service_user}' to root; choose Root service account or set ALLOW_ROOT=false."
                ));
            }
        }

        let approval_policy = ApprovalPolicyMode::from_env_or_default(draft.permission_mode_raw());
        let sandbox_enabled = draft.get_bool(
            "AGY_TERMINAL_SANDBOX",
            !allow_root && !approval_policy.is_yolo(),
        );
        if approval_policy.is_yolo() && sandbox_enabled {
            validation_errors.push(
                "Contradictory execution config: YOLO mode cannot be combined with Terminal Sandbox enabled (disable sandbox or switch to Balanced/Strict)."
                    .to_string(),
            );
        }
        let sandbox = AgySandboxConfig::from_enabled(sandbox_enabled);
        let admin_use_sudo = draft.get_bool("ADMIN_USE_SUDO", !is_root_user);

        Self {
            service_user,
            allow_root,
            admin_use_sudo,
            sandbox,
            approval_policy,
            validation_errors,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.validation_errors.is_empty()
    }

    pub fn effective_root_label(&self) -> &'static str {
        if self.service_user == "root" && self.allow_root {
            "Enabled (root service account)"
        } else if self.service_user != "root" && !self.allow_root {
            "Disabled (non-root service account)"
        } else {
            "Invalid / Conflicting"
        }
    }

    pub fn service_account_label(&self) -> String {
        if self.service_user == "root" {
            "root (VPS Administrator)".to_string()
        } else {
            format!("{} (Dedicated non-root account)", self.service_user)
        }
    }

    pub fn sandbox_label(&self) -> &'static str {
        if self.approval_policy.is_yolo() && !self.sandbox.is_enabled() {
            "Disabled (YOLO unattended mode; --dangerously-skip-permissions)"
        } else if self.sandbox.is_enabled() {
            "Enabled (--mode auto, enableTerminalSandbox=true)"
        } else {
            "Disabled (standard mode; no --sandbox, no --mode auto)"
        }
    }

    /// Return concrete systemd & filesystem ownership actions required when the service account
    /// is newly provisioned or changed (changing `.env` alone does not alter systemd `User=`).
    pub fn systemd_sync_requirements(
        &self,
        original_service_user: Option<&str>,
        is_fresh_install: bool,
    ) -> Vec<String> {
        let user_changed = original_service_user
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|orig| orig != self.service_user);
        if !is_fresh_install && !user_changed {
            return Vec::new();
        }
        let u = &self.service_user;
        vec![
            format!("Systemd unit must set `User={u}` (then `systemctl daemon-reload`)"),
            format!(
                "Directory & env ownership must allow `{u}` access to DATA_DIR, WORKSPACE_DIR, and .env (0600)"
            ),
        ]
    }
}

/// Single source of truth for effective approval policy, custom Allow/Ask/Deny rules,
/// protected services, and approval timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveApprovalConfig {
    pub policy: ApprovalPolicyMode,
    pub custom_rules: CustomApprovalRules,
    pub protected_services: Vec<String>,
    pub approval_ttl_secs: u64,
    pub validation_errors: Vec<String>,
}

impl EffectiveApprovalConfig {
    pub fn from_env(draft: &EnvConfigFile) -> Self {
        let mut validation_errors = Vec::new();
        let policy = match ApprovalPolicyMode::parse(draft.permission_mode_raw()) {
            Ok(p) => p,
            Err(e) => {
                validation_errors.push(e);
                ApprovalPolicyMode::Balanced
            }
        };

        let protected_services: Vec<String> = draft
            .get("PROTECTED_SERVICES")
            .unwrap_or(DEFAULT_PROTECTED_SERVICES)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let custom_rules = CustomApprovalRules::from_raw_csv(
            draft.get("CUSTOM_ALLOW_RULES"),
            draft.get("CUSTOM_ASK_RULES"),
            draft.get("CUSTOM_DENY_RULES"),
        );

        if policy == ApprovalPolicyMode::Custom || !custom_rules.is_empty() {
            validation_errors.extend(custom_rules.validate(&protected_services));
        }

        let approval_ttl_secs = draft
            .get("APPROVAL_TTL_SECS")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_APPROVAL_TTL_SECS);

        Self {
            policy,
            custom_rules,
            protected_services,
            approval_ttl_secs,
            validation_errors,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.validation_errors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_and_masks_telegram_tokens() {
        assert!(
            validate_telegram_token_format("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345").is_ok()
        );
        assert!(validate_telegram_token_format("bad-token").is_err());
        assert!(validate_telegram_token_format("123456789:short").is_err());
        assert!(
            validate_telegram_token_format("123456789:REPLACE_WITH_YOUR_BOTFATHER_TOKEN").is_err()
        );

        let masked = mask_telegram_token(Some("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345"));
        assert!(masked.starts_with("123456789:"));
        assert!(!masked.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        assert!(masked.contains("REDACTED"));
    }

    #[test]
    fn validates_numeric_telegram_user_ids() {
        assert_eq!(
            parse_allowed_user_ids("123456789").unwrap(),
            vec![123456789]
        );
        assert_eq!(
            parse_allowed_user_ids("111, 222, 111").unwrap(),
            vec![111, 222]
        );
        assert!(parse_allowed_user_ids("").is_err());
        assert!(parse_allowed_user_ids("0").is_err());
        assert!(parse_allowed_user_ids("@myusername").is_err());
        assert!(parse_allowed_user_ids("-100123456").is_err());
        assert!(parse_allowed_user_ids("abc123").is_err());
    }

    #[test]
    fn saves_env_atomically_with_0600_perms_and_preserves_existing_keys() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");

        let mut initial = EnvConfigFile::default();
        initial
            .set(
                "TELEGRAM_BOT_TOKEN",
                "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345",
            )
            .unwrap();
        initial
            .set("ALLOWED_TELEGRAM_USER_IDS", "999888777")
            .unwrap();
        initial.set("CUSTOM_FLAG", "keep_me").unwrap();
        initial.fill_missing_defaults(false);
        initial.save_atomic(&env_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload, modify only DEFAULT_MODEL, save again, and verify old token & custom key survive
        let (mut reloaded, existed) = EnvConfigFile::load_if_exists(&env_path).unwrap();
        assert!(existed);
        reloaded.set("DEFAULT_MODEL", "gemini-4-neon-high").unwrap();
        reloaded.save_atomic(&env_path).unwrap();

        let (final_cfg, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
        assert_eq!(
            final_cfg.get("TELEGRAM_BOT_TOKEN"),
            Some("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345")
        );
        assert_eq!(final_cfg.get("DEFAULT_MODEL"), Some("gemini-4-neon-high"));
        assert_eq!(final_cfg.get("CUSTOM_FLAG"), Some("keep_me"));
        assert_eq!(final_cfg.get("PROTECTED_SERVICES"), None);
        assert_eq!(
            final_cfg
                .entries()
                .get("PROTECTED_SERVICES")
                .map(String::as_str),
            Some("")
        );
    }

    #[test]
    fn cancelling_without_save_never_alters_existing_config_file() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");
        fs::write(
            &env_path,
            "TELEGRAM_BOT_TOKEN=123456789:ORIGINAL_TOKEN_VALUE_1234567890\nALLOWED_TELEGRAM_USER_IDS=42\n",
        )
        .unwrap();

        let (mut draft, existed) = EnvConfigFile::load_if_exists(&env_path).unwrap();
        assert!(existed);
        draft
            .set(
                "TELEGRAM_BOT_TOKEN",
                "999999999:NEW_UNSAVED_TOKEN_1234567890",
            )
            .unwrap();
        // User cancels — `save_atomic` is NOT called.
        drop(draft);

        let on_disk = fs::read_to_string(&env_path).unwrap();
        assert!(on_disk.contains("ORIGINAL_TOKEN_VALUE_1234567890"));
        assert!(!on_disk.contains("NEW_UNSAVED_TOKEN"));
    }
}
