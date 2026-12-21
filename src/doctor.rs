use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;

use crate::agy::AgyClient;
use crate::branding::{
    detect_terminal_width, render_banner, style_err, style_hint, style_info, style_ok,
    style_section, style_warn, ColorCapability, VERSION,
};
use crate::config::{is_running_as_root, Config};
use crate::env_store::{
    detect_preferred_agy_bin, is_executable_file, mask_telegram_token, parse_allowed_user_ids,
    resolve_default_env_path, validate_telegram_token_format, EnvConfigFile,
};
use crate::security::sanitize_output;
use crate::telegram_api::validate_bot_token;

#[derive(Debug, Default)]
pub struct DoctorSummary {
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
}

impl DoctorSummary {
    fn ok(&mut self, label: &str, detail: &str, cap: ColorCapability) {
        self.passed += 1;
        println!("{}", style_ok(label, detail, cap));
    }

    fn warn(&mut self, label: &str, detail: &str, hint: Option<&str>, cap: ColorCapability) {
        self.warnings += 1;
        println!("{}", style_warn(label, detail, cap));
        if let Some(h) = hint {
            println!("{}", style_hint(h, cap));
        }
    }

    fn fail(&mut self, label: &str, detail: &str, hint: Option<&str>, cap: ColorCapability) {
        self.failed += 1;
        println!("{}", style_err(label, detail, cap));
        if let Some(h) = hint {
            println!("{}", style_hint(h, cap));
        }
    }
}

/// Run comprehensive health, auth, config, permissions, security, and systemd checks.
/// Returns `true` if all critical checks passed (zero failures).
pub async fn run_doctor(env_file_override: Option<&Path>) -> bool {
    let cap = ColorCapability::detect();
    let width = detect_terminal_width();
    println!("{}", render_banner(width, cap));

    let env_path = resolve_default_env_path(env_file_override);
    let mut summary = DoctorSummary::default();
    let env_load = EnvConfigFile::load_if_exists(&env_path);
    let env_cfg_preview = env_load
        .as_ref()
        .map(|(cfg, _)| cfg.clone())
        .unwrap_or_default();

    // 1. Environment & Runtime
    println!("{}", style_section("1. Runtime & Environment", cap));
    println!(
        "{}",
        style_info(
            "System:",
            &format!(
                "{} / {} · bridge v{} · terminal {} cols ({})",
                std::env::consts::OS,
                std::env::consts::ARCH,
                VERSION,
                width,
                cap.label()
            ),
            cap
        )
    );
    if is_running_as_root() {
        let allow_root_configured = env_cfg_preview.get("ALLOW_ROOT").is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });
        if allow_root_configured {
            summary.ok(
                "Linux User:",
                "root (UID 0 · explicit Root VPS Administrator mode via ALLOW_ROOT=true)",
                cap,
            );
        } else {
            summary.warn(
                "Linux User:",
                "running as root (UID 0) while ALLOW_ROOT=false",
                Some("Set ALLOW_ROOT=true for explicit root VPS admin mode, or run under non-root user `televity`."),
                cap,
            );
        }
    } else {
        summary.ok("Linux User:", "non-root user (least-privilege)", cap);
    }

    // 2. Configuration File & Permissions
    println!("{}", style_section("2. Configuration & Permissions", cap));
    let (env_cfg, exists) = match env_load {
        Ok(pair) => pair,
        Err(err) => {
            summary.fail(
                "Config File:",
                &format!("could not read '{}' ({err})", env_path.display()),
                Some("Run `televity setup` or check file ownership/permissions."),
                cap,
            );
            (EnvConfigFile::default(), false)
        }
    };

    if exists {
        summary.ok(
            "Config File:",
            &format!("found at {}", env_path.display()),
            cap,
        );
        check_file_mode_0600(&env_path, "Config Permissions:", &mut summary, cap);
    } else {
        summary.fail(
            "Config File:",
            &format!("not found at {}", env_path.display()),
            Some("Run `televity setup` to create it interactively."),
            cap,
        );
    }

    let parsed_cfg = if exists {
        match Config::parse_from(|k| env_cfg.get(k).map(ToString::to_string)) {
            Ok(cfg) => {
                summary.ok(
                    "Config Schema:",
                    &format!(
                        "valid (default model: {}, allowed users: {}, permission mode: {}, sandbox: {})",
                        cfg.default_model,
                        cfg.allowed_user_ids.len(),
                        cfg.approval_policy.label(),
                        if cfg.terminal_sandbox_enabled { "enabled" } else { "disabled" }
                    ),
                    cap,
                );
                if cfg.approval_policy.is_yolo() {
                    summary.warn(
                        "YOLO Mode:",
                        "AGY_PERMISSION_MODE=yolo active (--dangerously-skip-permissions; terminal sandbox disabled)",
                        Some("Routine tool approvals are skipped; indirect commands run with the OS service account's privileges."),
                        cap,
                    );
                }
                Some(cfg)
            }
            Err(err) => {
                summary.fail(
                    "Config Schema:",
                    &err.to_string(),
                    Some("Run `televity setup` to repair invalid settings."),
                    cap,
                );
                None
            }
        }
    } else {
        None
    };

    // 3. Antigravity CLI & Authentication
    println!(
        "{}",
        style_section("3. Antigravity CLI & Google Authentication", cap)
    );
    let agy_bin = parsed_cfg
        .as_ref()
        .map(|c| c.agy_bin.clone())
        .or_else(|| env_cfg.get("AGY_BIN").map(PathBuf::from))
        .unwrap_or_else(detect_preferred_agy_bin);

    let ws_dir = parsed_cfg
        .as_ref()
        .map(|c| c.workspace_dir.clone())
        .or_else(|| env_cfg.get("WORKSPACE_DIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./workspace"));

    let check_dir = if ws_dir.is_dir() {
        ws_dir.clone()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"))
    };

    if is_executable_file(&agy_bin) {
        let agy = AgyClient::new(agy_bin.clone(), check_dir, Duration::from_secs(30));
        match agy.version().await {
            Ok(ver) => {
                summary.ok(
                    "Antigravity CLI:",
                    &format!("{} (v{ver})", agy_bin.display()),
                    cap,
                );

                match agy.list_models().await {
                    Ok(models) if !models.is_empty() => {
                        summary.ok(
                            "Google Auth:",
                            &format!(
                                "authenticated ({} models available; credentials hidden)",
                                models.len()
                            ),
                            cap,
                        );
                        if let Some(cfg) = &parsed_cfg {
                            if models.iter().any(|m| m.id == cfg.default_model) {
                                summary.ok(
                                    "Default Model:",
                                    &format!("{} confirmed available", cfg.default_model),
                                    cap,
                                );
                            } else {
                                summary.warn(
                                    "Default Model:",
                                    &format!("'{}' not listed by `agy models`", cfg.default_model),
                                    Some("Run `televity setup` to pick an available model."),
                                    cap,
                                );
                            }
                        }
                    }
                    Ok(_) => {
                        summary.warn(
                            "Google Auth:",
                            "`agy models` returned no models",
                            Some("Verify your Antigravity account login with `agy login`."),
                            cap,
                        );
                    }
                    Err(err) => {
                        let safe = sanitize_output(&err.to_string(), &[]);
                        summary.fail(
                            "Google Auth:",
                            &format!("unauthenticated or unreachable ({safe})"),
                            Some("Sign in as the service user: `sudo -u televity -i` then `agy login`."),
                            cap,
                        );
                    }
                }
            }
            Err(err) => {
                let safe = sanitize_output(&err.to_string(), &[]);
                summary.fail(
                    "Antigravity CLI:",
                    &format!("failed running '{}' ({safe})", agy_bin.display()),
                    Some("Check AGY_BIN permissions (e.g. /root/.local/bin/agy or bind mount)."),
                    cap,
                );
            }
        }
    } else {
        summary.fail(
            "Antigravity CLI:",
            &format!("not found or not executable at {}", agy_bin.display()),
            Some("Verify `/root/.local/bin/agy` or run `sudo bash deploy/install.sh`."),
            cap,
        );
    }

    // 4. Telegram Bot API & Whitelist
    println!(
        "{}",
        style_section("4. Telegram Bot API & Access Control", cap)
    );
    let raw_token = env_cfg.get("TELEGRAM_BOT_TOKEN");
    println!(
        "{}",
        style_info("Telegram Token:", &mask_telegram_token(raw_token), cap)
    );
    match raw_token {
        Some(tok) => match validate_telegram_token_format(tok) {
            Ok(()) => match validate_bot_token(tok).await {
                Ok(bot) => {
                    summary.ok(
                        "Telegram getMe:",
                        &format!("connected as @{} (bot ID {})", bot.username, bot.id),
                        cap,
                    );
                }
                Err(err) => {
                    summary.fail(
                        "Telegram getMe:",
                        &err.to_string(),
                        Some("Update your token with `televity setup`."),
                        cap,
                    );
                }
            },
            Err(reason) => {
                summary.fail(
                    "Telegram Token:",
                    &reason,
                    Some("Run `televity setup` to set a valid @BotFather token."),
                    cap,
                );
            }
        },
        None => {
            summary.fail(
                "Telegram Token:",
                "not configured",
                Some("Run `televity setup` to configure your BotFather token."),
                cap,
            );
        }
    }

    match env_cfg.get("ALLOWED_TELEGRAM_USER_IDS") {
        Some(raw_ids) => match parse_allowed_user_ids(raw_ids) {
            Ok(ids) => {
                let list = ids
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                summary.ok(
                    "Whitelist:",
                    &format!(
                        "private chat only · {} authorized ID(s) ({list})",
                        ids.len()
                    ),
                    cap,
                );
            }
            Err(reason) => {
                summary.fail(
                    "Whitelist:",
                    &reason,
                    Some("Run `televity setup` to fix ALLOWED_TELEGRAM_USER_IDS."),
                    cap,
                );
            }
        },
        None => {
            summary.fail(
                "Whitelist:",
                "ALLOWED_TELEGRAM_USER_IDS is empty",
                Some("Add your personal numeric Telegram User ID via `televity setup`."),
                cap,
            );
        }
    }

    // 5. Storage, Admin Helper & Security Guards
    println!(
        "{}",
        style_section("5. Directories, Privilege Helper & Protected Services", cap)
    );
    if ws_dir.is_dir() {
        summary.ok("Workspace Dir:", &ws_dir.display().to_string(), cap);
    } else {
        summary.warn(
            "Workspace Dir:",
            &format!(
                "{} does not exist yet (created on startup)",
                ws_dir.display()
            ),
            None,
            cap,
        );
    }

    let data_dir = parsed_cfg
        .as_ref()
        .map(|c| c.data_dir.clone())
        .or_else(|| env_cfg.get("DATA_DIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./data"));
    if data_dir.is_dir() {
        check_dir_mode_0700(&data_dir, "Data Directory:", &mut summary, cap);
        let sessions_file = data_dir.join("sessions.json");
        if sessions_file.exists() {
            check_file_mode_0600(&sessions_file, "Session Store:", &mut summary, cap);
        } else {
            println!(
                "{}",
                style_info(
                    "Session Store:",
                    "no sessions.json yet (created on first run)",
                    cap
                )
            );
        }
    } else {
        summary.warn(
            "Data Directory:",
            &format!("{} does not exist yet", data_dir.display()),
            None,
            cap,
        );
    }

    let helper_bin = parsed_cfg
        .as_ref()
        .map(|c| c.admin_helper_bin.clone())
        .unwrap_or_else(|| PathBuf::from("/usr/local/libexec/televity-admin-helper"));
    if helper_bin.is_file() {
        summary.ok("Admin Helper:", &helper_bin.display().to_string(), cap);
    } else {
        summary.warn(
            "Admin Helper:",
            &format!("not installed at {}", helper_bin.display()),
            Some("Run `sudo bash deploy/install.sh` to install the scoped least-privilege helper."),
            cap,
        );
    }

    let protected = parsed_cfg
        .as_ref()
        .map(|c| c.protected_services.clone())
        .unwrap_or_default();
    if protected.is_empty() {
        println!(
            "{}",
            style_info("Protected Services:", "(none configured)", cap)
        );
    } else {
        summary.ok(
            "Protected Services:",
            &format!("{} (protected from mutations)", protected.join(", ")),
            cap,
        );
    }

    // 6. Systemd Service Status (Linux read-only check)
    if cfg!(target_os = "linux") && Path::new("/run/systemd/system").exists() {
        println!("{}", style_section("6. Systemd Service", cap));
        let unit_file = Path::new("/etc/systemd/system/televity.service");
        if unit_file.exists() {
            let enabled = run_systemctl_query(&["is-enabled", "televity"]);
            let active = run_systemctl_query(&["is-active", "televity"]);
            if active == "active" {
                summary.ok(
                    "Service Unit:",
                    &format!("installed (enabled: {enabled}, state: {active})"),
                    cap,
                );
            } else {
                summary.warn(
                    "Service Unit:",
                    &format!("installed (enabled: {enabled}, state: {active})"),
                    Some("Start with: `sudo systemctl enable --now televity`"),
                    cap,
                );
            }
        } else {
            summary.warn(
                "Service Unit:",
                "televity.service is not installed yet",
                Some("Install with `sudo bash deploy/install.sh` or `sudo televity setup`."),
                cap,
            );
        }
    }

    // Final Summary
    println!("{}", style_section("Doctor Summary", cap));
    println!(
        "{}",
        style_info(
            "Results:",
            &format!(
                "{} passed · {} warning(s) · {} failed",
                summary.passed, summary.warnings, summary.failed
            ),
            cap
        )
    );
    if summary.failed == 0 {
        println!("{}", style_ok("Overall Status:", "healthy and ready", cap));
    } else {
        println!(
            "{}",
            style_err(
                "Overall Status:",
                "action required — review failed checks above",
                cap
            )
        );
    }
    println!();

    summary.failed == 0
}

fn check_file_mode_0600(
    path: &Path,
    label: &str,
    summary: &mut DoctorSummary,
    cap: ColorCapability,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 == 0 {
                    summary.ok(
                        label,
                        &format!("{} (mode {:04o})", path.display(), mode),
                        cap,
                    );
                } else {
                    summary.fail(
                        label,
                        &format!(
                            "{} has overly permissive mode {:04o} (expected 0600)",
                            path.display(),
                            mode
                        ),
                        Some(&format!("Fix with: chmod 600 {}", path.display())),
                        cap,
                    );
                }
            }
            Err(err) => summary.fail(
                label,
                &format!("cannot stat {}: {err}", path.display()),
                None,
                cap,
            ),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, label, summary, cap);
    }
}

fn check_dir_mode_0700(
    path: &Path,
    label: &str,
    summary: &mut DoctorSummary,
    cap: ColorCapability,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 == 0 {
                    summary.ok(
                        label,
                        &format!("{} (mode {:04o})", path.display(), mode),
                        cap,
                    );
                } else {
                    summary.warn(
                        label,
                        &format!(
                            "{} has mode {:04o} (recommended 0700)",
                            path.display(),
                            mode
                        ),
                        Some(&format!("Tighten with: chmod 700 {}", path.display())),
                        cap,
                    );
                }
            }
            Err(err) => summary.warn(
                label,
                &format!("cannot stat {}: {err}", path.display()),
                None,
                cap,
            ),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, label, summary, cap);
    }
}

fn run_systemctl_query(args: &[&str]) -> String {
    match StdCommand::new("/usr/bin/systemctl").args(args).output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !stdout.is_empty() {
                stdout
            } else if !stderr.is_empty() {
                stderr
            } else {
                "unknown".to_string()
            }
        }
        Err(_) => "unavailable".to_string(),
    }
}
