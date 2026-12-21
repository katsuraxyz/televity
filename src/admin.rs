use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time;
use tracing::debug;

use crate::approval::{ApprovalPolicyMode, RiskAssessment, RiskCategory};
use crate::config::is_running_as_root;
use crate::security::{
    is_protected_service, is_sensitive_credential_path, validate_docker_name,
    validate_firewall_rule, validate_firewall_rule_number, validate_project_dir_path,
    validate_systemd_unit, validate_unit_pattern,
};

const MAX_ADMIN_OUTPUT_BYTES: usize = 256 * 1024; // 256 KiB cap
const ADMIN_CMD_TIMEOUT: Duration = Duration::from_secs(45);
const DEFAULT_LOG_LINES: u16 = 50;
const MAX_LOG_LINES: u16 = 200;

pub const ALLOWED_SERVER_CONFIG_ROOTS: &[&str] = &[
    "/etc/nginx",
    "/etc/caddy",
    "/etc/apache2",
    "/etc/haproxy",
    "/etc/systemd/system",
    "/etc/ssh/sshd_config.d",
    "/etc/supervisor",
    "/etc/docker",
    "/etc/fail2ban",
    "/etc/logrotate.d",
    "/etc/cron.d",
    "/etc/sysctl.d",
    "/etc/ufw",
];

pub const BACKUP_ROOT: &str = "/var/backups/televity";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemdMutAction {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
}

impl SystemdMutAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerMutAction {
    Start,
    Stop,
    Restart,
}

impl DockerMutAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeAction {
    Ps,
    Logs,
    Up,
    Restart,
    Down,
}

impl ComposeAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ps => "ps",
            Self::Logs => "logs",
            Self::Up => "up",
            Self::Restart => "restart",
            Self::Down => "down",
        }
    }

    pub fn is_mutating(self) -> bool {
        matches!(self, Self::Up | Self::Restart | Self::Down)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTestTarget {
    Nginx,
    Sshd,
    Systemd,
}

impl ConfigTestTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nginx => "nginx",
            Self::Sshd => "sshd",
            Self::Systemd => "systemd",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCommand {
    SystemdStatus {
        unit: String,
    },
    SystemdList {
        pattern: Option<String>,
    },
    SystemdLogs {
        unit: String,
        lines: u16,
    },
    SystemdAction {
        action: SystemdMutAction,
        unit: String,
    },
    DockerPs,
    DockerLogs {
        container: String,
        lines: u16,
    },
    DockerInspect {
        container: String,
    },
    DockerAction {
        action: DockerMutAction,
        container: String,
    },
    DockerCompose {
        project_dir: PathBuf,
        action: ComposeAction,
    },
    FirewallStatus,
    FirewallAllow {
        rule: String,
    },
    FirewallDeny {
        rule: String,
    },
    FirewallDelete {
        rule_number: u32,
    },
    FirewallReload,
    ConfigRead {
        path: PathBuf,
    },
    ConfigTest {
        target: ConfigTestTarget,
    },
    ConfigApply {
        target: PathBuf,
        source: PathBuf,
    },
    ConfigRestore {
        target: PathBuf,
        backup: PathBuf,
    },
    SystemHealth,
}

#[derive(Debug, Error)]
pub enum AdminError {
    #[error("{0}")]
    InvalidUsage(String),

    #[error("action blocked: '{target}' is protected by PROTECTED_SERVICES (remove it from PROTECTED_SERVICES or /etc/televity/protected-services only if you intend to modify it)")]
    ProtectedTarget { target: String },

    #[error("privileged admin helper not found at '{0}'. Run `sudo bash deploy/install.sh` to install it")]
    HelperNotFound(PathBuf),

    #[error("privilege escalation denied by sudoers (check /etc/sudoers.d/televity): {0}")]
    SudoDenied(String),

    #[error("admin command timed out after {} seconds", .0.as_secs())]
    Timeout(Duration),

    #[error("admin command failed (exit={exit_code:?}): {message}")]
    CommandFailed {
        exit_code: Option<i32>,
        message: String,
    },

    #[error("I/O error executing admin command: {0}")]
    Io(#[from] std::io::Error),
}

impl AdminCommand {
    /// Strictly parse `/admin <args...>` into a validated command AST (zero shell interpolation).
    pub fn parse(raw: &str, allowed_project_roots: &[PathBuf]) -> Result<Self, AdminError> {
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        if tokens.is_empty() {
            return Err(AdminError::InvalidUsage(admin_usage_text()));
        }

        match tokens[0].to_ascii_lowercase().as_str() {
            "systemd" | "svc" => parse_systemd(&tokens[1..]),
            "docker" => parse_docker(&tokens[1..], allowed_project_roots),
            "firewall" | "ufw" => parse_firewall(&tokens[1..]),
            "config" | "cfg" => parse_config(&tokens[1..]),
            "system" | "sys" => parse_system(&tokens[1..]),
            _ => Err(AdminError::InvalidUsage(format!(
                "Unknown /admin subsystem '{}'.\n\n{}",
                tokens[0],
                admin_usage_text()
            ))),
        }
    }

    pub fn display_command(&self) -> String {
        self.to_helper_args().join(" ")
    }

    /// Return `true` only when the operation genuinely requires elevated privileges via the
    /// scoped `televity-admin-helper`. Unprivileged read-only checks run directly without sudo.
    pub fn requires_privilege_escalation(&self) -> bool {
        !matches!(
            self,
            Self::SystemdStatus { .. } | Self::SystemdList { .. } | Self::SystemHealth
        )
    }

    /// Return a risk assessment if this command mutates state or touches risky controls and
    /// therefore requires explicit `/approve <id>` confirmation.
    pub fn requires_approval(&self) -> Option<RiskAssessment> {
        match self {
            Self::SystemdAction { action, unit } => Some(RiskAssessment::new(
                vec![RiskCategory::ServiceDisruption],
                vec![format!(
                    "Systemd state change: systemctl {} {}",
                    action.as_str(),
                    unit
                )],
            )),
            Self::DockerAction { action, container } => Some(RiskAssessment::new(
                vec![RiskCategory::ServiceDisruption],
                vec![format!(
                    "Docker container state change: docker {} {}",
                    action.as_str(),
                    container
                )],
            )),
            Self::DockerCompose {
                project_dir,
                action,
            } if action.is_mutating() => {
                let mut cats = vec![RiskCategory::ServiceDisruption];
                if matches!(action, ComposeAction::Down) {
                    cats.push(RiskCategory::DataDeletion);
                }
                Some(RiskAssessment::new(
                    cats,
                    vec![format!(
                        "Docker Compose '{}' in '{}'",
                        action.as_str(),
                        project_dir.display()
                    )],
                ))
            }
            Self::FirewallAllow { rule } => Some(RiskAssessment::new(
                vec![RiskCategory::FirewallChange],
                vec![format!("Open firewall rule: ufw allow {rule}")],
            )),
            Self::FirewallDeny { rule } => Some(RiskAssessment::new(
                vec![RiskCategory::FirewallChange],
                vec![format!("Block firewall rule: ufw deny {rule}")],
            )),
            Self::FirewallDelete { rule_number } => Some(RiskAssessment::new(
                vec![RiskCategory::FirewallChange, RiskCategory::DataDeletion],
                vec![format!("Delete firewall rule #{rule_number}")],
            )),
            Self::FirewallReload => Some(RiskAssessment::new(
                vec![RiskCategory::FirewallChange],
                vec!["Reload active firewall rules (ufw reload)".to_string()],
            )),
            Self::ConfigApply { target, source } => Some(RiskAssessment::new(
                vec![RiskCategory::ServerConfigChange],
                vec![format!(
                    "Overwrite server config '{}' from '{}' (automatic backup created first)",
                    target.display(),
                    source.display()
                )],
            )),
            Self::ConfigRestore { target, backup } => Some(RiskAssessment::new(
                vec![RiskCategory::ServerConfigChange],
                vec![format!(
                    "Restore server config '{}' from backup '{}'",
                    target.display(),
                    backup.display()
                )],
            )),
            _ => None,
        }
    }

    /// Return the target name if this mutating command would affect a protected service.
    pub fn protected_target(&self, protected_services: &[String]) -> Option<String> {
        match self {
            Self::SystemdAction { unit, .. } if is_protected_service(unit, protected_services) => {
                Some(unit.clone())
            }
            Self::DockerAction { container, .. }
                if is_protected_service(container, protected_services) =>
            {
                Some(container.clone())
            }
            Self::DockerCompose {
                project_dir,
                action,
            } if action.is_mutating()
                && is_protected_service(&project_dir.to_string_lossy(), protected_services) =>
            {
                Some(project_dir.display().to_string())
            }
            Self::ConfigApply { target, .. } | Self::ConfigRestore { target, .. }
                if is_protected_service(&target.to_string_lossy(), protected_services) =>
            {
                Some(target.display().to_string())
            }
            _ => None,
        }
    }

    /// Convert into direct argv tokens for `televity-admin-helper`.
    pub fn to_helper_args(&self) -> Vec<String> {
        match self {
            Self::SystemdStatus { unit } => {
                vec!["systemd".into(), "status".into(), unit.clone()]
            }
            Self::SystemdList { pattern } => {
                let mut args = vec!["systemd".into(), "list".into()];
                if let Some(p) = pattern {
                    args.push(p.clone());
                }
                args
            }
            Self::SystemdLogs { unit, lines } => vec![
                "systemd".into(),
                "logs".into(),
                unit.clone(),
                lines.to_string(),
            ],
            Self::SystemdAction { action, unit } => {
                vec!["systemd".into(), action.as_str().into(), unit.clone()]
            }
            Self::DockerPs => vec!["docker".into(), "ps".into()],
            Self::DockerLogs { container, lines } => vec![
                "docker".into(),
                "logs".into(),
                container.clone(),
                lines.to_string(),
            ],
            Self::DockerInspect { container } => {
                vec!["docker".into(), "inspect".into(), container.clone()]
            }
            Self::DockerAction { action, container } => {
                vec!["docker".into(), action.as_str().into(), container.clone()]
            }
            Self::DockerCompose {
                project_dir,
                action,
            } => vec![
                "docker".into(),
                "compose".into(),
                project_dir.to_string_lossy().into_owned(),
                action.as_str().into(),
            ],
            Self::FirewallStatus => vec!["firewall".into(), "status".into()],
            Self::FirewallAllow { rule } => vec!["firewall".into(), "allow".into(), rule.clone()],
            Self::FirewallDeny { rule } => vec!["firewall".into(), "deny".into(), rule.clone()],
            Self::FirewallDelete { rule_number } => {
                vec!["firewall".into(), "delete".into(), rule_number.to_string()]
            }
            Self::FirewallReload => vec!["firewall".into(), "reload".into()],
            Self::ConfigRead { path } => vec![
                "config".into(),
                "read".into(),
                path.to_string_lossy().into_owned(),
            ],
            Self::ConfigTest { target } => {
                vec!["config".into(), "test".into(), target.as_str().into()]
            }
            Self::ConfigApply { target, source } => vec![
                "config".into(),
                "apply".into(),
                target.to_string_lossy().into_owned(),
                source.to_string_lossy().into_owned(),
            ],
            Self::ConfigRestore { target, backup } => vec![
                "config".into(),
                "restore".into(),
                target.to_string_lossy().into_owned(),
                backup.to_string_lossy().into_owned(),
            ],
            Self::SystemHealth => vec!["system".into(), "health".into()],
        }
    }
}

/// Check that a target path for server configuration read/apply/restore is strictly inside an
/// allowlisted server configuration directory, has no `..` traversal, and is not a secret file.
pub fn validate_server_config_path(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err("path contains invalid NUL byte".to_string());
    }
    if !path.is_absolute() {
        return Err("server config path must be absolute (starting with '/')".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("path traversal ('..') is not allowed".to_string());
    }
    if is_sensitive_credential_path(path) {
        return Err(format!(
            "credential or secret file '{}' cannot be read or modified via /admin config",
            path.display()
        ));
    }

    let allowed = ALLOWED_SERVER_CONFIG_ROOTS
        .iter()
        .any(|root| path.starts_with(Path::new(root)));
    if !allowed {
        return Err(format!(
            "path '{}' is outside allowlisted server config directories ({})",
            path.display(),
            ALLOWED_SERVER_CONFIG_ROOTS.join(", ")
        ));
    }

    Ok(())
}

pub fn validate_backup_file_path(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') || !path.is_absolute() {
        return Err("backup path must be a valid absolute path".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("path traversal ('..') is not allowed in backup path".to_string());
    }
    if !path.starts_with(Path::new(BACKUP_ROOT)) {
        return Err(format!("backup file must reside inside {BACKUP_ROOT}"));
    }
    Ok(())
}

fn parse_systemd(args: &[&str]) -> Result<AdminCommand, AdminError> {
    if args.is_empty() {
        return Err(AdminError::InvalidUsage(
            "Usage: /admin systemd <status|list|logs|start|stop|restart|reload|enable|disable> [unit] [lines]".to_string(),
        ));
    }
    match args[0].to_ascii_lowercase().as_str() {
        "status" => {
            let unit = require_unit(args.get(1).copied())?;
            Ok(AdminCommand::SystemdStatus { unit })
        }
        "list" => {
            let pattern = match args.get(1).copied() {
                Some(p) => {
                    if !validate_unit_pattern(p) {
                        return Err(AdminError::InvalidUsage(format!(
                            "Invalid systemd unit pattern '{p}'"
                        )));
                    }
                    Some(p.to_string())
                }
                None => None,
            };
            Ok(AdminCommand::SystemdList { pattern })
        }
        "logs" => {
            let unit = require_unit(args.get(1).copied())?;
            let lines = parse_log_lines(args.get(2).copied())?;
            Ok(AdminCommand::SystemdLogs { unit, lines })
        }
        "start" | "stop" | "restart" | "reload" | "enable" | "disable" => {
            let action = match args[0].to_ascii_lowercase().as_str() {
                "start" => SystemdMutAction::Start,
                "stop" => SystemdMutAction::Stop,
                "restart" => SystemdMutAction::Restart,
                "reload" => SystemdMutAction::Reload,
                "enable" => SystemdMutAction::Enable,
                _ => SystemdMutAction::Disable,
            };
            let unit = require_unit(args.get(1).copied())?;
            Ok(AdminCommand::SystemdAction { action, unit })
        }
        other => Err(AdminError::InvalidUsage(format!(
            "Unsupported systemd action '{other}'. Allowed: status, list, logs, start, stop, restart, reload, enable, disable"
        ))),
    }
}

fn parse_docker(
    args: &[&str],
    allowed_project_roots: &[PathBuf],
) -> Result<AdminCommand, AdminError> {
    if args.is_empty() {
        return Err(AdminError::InvalidUsage(
            "Usage: /admin docker <ps|logs|inspect|start|stop|restart|compose> ...".to_string(),
        ));
    }
    match args[0].to_ascii_lowercase().as_str() {
        "ps" => Ok(AdminCommand::DockerPs),
        "logs" => {
            let container = require_container(args.get(1).copied())?;
            let lines = parse_log_lines(args.get(2).copied())?;
            Ok(AdminCommand::DockerLogs { container, lines })
        }
        "inspect" => {
            let container = require_container(args.get(1).copied())?;
            Ok(AdminCommand::DockerInspect { container })
        }
        "start" | "stop" | "restart" => {
            let action = match args[0].to_ascii_lowercase().as_str() {
                "start" => DockerMutAction::Start,
                "stop" => DockerMutAction::Stop,
                _ => DockerMutAction::Restart,
            };
            let container = require_container(args.get(1).copied())?;
            Ok(AdminCommand::DockerAction { action, container })
        }
        "compose" => {
            if args.len() < 3 {
                return Err(AdminError::InvalidUsage(
                    "Usage: /admin docker compose <project_dir> <ps|logs|up|restart|down>"
                        .to_string(),
                ));
            }
            let dir = validate_project_dir_path(Path::new(args[1]), allowed_project_roots)
                .map_err(AdminError::InvalidUsage)?;
            let action = match args[2].to_ascii_lowercase().as_str() {
                "ps" => ComposeAction::Ps,
                "logs" => ComposeAction::Logs,
                "up" => ComposeAction::Up,
                "restart" => ComposeAction::Restart,
                "down" => ComposeAction::Down,
                other => {
                    return Err(AdminError::InvalidUsage(format!(
                        "Unsupported compose action '{other}'. Allowed: ps, logs, up, restart, down"
                    )));
                }
            };
            Ok(AdminCommand::DockerCompose {
                project_dir: dir,
                action,
            })
        }
        other => Err(AdminError::InvalidUsage(format!(
            "Unsupported docker action '{other}'. Allowed: ps, logs, inspect, start, stop, restart, compose"
        ))),
    }
}

fn parse_firewall(args: &[&str]) -> Result<AdminCommand, AdminError> {
    if args.is_empty() {
        return Err(AdminError::InvalidUsage(
            "Usage: /admin firewall <status|allow|deny|delete|reload> [rule]".to_string(),
        ));
    }
    match args[0].to_ascii_lowercase().as_str() {
        "status" => Ok(AdminCommand::FirewallStatus),
        "allow" => {
            let rule = args.get(1).copied().ok_or_else(|| {
                AdminError::InvalidUsage(
                    "Usage: /admin firewall allow <port[/tcp|/udp]|profile>".to_string(),
                )
            })?;
            if args.len() > 2 || !validate_firewall_rule(rule) {
                return Err(AdminError::InvalidUsage(format!(
                    "Invalid firewall rule '{rule}'. Examples: 443/tcp, 80, 8000:8080/tcp, OpenSSH"
                )));
            }
            Ok(AdminCommand::FirewallAllow {
                rule: rule.to_string(),
            })
        }
        "deny" => {
            let rule = args.get(1).copied().ok_or_else(|| {
                AdminError::InvalidUsage(
                    "Usage: /admin firewall deny <port[/tcp|/udp]|profile>".to_string(),
                )
            })?;
            if args.len() > 2 || !validate_firewall_rule(rule) {
                return Err(AdminError::InvalidUsage(format!(
                    "Invalid firewall rule '{rule}'. Examples: 8080/tcp, 3306"
                )));
            }
            Ok(AdminCommand::FirewallDeny {
                rule: rule.to_string(),
            })
        }
        "delete" => {
            let num_raw = args.get(1).copied().ok_or_else(|| {
                AdminError::InvalidUsage(
                    "Usage: /admin firewall delete <rule_number> (check numbers with `/admin firewall status`)".to_string(),
                )
            })?;
            let Some(rule_number) = validate_firewall_rule_number(num_raw) else {
                return Err(AdminError::InvalidUsage(format!(
                    "Invalid firewall rule number '{num_raw}' (must be a positive integer from `/admin firewall status`)"
                )));
            };
            Ok(AdminCommand::FirewallDelete { rule_number })
        }
        "reload" => Ok(AdminCommand::FirewallReload),
        other => Err(AdminError::InvalidUsage(format!(
            "Unsupported firewall action '{other}'. Allowed: status, allow, deny, delete, reload"
        ))),
    }
}

fn parse_config(args: &[&str]) -> Result<AdminCommand, AdminError> {
    if args.is_empty() {
        return Err(AdminError::InvalidUsage(
            "Usage: /admin config <read|test|apply|restore> ...".to_string(),
        ));
    }
    match args[0].to_ascii_lowercase().as_str() {
        "read" => {
            let raw = args.get(1).copied().ok_or_else(|| {
                AdminError::InvalidUsage("Usage: /admin config read </etc/.../file>".to_string())
            })?;
            let path = PathBuf::from(raw);
            validate_server_config_path(&path).map_err(AdminError::InvalidUsage)?;
            Ok(AdminCommand::ConfigRead { path })
        }
        "test" => {
            let target_raw = args.get(1).copied().ok_or_else(|| {
                AdminError::InvalidUsage(
                    "Usage: /admin config test <nginx|sshd|systemd>".to_string(),
                )
            })?;
            let target = match target_raw.to_ascii_lowercase().as_str() {
                "nginx" => ConfigTestTarget::Nginx,
                "sshd" => ConfigTestTarget::Sshd,
                "systemd" => ConfigTestTarget::Systemd,
                other => {
                    return Err(AdminError::InvalidUsage(format!(
                        "Unsupported config test target '{other}'. Allowed: nginx, sshd, systemd"
                    )));
                }
            };
            Ok(AdminCommand::ConfigTest { target })
        }
        "apply" => {
            if args.len() != 3 {
                return Err(AdminError::InvalidUsage(
                    "Usage: /admin config apply <target_etc_path> <source_file_path>".to_string(),
                ));
            }
            let target = PathBuf::from(args[1]);
            let source = PathBuf::from(args[2]);
            validate_server_config_path(&target).map_err(AdminError::InvalidUsage)?;
            if !source.is_absolute()
                || source.to_string_lossy().contains('\0')
                || source
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(AdminError::InvalidUsage(
                    "Source file path must be an absolute path without '..'".to_string(),
                ));
            }
            if is_sensitive_credential_path(&source) {
                return Err(AdminError::InvalidUsage(
                    "Refusing to apply from a sensitive credential file".to_string(),
                ));
            }
            Ok(AdminCommand::ConfigApply { target, source })
        }
        "restore" => {
            if args.len() != 3 {
                return Err(AdminError::InvalidUsage(
                    "Usage: /admin config restore <target_etc_path> <backup_file_path>".to_string(),
                ));
            }
            let target = PathBuf::from(args[1]);
            let backup = PathBuf::from(args[2]);
            validate_server_config_path(&target).map_err(AdminError::InvalidUsage)?;
            validate_backup_file_path(&backup).map_err(AdminError::InvalidUsage)?;
            Ok(AdminCommand::ConfigRestore { target, backup })
        }
        other => Err(AdminError::InvalidUsage(format!(
            "Unsupported config action '{other}'. Allowed: read, test, apply, restore"
        ))),
    }
}

fn parse_system(args: &[&str]) -> Result<AdminCommand, AdminError> {
    match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("health") => Ok(AdminCommand::SystemHealth),
        _ => Err(AdminError::InvalidUsage(
            "Usage: /admin system health".to_string(),
        )),
    }
}

fn require_unit(raw: Option<&str>) -> Result<String, AdminError> {
    let unit =
        raw.ok_or_else(|| AdminError::InvalidUsage("Missing systemd unit name".to_string()))?;
    if !validate_systemd_unit(unit) {
        return Err(AdminError::InvalidUsage(format!(
            "Invalid systemd unit name '{unit}'"
        )));
    }
    Ok(unit.to_string())
}

fn require_container(raw: Option<&str>) -> Result<String, AdminError> {
    let name =
        raw.ok_or_else(|| AdminError::InvalidUsage("Missing Docker container name".to_string()))?;
    if !validate_docker_name(name) {
        return Err(AdminError::InvalidUsage(format!(
            "Invalid Docker container name '{name}'"
        )));
    }
    Ok(name.to_string())
}

fn parse_log_lines(raw: Option<&str>) -> Result<u16, AdminError> {
    match raw {
        None => Ok(DEFAULT_LOG_LINES),
        Some(val) => {
            let n: u16 = val.parse().map_err(|_| {
                AdminError::InvalidUsage(format!(
                    "Invalid line count '{val}' (use 1..={MAX_LOG_LINES})"
                ))
            })?;
            Ok(n.clamp(1, MAX_LOG_LINES))
        }
    }
}

pub fn admin_usage_text() -> String {
    admin_usage_text_for(ApprovalPolicyMode::Balanced)
}

pub fn admin_usage_text_for(policy: ApprovalPolicyMode) -> String {
    let header = if is_running_as_root() {
        if policy.is_yolo() {
            "VPS Admin Commands (Root VPS Admin; YOLO chat active — `/admin` mutations still require `/approve`):"
        } else {
            "VPS Admin Commands (Root VPS Admin; mutating actions require `/approve`):"
        }
    } else {
        "VPS Admin Commands (least-privilege; mutating actions require `/approve`):"
    };
    format!(
        "{header}\n\n\
         Systemd:\n\
         • /admin systemd status <unit>\n\
         • /admin systemd list [pattern]\n\
         • /admin systemd logs <unit> [lines]\n\
         • /admin systemd <start|stop|restart|reload|enable|disable> <unit> [approval]\n\n\
         Docker:\n\
         • /admin docker ps\n\
         • /admin docker logs <container> [lines]\n\
         • /admin docker inspect <container>\n\
         • /admin docker <start|stop|restart> <container> [approval]\n\
         • /admin docker compose <project_dir> <ps|logs|up|restart|down>\n\n\
         Firewall (UFW):\n\
         • /admin firewall status\n\
         • /admin firewall allow <port/proto> [approval]\n\
         • /admin firewall deny <port/proto> [approval]\n\
         • /admin firewall delete <rule_num> [approval]\n\
         • /admin firewall reload [approval]\n\n\
         Server Configs:\n\
         • /admin config read `</etc/.../file>`\n\
         • /admin config test <nginx|sshd|systemd>\n\
         • /admin config apply <target_etc_path> <source_file> [approval + auto backup]\n\
         • /admin config restore <target_etc_path> <backup_file> [approval]\n\n\
         System:\n\
         • /admin system health"
    )
}

/// Least-privilege executor that runs unprivileged read-only commands directly and delegates ONLY
/// privileged operations to `sudo -n <helper_bin> <validated-argv...>`.
#[derive(Debug, Clone)]
pub struct AdminExecutor {
    helper_bin: PathBuf,
    use_sudo: bool,
    protected_services: Vec<String>,
}

impl AdminExecutor {
    pub fn new(helper_bin: PathBuf, use_sudo: bool, protected_services: Vec<String>) -> Self {
        Self {
            helper_bin,
            use_sudo,
            protected_services,
        }
    }

    pub fn helper_bin(&self) -> &Path {
        &self.helper_bin
    }

    pub fn helper_available(&self) -> bool {
        self.helper_bin.is_file()
    }

    pub async fn execute(&self, cmd: &AdminCommand) -> Result<String, AdminError> {
        if let Some(target) = cmd.protected_target(&self.protected_services) {
            return Err(AdminError::ProtectedTarget { target });
        }

        if !cmd.requires_privilege_escalation() {
            return self.execute_unprivileged(cmd).await;
        }

        self.execute_via_helper(cmd).await
    }

    async fn execute_unprivileged(&self, cmd: &AdminCommand) -> Result<String, AdminError> {
        match cmd {
            AdminCommand::SystemdStatus { unit } => {
                let args = vec![
                    "status".to_string(),
                    "--no-pager".to_string(),
                    "--full".to_string(),
                    unit.clone(),
                ];
                let out =
                    run_exec(Path::new("/usr/bin/systemctl"), &args, ADMIN_CMD_TIMEOUT).await?;
                // `systemctl status` returns exit code 3 for inactive units — still valid status output!
                if matches!(out.exit_code, Some(0) | Some(3)) {
                    Ok(combine_clean(&out.stdout, &out.stderr))
                } else {
                    Err(AdminError::CommandFailed {
                        exit_code: out.exit_code,
                        message: combine_clean(&out.stdout, &out.stderr),
                    })
                }
            }
            AdminCommand::SystemdList { pattern } => {
                let mut args = vec![
                    "list-units".to_string(),
                    "--type=service".to_string(),
                    "--no-pager".to_string(),
                    "--no-legend".to_string(),
                ];
                if let Some(p) = pattern {
                    args.push(p.clone());
                }
                let out =
                    run_exec(Path::new("/usr/bin/systemctl"), &args, ADMIN_CMD_TIMEOUT).await?;
                if out.exit_code == Some(0) {
                    let body = out.stdout.trim();
                    Ok(if body.is_empty() {
                        "(no matching systemd services found)".to_string()
                    } else {
                        body.to_string()
                    })
                } else {
                    Err(AdminError::CommandFailed {
                        exit_code: out.exit_code,
                        message: combine_clean(&out.stdout, &out.stderr),
                    })
                }
            }
            AdminCommand::SystemHealth => {
                let uptime = run_exec(Path::new("/usr/bin/uptime"), &[], Duration::from_secs(10))
                    .await
                    .map(|o| o.stdout.trim().to_string())
                    .unwrap_or_else(|e| format!("unavailable ({e})"));
                let mem = run_exec(
                    Path::new("/usr/bin/free"),
                    &["-h".to_string()],
                    Duration::from_secs(10),
                )
                .await
                .map(|o| o.stdout.trim().to_string())
                .unwrap_or_else(|e| format!("unavailable ({e})"));
                let disk = run_exec(
                    Path::new("/usr/bin/df"),
                    &[
                        "-h".to_string(),
                        "-x".to_string(),
                        "tmpfs".to_string(),
                        "-x".to_string(),
                        "devtmpfs".to_string(),
                    ],
                    Duration::from_secs(10),
                )
                .await
                .map(|o| o.stdout.trim().to_string())
                .unwrap_or_else(|e| format!("unavailable ({e})"));
                let failed = run_exec(
                    Path::new("/usr/bin/systemctl"),
                    &[
                        "--failed".to_string(),
                        "--no-pager".to_string(),
                        "--no-legend".to_string(),
                    ],
                    Duration::from_secs(10),
                )
                .await
                .map(|o| {
                    let t = o.stdout.trim();
                    if t.is_empty() {
                        "None (all units healthy)".to_string()
                    } else {
                        t.to_string()
                    }
                })
                .unwrap_or_else(|e| format!("unavailable ({e})"));

                Ok(format!(
                    "VPS System Health (unprivileged read-only check)\n\n\
                     Uptime & Load:\n{uptime}\n\n\
                     Memory:\n{mem}\n\n\
                     Disk:\n{disk}\n\n\
                     Failed Systemd Units:\n{failed}"
                ))
            }
            _ => self.execute_via_helper(cmd).await,
        }
    }

    async fn execute_via_helper(&self, cmd: &AdminCommand) -> Result<String, AdminError> {
        let helper_args = cmd.to_helper_args();
        // When the bridge itself is explicitly running as root (ALLOW_ROOT=true), invoke the
        // validated compiled admin helper directly without an unnecessary `sudo -n` wrapper.
        let effective_sudo = self.use_sudo && !is_running_as_root();
        let (program, args): (PathBuf, Vec<String>) = if effective_sudo {
            let mut full = vec![
                "-n".to_string(),
                self.helper_bin.to_string_lossy().into_owned(),
            ];
            full.extend(helper_args);
            (PathBuf::from("/usr/bin/sudo"), full)
        } else {
            (self.helper_bin.clone(), helper_args)
        };

        debug!(
            program = %program.display(),
            use_sudo = effective_sudo,
            action = %cmd.display_command(),
            "Executing scoped privileged admin helper"
        );

        let out = match run_exec(&program, &args, ADMIN_CMD_TIMEOUT).await {
            Ok(out) => out,
            Err(AdminError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(AdminError::HelperNotFound(self.helper_bin.clone()));
            }
            Err(err) => return Err(err),
        };

        if out.exit_code == Some(0) {
            let text = combine_clean(&out.stdout, &out.stderr);
            return Ok(if text.is_empty() {
                "Command completed successfully.".to_string()
            } else {
                text
            });
        }

        let combined = combine_clean(&out.stdout, &out.stderr);
        let lower = combined.to_ascii_lowercase();
        if self.use_sudo
            && (lower.contains("a password is required")
                || lower.contains("not allowed to execute")
                || lower.contains("is not in the sudoers"))
        {
            return Err(AdminError::SudoDenied(combined));
        }

        Err(AdminError::CommandFailed {
            exit_code: out.exit_code,
            message: combined,
        })
    }
}

struct ExecOutput {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

async fn run_exec(
    program: &Path,
    args: &[String],
    timeout_limit: Duration,
) -> Result<ExecOutput, AdminError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        // Strip bridge and common secrets from subprocess environment.
        .env_remove("TELEGRAM_BOT_TOKEN")
        .env_remove("ALLOWED_TELEGRAM_USER_IDS")
        .env_remove("OPENAI_API_KEY")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("GEMINI_API_KEY");

    let mut child = cmd.spawn().map_err(AdminError::Io)?;
    let stdout_handle = child
        .stdout
        .take()
        .map(|p| tokio::spawn(async move { read_bounded(p, MAX_ADMIN_OUTPUT_BYTES).await }));
    let stderr_handle = child
        .stderr
        .take()
        .map(|p| tokio::spawn(async move { read_bounded(p, MAX_ADMIN_OUTPUT_BYTES).await }));

    let status = match time::timeout(timeout_limit, child.wait()).await {
        Ok(res) => res.map_err(AdminError::Io)?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(h) = stdout_handle {
                h.abort();
            }
            if let Some(h) = stderr_handle {
                h.abort();
            }
            return Err(AdminError::Timeout(timeout_limit));
        }
    };

    let stdout_bytes = match stdout_handle {
        Some(h) => h.await.unwrap_or_default(),
        None => Vec::new(),
    };
    let stderr_bytes = match stderr_handle {
        Some(h) => h.await.unwrap_or_default(),
        None => Vec::new(),
    };

    Ok(ExecOutput {
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

async fn read_bounded<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
            Err(_) => break,
        }
    }
    buf
}

fn combine_clean(stdout: &str, stderr: &str) -> String {
    let out = stdout.trim();
    let err = stderr.trim();
    match (out.is_empty(), err.is_empty()) {
        (true, true) => String::new(),
        (false, true) => out.to_string(),
        (true, false) => err.to_string(),
        (false, false) => format!("{out}\n{err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_read_only_and_mutating_admin_commands_with_approval_rules() {
        let roots = vec![PathBuf::from("/")];

        let status = AdminCommand::parse("systemd status nginx", &roots).unwrap();
        assert!(!status.requires_privilege_escalation());
        assert!(status.requires_approval().is_none());

        let restart = AdminCommand::parse("systemd restart nginx", &roots).unwrap();
        assert!(restart.requires_privilege_escalation());
        assert!(restart.requires_approval().is_some());

        let fw_status = AdminCommand::parse("firewall status", &roots).unwrap();
        assert!(fw_status.requires_privilege_escalation());
        assert!(fw_status.requires_approval().is_none());

        let fw_allow = AdminCommand::parse("firewall allow 443/tcp", &roots).unwrap();
        let risk = fw_allow.requires_approval().unwrap();
        assert!(risk.categories.contains(&RiskCategory::FirewallChange));

        let cfg_read = AdminCommand::parse("config read /etc/nginx/nginx.conf", &roots).unwrap();
        assert!(cfg_read.requires_approval().is_none());

        let cfg_apply =
            AdminCommand::parse("config apply /etc/nginx/nginx.conf /tmp/nginx.conf", &roots)
                .unwrap();
        assert!(cfg_apply.requires_approval().is_some());
    }

    #[test]
    fn blocks_shell_injection_secret_configs_and_protected_service_mutations() {
        let roots = vec![PathBuf::from("/")];
        let protected = vec!["custom-svc".to_string()];

        assert!(AdminCommand::parse("systemd restart nginx;rm -rf /", &roots).is_err());
        assert!(AdminCommand::parse("firewall allow 80;iptables -F", &roots).is_err());
        assert!(AdminCommand::parse("config read /etc/shadow", &roots).is_err());
        assert!(AdminCommand::parse("config read /etc/televity/env", &roots).is_err());
        assert!(AdminCommand::parse("config read /etc/nginx/../../etc/shadow", &roots).is_err());

        // Read-only protected-service inspection is allowed; mutation is blocked!
        let svc_status = AdminCommand::parse("systemd status custom-svc.service", &roots).unwrap();
        assert!(svc_status.protected_target(&protected).is_none());

        let svc_stop = AdminCommand::parse("systemd stop custom-svc.service", &roots).unwrap();
        assert_eq!(
            svc_stop.protected_target(&protected).as_deref(),
            Some("custom-svc.service")
        );

        let svc_cfg = AdminCommand::parse(
            "config apply /etc/systemd/system/custom-svc.service /tmp/new.service",
            &roots,
        )
        .unwrap();
        assert!(svc_cfg.protected_target(&protected).is_some());
    }
}
