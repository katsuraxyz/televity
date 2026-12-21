use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::approval::{
    mandatory_deny_conflict_reason, normalize_and_validate_rule, ApprovalPolicyMode,
    CustomApprovalRules,
};
use crate::security::{is_sensitive_credential_path, validate_conversation_id, validate_model_id};
use crate::storage::TokenUsageRecord;

const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB cap per stream
const MAX_FALLBACK_CAPTURE_BYTES: usize = 256 * 1024; // 256 KiB cap for non-NDJSON fallback text
const MAX_NDJSON_LINE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB max single NDJSON line
const GRACEFUL_KILL_WAIT: Duration = Duration::from_secs(5);
const METADATA_CMD_TIMEOUT: Duration = Duration::from_secs(20);

/// Pure read-only rules permitted without approval when `ApprovalPolicyMode::Strict` is active.
const STRICT_READONLY_ALLOW_RULES: &[&str] = &[
    "command(git status)",
    "command(git diff)",
    "command(git log)",
    "command(git branch)",
    "command(git show)",
    "command(git rev-parse)",
    "command(ls)",
    "command(pwd)",
    "command(cat)",
    "command(head)",
    "command(tail)",
    "command(wc)",
    "command(find)",
    "command(rg)",
    "command(grep)",
    "command(echo)",
    "command(printf)",
    "command(sort)",
    "command(uniq)",
    "command(cut)",
    "command(tr)",
    "command(diff)",
    "command(comm)",
    "command(column)",
    "command(seq)",
    "command(jq)",
    "command(tree)",
    "command(realpath)",
    "command(readlink)",
    "command(dirname)",
    "command(basename)",
    "command(sha256sum)",
    "command(md5sum)",
    "command(stat)",
    "command(file)",
    "command(du)",
    "command(df)",
    "command(free)",
    "command(uptime)",
    "command(ps)",
    "command(ss)",
    "command(lsblk)",
    "command(lsof)",
    "command(nproc)",
    "command(lsb_release)",
    "command(getent)",
    "command(groups)",
    "command(true)",
    "command(false)",
    "command(test)",
    "command(uname)",
    "command(which)",
    "command(id)",
    "command(whoami)",
    "command(hostname)",
    "command(date)",
    "command(journalctl)",
    "command(systemctl status)",
    "command(systemctl is-active)",
    "command(systemctl is-enabled)",
    "command(systemctl list-units)",
    "command(docker ps)",
    "command(docker logs)",
    "command(docker images)",
    "command(docker compose ps)",
    "command(docker compose logs)",
    "read_file(/var/log)",
    "read_file(/etc/nginx)",
    "read_file(/etc/systemd/system)",
    "read_file(/srv)",
    "read_file(/opt)",
    "read_file(/var/www)",
];

/// Routine non-destructive commands pre-allowed via official `agy --settings` `permissions.allow`
/// so headless non-TTY runs execute builds, tests, workspace edits, and log reads smoothly
/// without requiring interactive terminal approval.
const ROUTINE_ALLOW_RULES: &[&str] = &[
    // Build, test, lint, and runtime dev tooling
    "command(cargo)",
    "command(rustc)",
    "command(rustfmt)",
    "command(npm)",
    "command(npx)",
    "command(pnpm)",
    "command(yarn)",
    "command(bun)",
    "command(node)",
    "command(python3)",
    "command(python)",
    "command(pytest)",
    "command(go)",
    "command(make)",
    "command(cmake)",
    "command(bash -n)",
    "command(sh -n)",
    // Routine local Git operations (push/reset/clean remain gated by `ask`)
    "command(git status)",
    "command(git diff)",
    "command(git log)",
    "command(git branch)",
    "command(git show)",
    "command(git rev-parse)",
    "command(git add)",
    "command(git commit)",
    // Routine filesystem, system health, and log inspection
    "command(ls)",
    "command(pwd)",
    "command(cat)",
    "command(head)",
    "command(tail)",
    "command(wc)",
    "command(find)",
    "command(rg)",
    "command(grep)",
    "command(echo)",
    "command(printf)",
    "command(sort)",
    "command(uniq)",
    "command(cut)",
    "command(tr)",
    "command(diff)",
    "command(comm)",
    "command(column)",
    "command(seq)",
    "command(jq)",
    "command(tree)",
    "command(realpath)",
    "command(readlink)",
    "command(dirname)",
    "command(basename)",
    "command(sha256sum)",
    "command(md5sum)",
    "command(stat)",
    "command(file)",
    "command(du)",
    "command(df)",
    "command(free)",
    "command(uptime)",
    "command(ps)",
    "command(ss)",
    "command(lsblk)",
    "command(lsof)",
    "command(nproc)",
    "command(lsb_release)",
    "command(getent)",
    "command(groups)",
    "command(true)",
    "command(false)",
    "command(test)",
    "command(uname)",
    "command(which)",
    "command(id)",
    "command(whoami)",
    "command(hostname)",
    "command(date)",
    "command(mkdir)",
    "command(touch)",
    "command(cp)",
    "command(mv)",
    "command(journalctl)",
    "command(systemctl status)",
    "command(systemctl is-active)",
    "command(systemctl is-enabled)",
    "command(systemctl list-units)",
    "command(docker ps)",
    "command(docker logs)",
    "command(docker images)",
    "command(docker compose ps)",
    "command(docker compose logs)",
    // External read-only logs & common VPS project directories
    "read_file(/var/log)",
    "read_file(/etc/nginx)",
    "read_file(/etc/systemd/system)",
    "read_file(/srv)",
    "read_file(/opt)",
    "read_file(/var/www)",
];

/// Additional routine VPS administration rules enabled ONLY when the bridge runs in explicit
/// Root VPS Administrator mode (`ALLOW_ROOT=true`). Destructive ops, firewall changes, credential
/// mutations, and protected-service mutations remain gated by `ask`/`deny` and Telegram `/approve`.
const ROOT_VPS_ALLOW_RULES: &[&str] = &[
    "command(pm2 list)",
    "command(pm2 status)",
    "command(pm2 logs)",
    "command(pm2 show)",
    "command(pip)",
    "command(sed)",
    "command(awk)",
    "command(tar)",
    "command(gzip)",
    "command(unzip)",
    "command(ip)",
    "command(nginx -t)",
    "command(systemctl daemon-reload)",
    "command(systemctl start)",
    "command(docker inspect)",
    "command(docker compose)",
    "command(docker start)",
    "command(docker build)",
    "command(docker pull)",
    "command(ufw status)",
    "read_file(/)",
    "write_file(/root/src)",
    "write_file(/root)",
    "write_file(/srv)",
    "write_file(/opt)",
    "write_file(/var/www)",
    "write_file(/home)",
    "write_file(/tmp)",
];

/// Sensitive / potentially destructive commands kept under `ask` (soft-denied in headless mode
/// so they are never executed silently without explicit approval, regardless of prompt language).
const SENSITIVE_ASK_RULES: &[&str] = &[
    "command(rm)",
    "command(rmdir)",
    "command(shred)",
    "command(truncate)",
    "command(chmod)",
    "command(chown)",
    "command(git push)",
    "command(git reset)",
    "command(git clean)",
    "command(curl)",
    "command(wget)",
    "command(apt)",
    "command(apt-get)",
    "command(systemctl stop)",
    "command(systemctl restart)",
    "command(systemctl reload)",
    "command(systemctl disable)",
    "command(systemctl mask)",
    "command(nginx -s reload)",
    "command(pm2 stop)",
    "command(pm2 restart)",
    "command(pm2 delete)",
    "command(docker stop)",
    "command(docker restart)",
    "command(docker compose down)",
    "command(docker rm)",
    "command(docker rmi)",
    "command(docker system prune)",
    "command(docker volume rm)",
    "command(ufw allow)",
    "command(ufw deny)",
    "command(ufw delete)",
    "command(ufw disable)",
    "command(ufw reset)",
    "command(iptables)",
    "command(ip6tables)",
    "command(nft)",
    "command(passwd)",
    "command(chpasswd)",
    "command(userdel)",
    "command(usermod)",
    "write_file(/etc/nginx)",
    "write_file(/etc/caddy)",
    "write_file(/etc/systemd/system)",
    "write_file(/etc/supervisor)",
    "write_file(/etc/docker)",
    "write_file(/etc/logrotate.d)",
    "write_file(/etc/cron.d)",
];

/// High-risk destructive and credential rules permanently denied inside `agy`
/// (`Deny > Ask > Allow`). Protected services are added dynamically from `PROTECTED_SERVICES`.
const DESTRUCTIVE_DENY_RULES: &[&str] = &[
    "command(rm -rf /)",
    "command(rm -rf /*)",
    "command(sudo)",
    "command(su)",
    "command(mkfs)",
    "command(wipefs)",
    "command(dd)",
    "command(shutdown)",
    "command(reboot)",
    "command(poweroff)",
    // Protect OS, root, & bridge secrets (`Deny > Ask > Allow`)
    "command(cat /etc/shadow)",
    "command(cat /etc/gshadow)",
    "command(cat /etc/sudoers)",
    "command(cat /etc/televity/env)",
    "command(head /etc/shadow)",
    "command(tail /etc/shadow)",
    "read_file(/etc/shadow)",
    "read_file(/etc/gshadow)",
    "read_file(/etc/sudoers)",
    "read_file(/etc/sudoers.d)",
    "read_file(/etc/televity)",
    "read_file(/root/.ssh)",
    "read_file(/root/.gemini)",
    "read_file(/root/.env)",
    "read_file(/root/.gnupg)",
    "read_file(/root/.aws)",
    "read_file(/root/src/.env)",
    "write_file(/etc/televity)",
    "write_file(/etc/sudoers)",
    "write_file(/etc/sudoers.d)",
    "write_file(/root/.ssh)",
    "write_file(/root/.gemini)",
    "write_file(/root/.env)",
    "write_file(/root/.gnupg)",
    "write_file(/root/.aws)",
    "write_file(/root/.bashrc)",
    "write_file(/root/.profile)",
    "write_file(/root/src/.env)",
];

#[derive(Debug, Clone, Deserialize)]
pub struct AgyUsage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub thinking_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
}

impl From<AgyUsage> for TokenUsageRecord {
    fn from(value: AgyUsage) -> Self {
        Self {
            input_tokens: value.input_tokens,
            output_tokens: value.output_tokens,
            thinking_tokens: value.thinking_tokens,
            cache_read_tokens: value.cache_read_tokens,
            total_tokens: value.total_tokens,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgyDeniedAction {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgyJsonOutput {
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub response: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub duration_seconds: Option<f64>,
    #[serde(default)]
    pub num_turns: Option<u64>,
    #[serde(default)]
    pub usage: Option<AgyUsage>,
    #[serde(default)]
    pub finished_reason: Option<String>,
    #[serde(default)]
    pub denied_actions: Vec<AgyDeniedAction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyModelInfo {
    pub id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyUsageLine {
    pub category: String,
    pub metric: String,
    pub remaining: String,
    pub resets_at: Option<String>,
}

/// Source of an internal Antigravity CLI tool auto-denial in headless/print mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliDenialSource {
    /// Denied explicitly by a `permissions.deny` rule (e.g. protected-service or `/etc/shadow` guard).
    PermissionsDeny,
    /// Soft-denied in headless mode because the command matches `permissions.ask`.
    PermissionsAsk,
    /// Soft-denied by Antigravity CLI's default policy (`toolPermission=request-review` in
    /// standard/unsandboxed print mode when a command is not listed in `permissions.allow`).
    CliDefaultPolicy,
}

impl CliDenialSource {
    pub fn as_log_tag(self) -> &'static str {
        match self {
            Self::PermissionsDeny => "permissions_deny",
            Self::PermissionsAsk => "permissions_ask",
            Self::CliDefaultPolicy => "cli_default_policy",
        }
    }

    pub fn human_label(self) -> &'static str {
        match self {
            Self::PermissionsDeny => "permissions.deny (permanently blocked)",
            Self::PermissionsAsk => "permissions.ask (requires explicit approval)",
            Self::CliDefaultPolicy => {
                "default Antigravity CLI policy (toolPermission=request-review in headless/unsandboxed mode)"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliAutoDenial {
    pub source: CliDenialSource,
    pub detail: String,
}

/// Real-time structured event parsed incrementally from `agy --output-format stream-json`.
#[derive(Debug, Clone, PartialEq)]
pub enum AgyStreamEvent {
    Init {
        conversation_id: Option<String>,
        model: Option<String>,
    },
    ToolStarted {
        step_index: u64,
        tool_name: String,
        target: Option<String>,
    },
    ToolCompleted {
        step_index: u64,
        tool_name: String,
        target: Option<String>,
        exit_code: Option<i32>,
        error: Option<String>,
        duration_secs: Option<f64>,
    },
}

/// Exact `run_command` tool call intercepted from `agy --output-format stream-json`
/// that was auto-denied in headless mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeniedCommandEvent {
    pub command_line: String,
    pub source: CliDenialSource,
    pub error_message: String,
}

#[derive(Debug, Clone)]
pub struct AgyTurnResult {
    pub conversation_id: String,
    pub response: String,
    pub duration_seconds: f64,
    pub num_turns: u64,
    pub usage: Option<AgyUsage>,
    /// Non-fatal tool approval/policy notices reported on `stderr` or relayed in response during headless execution.
    pub approval_notices: Vec<String>,
    /// Classified CLI auto-denials distinguishing `permissions.deny`, `permissions.ask`,
    /// and CLI default `request-review` policy.
    pub cli_auto_denials: Vec<CliAutoDenial>,
    /// Exact `run_command` tool invocations auto-denied by headless CLI (extracted from `stream-json`).
    pub denied_commands: Vec<DeniedCommandEvent>,
    /// Optional terminal sandbox fallback warning (logged to journald).
    pub sandbox_warning: Option<String>,
}

#[derive(Debug, Error)]
pub enum AgyError {
    #[error("Antigravity CLI binary not found at '{0}'")]
    NotFound(PathBuf),

    #[error("permission denied executing Antigravity CLI at '{0}'")]
    BinaryPermissionDenied(PathBuf),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("Antigravity authentication required or expired: {0}")]
    AuthenticationRequired(String),

    #[error("Antigravity quota or rate limit exceeded: {0}")]
    QuotaExhausted(String),

    #[error("network error communicating with Antigravity service: {0}")]
    Network(String),

    #[error("Antigravity interactive approval required: {0}")]
    ApprovalRequired(String),

    #[error("Antigravity permission or sandbox restriction: {0}")]
    PermissionRestricted(String),

    #[error("invalid or unavailable Antigravity model: {0}")]
    InvalidModel(String),

    #[error("saved conversation could not be resumed: {0}")]
    InvalidConversation(String),

    #[error("task timed out after {} seconds (terminated={terminated})", duration.as_secs())]
    Timeout {
        duration: Duration,
        terminated: bool,
    },

    #[error("task cancelled by user")]
    Cancelled,

    #[error("unexpected output from Antigravity CLI: {0}")]
    InvalidOutput(String),

    #[error("Antigravity CLI process crashed (signal={signal:?}, exit={exit_code:?}): {message}")]
    ProcessCrashed {
        signal: Option<i32>,
        exit_code: Option<i32>,
        message: String,
    },

    #[error("Antigravity CLI failed (exit={exit_code:?}): {message}")]
    CliError {
        exit_code: Option<i32>,
        message: String,
    },

    #[error("I/O error communicating with Antigravity CLI: {0}")]
    Io(#[from] std::io::Error),
}

impl AgyError {
    /// Short, single-line failure label suitable for the compact live activity feed header.
    pub fn short_status_label(&self) -> String {
        match self {
            AgyError::NotFound(_) => "CLI not found".to_string(),
            AgyError::BinaryPermissionDenied(_) => "CLI permission denied".to_string(),
            AgyError::InvalidArgument(_) => "Invalid argument".to_string(),
            AgyError::AuthenticationRequired(_) => "Authentication required".to_string(),
            AgyError::QuotaExhausted(_) => "Quota or rate limit reached".to_string(),
            AgyError::Network(_) => "Connection failed".to_string(),
            AgyError::ApprovalRequired(_) => "Denied by CLI policy".to_string(),
            AgyError::PermissionRestricted(_) => "Blocked by permission/sandbox policy".to_string(),
            AgyError::InvalidModel(_) => "Model unavailable".to_string(),
            AgyError::InvalidConversation(_) => "Session could not be resumed".to_string(),
            AgyError::Timeout { duration, .. } => {
                format!("Timed out ({}s)", duration.as_secs())
            }
            AgyError::Cancelled => "Cancelled".to_string(),
            AgyError::InvalidOutput(_) => "Unexpected CLI output".to_string(),
            AgyError::ProcessCrashed { signal, .. } => match signal {
                Some(sig) => format!("Process crashed (signal {sig})"),
                None => "Process crashed".to_string(),
            },
            AgyError::CliError { exit_code, .. } => match exit_code {
                Some(code) => format!("CLI exited with code {code}"),
                None => "CLI execution error".to_string(),
            },
            AgyError::Io(_) => "System I/O error".to_string(),
        }
    }

    /// Convert an internal CLI error into a concise, actionable English message:
    /// 1) What happened, 2) Why it happened (when known), 3) What to do next.
    pub fn user_friendly_message(&self) -> String {
        match self {
            AgyError::NotFound(bin) => format!(
                "❌ **Antigravity CLI not found**\n\n\
                 The CLI binary does not exist at `{}`.\n\n\
                 **Next step:** Install Antigravity CLI on the server and verify `AGY_BIN` with `televity doctor` or `televity settings`.",
                bin.display()
            ),
            AgyError::BinaryPermissionDenied(bin) => format!(
                "❌ **Permission denied executing Antigravity CLI**\n\n\
                 The service account does not have permission to execute `{}`.\n\n\
                 **Next step:** Check ownership and execute permissions on the binary, or run `televity doctor` on the server.",
                bin.display()
            ),
            AgyError::InvalidArgument(msg) => format!(
                "⚠️ **Invalid request**\n\n\
                 {msg}\n\n\
                 **Next step:** Check the arguments or path and try again."
            ),
            AgyError::AuthenticationRequired(detail) => format!(
                "❌ **Authentication required**\n\n\
                 Antigravity CLI is not signed in or its session has expired.\n\n\
                 **Next step:** Run `agy login` as the service's Linux user, then try again.\n\n\
                 Details: {}",
                truncate_detail(detail, 240)
            ),
            AgyError::QuotaExhausted(detail) => format!(
                "⚠️ **Antigravity quota or rate limit reached**\n\n\
                 The request could not continue because your account quota or rate limit is exhausted.\n\n\
                 **Next step:** Check remaining quota with `/usage`, wait a moment, or switch models with `/model`.\n\n\
                 Details: {}",
                truncate_detail(detail, 240)
            ),
            AgyError::Network(detail) => format!(
                "⚠️ **Connection to Antigravity failed**\n\n\
                 Could not reach the Antigravity service due to a temporary network issue (not a sign-in problem).\n\n\
                 **Next step:** Check the server's internet connection and try again shortly.\n\n\
                 Details: {}",
                truncate_detail(detail, 240)
            ),
            AgyError::ApprovalRequired(detail) => format!(
                "⚠️ **Action denied automatically by Antigravity CLI**\n\n\
                 Antigravity CLI runs in headless mode without an interactive terminal, so actions not allowed by CLI policy are denied automatically.\n\n\
                 **Next step:** If no **Approve/Deny** button appeared, the command details could not be intercepted from the CLI. Use `/admin` for structured server operations (systemd, Docker, UFW, config), or adjust the permission mode in `televity settings`.\n\n\
                 Details: {}",
                truncate_detail(detail, 280)
            ),
            AgyError::PermissionRestricted(detail) => format!(
                "⛔ **Action blocked by permission or sandbox policy**\n\n\
                 Antigravity denied access to the requested path or action due to active permission or sandbox restrictions.\n\n\
                 **Next step:** Ensure the target is inside an allowed directory (check `/workspace`) and is not a protected or credential file, or review the execution mode in `televity settings`.\n\n\
                 Details: {}",
                truncate_detail(detail, 280)
            ),
            AgyError::InvalidModel(detail) => format!(
                "⚠️ **Model unavailable**\n\n\
                 The selected model is not recognized or is unavailable for your Antigravity account.\n\n\
                 **Next step:** Run `/model` to view available models and select another one.\n\n\
                 Details: {}",
                truncate_detail(detail, 240)
            ),
            AgyError::InvalidConversation(detail) => format!(
                "⚠️ **Previous session could not be resumed**\n\n\
                 The saved conversation ID was not found in Antigravity CLI.\n\n\
                 **Next step:** Run `/new` (keeps model and workspace) or `/reset` to start a new session.\n\n\
                 Details: {}",
                truncate_detail(detail, 240)
            ),
            AgyError::Timeout {
                duration,
                terminated,
            } => {
                let dur_str = if duration.as_secs() >= 60 {
                    format!("{}m {}s", duration.as_secs() / 60, duration.as_secs() % 60)
                } else {
                    format!("{}s", duration.as_secs())
                };
                let stop_note = if *terminated {
                    "The process was stopped, so the task may be incomplete."
                } else {
                    "A stop signal was sent, but the process has not yet confirmed exit. Check its status on the server."
                };
                format!(
                    "⏱ **Task timed out ({dur_str})**\n\n\
                     The configured execution time limit (`TASK_TIMEOUT_SECS`) was reached. {stop_note}\n\n\
                     **Next step:** For long-running tasks, set `TASK_TIMEOUT_SECS=0` (unlimited) in `televity settings`, or split the work into smaller steps."
                )
            }
            AgyError::Cancelled => {
                "⏹ **Task cancelled**\n\nAntigravity execution in this topic has been stopped."
                    .to_string()
            }
            AgyError::InvalidOutput(detail) => format!(
                "❌ **Unexpected response from Antigravity CLI**\n\n\
                 The CLI output did not match the expected format, so no final answer is available.\n\n\
                 **Next step:** Try again. If this repeats, run `televity doctor` on the server.\n\n\
                 Details: {}",
                truncate_detail(detail, 240)
            ),
            AgyError::ProcessCrashed {
                signal,
                exit_code,
                message,
            } => {
                let code_desc = match (signal, exit_code) {
                    (Some(sig), _) => format!("signal {sig}"),
                    (None, Some(code)) => format!("exit code {code}"),
                    (None, None) => "no exit code".to_string(),
                };
                let extra = if message.trim().is_empty() {
                    String::new()
                } else {
                    format!("\n\nDetails: {}", truncate_detail(message, 260))
                };
                format!(
                    "❌ **Antigravity process crashed ({code_desc})**\n\n\
                     The CLI subprocess exited before finishing the task (possibly out of memory or an internal crash).\n\n\
                     **Next step:** Retry the task, or check server resources and service logs if this keeps happening.{extra}"
                )
            }
            AgyError::CliError { exit_code, message } => format!(
                "❌ **Task failed**\n\n\
                 Antigravity exited with an error (exit code: {}).\n\n\
                 **Next step:** Review the details below and retry after resolving the issue.\n\n\
                 Details: {}",
                exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                truncate_detail(message, 280)
            ),
            AgyError::Io(err) => format!(
                "❌ **System I/O error running Antigravity CLI**\n\n\
                 An I/O error occurred while communicating with the CLI subprocess: {err}\n\n\
                 **Next step:** Try again shortly, or check server disk and system health."
            ),
        }
    }
}

/// Explicit runtime terminal-sandbox configuration passed to Antigravity CLI (`agy`).
///
/// Decoupled from permission/approval rules (`permissions.allow`/`ask`/`deny` and Telegram
/// `/approve` remain active regardless of sandbox mode):
/// - When `terminal_sandbox_enabled == true`: passes `--mode auto` and sets
///   `agentMode: "auto"` + `enableTerminalSandbox: true` (and optional `--sandbox` if requested).
/// - When `terminal_sandbox_enabled == false`: omits `--mode auto` and `--sandbox`, and sets
///   `agentMode: ""` (standard mode) + `enableTerminalSandbox: false` so `agy` does NOT
///   implicitly re-enable the terminal sandbox via auto mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgySandboxConfig {
    /// Whether the `--sandbox` CLI flag is passed in `argv` (only effective when enabled).
    pub cli_sandbox_flag: bool,
    /// Value of `enableTerminalSandbox` inside the session `--settings` JSON.
    pub settings_terminal_sandbox: bool,
}

impl AgySandboxConfig {
    /// Standard sandbox-enabled configuration (`--mode auto`, `agentMode: "auto"`,
    /// `enableTerminalSandbox: true`, no redundant `--sandbox` CLI flag).
    pub const fn enabled() -> Self {
        Self {
            cli_sandbox_flag: false,
            settings_terminal_sandbox: true,
        }
    }

    /// Explicitly disabled terminal sandbox configuration (no `--sandbox`, no `--mode auto`,
    /// `agentMode: ""`, `enableTerminalSandbox: false`; permissions & approvals stay active).
    pub const fn disabled() -> Self {
        Self {
            cli_sandbox_flag: false,
            settings_terminal_sandbox: false,
        }
    }

    pub const fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::enabled()
        } else {
            Self::disabled()
        }
    }

    /// Whether terminal sandbox is active via either CLI flag or `--settings`.
    pub const fn is_enabled(&self) -> bool {
        self.cli_sandbox_flag || self.settings_terminal_sandbox
    }

    /// Value for `--settings` `agentMode` key (`"auto"` when sandbox enabled, `""` standard mode when disabled).
    pub const fn agent_mode(&self) -> &'static str {
        if self.is_enabled() {
            "auto"
        } else {
            ""
        }
    }

    /// Value for CLI `--mode <value>` flag (`Some("auto")` when sandbox enabled, `None` when disabled
    /// so `--mode auto` never silently re-enables sandbox).
    pub const fn cli_mode_flag(&self) -> Option<&'static str> {
        if self.is_enabled() {
            Some("auto")
        } else {
            None
        }
    }

    /// Detailed runtime description for `/status` and `/workspace` reflecting exact CLI argv & JSON.
    pub fn status_summary(&self) -> String {
        let cli_sandbox = if self.cli_sandbox_flag {
            "--sandbox"
        } else {
            "no --sandbox"
        };
        let cli_mode = match self.cli_mode_flag() {
            Some(mode) => format!("--mode {mode}"),
            None => "no --mode auto".to_string(),
        };
        let agent_mode = self.agent_mode();
        let state = if self.is_enabled() {
            "Enabled"
        } else {
            "Disabled"
        };
        format!(
            "{state} ({cli_mode}, {cli_sandbox}; --settings agentMode=\"{agent_mode}\", enableTerminalSandbox={}; permissions/approval active)",
            self.settings_terminal_sandbox
        )
    }

    /// Compact runtime label for `/start` and approval execution notices.
    pub fn short_label(&self) -> &'static str {
        match (self.cli_sandbox_flag, self.settings_terminal_sandbox) {
            (true, true) => "terminal sandbox enabled (--mode auto + --sandbox)",
            (false, true) => "terminal sandbox enabled (--mode auto + enableTerminalSandbox=true)",
            (true, false) => "CLI --sandbox enabled (enableTerminalSandbox=false)",
            (false, false) => "terminal sandbox disabled (standard mode + permissions/approval)",
        }
    }
}

/// Single-turn, narrowly scoped permission grant issued ONLY after an authorized Telegram user
/// explicitly approves a `PendingAction::Prompt` via `✅ Approve` / `/approve <id>`.
///
/// Guarantees:
/// - Never grants global permissions or `--dangerously-skip-permissions`.
/// - Never overrides or weakens `DESTRUCTIVE_DENY_RULES` (protected services, `/etc/shadow`, `/root/.ssh`, etc.).
/// - Applies strictly to ONE `agy` invocation and is never persisted to `settings.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedTurnGrant {
    pub approval_id: String,
    pub allow_rules: Vec<String>,
    /// When true, pins this single approved turn to standard `request-review` mode (no `--mode auto`)
    /// so removing an overlapping prefix from `permissions.ask` can NEVER permit a different command.
    pub force_request_review: bool,
}

impl ApprovedTurnGrant {
    pub fn new(approval_id: String, allow_rules: Vec<String>) -> Self {
        Self {
            approval_id,
            allow_rules,
            force_request_review: false,
        }
    }

    pub fn new_exact_command(approval_id: String, allow_rules: Vec<String>) -> Self {
        Self {
            approval_id,
            allow_rules,
            force_request_review: true,
        }
    }
}

/// Extract `<target>` from a `command(<target>)` permission rule.
pub fn extract_command_rule_target(rule: &str) -> Option<&str> {
    let trimmed = rule.trim();
    trimmed
        .strip_prefix("command(")
        .and_then(|s| s.strip_suffix(')'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Return true if `target` equals `prefix` or starts with `prefix` followed by ASCII whitespace
/// (case-insensitive on the prefix), matching Antigravity CLI's word-boundary prefix rules.
pub fn command_target_matches_prefix(target: &str, prefix: &str) -> bool {
    let t = target.trim();
    let p = prefix.trim();
    if p.is_empty() || t.len() < p.len() {
        return false;
    }
    if !t.is_char_boundary(p.len()) || !t[..p.len()].eq_ignore_ascii_case(p) {
        return false;
    }
    t.len() == p.len() || t[p.len()..].starts_with(char::is_whitespace)
}

/// Split a POSIX shell command line into top-level subcommand segments separated by `|`, `&&`,
/// `||`, or `;` while respecting single quotes, double quotes, and backslash escapes.
pub fn split_posix_command_segments(command_line: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut chars = command_line.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if !in_single && ch == '\\' {
            current.push(ch);
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            current.push(ch);
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            current.push(ch);
            continue;
        }

        if !in_single && !in_double {
            match ch {
                ';' => {
                    let seg = current.trim();
                    if !seg.is_empty() {
                        segments.push(seg.to_string());
                    }
                    current.clear();
                    continue;
                }
                '|' => {
                    if chars.peek() == Some(&'|') {
                        chars.next();
                    }
                    let seg = current.trim();
                    if !seg.is_empty() {
                        segments.push(seg.to_string());
                    }
                    current.clear();
                    continue;
                }
                '&' if chars.peek() == Some(&'&') => {
                    chars.next();
                    let seg = current.trim();
                    if !seg.is_empty() {
                        segments.push(seg.to_string());
                    }
                    current.clear();
                    continue;
                }
                _ => {}
            }
        }
        current.push(ch);
    }

    let tail = current.trim();
    if !tail.is_empty() {
        segments.push(tail.to_string());
    }
    segments
}

/// Return true if a shell command uses constructs that cause Antigravity CLI to disable prefix
/// matching and require an exact full-line `command(...)` match.
pub fn requires_exact_full_line_match(command_line: &str) -> bool {
    if command_line.contains("$(")
        || command_line.contains('`')
        || command_line.contains("<(")
        || command_line.contains(">(")
        || command_line.contains("$((")
    {
        return true;
    }
    if let Some(open) = command_line.find('{') {
        if let Some(close_rel) = command_line[open + 1..].find('}') {
            let inner = &command_line[open + 1..open + 1 + close_rel];
            if inner.contains(',') || inner.contains("..") {
                return true;
            }
        }
    }
    const HIJACK_ENVS: &[&str] = &[
        "PATH=",
        "HOME=",
        "LD_",
        "DYLD_",
        "BASH_ENV=",
        "GIT_CONFIG",
        "GIT_SSH_COMMAND=",
        "GIT_EXTERNAL_DIFF=",
        "NODE_OPTIONS=",
        "PYTHONPATH=",
        "LESSOPEN=",
    ];
    HIJACK_ENVS
        .iter()
        .any(|marker| command_line.contains(marker))
}

fn extract_segment_command_head(segment: &str) -> Option<String> {
    let mut tokens = segment.split_whitespace().peekable();
    while let Some(tok) = tokens.peek().copied() {
        let stripped = tok.trim_matches(['"', '\'']);
        if stripped.contains('=')
            && !stripped.starts_with('=')
            && stripped.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            tokens.next();
            continue;
        }
        if matches!(stripped, "env" | "nohup" | "nice" | "command" | "exec") {
            tokens.next();
            continue;
        }
        if stripped == "timeout" {
            tokens.next();
            while let Some(next_tok) = tokens.peek().copied() {
                if next_tok.starts_with('-') {
                    tokens.next();
                } else {
                    tokens.next();
                    break;
                }
            }
            continue;
        }
        let base = stripped.rsplit('/').next().unwrap_or(stripped);
        return Some(base.to_ascii_lowercase());
    }
    None
}

/// Check if a raw command string violates any mandatory permanently-denied rule or credential guard.
pub fn command_matches_mandatory_deny(command_line: &str) -> Option<&'static str> {
    let trimmed = command_line.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return Some("command is empty or contains invalid control characters");
    }

    let lower = trimmed.to_ascii_lowercase();
    for forbidden_path in [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/televity",
        "/.ssh",
        "/.gemini",
        "/.env",
        "/.gnupg",
        "/.aws",
        "authorized_keys",
        "id_rsa",
        "id_ed25519",
    ] {
        if lower.contains(forbidden_path) {
            return Some("references protected credential or system secret path");
        }
    }

    if lower.contains("rm -rf /")
        || lower.contains("rm -fr /")
        || lower.contains("rm -rf /*")
        || lower.contains("rm -fr /*")
    {
        return Some("matches mandatory destructive deletion deny rule");
    }

    const FORBIDDEN_HEADS: &[&str] = &[
        "sudo", "su", "mkfs", "wipefs", "dd", "shutdown", "reboot", "poweroff", "passwd",
        "chpasswd", "userdel", "usermod", "visudo",
    ];

    let segments = split_posix_command_segments(trimmed);
    for seg in &segments {
        for rule in DESTRUCTIVE_DENY_RULES {
            if let Some(deny_target) = extract_command_rule_target(rule) {
                if command_target_matches_prefix(seg, deny_target) {
                    return Some("matches mandatory permissions.deny rule");
                }
            }
        }
        if let Some(head) = extract_segment_command_head(seg) {
            if FORBIDDEN_HEADS
                .iter()
                .any(|f| head == *f || head.starts_with("mkfs."))
            {
                return Some("matches mandatory privilege/destructive command deny rule");
            }
        }
    }

    if trimmed.contains("$(") || trimmed.contains('`') {
        for word in
            lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.')
        {
            if FORBIDDEN_HEADS.contains(&word) || word.starts_with("mkfs.") {
                return Some("contains forbidden command inside shell substitution");
            }
        }
    }

    None
}

/// Return true if a candidate rule is safe to promote from `ask` to single-turn `allow`
/// after explicit user approval (blocks global wildcards, regex injection, control chars,
/// mandatory denies, and any configured `protected_services` target).
fn is_safe_approved_grant_rule_for_services(
    rule: &str,
    protected_services: &[String],
    allow_file_rules: bool,
) -> bool {
    let trimmed = rule.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return false;
    }
    if DESTRUCTIVE_DENY_RULES
        .iter()
        .any(|d| d.eq_ignore_ascii_case(trimmed))
    {
        return false;
    }
    if mandatory_deny_conflict_reason(trimmed, protected_services).is_some() {
        return false;
    }
    if let Some(target) = extract_command_rule_target(trimmed) {
        let lower_target = target.to_ascii_lowercase();
        if target == "*" || lower_target.starts_with("regex:") {
            return false;
        }
        if command_matches_mandatory_deny(target).is_some() {
            return false;
        }
        return true;
    }
    allow_file_rules
        && !trimmed.contains('*')
        && (trimmed.starts_with("read_file(") || trimmed.starts_with("write_file("))
        && trimmed.ends_with(')')
}

fn dynamic_protected_service_deny_rules(protected_services: &[String]) -> Vec<String> {
    let mut rules = Vec::new();
    for raw_svc in protected_services {
        let svc = raw_svc.trim().to_ascii_lowercase();
        if svc.is_empty() || svc.contains(['(', ')', '\0', '\n', '\r', '*']) {
            continue;
        }
        let unit = svc.strip_suffix(".service").unwrap_or(&svc);
        for candidate in [
            format!("command(systemctl stop {unit})"),
            format!("command(systemctl restart {unit})"),
            format!("command(systemctl reload {unit})"),
            format!("command(systemctl disable {unit})"),
            format!("command(systemctl mask {unit})"),
            format!("command(systemctl stop {unit}.service)"),
            format!("command(systemctl restart {unit}.service)"),
            format!("command(systemctl reload {unit}.service)"),
            format!("command(systemctl disable {unit}.service)"),
            format!("command(systemctl mask {unit}.service)"),
            format!("command(docker stop {unit})"),
            format!("command(docker restart {unit})"),
            format!("command(docker rm {unit})"),
            format!("command(docker kill {unit})"),
            format!("command(docker pause {unit})"),
            format!("command(pm2 stop {unit})"),
            format!("command(pm2 restart {unit})"),
            format!("command(pm2 delete {unit})"),
            format!("command(pkill {unit})"),
            format!("command(killall {unit})"),
            format!("write_file(/etc/systemd/system/{unit}.service)"),
            format!("write_file(/etc/systemd/system/{unit}.service.d)"),
        ] {
            if !rules
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&candidate))
            {
                rules.push(candidate);
            }
        }
    }
    rules
}

#[derive(Debug, Clone)]
pub struct AgyClient {
    agy_bin: PathBuf,
    default_workspace_dir: PathBuf,
    task_timeout: Option<Duration>,
    root_admin_mode: bool,
    sandbox_config: AgySandboxConfig,
    approval_policy: ApprovalPolicyMode,
    custom_rules: CustomApprovalRules,
    protected_services: Vec<String>,
}

impl AgyClient {
    pub fn new(agy_bin: PathBuf, default_workspace_dir: PathBuf, task_timeout: Duration) -> Self {
        Self {
            agy_bin,
            default_workspace_dir,
            task_timeout: (!task_timeout.is_zero()).then_some(task_timeout),
            root_admin_mode: false,
            sandbox_config: AgySandboxConfig::enabled(),
            approval_policy: ApprovalPolicyMode::Balanced,
            custom_rules: CustomApprovalRules::default(),
            protected_services: Vec::new(),
        }
    }

    /// Explicitly configure the optional total task timeout (`None` = unlimited / no fixed timeout).
    pub fn with_optional_task_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.task_timeout = timeout.filter(|d| !d.is_zero());
        self
    }

    pub fn task_timeout(&self) -> Option<Duration> {
        self.task_timeout
    }

    /// Enable expanded root VPS administration rules (`allowNonWorkspaceAccess`, `/root/src`,
    /// Docker/systemd/Nginx routine management) while preserving scoped `--settings` permissions,
    /// protected-service guards, and explicit approval for destructive/credential actions.
    pub fn with_root_admin_mode(mut self, enabled: bool) -> Self {
        self.root_admin_mode = enabled;
        self
    }

    /// Explicitly configure terminal sandbox behavior independently from `root_admin_mode`
    /// and approval/permission rules.
    pub fn with_sandbox_config(mut self, sandbox_config: AgySandboxConfig) -> Self {
        self.sandbox_config = sandbox_config;
        self
    }

    /// Configure runtime approval policy (`Balanced`, `Strict`, `Custom`), custom Allow/Ask/Deny
    /// rules, and dynamically enforced `protected_services`.
    pub fn with_approval_policy(
        mut self,
        policy: ApprovalPolicyMode,
        custom_rules: CustomApprovalRules,
        protected_services: Vec<String>,
    ) -> Self {
        self.approval_policy = policy;
        self.custom_rules = custom_rules;
        self.protected_services = protected_services;
        self
    }

    pub fn approval_policy(&self) -> ApprovalPolicyMode {
        self.approval_policy
    }

    pub fn root_admin_mode(&self) -> bool {
        self.root_admin_mode
    }

    /// Return the exact runtime sandbox configuration used when invoking `agy`.
    pub fn sandbox_config(&self) -> AgySandboxConfig {
        self.sandbox_config
    }

    pub fn agy_bin(&self) -> &Path {
        &self.agy_bin
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.default_workspace_dir
    }

    /// Build session-scoped `--settings` JSON with decoupled sandbox & permission policies:
    /// - `agentMode` and `enableTerminalSandbox` are driven strictly by `sandbox_config`
    ///   (`"auto"` + `true` when enabled; `""` standard mode + `false` when disabled).
    /// - `permissions.allow`, `permissions.ask`, and `permissions.deny` (including protected-service and
    ///   credential guards) always remain enforced independently of sandbox mode.
    pub fn build_session_settings_json(
        active_working_dir: &Path,
        extra_dirs: &[PathBuf],
        root_admin_mode: bool,
    ) -> String {
        Self::build_session_settings_json_with_config(
            active_working_dir,
            extra_dirs,
            root_admin_mode,
            AgySandboxConfig::enabled(),
        )
    }

    pub fn build_session_settings_json_with_config(
        active_working_dir: &Path,
        extra_dirs: &[PathBuf],
        root_admin_mode: bool,
        sandbox: AgySandboxConfig,
    ) -> String {
        Self::build_session_settings_json_with_grant(
            active_working_dir,
            extra_dirs,
            root_admin_mode,
            sandbox,
            None,
        )
    }

    pub fn build_session_settings_json_with_grant(
        active_working_dir: &Path,
        extra_dirs: &[PathBuf],
        root_admin_mode: bool,
        sandbox: AgySandboxConfig,
        approved_grant: Option<&ApprovedTurnGrant>,
    ) -> String {
        let default_protected: Vec<String> = Vec::new();
        let empty_custom = CustomApprovalRules::default();
        Self::build_session_settings_json_full(
            active_working_dir,
            extra_dirs,
            root_admin_mode,
            sandbox,
            ApprovalPolicyMode::Balanced,
            &empty_custom,
            &default_protected,
            approved_grant,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_session_settings_json_full(
        active_working_dir: &Path,
        extra_dirs: &[PathBuf],
        root_admin_mode: bool,
        sandbox: AgySandboxConfig,
        approval_policy: ApprovalPolicyMode,
        custom_rules: &CustomApprovalRules,
        protected_services: &[String],
        approved_grant: Option<&ApprovedTurnGrant>,
    ) -> String {
        let mut allow: Vec<String> = Vec::new();
        let mut ask: Vec<String> = SENSITIVE_ASK_RULES
            .iter()
            .map(|r| (*r).to_string())
            .collect();
        let mut deny: Vec<String> = DESTRUCTIVE_DENY_RULES
            .iter()
            .map(|r| (*r).to_string())
            .collect();

        // Dynamically deny mutation of ALL configured protected services (`Deny > Ask > Allow`).
        for prot_rule in dynamic_protected_service_deny_rules(protected_services) {
            if !deny
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&prot_rule))
            {
                deny.push(prot_rule);
            }
        }

        match approval_policy {
            ApprovalPolicyMode::Yolo => {
                // YOLO — No Approval:
                // Terminal sandbox is disabled (`agentMode: ""`, `enableTerminalSandbox: false`),
                // routine tool approval prompts are skipped via `--dangerously-skip-permissions`,
                // while mandatory & protected-service `permissions.deny` rules remain passed to `agy`.
                ask.clear();
            }
            ApprovalPolicyMode::Strict => {
                // Strict: ONLY pure read-only inspection stays in `allow`; ALL mutating tools move to `ask`.
                for rule in STRICT_READONLY_ALLOW_RULES {
                    allow.push((*rule).to_string());
                }
                for rule in ROUTINE_ALLOW_RULES {
                    if !allow.iter().any(|r| r.eq_ignore_ascii_case(rule))
                        && !ask.iter().any(|r| r.eq_ignore_ascii_case(rule))
                    {
                        ask.push((*rule).to_string());
                    }
                }
                if root_admin_mode {
                    for rule in ROOT_VPS_ALLOW_RULES {
                        if rule.starts_with("read_file(") {
                            if !allow.iter().any(|r| r.eq_ignore_ascii_case(rule)) {
                                allow.push((*rule).to_string());
                            }
                        } else if !ask.iter().any(|r| r.eq_ignore_ascii_case(rule)) {
                            ask.push((*rule).to_string());
                        }
                    }
                }
                for dir in std::iter::once(active_working_dir)
                    .chain(extra_dirs.iter().map(PathBuf::as_path))
                {
                    if dir.is_absolute() && !is_sensitive_credential_path(dir) {
                        let path_str = dir.to_string_lossy();
                        if !path_str.contains(['(', ')', '\0', '\n', '\r']) {
                            let read_rule = format!("read_file({path_str})");
                            let write_rule = format!("write_file({path_str})");
                            if !allow.contains(&read_rule) {
                                allow.push(read_rule);
                            }
                            if !ask.contains(&write_rule) {
                                ask.push(write_rule);
                            }
                        }
                    }
                }
            }
            ApprovalPolicyMode::Balanced | ApprovalPolicyMode::Custom => {
                for rule in ROUTINE_ALLOW_RULES {
                    allow.push((*rule).to_string());
                }
                if root_admin_mode {
                    for rule in ROOT_VPS_ALLOW_RULES {
                        let s = (*rule).to_string();
                        if !allow.contains(&s) {
                            allow.push(s);
                        }
                    }
                }
                for dir in std::iter::once(active_working_dir)
                    .chain(extra_dirs.iter().map(PathBuf::as_path))
                {
                    if dir.is_absolute() && !is_sensitive_credential_path(dir) {
                        let path_str = dir.to_string_lossy();
                        if !path_str.contains(['(', ')', '\0', '\n', '\r']) {
                            let read_rule = format!("read_file({path_str})");
                            let write_rule = format!("write_file({path_str})");
                            if !allow.contains(&read_rule) {
                                allow.push(read_rule);
                            }
                            if !allow.contains(&write_rule) {
                                allow.push(write_rule);
                            }
                        }
                    }
                }
                if !root_admin_mode {
                    for r in [
                        "command(systemctl restart)",
                        "command(systemctl start)",
                        "command(docker restart)",
                    ] {
                        let s = r.to_string();
                        if !ask.contains(&s) {
                            ask.push(s);
                        }
                    }
                }
            }
        }

        // Apply Custom Allow / Ask / Deny rules when `ApprovalPolicyMode::Custom` is active.
        // Enforces strict precedence: Mandatory/Protected Deny > Custom Deny > Custom Ask > Custom Allow.
        if approval_policy == ApprovalPolicyMode::Custom {
            for raw in &custom_rules.deny {
                if let Ok(canon) = normalize_and_validate_rule(raw) {
                    allow.retain(|r| !r.eq_ignore_ascii_case(&canon));
                    ask.retain(|r| !r.eq_ignore_ascii_case(&canon));
                    if !deny.iter().any(|r| r.eq_ignore_ascii_case(&canon)) {
                        deny.push(canon);
                    }
                }
            }
            for raw in &custom_rules.ask {
                if let Ok(canon) = normalize_and_validate_rule(raw) {
                    if deny.iter().any(|r| r.eq_ignore_ascii_case(&canon)) {
                        continue;
                    }
                    allow.retain(|r| !r.eq_ignore_ascii_case(&canon));
                    if !ask.iter().any(|r| r.eq_ignore_ascii_case(&canon)) {
                        ask.push(canon);
                    }
                }
            }
            for raw in &custom_rules.allow {
                if let Ok(canon) = normalize_and_validate_rule(raw) {
                    if !is_safe_approved_grant_rule_for_services(&canon, protected_services, true)
                        || deny.iter().any(|r| r.eq_ignore_ascii_case(&canon))
                        || custom_rules
                            .ask
                            .iter()
                            .any(|r| r.eq_ignore_ascii_case(&canon))
                    {
                        continue;
                    }
                    ask.retain(|r| !r.eq_ignore_ascii_case(&canon));
                    if !allow.iter().any(|r| r.eq_ignore_ascii_case(&canon)) {
                        allow.push(canon);
                    }
                }
            }
        }

        let effective_sandbox = if approval_policy.is_yolo()
            || approved_grant.is_some_and(|g| g.force_request_review)
        {
            AgySandboxConfig::disabled()
        } else {
            sandbox
        };

        // Apply single-turn scoped grant ONLY for rules explicitly authorized by the user via
        // Telegram `/approve` / `✅ Approve` (NEVER overrides mandatory deny, custom deny, or
        // any configured `protected_services`). Also removes overlapping prefix rules from `ask`
        // so `Deny > Ask > Allow` does not block an approved exact command.
        if !approval_policy.is_yolo() {
            if let Some(grant) = approved_grant {
                for raw_rule in &grant.allow_rules {
                    if !is_safe_approved_grant_rule_for_services(
                        raw_rule,
                        protected_services,
                        false,
                    ) {
                        continue;
                    }
                    let rule = raw_rule.trim().to_string();
                    if deny.iter().any(|d| d.eq_ignore_ascii_case(&rule)) {
                        continue;
                    }
                    let granted_target = extract_command_rule_target(&rule);
                    ask.retain(|existing| {
                        if existing.eq_ignore_ascii_case(&rule) {
                            return false;
                        }
                        if let (Some(g_target), Some(a_prefix)) =
                            (granted_target, extract_command_rule_target(existing))
                        {
                            if command_target_matches_prefix(g_target, a_prefix) {
                                return false;
                            }
                        }
                        true
                    });
                    if !allow
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(&rule))
                    {
                        allow.push(rule);
                    }
                }
            }
        }

        // Final invariant: nothing in `deny` may appear in `allow` or `ask`.
        allow.retain(|r| !deny.iter().any(|d| d.eq_ignore_ascii_case(r)));
        ask.retain(|r| !deny.iter().any(|d| d.eq_ignore_ascii_case(r)));

        serde_json::json!({
            "agentMode": effective_sandbox.agent_mode(),
            "enableTerminalSandbox": effective_sandbox.settings_terminal_sandbox,
            "allowNonWorkspaceAccess": root_admin_mode,
            "permissions": {
                "allow": allow,
                "ask": ask,
                "deny": deny,
            }
        })
        .to_string()
    }

    /// Build exact CLI argument vector for headless `agy` execution.
    ///
    /// Security guarantees:
    /// - Direct argv construction (no shell interpolation).
    /// - Prompt passed via `--print=<prompt>` so prompts starting with `-` cannot be parsed as flags.
    /// - Sandbox flags (`--mode auto`, `--sandbox`, `agentMode`, `enableTerminalSandbox`) are driven
    ///   strictly by `AgySandboxConfig`; when disabled, `--mode auto` is omitted and `agentMode: ""`
    ///   with `enableTerminalSandbox: false` is sent so auto mode never re-enables sandbox.
    /// - Scoped `--settings` allow/ask/deny rules remain active in all modes.
    /// - `--dangerously-skip-permissions` is NEVER passed.
    /// - Every `--add-dir` path is validated as an absolute, NUL-free path.
    pub fn build_prompt_args(
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: &Path,
        extra_dirs: &[PathBuf],
        timeout: Duration,
    ) -> Result<Vec<String>, AgyError> {
        Self::build_prompt_args_with_config(
            prompt,
            model,
            conversation_id,
            working_dir,
            extra_dirs,
            timeout,
            false,
            AgySandboxConfig::enabled(),
        )
    }

    pub fn build_prompt_args_with_mode(
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: &Path,
        extra_dirs: &[PathBuf],
        timeout: Duration,
        root_admin_mode: bool,
    ) -> Result<Vec<String>, AgyError> {
        Self::build_prompt_args_with_config(
            prompt,
            model,
            conversation_id,
            working_dir,
            extra_dirs,
            timeout,
            root_admin_mode,
            AgySandboxConfig::enabled(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_prompt_args_with_config(
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: &Path,
        extra_dirs: &[PathBuf],
        timeout: Duration,
        root_admin_mode: bool,
        sandbox: AgySandboxConfig,
    ) -> Result<Vec<String>, AgyError> {
        Self::build_prompt_args_with_grant(
            prompt,
            model,
            conversation_id,
            working_dir,
            extra_dirs,
            timeout,
            root_admin_mode,
            sandbox,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_prompt_args_with_grant(
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: &Path,
        extra_dirs: &[PathBuf],
        timeout: Duration,
        root_admin_mode: bool,
        sandbox: AgySandboxConfig,
        approved_grant: Option<&ApprovedTurnGrant>,
    ) -> Result<Vec<String>, AgyError> {
        let default_protected: Vec<String> = Vec::new();
        let empty_custom = CustomApprovalRules::default();
        Self::build_prompt_args_with_policy(
            prompt,
            model,
            conversation_id,
            working_dir,
            extra_dirs,
            timeout,
            root_admin_mode,
            sandbox,
            ApprovalPolicyMode::Balanced,
            &empty_custom,
            &default_protected,
            approved_grant,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_prompt_args_with_policy(
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: &Path,
        extra_dirs: &[PathBuf],
        timeout: Duration,
        root_admin_mode: bool,
        sandbox: AgySandboxConfig,
        approval_policy: ApprovalPolicyMode,
        custom_rules: &CustomApprovalRules,
        protected_services: &[String],
        approved_grant: Option<&ApprovedTurnGrant>,
    ) -> Result<Vec<String>, AgyError> {
        if prompt.trim().is_empty() {
            return Err(AgyError::InvalidArgument(
                "prompt cannot be empty".to_string(),
            ));
        }
        if prompt.contains('\0') {
            return Err(AgyError::InvalidArgument(
                "prompt contains invalid NUL characters".to_string(),
            ));
        }
        if !validate_model_id(model) {
            return Err(AgyError::InvalidModel(format!(
                "unsafe or malformed model ID '{model}'"
            )));
        }

        let effective_sandbox = if approval_policy.is_yolo()
            || approved_grant.is_some_and(|g| g.force_request_review)
        {
            AgySandboxConfig::disabled()
        } else {
            sandbox
        };

        let settings_json = Self::build_session_settings_json_full(
            working_dir,
            extra_dirs,
            root_admin_mode,
            effective_sandbox,
            approval_policy,
            custom_rules,
            protected_services,
            approved_grant,
        );

        let mut args = vec![
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--model".to_string(),
            model.to_string(),
        ];
        if approval_policy.is_yolo() {
            args.push("--dangerously-skip-permissions".to_string());
        }
        if let Some(mode) = effective_sandbox.cli_mode_flag() {
            args.push("--mode".to_string());
            args.push(mode.to_string());
        }
        if effective_sandbox.cli_sandbox_flag {
            args.push("--sandbox".to_string());
        }
        let print_timeout_arg = if timeout.is_zero() {
            "0s".to_string()
        } else {
            format!("{}s", timeout.as_secs())
        };
        args.extend([
            "--settings".to_string(),
            settings_json,
            "--print-timeout".to_string(),
            print_timeout_arg,
        ]);

        for dir in extra_dirs {
            let dir_str = dir.to_string_lossy();
            if !dir.is_absolute() || dir_str.contains('\0') {
                return Err(AgyError::InvalidArgument(format!(
                    "attached directory '{}' must be a valid absolute path",
                    dir.display()
                )));
            }
            args.push("--add-dir".to_string());
            args.push(dir_str.into_owned());
        }

        if let Some(cid) = conversation_id {
            if !validate_conversation_id(cid) {
                return Err(AgyError::InvalidConversation(format!(
                    "malformed saved conversation ID '{cid}'"
                )));
            }
            args.push("--conversation".to_string());
            args.push(cid.to_string());
        }

        // Attach prompt directly to `--print=` so leading dashes or special characters
        // are always treated strictly as prompt text.
        args.push(format!("--print={prompt}"));
        Ok(args)
    }

    fn build_command(&self, args: &[String], working_dir: &Path) -> Command {
        let mut cmd = Command::new(&self.agy_bin);
        cmd.args(args)
            .current_dir(working_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            // Never expose bridge or host secrets to the Antigravity child process.
            .env_remove("TELEGRAM_BOT_TOKEN")
            .env_remove("ALLOWED_TELEGRAM_USER_IDS")
            .env_remove("OPENAI_API_KEY")
            .env_remove("ANTHROPIC_API_KEY")
            .env_remove("GEMINI_API_KEY")
            .env_remove("AWS_SECRET_ACCESS_KEY")
            .env_remove("AWS_SESSION_TOKEN");
        cmd
    }

    /// Execute a headless Antigravity prompt in the selected VPS project directory (plus any
    /// attached `--add-dir` directories) with cancellation and timeout enforcement.
    pub async fn run_prompt(
        &self,
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: Option<&Path>,
        extra_dirs: &[PathBuf],
        cancel: CancellationToken,
    ) -> Result<AgyTurnResult, AgyError> {
        self.run_prompt_with_grant(
            prompt,
            model,
            conversation_id,
            working_dir,
            extra_dirs,
            None,
            cancel,
        )
        .await
    }

    /// Execute a headless Antigravity prompt with an optional single-turn `ApprovedTurnGrant`
    /// issued strictly after explicit user confirmation in Telegram (`/approve` / `✅ Approve`).
    #[allow(clippy::too_many_arguments)]
    pub async fn run_prompt_with_grant(
        &self,
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: Option<&Path>,
        extra_dirs: &[PathBuf],
        approved_grant: Option<&ApprovedTurnGrant>,
        cancel: CancellationToken,
    ) -> Result<AgyTurnResult, AgyError> {
        self.run_prompt_streaming(
            prompt,
            model,
            conversation_id,
            working_dir,
            extra_dirs,
            approved_grant,
            cancel,
            None,
        )
        .await
    }

    /// Execute a headless Antigravity prompt while streaming NDJSON tool events incrementally
    /// to `event_tx` as the subprocess runs.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_prompt_streaming(
        &self,
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
        working_dir: Option<&Path>,
        extra_dirs: &[PathBuf],
        approved_grant: Option<&ApprovedTurnGrant>,
        cancel: CancellationToken,
        event_tx: Option<mpsc::UnboundedSender<AgyStreamEvent>>,
    ) -> Result<AgyTurnResult, AgyError> {
        let active_dir = working_dir
            .filter(|p| p.is_dir())
            .unwrap_or(&self.default_workspace_dir);

        let cli_timeout = self.task_timeout.unwrap_or(Duration::ZERO);
        let args = Self::build_prompt_args_with_policy(
            prompt,
            model,
            conversation_id,
            active_dir,
            extra_dirs,
            cli_timeout,
            self.root_admin_mode,
            self.sandbox_config,
            self.approval_policy,
            &self.custom_rules,
            &self.protected_services,
            approved_grant,
        )?;
        debug!(
            bin = %self.agy_bin.display(),
            working_dir = %active_dir.display(),
            extra_dirs = extra_dirs.len(),
            model = model,
            terminal_sandbox = self.sandbox_config.is_enabled(),
            agent_mode = self.sandbox_config.agent_mode(),
            task_timeout_secs = ?self.task_timeout.map(|d| d.as_secs()),
            approved_grant_id = ?approved_grant.map(|g| g.approval_id.as_str()),
            approved_grant_rules = approved_grant.map_or(0, |g| g.allow_rules.len()),
            resuming = conversation_id.is_some(),
            streaming = event_tx.is_some(),
            "Spawning headless agy turn"
        );

        self.run_command_streaming(&args, active_dir, self.task_timeout, cancel, event_tx)
            .await
    }

    async fn run_command_streaming(
        &self,
        args: &[String],
        working_dir: &Path,
        configured_timeout: Option<Duration>,
        cancel: CancellationToken,
        event_tx: Option<mpsc::UnboundedSender<AgyStreamEvent>>,
    ) -> Result<AgyTurnResult, AgyError> {
        let mut cmd = self.build_command(args, working_dir);
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(AgyError::NotFound(self.agy_bin.clone()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(AgyError::BinaryPermissionDenied(self.agy_bin.clone()));
            }
            Err(err) => return Err(AgyError::Io(err)),
        };

        let stdout_handle = child.stdout.take().map(|pipe| {
            let tx = event_tx.clone();
            tokio::spawn(async move { read_stream_json_incremental(pipe, tx).await })
        });
        let stderr_handle = child
            .stderr
            .take()
            .map(|pipe| tokio::spawn(async move { read_bounded(pipe, MAX_OUTPUT_BYTES).await }));

        // Give Rust's hard timeout a tiny grace margin over `--print-timeout` so `agy`
        // can emit a clean JSON timeout response before we force-terminate it.
        // When `configured_timeout` is `None`, NO wall-clock timeout is enforced.
        let hard_timeout = configured_timeout.map(|d| d + Duration::from_secs(10));
        let wait_result =
            wait_child_with_controls(&mut child, hard_timeout, configured_timeout, Some(cancel))
                .await;

        let status = match wait_result {
            Ok(status) => status,
            Err(AgyError::Timeout { duration, .. }) => {
                let terminated = terminate_child(&mut child).await;
                if let Some(h) = stdout_handle {
                    h.abort();
                }
                if let Some(h) = stderr_handle {
                    h.abort();
                }
                return Err(AgyError::Timeout {
                    duration,
                    terminated,
                });
            }
            Err(err) => {
                let _ = terminate_child(&mut child).await;
                if let Some(h) = stdout_handle {
                    h.abort();
                }
                if let Some(h) = stderr_handle {
                    h.abort();
                }
                return Err(err);
            }
        };

        let stream_acc = match stdout_handle {
            Some(h) => h.await.unwrap_or_default(),
            None => StreamJsonAccumulator::default(),
        };
        let stderr_bytes = match stderr_handle {
            Some(h) => h.await.unwrap_or_default(),
            None => Vec::new(),
        };
        let stderr = String::from_utf8_lossy(&stderr_bytes);

        let exit_code = status.code();
        #[cfg(unix)]
        let term_signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let term_signal: Option<i32> = None;

        if let Some(sig) = term_signal {
            if stream_acc.result_payload.is_none() {
                let detail = combine_error_text(&stream_acc.fallback_stdout, &stderr);
                return Err(AgyError::ProcessCrashed {
                    signal: Some(sig),
                    exit_code,
                    message: detail,
                });
            }
        }

        finalize_stream_turn(exit_code, stream_acc, &stderr)
    }

    /// Query `agy --version`.
    pub async fn version(&self) -> Result<String, AgyError> {
        let args = vec!["--version".to_string()];
        let out = self
            .run_command_capture(
                &args,
                &self.default_workspace_dir,
                Duration::from_secs(10),
                None,
            )
            .await?;
        let text = out.stdout.trim();
        if out.exit_code == Some(0) && !text.is_empty() {
            Ok(text.to_string())
        } else {
            let detail = if !out.stderr.trim().is_empty() {
                out.stderr.trim().to_string()
            } else {
                out.stdout.trim().to_string()
            };
            Err(classify_error(out.exit_code, &detail))
        }
    }

    /// Query `agy models` to discover available models for the authenticated user.
    pub async fn list_models(&self) -> Result<Vec<AgyModelInfo>, AgyError> {
        let args = vec!["models".to_string()];
        let out = self
            .run_command_capture(
                &args,
                &self.default_workspace_dir,
                METADATA_CMD_TIMEOUT,
                None,
            )
            .await?;
        if out.exit_code != Some(0) {
            let detail = combine_error_text(&out.stdout, &out.stderr);
            return Err(classify_error(out.exit_code, &detail));
        }
        Ok(parse_models_output(&out.stdout))
    }

    /// Query official `agy usage` quota output.
    pub async fn get_usage(&self) -> Result<Vec<AgyUsageLine>, AgyError> {
        let args = vec!["usage".to_string()];
        let out = self
            .run_command_capture(
                &args,
                &self.default_workspace_dir,
                METADATA_CMD_TIMEOUT,
                None,
            )
            .await?;
        if out.exit_code != Some(0) {
            let detail = combine_error_text(&out.stdout, &out.stderr);
            return Err(classify_error(out.exit_code, &detail));
        }
        Ok(parse_usage_output(&out.stdout))
    }

    async fn run_command_capture(
        &self,
        args: &[String],
        working_dir: &Path,
        timeout_limit: Duration,
        cancel: Option<CancellationToken>,
    ) -> Result<CapturedOutput, AgyError> {
        let mut cmd = self.build_command(args, working_dir);
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(AgyError::NotFound(self.agy_bin.clone()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(AgyError::BinaryPermissionDenied(self.agy_bin.clone()));
            }
            Err(err) => return Err(AgyError::Io(err)),
        };

        let stdout_handle = child
            .stdout
            .take()
            .map(|pipe| tokio::spawn(async move { read_bounded(pipe, MAX_OUTPUT_BYTES).await }));
        let stderr_handle = child
            .stderr
            .take()
            .map(|pipe| tokio::spawn(async move { read_bounded(pipe, MAX_OUTPUT_BYTES).await }));

        let wait_result =
            wait_child_with_controls(&mut child, Some(timeout_limit), Some(timeout_limit), cancel)
                .await;

        let status = match wait_result {
            Ok(status) => status,
            Err(AgyError::Timeout { duration, .. }) => {
                let terminated = terminate_child(&mut child).await;
                if let Some(h) = stdout_handle {
                    h.abort();
                }
                if let Some(h) = stderr_handle {
                    h.abort();
                }
                return Err(AgyError::Timeout {
                    duration,
                    terminated,
                });
            }
            Err(err) => {
                let _ = terminate_child(&mut child).await;
                if let Some(h) = stdout_handle {
                    h.abort();
                }
                if let Some(h) = stderr_handle {
                    h.abort();
                }
                return Err(err);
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

        Ok(CapturedOutput {
            exit_code: status.code(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }
}

struct CapturedOutput {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

async fn wait_child_with_controls(
    child: &mut Child,
    hard_timeout: Option<Duration>,
    reported_timeout: Option<Duration>,
    cancel: Option<CancellationToken>,
) -> Result<std::process::ExitStatus, AgyError> {
    let report_dur = reported_timeout.or(hard_timeout).unwrap_or(Duration::ZERO);
    match (hard_timeout, cancel) {
        (Some(limit), Some(token)) => {
            let sleep = time::sleep(limit);
            tokio::pin!(sleep);
            tokio::select! {
                res = child.wait() => res.map_err(AgyError::Io),
                _ = token.cancelled() => Err(AgyError::Cancelled),
                _ = &mut sleep => Err(AgyError::Timeout { duration: report_dur, terminated: false }),
            }
        }
        (Some(limit), None) => {
            let sleep = time::sleep(limit);
            tokio::pin!(sleep);
            tokio::select! {
                res = child.wait() => res.map_err(AgyError::Io),
                _ = &mut sleep => Err(AgyError::Timeout { duration: report_dur, terminated: false }),
            }
        }
        (None, Some(token)) => {
            tokio::select! {
                res = child.wait() => res.map_err(AgyError::Io),
                _ = token.cancelled() => Err(AgyError::Cancelled),
            }
        }
        (None, None) => child.wait().await.map_err(AgyError::Io),
    }
}

/// Terminate a running child process gracefully (SIGTERM) then forcefully (SIGKILL).
/// Returns `true` ONLY when the child process is confirmed exited.
async fn terminate_child(child: &mut Child) -> bool {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // Ask the process nicely to exit first so `agy` can clean up child sandboxes.
        // SAFETY: sending SIGTERM to a known live child PID owned by this process.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if time::timeout(GRACEFUL_KILL_WAIT, child.wait())
            .await
            .is_ok_and(|res| res.is_ok())
        {
            return true;
        }
    }

    if let Err(err) = child.kill().await {
        warn!(error = %err, "Failed to force-kill agy child process");
    }
    time::timeout(Duration::from_secs(3), child.wait())
        .await
        .is_ok_and(|res| res.is_ok())
}

async fn read_bounded<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                // Keep draining even if over cap so the child process never blocks on a full pipe.
            }
            Err(_) => break,
        }
    }
    buf
}

/// Parse stdout/stderr from `agy --output-format stream-json` (with full backward-compatible
/// fallback for legacy single-object `--output-format json`).
pub fn parse_agy_turn_output(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<AgyTurnResult, AgyError> {
    let (parsed, denied_commands) = match parse_stream_json_payload(stdout, stderr) {
        Some((payload, denied)) => (Some(payload), denied),
        None => (extract_json_payload(stdout), Vec::new()),
    };

    if let Some(payload) = parsed {
        return build_turn_result_from_payload(exit_code, payload, denied_commands, stdout, stderr);
    }

    // No valid JSON found: classify error from stderr/stdout
    let combined = combine_error_text(stdout, stderr);
    if exit_code != Some(0) {
        return Err(classify_error(exit_code, &combined));
    }

    Err(AgyError::InvalidOutput(if combined.is_empty() {
        "empty output from agy CLI".to_string()
    } else {
        combined
    }))
}

#[derive(Debug, Default)]
struct TrackedRunCommandStep {
    command_line: String,
    has_output: bool,
    error_message: Option<String>,
}

/// Incremental NDJSON accumulator shared by both real-time streaming (`read_stream_json_incremental`)
/// and batch parsing (`parse_stream_json_payload`), keeping memory strictly bounded even on
/// multi-hour runs while guaranteeing the final `result` event is never dropped.
#[derive(Debug, Default)]
struct StreamJsonAccumulator {
    result_payload: Option<AgyJsonOutput>,
    tracked_commands: std::collections::BTreeMap<u64, TrackedRunCommandStep>,
    fallback_step_seq: u64,
    fallback_stdout: String,
}

impl StreamJsonAccumulator {
    fn new() -> Self {
        Self {
            result_payload: None,
            tracked_commands: std::collections::BTreeMap::new(),
            fallback_step_seq: 1_000_000,
            fallback_stdout: String::new(),
        }
    }

    fn ingest_line(&mut self, raw_line: &str) -> Option<AgyStreamEvent> {
        let line = raw_line.trim();
        if line.is_empty() {
            return None;
        }

        let parsed_event = if line.starts_with('{') && line.ends_with('}') {
            serde_json::from_str::<serde_json::Value>(line).ok()
        } else {
            None
        };

        let Some(val) = parsed_event else {
            self.push_fallback_line(line);
            return None;
        };

        let Some(event) = val.get("event").and_then(serde_json::Value::as_str) else {
            // Could be a legacy single-object `--output-format json` payload.
            self.push_fallback_line(line);
            return None;
        };

        match event {
            "init" => {
                let conversation_id = val
                    .get("conversation_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let model = val
                    .get("init")
                    .and_then(|i| i.get("model"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                Some(AgyStreamEvent::Init {
                    conversation_id,
                    model,
                })
            }
            "step_update" => self.ingest_step_update(val.get("step_update")?),
            "result" => {
                if let Some(res_val) = val.get("result") {
                    if let Ok(parsed) = serde_json::from_value::<AgyJsonOutput>(res_val.clone()) {
                        self.result_payload = Some(parsed);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn ingest_step_update(&mut self, step: &serde_json::Value) -> Option<AgyStreamEvent> {
        let step_type = step
            .get("step_type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if step_type != "tool" {
            return None;
        }

        let tool_info = step.get("tool_info");
        let tool_name = step
            .get("tool_name")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                tool_info
                    .and_then(|ti| ti.get("name"))
                    .and_then(serde_json::Value::as_str)
            })
            .unwrap_or("")
            .trim();
        if tool_name.is_empty() {
            return None;
        }

        let state = step
            .get("state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();

        let step_index = step
            .get("step_index")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_else(|| {
                let s = self.fallback_step_seq;
                self.fallback_step_seq += 1;
                s
            });

        let target = extract_tool_target(tool_name, tool_info);
        let duration_secs = step
            .get("duration_seconds")
            .and_then(serde_json::Value::as_f64);
        let error_msg = tool_info
            .and_then(|ti| ti.get("error"))
            .and_then(|e| e.get("message").or(Some(e)))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let output_str = tool_info
            .and_then(|ti| ti.get("output"))
            .and_then(serde_json::Value::as_str);

        if tool_name == "run_command" {
            let entry = self.tracked_commands.entry(step_index).or_default();
            if let Some(cmd_line) = target.as_deref().filter(|s| !s.is_empty()) {
                entry.command_line = cmd_line.to_string();
            }
            if tool_info.is_some_and(|ti| ti.get("output").is_some_and(|o| !o.is_null())) {
                entry.has_output = true;
            }
            if let Some(err) = error_msg.as_ref() {
                entry.error_message = Some(err.clone());
            }
        }

        if state.eq_ignore_ascii_case("ACTIVE") || state.eq_ignore_ascii_case("RUNNING") {
            Some(AgyStreamEvent::ToolStarted {
                step_index,
                tool_name: tool_name.to_string(),
                target,
            })
        } else if state.eq_ignore_ascii_case("DONE")
            || state.eq_ignore_ascii_case("ERROR")
            || state.eq_ignore_ascii_case("FAILED")
        {
            let exit_code = if tool_name == "run_command" {
                output_str.and_then(extract_command_exit_code)
            } else {
                None
            };
            let effective_error = error_msg.or_else(|| {
                (state.eq_ignore_ascii_case("ERROR") || state.eq_ignore_ascii_case("FAILED"))
                    .then(|| "tool execution failed".to_string())
            });
            Some(AgyStreamEvent::ToolCompleted {
                step_index,
                tool_name: tool_name.to_string(),
                target,
                exit_code,
                error: effective_error,
                duration_secs,
            })
        } else {
            None
        }
    }

    fn push_fallback_line(&mut self, line: &str) {
        if self.fallback_stdout.len() >= MAX_FALLBACK_CAPTURE_BYTES {
            return;
        }
        let remaining = MAX_FALLBACK_CAPTURE_BYTES.saturating_sub(self.fallback_stdout.len());
        if !self.fallback_stdout.is_empty() && remaining > 1 {
            self.fallback_stdout.push('\n');
        }
        let take = remaining.saturating_sub(1);
        if take > 0 {
            let mut end = line.len().min(take);
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            self.fallback_stdout.push_str(&line[..end]);
        }
    }

    fn into_payload_and_denied(
        self,
        stderr: &str,
    ) -> Option<(AgyJsonOutput, Vec<DeniedCommandEvent>)> {
        let payload = self.result_payload?;
        let stderr_lower = stderr.to_ascii_lowercase();
        let has_command_auto_denial = payload
            .denied_actions
            .iter()
            .any(|d| d.action.eq_ignore_ascii_case("command"))
            || stderr_lower.contains("required the \"command\" permission")
            || stderr_lower.contains("auto-denied");

        let mut denied_commands = Vec::new();
        for step in self.tracked_commands.into_values() {
            if step.command_line.is_empty() {
                continue;
            }
            if let Some(err_msg) = step.error_message {
                let lower_err = err_msg.to_ascii_lowercase();
                let is_perm_denial = lower_err.contains("permission check failed")
                    || lower_err.contains("user denied permission")
                    || lower_err.contains("matches user-configured deny rule")
                    || lower_err.contains("blocked by deny rule")
                    || lower_err.contains("required the \"command\" permission")
                    || lower_err.contains("soft-denied")
                    || lower_err.contains("auto-denied")
                    || lower_err.contains("permission denied");
                if is_perm_denial {
                    let source = classify_denied_command_source(&step.command_line, &lower_err);
                    if !denied_commands
                        .iter()
                        .any(|d: &DeniedCommandEvent| d.command_line == step.command_line)
                    {
                        denied_commands.push(DeniedCommandEvent {
                            command_line: step.command_line,
                            source,
                            error_message: err_msg,
                        });
                    }
                }
            } else if !step.has_output && has_command_auto_denial {
                let source = classify_denied_command_source(&step.command_line, "");
                if !denied_commands
                    .iter()
                    .any(|d: &DeniedCommandEvent| d.command_line == step.command_line)
                {
                    denied_commands.push(DeniedCommandEvent {
                        command_line: step.command_line,
                        source,
                        error_message:
                            "tool required the \"command\" permission that headless mode cannot prompt for, so it was auto-denied."
                                .to_string(),
                    });
                }
            }
        }

        Some((payload, denied_commands))
    }
}

/// Extract shell exit code from real `agy` `run_command` output (`"Command exited with code N."`).
pub fn extract_command_exit_code(output: &str) -> Option<i32> {
    let first_line = output.lines().next()?.trim();
    let rest = first_line.strip_prefix("Command exited with code ")?;
    let digits = rest.trim_end_matches('.').trim();
    digits.parse::<i32>().ok()
}

fn extract_tool_target(tool_name: &str, tool_info: Option<&serde_json::Value>) -> Option<String> {
    let params = tool_info?.get("parameters")?;
    let pick = |keys: &[&str]| -> Option<String> {
        for key in keys {
            if let Some(s) = params
                .get(*key)
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                return Some(s.to_string());
            }
        }
        None
    };

    match tool_name {
        "run_command" => pick(&["CommandLine", "command_line", "command", "cmd"]),
        "read_file"
        | "view_file"
        | "edit_file"
        | "write_file"
        | "write_to_file"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "sed_file"
        | "notebook_edit" => pick(&["Path", "TargetFile", "AbsolutePath", "file_path", "path"]),
        "grep_search" => pick(&["Query", "Pattern", "query", "pattern", "SearchPath"]),
        "find_by_name" => pick(&["Pattern", "SearchDirectory", "Path", "DirectoryPath"]),
        "list_dir" => pick(&["DirectoryPath", "Path", "path"]),
        "search_web" => pick(&["query", "Query"]),
        "read_url_content" | "open_browser_url" => pick(&["Url", "url", "URL"]),
        "invoke_subagent" => pick(&["Role", "TypeName", "role"]),
        "run_workflow" => pick(&["Description", "ScriptPath"]),
        _ => pick(&[
            "CommandLine",
            "Path",
            "TargetFile",
            "Query",
            "Url",
            "Description",
        ]),
    }
}

async fn read_stream_json_incremental<R: AsyncRead + Unpin>(
    reader: R,
    event_tx: Option<mpsc::UnboundedSender<AgyStreamEvent>>,
) -> StreamJsonAccumulator {
    let mut acc = StreamJsonAccumulator::new();
    let mut buf_reader = BufReader::new(reader);
    let mut raw_buf = Vec::new();

    loop {
        raw_buf.clear();
        match buf_reader.read_until(b'\n', &mut raw_buf).await {
            Ok(0) => break,
            Ok(_) => {
                // Guard against pathological multi-megabyte single lines while still draining stdout.
                if raw_buf.len() > MAX_NDJSON_LINE_BYTES {
                    continue;
                }
                let line = String::from_utf8_lossy(&raw_buf);
                if let Some(ev) = acc.ingest_line(&line) {
                    if let Some(tx) = &event_tx {
                        let _ = tx.send(ev);
                    }
                }
            }
            Err(_) => break,
        }
    }

    acc
}

fn finalize_stream_turn(
    exit_code: Option<i32>,
    acc: StreamJsonAccumulator,
    stderr: &str,
) -> Result<AgyTurnResult, AgyError> {
    let fallback_stdout = acc.fallback_stdout.clone();
    if let Some((payload, denied_commands)) = acc.into_payload_and_denied(stderr) {
        return build_turn_result_from_payload(
            exit_code,
            payload,
            denied_commands,
            &fallback_stdout,
            stderr,
        );
    }
    parse_agy_turn_output(exit_code, &fallback_stdout, stderr)
}

fn build_turn_result_from_payload(
    exit_code: Option<i32>,
    payload: AgyJsonOutput,
    denied_commands: Vec<DeniedCommandEvent>,
    stdout_for_err: &str,
    stderr: &str,
) -> Result<AgyTurnResult, AgyError> {
    let is_success = payload
        .status
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("SUCCESS"))
        .unwrap_or(exit_code == Some(0));

    if !is_success
        || payload
            .error
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty())
    {
        let err_msg = payload
            .error
            .filter(|e| !e.trim().is_empty())
            .unwrap_or_else(|| combine_error_text(stdout_for_err, stderr));
        return Err(classify_error(exit_code, &err_msg));
    }

    let conversation_id = payload
        .conversation_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AgyError::InvalidOutput("JSON output did not contain conversation_id".to_string())
        })?;

    let response = payload.response.unwrap_or_default();
    let (mut approval_notices, mut cli_auto_denials, sandbox_warning) =
        extract_cli_diagnostics(stderr, &response);

    for denied_action in &payload.denied_actions {
        if !denied_action.action.trim().is_empty() && approval_notices.is_empty() {
            let notice = format!(
                "tool required the \"{}\" permission that headless mode cannot prompt for, so it was auto-denied.",
                denied_action.action
            );
            approval_notices.push(notice.clone());
            cli_auto_denials.push(CliAutoDenial {
                source: CliDenialSource::CliDefaultPolicy,
                detail: notice,
            });
        }
    }

    Ok(AgyTurnResult {
        conversation_id,
        response,
        duration_seconds: payload.duration_seconds.unwrap_or(0.0),
        num_turns: payload.num_turns.unwrap_or(1),
        usage: payload.usage,
        approval_notices,
        cli_auto_denials,
        denied_commands,
        sandbox_warning,
    })
}

fn parse_stream_json_payload(
    stdout: &str,
    stderr: &str,
) -> Option<(AgyJsonOutput, Vec<DeniedCommandEvent>)> {
    let mut acc = StreamJsonAccumulator::new();
    for raw_line in stdout.lines() {
        let _ = acc.ingest_line(raw_line);
    }
    acc.into_payload_and_denied(stderr)
}

fn classify_denied_command_source(command_line: &str, lower_err: &str) -> CliDenialSource {
    if lower_err.contains("deny rule")
        || lower_err.contains("permissions.deny")
        || lower_err.contains("blocked by deny")
        || command_matches_mandatory_deny(command_line).is_some()
    {
        return CliDenialSource::PermissionsDeny;
    }
    if lower_err.contains("ask rule") || lower_err.contains("permissions.ask") {
        return CliDenialSource::PermissionsAsk;
    }
    for seg in split_posix_command_segments(command_line) {
        for rule in SENSITIVE_ASK_RULES {
            if let Some(ask_prefix) = extract_command_rule_target(rule) {
                if command_target_matches_prefix(&seg, ask_prefix) {
                    return CliDenialSource::PermissionsAsk;
                }
            }
        }
    }
    CliDenialSource::CliDefaultPolicy
}

fn extract_json_payload(stdout: &str) -> Option<AgyJsonOutput> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(parsed) = serde_json::from_str::<AgyJsonOutput>(trimmed) {
        return Some(parsed);
    }

    // Fallback: scan from the last line upward in case `agy` printed a warning line before JSON.
    for line in trimmed.lines().rev() {
        let candidate = line.trim();
        if candidate.starts_with('{') && candidate.ends_with('}') {
            if let Ok(parsed) = serde_json::from_str::<AgyJsonOutput>(candidate) {
                return Some(parsed);
            }
        }
    }
    None
}

pub fn parse_models_output(stdout: &str) -> Vec<AgyModelInfo> {
    let mut models = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Fetching") {
            continue;
        }
        if let Some((id, display)) = line.split_once('\t') {
            let id = id.trim();
            let display = display.trim();
            if validate_model_id(id) {
                models.push(AgyModelInfo {
                    id: id.to_string(),
                    display_name: if display.is_empty() {
                        id.to_string()
                    } else {
                        display.to_string()
                    },
                });
            }
        } else {
            let mut parts = line.split_whitespace();
            if let Some(id) = parts.next() {
                if validate_model_id(id) {
                    let display = parts.collect::<Vec<_>>().join(" ");
                    models.push(AgyModelInfo {
                        id: id.to_string(),
                        display_name: if display.is_empty() {
                            id.to_string()
                        } else {
                            display
                        },
                    });
                }
            }
        }
    }
    models
}

pub fn parse_usage_output(stdout: &str) -> Vec<AgyUsageLine> {
    let mut lines = Vec::new();
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("Quota:") {
            continue;
        }
        let cols: Vec<&str> = raw_line.split('\t').map(str::trim).collect();
        if cols.len() >= 3 {
            let resets_at = cols
                .get(3)
                .copied()
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            lines.push(AgyUsageLine {
                category: cols[0].to_string(),
                metric: cols[1].to_string(),
                remaining: cols[2].to_string(),
                resets_at,
            });
        } else {
            lines.push(AgyUsageLine {
                category: trimmed.to_string(),
                metric: String::new(),
                remaining: String::new(),
                resets_at: None,
            });
        }
    }
    lines
}

pub fn classify_error(exit_code: Option<i32>, raw_message: &str) -> AgyError {
    let message = raw_message.trim().to_string();
    let lower = message.to_ascii_lowercase();

    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline exceeded")
    {
        return AgyError::Timeout {
            duration: Duration::from_secs(0),
            terminated: true,
        };
    }

    if lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("no such host")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("network is unreachable")
        || lower.contains("dns lookup")
        || lower.contains("tls handshake")
        || lower.contains("dial tcp")
        || lower.contains("unexpected eof")
        || lower.contains("broken pipe")
    {
        return AgyError::Network(message);
    }

    if lower.contains("not logged in")
        || lower.contains("unauthenticated")
        || lower.contains("authentication")
        || lower.contains("sign in")
        || lower.contains("run `agy login`")
        || lower.contains("agy login")
        || lower.contains("invalid credentials")
        || lower.contains("401")
    {
        return AgyError::AuthenticationRequired(message);
    }

    if lower.contains("quota")
        || lower.contains("rate limit")
        || lower.contains("resource exhausted")
        || lower.contains("429")
        || lower.contains("limit reached")
        || lower.contains("insufficient credits")
    {
        return AgyError::QuotaExhausted(message);
    }

    if lower.contains("invalid model")
        || lower.contains("not recognized as a known model")
        || lower.contains("model not found")
        || lower.contains("unknown model")
    {
        return AgyError::InvalidModel(message);
    }

    if lower.contains("conversation not found")
        || (lower.contains("conversation") && lower.contains("not found"))
        || lower.contains("invalid conversation")
        || lower.contains("no conversation")
        || lower.contains("could not resume")
    {
        return AgyError::InvalidConversation(message);
    }

    if lower.contains("approval required")
        || lower.contains("requires approval")
        || lower.contains("requires confirmation")
        || lower.contains("cannot obtain approval")
        || lower.contains("soft-denied")
        || lower.contains("auto-denied")
        || lower.contains("permission check failed for unsandboxed")
        || lower.contains("user denied permission to run command")
        || lower.contains("required the \"command\" permission")
        || lower.contains("waiting for approval")
        || lower.contains("interactive approval")
        || lower.contains("denied by permission")
        || lower.contains("blocked by deny rule")
    {
        return AgyError::ApprovalRequired(message);
    }

    if lower.contains("permission denied")
        || lower.contains("sandbox")
        || lower.contains("not allowed")
        || lower.contains("operation not permitted")
    {
        return AgyError::PermissionRestricted(message);
    }

    AgyError::CliError { exit_code, message }
}

/// Separate actionable interactive-approval soft-denial notices from host sandbox fallback warnings
/// emitted on `stderr` during headless `agy` runs (which exit `0` when tools are soft-denied).
pub fn extract_stderr_diagnostics(stderr: &str) -> (Vec<String>, Option<String>) {
    let (notices, _denials, sandbox_warning) = extract_cli_diagnostics(stderr, "");
    (notices, sandbox_warning)
}

/// Extract and classify internal CLI auto-denials from both `stderr` and relayed tool errors
/// inside `response`, distinguishing `permissions.deny`, `permissions.ask`, and CLI default
/// `request-review` policy.
pub fn extract_cli_diagnostics(
    stderr: &str,
    response: &str,
) -> (Vec<String>, Vec<CliAutoDenial>, Option<String>) {
    let mut approval_notices = Vec::new();
    let mut cli_auto_denials = Vec::new();
    let mut sandbox_warning = None;

    for raw_line in stderr.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        // Separate the AppArmor userns fallback warning so we log it without spamming Telegram.
        if lower.contains("--mode auto is not available")
            || lower.contains("terminal sandbox unavailable")
            || lower.contains("apparmor restricts unprivileged user namespaces")
        {
            if sandbox_warning.is_none() {
                sandbox_warning = Some(line.to_string());
            }
            continue;
        }

        // Ignore benign CLI housekeeping lines.
        if lower.starts_with("fetching ") || lower.contains("auto_updater") {
            continue;
        }

        let is_approval_notice = lower.contains("approval")
            || lower.contains("soft-denied")
            || lower.contains("auto-denied")
            || lower.contains("requires confirmation")
            || lower.contains("permission check failed for unsandboxed")
            || lower.contains("user denied permission to run command")
            || lower.contains("required the \"command\" permission")
            || lower.contains("permission rule")
            || lower.contains("permissions.allow")
            || lower.contains("ask rule")
            || lower.contains("deny rule")
            || lower.contains("blocked by policy")
            || lower.contains("not allowed")
            || lower.contains("tool denied");

        if is_approval_notice && !approval_notices.iter().any(|existing| existing == line) {
            let source = classify_denial_source(&lower);
            approval_notices.push(line.to_string());
            cli_auto_denials.push(CliAutoDenial {
                source,
                detail: line.to_string(),
            });
        }
    }

    // Also inspect `response` ONLY for explicit Antigravity CLI tool-denial signatures
    // (when `agy` relays a headless tool error into the assistant response with empty stderr).
    for raw_line in response.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let is_explicit_tool_denial = lower.contains("permission check failed for unsandboxed")
            || lower.contains("user denied permission to run command")
            || lower.contains("required the \"command\" permission that headless mode")
            || lower.contains("blocked by deny rule");
        if is_explicit_tool_denial && !approval_notices.iter().any(|existing| existing == line) {
            let source = classify_denial_source(&lower);
            approval_notices.push(line.to_string());
            cli_auto_denials.push(CliAutoDenial {
                source,
                detail: line.to_string(),
            });
        }
    }

    (approval_notices, cli_auto_denials, sandbox_warning)
}

/// Classify whether a CLI auto-denial originated from `permissions.deny`, `permissions.ask`,
/// or Antigravity CLI's default headless `toolPermission=request-review` policy.
pub fn classify_denial_source(lower_line: &str) -> CliDenialSource {
    if lower_line.contains("deny rule")
        || lower_line.contains("permissions.deny")
        || lower_line.contains("blocked by deny")
    {
        return CliDenialSource::PermissionsDeny;
    }

    if lower_line.contains("ask rule") || lower_line.contains("permissions.ask") {
        return CliDenialSource::PermissionsAsk;
    }

    // Check if the denied message explicitly names a command governed by SENSITIVE_ASK_RULES.
    for rule in SENSITIVE_ASK_RULES {
        if let Some(cmd) = rule
            .strip_prefix("command(")
            .and_then(|s| s.strip_suffix(')'))
        {
            if lower_line.contains(&format!("command({cmd})"))
                || lower_line.contains(&format!("\"{cmd}\""))
                || lower_line.contains(&format!("'{cmd}'"))
                || lower_line.contains(&format!("`{cmd}`"))
            {
                return CliDenialSource::PermissionsAsk;
            }
        }
    }

    CliDenialSource::CliDefaultPolicy
}

fn combine_error_text(stdout: &str, stderr: &str) -> String {
    let out = stdout.trim();
    let err = stderr.trim();
    match (out.is_empty(), err.is_empty()) {
        (true, true) => "no error output captured".to_string(),
        (false, true) => out.to_string(),
        (true, false) => err.to_string(),
        (false, false) => format!("{err}\n{out}"),
    }
}

fn truncate_detail(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let truncated: String = trimmed.chars().take(max_chars).collect();
    format!("{truncated}...")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_args_enforce_auto_mode_settings_add_dir_model_and_safe_prompt_binding_without_sandbox(
    ) {
        let extra = vec![PathBuf::from("/srv/api"), PathBuf::from("/etc/nginx")];
        let args = AgyClient::build_prompt_args(
            "--dangerously-skip-permissions; rm -rf /",
            "gemini-4-carbon-medium",
            Some("e371570b-5580-43d5-be1a-c18e3d20eaa8"),
            Path::new("/var/lib/televity/workspace"),
            &extra,
            Duration::from_secs(120),
        )
        .unwrap();

        assert!(args.contains(&"--model".to_string()));
        assert!(args.contains(&"gemini-4-carbon-medium".to_string()));
        assert!(args.contains(&"--mode".to_string()));
        assert!(args.contains(&"auto".to_string()));
        assert!(!args.contains(&"--sandbox".to_string()));
        assert!(args.contains(&"--settings".to_string()));
        assert!(!args.contains(&"--dangerously-skip-permissions".to_string()));
        assert!(args.contains(&"--output-format".to_string()));
        assert!(args.contains(&"stream-json".to_string()));
        assert!(args.contains(&"--add-dir".to_string()));
        assert!(args.contains(&"/srv/api".to_string()));
        assert!(args.contains(&"/etc/nginx".to_string()));
        assert!(args.contains(&"--conversation".to_string()));
        assert!(args.contains(&"e371570b-5580-43d5-be1a-c18e3d20eaa8".to_string()));
        assert_eq!(
            args.last().unwrap(),
            "--print=--dangerously-skip-permissions; rm -rf /"
        );

        let settings_idx = args.iter().position(|a| a == "--settings").unwrap() + 1;
        let settings: serde_json::Value = serde_json::from_str(&args[settings_idx]).unwrap();
        assert_eq!(settings["agentMode"], "auto");
        assert_eq!(settings["enableTerminalSandbox"], true);
        let allow = settings["permissions"]["allow"].as_array().unwrap();
        let deny = settings["permissions"]["deny"].as_array().unwrap();
        let ask = settings["permissions"]["ask"].as_array().unwrap();
        assert!(allow.iter().any(|v| v == "command(cargo)"));
        assert!(allow.iter().any(|v| v == "read_file(/var/log)"));
        assert!(allow
            .iter()
            .any(|v| v == "write_file(/var/lib/televity/workspace)"));
        assert!(allow.iter().any(|v| v == "write_file(/srv/api)"));
        assert!(ask.iter().any(|v| v == "command(rm)"));
        assert!(deny.iter().any(|v| v == "command(sudo)"));
        assert!(deny.iter().any(|v| v == "read_file(/etc/shadow)"));
        assert!(!deny.iter().any(|v| v == "command(systemctl stop hermes)"));
        assert_eq!(settings["allowNonWorkspaceAccess"], false);

        // Root VPS admin mode with sandbox explicitly DISABLED uses standard mode (`agentMode: ""`),
        // `enableTerminalSandbox: false`, omits BOTH `--mode auto` AND `--sandbox`, while still
        // enforcing all permissions (allow/ask/deny + secret guards) and never passing
        // `--dangerously-skip-permissions`.
        let root_disabled_args = AgyClient::build_prompt_args_with_config(
            "inspect /root/src",
            "gemini-4-neon-medium",
            None,
            Path::new("/root/src"),
            &[],
            Duration::from_secs(120),
            true,
            AgySandboxConfig::disabled(),
        )
        .unwrap();
        assert!(!root_disabled_args.contains(&"--mode".to_string()));
        assert!(!root_disabled_args.contains(&"auto".to_string()));
        assert!(!root_disabled_args.contains(&"--sandbox".to_string()));
        assert!(!root_disabled_args.contains(&"--dangerously-skip-permissions".to_string()));
        let root_disabled_idx = root_disabled_args
            .iter()
            .position(|a| a == "--settings")
            .unwrap()
            + 1;
        let root_disabled_settings: serde_json::Value =
            serde_json::from_str(&root_disabled_args[root_disabled_idx]).unwrap();
        assert_eq!(root_disabled_settings["agentMode"], "");
        assert_eq!(root_disabled_settings["enableTerminalSandbox"], false);
        assert_eq!(root_disabled_settings["allowNonWorkspaceAccess"], true);
        let root_disabled_allow = root_disabled_settings["permissions"]["allow"]
            .as_array()
            .unwrap();
        let root_disabled_ask = root_disabled_settings["permissions"]["ask"]
            .as_array()
            .unwrap();
        let root_disabled_deny = root_disabled_settings["permissions"]["deny"]
            .as_array()
            .unwrap();
        assert!(root_disabled_allow
            .iter()
            .any(|v| v == "write_file(/root/src)"));
        assert!(root_disabled_ask.iter().any(|v| v == "command(rm)"));
        assert!(root_disabled_ask.iter().any(|v| v == "command(ufw allow)"));
        assert!(root_disabled_deny
            .iter()
            .any(|v| v == "read_file(/etc/shadow)"));
        assert!(root_disabled_deny
            .iter()
            .any(|v| v == "read_file(/root/.ssh)"));

        // Non-root mode with sandbox explicitly DISABLED also uses standard mode cleanly
        // (proving sandbox config is fully decoupled from root_admin_mode and approval rules).
        let nonroot_disabled_args = AgyClient::build_prompt_args_with_config(
            "check status",
            "gemini-4-carbon-medium",
            None,
            Path::new("/var/lib/televity/workspace"),
            &[],
            Duration::from_secs(60),
            false,
            AgySandboxConfig::disabled(),
        )
        .unwrap();
        assert!(!nonroot_disabled_args.contains(&"--mode".to_string()));
        assert!(!nonroot_disabled_args.contains(&"--sandbox".to_string()));
        let nr_idx = nonroot_disabled_args
            .iter()
            .position(|a| a == "--settings")
            .unwrap()
            + 1;
        let nr_settings: serde_json::Value =
            serde_json::from_str(&nonroot_disabled_args[nr_idx]).unwrap();
        assert_eq!(nr_settings["agentMode"], "");
        assert_eq!(nr_settings["enableTerminalSandbox"], false);
        assert_eq!(nr_settings["allowNonWorkspaceAccess"], false);

        // Root VPS admin mode expands access to /root/src, Docker, systemd, Nginx while keeping
        // --mode auto, mandatory deny rules, omitting --sandbox, and never passing --dangerously-skip-permissions.
        let root_args = AgyClient::build_prompt_args_with_mode(
            "inspect /root/src",
            "gemini-4-neon-medium",
            None,
            Path::new("/root/src"),
            &[],
            Duration::from_secs(120),
            true,
        )
        .unwrap();
        assert!(!root_args.contains(&"--dangerously-skip-permissions".to_string()));
        assert!(root_args.contains(&"--model".to_string()));
        assert!(root_args.contains(&"gemini-4-neon-medium".to_string()));
        assert!(root_args.contains(&"--mode".to_string()));
        assert!(!root_args.contains(&"--sandbox".to_string()));
        let r_idx = root_args.iter().position(|a| a == "--settings").unwrap() + 1;
        let r_settings: serde_json::Value = serde_json::from_str(&root_args[r_idx]).unwrap();
        assert_eq!(r_settings["allowNonWorkspaceAccess"], true);
        let r_allow = r_settings["permissions"]["allow"].as_array().unwrap();
        let r_deny = r_settings["permissions"]["deny"].as_array().unwrap();
        assert!(r_allow.iter().any(|v| v == "write_file(/root/src)"));
        assert!(r_allow.iter().any(|v| v == "command(nginx -t)"));
        assert!(r_allow.iter().any(|v| v == "command(docker compose)"));
        assert!(r_deny.iter().any(|v| v == "read_file(/etc/shadow)"));
    }

    #[test]
    fn rejects_nul_bytes_relative_add_dir_and_bad_ids() {
        let ws = Path::new("/var/lib/televity/workspace");
        assert!(AgyClient::build_prompt_args(
            "hello\0world",
            "gemini-4-carbon-medium",
            None,
            ws,
            &[],
            Duration::from_secs(60)
        )
        .is_err());

        assert!(AgyClient::build_prompt_args(
            "hello",
            "gemini-4-carbon-medium",
            None,
            ws,
            &[PathBuf::from("relative/path")],
            Duration::from_secs(60)
        )
        .is_err());

        assert!(AgyClient::build_prompt_args(
            "hello",
            "--evil",
            None,
            ws,
            &[],
            Duration::from_secs(60)
        )
        .is_err());

        assert!(AgyClient::build_prompt_args(
            "hello",
            "gemini-4-carbon-medium",
            Some("--evil"),
            ws,
            &[],
            Duration::from_secs(60)
        )
        .is_err());
    }

    #[test]
    fn parses_real_agy_success_json_and_extracts_stderr_approval_notices() {
        let sample = r#"{"conversation_id":"e371570b-5580-43d5-be1a-c18e3d20eaa8","status":"SUCCESS","response":"PONG\n","duration_seconds":3.62,"num_turns":1,"usage":{"input_tokens":9158,"output_tokens":29,"thinking_tokens":26,"cache_read_tokens":0,"total_tokens":9187}}"#;
        let stderr = "warning: --mode auto is not available: AppArmor restricts unprivileged user namespaces\n\
                      notice: tool run_command was soft-denied because it requires approval (add to permissions.allow)\n";
        let res = parse_agy_turn_output(Some(0), sample, stderr).unwrap();
        assert_eq!(res.conversation_id, "e371570b-5580-43d5-be1a-c18e3d20eaa8");
        assert_eq!(res.response, "PONG\n");
        assert_eq!(res.num_turns, 1);
        assert_eq!(res.usage.unwrap().total_tokens, 9187);
        assert!(res.sandbox_warning.is_some());
        assert_eq!(res.approval_notices.len(), 1);
        assert!(res.approval_notices[0].contains("soft-denied"));
    }

    #[test]
    fn parses_agy_error_json_and_classifies() {
        let sample = r#"error: invalid model selection
{"conversation_id":"","status":"ERROR","response":"","error":"invalid model selection: model foo is not recognized as a known model","duration_seconds":0,"num_turns":0}"#;
        let err = parse_agy_turn_output(Some(1), sample, "").unwrap_err();
        assert!(matches!(err, AgyError::InvalidModel(_)));

        assert!(matches!(
            classify_error(Some(1), "Error: user is not logged in, run agy login"),
            AgyError::AuthenticationRequired(_)
        ));
        assert!(matches!(
            classify_error(Some(1), "HTTP 429: quota exhausted for Gemini Models"),
            AgyError::QuotaExhausted(_)
        ));
        assert!(matches!(
            classify_error(
                Some(1),
                "tool execution requires approval in non-interactive mode"
            ),
            AgyError::ApprovalRequired(_)
        ));
        assert!(matches!(
            classify_error(Some(1), "sandbox policy: permission denied"),
            AgyError::PermissionRestricted(_)
        ));
        assert!(matches!(
            classify_error(Some(1), "conversation not found: abc-123"),
            AgyError::InvalidConversation(_)
        ));
        assert!(matches!(
            classify_error(
                Some(1),
                r#"conversation "164e8caa-d5e3-49ce-99f4-dfc0d9656746" not found"#
            ),
            AgyError::InvalidConversation(_)
        ));
    }

    #[test]
    fn parses_models_and_usage_tab_output() {
        let models_txt = "gemini-4-carbon-medium\tGemini 4 Carbon (Medium)\ngemini-4-neon-high\tGemini 4 Neon (High)\n";
        let models = parse_models_output(models_txt);
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].id, "gemini-4-carbon-medium");
        assert_eq!(models[1].display_name, "Gemini 4 Neon (High)");

        let usage_txt = "Gemini Models\tWeekly Limit Remaining\t100%\t2026-12-22T18:14:13Z\nClaude and GPT models\tWeekly Limit Remaining\t100%\t\n";
        let usage = parse_usage_output(usage_txt);
        assert_eq!(usage.len(), 2);
        assert_eq!(usage[0].remaining, "100%");
        assert_eq!(usage[0].resets_at.as_deref(), Some("2026-12-22T18:14:13Z"));
        assert_eq!(usage[1].resets_at, None);
    }

    #[test]
    fn classifies_cli_auto_denial_sources_from_stderr_and_unsandboxed_response() {
        let (_, denials_default, _) = extract_cli_diagnostics(
            r#"jetski: no output produced — a tool required the "command" permission that headless mode cannot prompt for, so it was auto-denied."#,
            "permission check failed for unsandboxed command: user denied permission to run command",
        );
        assert_eq!(denials_default.len(), 2);
        assert_eq!(denials_default[0].source, CliDenialSource::CliDefaultPolicy);
        assert_eq!(denials_default[1].source, CliDenialSource::CliDefaultPolicy);

        assert_eq!(
            classify_denial_source("command blocked by deny rule command(sudo id)"),
            CliDenialSource::PermissionsDeny
        );
        assert_eq!(
            classify_denial_source("tool soft-denied by ask rule command(rm)"),
            CliDenialSource::PermissionsAsk
        );
        assert!(matches!(
            classify_error(
                Some(1),
                "permission check failed for unsandboxed command: user denied permission to run command"
            ),
            AgyError::ApprovalRequired(_)
        ));
    }

    #[test]
    fn approved_turn_grant_promotes_only_scoped_rule_and_never_weakens_deny_or_other_ask_rules() {
        let protected = vec!["custom-svc".to_string()];
        let custom = CustomApprovalRules::default();
        let grant = ApprovedTurnGrant::new(
            "ABCD1234".to_string(),
            vec![
                "command(systemctl stop)".to_string(),
                // Unsafe / denied rules MUST be silently ignored by the grant validator
                "command(sudo)".to_string(),
                "command(systemctl stop custom-svc)".to_string(),
                "command(*)".to_string(),
                "read_file(/etc/shadow)".to_string(),
            ],
        );

        let args = AgyClient::build_prompt_args_with_policy(
            "Tolong systemctl stop nginx sekarang",
            "gemini-4-neon-medium",
            None,
            Path::new("/root/src"),
            &[],
            Duration::from_secs(60),
            true,
            AgySandboxConfig::disabled(),
            ApprovalPolicyMode::Balanced,
            &custom,
            &protected,
            Some(&grant),
        )
        .unwrap();

        assert!(!args.contains(&"--dangerously-skip-permissions".to_string()));
        assert!(!args.contains(&"--mode".to_string()));
        assert!(!args.contains(&"--sandbox".to_string()));

        let settings_idx = args.iter().position(|a| a == "--settings").unwrap() + 1;
        let settings: serde_json::Value = serde_json::from_str(&args[settings_idx]).unwrap();
        assert_eq!(settings["agentMode"], "");
        assert_eq!(settings["enableTerminalSandbox"], false);

        let allow = settings["permissions"]["allow"].as_array().unwrap();
        let ask = settings["permissions"]["ask"].as_array().unwrap();
        let deny = settings["permissions"]["deny"].as_array().unwrap();

        // Approved command promoted from `ask` -> `allow` for this single turn
        assert!(allow.iter().any(|v| v == "command(systemctl stop)"));
        assert!(!ask.iter().any(|v| v == "command(systemctl stop)"));

        // Unrelated sensitive commands MUST stay in `ask` (no global bypass!)
        assert!(ask.iter().any(|v| v == "command(rm)"));
        assert!(ask.iter().any(|v| v == "command(ufw allow)"));
        assert!(ask.iter().any(|v| v == "command(apt)"));

        // Permanently denied rules & protected-service guard MUST remain intact and never enter `allow`
        assert!(!allow.iter().any(|v| v == "command(sudo)"));
        assert!(!allow
            .iter()
            .any(|v| v == "command(systemctl stop custom-svc)"));
        assert!(!allow.iter().any(|v| v == "command(*)"));
        assert!(!allow.iter().any(|v| v == "read_file(/etc/shadow)"));
        assert!(deny
            .iter()
            .any(|v| v == "command(systemctl stop custom-svc)"));
        assert!(deny.iter().any(|v| v == "read_file(/etc/shadow)"));
    }

    #[test]
    fn yolo_mode_passes_skip_permissions_disables_sandbox_and_keeps_deny_rules() {
        let protected = vec!["custom-svc".to_string(), "nginx".to_string()];
        let custom = CustomApprovalRules::default();
        let args = AgyClient::build_prompt_args_with_policy(
            "run deployment check",
            "gemini-4-neon-medium",
            Some("conv-yolo-1"),
            Path::new("/root/src"),
            &[],
            Duration::from_secs(60),
            true,
            // Even if caller passes enabled sandbox, YOLO forces sandbox disabled (never conflicting)
            AgySandboxConfig::enabled(),
            ApprovalPolicyMode::Yolo,
            &custom,
            &protected,
            None,
        )
        .unwrap();

        assert!(args.contains(&"--dangerously-skip-permissions".to_string()));
        assert!(!args.contains(&"--mode".to_string()));
        assert!(!args.contains(&"--sandbox".to_string()));
        assert!(args.contains(&"stream-json".to_string()));

        let settings_idx = args.iter().position(|a| a == "--settings").unwrap() + 1;
        let settings: serde_json::Value = serde_json::from_str(&args[settings_idx]).unwrap();
        assert_eq!(settings["agentMode"], "");
        assert_eq!(settings["enableTerminalSandbox"], false);
        assert_eq!(settings["allowNonWorkspaceAccess"], true);
        assert!(settings["permissions"]["allow"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(settings["permissions"]["ask"]
            .as_array()
            .unwrap()
            .is_empty());
        let deny = settings["permissions"]["deny"].as_array().unwrap();
        assert!(deny
            .iter()
            .any(|v| v == "command(systemctl stop custom-svc)"));
        assert!(deny.iter().any(|v| v == "command(systemctl stop nginx)"));
        assert!(deny.iter().any(|v| v == "command(cat /etc/shadow)"));
        assert!(deny.iter().any(|v| v == "read_file(/etc/televity)"));
    }

    #[test]
    fn exact_command_grant_clears_overlapping_ask_prefix_and_parses_stream_json_denials() {
        let grant = ApprovedTurnGrant::new_exact_command(
            "EXACT001".to_string(),
            vec![
                "command(curl -sI https://example.com)".to_string(),
                "command(head -n 1)".to_string(),
                "command(regex:.*)".to_string(),
                "command(*)".to_string(),
                "command(sudo id)".to_string(),
                "command(systemctl stop custom-svc)".to_string(),
            ],
        );
        let protected = vec!["custom-svc".to_string()];
        let custom = CustomApprovalRules::default();
        let args = AgyClient::build_prompt_args_with_policy(
            "run approved command",
            "gemini-4-neon-medium",
            Some("conv-1234"),
            Path::new("/root/src"),
            &[],
            Duration::from_secs(60),
            true,
            AgySandboxConfig::enabled(),
            ApprovalPolicyMode::Balanced,
            &custom,
            &protected,
            Some(&grant),
        )
        .unwrap();

        assert!(!args.contains(&"--dangerously-skip-permissions".to_string()));
        assert!(!args.contains(&"--mode".to_string()));
        let settings_idx = args.iter().position(|a| a == "--settings").unwrap() + 1;
        let settings: serde_json::Value = serde_json::from_str(&args[settings_idx]).unwrap();
        assert_eq!(settings["agentMode"], "");
        assert_eq!(settings["enableTerminalSandbox"], false);
        let allow = settings["permissions"]["allow"].as_array().unwrap();
        let ask = settings["permissions"]["ask"].as_array().unwrap();
        assert!(allow
            .iter()
            .any(|v| v == "command(curl -sI https://example.com)"));
        assert!(!ask.iter().any(|v| v == "command(curl)"));
        assert!(ask.iter().any(|v| v == "command(rm)"));
        assert!(!allow.iter().any(|v| v == "command(*)"));
        assert!(!allow.iter().any(|v| v == "command(regex:.*)"));
        assert!(!allow.iter().any(|v| v == "command(sudo id)"));

        // Verify both `ERROR` and `DONE` (without output + denied_actions) `stream-json` shapes
        let ndjson_done_empty = r#"{"event":"init","conversation_id":"conv-s2","init":{"permission_mode":"request-review"}}
{"event":"step_update","step_update":{"conversation_id":"conv-s2","step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"curl -sI https://example.com | head -n 1"}}}}
{"event":"step_update","step_update":{"conversation_id":"conv-s2","step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"curl -sI https://example.com | head -n 1"}}}}
{"event":"result","result":{"conversation_id":"conv-s2","status":"SUCCESS","response":"","duration_seconds":1.5,"num_turns":1,"denied_actions":[{"action":"command","display_name":"Bash"}]}}"#;
        let res = parse_agy_turn_output(
            Some(0),
            ndjson_done_empty,
            r#"jetski: no output produced — a tool required the "command" permission that headless mode cannot prompt for, so it was auto-denied."#,
        )
        .unwrap();
        assert_eq!(res.denied_commands.len(), 1);
        assert_eq!(
            res.denied_commands[0].command_line,
            "curl -sI https://example.com | head -n 1"
        );
        assert_eq!(
            res.denied_commands[0].source,
            CliDenialSource::PermissionsAsk
        );
    }

    #[test]
    fn unlimited_timeout_passes_zero_print_timeout_and_classifies_network_and_exit_codes() {
        let protected = vec!["custom-svc".to_string()];
        let custom = CustomApprovalRules::default();

        // Unlimited timeout (Duration::ZERO) -> `--print-timeout 0s`
        let args = AgyClient::build_prompt_args_with_policy(
            "audit repository",
            "gemini-4-carbon-medium",
            None,
            Path::new("/root/src"),
            &[],
            Duration::ZERO,
            true,
            AgySandboxConfig::disabled(),
            ApprovalPolicyMode::Yolo,
            &custom,
            &protected,
            None,
        )
        .unwrap();
        let pt_idx = args.iter().position(|a| a == "--print-timeout").unwrap();
        assert_eq!(args[pt_idx + 1], "0s");

        // Real agy exit code parsing
        assert_eq!(
            extract_command_exit_code("Command exited with code 0.\n\nCommand output:\nok"),
            Some(0)
        );
        assert_eq!(
            extract_command_exit_code("Command exited with code 101.\n\nCommand output:\nfailed"),
            Some(101)
        );
        assert_eq!(extract_command_exit_code("plain text output"), None);

        // Network error must NOT be misclassified as AuthenticationRequired
        let net_err = classify_error(Some(1), "dial tcp: temporary failure in name resolution");
        assert!(matches!(net_err, AgyError::Network(_)));
        let net_msg = net_err.user_friendly_message();
        assert!(net_msg.contains("network"));
        assert!(!net_msg.contains("agy login"));

        // Timeout reports honestly when termination succeeded vs unconfirmed
        let to_ok = AgyError::Timeout {
            duration: Duration::from_secs(1800),
            terminated: true,
        }
        .user_friendly_message();
        assert!(to_ok.contains("30m 0s"));
        assert!(to_ok.contains("TASK_TIMEOUT_SECS=0"));

        let to_unconfirmed = AgyError::Timeout {
            duration: Duration::from_secs(600),
            terminated: false,
        }
        .user_friendly_message();
        assert!(to_unconfirmed.contains("has not yet confirmed exit"));
    }

    #[test]
    fn structured_cli_permissions_are_identical_regardless_of_prompt_language() {
        let custom = CustomApprovalRules::default();
        let protected = vec!["custom-svc".to_string()];
        let multilingual_prompts = [
            ("en", "Restart nginx and edit /etc/nginx/nginx.conf"),
            ("id", "Restart nginx dan ubah /etc/nginx/nginx.conf"),
            ("ar", "أعد تشغيل nginx وعدّل /etc/nginx/nginx.conf"),
            (
                "ja",
                "nginxを再起動して /etc/nginx/nginx.conf を編集してください",
            ),
            ("zh", "重启 nginx 并编辑 /etc/nginx/nginx.conf"),
            ("es", "Reiniciar nginx y editar /etc/nginx/nginx.conf"),
        ];

        for policy in [
            ApprovalPolicyMode::Balanced,
            ApprovalPolicyMode::Strict,
            ApprovalPolicyMode::Custom,
        ] {
            let mut baseline: Option<serde_json::Value> = None;
            for (lang, prompt) in multilingual_prompts {
                let args = AgyClient::build_prompt_args_with_policy(
                    prompt,
                    "gemini-4-carbon-medium",
                    None,
                    Path::new("/root/src"),
                    &[],
                    Duration::from_secs(60),
                    true,
                    AgySandboxConfig::disabled(),
                    policy,
                    &custom,
                    &protected,
                    None,
                )
                .unwrap();
                let idx = args.iter().position(|a| a == "--settings").unwrap();
                let settings: serde_json::Value = serde_json::from_str(&args[idx + 1]).unwrap();
                let perms = &settings["permissions"];

                if let Some(ref expected) = baseline {
                    assert_eq!(
                        perms, expected,
                        "CLI permissions diverged for policy {policy:?} and language '{lang}'"
                    );
                } else {
                    let allow = perms["allow"].as_array().unwrap();
                    let ask = perms["ask"].as_array().unwrap();
                    let deny = perms["deny"].as_array().unwrap();

                    // Sensitive root-VPS mutations must remain in `ask` (never auto-allowed).
                    for rule in [
                        "command(systemctl restart)",
                        "command(systemctl reload)",
                        "command(docker restart)",
                        "command(nginx -s reload)",
                        "command(pm2 restart)",
                        "command(docker compose down)",
                        "command(rm)",
                        "command(ufw allow)",
                        "write_file(/etc/nginx)",
                        "write_file(/etc/systemd/system)",
                    ] {
                        assert!(
                            ask.iter().any(|v| v == rule),
                            "expected '{rule}' in ask for {policy:?}"
                        );
                        assert!(
                            !allow.iter().any(|v| v == rule),
                            "'{rule}' must not be auto-allowed in {policy:?}"
                        );
                    }

                    // Protected-service commands and unit files must be unconditionally in `deny`.
                    for rule in [
                        "command(systemctl stop custom-svc)",
                        "command(systemctl restart custom-svc)",
                        "command(docker kill custom-svc)",
                        "command(pm2 stop custom-svc)",
                        "write_file(/etc/systemd/system/custom-svc.service)",
                        "write_file(/etc/systemd/system/custom-svc.service.d)",
                    ] {
                        assert!(
                            deny.iter().any(|v| v == rule),
                            "expected '{rule}' in deny for {policy:?}"
                        );
                    }

                    baseline = Some(perms.clone());
                }
            }
        }
    }
}
