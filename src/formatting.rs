use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::agy::{AgyModelInfo, AgySandboxConfig, AgyUsageLine};
use crate::approval::{ApprovalPolicyMode, PendingAction, PendingApproval};
use crate::config::is_running_as_root;
use crate::storage::UserSession;

/// Safe chunk size well under Telegram's 4096-character limit, leaving room for `[Part X/Y]` headers.
pub const TELEGRAM_SAFE_CHUNK_CHARS: usize = 3800;

/// Split a potentially lengthy reply into Telegram-safe chunks.
/// Prefers paragraph (`\n\n`), line (`\n`), then word (` `) boundaries and strictly respects
/// both UTF-8 character boundaries and Telegram's UTF-16 code-unit limit (4096).
pub fn split_message(text: &str, max_units: usize) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return vec!["(Antigravity returned no response text.)".to_string()];
    }

    let limit = max_units.max(64);
    if utf16_len(trimmed) <= limit {
        return vec![trimmed.to_string()];
    }

    let mut raw_chunks = Vec::new();
    let mut rest = trimmed;

    while !rest.is_empty() {
        if utf16_len(rest) <= limit {
            raw_chunks.push(rest.trim_end().to_string());
            break;
        }

        let byte_limit = nth_utf16_boundary_byte_idx(rest, limit);
        let window = &rest[..byte_limit];

        let mut split_at = find_best_split_point(window, byte_limit);
        if split_at == 0 || !rest.is_char_boundary(split_at) {
            split_at = byte_limit.max(rest.chars().next().map_or(0, char::len_utf8));
        }
        let (chunk, remainder) = rest.split_at(split_at);
        let cleaned = chunk.trim_end();
        if !cleaned.is_empty() {
            raw_chunks.push(cleaned.to_string());
        }
        rest = remainder.trim_start_matches(['\n', '\r', ' ']);
    }

    if raw_chunks.len() <= 1 {
        return raw_chunks;
    }

    let total = raw_chunks.len();
    raw_chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| format!("[Part {}/{}]\n{}", i + 1, total, chunk))
        .collect()
}

fn utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

/// Return the largest valid UTF-8 byte index in `s` whose prefix fits within `max_utf16`
/// UTF-16 code units (guaranteed to advance by at least one character when `s` is non-empty).
fn nth_utf16_boundary_byte_idx(s: &str, max_utf16: usize) -> usize {
    let mut units = 0usize;
    let mut last_valid = 0usize;

    for (idx, ch) in s.char_indices() {
        let ch_units = ch.len_utf16();
        if units + ch_units > max_utf16 {
            return if last_valid > 0 {
                last_valid
            } else {
                idx + ch.len_utf8()
            };
        }
        units += ch_units;
        last_valid = idx + ch.len_utf8();
    }

    s.len()
}

fn find_best_split_point(window: &str, fallback_byte: usize) -> usize {
    let min_preferred = fallback_byte / 2;

    if let Some(pos) = window.rfind("\n\n") {
        if pos >= min_preferred {
            return pos;
        }
    }
    if let Some(pos) = window.rfind('\n') {
        if pos >= min_preferred {
            return pos;
        }
    }
    if let Some(pos) = window.rfind(' ') {
        if pos >= min_preferred {
            return pos;
        }
    }
    fallback_byte
}

pub fn format_duration_human(dur: Duration) -> String {
    let total_secs = dur.as_secs();
    let days = total_secs / 86400;
    let hours = (total_secs % 86400) / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;

    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m {secs}s")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}

pub fn format_welcome(
    active_model: &str,
    active_dir: &Path,
    extra_dirs: &[PathBuf],
    sandbox: AgySandboxConfig,
    permission_mode: ApprovalPolicyMode,
) -> String {
    let extras = if extra_dirs.is_empty() {
        "None".to_string()
    } else {
        extra_dirs
            .iter()
            .map(|p| format!("`{}`", p.display()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mode_label = if permission_mode.is_yolo() {
        "YOLO — No Approval (routine tool approval prompts skipped; terminal sandbox disabled)"
    } else {
        sandbox.short_label()
    };
    let approval_note = if permission_mode.is_yolo() {
        "and protected-service/deny guards remain active"
    } else {
        "and /approve for risky actions"
    };
    let privilege_line = if is_running_as_root() {
        format!(
            "Root VPS Admin mode (UID 0 · ALLOW_ROOT=true), {mode_label}, allowlist + private chat, {approval_note}"
        )
    } else {
        format!("Non-root mode, {mode_label}, restricted admin helper, {approval_note}")
    };
    format!(
        "**Televity is ready.**\n\n\
         Active model: `{active_model}`\n\
         Project directory: `{}`\n\
         Attached directories (`--add-dir`): {extras}\n\
         Security: {privilege_line}.\n\n\
         Send a message to start working with Antigravity in the active directory.\n\
         Use `/cd <path>` to switch projects, `/admin` for structured server administration, or `/help` for the full command list.",
        active_dir.display()
    )
}

pub fn format_help() -> String {
    "**Televity Commands**\n\n\
     **Core & Sessions:**\n\
     • `/start` — Show bot summary and active project context\n\
     • `/help` — Show this command guide\n\
     • `/status` — Show bot, CLI, permission mode, timeout, session, and workspace status\n\
     • `/model [name]` — View or switch configured models (run `/model` to list available IDs)\n\
     • `/new` — Start a new conversation in this topic (keeps model and directory)\n\
     • `/reset` — Reset conversation, model, and directory to defaults\n\
     • `/cancel` — Stop the running task in this topic\n\
     • `/usage` — Check Antigravity quota and last-turn token usage\n\n\
     **Telegram Topics & Multi-Session:**\n\
     • `/topics` — List active sessions/topics with delete buttons\n\
     • `/topic <name>` — Create a new topic (e.g. `/topic Server Audit`)\n\
     • `/rename <name>` — Rename this topic (e.g. `/rename Docker Setup`)\n\
     • `/archive` — Archive this session (keeps history and conversation ID intact)\n\
     • `/resume` — Resume an archived session with its history\n\
     • `/delete` or `/deletesession` — Delete this topic's session\n\n\
     **Project Navigation:**\n\
     • `/workspace [path]` — View active and attached directories (or switch directly)\n\
     • `/cd <path>` — Switch the active project directory (e.g. `/cd /srv/app`)\n\
     • `/adddir <path|list|remove <path>|clear>` — Manage attached directories (`--add-dir`)\n\n\
     **Server Administration & Approvals:**\n\
     • `/admin` — Structured commands for systemd, Docker, firewall, config, and health\n\
     • `/send <path> [caption]` — Send a file or photo from the server to Telegram (e.g. `/send ./report.pdf`)\n\
     • `/approve <id>` — Approve a pending sensitive action\n\
     • `/deny <id>` — Deny and cancel a pending action\n\
     • `/approvals` — List pending approval requests\n\n\
     **Attachments:** Send a document, photo, audio, or video (with an optional caption) for Antigravity to analyze, or ask Antigravity to send a file back to Telegram."
        .to_string()
}

pub struct StatusReport<'a> {
    pub uptime: Duration,
    pub agy_bin: &'a Path,
    pub agy_version: Result<&'a str, &'a str>,
    pub sandbox_config: AgySandboxConfig,
    pub permission_mode: ApprovalPolicyMode,
    pub task_timeout: Option<Duration>,
    pub session: &'a UserSession,
    pub running_task: Option<(Duration, &'a str)>,
    pub active_global_tasks: usize,
    pub max_concurrent: usize,
    pub active_working_dir: &'a Path,
    pub extra_dirs: &'a [PathBuf],
    pub admin_helper_bin: &'a Path,
    pub admin_helper_ready: bool,
    pub protected_services: &'a [String],
    pub pending_approvals: usize,
}

pub fn format_status(report: &StatusReport<'_>) -> String {
    let cli_line = match report.agy_version {
        Ok(ver) => format!("OK (v{ver})"),
        Err(err) => format!("ERROR ({err})"),
    };

    let conv_line = report
        .session
        .conversation_id
        .as_deref()
        .unwrap_or("(none — next message starts a new conversation)");

    let task_line = match report.running_task {
        Some((elapsed, model)) => {
            format!(
                "Running ({}, model: {model}) — use /cancel to stop",
                format_duration_human(elapsed)
            )
        }
        None => "Idle".to_string(),
    };

    let extra_line = if report.extra_dirs.is_empty() {
        "None".to_string()
    } else {
        report
            .extra_dirs
            .iter()
            .map(|p| format!("`{}`", p.display()))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let helper_status = if report.admin_helper_ready {
        format!("Ready (`{}`)", report.admin_helper_bin.display())
    } else {
        format!("Not installed (`{}`)", report.admin_helper_bin.display())
    };

    let protected_line = if report.protected_services.is_empty() {
        "None".to_string()
    } else {
        report.protected_services.join(", ")
    };

    let mode_line = if is_running_as_root() {
        "Root VPS Admin (UID 0 · explicit ALLOW_ROOT=true)"
    } else {
        "Non-root least-privilege"
    };

    let topic_line = match report.session.thread_id {
        Some(tid) => format!("{} (thread #{tid})", report.session.display_topic_name()),
        None => "Main Chat (default)".to_string(),
    };

    let lifecycle_line = if report.session.is_archived() {
        "Archived (use /resume to continue)".to_string()
    } else {
        "Active".to_string()
    };

    let sandbox_line = if report.permission_mode.is_yolo() {
        "Disabled (YOLO mode: --dangerously-skip-permissions, agentMode=\"\", enableTerminalSandbox=false)"
            .to_string()
    } else {
        report.sandbox_config.status_summary()
    };

    let timeout_line = match report.task_timeout {
        Some(d) => format_duration_human(d),
        None => "Unlimited (no fixed time limit)".to_string(),
    };

    format!(
        "**Televity Status**\n\n\
         Bot uptime: {}\n\
         Privilege mode: {mode_line}\n\
         Permission mode: {}\n\
         Task timeout: {timeout_line}\n\
         CLI binary: `{}`\n\
         CLI health: {cli_line}\n\
         Sandbox: {sandbox_line}\n\
         Admin helper: {helper_status}\n\
         Protected services: {protected_line}\n\
         Pending approvals: {}\n\
         Session / Topic: {topic_line}\n\
         Session lifecycle: {lifecycle_line}\n\
         Active model: `{}`\n\
         Conversation ID: {conv_line}\n\
         Turns in session: {}\n\
         Your task: {task_line}\n\
         Global concurrency: {}/{}\n\
         Active project dir: `{}`\n\
         Attached dirs: {extra_line}",
        format_duration_human(report.uptime),
        report.permission_mode.label(),
        report.agy_bin.display(),
        report.pending_approvals,
        report.session.model,
        report.session.message_count,
        report.active_global_tasks,
        report.max_concurrent,
        report.active_working_dir.display()
    )
}

pub fn format_workspace_info(
    active_dir: &Path,
    extra_dirs: &[PathBuf],
    roots: &[PathBuf],
    sandbox: AgySandboxConfig,
    permission_mode: ApprovalPolicyMode,
) -> String {
    let exists = active_dir.is_dir();
    let extras = if extra_dirs.is_empty() {
        "  (none)".to_string()
    } else {
        extra_dirs
            .iter()
            .map(|d| {
                let st = if d.is_dir() { "ok" } else { "missing" };
                format!("  • `{}` [{st}]", d.display())
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let root_list = roots
        .iter()
        .map(|r| format!("`{}`", r.display()))
        .collect::<Vec<_>>()
        .join(", ");

    let sandbox_line = if permission_mode.is_yolo() {
        "Disabled (YOLO mode: --dangerously-skip-permissions, agentMode=\"\", enableTerminalSandbox=false)"
            .to_string()
    } else {
        sandbox.status_summary()
    };

    format!(
        "**Active VPS Project Context**\n\n\
         Working dir: `{}`\n\
         Status: {}\n\
         Attached dirs (`--add-dir`):\n{extras}\n\
         Allowed roots: {root_list}\n\
         Sandbox: {sandbox_line}\n\n\
         Use `/cd /path/to/project` to switch projects or `/adddir /path` to attach more directories.",
        active_dir.display(),
        if exists {
            "Ready (directory exists)"
        } else {
            "Missing — use /cd <existing_dir>"
        }
    )
}

pub fn format_approval_prompt(pending: &PendingApproval) -> String {
    let reasons = pending
        .risk
        .reasons
        .iter()
        .map(|r| format!("• {r}"))
        .collect::<Vec<_>>()
        .join("\n");
    let ttl = format_duration_human(pending.remaining(Instant::now()));

    match &pending.action {
        PendingAction::CliCommand {
            command_line,
            working_dir,
            ..
        } => {
            let safe_cmd = command_line.replace("```", "'''");
            format!(
                "**Approval Required**\n\n\
                 Approval ID: `{}`\n\
                 Risk category: {}\n\
                 Working directory: `{}`\n\
                 Exact command:\n\
                 ```bash\n\
                 {safe_cmd}\n\
                 ```\n\
                 Scope: Single-use, applies only to the exact command above\n\
                 Details:\n{reasons}\n\
                 Expires in: {ttl}\n\n\
                 Use the buttons below to approve or deny\n\
                 (or run `/approve {}` / `/deny {}`).",
                pending.id,
                pending.risk.categories_summary(),
                working_dir.display(),
                pending.id,
                pending.id
            )
        }
        _ => format!(
            "**Approval Required**\n\n\
             Approval ID: `{}`\n\
             Risk category: {}\n\
             Action: {}\n\
             Details:\n{reasons}\n\
             Expires in: {ttl}\n\n\
             Use the buttons below to approve or deny\n\
             (or run `/approve {}` / `/deny {}`).",
            pending.id,
            pending.risk.categories_summary(),
            pending.action.summary(),
            pending.id,
            pending.id
        ),
    }
}

pub fn format_topics_list(
    sessions: &[UserSession],
    active_thread_id: Option<i32>,
    running_threads: &[Option<i32>],
) -> String {
    if sessions.is_empty() {
        return "No saved sessions or topics yet. Send a message in Main Chat or create a topic to get started."
            .to_string();
    }

    let mut out = String::from("**Registered Sessions & Topics**\n\n");
    for session in sessions {
        let is_current = session.thread_id == active_thread_id;
        let is_running = running_threads.contains(&session.thread_id);
        let marker = if is_current { " [current]" } else { "" };
        let run_tag = if is_running { " [running]" } else { "" };
        let arch_tag = if session.is_archived() {
            " [archived]"
        } else {
            ""
        };
        let id_label = match session.thread_id {
            Some(tid) => format!("thread #{tid}"),
            None => "main chat".to_string(),
        };
        let conv = session.conversation_id.as_deref().unwrap_or("none");
        let dir = session
            .working_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "default".to_string());

        out.push_str(&format!(
            "• {}{marker}{run_tag}{arch_tag}\n  ID: {id_label} | Model: {} | Turns: {}\n  Dir: {dir} | Conv: {conv}\n\n",
            session.display_topic_name(),
            session.model,
            session.message_count
        ));
    }
    out.push_str(
        "Tip: Use `/delete` inside a topic to delete its session, or click a delete button below. Main Chat cannot be deleted (use `/reset`).",
    );
    out
}

pub fn format_pending_approvals(items: &[PendingApproval]) -> String {
    if items.is_empty() {
        return "No pending approval requests.".to_string();
    }
    let now = Instant::now();
    let mut out = String::from("**Pending Approval Requests**\n\n");
    for item in items {
        out.push_str(&format!(
            "• ID: {} (expires in {})\n  Risk: {}\n  Action: {}\n  Run `/approve {}` or `/deny {}`\n\n",
            item.id,
            format_duration_human(item.remaining(now)),
            item.risk.categories_summary(),
            item.action.summary(),
            item.id,
            item.id
        ));
    }
    out
}

pub fn format_models_overview(
    current_model: &str,
    configured_models: &[String],
    cli_models: Option<&[AgyModelInfo]>,
) -> String {
    let mut out = format!("Current model: {current_model}\n\nConfigured models:\n");
    for model in configured_models {
        let active_marker = if model == current_model {
            " (active)"
        } else {
            ""
        };
        let availability = match cli_models {
            Some(list) => {
                if let Some(info) = list.iter().find(|m| m.id == *model) {
                    format!(" — {} [available]", info.display_name)
                } else {
                    " [not reported by `agy models`]".to_string()
                }
            }
            None => String::new(),
        };
        out.push_str(&format!("• {model}{active_marker}{availability}\n"));
    }

    out.push_str("\nSwitch models with:\n");
    if configured_models.is_empty() {
        out.push_str("`/model <model_id>`");
    } else {
        for model in configured_models.iter().take(2) {
            out.push_str(&format!("`/model {model}`\n"));
        }
        if out.ends_with('\n') {
            out.pop();
        }
    }
    out
}

pub fn format_usage_report(
    cli_usage: Result<&[AgyUsageLine], &str>,
    session: &UserSession,
) -> String {
    let mut out = String::from("**Antigravity Usage**\n\n");

    match cli_usage {
        Ok(lines) if !lines.is_empty() => {
            out.push_str("Account Quota (via `agy usage`):\n");
            for line in lines {
                if line.metric.is_empty() {
                    out.push_str(&format!("• {}\n", line.category));
                } else if let Some(resets) = &line.resets_at {
                    out.push_str(&format!(
                        "• {} — {}: {} (resets: {})\n",
                        line.category, line.metric, line.remaining, resets
                    ));
                } else {
                    out.push_str(&format!(
                        "• {} — {}: {}\n",
                        line.category, line.metric, line.remaining
                    ));
                }
            }
        }
        Ok(_) => {
            out.push_str("Account Quota: No usage lines returned by `agy usage`.\n");
        }
        Err(err) => {
            out.push_str(&format!(
                "Account Quota: Unable to query `agy usage` ({err}).\n"
            ));
        }
    }

    if let Some(last) = &session.last_usage {
        out.push_str(&format!(
            "\nLast turn token usage:\n\
             • Input: {}\n\
             • Output: {}\n\
             • Thinking: {}\n\
             • Cache read: {}\n\
             • Total: {}",
            last.input_tokens,
            last.output_tokens,
            last.thinking_tokens,
            last.cache_read_tokens,
            last.total_tokens
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_long_messages_within_telegram_limit_and_preserves_utf8() {
        let paragraph =
            "Halo dunia! Ini teks Bahasa Indonesia dengan emoji 🚀 dan baris panjang.\n";
        let big = paragraph.repeat(120);
        let chunks = split_message(&big, 500);
        assert!(chunks.len() > 2);
        for chunk in &chunks {
            assert!(chunk.chars().count() <= 550);
            assert!(chunk.starts_with("[Part "));
        }
    }

    #[test]
    fn short_message_is_not_numbered() {
        let chunks = split_message("Hello world", TELEGRAM_SAFE_CHUNK_CHARS);
        assert_eq!(chunks, vec!["Hello world"]);
    }

    #[test]
    fn empty_message_gets_clear_placeholder() {
        let chunks = split_message("   \n  ", TELEGRAM_SAFE_CHUNK_CHARS);
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].contains("returned no response text"));
    }

    #[test]
    fn splits_dense_multibyte_emojis_emdash_and_cjk_without_panic() {
        let dense = "🦈—你好日本語👨‍👩‍👧‍👦🇮🇩".repeat(120);
        let chunks = split_message(&dense, 100);
        assert!(chunks.len() > 5);
        for chunk in &chunks {
            let utf16_units: usize = chunk.chars().map(char::len_utf16).sum();
            assert!(
                utf16_units <= 140,
                "chunk exceeded expected UTF-16 bound: {utf16_units}"
            );
            assert!(chunk.starts_with("[Part "));
        }

        // Pure emoji stream (no spaces/newlines at all)
        let sharks = "🦈".repeat(2500);
        let shark_chunks = split_message(&sharks, TELEGRAM_SAFE_CHUNK_CHARS);
        assert!(shark_chunks.len() >= 2);
        for chunk in &shark_chunks {
            let utf16_units: usize = chunk.chars().map(char::len_utf16).sum();
            assert!(
                utf16_units <= 4096,
                "Telegram 4096 UTF-16 limit exceeded: {utf16_units}"
            );
        }
    }

    #[test]
    fn sandbox_status_matches_actual_agy_cli_args_and_is_dynamic() {
        use crate::agy::AgyClient;
        use chrono::Utc;

        let session = UserSession {
            user_id: 100000001,
            chat_id: 100000001,
            thread_id: None,
            topic_name: None,
            topic_name_manual: false,
            status: crate::storage::SessionStatus::Active,
            archived_at: None,
            conversation_id: None,
            model: "gemini-4-neon-medium".to_string(),
            working_dir: None,
            extra_dirs: Vec::new(),
            message_count: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_usage: None,
        };

        for enabled in [false, true] {
            let cfg = AgySandboxConfig::from_enabled(enabled);
            let client = AgyClient::new(
                PathBuf::from("/root/.local/bin/agy"),
                PathBuf::from("/root/src"),
                Duration::from_secs(60),
            )
            .with_root_admin_mode(true)
            .with_sandbox_config(cfg);

            assert_eq!(client.sandbox_config(), cfg);

            let args = AgyClient::build_prompt_args_with_config(
                "check status",
                "gemini-4-neon-medium",
                None,
                Path::new("/root/src"),
                &[],
                Duration::from_secs(60),
                true,
                cfg,
            )
            .unwrap();

            let cli_has_sandbox_flag = args.iter().any(|a| a == "--sandbox");
            let cli_has_mode_auto = args.windows(2).any(|w| w[0] == "--mode" && w[1] == "auto");
            assert_eq!(cfg.cli_sandbox_flag, cli_has_sandbox_flag);
            assert_eq!(cfg.cli_mode_flag() == Some("auto"), cli_has_mode_auto);

            let settings_idx = args.iter().position(|a| a == "--settings").unwrap();
            let settings: serde_json::Value =
                serde_json::from_str(&args[settings_idx + 1]).unwrap();
            assert_eq!(
                settings["enableTerminalSandbox"].as_bool(),
                Some(cfg.settings_terminal_sandbox)
            );
            assert_eq!(settings["agentMode"].as_str(), Some(cfg.agent_mode()));

            let status = format_status(&StatusReport {
                uptime: Duration::from_secs(10),
                agy_bin: client.agy_bin(),
                agy_version: Ok("1.6.0"),
                sandbox_config: client.sandbox_config(),
                permission_mode: ApprovalPolicyMode::Balanced,
                task_timeout: Some(Duration::from_secs(60)),
                session: &session,
                running_task: None,
                active_global_tasks: 0,
                max_concurrent: 2,
                active_working_dir: Path::new("/root/src"),
                extra_dirs: &[],
                admin_helper_bin: Path::new("/usr/local/libexec/televity-admin-helper"),
                admin_helper_ready: true,
                protected_services: &["custom-svc".to_string()],
                pending_approvals: 0,
            });
            let workspace = format_workspace_info(
                Path::new("/root/src"),
                &[],
                &[PathBuf::from("/")],
                client.sandbox_config(),
                ApprovalPolicyMode::Balanced,
            );
            let welcome = format_welcome(
                "gemini-4-neon-medium",
                Path::new("/root/src"),
                &[],
                client.sandbox_config(),
                ApprovalPolicyMode::Balanced,
            );

            assert!(!status.contains("Always enabled (--sandbox)"));
            if enabled {
                assert!(status.contains("Enabled (--mode auto, no --sandbox; --settings agentMode=\"auto\", enableTerminalSandbox=true"));
                assert!(workspace.contains("enableTerminalSandbox=true"));
                assert!(welcome.contains("terminal sandbox enabled"));
            } else {
                assert!(status.contains("Disabled (no --mode auto, no --sandbox; --settings agentMode=\"\", enableTerminalSandbox=false"));
                assert!(workspace.contains("enableTerminalSandbox=false"));
                assert!(welcome.contains("terminal sandbox disabled"));
            }
        }

        // Verify YOLO mode wording stays consistent across /start and /workspace
        let cfg = AgySandboxConfig::from_enabled(false);
        let yolo_workspace = format_workspace_info(
            Path::new("/root/src"),
            &[],
            &[PathBuf::from("/")],
            cfg,
            ApprovalPolicyMode::Yolo,
        );
        let yolo_welcome = format_welcome(
            "gemini-helium-high",
            Path::new("/root/src"),
            &[],
            cfg,
            ApprovalPolicyMode::Yolo,
        );
        assert!(yolo_workspace.contains("YOLO mode: --dangerously-skip-permissions"));
        assert!(!yolo_workspace.contains("permissions/approval active"));
        assert!(yolo_welcome.contains("YOLO — No Approval"));
        assert!(!yolo_welcome.contains("standard mode + permissions/approval"));
        assert_eq!(
            yolo_welcome.matches("protected-service").count(),
            1,
            "YOLO welcome text must not repeat protected-service guard phrase: {yolo_welcome}"
        );
        assert!(yolo_workspace.contains("`/root/src`"));
        assert!(yolo_welcome.contains("`/root/src`"));

        let models_msg = format_models_overview(
            "gemini-helium-high",
            &[
                "gemini-helium-high".to_string(),
                "gemini-helium-medium".to_string(),
            ],
            None,
        );
        assert!(models_msg.contains("`/model gemini-helium-high`"));
        assert!(!models_msg.contains("carbon"));
        assert!(!models_msg.contains("neon"));
    }
}
