use std::path::Path;
use std::time::{Duration, Instant};

use crate::agy::AgyStreamEvent;
use crate::security::{is_sensitive_credential_path, sanitize_output};

/// Maximum visible activity entries in the compact Hermes-style Telegram preview (5–7 range).
pub const MAX_VISIBLE_ACTIVITIES: usize = 6;

/// Cap total stored history so multi-hour tasks stay strictly O(1) in memory.
const MAX_STORED_ACTIVITIES: usize = 64;

/// Maximum displayed length for a terminal command line in the compact preview.
const MAX_COMMAND_PREVIEW_CHARS: usize = 72;

/// Maximum displayed length for search queries / generic tool targets.
const MAX_TARGET_PREVIEW_CHARS: usize = 56;

/// Default idle duration without new CLI events before showing the inline `⏳ Still working` row.
pub const DEFAULT_IDLE_NOTICE_AFTER: Duration = Duration::from_secs(30);

/// Default idle duration before adding the `Last activity: ... (Nm ago)` diagnostic line.
pub const DEFAULT_LONG_IDLE_AFTER: Duration = Duration::from_secs(180);

/// Task lifecycle states rendered on the SAME single progress message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskLifecycle {
    Working,
    WaitingForApproval,
    Completed,
    Failed(String),
    TimedOut {
        duration: Duration,
        terminated: bool,
    },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActivityOutcome {
    None,
    Warning(String),
    Success(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActivityEntry {
    /// Deduplication key for identical consecutive operations (`icon + verb + target`).
    dedup_key: String,
    /// Last CLI `step_index` associated with this entry so `ToolStarted` -> `ToolCompleted`
    /// updates in place without duplicating the entry.
    last_step_index: u64,
    icon: &'static str,
    verb: String,
    target: Option<String>,
    /// Render `target` as a separate inline-code line (`💻 terminal\n\`cmd\``).
    code_target: bool,
    /// Number of consecutive merged repetitions (`(×N)` when > 1).
    count: usize,
    outcome: ActivityOutcome,
}

/// Pure-Rust, zero-I/O compact live activity feed modeled after Hermes:
/// - Single Telegram message updated in-place via `editMessageText`.
/// - Strictly driven by real `agy --output-format stream-json` events (zero fake progress).
/// - Zero step counters, iteration counters, percentages, raw stdout/stderr, or reasoning.
/// - Redacts credentials/secrets BEFORE truncation.
#[derive(Debug, Clone)]
pub struct ActivityFeed {
    started_at: Instant,
    last_activity_at: Instant,
    idle_notice_after: Duration,
    long_idle_after: Duration,
    entries: Vec<ActivityEntry>,
    dropped_older_count: usize,
    had_test_failure: bool,
    last_activity_summary: Option<String>,
    lifecycle: TaskLifecycle,
    rate_limit_notice: bool,
}

impl ActivityFeed {
    pub fn new(started_at: Instant) -> Self {
        Self::with_thresholds(
            started_at,
            DEFAULT_IDLE_NOTICE_AFTER,
            DEFAULT_LONG_IDLE_AFTER,
        )
    }

    pub fn with_thresholds(
        started_at: Instant,
        idle_notice_after: Duration,
        long_idle_after: Duration,
    ) -> Self {
        Self {
            started_at,
            last_activity_at: started_at,
            idle_notice_after,
            long_idle_after,
            entries: Vec::new(),
            dropped_older_count: 0,
            had_test_failure: false,
            last_activity_summary: None,
            lifecycle: TaskLifecycle::Working,
            rate_limit_notice: false,
        }
    }

    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    pub fn last_activity_at(&self) -> Instant {
        self.last_activity_at
    }

    pub fn has_activities(&self) -> bool {
        !self.entries.is_empty() || self.dropped_older_count > 0
    }

    pub fn last_activity_summary(&self) -> Option<&str> {
        self.last_activity_summary.as_deref()
    }

    pub fn lifecycle(&self) -> &TaskLifecycle {
        &self.lifecycle
    }

    pub fn set_lifecycle(&mut self, lifecycle: TaskLifecycle) {
        self.lifecycle = lifecycle;
        if !matches!(self.lifecycle, TaskLifecycle::Working) {
            self.rate_limit_notice = false;
        }
    }

    pub fn set_rate_limit_notice(&mut self, active: bool) {
        self.rate_limit_notice = active;
    }

    pub fn is_idle_at(&self, now: Instant) -> bool {
        matches!(self.lifecycle, TaskLifecycle::Working)
            && now.saturating_duration_since(self.last_activity_at) >= self.idle_notice_after
    }

    /// Ingest a real `AgyStreamEvent` at timestamp `now`, sanitizing secrets before storage.
    /// Returns `true` if visible activity state changed.
    pub fn apply_event(
        &mut self,
        event: &AgyStreamEvent,
        now: Instant,
        extra_secrets: &[&str],
    ) -> bool {
        if !matches!(self.lifecycle, TaskLifecycle::Working) {
            return false;
        }

        match event {
            AgyStreamEvent::Init { .. } => {
                // Init confirms subprocess startup; keep feed quiet until real tool activity
                // or idle Still Working threshold is reached.
                false
            }
            AgyStreamEvent::ToolStarted {
                step_index,
                tool_name,
                target,
            } => {
                self.last_activity_at = now;
                self.rate_limit_notice = false;
                let entry =
                    build_activity_entry(*step_index, tool_name, target.as_deref(), extra_secrets);
                self.last_activity_summary = Some(entry_short_label(&entry));
                self.upsert_or_merge_entry(entry);
                true
            }
            AgyStreamEvent::ToolCompleted {
                step_index,
                tool_name,
                target,
                exit_code,
                error,
                ..
            } => {
                self.last_activity_at = now;
                self.rate_limit_notice = false;

                // Ensure an entry exists even if CLI skipped emitting an ACTIVE event.
                if !self
                    .entries
                    .iter()
                    .any(|e| e.last_step_index == *step_index)
                {
                    let entry = build_activity_entry(
                        *step_index,
                        tool_name,
                        target.as_deref(),
                        extra_secrets,
                    );
                    self.last_activity_summary = Some(entry_short_label(&entry));
                    self.upsert_or_merge_entry(entry);
                }

                let outcome = self.compute_tool_outcome(
                    tool_name,
                    target.as_deref(),
                    *exit_code,
                    error.as_deref(),
                    extra_secrets,
                );

                if let Some(existing) = self
                    .entries
                    .iter_mut()
                    .rev()
                    .find(|e| e.last_step_index == *step_index)
                {
                    let changed = existing.outcome != outcome;
                    existing.outcome = outcome;
                    changed
                } else {
                    false
                }
            }
        }
    }

    fn compute_tool_outcome(
        &mut self,
        tool_name: &str,
        raw_target: Option<&str>,
        exit_code: Option<i32>,
        error: Option<&str>,
        extra_secrets: &[&str],
    ) -> ActivityOutcome {
        let is_test_cmd =
            tool_name == "run_command" && raw_target.is_some_and(looks_like_test_command);

        if let Some(err) = error.map(str::trim).filter(|s| !s.is_empty()) {
            let clean_err = truncate_chars(&sanitize_activity_text(err, extra_secrets), 64);
            return ActivityOutcome::Warning(clean_err);
        }

        if let Some(code) = exit_code {
            if code != 0 {
                if is_test_cmd {
                    self.had_test_failure = true;
                    return ActivityOutcome::Warning(format!("Tests failed — exit code {code}"));
                }
                return ActivityOutcome::Warning(format!("Exit code {code}"));
            } else if is_test_cmd && self.had_test_failure {
                self.had_test_failure = false;
                return ActivityOutcome::Success("Tests passed".to_string());
            }
        }

        ActivityOutcome::None
    }

    fn upsert_or_merge_entry(&mut self, incoming: ActivityEntry) {
        // Same CLI step_index: update in place (never duplicate a step).
        if let Some(existing) = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.last_step_index == incoming.last_step_index)
        {
            existing.target = incoming.target;
            existing.verb = incoming.verb;
            return;
        }

        // Consecutive identical activity (with no failure outcome attached): collapse into `(×N)`.
        if let Some(last) = self.entries.last_mut() {
            if last.dedup_key == incoming.dedup_key && last.outcome == ActivityOutcome::None {
                last.count = last.count.saturating_add(1);
                last.last_step_index = incoming.last_step_index;
                return;
            }
        }

        self.entries.push(incoming);
        if self.entries.len() > MAX_STORED_ACTIVITIES {
            let excess = self.entries.len() - MAX_STORED_ACTIVITIES;
            self.entries.drain(0..excess);
            self.dropped_older_count = self.dropped_older_count.saturating_add(excess);
        }
    }

    /// Render the current compact Hermes-style activity feed as clean Telegram Markdown
    /// (converted to escaped HTML by `render_markdown_to_telegram_chunks`).
    /// Returns `None` when nothing should be displayed yet (no tool activity and not yet idle).
    pub fn render_at(&self, now: Instant) -> Option<String> {
        let idle = self.is_idle_at(now);
        let is_terminal = !matches!(self.lifecycle, TaskLifecycle::Working);

        if !self.has_activities() && !idle && !is_terminal {
            return None;
        }

        let mut blocks: Vec<String> = Vec::new();

        let total_entries = self.entries.len();
        let hidden_in_vec = total_entries.saturating_sub(MAX_VISIBLE_ACTIVITIES);
        let total_older = self.dropped_older_count.saturating_add(hidden_in_vec);
        if total_older > 0 {
            blocks.push(format!("_… and {total_older} earlier activities_"));
        }

        let visible_start = total_entries.saturating_sub(MAX_VISIBLE_ACTIVITIES);
        for entry in &self.entries[visible_start..] {
            blocks.push(render_entry(entry));
        }

        match &self.lifecycle {
            TaskLifecycle::Working => {
                if idle {
                    let elapsed = now.saturating_duration_since(self.started_at);
                    let mut idle_block = format!(
                        "⏳ Still working — {}",
                        format_still_working_elapsed(elapsed)
                    );
                    let idle_dur = now.saturating_duration_since(self.last_activity_at);
                    if idle_dur >= self.long_idle_after {
                        if let Some(last_lbl) = &self.last_activity_summary {
                            idle_block.push_str(&format!(
                                "\nLast activity: `{}` ({} ago)",
                                escape_inline_code(last_lbl),
                                format_still_working_elapsed(idle_dur)
                            ));
                        }
                    }
                    blocks.push(idle_block);
                }
                if self.rate_limit_notice {
                    blocks.push(
                        "⚠️ Activity updates are temporarily delayed by Telegram rate limits. The agent is still working."
                            .to_string(),
                    );
                }
            }
            TaskLifecycle::WaitingForApproval => {
                blocks.push(
                    "⏸ **Approval required** — review the command and select Approve or Deny."
                        .to_string(),
                );
            }
            TaskLifecycle::Completed => {
                blocks.push("✅ **Completed**".to_string());
            }
            TaskLifecycle::Failed(reason) => {
                let clean = reason.trim();
                if clean.is_empty() {
                    blocks.push("❌ **Failed**".to_string());
                } else {
                    blocks.push(format!("❌ **Failed** — {clean}"));
                }
            }
            TaskLifecycle::TimedOut {
                duration,
                terminated,
            } => {
                let dur = format_still_working_elapsed(*duration);
                if *terminated {
                    blocks.push(format!("⏱ **Timed out** — {dur} time limit reached"));
                } else {
                    blocks.push(format!(
                        "⏱ **Timed out** ({dur}) — stop signal sent; check process status"
                    ));
                }
            }
            TaskLifecycle::Cancelled => {
                blocks.push("⏹ **Cancelled**".to_string());
            }
        }

        if blocks.is_empty() {
            return None;
        }
        Some(blocks.join("\n\n"))
    }
}

fn render_entry(entry: &ActivityEntry) -> String {
    let repeat_suffix = if entry.count > 1 {
        format!(" (×{})", entry.count)
    } else {
        String::new()
    };

    let mut out = if entry.code_target {
        match &entry.target {
            Some(target) => format!(
                "{} {}{}\n`{}`",
                entry.icon,
                entry.verb,
                repeat_suffix,
                escape_inline_code(target)
            ),
            None => format!("{} {}{}", entry.icon, entry.verb, repeat_suffix),
        }
    } else {
        match &entry.target {
            Some(target) => format!("{} {} {}{}", entry.icon, entry.verb, target, repeat_suffix),
            None => format!("{} {}{}", entry.icon, entry.verb, repeat_suffix),
        }
    };

    match &entry.outcome {
        ActivityOutcome::None => {}
        ActivityOutcome::Warning(msg) => {
            out.push_str(&format!("\n⚠️ {msg}"));
        }
        ActivityOutcome::Success(msg) => {
            out.push_str(&format!("\n✅ {msg}"));
        }
    }

    out
}

fn entry_short_label(entry: &ActivityEntry) -> String {
    match &entry.target {
        Some(t) => {
            if entry.code_target {
                truncate_chars(t, 48)
            } else {
                truncate_chars(&format!("{} {t}", entry.verb), 48)
            }
        }
        None => entry.verb.clone(),
    }
}

fn build_activity_entry(
    step_index: u64,
    tool_name: &str,
    raw_target: Option<&str>,
    extra_secrets: &[&str],
) -> ActivityEntry {
    match tool_name {
        "run_command" => {
            let sanitized_cmd = raw_target
                .map(|c| sanitize_activity_text(c, extra_secrets))
                .filter(|s| !s.is_empty());

            if let Some(archive_name) = sanitized_cmd.as_deref().and_then(extract_archive_target) {
                let target = truncate_chars(&archive_name, MAX_TARGET_PREVIEW_CHARS);
                let dedup_key = format!("archive:{target}");
                return ActivityEntry {
                    dedup_key,
                    last_step_index: step_index,
                    icon: "📦",
                    verb: "Creating archive".to_string(),
                    target: Some(target),
                    code_target: true,
                    count: 1,
                    outcome: ActivityOutcome::None,
                };
            }

            let target = sanitized_cmd
                .map(|c| truncate_chars(&collapse_whitespace(&c), MAX_COMMAND_PREVIEW_CHARS));
            let dedup_key = format!("terminal:{}", target.as_deref().unwrap_or(""));
            ActivityEntry {
                dedup_key,
                last_step_index: step_index,
                icon: "💻",
                verb: "terminal".to_string(),
                target,
                code_target: true,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        "read_file" | "view_file" => {
            let path = raw_target
                .map(|p| format_safe_short_path(p, extra_secrets))
                .filter(|s| !s.is_empty());
            ActivityEntry {
                dedup_key: format!("read:{}", path.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "📖",
                verb: "Reading".to_string(),
                target: path,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        "edit_file"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "sed_file"
        | "notebook_edit" => {
            let path = raw_target
                .map(|p| format_safe_short_path(p, extra_secrets))
                .filter(|s| !s.is_empty());
            ActivityEntry {
                dedup_key: format!("edit:{}", path.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "🔧",
                verb: "Editing".to_string(),
                target: path,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        "write_file" | "write_to_file" => {
            let path = raw_target
                .map(|p| format_safe_short_path(p, extra_secrets))
                .filter(|s| !s.is_empty());
            ActivityEntry {
                dedup_key: format!("write:{}", path.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "📝",
                verb: "Writing".to_string(),
                target: path,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        "grep_search" | "find_by_name" | "list_dir" => {
            let target = raw_target
                .map(|t| {
                    if tool_name == "list_dir" {
                        format_safe_short_path(t, extra_secrets)
                    } else {
                        truncate_chars(
                            &sanitize_activity_text(t, extra_secrets),
                            MAX_TARGET_PREVIEW_CHARS,
                        )
                    }
                })
                .filter(|s| !s.is_empty());
            let verb = if tool_name == "list_dir" {
                "Inspecting"
            } else {
                "Searching"
            };
            ActivityEntry {
                dedup_key: format!("search:{verb}:{}", target.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "🔍",
                verb: verb.to_string(),
                target,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        "search_web" => {
            let target = raw_target
                .map(|q| {
                    truncate_chars(
                        &sanitize_activity_text(q, extra_secrets),
                        MAX_TARGET_PREVIEW_CHARS,
                    )
                })
                .filter(|s| !s.is_empty());
            ActivityEntry {
                dedup_key: format!("web:{}", target.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "🌐",
                verb: "Searching web".to_string(),
                target,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        "read_url_content" | "open_browser_url" => {
            let target = raw_target
                .map(|u| {
                    truncate_chars(
                        &sanitize_activity_text(u, extra_secrets),
                        MAX_TARGET_PREVIEW_CHARS,
                    )
                })
                .filter(|s| !s.is_empty());
            ActivityEntry {
                dedup_key: format!("url:{}", target.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "🌐",
                verb: "Reading URL".to_string(),
                target,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        "invoke_subagent" => {
            let target = raw_target
                .map(|r| {
                    truncate_chars(
                        &sanitize_activity_text(r, extra_secrets),
                        MAX_TARGET_PREVIEW_CHARS,
                    )
                })
                .filter(|s| !s.is_empty());
            ActivityEntry {
                dedup_key: format!("subagent:{}", target.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "🤖",
                verb: "Running subagent".to_string(),
                target,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
        other => {
            let clean_tool = truncate_chars(other, 32);
            let target = raw_target
                .map(|t| {
                    truncate_chars(
                        &sanitize_activity_text(t, extra_secrets),
                        MAX_TARGET_PREVIEW_CHARS,
                    )
                })
                .filter(|s| !s.is_empty());
            ActivityEntry {
                dedup_key: format!("tool:{clean_tool}:{}", target.as_deref().unwrap_or("")),
                last_step_index: step_index,
                icon: "⚙️",
                verb: format!("Running {clean_tool}"),
                target,
                code_target: false,
                count: 1,
                outcome: ActivityOutcome::None,
            }
        }
    }
}

/// Format durations cleanly for the inline `⏳ Still working — ...` indicator:
/// - `< 60s` -> `45s`
/// - `1m..5m` with remainder -> `2m 15s` (or `2m` when exact)
/// - `>= 5m` -> `18m`
/// - `>= 1h` -> `1h 12m`
pub fn format_still_working_elapsed(dur: Duration) -> String {
    let total = dur.as_secs();
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let secs = total % 60;

    if hours > 0 {
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h")
        }
    } else if mins >= 5 {
        format!("{mins}m")
    } else if mins > 0 {
        if secs > 0 {
            format!("{mins}m {secs}s")
        } else {
            format!("{mins}m")
        }
    } else {
        format!("{secs}s")
    }
}

/// Redact sensitive secrets, tokens, passwords, inline env credentials, URL auth,
/// and credential paths BEFORE any truncation occurs.
pub fn sanitize_activity_text(raw: &str, extra_secrets: &[&str]) -> String {
    let mut text = redact_url_credentials(raw);
    text = redact_secret_tokens_and_flags(&text);
    sanitize_output(&text, extra_secrets)
}

fn format_safe_short_path(raw_path: &str, extra_secrets: &[&str]) -> String {
    let sanitized = sanitize_activity_text(raw_path.trim(), extra_secrets);
    if sanitized.is_empty() {
        return String::new();
    }
    if is_sensitive_credential_path(Path::new(&sanitized)) {
        return "[protected path]".to_string();
    }
    shorten_display_path(&sanitized)
}

/// Compact long filesystem paths without losing file identity (e.g.
/// `/root/televity/src/agy.rs` -> `src/agy.rs`).
pub fn shorten_display_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = trimmed
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.is_empty() {
        return trimmed.to_string();
    }
    if parts.len() <= 2 {
        return truncate_chars(&parts.join("/"), MAX_TARGET_PREVIEW_CHARS);
    }
    let tail = format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    truncate_chars(&tail, MAX_TARGET_PREVIEW_CHARS)
}

fn extract_archive_target(cmd: &str) -> Option<String> {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let head = tokens[0].rsplit('/').next().unwrap_or(tokens[0]);
    if head == "zip" {
        return tokens
            .iter()
            .skip(1)
            .find(|t| !t.starts_with('-') && t.ends_with(".zip"))
            .map(|t| shorten_display_path(t.trim_matches(['"', '\''])));
    }
    if head == "tar" {
        let has_create = tokens.iter().skip(1).any(|t| {
            t == &"--create" || (t.starts_with('-') && !t.starts_with("--") && t.contains('c'))
        });
        if !has_create {
            return None;
        }
        for (idx, tok) in tokens.iter().enumerate().skip(1) {
            if (*tok == "-f" || *tok == "--file")
                || (tok.starts_with('-') && !tok.starts_with("--") && tok.ends_with('f'))
            {
                if let Some(next) = tokens.get(idx + 1) {
                    let clean = next.trim_matches(['"', '\'']);
                    if !clean.is_empty() && clean != "-" {
                        return Some(shorten_display_path(clean));
                    }
                }
            }
        }
    }
    None
}

fn looks_like_test_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("cargo test")
        || lower.contains("pytest")
        || lower.contains("npm test")
        || lower.contains("pnpm test")
        || lower.contains("yarn test")
        || lower.contains("go test")
        || lower.contains("vitest")
        || lower.contains("jest")
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn escape_inline_code(s: &str) -> String {
    s.replace('`', "'").replace('\n', " ")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let take = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(take).collect();
    out.push('…');
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix_end = scheme_pos + 3;
        out.push_str(&rest[..prefix_end]);
        rest = &rest[prefix_end..];

        let token_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>'))
            .unwrap_or(rest.len());
        let url_part = &rest[..token_end];
        let authority_end = url_part.find('/').unwrap_or(url_part.len());
        let authority = &url_part[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&url_part[at_pos + 1..]);
        } else {
            out.push_str(url_part);
        }
        rest = &rest[token_end..];
    }
    out.push_str(rest);
    out
}

fn is_secret_key_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASS",
        "API_KEY",
        "APIKEY",
        "AUTH",
        "COOKIE",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "DATABASE_URL",
        "DSN",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn redact_secret_tokens_and_flags(input: &str) -> String {
    let mut result_tokens: Vec<String> = Vec::new();
    let mut redact_next = false;

    for raw_tok in input.split_whitespace() {
        if redact_next {
            result_tokens.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }

        let trimmed_quotes = raw_tok.trim_matches(['"', '\'']);
        let lower = trimmed_quotes.to_ascii_lowercase();

        // Check flags expecting a secret in the next token (e.g. `--password mypass`, `--token xyz`, `-H "Authorization: ..."`)
        if matches!(
            lower.as_str(),
            "--password"
                | "--passwd"
                | "--pass"
                | "--token"
                | "--api-key"
                | "--apikey"
                | "--secret"
                | "--auth"
                | "-p"
        ) {
            result_tokens.push(raw_tok.to_string());
            redact_next = true;
            continue;
        }

        if lower == "-h" || lower == "--header" {
            result_tokens.push(raw_tok.to_string());
            // Next token might be Authorization/Cookie header; inspect on next iteration via key check.
            continue;
        }

        // Redact `Authorization:...` or `Cookie:...` header values
        if lower.starts_with("authorization:")
            || lower.starts_with("cookie:")
            || lower.starts_with("x-api-key:")
        {
            if let Some((hdr, _)) = trimmed_quotes.split_once(':') {
                result_tokens.push(format!("{hdr}:[REDACTED]"));
                continue;
            }
        }

        // Redact `--flag=secret` or `SECRET_KEY=value`
        if let Some((k, _v)) = trimmed_quotes.split_once('=') {
            let clean_key = k.trim_start_matches('-');
            if !clean_key.is_empty() && is_secret_key_name(clean_key) {
                if k.starts_with('-') {
                    result_tokens.push(format!("{k}=[REDACTED]"));
                } else {
                    result_tokens.push("[REDACTED_ENV]".to_string());
                }
                continue;
            }
        }

        // Redact sensitive credential paths mentioned inside commands
        if (trimmed_quotes.starts_with('/') || trimmed_quotes.contains(".env"))
            && is_sensitive_credential_path(Path::new(trimmed_quotes))
        {
            result_tokens.push("[protected path]".to_string());
            continue;
        }

        result_tokens.push(raw_tok.to_string());
    }

    result_tokens.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_identical_activities_truncates_commands_and_avoids_step_counters() {
        let t0 = Instant::now();
        let mut feed = ActivityFeed::new(t0);

        // No activities yet & not idle -> renders None (no premature spam)
        assert!(feed.render_at(t0 + Duration::from_secs(5)).is_none());

        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 1,
                tool_name: "run_command".to_string(),
                target: Some("git status --short".to_string()),
            },
            t0 + Duration::from_secs(1),
            &[],
        );
        feed.apply_event(
            &AgyStreamEvent::ToolCompleted {
                step_index: 1,
                tool_name: "run_command".to_string(),
                target: Some("git status --short".to_string()),
                exit_code: Some(0),
                error: None,
                duration_secs: Some(0.2),
            },
            t0 + Duration::from_secs(2),
            &[],
        );

        // Consecutive identical edits collapse into (×2)
        for step in [2u64, 3u64] {
            feed.apply_event(
                &AgyStreamEvent::ToolStarted {
                    step_index: step,
                    tool_name: "edit_file".to_string(),
                    target: Some("/root/televity/src/agy.rs".to_string()),
                },
                t0 + Duration::from_secs(3),
                &[],
            );
        }

        // Very long command gets neatly truncated
        let long_cmd = "cargo test --release --all-targets -- --nocapture --test-threads=1 some_very_long_filter_name_exceeding_limit";
        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 4,
                tool_name: "run_command".to_string(),
                target: Some(long_cmd.to_string()),
            },
            t0 + Duration::from_secs(4),
            &[],
        );

        let rendered = feed.render_at(t0 + Duration::from_secs(5)).unwrap();
        assert!(rendered.contains("💻 terminal\n`git status --short`"));
        assert!(rendered.contains("🔧 Editing src/agy.rs (×2)"));
        assert!(rendered.contains("…`"));
        assert!(!rendered.contains("Still working"));
        assert!(!rendered.contains("1/"));
        assert!(!rendered.contains('%'));
    }

    #[test]
    fn still_working_appears_only_when_idle_updates_total_elapsed_and_hides_on_new_activity() {
        let t0 = Instant::now();
        let mut feed = ActivityFeed::new(t0);

        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 1,
                tool_name: "run_command".to_string(),
                target: Some("cargo build --release".to_string()),
            },
            t0 + Duration::from_secs(5),
            &[],
        );

        // 20s after last activity -> NOT idle yet
        let active_txt = feed.render_at(t0 + Duration::from_secs(25)).unwrap();
        assert!(!active_txt.contains("Still working"));

        // 35s after last activity (40s total) -> inline Still working appears
        let idle_40s = feed.render_at(t0 + Duration::from_secs(40)).unwrap();
        assert!(idle_40s.contains("⏳ Still working — 40s"));

        // 18m total, 6m idle -> shows total elapsed AND last activity diagnostic
        let idle_18m = feed.render_at(t0 + Duration::from_secs(18 * 60)).unwrap();
        assert!(idle_18m.contains("⏳ Still working — 18m"));
        assert!(idle_18m.contains("Last activity: `cargo build --release`"));

        // New event arrives at 18m 10s -> Still working hides immediately
        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 2,
                tool_name: "read_file".to_string(),
                target: Some("/root/src/Cargo.toml".to_string()),
            },
            t0 + Duration::from_secs(18 * 60 + 10),
            &[],
        );
        let resumed = feed
            .render_at(t0 + Duration::from_secs(18 * 60 + 15))
            .unwrap();
        assert!(!resumed.contains("Still working"));
        assert!(resumed.contains("📖 Reading src/Cargo.toml"));

        // Next idle uses TOTAL elapsed time (20m), NOT reset elapsed time!
        let idle_again = feed.render_at(t0 + Duration::from_secs(20 * 60)).unwrap();
        assert!(idle_again.contains("⏳ Still working — 20m"));
    }

    #[test]
    fn distinguishes_tool_failure_and_recovery_from_task_failure() {
        let t0 = Instant::now();
        let mut feed = ActivityFeed::new(t0);

        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 1,
                tool_name: "run_command".to_string(),
                target: Some("cargo test".to_string()),
            },
            t0 + Duration::from_secs(1),
            &[],
        );
        feed.apply_event(
            &AgyStreamEvent::ToolCompleted {
                step_index: 1,
                tool_name: "run_command".to_string(),
                target: Some("cargo test".to_string()),
                exit_code: Some(101),
                error: None,
                duration_secs: Some(3.0),
            },
            t0 + Duration::from_secs(4),
            &[],
        );

        // Task is STILL Working — not Failed!
        assert_eq!(feed.lifecycle(), &TaskLifecycle::Working);
        let mid = feed.render_at(t0 + Duration::from_secs(5)).unwrap();
        assert!(mid.contains("⚠️ Tests failed — exit code 101"));
        assert!(!mid.contains("❌"));

        // Agent edits code and re-runs cargo test -> passes!
        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 2,
                tool_name: "edit_file".to_string(),
                target: Some("/root/app/src/agy.rs".to_string()),
            },
            t0 + Duration::from_secs(6),
            &[],
        );
        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 3,
                tool_name: "run_command".to_string(),
                target: Some("cargo test".to_string()),
            },
            t0 + Duration::from_secs(7),
            &[],
        );
        feed.apply_event(
            &AgyStreamEvent::ToolCompleted {
                step_index: 3,
                tool_name: "run_command".to_string(),
                target: Some("cargo test".to_string()),
                exit_code: Some(0),
                error: None,
                duration_secs: Some(2.0),
            },
            t0 + Duration::from_secs(9),
            &[],
        );
        feed.set_lifecycle(TaskLifecycle::Completed);

        let final_txt = feed.render_at(t0 + Duration::from_secs(10)).unwrap();
        assert!(final_txt.contains("✅ Tests passed"));
        assert!(final_txt.contains("✅ **Completed**"));
    }

    #[test]
    fn redacts_secrets_tokens_passwords_and_protected_paths_before_truncation() {
        let t0 = Instant::now();
        let mut feed = ActivityFeed::new(t0);
        let bot_token = "123456789:AAH_SUPER_SECRET_BOT_TOKEN_1234567890";

        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 1,
                tool_name: "run_command".to_string(),
                target: Some(format!(
                    "API_KEY=supersecret123 curl -u https://admin:myS3cr3t@api.example.com --token {bot_token} /etc/televity/env"
                )),
            },
            t0 + Duration::from_secs(1),
            &[bot_token],
        );
        feed.apply_event(
            &AgyStreamEvent::ToolStarted {
                step_index: 2,
                tool_name: "read_file".to_string(),
                target: Some("/etc/televity/env".to_string()),
            },
            t0 + Duration::from_secs(2),
            &[bot_token],
        );

        let rendered = feed.render_at(t0 + Duration::from_secs(3)).unwrap();
        assert!(!rendered.contains("supersecret123"));
        assert!(!rendered.contains("myS3cr3t"));
        assert!(!rendered.contains("AAH_SUPER_SECRET"));
        assert!(!rendered.contains("/etc/televity/env"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("📖 Reading [protected path]"));
    }
}
