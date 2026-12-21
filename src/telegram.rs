use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use teloxide::prelude::*;
use teloxide::types::{
    CallbackQuery, ChatAction, ChatId, InlineKeyboardButton, InlineKeyboardMarkup,
    MaybeInaccessibleMessage, Me, MessageId, MessageKind, ParseMode, ThreadId,
};
use teloxide::utils::command::BotCommands;
use teloxide::RequestError;
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::activity::{
    ActivityFeed, TaskLifecycle, DEFAULT_IDLE_NOTICE_AFTER, DEFAULT_LONG_IDLE_AFTER,
};
use crate::admin::{admin_usage_text_for, AdminCommand, AdminExecutor};
use crate::agy::{
    AgyClient, AgyError, AgyStreamEvent, ApprovedTurnGrant, CliDenialSource, DeniedCommandEvent,
};
use crate::approval::{
    assess_cli_command_risk, assess_prompt_with_policy, build_exact_command_approval_rules,
    derive_scoped_allow_rules_for_approved_prompt_with_policy, ApprovalLookupError,
    ApprovalManager, PendingAction, PendingApproval, PromptPolicyDecision,
};
use crate::attachments::{
    augment_prompt_with_outbox_hint, build_incoming_attachment_prompt, build_text_document_prompt,
    classify_document_caption, download_incoming_attachment_for_session,
    ensure_session_attachment_dirs, extract_incoming_attachment, extract_outgoing_attachments,
    is_followup_execute_message, is_photo_extension, read_utf8_text_document,
    send_attachment_with_retry, validate_outgoing_file, DocumentIntent,
    FollowupAttachmentResolution, IncomingKind, OutgoingKind, RecentAttachmentStore,
    SavedAttachment,
};
use crate::config::Config;
use crate::formatting::{
    format_approval_prompt, format_duration_human, format_help, format_models_overview,
    format_pending_approvals, format_status, format_topics_list, format_usage_report,
    format_welcome, format_workspace_info, StatusReport, TELEGRAM_SAFE_CHUNK_CHARS,
};
use crate::markdown_html::{
    render_markdown_to_telegram_chunks, verify_balanced_telegram_html, RenderedTelegramChunk,
};
use crate::security::{
    authorize_request, sanitize_output, validate_project_dir_path, AuthDecision, RateLimiter,
};
use crate::storage::{SessionKey, SessionStore, UserSession};
use crate::tasks::{TaskManager, TaskStartError};

const MAX_TELEGRAM_SEND_ATTEMPTS: usize = 4;
const TYPING_INTERVAL: Duration = Duration::from_secs(4);
const CALLBACK_APPROVE_PREFIX: &str = "approval:approve:";
const CALLBACK_DENY_PREFIX: &str = "approval:deny:";
const CALLBACK_TOPIC_DELETE_PREFIX: &str = "topic:delete:";
/// Official Telegram Bot API allowed topic icon color (0x6FB9F0 blue).
const DEFAULT_TOPIC_ICON_COLOR: u32 = 7_322_096;
const MAX_TOPIC_TITLE_CHARS: usize = 48;

/// Immutable routing target carrying both `chat_id` and optional `message_thread_id`.
/// All outgoing text, typing indicators, inline keyboards, and attachments MUST route
/// through `ReplyTarget` so topic replies never leak into main chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyTarget {
    pub chat_id: ChatId,
    pub thread_id: Option<ThreadId>,
}

impl ReplyTarget {
    pub fn new(chat_id: ChatId, thread_id: Option<ThreadId>) -> Self {
        Self { chat_id, thread_id }
    }

    pub fn from_message(msg: &Message) -> Self {
        Self {
            chat_id: msg.chat.id,
            thread_id: msg.thread_id,
        }
    }

    pub fn raw_thread_id(&self) -> Option<i32> {
        self.thread_id.map(|t| t.0 .0)
    }

    pub fn session_key(&self, user_id: u64) -> SessionKey {
        SessionKey::new(user_id, self.chat_id.0, self.raw_thread_id())
    }
}

// Command arguments are free-form text, including spaces and empty strings.
fn command_text(text: String) -> Result<(String,), teloxide::utils::command::ParseError> {
    Ok((text,))
}

#[derive(BotCommands, Clone, Debug)]
#[command(
    rename_rule = "lowercase",
    parse_with = command_text,
    description = "Televity Commands"
)]
pub enum Command {
    #[command(description = "Welcome message and active VPS context")]
    Start,
    #[command(description = "Show available commands")]
    Help,
    #[command(description = "Show bot, CLI, session, project dir, and admin status")]
    Status,
    #[command(description = "Display or switch between configured models")]
    Model(String),
    #[command(description = "Start a new conversation in this topic (keeps model & dirs)")]
    New,
    #[command(description = "Reset conversation, model, and project dirs in this topic")]
    Reset,
    #[command(description = "Cancel the currently running task in this topic")]
    Cancel,
    #[command(description = "List registered topics/sessions with delete controls")]
    Topics,
    #[command(description = "Create a new Telegram topic (/topic <name>)")]
    Topic(String),
    #[command(description = "Rename the current Telegram topic (/rename <name>)")]
    Rename(String),
    #[command(description = "Archive this session temporarily (keeps history & conversation ID)")]
    Archive,
    #[command(description = "Resume an archived session with its full conversation history")]
    Resume,
    #[command(description = "Delete the current topic session (and Telegram topic if supported)")]
    Delete,
    #[command(description = "Alias for /delete — delete the current topic session")]
    Deletesession,
    #[command(description = "Show active project dir and attached dirs (or switch path)")]
    Workspace(String),
    #[command(description = "Switch active VPS project directory (e.g. /cd /srv/app)")]
    Cd(String),
    #[command(description = "Attach extra project dirs via --add-dir (path|list|remove|clear)")]
    Adddir(String),
    #[command(
        description = "Least-privilege VPS admin (systemd, docker, firewall, config, system)"
    )]
    Admin(String),
    #[command(description = "Explicitly approve a pending risky action (/approve <id>)")]
    Approve(String),
    #[command(description = "Reject a pending risky action (/deny <id>)")]
    Deny(String),
    #[command(description = "List pending approval requests for this topic")]
    Approvals,
    #[command(description = "Send a VPS file back to Telegram (/send <path> [caption])")]
    Send(String),
    #[command(description = "Show Antigravity quota and token usage")]
    Usage,
}

/// Timing controls for the Hermes-style live activity preview and inline Still Working timer.
#[derive(Debug, Clone, Copy)]
pub struct LiveProgressConfig {
    /// Minimum interval between normal activity edits (3–5s in production).
    pub edit_min_interval: Duration,
    /// Idle time without new CLI events before showing inline `⏳ Still working`.
    pub idle_notice_after: Duration,
    /// Interval between subsequent `⏳ Still working` duration updates (30–60s in production).
    pub idle_update_interval: Duration,
    /// Idle time before appending `Last activity: ... (Nm ago)`.
    pub long_idle_after: Duration,
}

impl Default for LiveProgressConfig {
    fn default() -> Self {
        Self {
            edit_min_interval: Duration::from_secs(4),
            idle_notice_after: DEFAULT_IDLE_NOTICE_AFTER,
            idle_update_interval: Duration::from_secs(45),
            long_idle_after: DEFAULT_LONG_IDLE_AFTER,
        }
    }
}

pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<SessionStore>,
    pub agy: Arc<AgyClient>,
    pub admin: Arc<AdminExecutor>,
    pub approvals: Arc<ApprovalManager>,
    pub tasks: Arc<TaskManager>,
    pub recent_attachments: Arc<RecentAttachmentStore>,
    pub rate_limiter: Arc<RateLimiter>,
    pub started_at: Instant,
    pub progress_config: LiveProgressConfig,
}

/// Top-level message handler invoked for every incoming Telegram message.
pub async fn handle_message(
    bot: Bot,
    msg: Message,
    me: Me,
    state: Arc<AppState>,
) -> ResponseResult<()> {
    let target = ReplyTarget::from_message(&msg);
    let is_private = msg.chat.is_private();
    let user_id = msg.from.as_ref().map(|u| u.id.0);

    // 0. Quietly ignore Telegram's echo of our own `createForumTopic` service message
    //    (`from.id == me.id`). Never bypass auth for non-service messages or arbitrary users.
    if msg.forum_topic_created().is_some() && msg.from.as_ref().is_some_and(|u| u.id == me.id) {
        info!(
            bot_id = me.id.0,
            chat_id = target.chat_id.0,
            thread_id = ?target.raw_thread_id(),
            "Ignored bot-originated forum_topic_created service message"
        );
        return Ok(());
    }

    // 1. Strict security gate BEFORE downloading attachments, touching Antigravity,
    //    admin helper, or any session state.
    let authorized_uid = match authorize_request(
        is_private,
        target.chat_id.0,
        user_id,
        &state.config.allowed_user_ids,
    ) {
        AuthDecision::Allowed { user_id } => user_id,
        AuthDecision::RejectedNonPrivateChat { chat_id } => {
            warn!(chat_id, "Ignored message from non-private chat");
            return Ok(());
        }
        AuthDecision::RejectedMissingSender { chat_id } => {
            warn!(chat_id, "Ignored message with missing sender information");
            return Ok(());
        }
        AuthDecision::RejectedUnauthorizedUser {
            user_id,
            chat_id: rejected_chat_id,
        } => {
            warn!(
                user_id,
                chat_id = rejected_chat_id,
                thread_id = ?target.raw_thread_id(),
                "Rejected unauthorized Telegram user before invoking Antigravity"
            );
            send_text_with_retry(
                &bot,
                target,
                "Access denied. This is a private personal VPS administration bot.",
                state.config.telegram_bot_token.expose(),
            )
            .await;
            return Ok(());
        }
    };

    let session_key = target.session_key(authorized_uid);

    // Safe update metadata diagnostics (NEVER logs private message content, captions, or tokens).
    info!(
        user_id = authorized_uid,
        chat_id = target.chat_id.0,
        thread_id = ?target.raw_thread_id(),
        is_topic_message = msg.is_topic_message,
        kind = message_kind_label(&msg),
        has_text = msg.text().is_some(),
        has_document = msg.document().is_some(),
        has_caption = msg.caption().is_some(),
        "Received authorized Telegram update"
    );

    // 1a. Handle Telegram Topic service messages cleanly so they NEVER trigger
    //     "unsupported message type" and so topic names stay synchronized.
    if handle_topic_service_message(&msg, session_key, &state).await {
        return Ok(());
    }

    // 1b. Handle incoming Telegram attachments (documents, photos, audio, voice, video)
    //     BEFORE checking `msg.text()`, because Telegram carries captions on `msg.caption()`
    //     while `msg.text()` is `None` for all media/document messages.
    if let Some(att_meta) = extract_incoming_attachment(&msg) {
        handle_incoming_attachment_message(bot, target, authorized_uid, &msg, att_meta, state)
            .await;
        return Ok(());
    }

    // 1c. Reject genuinely unsupported non-text update kinds (stickers, contacts, locations, etc.)
    //     back to the SAME thread (`target`), never leaking into main chat.
    let Some(raw_text) = msg.text() else {
        send_text_with_retry(
            &bot,
            target,
            "This message type is not supported yet. Send text, a command, document, photo, audio, voice message, or video.",
            state.config.telegram_bot_token.expose(),
        )
        .await;
        return Ok(());
    };

    let text = raw_text.trim();
    if text.is_empty() {
        return Ok(());
    }

    let bot_username = me.username();

    // 2. Parse built-in commands first. `/cancel` always bypasses rate limiting.
    if let Ok(cmd) = Command::parse(text, bot_username) {
        if !matches!(cmd, Command::Cancel) {
            if let Err(wait) = state.rate_limiter.check_and_record(authorized_uid) {
                send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "Rate limit reached. Please wait {} before sending another request.",
                        format_duration_human(wait)
                    ),
                    state.config.telegram_bot_token.expose(),
                )
                .await;
                return Ok(());
            }
        }

        handle_command(bot, target, authorized_uid, cmd, state).await;
        return Ok(());
    }

    // Catch unknown slash commands (e.g. typo `/modle`) instead of sending them to the AI.
    if looks_like_bot_command(text) {
        send_text_with_retry(
            &bot,
            target,
            "Unknown command. Use /help to see the list of supported commands.",
            state.config.telegram_bot_token.expose(),
        )
        .await;
        return Ok(());
    }

    // 3. Rate-limit regular prompts.
    if let Err(wait) = state.rate_limiter.check_and_record(authorized_uid) {
        send_text_with_retry(
            &bot,
            target,
            &format!(
                "Rate limit reached. Please wait {} before sending another prompt.",
                format_duration_human(wait)
            ),
            state.config.telegram_bot_token.expose(),
        )
        .await;
        return Ok(());
    }

    // 3b. Check if this standalone text message is a follow-up execution command
    //     (e.g. `"jalankan"` or `"jalankan spec.md"`) referencing a document uploaded earlier
    //     in THIS EXACT topic (`session_key`). Never resolves attachments from another topic.
    if is_followup_execute_message(text) {
        match state
            .recent_attachments
            .resolve_for_followup(session_key, text)
        {
            FollowupAttachmentResolution::Resolved(saved) => {
                dispatch_saved_attachment(
                    bot,
                    target,
                    authorized_uid,
                    saved,
                    DocumentIntent::ExecuteDocument(text.to_string()),
                    state,
                )
                .await;
                return Ok(());
            }
            FollowupAttachmentResolution::Ambiguous(names) => {
                let list = names
                    .iter()
                    .map(|n| format!("• {n}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "Several recent attachments in this topic have not been run yet:\n{list}\n\n\
                         Specify the filename (for example: `run {}`).",
                        names.first().map(String::as_str).unwrap_or("file.md")
                    ),
                    state.config.telegram_bot_token.expose(),
                )
                .await;
                return Ok(());
            }
            FollowupAttachmentResolution::NoneAvailable => {}
        }
    }

    // 4. Risk gate: require explicit `/approve <id>` for risky natural-language prompts
    //    (data deletion, firewall changes, credential management, protected service disruption).
    let session = state.store.get_or_default_for(session_key).await;
    if session.is_archived() {
        send_text_with_retry(
            &bot,
            target,
            &format!(
                "Session **{}** is currently **Archived** (history, Telegram thread, and Conversation ID `{}` are preserved).\n\
                 Send `/resume` to reopen this session before continuing.",
                session.display_topic_name(),
                session.conversation_id.as_deref().unwrap_or("none")
            ),
            state.config.telegram_bot_token.expose(),
        )
        .await;
        return Ok(());
    }
    let working_dir = resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
    let extra_dirs = session.extra_dirs.clone();

    match assess_prompt_with_policy(
        text,
        state.config.approval_policy,
        &state.config.custom_approval_rules,
        &state.config.protected_services,
    ) {
        PromptPolicyDecision::Block { reasons } => {
            warn!(
                event = "bridge_policy_blocked",
                user_id = authorized_uid,
                chat_id = target.chat_id.0,
                thread_id = ?target.raw_thread_id(),
                policy = %state.config.approval_policy.as_str(),
                reasons = %reasons.join(" | "),
                "Blocked Antigravity prompt by protected service or deny policy"
            );
            send_text_with_retry(
                &bot,
                target,
                &format!(
                    "⛔ **Action blocked by security policy ({})**\n{}\n\n\
                     Protected services (`protected_services`) and Blocked Actions rules cannot be modified or bypassed with a standard approval.",
                    state.config.approval_policy.label(),
                    reasons
                        .iter()
                        .map(|r| format!("• {r}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
                state.config.telegram_bot_token.expose(),
            )
            .await;
            return Ok(());
        }
        PromptPolicyDecision::RequireApproval(risk) => {
            let pending = state.approvals.create_in_thread(
                session_key,
                risk,
                PendingAction::Prompt {
                    prompt: text.to_string(),
                    working_dir,
                    extra_dirs,
                },
            );
            info!(
                event = "bridge_approval_required",
                user_id = authorized_uid,
                chat_id = target.chat_id.0,
                thread_id = ?target.raw_thread_id(),
                approval_id = %pending.id,
                risk = %pending.risk.categories_summary(),
                "Paused risky Antigravity prompt pending explicit Telegram bridge approval"
            );
            let msg_text = format_approval_prompt(&pending);
            let keyboard = build_approval_keyboard(&pending.id);
            send_text_with_keyboard_retry(
                &bot,
                target,
                &msg_text,
                keyboard,
                state.config.telegram_bot_token.expose(),
            )
            .await;
            return Ok(());
        }
        PromptPolicyDecision::Allow => {}
    }

    // 5. Auto-name new topic on first message if its name is still generic/default.
    maybe_auto_name_topic(&bot, target, session_key, text, &state).await;

    // 6. Pass normal message to Antigravity in a background task so `/cancel` and `/status`
    //    remain immediately responsive even during long-running turns.
    dispatch_prompt(
        bot,
        target,
        authorized_uid,
        text.to_string(),
        working_dir,
        extra_dirs,
        state,
    )
    .await;
    Ok(())
}

/// Handle Telegram forum/private-topic lifecycle service messages cleanly.
/// Returns `true` if the update was a handled service message that requires no further routing.
async fn handle_topic_service_message(
    msg: &Message,
    session_key: SessionKey,
    state: &AppState,
) -> bool {
    if let Some(created) = msg.forum_topic_created() {
        let raw_name = created.name.trim();
        let is_manual = !is_generic_topic_name(Some(raw_name));
        info!(
            user_id = session_key.user_id,
            chat_id = session_key.chat_id,
            thread_id = ?session_key.thread_id,
            manual_name = is_manual,
            "Recorded forum_topic_created service message"
        );
        if session_key.is_topic() && !raw_name.is_empty() {
            if let Err(err) = state
                .store
                .set_topic_name_for(session_key, raw_name.to_string(), is_manual)
                .await
            {
                warn!(
                    user_id = session_key.user_id,
                    thread_id = ?session_key.thread_id,
                    error = %err,
                    "Failed persisting topic name from forum_topic_created"
                );
            }
        }
        return true;
    }

    if let Some(edited) = msg.forum_topic_edited() {
        if let Some(new_name) = edited
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            info!(
                user_id = session_key.user_id,
                chat_id = session_key.chat_id,
                thread_id = ?session_key.thread_id,
                "Recorded manual topic rename from forum_topic_edited"
            );
            if session_key.is_topic() {
                let _ = state
                    .store
                    .set_topic_name_for(session_key, new_name.to_string(), true)
                    .await;
            }
        }
        return true;
    }

    msg.forum_topic_closed().is_some()
        || msg.forum_topic_reopened().is_some()
        || msg.general_forum_topic_hidden().is_some()
        || msg.general_forum_topic_unhidden().is_some()
        || matches!(msg.kind, MessageKind::Pinned(_))
}

/// Safe label for `MessageKind` used strictly in diagnostic logs (never leaks user content).
fn message_kind_label(msg: &Message) -> &'static str {
    if msg.forum_topic_created().is_some() {
        return "forum_topic_created";
    }
    if msg.forum_topic_edited().is_some() {
        return "forum_topic_edited";
    }
    if msg.forum_topic_closed().is_some() {
        return "forum_topic_closed";
    }
    if msg.forum_topic_reopened().is_some() {
        return "forum_topic_reopened";
    }
    if msg.document().is_some() {
        return "document";
    }
    if msg.photo().is_some() {
        return "photo";
    }
    if msg.audio().is_some() {
        return "audio";
    }
    if msg.voice().is_some() {
        return "voice";
    }
    if msg.video().is_some() {
        return "video";
    }
    if msg.video_note().is_some() {
        return "video_note";
    }
    if msg.text().is_some() {
        return "text";
    }
    match &msg.kind {
        MessageKind::Pinned(_) => "pinned",
        MessageKind::Empty {} => "empty",
        _ => "other",
    }
}

async fn handle_incoming_attachment_message(
    bot: Bot,
    target: ReplyTarget,
    authorized_uid: u64,
    msg: &Message,
    att_meta: crate::attachments::IncomingAttachmentMeta,
    state: Arc<AppState>,
) {
    let token = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(authorized_uid);

    if let Err(wait) = state.rate_limiter.check_and_record(authorized_uid) {
        send_text_with_retry(
            &bot,
            target,
            &format!(
                "Rate limit reached. Please wait {} before sending another attachment.",
                format_duration_human(wait)
            ),
            token,
        )
        .await;
        return;
    }

    let saved = match download_incoming_attachment_for_session(
        &bot,
        &state.config.data_dir,
        session_key,
        &att_meta,
        token,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            warn!(
                user_id = authorized_uid,
                chat_id = target.chat_id.0,
                thread_id = ?target.raw_thread_id(),
                error = %err,
                "Failed downloading incoming Telegram attachment"
            );
            send_text_with_retry(
                &bot,
                target,
                &format!("Could not download attachment from Telegram: {err}"),
                token,
            )
            .await;
            return;
        }
    };

    let raw_caption = msg.caption().map(str::trim).filter(|s| !s.is_empty());

    // For Telegram documents (`.md`, `.markdown`, `.txt`, or general files):
    // - Without caption: store cleanly in this topic's session inbox & confirm without auto-executing.
    // - With caption (e.g. `run`, `jalankan`, `summarize`, or freeform): process in this topic's session.
    if saved.kind == IncomingKind::Document {
        let intent = classify_document_caption(raw_caption);
        if matches!(intent, DocumentIntent::StoreOnly) {
            if saved.is_text_document {
                if let Err(err) = read_utf8_text_document(&saved.saved_path, &saved.original_name) {
                    warn!(
                        user_id = authorized_uid,
                        thread_id = ?target.raw_thread_id(),
                        error = %err,
                        "Uploaded document candidate failed UTF-8 text validation"
                    );
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!(
                            "Attachment '{}' was saved ({} bytes), but could not be read as a UTF-8 text document: {err}",
                            saved.original_name, saved.file_size
                        ),
                        token,
                    )
                    .await;
                    return;
                }
            }

            state.recent_attachments.record(session_key, saved.clone());
            let kind_note = if saved.is_text_document {
                "text/Markdown document"
            } else {
                "document"
            };
            send_text_with_retry(
                &bot,
                target,
                &format!(
                    "Saved {kind_note} '{}' ({} bytes) for this session.\n\
                     It was not executed automatically. Send `run` (or `jalankan`) to run tasks from the document, or reply with your instruction.",
                    saved.original_name, saved.file_size
                ),
                token,
            )
            .await;
            return;
        }

        dispatch_saved_attachment(bot, target, authorized_uid, saved, intent, state).await;
        return;
    }

    // Photos, audio, voice, video: dispatch directly with optional caption in the same topic.
    let intent = match raw_caption {
        Some(c) => DocumentIntent::FollowCaption(c.to_string()),
        None => DocumentIntent::StoreOnly,
    };
    dispatch_saved_attachment(bot, target, authorized_uid, saved, intent, state).await;
}

async fn dispatch_saved_attachment(
    bot: Bot,
    target: ReplyTarget,
    authorized_uid: u64,
    saved: SavedAttachment,
    intent: DocumentIntent,
    state: Arc<AppState>,
) {
    let token = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(authorized_uid);

    let (prompt, caption_for_risk, title_seed) = if saved.is_text_document {
        let loaded = match read_utf8_text_document(&saved.saved_path, &saved.original_name) {
            Ok(doc) => doc,
            Err(err) => {
                warn!(
                    user_id = authorized_uid,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    error = %err,
                    "Rejected unreadable/binary text document"
                );
                send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "Could not process document '{}': {err}",
                        saved.original_name
                    ),
                    token,
                )
                .await;
                return;
            }
        };

        let seed = extract_markdown_title_seed(&loaded.content, &saved.original_name);
        let cap_risk = match &intent {
            DocumentIntent::ExecuteDocument(c) | DocumentIntent::FollowCaption(c) => {
                Some(c.as_str())
            }
            DocumentIntent::StoreOnly => None,
        };
        let built = build_text_document_prompt(&saved, &loaded, &intent);
        (built, cap_risk.map(str::to_string), seed)
    } else {
        let cap_opt = match &intent {
            DocumentIntent::ExecuteDocument(c) | DocumentIntent::FollowCaption(c) => {
                Some(c.as_str())
            }
            DocumentIntent::StoreOnly => None,
        };
        let seed = cap_opt
            .map(str::to_string)
            .unwrap_or_else(|| saved.original_name.clone());
        let built = build_incoming_attachment_prompt(&saved, cap_opt);
        (built, cap_opt.map(str::to_string), seed)
    };

    let session = state.store.get_or_default_for(session_key).await;
    if session.is_archived() {
        send_text_with_retry(
            &bot,
            target,
            &format!(
                "Session **{}** is currently **Archived** (history, Telegram thread, and Conversation ID `{}` are preserved).\n\
                 Send `/resume` to reopen this session before continuing.",
                session.display_topic_name(),
                session.conversation_id.as_deref().unwrap_or("none")
            ),
            state.config.telegram_bot_token.expose(),
        )
        .await;
        return;
    }
    let working_dir = resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
    let extra_dirs = session.extra_dirs.clone();

    // Enforce explicit approval or hard block if the user's caption requests risky/blocked operations.
    if let Some(cap_text) = caption_for_risk.as_deref() {
        match assess_prompt_with_policy(
            cap_text,
            state.config.approval_policy,
            &state.config.custom_approval_rules,
            &state.config.protected_services,
        ) {
            PromptPolicyDecision::Block { reasons } => {
                send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "⛔ **Action blocked by security policy ({})**\n{}",
                        state.config.approval_policy.label(),
                        reasons
                            .iter()
                            .map(|r| format!("• {r}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    ),
                    token,
                )
                .await;
                return;
            }
            PromptPolicyDecision::RequireApproval(risk) => {
                let pending = state.approvals.create_in_thread(
                    session_key,
                    risk,
                    PendingAction::Prompt {
                        prompt,
                        working_dir,
                        extra_dirs,
                    },
                );
                info!(
                    event = "bridge_approval_required",
                    user_id = authorized_uid,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    approval_id = %pending.id,
                    risk = %pending.risk.categories_summary(),
                    "Paused risky attachment prompt pending explicit Telegram bridge approval"
                );
                let msg_text = format_approval_prompt(&pending);
                let keyboard = build_approval_keyboard(&pending.id);
                send_text_with_keyboard_retry(&bot, target, &msg_text, keyboard, token).await;
                return;
            }
            PromptPolicyDecision::Allow => {}
        }
    }

    maybe_auto_name_topic(&bot, target, session_key, &title_seed, &state).await;

    dispatch_prompt(
        bot,
        target,
        authorized_uid,
        prompt,
        working_dir,
        extra_dirs,
        state,
    )
    .await;
}

async fn handle_command(
    bot: Bot,
    target: ReplyTarget,
    user_id: u64,
    cmd: Command,
    state: Arc<AppState>,
) {
    let token = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(user_id);

    match cmd {
        Command::Start => {
            let session = state.store.get_or_default_for(session_key).await;
            let active_dir = resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
            let reply = format_welcome(
                &session.model,
                &active_dir,
                &session.extra_dirs,
                state.agy.sandbox_config(),
                state.config.approval_policy,
            );
            send_text_with_retry(&bot, target, &reply, token).await;
        }
        Command::Help => {
            send_text_with_retry(&bot, target, &format_help(), token).await;
        }
        Command::Status => {
            let session = state.store.get_or_default_for(session_key).await;
            let active_dir = resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
            let version_res = state.agy.version().await;
            let version_view = match &version_res {
                Ok(v) => Ok(v.as_str()),
                Err(e) => Err(sanitize_output(&e.to_string(), &[token])),
            };
            let running = state.tasks.session_task_status(session_key);
            let running_ref = running.as_ref().map(|(d, m)| (*d, m.as_str()));

            let reply = format_status(&StatusReport {
                uptime: state.started_at.elapsed(),
                agy_bin: state.agy.agy_bin(),
                agy_version: version_view.as_deref().map_err(|s| s.as_str()),
                sandbox_config: state.agy.sandbox_config(),
                permission_mode: state.config.approval_policy,
                task_timeout: state.config.task_timeout,
                session: &session,
                running_task: running_ref,
                active_global_tasks: state.tasks.active_count(),
                max_concurrent: state.config.max_concurrent_tasks,
                active_working_dir: &active_dir,
                extra_dirs: &session.extra_dirs,
                admin_helper_bin: state.admin.helper_bin(),
                admin_helper_ready: state.admin.helper_available(),
                protected_services: &state.config.protected_services,
                pending_approvals: state.approvals.count_for_session(session_key),
            });
            send_text_with_retry(&bot, target, &reply, token).await;
        }
        Command::Model(arg) => {
            let trimmed = arg.trim();
            if trimmed.is_empty() {
                let session = state.store.get_or_default_for(session_key).await;
                let cli_models = state.agy.list_models().await.ok();
                let reply = format_models_overview(
                    &session.model,
                    &state.config.available_models,
                    cli_models.as_deref(),
                );
                send_text_with_retry(&bot, target, &reply, token).await;
                return;
            }

            if state.tasks.session_task_status(session_key).is_some() {
                send_text_with_retry(
                    &bot,
                    target,
                    "A task is currently running in this topic. Wait for it to finish or run /cancel before switching models.",
                    token,
                )
                .await;
                return;
            }

            let Some(resolved) = state.config.resolve_model_choice(trimmed) else {
                let list = state.config.available_models.join(", ");
                let example = state
                    .config
                    .available_models
                    .first()
                    .map(|m| format!("Example: `/model {m}`"))
                    .unwrap_or_else(|| "Example: `/model <model_id>`".to_string());
                send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "Model '{trimmed}' is not in the configured model list.\n\
                         Configured models: {list}\n\
                         {example}"
                    ),
                    token,
                )
                .await;
                return;
            };

            match state
                .store
                .set_model_for(session_key, resolved.to_string())
                .await
            {
                Ok(updated) => {
                    info!(
                        user_id,
                        thread_id = ?target.raw_thread_id(),
                        model = %updated.model,
                        "Switched active model for session"
                    );
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!(
                            "Active model switched to: {} (scoped to {})\nYour conversation context has been preserved.",
                            updated.model,
                            updated.display_topic_name()
                        ),
                        token,
                    )
                    .await;
                }
                Err(err) => {
                    error!(user_id, error = %err, "Failed to persist model change");
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!("Failed to save model selection: {err}"),
                        token,
                    )
                    .await;
                }
            }
        }
        Command::New => {
            if state.tasks.session_task_status(session_key).is_some() {
                send_text_with_retry(
                    &bot,
                    target,
                    "Cannot start a new conversation while a task is running in this topic. Use /cancel first.",
                    token,
                )
                .await;
                return;
            }
            match state.store.start_new_conversation_for(session_key).await {
                Ok(prev) => {
                    let session = state.store.get_or_default_for(session_key).await;
                    let active_dir =
                        resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
                    let note = match prev {
                        Some(id) => format!("Previous conversation ({id}) detached."),
                        None => "No previous conversation was active in this topic.".to_string(),
                    };
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!(
                            "Started a new conversation in {}.\n{note}\nActive model: {}\nActive project dir: {}",
                            session.display_topic_name(),
                            session.model,
                            active_dir.display()
                        ),
                        token,
                    )
                    .await;
                }
                Err(err) => {
                    error!(user_id, error = %err, "Failed to start new conversation");
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!("Failed to start a new conversation: {err}"),
                        token,
                    )
                    .await;
                }
            }
        }
        Command::Reset => {
            if state.tasks.session_task_status(session_key).is_some() {
                send_text_with_retry(
                    &bot,
                    target,
                    "Cannot reset conversation context while a task is running in this topic. Use /cancel first.",
                    token,
                )
                .await;
                return;
            }
            state.recent_attachments.clear_session(session_key);
            match state.store.reset_session_for(session_key).await {
                Ok(_) => {
                    let label = session_key.display_label();
                    info!(
                        user_id,
                        thread_id = ?target.raw_thread_id(),
                        "Reset conversation context and project directory overrides for session"
                    );
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!(
                            "Conversation context has been reset for {label} (other topics untouched).\n\
                             Default model restored: {}\n\
                             Default project dir restored: {}",
                            state.config.default_model,
                            state.agy.workspace_dir().display()
                        ),
                        token,
                    )
                    .await;
                }
                Err(err) => {
                    error!(user_id, error = %err, "Failed to reset session");
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!("Failed to reset conversation context: {err}"),
                        token,
                    )
                    .await;
                }
            }
        }
        Command::Cancel => match state.tasks.cancel_session(session_key) {
            Some(elapsed) => {
                info!(
                    user_id,
                    thread_id = ?target.raw_thread_id(),
                    elapsed_secs = elapsed.as_secs(),
                    "User requested cancellation of active Antigravity task in session"
                );
                send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "Cancellation requested for the running task in {} (ran for {}). Stopping Antigravity cleanly...",
                        session_key.display_label(),
                        format_duration_human(elapsed)
                    ),
                    token,
                )
                .await;
            }
            None => {
                send_text_with_retry(
                    &bot,
                    target,
                    "There is no currently running task in this topic to cancel.",
                    token,
                )
                .await;
            }
        },
        Command::Topics => {
            let sessions = state
                .store
                .list_sessions_for_user(user_id, target.chat_id.0)
                .await;
            let running = state
                .tasks
                .running_threads_for_user(user_id, target.chat_id.0);
            let reply = format_topics_list(&sessions, target.raw_thread_id(), &running);
            let keyboard = build_topics_delete_keyboard(&sessions);
            if let Some(kb) = keyboard {
                send_text_with_keyboard_retry(&bot, target, &reply, kb, token).await;
            } else {
                send_text_with_retry(&bot, target, &reply, token).await;
            }
        }
        Command::Topic(arg) => {
            handle_create_topic(&bot, target, user_id, arg.trim(), &state).await;
        }
        Command::Rename(arg) => {
            handle_rename_topic(&bot, target, user_id, arg.trim(), &state).await;
        }
        Command::Archive => {
            if state.tasks.session_task_status(session_key).is_some() {
                send_text_with_retry(
                    &bot,
                    target,
                    "A task is still running in this session. Wait for it to finish or run `/cancel` before archiving with `/archive`.",
                    token,
                )
                .await;
                return;
            }
            match state.store.archive_session_for(session_key).await {
                Ok(archived) => {
                    info!(
                        user_id,
                        chat_id = target.chat_id.0,
                        thread_id = ?target.raw_thread_id(),
                        conversation_id = ?archived.conversation_id,
                        "Archived session (preserving conversation history and Telegram thread)"
                    );
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!(
                            "Session **{}** has been archived (`Archived`).\n\
                             History, Telegram thread, model (`{}`), and Conversation ID (`{}`) are preserved — unlike `/delete`.\n\
                             Send `/resume` anytime to continue this session.",
                            archived.display_topic_name(),
                            archived.model,
                            archived.conversation_id.as_deref().unwrap_or("none")
                        ),
                        token,
                    )
                    .await;
                }
                Err(err) => {
                    error!(user_id, error = %err, "Failed to archive session");
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!("Could not archive session: {err}"),
                        token,
                    )
                    .await;
                }
            }
        }
        Command::Resume => match state.store.resume_session_for(session_key).await {
            Ok((resumed, was_archived)) => {
                info!(
                    user_id,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    was_archived,
                    conversation_id = ?resumed.conversation_id,
                    "Resumed session"
                );
                let note = if was_archived {
                    format!(
                        "Session **{}** is now active again (`Active`).\n\
                         Conversation ID (`{}`), model (`{}`), and previous context are intact. You can continue sending messages.",
                        resumed.display_topic_name(),
                        resumed.conversation_id.as_deref().unwrap_or("none"),
                        resumed.model
                    )
                } else {
                    format!(
                        "Session **{}** is already `Active` (Conversation ID: `{}`).",
                        resumed.display_topic_name(),
                        resumed.conversation_id.as_deref().unwrap_or("none")
                    )
                };
                send_text_with_retry(&bot, target, &note, token).await;
            }
            Err(err) => {
                error!(user_id, error = %err, "Failed to resume session");
                send_text_with_retry(
                    &bot,
                    target,
                    &format!("Could not resume session: {err}"),
                    token,
                )
                .await;
            }
        },
        Command::Delete | Command::Deletesession => {
            handle_delete_current_topic(&bot, target, user_id, &state).await;
        }
        Command::Workspace(arg) => {
            let trimmed = arg.trim();
            if trimmed.is_empty() {
                let session = state.store.get_or_default_for(session_key).await;
                let active_dir =
                    resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
                let reply = format_workspace_info(
                    &active_dir,
                    &session.extra_dirs,
                    &state.config.allowed_project_roots,
                    state.agy.sandbox_config(),
                    state.config.approval_policy,
                );
                send_text_with_retry(&bot, target, &reply, token).await;
            } else {
                handle_cd(&bot, target, user_id, trimmed, &state).await;
            }
        }
        Command::Cd(arg) => {
            let trimmed = arg.trim();
            if trimmed.is_empty() {
                let session = state.store.get_or_default_for(session_key).await;
                let active_dir =
                    resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
                send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "Active project directory ({}): `{}`\n\n\
                         **Usage:** `/cd /path/to/project`\n\
                         Example: `/cd /srv/app`",
                        session.display_topic_name(),
                        active_dir.display()
                    ),
                    token,
                )
                .await;
            } else {
                handle_cd(&bot, target, user_id, trimmed, &state).await;
            }
        }
        Command::Adddir(arg) => {
            handle_adddir(&bot, target, user_id, arg.trim(), &state).await;
        }
        Command::Admin(arg) => {
            handle_admin(&bot, target, user_id, arg.trim(), &state).await;
        }
        Command::Approve(arg) => {
            handle_approve(bot, target, user_id, arg.trim(), state).await;
        }
        Command::Deny(arg) => {
            handle_deny(&bot, target, user_id, arg.trim(), &state).await;
        }
        Command::Approvals => {
            let list = state.approvals.list_for_session(session_key);
            let reply = format_pending_approvals(&list);
            if list.is_empty() {
                send_text_with_retry(&bot, target, &reply, token).await;
            } else {
                let keyboard = build_pending_approvals_keyboard(&list);
                send_text_with_keyboard_retry(&bot, target, &reply, keyboard, token).await;
            }
        }
        Command::Send(arg) => {
            handle_send_file(&bot, target, user_id, arg.trim(), &state).await;
        }
        Command::Usage => {
            let session = state.store.get_or_default_for(session_key).await;
            let usage_res = state.agy.get_usage().await;
            let reply = match &usage_res {
                Ok(lines) => format_usage_report(Ok(lines.as_slice()), &session),
                Err(err) => {
                    let msg = sanitize_output(&err.user_friendly_message(), &[token]);
                    format_usage_report(Err(&msg), &session)
                }
            };
            send_text_with_retry(&bot, target, &reply, token).await;
        }
    }
}

async fn handle_create_topic(
    bot: &Bot,
    origin_target: ReplyTarget,
    user_id: u64,
    raw_name: &str,
    state: &AppState,
) {
    let token = state.config.telegram_bot_token.expose();
    let title = sanitize_topic_title(raw_name);
    if title.is_empty() {
        send_text_with_retry(
            bot,
            origin_target,
            "⚠️ **Incomplete command**\n\nUsage: `/topic Topic Name`\nExample: `/topic GPU Dashboard`",
            token,
        )
        .await;
        return;
    }

    // Call official `createForumTopic` directly via JSON omitting optional `icon_custom_emoji_id`
    // (teloxide-core 0.10.1 forces sending empty `icon_custom_emoji_id: ""`).
    let api_base = bot.api_url();
    let create_url = format!(
        "{}/bot{}/createForumTopic",
        api_base.as_str().trim_end_matches('/'),
        bot.token()
    );
    let payload = serde_json::json!({
        "chat_id": origin_target.chat_id.0,
        "name": title,
        "icon_color": DEFAULT_TOPIC_ICON_COLOR,
    });

    let created_res: Result<(i32, String), String> = match bot
        .client()
        .post(&create_url)
        .json(&payload)
        .timeout(Duration::from_secs(20))
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            let val = resp.json::<serde_json::Value>().await.ok();
            let ok = status.is_success()
                && val
                    .as_ref()
                    .and_then(|v| v.get("ok"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
            if ok {
                let tid = val
                    .as_ref()
                    .and_then(|v| v.get("result"))
                    .and_then(|r| r.get("message_thread_id"))
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|n| i32::try_from(n).ok());
                let name = val
                    .as_ref()
                    .and_then(|v| v.get("result"))
                    .and_then(|r| r.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| title.clone());
                match tid {
                    Some(id) if id > 0 => Ok((id, name)),
                    _ => Err(
                        "createForumTopic response did not include a valid message_thread_id"
                            .to_string(),
                    ),
                }
            } else {
                let desc = val
                    .as_ref()
                    .and_then(|v| v.get("description"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("HTTP {status}"));
                Err(sanitize_output(&desc, &[token]))
            }
        }
        Err(err) => Err(sanitize_output(&err.without_url().to_string(), &[token])),
    };

    match created_res {
        Ok((raw_tid, created_name)) => {
            let new_tid = ThreadId(MessageId(raw_tid));
            let new_target = ReplyTarget::new(origin_target.chat_id, Some(new_tid));
            let new_key = new_target.session_key(user_id);

            if let Err(err) = state
                .store
                .set_topic_name_for(new_key, created_name.clone(), true)
                .await
            {
                warn!(
                    user_id,
                    thread_id = raw_tid,
                    error = %err,
                    "Created Telegram topic but failed to pre-register session metadata"
                );
            }

            info!(
                user_id,
                chat_id = origin_target.chat_id.0,
                new_thread_id = raw_tid,
                "Created new Telegram topic via createForumTopic"
            );

            // Greet inside the newly created topic so it appears immediately in sidebar.
            send_text_with_retry(
                bot,
                new_target,
                &format!(
                    "New topic '{}' is ready (thread #{}).\n\
                     The Antigravity session in this topic is isolated (default model: `{}`, default dir: `{}`).",
                    created_name,
                    raw_tid,
                    state.config.default_model,
                    state.agy.workspace_dir().display()
                ),
                token,
            )
            .await;

            // Brief confirmation in origin thread.
            send_text_with_retry(
                bot,
                origin_target,
                &format!("Created topic '{}' (thread #{}).", created_name, raw_tid),
                token,
            )
            .await;
        }
        Err(safe_err) => {
            warn!(
                user_id,
                chat_id = origin_target.chat_id.0,
                error = %safe_err,
                "Telegram createForumTopic failed"
            );
            send_text_with_retry(
                bot,
                origin_target,
                &format!(
                    "Could not create a new topic via the Telegram Bot API `createForumTopic`.\n\
                     Ensure Threaded Mode is enabled in BotFather for this bot, or create the topic directly in Telegram.\n\
                     API details: {safe_err}"
                ),
                token,
            )
            .await;
        }
    }
}

async fn handle_rename_topic(
    bot: &Bot,
    target: ReplyTarget,
    user_id: u64,
    raw_name: &str,
    state: &AppState,
) {
    let token = state.config.telegram_bot_token.expose();
    let Some(tid) = target.thread_id else {
        send_text_with_retry(
            bot,
            target,
            "The /rename command can only be used inside a topic, not in Main Chat.",
            token,
        )
        .await;
        return;
    };

    let new_name = sanitize_topic_title(raw_name);
    if new_name.is_empty() {
        send_text_with_retry(
            bot,
            target,
            "⚠️ **Incomplete command**\n\nUsage: `/rename New Name`\nExample: `/rename Docker Compose`",
            token,
        )
        .await;
        return;
    }

    let session_key = target.session_key(user_id);
    let api_res = bot
        .edit_forum_topic(target.chat_id, tid)
        .name(new_name.clone())
        .await;

    if let Err(err) = state
        .store
        .set_topic_name_for(session_key, new_name.clone(), true)
        .await
    {
        error!(user_id, thread_id = tid.0 .0, error = %err, "Failed saving manual topic name");
        send_text_with_retry(
            bot,
            target,
            &format!("Could not save topic name to local storage: {err}"),
            token,
        )
        .await;
        return;
    }

    match api_res {
        Ok(_) => {
            info!(
                user_id,
                chat_id = target.chat_id.0,
                thread_id = tid.0 .0,
                "Manually renamed Telegram topic via editForumTopic"
            );
            send_text_with_retry(bot, target, &format!("Topic renamed to: {new_name}"), token)
                .await;
        }
        Err(err) => {
            let safe_err = sanitize_output(&err.to_string(), &[token]);
            warn!(
                user_id,
                chat_id = target.chat_id.0,
                thread_id = tid.0 .0,
                error = %safe_err,
                "editForumTopic failed during manual /rename"
            );
            send_text_with_retry(
                bot,
                target,
                &format!(
                    "Saved local topic name as '{new_name}' (auto-naming will not overwrite it), \
                     but the Telegram Bot API `editForumTopic` could not update the title in Telegram:\n{safe_err}"
                ),
                token,
            )
            .await;
        }
    }
}

/// Outcome of deleting a single topic session (strictly distinguishing local state,
/// Telegram Bot API deletion, and provider-side Antigravity CLI history).
#[derive(Debug, Clone)]
pub struct TopicDeleteReport {
    pub thread_id: i32,
    pub topic_name: String,
    pub cancelled_running_task: bool,
    pub cancelled_approvals: usize,
    pub local_session_removed: bool,
    pub telegram_topic_deleted: bool,
    pub telegram_api_error: Option<String>,
}

async fn handle_delete_current_topic(
    bot: &Bot,
    target: ReplyTarget,
    user_id: u64,
    state: &AppState,
) {
    let token = state.config.telegram_bot_token.expose();
    let Some(tid) = target.thread_id else {
        send_text_with_retry(
            bot,
            target,
            "Main Chat / default conversation cannot be deleted as a Telegram topic.\n\
             Use /reset to restart the conversation in Main Chat, or run /delete inside the topic you want to remove.",
            token,
        )
        .await;
        return;
    };

    let target_key = target.session_key(user_id);
    match delete_topic_session_and_telegram_topic(bot, target_key, state).await {
        Ok(report) => {
            if report.telegram_topic_deleted {
                // Topic is gone on Telegram; do NOT spam main chat with contents of the deleted topic.
                info!(
                    user_id,
                    chat_id = target.chat_id.0,
                    thread_id = tid.0 .0,
                    cancelled_task = report.cancelled_running_task,
                    "Deleted topic session and Telegram topic cleanly via /delete"
                );
            } else {
                // Telegram Bot API could not remove the topic — report explicitly in the same topic.
                let msg = format_delete_report_message(&report);
                send_text_with_retry(bot, target, &msg, token).await;
            }
        }
        Err(err) => {
            error!(
                user_id,
                chat_id = target.chat_id.0,
                thread_id = tid.0 .0,
                error = %err,
                "Failed deleting local topic session"
            );
            send_text_with_retry(
                bot,
                target,
                &format!("Could not delete the local session for this topic: {err}"),
                token,
            )
            .await;
        }
    }
}

/// Core isolated topic deletion routine shared by `/delete`, `/deletesession`, and `/topics`
/// inline delete buttons:
/// 1. Refuses Main Chat (`thread_id == None`).
/// 2. Invalidates generation & cancels active task ONLY for `target_key` (blocks late replies).
/// 3. Cancels pending approvals & clears recent attachments ONLY for `target_key`.
/// 4. Atomically removes ONLY `target_key` from `sessions.json` (never deletes workspace/project files).
/// 5. Attempts official `deleteForumTopic` via Telegram Bot API and reports real success/failure.
pub async fn delete_topic_session_and_telegram_topic(
    bot: &Bot,
    target_key: SessionKey,
    state: &AppState,
) -> Result<TopicDeleteReport, String> {
    let Some(raw_tid) = target_key.thread_id else {
        return Err("Main Chat cannot be deleted as a Telegram topic.".to_string());
    };
    if raw_tid <= 0 {
        return Err(format!("Invalid topic ID: {raw_tid}"));
    }

    let token = state.config.telegram_bot_token.expose();
    let existing = state.store.get_existing(target_key).await;
    let topic_name = existing
        .as_ref()
        .map(UserSession::display_topic_name)
        .unwrap_or_else(|| target_key.display_label());

    // 1. Invalidate generation FIRST and cancel any in-flight task ONLY for this topic.
    let cancelled_running_task = state.tasks.invalidate_and_cancel(target_key).is_some();

    // 2. Clean up pending approvals and recent attachments ONLY for this topic.
    let cancelled_approvals = state.approvals.cancel_for_session(target_key);
    state.recent_attachments.clear_session(target_key);

    // 3. Atomically delete ONLY this topic's mapping from `sessions.json` (projects/files untouched).
    let removed = state
        .store
        .delete_session(target_key)
        .await
        .map_err(|e| e.to_string())?;

    // 4. Attempt official Telegram Bot API `deleteForumTopic`.
    let api_res = bot
        .delete_forum_topic(ChatId(target_key.chat_id), ThreadId(MessageId(raw_tid)))
        .await;

    let (telegram_topic_deleted, telegram_api_error) = match api_res {
        Ok(_) => (true, None),
        Err(err) => {
            let safe_err = sanitize_output(&err.to_string(), &[token]);
            warn!(
                user_id = target_key.user_id,
                chat_id = target_key.chat_id,
                thread_id = raw_tid,
                error = %safe_err,
                "Telegram deleteForumTopic failed; local session mapping was still removed cleanly"
            );
            (false, Some(safe_err))
        }
    };

    info!(
        user_id = target_key.user_id,
        chat_id = target_key.chat_id,
        thread_id = raw_tid,
        cancelled_running_task,
        cancelled_approvals,
        local_session_removed = removed.is_some(),
        telegram_topic_deleted,
        "Completed isolated topic deletion"
    );

    Ok(TopicDeleteReport {
        thread_id: raw_tid,
        topic_name,
        cancelled_running_task,
        cancelled_approvals,
        local_session_removed: removed.is_some(),
        telegram_topic_deleted,
        telegram_api_error,
    })
}

fn format_delete_report_message(report: &TopicDeleteReport) -> String {
    let task_line = if report.cancelled_running_task {
        "• Active task in this topic: stopped; late replies blocked."
    } else {
        "• Active task: none."
    };
    let local_line = if report.local_session_removed {
        "• Local session entry (`sessions.json`): removed (other sessions and project directories are intact)."
    } else {
        "• Local session entry (`sessions.json`): already absent / cleaned up."
    };
    let tg_line = if report.telegram_topic_deleted {
        "• Telegram topic (`deleteForumTopic`): deleted via Bot API."
    } else {
        let err_detail = report
            .telegram_api_error
            .as_deref()
            .unwrap_or("not supported in this chat context");
        return format!(
            "The local session for '{}' (thread #{}) was removed, but the Telegram topic could NOT be deleted via Bot API.\n\n\
             {task_line}\n\
             {local_line}\n\
             • Telegram topic (`deleteForumTopic`): failed — {err_detail}\n\
             • Antigravity CLI server history: not deleted (the CLI provides no per-conversation delete API).\n\n\
             Delete topic '{}' manually in Telegram (long-press or right-click the topic → Delete).\n\
             If you send a new message in this topic later, it will start a fresh session.",
            report.topic_name, report.thread_id, report.topic_name
        );
    };

    format!(
        "Deleted topic '{}' (thread #{}).\n\n\
         {task_line}\n\
         {local_line}\n\
         {tg_line}\n\
         • Antigravity CLI server history: not deleted (the CLI provides no per-conversation delete API).",
        report.topic_name, report.thread_id
    )
}

async fn handle_cd(bot: &Bot, target: ReplyTarget, user_id: u64, raw_path: &str, state: &AppState) {
    let token = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(user_id);

    if state.tasks.session_task_status(session_key).is_some() {
        send_text_with_retry(
            bot,
            target,
            "Cannot change active project directory while a task is running in this topic. Wait or /cancel first.",
            token,
        )
        .await;
        return;
    }

    match validate_project_dir_path(Path::new(raw_path), &state.config.allowed_project_roots) {
        Ok(canonical) => match state
            .store
            .set_working_dir_for(session_key, canonical.clone())
            .await
        {
            Ok(updated) => {
                info!(
                    user_id,
                    thread_id = ?target.raw_thread_id(),
                    working_dir = %canonical.display(),
                    "Switched active VPS project directory for session"
                );
                send_text_with_retry(
                    bot,
                    target,
                    &format!(
                        "Active project directory for {} switched to:\n`{}`\n\nTip: Run /new if you want a fresh Antigravity conversation for this project.",
                        updated.display_topic_name(),
                        canonical.display()
                    ),
                    token,
                )
                .await;
            }
            Err(err) => {
                error!(user_id, error = %err, "Failed saving working directory");
                send_text_with_retry(
                    bot,
                    target,
                    &format!("Failed to save project directory: {err}"),
                    token,
                )
                .await;
            }
        },
        Err(reason) => {
            send_text_with_retry(
                bot,
                target,
                &format!("Cannot switch directory: {reason}"),
                token,
            )
            .await;
        }
    }
}

async fn handle_adddir(
    bot: &Bot,
    target: ReplyTarget,
    user_id: u64,
    raw_arg: &str,
    state: &AppState,
) {
    let token = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(user_id);

    if raw_arg.is_empty() || raw_arg.eq_ignore_ascii_case("list") {
        let session = state.store.get_or_default_for(session_key).await;
        let active_dir = resolve_active_dir(&session.working_dir, state.agy.workspace_dir());
        let reply = format_workspace_info(
            &active_dir,
            &session.extra_dirs,
            &state.config.allowed_project_roots,
            state.agy.sandbox_config(),
            state.config.approval_policy,
        );
        send_text_with_retry(bot, target, &reply, token).await;
        return;
    }

    if raw_arg.eq_ignore_ascii_case("clear") {
        match state.store.clear_extra_dirs_for(session_key).await {
            Ok(_) => {
                info!(
                    user_id,
                    thread_id = ?target.raw_thread_id(),
                    "Cleared all attached extra project directories for session"
                );
                send_text_with_retry(
                    bot,
                    target,
                    "Cleared all attached extra directories for this topic.",
                    token,
                )
                .await;
            }
            Err(err) => {
                send_text_with_retry(bot, target, &format!("Failed clearing dirs: {err}"), token)
                    .await;
            }
        }
        return;
    }

    if let Some(rest) = raw_arg.strip_prefix("remove ") {
        let target_str = rest.trim();
        let resolved =
            std::fs::canonicalize(target_str).unwrap_or_else(|_| PathBuf::from(target_str));
        match state
            .store
            .remove_extra_dir_for(session_key, &resolved)
            .await
        {
            Ok((_, true)) => {
                send_text_with_retry(
                    bot,
                    target,
                    &format!("Removed attached directory: `{}`", resolved.display()),
                    token,
                )
                .await;
            }
            Ok((_, false)) => {
                send_text_with_retry(
                    bot,
                    target,
                    &format!(
                        "Directory '{}' was not in this topic's attached list.",
                        target_str
                    ),
                    token,
                )
                .await;
            }
            Err(err) => {
                send_text_with_retry(bot, target, &format!("Failed removing dir: {err}"), token)
                    .await;
            }
        }
        return;
    }

    match validate_project_dir_path(Path::new(raw_arg), &state.config.allowed_project_roots) {
        Ok(canonical) => match state
            .store
            .add_extra_dir_for(session_key, canonical.clone())
            .await
        {
            Ok((_, true)) => {
                info!(
                    user_id,
                    thread_id = ?target.raw_thread_id(),
                    extra_dir = %canonical.display(),
                    "Attached extra VPS project directory for session"
                );
                send_text_with_retry(
                    bot,
                    target,
                    &format!(
                        "Attached directory for this topic (passed via `--add-dir`):\n`{}`",
                        canonical.display()
                    ),
                    token,
                )
                .await;
            }
            Ok((_, false)) => {
                send_text_with_retry(
                    bot,
                    target,
                    &format!("Directory is already attached: `{}`", canonical.display()),
                    token,
                )
                .await;
            }
            Err(err) => {
                send_text_with_retry(
                    bot,
                    target,
                    &format!("Cannot attach directory: {err}"),
                    token,
                )
                .await;
            }
        },
        Err(reason) => {
            send_text_with_retry(
                bot,
                target,
                &format!("Cannot attach directory: {reason}"),
                token,
            )
            .await;
        }
    }
}

async fn handle_admin(
    bot: &Bot,
    target: ReplyTarget,
    user_id: u64,
    raw_arg: &str,
    state: &AppState,
) {
    let token = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(user_id);

    if raw_arg.is_empty() {
        send_text_with_retry(
            bot,
            target,
            &admin_usage_text_for(state.config.approval_policy),
            token,
        )
        .await;
        return;
    }

    let cmd = match AdminCommand::parse(raw_arg, &state.config.allowed_project_roots) {
        Ok(c) => c,
        Err(err) => {
            send_text_with_retry(bot, target, &err.to_string(), token).await;
            return;
        }
    };

    // Protected service guard (enforced for all services listed in PROTECTED_SERVICES)
    if let Some(protected) = cmd.protected_target(&state.config.protected_services) {
        warn!(
            user_id,
            thread_id = ?target.raw_thread_id(),
            target = %protected,
            action = %cmd.display_command(),
            "Blocked admin mutation targeting protected service"
        );
        send_text_with_retry(
            bot,
            target,
            &format!(
                "Blocked: '{protected}' is protected by PROTECTED_SERVICES.\n\
                 Do not stop, modify, or disrupt this service while it is listed in PROTECTED_SERVICES.\n\
                 Read-only inspection (e.g. `/admin systemd status {protected}`) remains allowed."
            ),
            token,
        )
        .await;
        return;
    }

    // Explicit approval gate for all mutating/risky VPS administration commands
    if let Some(risk) = cmd.requires_approval() {
        let pending =
            state
                .approvals
                .create_in_thread(session_key, risk, PendingAction::Admin(cmd));
        info!(
            event = "bridge_approval_required",
            user_id,
            chat_id = target.chat_id.0,
            thread_id = ?target.raw_thread_id(),
            approval_id = %pending.id,
            risk = %pending.risk.categories_summary(),
            action = %pending.action.summary(),
            "Created pending Telegram bridge approval for privileged VPS admin command"
        );
        let prompt_msg = format_approval_prompt(&pending);
        let keyboard = build_approval_keyboard(&pending.id);
        send_text_with_keyboard_retry(bot, target, &prompt_msg, keyboard, token).await;
        return;
    }

    execute_admin_command(bot, target, user_id, &cmd, state).await;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CallbackAction {
    Approve(String),
    Deny(String),
    DeleteTopic(i32),
}

fn parse_callback_action(data: &str) -> Option<CallbackAction> {
    if let Some(id) = data.strip_prefix(CALLBACK_APPROVE_PREFIX) {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return Some(CallbackAction::Approve(trimmed.to_string()));
        }
    } else if let Some(id) = data.strip_prefix(CALLBACK_DENY_PREFIX) {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return Some(CallbackAction::Deny(trimmed.to_string()));
        }
    } else if let Some(raw_tid) = data.strip_prefix(CALLBACK_TOPIC_DELETE_PREFIX) {
        if let Ok(tid) = raw_tid.trim().parse::<i32>() {
            if tid > 0 {
                return Some(CallbackAction::DeleteTopic(tid));
            }
        }
    }
    None
}

fn build_approval_keyboard(approval_id: &str) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![
        InlineKeyboardButton::callback(
            "✅ Approve",
            format!("{CALLBACK_APPROVE_PREFIX}{approval_id}"),
        ),
        InlineKeyboardButton::callback("❌ Deny", format!("{CALLBACK_DENY_PREFIX}{approval_id}")),
    ]])
}

fn build_pending_approvals_keyboard(items: &[PendingApproval]) -> InlineKeyboardMarkup {
    let rows = items
        .iter()
        .map(|item| {
            vec![
                InlineKeyboardButton::callback(
                    format!("✅ Approve {}", item.id),
                    format!("{CALLBACK_APPROVE_PREFIX}{}", item.id),
                ),
                InlineKeyboardButton::callback(
                    format!("❌ Deny {}", item.id),
                    format!("{CALLBACK_DENY_PREFIX}{}", item.id),
                ),
            ]
        })
        .collect::<Vec<_>>();
    InlineKeyboardMarkup::new(rows)
}

fn build_topics_delete_keyboard(sessions: &[UserSession]) -> Option<InlineKeyboardMarkup> {
    let rows: Vec<Vec<InlineKeyboardButton>> = sessions
        .iter()
        .filter_map(|s| {
            let tid = s.thread_id?;
            if tid <= 0 {
                return None;
            }
            let name = truncate_chars(&s.display_topic_name(), 24);
            Some(vec![InlineKeyboardButton::callback(
                format!("🗑 Delete: {name} (#{tid})"),
                format!("{CALLBACK_TOPIC_DELETE_PREFIX}{tid}"),
            )])
        })
        .take(16)
        .collect();

    if rows.is_empty() {
        None
    } else {
        Some(InlineKeyboardMarkup::new(rows))
    }
}

/// Top-level callback query handler for inline approval buttons (`✅ Approve` / `❌ Deny`)
/// and `/topics` inline topic deletion buttons (`🗑 Delete`).
/// Strictly preserves `message_thread_id` so callbacks NEVER cross-contaminate topics.
pub async fn handle_callback_query(
    bot: Bot,
    q: CallbackQuery,
    state: Arc<AppState>,
) -> ResponseResult<()> {
    let token = state.config.telegram_bot_token.expose();
    let user_id = q.from.id.0;

    let Some(msg) = q.message.as_ref() else {
        let _ = bot.answer_callback_query(q.id).await;
        return Ok(());
    };

    let (chat_id, is_private, message_id, thread_id, is_inaccessible) = match msg {
        MaybeInaccessibleMessage::Regular(m) => {
            (m.chat.id, m.chat.is_private(), m.id, m.thread_id, false)
        }
        MaybeInaccessibleMessage::Inaccessible(m) => {
            (m.chat.id, m.chat.is_private(), m.message_id, None, true)
        }
    };

    // Strict security gate BEFORE touching approvals, topics, or executing anything.
    let authorized_uid = match authorize_request(
        is_private,
        chat_id.0,
        Some(user_id),
        &state.config.allowed_user_ids,
    ) {
        AuthDecision::Allowed { user_id } => user_id,
        AuthDecision::RejectedNonPrivateChat { chat_id } => {
            warn!(chat_id, "Ignored callback query from non-private chat");
            let _ = bot.answer_callback_query(q.id).await;
            return Ok(());
        }
        AuthDecision::RejectedMissingSender { chat_id } => {
            warn!(chat_id, "Ignored callback query with missing sender");
            let _ = bot.answer_callback_query(q.id).await;
            return Ok(());
        }
        AuthDecision::RejectedUnauthorizedUser {
            user_id,
            chat_id: rejected_chat_id,
        } => {
            warn!(
                event = "bridge_approval_rejected_wrong_user",
                user_id,
                chat_id = rejected_chat_id,
                "Rejected unauthorized Telegram user callback query"
            );
            let _ = bot.answer_callback_query(q.id).text("Access denied.").await;
            return Ok(());
        }
    };

    let Some(data) = q.data.as_deref() else {
        let _ = bot.answer_callback_query(q.id).await;
        return Ok(());
    };

    let Some(action) = parse_callback_action(data) else {
        let _ = bot.answer_callback_query(q.id).await;
        return Ok(());
    };

    if is_inaccessible {
        // Never guess thread_id when Telegram marks the originating message inaccessible.
        let _ = bot
            .answer_callback_query(q.id)
            .text("This button has expired. Run the command again in the original topic.")
            .await;
        return Ok(());
    }

    if let Err(wait) = state.rate_limiter.check_and_record(authorized_uid) {
        let _ = bot
            .answer_callback_query(q.id)
            .text(format!(
                "Rate limit reached. Wait {}.",
                format_duration_human(wait)
            ))
            .await;
        return Ok(());
    }

    let target = ReplyTarget::new(chat_id, thread_id);

    match action {
        CallbackAction::Approve(id) => {
            let _ = bot
                .answer_callback_query(q.id)
                .text(format!("Approving {id}..."))
                .await;
            clear_inline_keyboard(&bot, chat_id, message_id, token).await;
            handle_approve(bot, target, authorized_uid, &id, state).await;
        }
        CallbackAction::Deny(id) => {
            let _ = bot
                .answer_callback_query(q.id)
                .text(format!("Cancelling {id}..."))
                .await;
            clear_inline_keyboard(&bot, chat_id, message_id, token).await;
            handle_deny(&bot, target, authorized_uid, &id, &state).await;
        }
        CallbackAction::DeleteTopic(delete_tid) => {
            let _ = bot
                .answer_callback_query(q.id)
                .text(format!("Deleting topic #{delete_tid}..."))
                .await;
            let delete_key = SessionKey::new(authorized_uid, chat_id.0, Some(delete_tid));
            let deleting_current_thread = target.raw_thread_id() == Some(delete_tid);

            match delete_topic_session_and_telegram_topic(&bot, delete_key, &state).await {
                Ok(report) => {
                    if !(deleting_current_thread && report.telegram_topic_deleted) {
                        clear_inline_keyboard(&bot, chat_id, message_id, token).await;
                        let msg_text = format_delete_report_message(&report);
                        send_text_with_retry(&bot, target, &msg_text, token).await;
                    }
                }
                Err(err) => {
                    send_text_with_retry(
                        &bot,
                        target,
                        &format!("Could not delete topic #{delete_tid}: {err}"),
                        token,
                    )
                    .await;
                }
            }
        }
    }

    Ok(())
}

async fn clear_inline_keyboard(
    bot: &Bot,
    chat_id: ChatId,
    message_id: MessageId,
    secret_token: &str,
) {
    if let Err(err) = bot
        .edit_message_reply_markup(chat_id, message_id)
        .reply_markup(InlineKeyboardMarkup::default())
        .await
    {
        let safe_err = sanitize_output(&err.to_string(), &[secret_token]);
        warn!(
            chat_id = chat_id.0,
            message_id = message_id.0,
            error = %safe_err,
            "Could not clear inline keyboard (message may already be updated)"
        );
    }
}

async fn handle_deny(bot: &Bot, target: ReplyTarget, user_id: u64, raw_id: &str, state: &AppState) {
    let token = state.config.telegram_bot_token.expose();
    let id = raw_id.trim();
    if id.is_empty() {
        send_text_with_retry(
            bot,
            target,
            "⚠️ **Incomplete command**\n\nUsage: `/deny <approval_id>`\nCheck pending IDs with `/approvals`.",
            token,
        )
        .await;
        return;
    }
    let session_key = target.session_key(user_id);
    match state.approvals.deny_in_session(session_key, id) {
        Ok(entry) => {
            info!(
                event = "bridge_approval_denied",
                user_id,
                thread_id = ?target.raw_thread_id(),
                approval_id = %entry.id,
                "User denied pending risky action"
            );
            send_text_with_retry(
                bot,
                target,
                &format!(
                    "❌ Cancelled pending approval {} ({}).",
                    entry.id,
                    entry.action.summary()
                ),
                token,
            )
            .await;
        }
        Err(ApprovalLookupError::WrongThread) => {
            warn!(
                event = "bridge_approval_rejected_wrong_thread",
                user_id,
                thread_id = ?target.raw_thread_id(),
                approval_id = id,
                "Rejected deny attempt from a different topic"
            );
            send_text_with_retry(
                bot,
                target,
                &format!(
                    "Approval '{id}' belongs to another topic. Deny it from the topic where it was created."
                ),
                token,
            )
            .await;
        }
        Err(ApprovalLookupError::WrongUser) => {
            warn!(
                event = "bridge_approval_rejected_wrong_user",
                user_id,
                thread_id = ?target.raw_thread_id(),
                approval_id = id,
                "Rejected deny attempt by non-owner user"
            );
            send_text_with_retry(
                bot,
                target,
                &format!("No pending approval found with ID '{id}'. Use /approvals to list active requests in this topic."),
                token,
            )
            .await;
        }
        Err(ApprovalLookupError::NotFound) => {
            send_text_with_retry(
                bot,
                target,
                &format!("No pending approval found with ID '{id}'. Use /approvals to list active requests in this topic."),
                token,
            )
            .await;
        }
        Err(ApprovalLookupError::Expired) => {
            send_text_with_retry(
                bot,
                target,
                &format!("Approval '{id}' had already expired."),
                token,
            )
            .await;
        }
    }
}

async fn handle_approve(
    bot: Bot,
    target: ReplyTarget,
    user_id: u64,
    raw_id: &str,
    state: Arc<AppState>,
) {
    let token = state.config.telegram_bot_token.expose();
    if raw_id.is_empty() {
        send_text_with_retry(
            &bot,
            target,
            "⚠️ **Incomplete command**\n\nUsage: `/approve <approval_id>`\nCheck pending IDs with `/approvals`.",
            token,
        )
        .await;
        return;
    }

    let session_key = target.session_key(user_id);
    let approved = match state
        .approvals
        .take_approved_in_session(session_key, raw_id)
    {
        Ok(entry) => entry,
        Err(ApprovalLookupError::WrongThread) => {
            warn!(
                event = "bridge_approval_rejected_wrong_thread",
                user_id,
                thread_id = ?target.raw_thread_id(),
                approval_id = raw_id,
                "Rejected approval attempt from a different topic"
            );
            send_text_with_retry(
                &bot,
                target,
                &format!(
                    "Approval '{raw_id}' belongs to another topic. Confirm it from the original topic."
                ),
                token,
            )
            .await;
            return;
        }
        Err(ApprovalLookupError::WrongUser) => {
            warn!(
                event = "bridge_approval_rejected_wrong_user",
                user_id,
                thread_id = ?target.raw_thread_id(),
                approval_id = raw_id,
                "Rejected approval attempt by non-owner user"
            );
            send_text_with_retry(
                &bot,
                target,
                &format!("No pending approval found with ID '{raw_id}'. Use /approvals to list active requests in this topic."),
                token,
            )
            .await;
            return;
        }
        Err(ApprovalLookupError::NotFound) => {
            send_text_with_retry(
                &bot,
                target,
                &format!("No pending approval found with ID '{raw_id}'. Use /approvals to list active requests in this topic."),
                token,
            )
            .await;
            return;
        }
        Err(ApprovalLookupError::Expired) => {
            send_text_with_retry(
                &bot,
                target,
                &format!("Approval '{raw_id}' has expired. Please re-submit the request if you still want to run it."),
                token,
            )
            .await;
            return;
        }
    };

    info!(
        event = "bridge_approval_confirmed",
        user_id,
        chat_id = target.chat_id.0,
        thread_id = ?target.raw_thread_id(),
        approval_id = %approved.id,
        risk = %approved.risk.categories_summary(),
        action = %approved.action.summary(),
        "Explicit approval confirmed by authorized Telegram user"
    );

    match approved.action {
        PendingAction::Admin(cmd) => {
            send_text_with_retry(
                &bot,
                target,
                &format!(
                    "Approval {} accepted. Executing `/admin {}`...",
                    approved.id,
                    cmd.display_command()
                ),
                token,
            )
            .await;
            execute_admin_command(&bot, target, user_id, &cmd, &state).await;
        }
        PendingAction::Prompt {
            prompt,
            working_dir,
            extra_dirs,
        } => {
            let scoped_rules = derive_scoped_allow_rules_for_approved_prompt_with_policy(
                &prompt,
                state.config.approval_policy,
                &state.config.custom_approval_rules,
                &state.config.protected_services,
            );
            let grant = if scoped_rules.is_empty() {
                None
            } else {
                info!(
                    event = "bridge_approval_scoped_grant",
                    user_id,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    approval_id = %approved.id,
                    granted_rules = %scoped_rules.join(", "),
                    "Issued single-turn scoped CLI permission grant for explicitly approved prompt"
                );
                Some(ApprovedTurnGrant::new(approved.id.clone(), scoped_rules))
            };
            let grant_note = match &grant {
                Some(g) => format!("scoped CLI grant: {}", g.allow_rules.join(", ")),
                None => state.agy.sandbox_config().short_label().to_string(),
            };
            send_text_with_retry(
                &bot,
                target,
                &format!(
                    "Approval {} accepted. Running Antigravity in `{}` ({grant_note})...",
                    approved.id,
                    working_dir.display(),
                ),
                token,
            )
            .await;
            dispatch_prompt_with_grant(
                bot,
                target,
                user_id,
                prompt,
                working_dir,
                extra_dirs,
                grant,
                None,
                state,
            )
            .await;
        }
        PendingAction::CliCommand {
            command_line,
            allow_rules,
            resume_conversation_id,
            working_dir,
            extra_dirs,
        } => {
            info!(
                event = "bridge_approval_exact_command_grant",
                user_id,
                chat_id = target.chat_id.0,
                thread_id = ?target.raw_thread_id(),
                approval_id = %approved.id,
                rules_count = allow_rules.len(),
                resume_conversation_id = %resume_conversation_id,
                "Issued single-turn exact-command CLI permission grant after Telegram approval"
            );
            let grant = ApprovedTurnGrant::new_exact_command(approved.id.clone(), allow_rules);
            let safe_cmd_preview = command_line.replace("```", "'''");
            send_text_with_retry(
                &bot,
                target,
                &format!(
                    "Approval {} accepted. Executing approved command in `{}` (single-turn exact grant):\n```bash\n{safe_cmd_preview}\n```",
                    approved.id,
                    working_dir.display(),
                ),
                token,
            )
            .await;
            let resume_prompt = format!(
                "The user explicitly approved ONLY this exact shell command for this single turn:\n\
                 ```bash\n\
                 {command_line}\n\
                 ```\n\
                 Run ONLY that exact approved command now and continue/report the result. \
                 Do not alter the command or run any different unapproved command."
            );
            dispatch_prompt_with_grant(
                bot,
                target,
                user_id,
                resume_prompt,
                working_dir,
                extra_dirs,
                Some(grant),
                Some(resume_conversation_id),
                state,
            )
            .await;
        }
    }
}

async fn execute_admin_command(
    bot: &Bot,
    target: ReplyTarget,
    user_id: u64,
    cmd: &AdminCommand,
    state: &AppState,
) {
    let token = state.config.telegram_bot_token.expose();
    info!(
        user_id,
        chat_id = target.chat_id.0,
        thread_id = ?target.raw_thread_id(),
        action = %cmd.display_command(),
        privileged = cmd.requires_privilege_escalation(),
        "Executing VPS admin command"
    );

    match state.admin.execute(cmd).await {
        Ok(output) => {
            let safe = sanitize_output(&output, &[token]);
            let formatted = if matches!(cmd, AdminCommand::SystemdStatus { .. }) {
                let escaped = safe.replace("```", "'''");
                let max_chars = 3500;
                let trimmed = if escaped.chars().count() > max_chars {
                    let head: String = escaped.chars().take(max_chars).collect();
                    format!("{head}\n...(truncated)")
                } else {
                    escaped
                };
                format!("```text\n{trimmed}\n```")
            } else {
                safe
            };
            send_text_with_retry(bot, target, &formatted, token).await;
        }
        Err(err) => {
            let safe_err = sanitize_output(&err.to_string(), &[token]);
            warn!(
                event = "service_failure",
                user_id,
                thread_id = ?target.raw_thread_id(),
                action = %cmd.display_command(),
                error = %safe_err,
                "VPS admin command failed"
            );
            send_text_with_retry(
                bot,
                target,
                &format!("Admin command error:\n{safe_err}"),
                token,
            )
            .await;
        }
    }
}

async fn dispatch_prompt(
    bot: Bot,
    target: ReplyTarget,
    user_id: u64,
    prompt: String,
    working_dir: PathBuf,
    extra_dirs: Vec<PathBuf>,
    state: Arc<AppState>,
) {
    dispatch_prompt_with_grant(
        bot,
        target,
        user_id,
        prompt,
        working_dir,
        extra_dirs,
        None,
        None,
        state,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_prompt_with_grant(
    bot: Bot,
    target: ReplyTarget,
    user_id: u64,
    prompt: String,
    working_dir: PathBuf,
    extra_dirs: Vec<PathBuf>,
    approved_grant: Option<ApprovedTurnGrant>,
    resume_conversation_override: Option<String>,
    state: Arc<AppState>,
) {
    let token_str = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(user_id);
    let session = state.store.get_or_default_for(session_key).await;
    let selected_model = session.model.clone();
    let existing_conv = resume_conversation_override.or(session.conversation_id.clone());

    let (task_guard, cancel_token) = match state
        .tasks
        .try_start_for(session_key, selected_model.clone())
    {
        Ok(pair) => pair,
        Err(TaskStartError::UserBusy { elapsed, model }) => {
            send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "A previous request is still running in {} ({}, model: {model}).\n\
                         Please wait for it to finish or send /cancel before starting a new request.",
                        session_key.display_label(),
                        format_duration_human(elapsed)
                    ),
                    token_str,
                )
                .await;
            return;
        }
        Err(TaskStartError::GlobalCapacityReached { limit }) => {
            send_text_with_retry(
                    &bot,
                    target,
                    &format!(
                        "The bridge is currently at maximum concurrency ({limit} active tasks across topics). Please try again shortly."
                    ),
                    token_str,
                )
                .await;
            return;
        }
        Err(TaskStartError::ShuttingDown) => {
            send_text_with_retry(
                &bot,
                target,
                "The bridge is currently shutting down and cannot accept new tasks.",
                token_str,
            )
            .await;
            return;
        }
    };

    let task_generation = task_guard.generation();

    tokio::spawn(async move {
        // Keep guard alive for the entire duration of the Antigravity call.
        let _guard = task_guard;
        let typing = start_typing_indicator(bot.clone(), target);
        let secret = state.config.telegram_bot_token.expose();
        let (event_tx, event_rx) = mpsc::unbounded_channel::<AgyStreamEvent>();
        let progress = LiveProgressHandle::start(
            bot.clone(),
            target,
            session_key,
            task_generation,
            Arc::clone(&state),
            event_rx,
        );

        // Ensure per-session attachment inbox & outbox exist and are mounted via `--add-dir`
        // so Antigravity can always read incoming attachments and save outgoing files cleanly
        // strictly scoped to this topic.
        let original_extra_dirs = extra_dirs.clone();
        let mut effective_extra_dirs = extra_dirs;
        let effective_prompt = match ensure_session_attachment_dirs(
            &state.config.data_dir,
            session_key,
        ) {
            Ok((inbox_dir, outbox_dir)) => {
                if !effective_extra_dirs.iter().any(|d| d == &inbox_dir) {
                    effective_extra_dirs.push(inbox_dir);
                }
                if !effective_extra_dirs.iter().any(|d| d == &outbox_dir) {
                    effective_extra_dirs.push(outbox_dir.clone());
                }
                augment_prompt_with_outbox_hint(&prompt, &outbox_dir)
            }
            Err(err) => {
                warn!(
                    user_id,
                    thread_id = ?target.raw_thread_id(),
                    error = %err,
                    "Could not prepare attachment inbox/outbox directories; continuing without outbox hint"
                );
                prompt
            }
        };

        info!(
            user_id,
            chat_id = target.chat_id.0,
            thread_id = ?target.raw_thread_id(),
            model = %selected_model,
            working_dir = %working_dir.display(),
            extra_dirs = effective_extra_dirs.len(),
            resuming = existing_conv.is_some(),
            "Running Antigravity prompt"
        );

        let mut result = state
            .agy
            .run_prompt_streaming(
                &effective_prompt,
                &selected_model,
                existing_conv.as_deref(),
                Some(&working_dir),
                &effective_extra_dirs,
                approved_grant.as_ref(),
                cancel_token.clone(),
                Some(event_tx.clone()),
            )
            .await;

        // If a saved conversation ID no longer exists in the active Antigravity CLI profile,
        // automatically clear ONLY this session's stale ID and retry once with a fresh conversation
        // (unless the topic session was deleted while waiting).
        if existing_conv.is_some()
            && matches!(result, Err(AgyError::InvalidConversation(_)))
            && state
                .tasks
                .is_generation_current(session_key, task_generation)
        {
            warn!(
                user_id,
                thread_id = ?target.raw_thread_id(),
                stale_conversation_id = existing_conv.as_deref().unwrap_or(""),
                "Saved conversation not found in Antigravity CLI; starting a fresh conversation automatically"
            );
            if let Err(err) = state.store.start_new_conversation_for(session_key).await {
                warn!(
                    user_id,
                    thread_id = ?target.raw_thread_id(),
                    error = %err,
                    "Failed to clear stale conversation ID from store before retry"
                );
            }
            result = state
                .agy
                .run_prompt_streaming(
                    &effective_prompt,
                    &selected_model,
                    None,
                    Some(&working_dir),
                    &effective_extra_dirs,
                    approved_grant.as_ref(),
                    cancel_token,
                    Some(event_tx.clone()),
                )
                .await;
        }

        drop(event_tx);
        typing.stop();

        // Late-reply guard: if this topic session was deleted while the task was running,
        // NEVER revive its entry in `sessions.json` and NEVER deliver a late reply.
        if !state
            .tasks
            .is_generation_current(session_key, task_generation)
        {
            progress.abort();
            info!(
                user_id,
                chat_id = target.chat_id.0,
                thread_id = ?target.raw_thread_id(),
                "Dropped late Antigravity response because topic session was deleted while running"
            );
            return;
        }

        match result {
            Ok(turn) => {
                info!(
                    user_id,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    conversation_id = %turn.conversation_id,
                    duration_secs = format!("{:.2}", turn.duration_seconds),
                    turns = turn.num_turns,
                    "Antigravity turn completed"
                );

                let turn_conversation_id = turn.conversation_id.clone();
                if let Err(err) = state
                    .store
                    .record_turn_for(
                        session_key,
                        turn.conversation_id,
                        selected_model,
                        turn.usage.map(Into::into),
                    )
                    .await
                {
                    error!(
                        user_id,
                        thread_id = ?target.raw_thread_id(),
                        error = %err,
                        "Failed to persist conversation session"
                    );
                }

                if let Some(sb_warn) = &turn.sandbox_warning {
                    warn!(
                        user_id,
                        thread_id = ?target.raw_thread_id(),
                        warning = %safe_sanitize_for_log(sb_warn, secret),
                        "Antigravity CLI terminal sandbox notice"
                    );
                }

                let (cleaned_response, outgoing_reqs) =
                    extract_outgoing_attachments(&turn.response);
                let mut attachment_errors = Vec::new();
                let mut sent_attachments = 0usize;

                for req in outgoing_reqs {
                    // Re-check generation before each outgoing upload too.
                    if !state
                        .tasks
                        .is_generation_current(session_key, task_generation)
                    {
                        return;
                    }
                    match validate_outgoing_file(&req.raw_path, &working_dir) {
                        Ok((valid_path, size)) => {
                            if let Err(err) = send_attachment_with_retry(
                                &bot,
                                target.chat_id,
                                target.thread_id,
                                &valid_path,
                                size,
                                req.kind,
                                None,
                                secret,
                            )
                            .await
                            {
                                attachment_errors.push(format!(
                                    "❌ **Could not send file** (`{}`): {err}. Check the file size or retry with `/send {}`.",
                                    valid_path.display(),
                                    valid_path.display()
                                ));
                            } else {
                                sent_attachments += 1;
                            }
                        }
                        Err(err) => {
                            warn!(
                                user_id,
                                thread_id = ?target.raw_thread_id(),
                                path = %req.raw_path.display(),
                                error = %err,
                                "Blocked or invalid outgoing attachment requested by Antigravity"
                            );
                            attachment_errors.push(format!(
                                "Attachment '{}' was not sent: {err}",
                                req.raw_path.display()
                            ));
                        }
                    }
                }

                let mut final_reply = if cleaned_response.is_empty() && sent_attachments > 0 {
                    format!("Sent {sent_attachments} attachment(s).")
                } else {
                    cleaned_response
                };

                if !attachment_errors.is_empty() {
                    final_reply.push_str("\n\n⚠️ Attachment Notes:\n");
                    for err_line in &attachment_errors {
                        final_reply.push_str(&format!("• {err_line}\n"));
                    }
                }

                if !turn.denied_commands.is_empty() {
                    let mut approvable: Vec<(&DeniedCommandEvent, Vec<String>)> = Vec::new();
                    let mut mandatory_blocked: Vec<(&DeniedCommandEvent, String)> = Vec::new();

                    for cmd_ev in &turn.denied_commands {
                        if state.config.approval_policy.is_yolo()
                            || cmd_ev.source == CliDenialSource::PermissionsDeny
                        {
                            mandatory_blocked.push((
                                cmd_ev,
                                "permanently blocked by permissions.deny / mandatory deny policy"
                                    .to_string(),
                            ));
                        } else {
                            match build_exact_command_approval_rules(
                                &cmd_ev.command_line,
                                state.config.approval_policy,
                                &state.config.custom_approval_rules,
                                &state.config.protected_services,
                            ) {
                                Ok(rules) => approvable.push((cmd_ev, rules)),
                                Err(reason) => mandatory_blocked.push((cmd_ev, reason)),
                            }
                        }
                    }

                    if !mandatory_blocked.is_empty() {
                        let blocked_lines = mandatory_blocked
                            .iter()
                            .map(|(ev, reason)| format!("• `{}` — {reason}", ev.command_line))
                            .collect::<Vec<_>>()
                            .join("\n");
                        warn!(
                            event = "cli_command_mandatory_denied",
                            user_id,
                            chat_id = target.chat_id.0,
                            thread_id = ?target.raw_thread_id(),
                            count = mandatory_blocked.len(),
                            auto_retry = false,
                            blocked = %safe_sanitize_for_log(&blocked_lines, secret),
                            "Blocked CLI command(s) by mandatory deny or PROTECTED_SERVICES policy (no approval button offered)"
                        );
                        let blocked_note = format!(
                            "⛔ Command Blocked by Security Policy (Mandatory Deny / Protected Services)\n\
                             The following command cannot be approved from Telegram:\n\
                             {blocked_lines}"
                        );
                        if final_reply.trim().is_empty() {
                            final_reply = blocked_note;
                        } else {
                            final_reply = format!("{}\n\n{blocked_note}", final_reply.trim_end());
                        }
                    }

                    if !state
                        .tasks
                        .is_generation_current(session_key, task_generation)
                    {
                        return;
                    }

                    if let Some((first_ev, allow_rules)) = approvable.first() {
                        let _ = progress.finish(TaskLifecycle::WaitingForApproval).await;
                        let risk = assess_cli_command_risk(
                            &first_ev.command_line,
                            first_ev.source.human_label(),
                            &state.config.protected_services,
                        );
                        let pending = state.approvals.create_in_thread(
                            session_key,
                            risk,
                            PendingAction::CliCommand {
                                command_line: first_ev.command_line.clone(),
                                allow_rules: allow_rules.clone(),
                                resume_conversation_id: turn_conversation_id.clone(),
                                working_dir: working_dir.clone(),
                                extra_dirs: original_extra_dirs.clone(),
                            },
                        );
                        info!(
                            event = "cli_command_approval_required",
                            user_id,
                            chat_id = target.chat_id.0,
                            thread_id = ?target.raw_thread_id(),
                            approval_id = %pending.id,
                            denial_source = first_ev.source.as_log_tag(),
                            extra_denied_commands = approvable.len().saturating_sub(1),
                            auto_retry = false,
                            command = %safe_sanitize_for_log(&first_ev.command_line, secret),
                            "Paused headless CLI command pending explicit Telegram approval"
                        );
                        if !final_reply.trim().is_empty() {
                            send_text_with_retry(&bot, target, &final_reply, secret).await;
                        }
                        let mut prompt_msg = format_approval_prompt(&pending);
                        if approvable.len() > 1 {
                            prompt_msg.push_str(&format!(
                                "\n\nNote: {} other command(s) in this turn are also paused and are not authorized by this approval.",
                                approvable.len() - 1
                            ));
                        }
                        let keyboard = build_approval_keyboard(&pending.id);
                        send_text_with_keyboard_retry(&bot, target, &prompt_msg, keyboard, secret)
                            .await;
                        return;
                    }

                    let _ = progress.finish(TaskLifecycle::Completed).await;
                    send_text_with_retry(&bot, target, &final_reply, secret).await;
                    return;
                }

                if !turn.approval_notices.is_empty() {
                    let sources: Vec<&'static str> = turn
                        .cli_auto_denials
                        .iter()
                        .map(|d| d.source.as_log_tag())
                        .collect();
                    let source_labels: Vec<&'static str> = {
                        let mut uniq = Vec::new();
                        for d in &turn.cli_auto_denials {
                            let lbl = d.source.human_label();
                            if !uniq.contains(&lbl) {
                                uniq.push(lbl);
                            }
                        }
                        uniq
                    };
                    let notice_bullets = turn
                        .approval_notices
                        .iter()
                        .map(|n| format!("• {n}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    warn!(
                        event = "cli_auto_denial",
                        user_id,
                        chat_id = target.chat_id.0,
                        thread_id = ?target.raw_thread_id(),
                        count = turn.approval_notices.len(),
                        denial_sources = %sources.join(","),
                        auto_retry = false,
                        notices = %safe_sanitize_for_log(&notice_bullets, secret),
                        "Antigravity CLI auto-denied tool(s) internally in headless mode (no automatic retry)"
                    );
                    let source_summary = if source_labels.is_empty() {
                        "Antigravity CLI permission policy".to_string()
                    } else {
                        source_labels.join("; ")
                    };
                    final_reply = format!(
                        "{}\n\n\
                         ⚠️ **Antigravity CLI Auto-Denial**\n\
                         Source: {source_summary}\n\
                         Note: The CLI runs without an interactive terminal (this is NOT a service crash or restart) and did not expose command details to intercept, so no Approve button is shown. Televity does not auto-retry the command.\n\
                         {notice_bullets}\n\n\
                         **Next step:**\n\
                         • For structured server operations (systemd, Docker, UFW, config), use `/admin`.\n\
                         • To run without routine permission prompts, enable **YOLO — No Approval** in `televity settings`.",
                        final_reply.trim_end()
                    );
                }

                // Final late-reply check right before delivering to Telegram.
                if !state
                    .tasks
                    .is_generation_current(session_key, task_generation)
                {
                    progress.abort();
                    return;
                }

                let _ = progress.finish(TaskLifecycle::Completed).await;
                send_text_with_retry(&bot, target, &final_reply, secret).await;
            }
            Err(AgyError::Cancelled) => {
                info!(
                    user_id,
                    thread_id = ?target.raw_thread_id(),
                    "Antigravity task stopped after cancellation"
                );
                let _ = progress.finish(TaskLifecycle::Cancelled).await;
                send_text_with_retry(
                    &bot,
                    target,
                    "⏹ **Task cancelled**\n\nAntigravity execution in this topic has been stopped.",
                    secret,
                )
                .await;
            }
            Err(AgyError::Timeout {
                duration,
                terminated,
            }) => {
                let summary = progress
                    .finish(TaskLifecycle::TimedOut {
                        duration,
                        terminated,
                    })
                    .await;
                warn!(
                    event = "task_timeout",
                    user_id,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    timeout_secs = duration.as_secs(),
                    terminated,
                    "Antigravity task exceeded configured total task timeout"
                );
                let mut msg = AgyError::Timeout {
                    duration,
                    terminated,
                }
                .user_friendly_message();
                if let Some(last) = summary.last_activity {
                    msg = format!("{msg}\n\nLast activity: `{last}`");
                }
                send_text_with_retry(&bot, target, &msg, secret).await;
            }
            Err(AgyError::ApprovalRequired(detail)) => {
                let err = AgyError::ApprovalRequired(detail.clone());
                let _ = progress
                    .finish(TaskLifecycle::Failed(err.short_status_label()))
                    .await;
                let source = crate::agy::classify_denial_source(&detail.to_ascii_lowercase());
                let safe_log = safe_sanitize_for_log(&detail, secret);
                warn!(
                    event = "cli_auto_denial",
                    user_id,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    denial_source = source.as_log_tag(),
                    auto_retry = false,
                    error = %safe_log,
                    "Antigravity CLI exited with internal permission/approval auto-denial (no automatic retry)"
                );
                send_text_with_retry(&bot, target, &err.user_friendly_message(), secret).await;
            }
            Err(err) => {
                let summary = progress
                    .finish(TaskLifecycle::Failed(err.short_status_label()))
                    .await;
                let safe_log = safe_sanitize_for_log(&err.to_string(), secret);
                error!(
                    event = "service_failure",
                    user_id,
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    error = %safe_log,
                    "Antigravity prompt execution failed (service/CLI execution failure)"
                );
                let mut msg = err.user_friendly_message();
                if let Some(last) = summary.last_activity {
                    msg = format!("{msg}\n\nLast activity: `{last}`");
                }
                send_text_with_retry(&bot, target, &msg, secret).await;
            }
        }
    });
}

async fn handle_send_file(
    bot: &Bot,
    target: ReplyTarget,
    user_id: u64,
    raw_arg: &str,
    state: &AppState,
) {
    let token = state.config.telegram_bot_token.expose();
    let session_key = target.session_key(user_id);

    if raw_arg.is_empty() {
        send_text_with_retry(
            bot,
            target,
            "⚠️ **Incomplete command**\n\n\
             Usage: `/send <file_path> [caption]`\n\
             Examples:\n\
             • `/send ./report.pdf`\n\
             • `/send /var/log/nginx/error.log Latest nginx error log`\n\n\
             Note: credential and secret files (`.env`, `*.key`, `/etc/shadow`) remain blocked.",
            token,
        )
        .await;
        return;
    }

    let (path_token, caption) = match raw_arg.split_once(char::is_whitespace) {
        Some((p, rest)) => (p.trim(), Some(rest.trim()).filter(|s| !s.is_empty())),
        None => (raw_arg, None),
    };

    let session = state.store.get_or_default_for(session_key).await;
    let working_dir = resolve_active_dir(&session.working_dir, state.agy.workspace_dir());

    match validate_outgoing_file(Path::new(path_token), &working_dir) {
        Ok((valid_path, size)) => {
            let preferred_kind = if is_photo_extension(&valid_path) {
                OutgoingKind::Photo
            } else {
                OutgoingKind::Document
            };
            if let Err(err) = send_attachment_with_retry(
                bot,
                target.chat_id,
                target.thread_id,
                &valid_path,
                size,
                preferred_kind,
                caption,
                token,
            )
            .await
            {
                send_text_with_retry(
                    bot,
                    target,
                    &format!(
                        "❌ **Could not send file**\n\n\
                         File `{}` is ready on the server, but Telegram rejected the transfer ({err}).\n\n\
                         **Next step:** Check the file size or retry with `/send {}`.",
                        valid_path.display(),
                        valid_path.display()
                    ),
                    token,
                )
                .await;
            }
        }
        Err(err) => {
            warn!(
                user_id,
                thread_id = ?target.raw_thread_id(),
                path = path_token,
                error = %err,
                "Rejected /send file request"
            );
            send_text_with_retry(
                bot,
                target,
                &format!(
                    "❌ **Could not send file**\n\n{err}\n\n\
                     **Next step:** Verify the path exists, the file is under Telegram's size limit, and it is not a secret or restricted file."
                ),
                token,
            )
            .await;
        }
    }
}

/// Automatically rename a newly created Telegram topic based on its first user message
/// if and only if its current name is missing or generic (e.g. "New Session").
/// Never overwrites a manually set topic name.
async fn maybe_auto_name_topic(
    bot: &Bot,
    target: ReplyTarget,
    session_key: SessionKey,
    first_message: &str,
    state: &AppState,
) {
    let Some(tid) = target.thread_id else {
        return;
    };

    let existing = state.store.get_existing(session_key).await;
    if let Some(ref session) = existing {
        if session.topic_name_manual || !is_generic_topic_name(session.topic_name.as_deref()) {
            return;
        }
    }

    let derived = derive_topic_title(first_message);
    if derived.is_empty() {
        return;
    }

    let token = state.config.telegram_bot_token.expose();
    match bot
        .edit_forum_topic(target.chat_id, tid)
        .name(derived.clone())
        .await
    {
        Ok(_) => {
            info!(
                user_id = session_key.user_id,
                chat_id = target.chat_id.0,
                thread_id = tid.0 .0,
                title = %derived,
                "Auto-named Telegram topic via editForumTopic"
            );
        }
        Err(err) => {
            let safe_err = sanitize_output(&err.to_string(), &[token]);
            warn!(
                user_id = session_key.user_id,
                chat_id = target.chat_id.0,
                thread_id = tid.0 .0,
                error = %safe_err,
                "Could not auto-rename topic via editForumTopic; storing derived name locally"
            );
        }
    }

    if let Err(err) = state
        .store
        .set_topic_name_for(session_key, derived, false)
        .await
    {
        warn!(
            user_id = session_key.user_id,
            thread_id = tid.0 .0,
            error = %err,
            "Failed persisting auto-derived topic name"
        );
    }
}

/// Return `true` if a topic name is missing or a generic default placeholder eligible for auto-naming.
pub fn is_generic_topic_name(name: Option<&str>) -> bool {
    let Some(raw) = name.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let lower = raw.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "new session"
            | "new topic"
            | "new chat"
            | "untitled"
            | "sesi baru"
            | "topik baru"
            | "general"
            | "chat baru"
    ) {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("topic #") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

/// Derive a concise, clean topic title (2–5 words, Unicode-safe, max 48 chars)
/// from the user's first message in a new topic.
pub fn derive_topic_title(first_message: &str) -> String {
    const FILLER_WORDS: &[&str] = &[
        "tolong",
        "bantu",
        "bantuin",
        "coba",
        "bikin",
        "bikinin",
        "buat",
        "buatkan",
        "perbaiki",
        "betulin",
        "cek",
        "check",
        "lihat",
        "liat",
        "jalankan",
        "kerjakan",
        "eksekusi",
        "implement",
        "implementasikan",
        "please",
        "pls",
        "help",
        "me",
        "can",
        "you",
        "could",
        "saya",
        "aku",
        "gua",
        "gue",
        "ingin",
        "mau",
        "butuh",
        "untuk",
        "buatlah",
        "dong",
        "ya",
        "yah",
        "fix",
        "make",
        "create",
        "build",
        "update",
        "edit",
        "change",
        "add",
        "write",
        "the",
        "a",
        "an",
        "my",
        "our",
        "this",
        "that",
        "di",
        "ke",
        "dari",
        "yang",
        "pada",
        "dengan",
        "dan",
        "atau",
    ];

    const UPPER_ACRONYMS: &[&str] = &[
        "gpu", "cpu", "ram", "vps", "ssh", "api", "cli", "sql", "url", "http", "https", "ssl",
        "tls", "dns", "ufw", "pm2", "jwt", "npm", "ai", "ui", "ux", "db", "ci", "cd", "tcp", "udp",
        "ip", "utf", "utf8", "utf-8", "md", "json", "yaml", "toml", "html", "css",
    ];

    let first_line = first_message
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .trim_start_matches(['#', '-', '*', '>', '`', ' ']);

    let cleaned_tokens: Vec<String> = first_line
        .split_whitespace()
        .filter(|w| !w.starts_with("http://") && !w.starts_with("https://"))
        .map(|w| {
            w.trim_matches(|c: char| {
                matches!(
                    c,
                    '.' | ',' | '!' | '?' | ':' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '`'
                )
            })
            .to_string()
        })
        .filter(|w| !w.is_empty())
        .collect();

    let mut meaningful: Vec<String> = cleaned_tokens
        .iter()
        .filter(|w| !FILLER_WORDS.contains(&w.to_ascii_lowercase().as_str()))
        .cloned()
        .collect();

    if meaningful.is_empty() {
        meaningful = cleaned_tokens;
    }

    let selected: Vec<String> = meaningful
        .into_iter()
        .take(4)
        .map(|w| {
            let lower = w.to_ascii_lowercase();
            if UPPER_ACRONYMS.contains(&lower.as_str()) {
                lower.to_ascii_uppercase()
            } else if w.chars().any(|c| c.is_uppercase()) {
                w
            } else {
                let mut chars = w.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            }
        })
        .collect();

    let joined = sanitize_topic_title(&selected.join(" "));
    if joined.is_empty() {
        "Session".to_string()
    } else {
        joined
    }
}

fn extract_markdown_title_seed(content: &str, original_name: &str) -> String {
    if let Some(heading) = content
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with('#') && l.trim_start_matches('#').trim().len() >= 3)
    {
        return heading.trim_start_matches('#').trim().to_string();
    }
    Path::new(original_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.replace(['_', '-'], " "))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| original_name.to_string())
}

pub fn sanitize_topic_title(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = single_line.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(collapsed.trim(), MAX_TOPIC_TITLE_CHARS)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn resolve_active_dir(session_dir: &Option<PathBuf>, default_dir: &Path) -> PathBuf {
    session_dir
        .as_ref()
        .filter(|p| p.is_dir())
        .cloned()
        .unwrap_or_else(|| default_dir.to_path_buf())
}

struct TypingGuard {
    cancel: CancellationToken,
}

impl TypingGuard {
    fn stop(self) {
        self.cancel.cancel();
    }
}

impl Drop for TypingGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn start_typing_indicator(bot: Bot, target: ReplyTarget) -> TypingGuard {
    let cancel = CancellationToken::new();
    let child_cancel = cancel.clone();

    tokio::spawn(async move {
        let mut interval = time::interval(TYPING_INTERVAL);
        loop {
            tokio::select! {
                _ = child_cancel.cancelled() => break,
                _ = interval.tick() => {
                    let mut req = bot.send_chat_action(target.chat_id, ChatAction::Typing);
                    if let Some(tid) = target.thread_id {
                        req = req.message_thread_id(tid);
                    }
                    if let Err(err) = req.await {
                        warn!(
                            chat_id = target.chat_id.0,
                            thread_id = ?target.raw_thread_id(),
                            error = %err,
                            "Failed to send typing action"
                        );
                    }
                }
            }
        }
    });

    TypingGuard { cancel }
}

#[derive(Debug, Default)]
struct LiveProgressSummary {
    last_activity: Option<String>,
}

struct LiveProgressHandle {
    finalize_tx: Option<oneshot::Sender<TaskLifecycle>>,
    join: tokio::task::JoinHandle<LiveProgressSummary>,
}

impl LiveProgressHandle {
    fn start(
        bot: Bot,
        target: ReplyTarget,
        session_key: SessionKey,
        task_generation: u64,
        state: Arc<AppState>,
        mut event_rx: mpsc::UnboundedReceiver<AgyStreamEvent>,
    ) -> Self {
        let (finalize_tx, mut finalize_rx) = oneshot::channel::<TaskLifecycle>();
        let cfg = state.progress_config;

        let join = tokio::spawn(async move {
            let started = Instant::now();
            let mut feed =
                ActivityFeed::with_thresholds(started, cfg.idle_notice_after, cfg.long_idle_after);
            let mut progress_msg_id: Option<MessageId> = None;
            let mut last_sent_text: Option<String> = None;
            let mut dirty = false;
            let mut next_allowed_edit_at = started;
            let mut next_idle_tick_at = started + cfg.idle_notice_after;
            let mut events_closed = false;

            loop {
                let wake_at = if dirty {
                    next_allowed_edit_at
                } else {
                    next_idle_tick_at.max(next_allowed_edit_at)
                };
                let sleep_fut = time::sleep_until(tokio::time::Instant::from_std(wake_at));
                tokio::pin!(sleep_fut);

                tokio::select! {
                    biased;
                    fin_res = &mut finalize_rx => {
                        // Drain any remaining streamed events before rendering final status.
                        let secret = state.config.telegram_bot_token.expose();
                        while let Ok(ev) = event_rx.try_recv() {
                            feed.apply_event(&ev, Instant::now(), &[secret]);
                        }
                        let last_activity = feed.last_activity_summary().map(ToString::to_string);
                        if let Ok(terminal) = fin_res {
                            feed.set_lifecycle(terminal);
                            if progress_msg_id.is_some()
                                && state.tasks.is_generation_current(session_key, task_generation)
                            {
                                if let Some(rendered) = feed.render_at(Instant::now()) {
                                    let _ = upsert_progress_message(
                                        &bot,
                                        target,
                                        &mut progress_msg_id,
                                        &mut last_sent_text,
                                        &rendered,
                                        secret,
                                    )
                                    .await;
                                }
                            }
                        }
                        return LiveProgressSummary { last_activity };
                    }
                    maybe_ev = event_rx.recv(), if !events_closed => {
                        match maybe_ev {
                            Some(first_ev) => {
                                let now = Instant::now();
                                let secret = state.config.telegram_bot_token.expose();
                                let mut changed = feed.apply_event(&first_ev, now, &[secret]);
                                // Coalesce burst events arriving simultaneously.
                                while let Ok(more_ev) = event_rx.try_recv() {
                                    if feed.apply_event(&more_ev, now, &[secret]) {
                                        changed = true;
                                    }
                                }
                                next_idle_tick_at = now + cfg.idle_notice_after;
                                if changed {
                                    dirty = true;
                                }
                                if dirty && now >= next_allowed_edit_at {
                                    if !state.tasks.is_generation_current(session_key, task_generation) {
                                        return LiveProgressSummary {
                                            last_activity: feed.last_activity_summary().map(ToString::to_string),
                                        };
                                    }
                                    if let Some(rendered) = feed.render_at(now) {
                                        match upsert_progress_message(
                                            &bot,
                                            target,
                                            &mut progress_msg_id,
                                            &mut last_sent_text,
                                            &rendered,
                                            secret,
                                        )
                                        .await
                                        {
                                            ProgressEditOutcome::Updated
                                            | ProgressEditOutcome::Unchanged => {
                                                dirty = false;
                                                next_allowed_edit_at = Instant::now() + cfg.edit_min_interval;
                                            }
                                            ProgressEditOutcome::RateLimited(wait) => {
                                                feed.set_rate_limit_notice(true);
                                                next_allowed_edit_at = Instant::now() + wait;
                                            }
                                            ProgressEditOutcome::Failed => {
                                                // Keep agent running; retry on next edit window.
                                                next_allowed_edit_at = Instant::now() + cfg.edit_min_interval;
                                            }
                                        }
                                    } else {
                                        dirty = false;
                                    }
                                }
                            }
                            None => {
                                events_closed = true;
                            }
                        }
                    }
                    _ = &mut sleep_fut => {
                        if !state.tasks.is_generation_current(session_key, task_generation) {
                            return LiveProgressSummary {
                                last_activity: feed.last_activity_summary().map(ToString::to_string),
                            };
                        }
                        let now = Instant::now();
                        let idle_due = feed.is_idle_at(now);
                        if !dirty && !idle_due {
                            next_idle_tick_at = feed.last_activity_at() + cfg.idle_notice_after;
                            continue;
                        }
                        let secret = state.config.telegram_bot_token.expose();
                        if let Some(rendered) = feed.render_at(now) {
                            match upsert_progress_message(
                                &bot,
                                target,
                                &mut progress_msg_id,
                                &mut last_sent_text,
                                &rendered,
                                secret,
                            )
                            .await
                            {
                                ProgressEditOutcome::Updated | ProgressEditOutcome::Unchanged => {
                                    let was_dirty = dirty;
                                    dirty = false;
                                    let after = Instant::now();
                                    next_allowed_edit_at = after + cfg.edit_min_interval;
                                    if !was_dirty && idle_due {
                                        next_idle_tick_at = after + cfg.idle_update_interval;
                                    }
                                }
                                ProgressEditOutcome::RateLimited(wait) => {
                                    feed.set_rate_limit_notice(true);
                                    next_allowed_edit_at = Instant::now() + wait;
                                }
                                ProgressEditOutcome::Failed => {
                                    let after = Instant::now();
                                    next_allowed_edit_at = after + cfg.edit_min_interval;
                                    if idle_due {
                                        next_idle_tick_at = after + cfg.idle_update_interval;
                                    }
                                }
                            }
                        } else {
                            dirty = false;
                            next_idle_tick_at = now + cfg.idle_update_interval;
                        }
                    }
                }
            }
        });

        Self {
            finalize_tx: Some(finalize_tx),
            join,
        }
    }

    async fn finish(mut self, terminal: TaskLifecycle) -> LiveProgressSummary {
        if let Some(tx) = self.finalize_tx.take() {
            let _ = tx.send(terminal);
        }
        self.join.await.unwrap_or_default()
    }

    fn abort(mut self) {
        self.finalize_tx.take();
        self.join.abort();
    }
}

enum ProgressEditOutcome {
    Updated,
    Unchanged,
    RateLimited(Duration),
    Failed,
}

async fn upsert_progress_message(
    bot: &Bot,
    target: ReplyTarget,
    progress_msg_id: &mut Option<MessageId>,
    last_sent_text: &mut Option<String>,
    markdown_text: &str,
    secret_token: &str,
) -> ProgressEditOutcome {
    let chunk = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let sanitized = sanitize_output(markdown_text, &[secret_token]);
        render_markdown_to_telegram_chunks(&sanitized, TELEGRAM_SAFE_CHUNK_CHARS)
            .into_iter()
            .next()
    })) {
        Ok(Some(c)) => c,
        _ => return ProgressEditOutcome::Failed,
    };

    if last_sent_text.as_deref() == Some(chunk.html.as_str()) {
        return ProgressEditOutcome::Unchanged;
    }

    let mut use_html = verify_balanced_telegram_html(&chunk.html);
    for _ in 0..2 {
        let body = if use_html {
            &chunk.html
        } else {
            &chunk.plain_fallback
        };
        let res = match *progress_msg_id {
            Some(msg_id) => {
                let mut req = bot.edit_message_text(target.chat_id, msg_id, body);
                if use_html {
                    req = req.parse_mode(ParseMode::Html);
                }
                req.await
            }
            None => {
                let mut req = bot.send_message(target.chat_id, body);
                if use_html {
                    req = req.parse_mode(ParseMode::Html);
                }
                if let Some(tid) = target.thread_id {
                    req = req.message_thread_id(tid);
                }
                req.await
            }
        };

        match res {
            Ok(sent_msg) => {
                if progress_msg_id.is_none() {
                    *progress_msg_id = Some(sent_msg.id);
                }
                *last_sent_text = Some(chunk.html);
                return ProgressEditOutcome::Updated;
            }
            Err(err) if is_telegram_message_not_modified(&err) => {
                *last_sent_text = Some(chunk.html);
                return ProgressEditOutcome::Unchanged;
            }
            Err(err) if use_html && is_telegram_html_parse_error(&err) => {
                use_html = false;
                continue;
            }
            Err(RequestError::RetryAfter(wait)) => {
                let delay = wait.duration().min(Duration::from_secs(60));
                warn!(
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    wait_secs = delay.as_secs(),
                    "Telegram rate-limited live activity update; deferring next edit"
                );
                return ProgressEditOutcome::RateLimited(delay);
            }
            Err(err) => {
                let safe_err = safe_sanitize_for_log(&err.to_string(), secret_token);
                warn!(
                    chat_id = target.chat_id.0,
                    thread_id = ?target.raw_thread_id(),
                    error = %safe_err,
                    "Failed sending/editing live activity preview (keeping agent running)"
                );
                return ProgressEditOutcome::Failed;
            }
        }
    }

    ProgressEditOutcome::Failed
}

fn is_telegram_message_not_modified(err: &RequestError) -> bool {
    err.to_string()
        .to_ascii_lowercase()
        .contains("message is not modified")
}

/// Panic-isolated wrapper around `sanitize_output` for safe logging.
fn safe_sanitize_for_log(text: &str, secret_token: &str) -> String {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sanitize_output(text, &[secret_token])
    }))
    .unwrap_or_else(|_| "[output sanitization error — raw text suppressed]".to_string())
}

/// Centralized thread-safe message delivery.
/// Always preserves `target.thread_id`, runs panic-isolated credential sanitization and
/// Unicode-safe chunking, and NEVER falls back to main chat when topic delivery fails.
pub async fn send_text_with_retry(bot: &Bot, target: ReplyTarget, text: &str, secret_token: &str) {
    send_text_inner(bot, target, text, None, secret_token).await;
}

/// Centralized thread-safe message delivery with an inline keyboard on the final chunk.
pub async fn send_text_with_keyboard_retry(
    bot: &Bot,
    target: ReplyTarget,
    text: &str,
    keyboard: InlineKeyboardMarkup,
    secret_token: &str,
) {
    send_text_inner(bot, target, text, Some(keyboard), secret_token).await;
}

async fn send_text_inner(
    bot: &Bot,
    target: ReplyTarget,
    text: &str,
    keyboard: Option<InlineKeyboardMarkup>,
    secret_token: &str,
) {
    let chunks = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let sanitized = sanitize_output(text, &[secret_token]);
        render_markdown_to_telegram_chunks(&sanitized, TELEGRAM_SAFE_CHUNK_CHARS)
    })) {
        Ok(c) => c,
        Err(_) => {
            error!(
                chat_id = target.chat_id.0,
                thread_id = ?target.raw_thread_id(),
                "Unexpected panic while sanitizing or rendering outgoing Telegram message; dispatcher kept alive"
            );
            let fallback = "An internal error occurred while formatting the response. The bot is still running; please try your request again.".to_string();
            vec![RenderedTelegramChunk {
                html: fallback.clone(),
                plain_fallback: fallback,
            }]
        }
    };

    let last_idx = chunks.len().saturating_sub(1);
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let attach_keyboard = idx == last_idx;
        let mut use_html = verify_balanced_telegram_html(&chunk.html);
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let body = if use_html {
                &chunk.html
            } else {
                &chunk.plain_fallback
            };
            let mut req = bot.send_message(target.chat_id, body);
            if use_html {
                req = req.parse_mode(ParseMode::Html);
            }
            if let Some(tid) = target.thread_id {
                req = req.message_thread_id(tid);
            }
            if attach_keyboard {
                if let Some(kb) = keyboard.as_ref() {
                    req = req.reply_markup(kb.clone());
                }
            }
            let res = req.await;
            match res {
                Ok(_) => break,
                Err(err) if use_html && is_telegram_html_parse_error(&err) => {
                    let safe_err = sanitize_output(&err.to_string(), &[secret_token]);
                    warn!(
                        event = "telegram_html_fallback",
                        chat_id = target.chat_id.0,
                        thread_id = ?target.raw_thread_id(),
                        attempt,
                        error = %safe_err,
                        "Telegram rejected HTML formatting; retrying with clean plain text in same thread"
                    );
                    use_html = false;
                    // Reset attempt counter for the clean plain-text fallback delivery.
                    attempt = 0;
                }
                Err(RequestError::RetryAfter(wait)) if attempt < MAX_TELEGRAM_SEND_ATTEMPTS => {
                    let delay = wait.duration().min(Duration::from_secs(60));
                    warn!(
                        chat_id = target.chat_id.0,
                        thread_id = ?target.raw_thread_id(),
                        attempt,
                        wait_secs = delay.as_secs(),
                        "Telegram rate-limited send_message; waiting before retry"
                    );
                    time::sleep(delay).await;
                }
                Err(err)
                    if is_retryable_telegram_error(&err)
                        && attempt < MAX_TELEGRAM_SEND_ATTEMPTS =>
                {
                    let delay = Duration::from_millis(500 * (1u64 << (attempt - 1)));
                    let safe_err = sanitize_output(&err.to_string(), &[secret_token]);
                    warn!(
                        chat_id = target.chat_id.0,
                        thread_id = ?target.raw_thread_id(),
                        attempt,
                        error = %safe_err,
                        "Transient Telegram API error; retrying in same thread"
                    );
                    time::sleep(delay).await;
                }
                Err(err) => {
                    let safe_err = sanitize_output(&err.to_string(), &[secret_token]);
                    error!(
                        chat_id = target.chat_id.0,
                        thread_id = ?target.raw_thread_id(),
                        attempt,
                        use_html,
                        error = %safe_err,
                        "Failed to deliver Telegram message to target thread (will NOT fall back to main chat)"
                    );
                    break;
                }
            }
        }
    }
}

fn is_telegram_html_parse_error(err: &RequestError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("can't parse entities")
        || lower.contains("cant parse entities")
        || lower.contains("unsupported start tag")
        || lower.contains("unexpected end tag")
        || lower.contains("unclosed start tag")
        || lower.contains("parse_mode")
        || lower.contains("invalid tag")
}

fn is_retryable_telegram_error(err: &RequestError) -> bool {
    matches!(err, RequestError::Network(_) | RequestError::Io(_))
}

fn looks_like_bot_command(text: &str) -> bool {
    let Some(first_token) = text.split_whitespace().next() else {
        return false;
    };
    let Some(rest) = first_token.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') {
        return false;
    }
    let cmd_part = rest.split('@').next().unwrap_or("");
    !cmd_part.is_empty()
        && cmd_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_bot_commands_from_unix_paths() {
        assert!(looks_like_bot_command("/modle"));
        assert!(looks_like_bot_command("/unknown@my_bot arg"));
        assert!(looks_like_bot_command("/delete"));
        assert!(looks_like_bot_command("/deletesession"));
        assert!(looks_like_bot_command("/topics"));
        assert!(looks_like_bot_command("/rename"));
        assert!(!looks_like_bot_command("/etc/nginx/nginx.conf check it"));
        assert!(!looks_like_bot_command("/srv/app"));
        assert!(!looks_like_bot_command("hello world"));
    }

    #[test]
    fn parses_approval_and_topic_delete_callbacks() {
        assert_eq!(
            parse_callback_action("approval:approve:ABCD1234"),
            Some(CallbackAction::Approve("ABCD1234".to_string()))
        );
        assert_eq!(
            parse_callback_action("approval:deny:ABCD1234"),
            Some(CallbackAction::Deny("ABCD1234".to_string()))
        );
        assert_eq!(
            parse_callback_action("topic:delete:42"),
            Some(CallbackAction::DeleteTopic(42))
        );
        assert_eq!(parse_callback_action("topic:delete:0"), None);
        assert_eq!(parse_callback_action("topic:delete:-5"), None);
        assert_eq!(parse_callback_action("topic:delete:main"), None);
        assert_eq!(parse_callback_action("approval:approve:"), None);
        assert_eq!(parse_callback_action("other:action"), None);
    }

    #[test]
    fn derives_clean_topic_titles_and_detects_generic_names() {
        assert!(is_generic_topic_name(None));
        assert!(is_generic_topic_name(Some("")));
        assert!(is_generic_topic_name(Some("New Session")));
        assert!(is_generic_topic_name(Some("new topic")));
        assert!(is_generic_topic_name(Some("Topic #123")));
        assert!(!is_generic_topic_name(Some("Docker Compose")));
        assert!(!is_generic_topic_name(Some("GPU Dashboard")));

        assert_eq!(
            derive_topic_title("Perbaiki Docker Compose"),
            "Docker Compose"
        );
        assert_eq!(
            derive_topic_title("Bikin dashboard monitoring GPU"),
            "Dashboard Monitoring GPU"
        );
        assert_eq!(
            derive_topic_title("🚀 Setup Nginx SSL & PM2 untuk API 🦈"),
            "🚀 Setup Nginx SSL"
        );
        assert_eq!(derive_topic_title("   "), "Session");
    }

    #[test]
    fn reply_target_preserves_thread_identity_in_session_key() {
        let topic_target = ReplyTarget::new(ChatId(100000001), Some(ThreadId(MessageId(77))));
        assert_eq!(topic_target.raw_thread_id(), Some(77));
        assert_eq!(
            topic_target.session_key(100000001),
            SessionKey::new(100000001, 100000001, Some(77))
        );

        let main_target = ReplyTarget::new(ChatId(100000001), None);
        assert_eq!(main_target.raw_thread_id(), None);
        assert_eq!(
            main_target.session_key(100000001),
            SessionKey::main_chat(100000001, 100000001)
        );
    }
}
