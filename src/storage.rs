use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::config::ensure_dir_restricted;

const STORAGE_VERSION: u32 = 3;
const SESSIONS_FILENAME: &str = "sessions.json";
const MAX_EXTRA_DIRS_PER_USER: usize = 16;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Composite session identity: `(telegram_user_id, chat_id, message_thread_id)`.
///
/// - `thread_id: None` represents the main/default private chat conversation.
/// - `thread_id: Some(tid)` represents an isolated Telegram private-chat topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionKey {
    pub user_id: u64,
    pub chat_id: i64,
    pub thread_id: Option<i32>,
}

impl SessionKey {
    pub fn new(user_id: u64, chat_id: i64, thread_id: Option<i32>) -> Self {
        Self {
            user_id,
            chat_id,
            thread_id,
        }
    }

    pub fn main_chat(user_id: u64, chat_id: i64) -> Self {
        Self {
            user_id,
            chat_id,
            thread_id: None,
        }
    }

    pub fn is_topic(&self) -> bool {
        self.thread_id.is_some()
    }

    pub fn to_storage_key(&self) -> String {
        match self.thread_id {
            Some(tid) => format!("{}:{}:{tid}", self.user_id, self.chat_id),
            None => format!("{}:{}:main", self.user_id, self.chat_id),
        }
    }

    pub fn from_storage_key(raw: &str) -> Option<Self> {
        let mut parts = raw.split(':');
        let user_str = parts.next()?;
        let chat_str = parts.next()?;
        let thread_str = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let user_id = user_str.parse::<u64>().ok()?;
        let chat_id = chat_str.parse::<i64>().ok()?;
        let thread_id = if thread_str == "main" {
            None
        } else {
            Some(thread_str.parse::<i32>().ok()?)
        };
        Some(Self {
            user_id,
            chat_id,
            thread_id,
        })
    }

    pub fn display_label(&self) -> String {
        match self.thread_id {
            Some(tid) => format!("Topic #{tid}"),
            None => "Main Chat".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsageRecord {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub cache_read_tokens: u64,
    pub total_tokens: u64,
}

/// Explicit session lifecycle state:
/// - `Active`: session is actively receiving prompts.
/// - `Archived`: session is paused/archived while preserving its full conversation ID,
///   Telegram thread, model, workspace, and message count until `/resume` is invoked.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    #[default]
    Active,
    Archived,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserSession {
    pub user_id: u64,
    #[serde(default)]
    pub chat_id: i64,
    #[serde(default)]
    pub thread_id: Option<i32>,
    #[serde(default)]
    pub topic_name: Option<String>,
    #[serde(default)]
    pub topic_name_manual: bool,
    #[serde(default)]
    pub status: SessionStatus,
    #[serde(default)]
    pub archived_at: Option<DateTime<Utc>>,
    pub conversation_id: Option<String>,
    pub model: String,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    #[serde(default)]
    pub extra_dirs: Vec<PathBuf>,
    pub message_count: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_usage: Option<TokenUsageRecord>,
}

impl UserSession {
    pub fn is_archived(&self) -> bool {
        self.status == SessionStatus::Archived
    }
    pub fn session_key(&self) -> SessionKey {
        let effective_chat = if self.chat_id == 0 {
            self.user_id as i64
        } else {
            self.chat_id
        };
        SessionKey::new(self.user_id, effective_chat, self.thread_id)
    }

    pub fn display_topic_name(&self) -> String {
        if let Some(name) = self
            .topic_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return name.to_string();
        }
        self.session_key().display_label()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionFile {
    version: u32,
    sessions: BTreeMap<String, UserSession>,
}

impl Default for SessionFile {
    fn default() -> Self {
        Self {
            version: STORAGE_VERSION,
            sessions: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("failed to initialize session directory '{path}': {message}")]
    InitDir { path: PathBuf, message: String },

    #[error("failed to read session file '{path}': {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse session file '{path}': {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to write session file '{path}': {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("maximum number of attached directories ({0}) reached; use `/adddir clear` or `/adddir remove <path>` first")]
    ExtraDirLimitReached(usize),
}

/// Lightweight, crash-safe JSON session store with restricted file permissions (`0o600`).
/// Supports per-topic isolated sessions keyed by `(user_id, chat_id, thread_id)` and
/// lossless automatic migration from legacy v2 per-user `sessions.json`.
pub struct SessionStore {
    file_path: PathBuf,
    default_model: String,
    available_models: Vec<String>,
    state: RwLock<SessionFile>,
}

impl SessionStore {
    pub fn load_or_create(
        data_dir: &Path,
        default_model: String,
        available_models: Vec<String>,
    ) -> Result<Self, StorageError> {
        ensure_dir_restricted(data_dir, 0o700).map_err(|e| StorageError::InitDir {
            path: data_dir.to_path_buf(),
            message: e.to_string(),
        })?;

        let file_path = data_dir.join(SESSIONS_FILENAME);
        let data = if file_path.exists() {
            enforce_file_mode_0600(&file_path)?;
            let raw = fs::read_to_string(&file_path).map_err(|source| StorageError::Read {
                path: file_path.clone(),
                source,
            })?;
            let parsed = serde_json::from_str::<SessionFile>(&raw).map_err(|source| {
                StorageError::Parse {
                    path: file_path.clone(),
                    source,
                }
            })?;
            let (migrated, changed) = migrate_session_file(parsed);
            if changed {
                atomic_write_json(&file_path, &migrated)?;
            }
            migrated
        } else {
            let empty = SessionFile::default();
            atomic_write_json(&file_path, &empty)?;
            empty
        };

        Ok(Self {
            file_path,
            default_model,
            available_models,
            state: RwLock::new(data),
        })
    }

    /// Return the current session for a `(user_id, chat_id, thread_id)` key
    /// (creating an in-memory default if not yet saved).
    pub async fn get_or_default_for(&self, key: SessionKey) -> UserSession {
        let guard = self.state.read().await;
        let storage_key = key.to_storage_key();
        if let Some(session) = guard.sessions.get(&storage_key) {
            let mut cloned = session.clone();
            cloned.chat_id = key.chat_id;
            cloned.thread_id = key.thread_id;
            if !self.available_models.iter().any(|m| m == &cloned.model) {
                cloned.model = self.default_model.clone();
            }
            return cloned;
        }
        self.new_default_session(key, Utc::now())
    }

    /// Return an existing persisted session if present (without synthesizing a default).
    pub async fn get_existing(&self, key: SessionKey) -> Option<UserSession> {
        let guard = self.state.read().await;
        guard.sessions.get(&key.to_storage_key()).cloned()
    }

    /// Legacy convenience wrapper for main private chat (`chat_id == user_id as i64`, `thread_id == None`).
    pub async fn get_or_default(&self, user_id: u64) -> UserSession {
        self.get_or_default_for(SessionKey::main_chat(user_id, user_id as i64))
            .await
    }

    fn new_default_session(&self, key: SessionKey, now: DateTime<Utc>) -> UserSession {
        UserSession {
            user_id: key.user_id,
            chat_id: key.chat_id,
            thread_id: key.thread_id,
            topic_name: None,
            topic_name_manual: false,
            status: SessionStatus::Active,
            archived_at: None,
            conversation_id: None,
            model: self.default_model.clone(),
            working_dir: None,
            extra_dirs: Vec::new(),
            message_count: 0,
            created_at: now,
            updated_at: now,
            last_usage: None,
        }
    }

    /// Persist conversation ID and token stats after a successful Antigravity turn for `key`.
    pub async fn record_turn_for(
        &self,
        key: SessionKey,
        conversation_id: String,
        model: String,
        usage: Option<TokenUsageRecord>,
    ) -> Result<UserSession, StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: model.clone(),
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });
        entry.chat_id = key.chat_id;
        entry.thread_id = key.thread_id;
        entry.conversation_id = Some(conversation_id);
        entry.model = model;
        entry.message_count = entry.message_count.saturating_add(1);
        entry.updated_at = now;
        entry.last_usage = usage;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(snapshot)
    }

    pub async fn record_turn(
        &self,
        user_id: u64,
        conversation_id: String,
        model: String,
        usage: Option<TokenUsageRecord>,
    ) -> Result<UserSession, StorageError> {
        self.record_turn_for(
            SessionKey::main_chat(user_id, user_id as i64),
            conversation_id,
            model,
            usage,
        )
        .await
    }

    /// Update the selected model for `key` while preserving its active conversation ID.
    pub async fn set_model_for(
        &self,
        key: SessionKey,
        model: String,
    ) -> Result<UserSession, StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: model.clone(),
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });
        entry.chat_id = key.chat_id;
        entry.thread_id = key.thread_id;
        entry.model = model;
        entry.updated_at = now;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(snapshot)
    }

    pub async fn set_model(
        &self,
        user_id: u64,
        model: String,
    ) -> Result<UserSession, StorageError> {
        self.set_model_for(SessionKey::main_chat(user_id, user_id as i64), model)
            .await
    }

    /// Update the active VPS project working directory for `key`.
    pub async fn set_working_dir_for(
        &self,
        key: SessionKey,
        dir: PathBuf,
    ) -> Result<UserSession, StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let default_model = self.default_model.clone();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: default_model,
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });
        entry.chat_id = key.chat_id;
        entry.thread_id = key.thread_id;
        entry.working_dir = Some(dir);
        entry.updated_at = now;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(snapshot)
    }

    pub async fn set_working_dir(
        &self,
        user_id: u64,
        dir: PathBuf,
    ) -> Result<UserSession, StorageError> {
        self.set_working_dir_for(SessionKey::main_chat(user_id, user_id as i64), dir)
            .await
    }

    /// Attach an additional project directory to pass via `--add-dir` for `key`.
    pub async fn add_extra_dir_for(
        &self,
        key: SessionKey,
        dir: PathBuf,
    ) -> Result<(UserSession, bool), StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let default_model = self.default_model.clone();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: default_model,
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });

        if entry.extra_dirs.iter().any(|d| d == &dir) {
            return Ok((entry.clone(), false));
        }
        if entry.extra_dirs.len() >= MAX_EXTRA_DIRS_PER_USER {
            return Err(StorageError::ExtraDirLimitReached(MAX_EXTRA_DIRS_PER_USER));
        }
        entry.chat_id = key.chat_id;
        entry.thread_id = key.thread_id;
        entry.extra_dirs.push(dir);
        entry.updated_at = now;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok((snapshot, true))
    }

    pub async fn add_extra_dir(
        &self,
        user_id: u64,
        dir: PathBuf,
    ) -> Result<(UserSession, bool), StorageError> {
        self.add_extra_dir_for(SessionKey::main_chat(user_id, user_id as i64), dir)
            .await
    }

    /// Remove an attached extra project directory for `key`.
    pub async fn remove_extra_dir_for(
        &self,
        key: SessionKey,
        dir: &Path,
    ) -> Result<(UserSession, bool), StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let default_model = self.default_model.clone();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: default_model,
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });

        let before = entry.extra_dirs.len();
        entry.extra_dirs.retain(|d| d != dir);
        let removed = entry.extra_dirs.len() != before;
        if removed {
            entry.updated_at = now;
            let snapshot = entry.clone();
            guard.version = STORAGE_VERSION;
            atomic_write_json(&self.file_path, &guard)?;
            return Ok((snapshot, true));
        }
        Ok((entry.clone(), false))
    }

    pub async fn remove_extra_dir(
        &self,
        user_id: u64,
        dir: &Path,
    ) -> Result<(UserSession, bool), StorageError> {
        self.remove_extra_dir_for(SessionKey::main_chat(user_id, user_id as i64), dir)
            .await
    }

    /// Clear all attached extra directories for `key`.
    pub async fn clear_extra_dirs_for(&self, key: SessionKey) -> Result<UserSession, StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let default_model = self.default_model.clone();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: default_model,
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });
        entry.extra_dirs.clear();
        entry.updated_at = now;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(snapshot)
    }

    pub async fn clear_extra_dirs(&self, user_id: u64) -> Result<UserSession, StorageError> {
        self.clear_extra_dirs_for(SessionKey::main_chat(user_id, user_id as i64))
            .await
    }

    /// Persist a topic's name and whether it was set manually by the user.
    pub async fn set_topic_name_for(
        &self,
        key: SessionKey,
        name: String,
        manual: bool,
    ) -> Result<UserSession, StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let default_model = self.default_model.clone();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: default_model,
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });
        entry.chat_id = key.chat_id;
        entry.thread_id = key.thread_id;
        entry.topic_name = Some(name);
        if manual {
            entry.topic_name_manual = true;
        }
        entry.updated_at = now;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(snapshot)
    }

    /// Start a new conversation for `key` (clears conversation_id, preserves model, dirs, and topic metadata).
    pub async fn start_new_conversation_for(
        &self,
        key: SessionKey,
    ) -> Result<Option<String>, StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let storage_key = key.to_storage_key();
        let previous = if let Some(entry) = guard.sessions.get_mut(&storage_key) {
            let prev = entry.conversation_id.take();
            entry.updated_at = now;
            prev
        } else {
            None
        };
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(previous)
    }

    pub async fn start_new_conversation(
        &self,
        user_id: u64,
    ) -> Result<Option<String>, StorageError> {
        self.start_new_conversation_for(SessionKey::main_chat(user_id, user_id as i64))
            .await
    }

    /// Reset conversation context, project directory overrides, and model to defaults for `key`.
    /// For topic sessions, preserves the topic's name metadata so the topic stays labeled.
    /// Other topics and sessions are never modified.
    pub async fn reset_session_for(&self, key: SessionKey) -> Result<Option<String>, StorageError> {
        let mut guard = self.state.write().await;
        let storage_key = key.to_storage_key();
        let previous = if key.is_topic() {
            if let Some(entry) = guard.sessions.get_mut(&storage_key) {
                let prev = entry.conversation_id.take();
                entry.model = self.default_model.clone();
                entry.working_dir = None;
                entry.extra_dirs.clear();
                entry.message_count = 0;
                entry.last_usage = None;
                entry.updated_at = Utc::now();
                prev
            } else {
                None
            }
        } else {
            guard
                .sessions
                .remove(&storage_key)
                .and_then(|s| s.conversation_id)
        };
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(previous)
    }

    pub async fn reset_session(&self, user_id: u64) -> Result<Option<String>, StorageError> {
        self.reset_session_for(SessionKey::main_chat(user_id, user_id as i64))
            .await
    }

    /// Archive a session without deleting its conversation ID, history, model, workspace,
    /// or Telegram topic mapping. Archived sessions can be reopened cleanly via `resume_session_for`.
    pub async fn archive_session_for(&self, key: SessionKey) -> Result<UserSession, StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let default_model = self.default_model.clone();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: default_model,
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });
        entry.chat_id = key.chat_id;
        entry.thread_id = key.thread_id;
        entry.status = SessionStatus::Archived;
        entry.archived_at = Some(now);
        entry.updated_at = now;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(snapshot)
    }

    /// Resume a previously archived session, keeping its exact conversation ID, history,
    /// model, workspace, and Telegram topic intact.
    pub async fn resume_session_for(
        &self,
        key: SessionKey,
    ) -> Result<(UserSession, bool), StorageError> {
        let mut guard = self.state.write().await;
        let now = Utc::now();
        let default_model = self.default_model.clone();
        let storage_key = key.to_storage_key();
        let entry = guard
            .sessions
            .entry(storage_key)
            .or_insert_with(|| UserSession {
                user_id: key.user_id,
                chat_id: key.chat_id,
                thread_id: key.thread_id,
                topic_name: None,
                topic_name_manual: false,
                status: SessionStatus::Active,
                archived_at: None,
                conversation_id: None,
                model: default_model,
                working_dir: None,
                extra_dirs: Vec::new(),
                message_count: 0,
                created_at: now,
                updated_at: now,
                last_usage: None,
            });
        let was_archived = entry.status == SessionStatus::Archived;
        entry.chat_id = key.chat_id;
        entry.thread_id = key.thread_id;
        entry.status = SessionStatus::Active;
        entry.archived_at = None;
        entry.updated_at = now;

        let snapshot = entry.clone();
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok((snapshot, was_archived))
    }

    /// Atomically delete ONLY the session identified by `key` from `sessions.json`.
    /// Leaves all other sessions intact.
    pub async fn delete_session(
        &self,
        key: SessionKey,
    ) -> Result<Option<UserSession>, StorageError> {
        let mut guard = self.state.write().await;
        let removed = guard.sessions.remove(&key.to_storage_key());
        guard.version = STORAGE_VERSION;
        atomic_write_json(&self.file_path, &guard)?;
        Ok(removed)
    }

    /// List all persisted sessions belonging to `(user_id, chat_id)`, ordered with
    /// Main Chat first and topics sorted by most recently updated.
    pub async fn list_sessions_for_user(&self, user_id: u64, chat_id: i64) -> Vec<UserSession> {
        let guard = self.state.read().await;
        let mut items: Vec<UserSession> = guard
            .sessions
            .values()
            .filter(|s| {
                let effective_chat = if s.chat_id == 0 {
                    s.user_id as i64
                } else {
                    s.chat_id
                };
                s.user_id == user_id && effective_chat == chat_id
            })
            .cloned()
            .collect();

        items.sort_by(|a, b| match (a.thread_id, b.thread_id) {
            (None, Some(_)) => std::cmp::Ordering::Less,
            (Some(_), None) => std::cmp::Ordering::Greater,
            _ => b.updated_at.cmp(&a.updated_at),
        });
        items
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }
}

/// Migrate legacy v2 (`"<user_id>"`) keys to v3 (`"<user_id>:<chat_id>:main"`) without losing data.
fn migrate_session_file(mut file: SessionFile) -> (SessionFile, bool) {
    let mut changed = file.version < STORAGE_VERSION;
    let mut migrated = BTreeMap::new();

    for (raw_key, mut session) in std::mem::take(&mut file.sessions) {
        if let Some(parsed_key) = SessionKey::from_storage_key(&raw_key) {
            session.user_id = parsed_key.user_id;
            session.chat_id = parsed_key.chat_id;
            session.thread_id = parsed_key.thread_id;
            migrated.insert(parsed_key.to_storage_key(), session);
        } else if let Ok(legacy_uid) = raw_key.parse::<u64>() {
            let effective_uid = if session.user_id == 0 {
                legacy_uid
            } else {
                session.user_id
            };
            let effective_chat = if session.chat_id == 0 {
                effective_uid as i64
            } else {
                session.chat_id
            };
            let key = SessionKey::new(effective_uid, effective_chat, session.thread_id);
            session.user_id = effective_uid;
            session.chat_id = effective_chat;
            migrated.insert(key.to_storage_key(), session);
            changed = true;
        } else {
            // Preserve unknown entries rather than silently dropping user data.
            migrated.insert(raw_key, session);
        }
    }

    file.version = STORAGE_VERSION;
    file.sessions = migrated;
    (file, changed)
}

fn atomic_write_json(path: &Path, data: &SessionFile) -> Result<(), StorageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".sessions.json.tmp.{}.{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let json = serde_json::to_vec_pretty(data).map_err(|source| StorageError::Parse {
        path: path.to_path_buf(),
        source,
    })?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(&tmp_path)
        .map_err(|source| StorageError::Write {
            path: tmp_path.clone(),
            source,
        })?;

    if let Err(source) = file.write_all(&json).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Write {
            path: tmp_path,
            source,
        });
    }
    drop(file);

    fs::rename(&tmp_path, path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        StorageError::Write {
            path: path.to_path_buf(),
            source,
        }
    })?;

    enforce_file_mode_0600(path)?;
    Ok(())
}

fn enforce_file_mode_0600(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            StorageError::Write {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn persists_sessions_and_project_dirs_across_restarts_with_0600_perms() {
        let tmp = TempDir::new().unwrap();
        let models = vec![
            "gemini-4-carbon-medium".to_string(),
            "gemini-4-neon-high".to_string(),
        ];

        {
            let store = SessionStore::load_or_create(
                tmp.path(),
                "gemini-4-carbon-medium".to_string(),
                models.clone(),
            )
            .unwrap();

            store
                .set_working_dir(12345, PathBuf::from("/srv/my-project"))
                .await
                .unwrap();
            let (_, added) = store
                .add_extra_dir(12345, PathBuf::from("/etc/nginx"))
                .await
                .unwrap();
            assert!(added);

            let usage = TokenUsageRecord {
                input_tokens: 100,
                output_tokens: 20,
                thinking_tokens: 10,
                cache_read_tokens: 50,
                total_tokens: 120,
            };

            let updated = store
                .record_turn(
                    12345,
                    "conv-abc-123".to_string(),
                    "gemini-4-neon-high".to_string(),
                    Some(usage.clone()),
                )
                .await
                .unwrap();
            assert_eq!(updated.conversation_id.as_deref(), Some("conv-abc-123"));
            assert_eq!(updated.message_count, 1);
            assert_eq!(updated.last_usage, Some(usage));
        }

        // Reload from disk (simulating bot restart)
        let reloaded =
            SessionStore::load_or_create(tmp.path(), "gemini-4-carbon-medium".to_string(), models)
                .unwrap();
        let session = reloaded.get_or_default(12345).await;
        assert_eq!(session.conversation_id.as_deref(), Some("conv-abc-123"));
        assert_eq!(session.model, "gemini-4-neon-high");
        assert_eq!(session.working_dir, Some(PathBuf::from("/srv/my-project")));
        assert_eq!(session.extra_dirs, vec![PathBuf::from("/etc/nginx")]);
        assert_eq!(session.message_count, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(reloaded.file_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }
    }

    #[tokio::test]
    async fn new_preserves_model_and_dirs_while_reset_clears_all() {
        let tmp = TempDir::new().unwrap();
        let models = vec![
            "gemini-4-carbon-medium".to_string(),
            "gemini-4-neon-high".to_string(),
        ];
        let store =
            SessionStore::load_or_create(tmp.path(), "gemini-4-carbon-medium".to_string(), models)
                .unwrap();

        store
            .set_working_dir(77, PathBuf::from("/opt/app"))
            .await
            .unwrap();
        store
            .record_turn(
                77,
                "conv-1".to_string(),
                "gemini-4-neon-high".to_string(),
                None,
            )
            .await
            .unwrap();

        let prev = store.start_new_conversation(77).await.unwrap();
        assert_eq!(prev.as_deref(), Some("conv-1"));
        let after_new = store.get_or_default(77).await;
        assert_eq!(after_new.conversation_id, None);
        assert_eq!(after_new.model, "gemini-4-neon-high");
        assert_eq!(after_new.working_dir, Some(PathBuf::from("/opt/app")));

        let prev2 = store.reset_session(77).await.unwrap();
        assert_eq!(prev2, None);
        let after_reset = store.get_or_default(77).await;
        assert_eq!(after_reset.conversation_id, None);
        assert_eq!(after_reset.model, "gemini-4-carbon-medium");
        assert_eq!(after_reset.working_dir, None);
        assert_eq!(after_reset.message_count, 0);
    }

    #[tokio::test]
    async fn migrates_legacy_v2_sessions_losslessly_and_isolates_topics_across_restarts() {
        let tmp = TempDir::new().unwrap();
        let legacy_json = r#"{
  "version": 2,
  "sessions": {
    "100000001": {
      "user_id": 100000001,
      "conversation_id": "legacy-main-conv",
      "model": "gemini-4-neon-high",
      "working_dir": "/root/src",
      "extra_dirs": ["/root/agrouter"],
      "message_count": 7,
      "created_at": "2026-12-16T10:00:00Z",
      "updated_at": "2026-12-16T11:00:00Z",
      "last_usage": null
    }
  }
}"#;
        fs::write(tmp.path().join("sessions.json"), legacy_json).unwrap();

        let models = vec![
            "gemini-4-carbon-medium".to_string(),
            "gemini-4-neon-high".to_string(),
        ];

        let main_key = SessionKey::main_chat(100000001, 100000001);
        let topic_a = SessionKey::new(100000001, 100000001, Some(101));
        let topic_b = SessionKey::new(100000001, 100000001, Some(202));

        {
            let store = SessionStore::load_or_create(
                tmp.path(),
                "gemini-4-carbon-medium".to_string(),
                models.clone(),
            )
            .unwrap();

            // Legacy main session is completely preserved
            let main = store.get_or_default_for(main_key).await;
            assert_eq!(main.conversation_id.as_deref(), Some("legacy-main-conv"));
            assert_eq!(main.model, "gemini-4-neon-high");
            assert_eq!(main.working_dir, Some(PathBuf::from("/root/src")));
            assert_eq!(main.extra_dirs, vec![PathBuf::from("/root/agrouter")]);
            assert_eq!(main.message_count, 7);

            // Topic A gets its own model, workspace, name, and conversation
            store
                .set_topic_name_for(topic_a, "Docker Compose".to_string(), false)
                .await
                .unwrap();
            store
                .set_working_dir_for(topic_a, PathBuf::from("/srv/docker"))
                .await
                .unwrap();
            store
                .record_turn_for(
                    topic_a,
                    "conv-topic-a".to_string(),
                    "gemini-4-carbon-medium".to_string(),
                    None,
                )
                .await
                .unwrap();

            // Topic B gets a completely separate session
            store
                .set_topic_name_for(topic_b, "GPU Dashboard".to_string(), true)
                .await
                .unwrap();
            store
                .set_working_dir_for(topic_b, PathBuf::from("/srv/gpu"))
                .await
                .unwrap();
            store
                .record_turn_for(
                    topic_b,
                    "conv-topic-b".to_string(),
                    "gemini-4-neon-high".to_string(),
                    None,
                )
                .await
                .unwrap();

            // Resetting Topic A must not affect Topic B or Main Chat, and keeps Topic A's name
            store.reset_session_for(topic_a).await.unwrap();
            let a_after_reset = store.get_or_default_for(topic_a).await;
            assert_eq!(a_after_reset.conversation_id, None);
            assert_eq!(a_after_reset.topic_name.as_deref(), Some("Docker Compose"));

            let b_check = store.get_or_default_for(topic_b).await;
            assert_eq!(b_check.conversation_id.as_deref(), Some("conv-topic-b"));

            // Deleting Topic A removes ONLY Topic A
            let deleted = store.delete_session(topic_a).await.unwrap();
            assert!(deleted.is_some());
            assert!(store.get_existing(topic_a).await.is_none());
        }

        // Reload after restart: Main Chat and Topic B remain intact; Topic A stays deleted
        let reloaded =
            SessionStore::load_or_create(tmp.path(), "gemini-4-carbon-medium".to_string(), models)
                .unwrap();
        assert!(reloaded.get_existing(topic_a).await.is_none());
        let main_reloaded = reloaded.get_or_default_for(main_key).await;
        assert_eq!(
            main_reloaded.conversation_id.as_deref(),
            Some("legacy-main-conv")
        );
        let b_reloaded = reloaded.get_or_default_for(topic_b).await;
        assert_eq!(b_reloaded.conversation_id.as_deref(), Some("conv-topic-b"));
        assert_eq!(b_reloaded.model, "gemini-4-neon-high");
        assert_eq!(b_reloaded.working_dir, Some(PathBuf::from("/srv/gpu")));
        assert_eq!(b_reloaded.topic_name.as_deref(), Some("GPU Dashboard"));
        assert!(b_reloaded.topic_name_manual);

        let listed = reloaded.list_sessions_for_user(100000001, 100000001).await;
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].thread_id, None); // Main Chat first
        assert_eq!(listed[1].thread_id, Some(202));
    }
}
