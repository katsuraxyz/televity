use std::time::Duration;

use teloxide::prelude::{Request, Requester};
use teloxide::Bot;
use thiserror::Error;
use tokio::time;
use url::Url;

use crate::env_store::validate_telegram_token_format;
use crate::security::sanitize_output;

const GET_ME_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramBotIdentity {
    pub id: u64,
    pub username: String,
    pub first_name: String,
}

#[derive(Debug, Error)]
pub enum TelegramApiError {
    #[error("invalid token format: {0}")]
    InvalidFormat(String),

    #[error("invalid Telegram API URL: {0}")]
    InvalidApiUrl(String),

    #[error("Telegram rejected the bot token (Unauthorized — check @BotFather)")]
    Unauthorized,

    #[error("Telegram Bot API request timed out after {}s", .0.as_secs())]
    Timeout(Duration),

    #[error("could not reach Telegram Bot API: {0}")]
    RequestFailed(String),
}

/// Validate a Telegram Bot Token live via the official Telegram Bot API `getMe` endpoint.
pub async fn validate_bot_token(token: &str) -> Result<TelegramBotIdentity, TelegramApiError> {
    validate_bot_token_with_api_url(token, "https://api.telegram.org").await
}

/// Validate a Telegram Bot Token via `getMe` against a custom API base URL (used for mock tests).
pub async fn validate_bot_token_with_api_url(
    token: &str,
    api_base: &str,
) -> Result<TelegramBotIdentity, TelegramApiError> {
    let trimmed = token.trim();
    validate_telegram_token_format(trimmed).map_err(TelegramApiError::InvalidFormat)?;

    let parsed_url =
        Url::parse(api_base).map_err(|e| TelegramApiError::InvalidApiUrl(e.to_string()))?;

    let bot = Bot::new(trimmed).set_api_url(parsed_url);
    let resp = time::timeout(GET_ME_TIMEOUT, bot.get_me().send())
        .await
        .map_err(|_| TelegramApiError::Timeout(GET_ME_TIMEOUT))?;

    match resp {
        Ok(me) => {
            let username = me.username().to_string();
            Ok(TelegramBotIdentity {
                id: me.id.0,
                username,
                first_name: me.user.first_name,
            })
        }
        Err(teloxide::RequestError::Api(teloxide::ApiError::InvalidToken)) => {
            Err(TelegramApiError::Unauthorized)
        }
        Err(err) => {
            let safe_msg = sanitize_output(&err.to_string(), &[trimmed]);
            let lower = safe_msg.to_ascii_lowercase();
            if lower.contains("unauthorized")
                || lower.contains("invalid bot token")
                || lower.contains("401")
                || lower.contains("not found")
            {
                return Err(TelegramApiError::Unauthorized);
            }
            Err(TelegramApiError::RequestFailed(safe_msg))
        }
    }
}

/// Verified Telegram owner identity obtained through secure single-use pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedOwner {
    pub user_id: u64,
    pub username: Option<String>,
    pub first_name: String,
}

/// Generate a high-entropy single-use pairing code (e.g. `AGY-7F3A-9C2E`) using OS randomness
/// (`/dev/urandom` on Unix, falling back to high-res timestamp + PID hash).
pub fn generate_pairing_code() -> String {
    use sha2::{Digest, Sha256};

    let mut entropy = [0u8; 32];
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut entropy);
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(entropy);
    hasher.update(std::process::id().to_le_bytes());
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(now_nanos.to_le_bytes());
    let digest = hasher.finalize();
    let hex_str = hex::encode(&digest[..4]).to_ascii_uppercase();
    format!("AGY-{}-{}", &hex_str[0..4], &hex_str[4..8])
}

/// Temporarily poll Telegram `getUpdates` directly (WITHOUT starting the command dispatcher)
/// until a private chat message matches the exact single-use `expected_code`.
///
/// Security guarantees:
/// - NEVER executes any bot commands or AI prompts during pairing.
/// - Ignores non-private chats (groups/channels) and bots.
/// - Ignores messages that do not match the exact single-use `expected_code`.
/// - Never logs or exposes `token` in errors.
pub async fn wait_for_owner_pairing(
    token: &str,
    expected_code: &str,
    timeout: Duration,
) -> Result<PairedOwner, TelegramApiError> {
    wait_for_owner_pairing_with_api_url(token, "https://api.telegram.org", expected_code, timeout)
        .await
}

pub async fn wait_for_owner_pairing_with_api_url(
    token: &str,
    api_base: &str,
    expected_code: &str,
    timeout: Duration,
) -> Result<PairedOwner, TelegramApiError> {
    let trimmed = token.trim();
    validate_telegram_token_format(trimmed).map_err(TelegramApiError::InvalidFormat)?;

    let base = api_base.trim_end_matches('/');
    let _ = Url::parse(base).map_err(|e| TelegramApiError::InvalidApiUrl(e.to_string()))?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| {
            TelegramApiError::RequestFailed(sanitize_output(&e.to_string(), &[trimmed]))
        })?;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut offset: Option<i64> = None;
    let code_norm = expected_code.trim();
    if code_norm.is_empty() {
        return Err(TelegramApiError::InvalidFormat(
            "pairing code cannot be empty".to_string(),
        ));
    }

    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let poll_secs = remaining.as_secs().min(3);
        let url = format!("{base}/bot{trimmed}/getUpdates");
        let mut body = serde_json::json!({
            "timeout": poll_secs,
            "allowed_updates": ["message"]
        });
        if let Some(next_offset) = offset {
            body["offset"] = serde_json::json!(next_offset);
        }

        let resp = match time::timeout(
            Duration::from_secs(poll_secs + 4),
            client.post(&url).json(&body).send(),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Err(TelegramApiError::RequestFailed(sanitize_output(
                    &e.to_string(),
                    &[trimmed],
                )));
            }
            Err(_) => continue,
        };

        if resp.status().as_u16() == 401 {
            return Err(TelegramApiError::Unauthorized);
        }

        let payload: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                return Err(TelegramApiError::RequestFailed(sanitize_output(
                    &e.to_string(),
                    &[trimmed],
                )));
            }
        };

        if payload.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let desc = payload
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("Telegram getUpdates failed");
            let safe = sanitize_output(desc, &[trimmed]);
            if safe.to_ascii_lowercase().contains("unauthorized") {
                return Err(TelegramApiError::Unauthorized);
            }
            return Err(TelegramApiError::RequestFailed(safe));
        }

        if let Some(updates) = payload.get("result").and_then(|v| v.as_array()) {
            for upd in updates {
                if let Some(uid) = upd.get("update_id").and_then(|v| v.as_i64()) {
                    offset = Some(offset.map_or(uid + 1, |cur| cur.max(uid + 1)));
                }
                let Some(msg) = upd.get("message") else {
                    continue;
                };
                // Strictly private chats only
                let chat_type = msg
                    .get("chat")
                    .and_then(|c| c.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if chat_type != "private" {
                    continue;
                }
                let Some(chat_id) = msg
                    .get("chat")
                    .and_then(|c| c.get("id"))
                    .and_then(|v| v.as_i64())
                else {
                    continue;
                };
                // Reject bot accounts (and any payload without explicit is_bot == false)
                let from = match msg.get("from") {
                    Some(f) => f,
                    None => continue,
                };
                if from.get("is_bot").and_then(|v| v.as_bool()) != Some(false) {
                    continue;
                }
                let text = msg
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                // Exact single-use code match (also accept `/start <CODE>` deep-link format)
                let matched = text == code_norm
                    || text
                        .strip_prefix("/start ")
                        .is_some_and(|rest| rest.trim() == code_norm);
                if !matched {
                    continue;
                }

                let Some(user_id) = from.get("id").and_then(|v| v.as_u64()) else {
                    continue;
                };
                if chat_id <= 0 || chat_id as u64 != user_id {
                    continue;
                }
                let first_name = from
                    .get("first_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Owner")
                    .to_string();
                let username = from
                    .get("username")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);

                // Acknowledge offset cleanly so this pairing message is not reprocessed later.
                let _ = client
                    .post(&url)
                    .json(&serde_json::json!({ "offset": offset, "timeout": 0 }))
                    .send()
                    .await;

                return Ok(PairedOwner {
                    user_id,
                    username,
                    first_name,
                });
            }
        }

        time::sleep(Duration::from_millis(200)).await;
    }

    Err(TelegramApiError::Timeout(timeout))
}
