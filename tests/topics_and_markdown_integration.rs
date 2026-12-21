use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use teloxide::types::{CallbackQuery, Me, Message};
use teloxide::Bot;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time;
use tokio_util::sync::CancellationToken;
use url::Url;

use televity::admin::AdminExecutor;
use televity::agy::{AgyClient, AgySandboxConfig};
use televity::approval::ApprovalManager;
use televity::attachments::{RecentAttachmentStore, RECENT_ATTACHMENT_TTL};
use televity::config::{Config, SecretString};
use televity::markdown_html::verify_balanced_telegram_html;
use televity::security::RateLimiter;
use televity::storage::{SessionKey, SessionStore};
use televity::tasks::TaskManager;
use televity::telegram::{handle_callback_query, handle_message, AppState, LiveProgressConfig};

const TEST_TOKEN: &str = "123456789:TEST_SECRET_TOKEN_FOR_TOPICS_SUITE";
const OWNER_UID: u64 = 100000001;
const OWNER_CHAT_ID: i64 = 100000001;

#[derive(Debug, Clone)]
struct RecordedCall {
    endpoint: String,
    json_body: Option<Value>,
    raw_body: String,
}

struct MockTelegramServer {
    base_url: Url,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    fail_delete_forum_topic: Arc<AtomicBool>,
    reject_html_parse: Arc<AtomicBool>,
    fail_edits: Arc<AtomicBool>,
    retry_after_edits_remaining: Arc<AtomicUsize>,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl MockTelegramServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = Url::parse(&format!("http://{addr}")).unwrap();

        let calls: Arc<Mutex<Vec<RecordedCall>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_delete_forum_topic = Arc::new(AtomicBool::new(false));
        let reject_html_parse = Arc::new(AtomicBool::new(false));
        let fail_edits = Arc::new(AtomicBool::new(false));
        let retry_after_edits_remaining = Arc::new(AtomicUsize::new(0));
        let next_msg_id = Arc::new(AtomicI32::new(9001));
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));

        let calls_clone = Arc::clone(&calls);
        let fail_del_clone = Arc::clone(&fail_delete_forum_topic);
        let reject_html_clone = Arc::clone(&reject_html_parse);
        let fail_edits_clone = Arc::clone(&fail_edits);
        let retry_after_clone = Arc::clone(&retry_after_edits_remaining);
        let next_msg_id_clone = Arc::clone(&next_msg_id);
        let files_clone = Arc::clone(&files);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let calls = Arc::clone(&calls_clone);
                let fail_del = Arc::clone(&fail_del_clone);
                let reject_html = Arc::clone(&reject_html_clone);
                let fail_edits = Arc::clone(&fail_edits_clone);
                let retry_after = Arc::clone(&retry_after_clone);
                let next_msg_id = Arc::clone(&next_msg_id_clone);
                let files = Arc::clone(&files_clone);
                tokio::spawn(async move {
                    if let Some((method, path, body)) = read_http_request(&mut stream).await {
                        let raw_body = String::from_utf8_lossy(&body).to_string();
                        let json_body = serde_json::from_slice::<Value>(&body).ok();

                        // Handle file download endpoint: GET /file/bot<token>/<file_path>
                        if method == "GET" && path.contains("/file/bot") {
                            let file_path = path.splitn(4, '/').nth(3).unwrap_or("").to_string();
                            calls.lock().unwrap().push(RecordedCall {
                                endpoint: format!("download:{file_path}"),
                                json_body: None,
                                raw_body: String::new(),
                            });
                            let maybe_bytes = files.lock().unwrap().get(&file_path).cloned();
                            match maybe_bytes {
                                Some(bytes) => {
                                    write_http_response(
                                        &mut stream,
                                        "200 OK",
                                        "application/octet-stream",
                                        &bytes,
                                    )
                                    .await;
                                }
                                None => {
                                    write_http_response(
                                        &mut stream,
                                        "404 Not Found",
                                        "text/plain",
                                        b"not found",
                                    )
                                    .await;
                                }
                            }
                            return;
                        }

                        let endpoint = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
                        calls.lock().unwrap().push(RecordedCall {
                            endpoint: endpoint.clone(),
                            json_body: json_body.clone(),
                            raw_body,
                        });

                        let resp_json = match endpoint.as_str() {
                            "sendmessage" | "senddocument" | "sendphoto" => {
                                let is_html_mode = json_body
                                    .as_ref()
                                    .and_then(|v| v.get("parse_mode"))
                                    .and_then(Value::as_str)
                                    .is_some_and(|m| m.eq_ignore_ascii_case("HTML"));
                                if is_html_mode && reject_html.load(Ordering::SeqCst) {
                                    json!({
                                        "ok": false,
                                        "error_code": 400,
                                        "description": "Bad Request: can't parse entities: unsupported start tag at byte offset 0"
                                    })
                                } else {
                                    let chat_id = json_body
                                        .as_ref()
                                        .and_then(|v| v.get("chat_id"))
                                        .and_then(Value::as_i64)
                                        .unwrap_or(OWNER_CHAT_ID);
                                    let text = json_body
                                        .as_ref()
                                        .and_then(|v| v.get("text"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("ok");
                                    let allocated_id = next_msg_id.fetch_add(1, Ordering::SeqCst);
                                    json!({
                                        "ok": true,
                                        "result": {
                                            "message_id": allocated_id,
                                            "date": 1734500000,
                                            "chat": {
                                                "id": chat_id,
                                                "type": "private",
                                                "first_name": "Owner"
                                            },
                                            "text": text
                                        }
                                    })
                                }
                            }
                            "editmessagetext" => {
                                let prev_ra = retry_after.load(Ordering::SeqCst);
                                if prev_ra > 0
                                    && retry_after
                                        .compare_exchange(
                                            prev_ra,
                                            prev_ra - 1,
                                            Ordering::SeqCst,
                                            Ordering::SeqCst,
                                        )
                                        .is_ok()
                                {
                                    json!({
                                        "ok": false,
                                        "error_code": 429,
                                        "description": "Too Many Requests: retry after 1",
                                        "parameters": { "retry_after": 1 }
                                    })
                                } else if fail_edits.load(Ordering::SeqCst) {
                                    json!({
                                        "ok": false,
                                        "error_code": 400,
                                        "description": "Bad Request: simulated edit failure"
                                    })
                                } else {
                                    let chat_id = json_body
                                        .as_ref()
                                        .and_then(|v| v.get("chat_id"))
                                        .and_then(Value::as_i64)
                                        .unwrap_or(OWNER_CHAT_ID);
                                    let msg_id = json_body
                                        .as_ref()
                                        .and_then(|v| v.get("message_id"))
                                        .and_then(Value::as_i64)
                                        .unwrap_or(9001);
                                    let text = json_body
                                        .as_ref()
                                        .and_then(|v| v.get("text"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("ok");
                                    json!({
                                        "ok": true,
                                        "result": {
                                            "message_id": msg_id,
                                            "date": 1734500000,
                                            "chat": {
                                                "id": chat_id,
                                                "type": "private",
                                                "first_name": "Owner"
                                            },
                                            "text": text
                                        }
                                    })
                                }
                            }
                            "sendchataction"
                            | "editforumtopic"
                            | "answercallbackquery"
                            | "editmessagereplymarkup" => {
                                json!({ "ok": true, "result": true })
                            }
                            "createforumtopic" => {
                                let name = json_body
                                    .as_ref()
                                    .and_then(|v| v.get("name"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("Created");
                                json!({
                                    "ok": true,
                                    "result": {
                                        "message_thread_id": 777,
                                        "name": name,
                                        "icon_color": 7322096
                                    }
                                })
                            }
                            "deleteforumtopic" => {
                                if fail_del.load(Ordering::SeqCst) {
                                    json!({
                                        "ok": false,
                                        "error_code": 400,
                                        "description": "Bad Request: forum topic deletion not supported in this private chat"
                                    })
                                } else {
                                    json!({ "ok": true, "result": true })
                                }
                            }
                            "getfile" => {
                                let fid = json_body
                                    .as_ref()
                                    .and_then(|v| v.get("file_id"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown");
                                let file_path = format!("docs/{fid}");
                                let size = files
                                    .lock()
                                    .unwrap()
                                    .get(&file_path)
                                    .map(|b| b.len())
                                    .unwrap_or(0);
                                json!({
                                    "ok": true,
                                    "result": {
                                        "file_id": fid,
                                        "file_unique_id": format!("uniq_{fid}"),
                                        "file_size": size,
                                        "file_path": file_path
                                    }
                                })
                            }
                            _ => json!({ "ok": true, "result": true }),
                        };

                        let status = if resp_json.get("ok").and_then(Value::as_bool) == Some(false)
                        {
                            if resp_json.get("error_code").and_then(Value::as_i64) == Some(429) {
                                "429 Too Many Requests"
                            } else {
                                "400 Bad Request"
                            }
                        } else {
                            "200 OK"
                        };
                        let bytes = serde_json::to_vec(&resp_json).unwrap();
                        write_http_response(&mut stream, status, "application/json", &bytes).await;
                    }
                });
            }
        });

        Self {
            base_url,
            calls,
            fail_delete_forum_topic,
            reject_html_parse,
            fail_edits,
            retry_after_edits_remaining,
            files,
        }
    }

    fn edit_messages(&self) -> Vec<Value> {
        self.calls()
            .into_iter()
            .filter(|c| c.endpoint == "editmessagetext")
            .filter_map(|c| c.json_body)
            .collect()
    }

    fn register_file(&self, file_id: &str, bytes: Vec<u8>) {
        self.files
            .lock()
            .unwrap()
            .insert(format!("docs/{file_id}"), bytes);
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }

    fn clear_calls(&self) {
        self.calls.lock().unwrap().clear();
    }

    fn send_messages(&self) -> Vec<Value> {
        self.calls()
            .into_iter()
            .filter(|c| c.endpoint == "sendmessage")
            .filter_map(|c| c.json_body)
            .collect()
    }

    async fn wait_for_send_message_count(&self, expected: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.send_messages().len() >= expected {
                return;
            }
            time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "timed out waiting for {expected} sendMessage call(s); got {}: {:?}",
            self.send_messages().len(),
            self.send_messages()
        );
    }

    fn bot(&self) -> Bot {
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        Bot::with_client(TEST_TOKEN, client).set_api_url(self.base_url.clone())
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[header_end..(header_end + content_length).min(buf.len())].to_vec();
    Some((method, path, body))
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(headers.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

fn write_mock_agy_script(dir: &Path) -> PathBuf {
    let script_path = dir.join("mock_agy.sh");
    let seq_file = dir.join("conv_seq.txt");
    fs::write(&seq_file, "0").unwrap();

    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "--version" ]]; then
  echo "1.6.0-mock"
  exit 0
fi
if [[ "${{1:-}}" == "models" ]]; then
  printf "gemini-4-carbon-medium\tGemini 4 Carbon (Medium)\n"
  printf "gemini-4-neon-high\tGemini 4 Neon (High)\n"
  exit 0
fi

MODEL=""
CONV=""
MODE="none"
HAS_SANDBOX="false"
SETTINGS_JSON="{{}}"
PROMPT=""
for arg in "$@"; do
  case "$arg" in
    --model) EXPECT="model" ;;
    --conversation) EXPECT="conv" ;;
    --mode) EXPECT="mode" ;;
    --settings) EXPECT="settings" ;;
    --sandbox) HAS_SANDBOX="true" ;;
    --print=*) PROMPT="${{arg#--print=}}" ;;
    *)
      if [[ "${{EXPECT:-}}" == "model" ]]; then
        MODEL="$arg"
        EXPECT=""
      elif [[ "${{EXPECT:-}}" == "conv" ]]; then
        CONV="$arg"
        EXPECT=""
      elif [[ "${{EXPECT:-}}" == "mode" ]]; then
        MODE="$arg"
        EXPECT=""
      elif [[ "${{EXPECT:-}}" == "settings" ]]; then
        SETTINGS_JSON="$arg"
        EXPECT=""
      fi
      ;;
  esac
done

if [[ "$PROMPT" == *"SLOW_TASK"* ]]; then
  sleep 2
fi

if [[ -z "$CONV" ]]; then
  N=$(cat "{seq_file}")
  N=$((N + 1))
  echo "$N" > "{seq_file}"
  CONV="conv-mock-$N"
fi

PWD_NOW="$(pwd)"
EXTRA_MARKER=""
if [[ "$PROMPT" == *"EMIT_FILE:"* ]]; then
  FPATH="$(printf "%s" "$PROMPT" | sed -n 's/.*EMIT_FILE:\([^[:space:]]*\).*/\1/p' | head -n1)"
  EXTRA_MARKER=$'\n'"[[SEND_FILE:${{FPATH}}]]"
fi

python3 - "$CONV" "$MODEL" "$PWD_NOW" "$PROMPT" "$EXTRA_MARKER" "$MODE" "$HAS_SANDBOX" "$SETTINGS_JSON" <<'PY'
import json, sys
conv, model, cwd, prompt, marker, cli_mode, has_sb, settings_raw = sys.argv[1:9]
settings = json.loads(settings_raw) if settings_raw else {{}}
agent_mode = settings.get("agentMode", "<missing>")
term_sb = settings.get("enableTerminalSandbox", "<missing>")
has_doc = "<<<BEGIN_ATTACHED_DOCUMENT>>>" in prompt
snippet = prompt.splitlines()[0][:100] if prompt else ""
resp = f"ACK conv={{conv}} model={{model}} cwd={{cwd}} cli_mode={{cli_mode}} cli_sb={{has_sb}} agentMode={{agent_mode}} termSb={{term_sb}} has_doc={{has_doc}} first={{snippet}}{{marker}}"
print(json.dumps({{
    "conversation_id": conv,
    "status": "SUCCESS",
    "response": resp,
    "duration_seconds": 0.05,
    "num_turns": 1,
    "usage": {{
        "input_tokens": 10,
        "output_tokens": 5,
        "thinking_tokens": 0,
        "cache_read_tokens": 0,
        "total_tokens": 15
    }}
}}))
PY
"#,
        seq_file = seq_file.display()
    );

    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();
    script_path
}

fn make_test_me() -> Me {
    serde_json::from_value(json!({
        "id": 123456789,
        "is_bot": true,
        "first_name": "TelevityTestBot",
        "username": "televity_test_bot",
        "can_join_groups": false,
        "can_read_all_group_messages": false,
        "supports_inline_queries": false,
        "can_connect_to_business": false,
        "has_main_web_app": false
    }))
    .unwrap()
}

fn make_text_message(user_id: u64, chat_id: i64, thread_id: Option<i32>, text: &str) -> Message {
    let mut obj = json!({
        "message_id": 100,
        "date": 1734500000,
        "chat": {
            "id": chat_id,
            "type": "private",
            "first_name": "Owner"
        },
        "from": {
            "id": user_id,
            "is_bot": false,
            "first_name": "Owner"
        },
        "text": text
    });
    if let Some(tid) = thread_id {
        obj["message_thread_id"] = json!(tid);
        obj["is_topic_message"] = json!(true);
    }
    serde_json::from_value(obj).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_document_message(
    user_id: u64,
    chat_id: i64,
    thread_id: Option<i32>,
    file_id: &str,
    file_name: &str,
    mime_type: Option<&str>,
    file_size: u32,
    caption: Option<&str>,
) -> Message {
    let mut doc = json!({
        "file_id": file_id,
        "file_unique_id": format!("uniq_{file_id}"),
        "file_name": file_name,
        "file_size": file_size
    });
    if let Some(mime) = mime_type {
        doc["mime_type"] = json!(mime);
    }
    let mut obj = json!({
        "message_id": 101,
        "date": 1734500001,
        "chat": {
            "id": chat_id,
            "type": "private",
            "first_name": "Owner"
        },
        "from": {
            "id": user_id,
            "is_bot": false,
            "first_name": "Owner"
        },
        "document": doc
    });
    if let Some(cap) = caption {
        obj["caption"] = json!(cap);
    }
    if let Some(tid) = thread_id {
        obj["message_thread_id"] = json!(tid);
        obj["is_topic_message"] = json!(true);
    }
    serde_json::from_value(obj).unwrap()
}

fn make_topic_created_message(user_id: u64, chat_id: i64, thread_id: i32, name: &str) -> Message {
    serde_json::from_value(json!({
        "message_id": thread_id,
        "message_thread_id": thread_id,
        "is_topic_message": true,
        "date": 1734500000,
        "chat": {
            "id": chat_id,
            "type": "private",
            "first_name": "Owner"
        },
        "from": {
            "id": user_id,
            "is_bot": false,
            "first_name": "Owner"
        },
        "forum_topic_created": {
            "name": name,
            "icon_color": 7322096
        }
    }))
    .unwrap()
}

fn make_topic_edited_message(user_id: u64, chat_id: i64, thread_id: i32, name: &str) -> Message {
    serde_json::from_value(json!({
        "message_id": thread_id + 1,
        "message_thread_id": thread_id,
        "is_topic_message": true,
        "date": 1734500002,
        "chat": {
            "id": chat_id,
            "type": "private",
            "first_name": "Owner"
        },
        "from": {
            "id": user_id,
            "is_bot": false,
            "first_name": "Owner"
        },
        "forum_topic_edited": {
            "name": name
        }
    }))
    .unwrap()
}

fn make_sticker_message(user_id: u64, chat_id: i64, thread_id: Option<i32>) -> Message {
    let mut obj = json!({
        "message_id": 109,
        "date": 1734500009,
        "chat": {
            "id": chat_id,
            "type": "private",
            "first_name": "Owner"
        },
        "from": {
            "id": user_id,
            "is_bot": false,
            "first_name": "Owner"
        },
        "sticker": {
            "file_id": "sticker_1",
            "file_unique_id": "uniq_sticker_1",
            "type": "regular",
            "width": 512,
            "height": 512,
            "is_animated": false,
            "is_video": false
        }
    });
    if let Some(tid) = thread_id {
        obj["message_thread_id"] = json!(tid);
        obj["is_topic_message"] = json!(true);
    }
    serde_json::from_value(obj).unwrap()
}

fn make_callback_query(
    user_id: u64,
    chat_id: i64,
    thread_id: Option<i32>,
    data: &str,
) -> CallbackQuery {
    let mut msg = json!({
        "message_id": 500,
        "date": 1734500050,
        "chat": {
            "id": chat_id,
            "type": "private",
            "first_name": "Owner"
        },
        "from": {
            "id": 123456789,
            "is_bot": true,
            "first_name": "Bot"
        },
        "text": "buttons"
    });
    if let Some(tid) = thread_id {
        msg["message_thread_id"] = json!(tid);
        msg["is_topic_message"] = json!(true);
    }
    serde_json::from_value(json!({
        "id": "cbq_1",
        "from": {
            "id": user_id,
            "is_bot": false,
            "first_name": "Owner"
        },
        "message": msg,
        "chat_instance": "inst_1",
        "data": data
    }))
    .unwrap()
}

fn build_app_state(tmp: &TempDir, agy_bin: PathBuf, max_concurrent: usize) -> Arc<AppState> {
    build_app_state_with_sandbox(tmp, agy_bin, max_concurrent, false)
}

fn build_app_state_with_sandbox(
    tmp: &TempDir,
    agy_bin: PathBuf,
    max_concurrent: usize,
    terminal_sandbox_enabled: bool,
) -> Arc<AppState> {
    build_app_state_with_policy(
        tmp,
        agy_bin,
        max_concurrent,
        terminal_sandbox_enabled,
        televity::approval::ApprovalPolicyMode::Balanced,
    )
}

fn build_app_state_with_policy(
    tmp: &TempDir,
    agy_bin: PathBuf,
    max_concurrent: usize,
    terminal_sandbox_enabled: bool,
    approval_policy: televity::approval::ApprovalPolicyMode,
) -> Arc<AppState> {
    let workspace = tmp.path().join("workspace");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    let mut allowed = HashSet::new();
    allowed.insert(OWNER_UID);

    let effective_sandbox = if approval_policy.is_yolo() {
        false
    } else {
        terminal_sandbox_enabled
    };

    let config = Arc::new(Config {
        telegram_bot_token: SecretString::new(TEST_TOKEN.to_string()),
        allowed_user_ids: allowed,
        agy_bin: agy_bin.clone(),
        workspace_dir: workspace.clone(),
        allowed_project_roots: vec![PathBuf::from("/")],
        data_dir: data_dir.clone(),
        admin_helper_bin: PathBuf::from("/nonexistent-helper"),
        admin_use_sudo: false,
        approval_policy,
        custom_approval_rules: televity::approval::CustomApprovalRules::default(),
        approval_ttl: Duration::from_secs(120),
        protected_services: vec!["custom-svc".to_string()],
        default_model: "gemini-4-carbon-medium".to_string(),
        available_models: vec![
            "gemini-4-carbon-medium".to_string(),
            "gemini-4-neon-high".to_string(),
        ],
        task_timeout: Some(Duration::from_secs(30)),
        max_concurrent_tasks: max_concurrent,
        rate_limit_max_requests: 100,
        rate_limit_window: Duration::from_secs(60),
        allow_root: true,
        terminal_sandbox_enabled: effective_sandbox,
    });

    let store = Arc::new(
        SessionStore::load_or_create(
            &data_dir,
            config.default_model.clone(),
            config.available_models.clone(),
        )
        .unwrap(),
    );
    let agy = Arc::new(
        AgyClient::new(
            agy_bin,
            workspace,
            config.task_timeout.unwrap_or(Duration::ZERO),
        )
        .with_optional_task_timeout(config.task_timeout)
        .with_root_admin_mode(true)
        .with_sandbox_config(AgySandboxConfig::from_enabled(effective_sandbox))
        .with_approval_policy(
            approval_policy,
            config.custom_approval_rules.clone(),
            config.protected_services.clone(),
        ),
    );
    let admin = Arc::new(AdminExecutor::new(
        config.admin_helper_bin.clone(),
        false,
        config.protected_services.clone(),
    ));
    let approvals = Arc::new(ApprovalManager::new(config.approval_ttl));
    let tasks = Arc::new(TaskManager::new(max_concurrent, CancellationToken::new()));
    let recent_attachments = Arc::new(RecentAttachmentStore::new(RECENT_ATTACHMENT_TTL));
    let rate_limiter = Arc::new(RateLimiter::new(100, Duration::from_secs(60)));

    Arc::new(AppState {
        config,
        store,
        agy,
        admin,
        approvals,
        tasks,
        recent_attachments,
        rate_limiter,
        started_at: Instant::now(),
        progress_config: LiveProgressConfig::default(),
    })
}

/// Regression test for the exact production bug:
/// - Message sent inside Topic A (thread 101) & Topic B (thread 202) MUST be replied to
///   with their exact `message_thread_id` (NEVER leaked to Main Chat).
/// - Two topics have independent Antigravity `conversation_id`, `model`, `working_dir`,
///   typing indicator, outgoing attachment routing, auto-naming, and manual-name preservation.
#[tokio::test]
async fn topics_enforce_thread_routing_isolation_auto_naming_and_attachments() {
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("project_a");
    let dir_b = tmp.path().join("project_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    let sample_out = dir_a.join("result.txt");
    fs::write(&sample_out, "topic a artifact").unwrap();

    let agy_bin = write_mock_agy_script(tmp.path());
    let state = build_app_state(&tmp, agy_bin, 2);
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. Topic A created as generic "New Session" -> must NOT trigger unsupported message fallback
    handle_message(
        bot.clone(),
        make_topic_created_message(OWNER_UID, OWNER_CHAT_ID, 101, "New Session"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert!(
        server.send_messages().is_empty(),
        "forum_topic_created must not emit unsupported fallback reply"
    );

    // 2. Topic B created with a user-defined manual name -> must NOT be overwritten on first prompt
    handle_message(
        bot.clone(),
        make_topic_created_message(OWNER_UID, OWNER_CHAT_ID, 202, "VPS Monitoring Manual"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    // 3. Configure different model & workspace per topic
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(101), "/model neon"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(101),
            &format!("/cd {}", dir_a.display()),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(202),
            &format!("/cd {}", dir_b.display()),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    // Every reply so far must strictly carry its origin thread_id (zero main chat leakage)
    let cmd_msgs = server.send_messages();
    assert_eq!(cmd_msgs.len(), 3);
    assert_eq!(cmd_msgs[0]["message_thread_id"], json!(101));
    assert_eq!(cmd_msgs[1]["message_thread_id"], json!(101));
    assert_eq!(cmd_msgs[2]["message_thread_id"], json!(202));
    server.clear_calls();

    // 4. Send first prompt in Topic A (including outgoing file marker) and Topic B + Main Chat
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(101),
            &format!(
                "Perbaiki Docker Compose\nEMIT_FILE:{}",
                sample_out.display()
            ),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;

    // Verify auto-naming renamed Topic A ("New Session" -> "Docker Compose") via editForumTopic
    let edits_a: Vec<Value> = server
        .calls()
        .into_iter()
        .filter(|c| c.endpoint == "editforumtopic")
        .filter_map(|c| c.json_body)
        .collect();
    assert_eq!(edits_a.len(), 1);
    assert_eq!(edits_a[0]["message_thread_id"], json!(101));
    assert_eq!(edits_a[0]["name"], json!("Docker Compose"));

    // Verify typing indicator and outgoing document carried message_thread_id = 101
    let typing_calls: Vec<Value> = server
        .calls()
        .into_iter()
        .filter(|c| c.endpoint == "sendchataction")
        .filter_map(|c| c.json_body)
        .collect();
    assert!(
        !typing_calls.is_empty()
            && typing_calls
                .iter()
                .all(|c| c["message_thread_id"] == json!(101)),
        "typing indicator must always target thread 101: {typing_calls:?}"
    );
    let doc_calls: Vec<RecordedCall> = server
        .calls()
        .into_iter()
        .filter(|c| c.endpoint == "senddocument")
        .collect();
    assert_eq!(doc_calls.len(), 1);
    assert!(
        doc_calls[0].raw_body.contains("message_thread_id")
            && doc_calls[0].raw_body.contains("101"),
        "outgoing sendDocument must carry message_thread_id=101"
    );

    let msg_a = &server.send_messages()[0];
    assert_eq!(msg_a["message_thread_id"], json!(101));
    let txt_a = msg_a["text"].as_str().unwrap();
    assert!(txt_a.contains("model=gemini-4-neon-high"));
    assert!(txt_a.contains(&dir_a.display().to_string()));
    server.clear_calls();

    // 5. Send first prompt in Topic B -> must NOT call editForumTopic (manual name preserved!)
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(202), "Cek status GPU server"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;

    let edits_b: Vec<_> = server
        .calls()
        .into_iter()
        .filter(|c| c.endpoint == "editforumtopic")
        .collect();
    assert!(
        edits_b.is_empty(),
        "manual topic name must NEVER be overwritten by auto-naming"
    );
    let msg_b = &server.send_messages()[0];
    assert_eq!(msg_b["message_thread_id"], json!(202));
    let txt_b = msg_b["text"].as_str().unwrap();
    assert!(txt_b.contains("model=gemini-4-carbon-medium"));
    assert!(txt_b.contains(&dir_b.display().to_string()));
    server.clear_calls();

    // 6. Send Main Chat prompt -> must have NO message_thread_id and its own conversation_id
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, None, "Halo dari main chat"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let msg_main = &server.send_messages()[0];
    assert!(
        msg_main.get("message_thread_id").is_none(),
        "Main Chat reply must not invent a message_thread_id"
    );

    // 7. Verify 3 completely distinct Antigravity conversation IDs persisted across restart
    let key_main = SessionKey::main_chat(OWNER_UID, OWNER_CHAT_ID);
    let key_a = SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(101));
    let key_b = SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(202));

    let reloaded = SessionStore::load_or_create(
        &state.config.data_dir,
        state.config.default_model.clone(),
        state.config.available_models.clone(),
    )
    .unwrap();
    let s_main = reloaded.get_or_default_for(key_main).await;
    let s_a = reloaded.get_or_default_for(key_a).await;
    let s_b = reloaded.get_or_default_for(key_b).await;

    assert_ne!(s_a.conversation_id, s_b.conversation_id);
    assert_ne!(s_a.conversation_id, s_main.conversation_id);
    assert_ne!(s_b.conversation_id, s_main.conversation_id);
    assert_eq!(s_a.topic_name.as_deref(), Some("Docker Compose"));
    assert_eq!(s_b.topic_name.as_deref(), Some("VPS Monitoring Manual"));
    assert!(s_b.topic_name_manual);

    // 8. Manual edit via forum_topic_edited also protects topic from future auto-renames
    handle_message(
        bot.clone(),
        make_topic_edited_message(OWNER_UID, OWNER_CHAT_ID, 101, "Custom Edited Topic"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let updated_a = state.store.get_or_default_for(key_a).await;
    assert_eq!(updated_a.topic_name.as_deref(), Some("Custom Edited Topic"));
    assert!(updated_a.topic_name_manual);
}

/// Tests Section 5 & 9:
/// - `/delete` on Main Chat is rejected safely (directing user to `/reset`).
/// - `/delete` on Topic A while a task is running cancels ONLY Topic A, prevents late replies,
///   removes ONLY Topic A from `sessions.json`, keeps Topic B & Main Chat intact across restart,
///   and calls `deleteForumTopic`.
/// - When `deleteForumTopic` fails via Bot API, `/delete` reports the API limitation explicitly
///   without falsely claiming the Telegram topic was removed.
/// - `/cancel` in Topic A cancels ONLY Topic A while Topic B finishes normally.
/// - Inline callbacks are strictly scoped to their originating topic.
#[tokio::test]
async fn delete_cancel_late_reply_suppression_and_callback_isolation() {
    let tmp = TempDir::new().unwrap();
    let agy_bin = write_mock_agy_script(tmp.path());
    let state = build_app_state(&tmp, agy_bin, 2);
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    let key_main = SessionKey::main_chat(OWNER_UID, OWNER_CHAT_ID);
    let key_a = SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(301));
    let key_b = SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(302));
    let key_c = SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(303));

    state
        .store
        .record_turn_for(
            key_main,
            "conv-main".to_string(),
            "gemini-4-carbon-medium".to_string(),
            None,
        )
        .await
        .unwrap();
    state
        .store
        .record_turn_for(
            key_b,
            "conv-b".to_string(),
            "gemini-4-neon-high".to_string(),
            None,
        )
        .await
        .unwrap();
    state
        .store
        .record_turn_for(
            key_c,
            "conv-c".to_string(),
            "gemini-4-carbon-medium".to_string(),
            None,
        )
        .await
        .unwrap();

    // 1. `/delete` in Main Chat must NEVER delete main chat
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, None, "/delete"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let main_del_msgs = server.send_messages();
    assert_eq!(main_del_msgs.len(), 1);
    assert!(main_del_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("Main Chat"));
    assert!(state.store.get_existing(key_main).await.is_some());
    server.clear_calls();

    // 2. Start a slow task in Topic A AND a fast task in Topic B concurrently
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(301), "SLOW_TASK topic A"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    time::sleep(Duration::from_millis(80)).await;
    assert!(state.tasks.session_task_status(key_a).is_some());

    // Delete Topic A while its task is running (with deleteForumTopic succeeding)
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(301), "/delete"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    // Confirm deleteForumTopic was called for 301
    let del_calls: Vec<Value> = server
        .calls()
        .into_iter()
        .filter(|c| c.endpoint == "deleteforumtopic")
        .filter_map(|c| c.json_body)
        .collect();
    assert_eq!(del_calls.len(), 1);
    assert_eq!(del_calls[0]["message_thread_id"], json!(301));

    // Wait longer than the slow task would have taken -> verify NO late reply and NO revived session!
    time::sleep(Duration::from_millis(400)).await;
    assert!(
        state.store.get_existing(key_a).await.is_none(),
        "deleted topic A must not be revived by late async task"
    );
    let late_msgs_to_301: Vec<_> = server
        .send_messages()
        .into_iter()
        .filter(|m| m.get("message_thread_id") == Some(&json!(301)))
        .collect();
    assert!(
        late_msgs_to_301.is_empty(),
        "deleted topic A must never receive a late reply: {late_msgs_to_301:?}"
    );
    server.clear_calls();

    // 3. Delete Topic C when Telegram Bot API rejects `deleteForumTopic`
    server.fail_delete_forum_topic.store(true, Ordering::SeqCst);
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(303), "/deletesession"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert!(state.store.get_existing(key_c).await.is_none());
    let fail_msgs = server.send_messages();
    assert_eq!(fail_msgs.len(), 1);
    assert_eq!(fail_msgs[0]["message_thread_id"], json!(303));
    let fail_txt = fail_msgs[0]["text"].as_str().unwrap();
    assert!(
        fail_txt.contains("could NOT be deleted via Bot API") && fail_txt.contains("manually"),
        "expected honest failure report + manual delete hint, got: {fail_txt}"
    );
    server.clear_calls();

    // 4. Verify Topic B and Main Chat remain completely intact after simulated restart
    let reloaded = SessionStore::load_or_create(
        &state.config.data_dir,
        state.config.default_model.clone(),
        state.config.available_models.clone(),
    )
    .unwrap();
    assert!(reloaded.get_existing(key_main).await.is_some());
    assert!(reloaded.get_existing(key_b).await.is_some());
    assert!(reloaded.get_existing(key_a).await.is_none());
    assert!(reloaded.get_existing(key_c).await.is_none());

    // 5. `/cancel` in Topic 401 only cancels Topic 401 while Topic 402 completes
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(401), "SLOW_TASK cancel me"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(402), "fast task topic 402"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    time::sleep(Duration::from_millis(60)).await;
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(401), "/cancel"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    // Wait for both Topic 401's 2 cancellation messages AND Topic 402's completion message (3 total)
    server
        .wait_for_send_message_count(3, Duration::from_secs(5))
        .await;
    let msgs = server.send_messages();
    assert!(
        msgs.iter().any(|m| {
            m["message_thread_id"] == json!(402)
                && m["text"].as_str().unwrap_or("").contains("ACK conv=")
        }),
        "Topic 402 must finish unaffected when Topic 401 is cancelled: {msgs:?}"
    );
    server.clear_calls();

    // 6. Inline approval callback from Topic 501 must NOT be executable inside Topic 502
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(501),
            "tolong hapus semua database produksi sekarang",
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let pending_list =
        state
            .approvals
            .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(501)));
    assert_eq!(pending_list.len(), 1);
    let approval_id = pending_list[0].id.clone();
    server.clear_calls();

    // Attempt to approve Topic 501's approval from Topic 502 -> MUST fail with cross-topic error
    handle_callback_query(
        bot.clone(),
        make_callback_query(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(502),
            &format!("approval:approve:{approval_id}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let cross_msgs = server.send_messages();
    assert_eq!(cross_msgs.len(), 1);
    assert_eq!(cross_msgs[0]["message_thread_id"], json!(502));
    assert!(cross_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("another topic"));
    // Approval must still remain pending in Topic 501!
    assert_eq!(
        state
            .approvals
            .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(501)))
            .len(),
        1
    );
}

/// Tests Section 8C (1-9): Markdown document + caption end-to-end regression suite:
/// 1. `.md` (`text/markdown`) + caption `jalankan` in Topic 601 -> downloaded, content passed,
///    replied in Topic 601, NEVER falls into unsupported handler.
/// 2. `.md` (`application/octet-stream`) + caption `ringkas` -> still detected as text doc.
/// 3. `.md` WITHOUT caption -> stored & confirmed, NOT auto-executed.
/// 4. Separate `jalankan` in Topic 602 does NOT see Topic 601's attachment; separate `jalankan`
///    in Topic 601 executes Topic 601's stored document!
/// 5. Unicode/emoji/UTF-8 BOM/CRLF/spaces in filename -> zero panic.
/// 6. Binary fake `.md` & oversized file -> clear error, no crash.
/// 7. Unauthorized user sending `.md` -> rejected BEFORE `getFile` is ever called.
/// 8. Truly unsupported update (sticker) -> returns unsupported message in the SAME topic.
#[tokio::test]
async fn markdown_documents_captions_followups_and_whitelist_security() {
    let tmp = TempDir::new().unwrap();
    let agy_bin = write_mock_agy_script(tmp.path());
    let state = build_app_state(&tmp, agy_bin, 2);
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. Unauthorized user sending `.md` MUST be rejected BEFORE getFile/download
    server.register_file("fid_unauth", b"# secret".to_vec());
    handle_message(
        bot.clone(),
        make_document_message(
            999_999_999,
            999_999_999,
            Some(601),
            "fid_unauth",
            "hack.md",
            Some("text/markdown"),
            8,
            Some("jalankan"),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert!(
        !server.calls().iter().any(|c| c.endpoint == "getfile"),
        "unauthorized user must be rejected before getFile is called"
    );
    server.clear_calls();

    // 2. `.md` with spaces, UTF-8 BOM, CRLF, emoji, MIME text/markdown, caption "jalankan"
    let md_bytes = "\u{FEFF}# Implementasi Topics 🦈 — 日本語\r\nJalankan migrasi sesi.\r\n"
        .as_bytes()
        .to_vec();
    server.register_file("fid_md_1", md_bytes.clone());
    handle_message(
        bot.clone(),
        make_document_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(601),
            "fid_md_1",
            "televity_topics_prompt (1).md",
            Some("text/markdown"),
            md_bytes.len() as u32,
            Some("jalankan"),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let msgs1 = server.send_messages();
    assert_eq!(msgs1[0]["message_thread_id"], json!(601));
    let txt1 = msgs1[0]["text"].as_str().unwrap();
    assert!(
        !txt1.contains("not supported yet"),
        "Markdown document must NEVER hit unsupported fallback"
    );
    assert!(
        txt1.contains("has_doc=True"),
        "Markdown document contents must be passed into agy prompt: {txt1}"
    );
    server.clear_calls();

    // 3. `.md` with MIME `application/octet-stream` and caption `ringkas` -> still detected as text doc
    let md_octet = b"# Catatan Octet\nRingkas dokumen ini.".to_vec();
    server.register_file("fid_md_octet", md_octet.clone());
    handle_message(
        bot.clone(),
        make_document_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(601),
            "fid_md_octet",
            "notes.md",
            Some("application/octet-stream"),
            md_octet.len() as u32,
            Some("ringkas"),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let txt_oct = server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(txt_oct.contains("has_doc=True"));
    server.clear_calls();

    // 4. `.md` WITHOUT caption in Topic 601 -> stored & confirmed, NOT auto-executed
    let md_nocap = b"# Pending Spec\nJangan auto-execute tanpa caption.".to_vec();
    server.register_file("fid_md_nocap", md_nocap.clone());
    handle_message(
        bot.clone(),
        make_document_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(601),
            "fid_md_nocap",
            "pending_spec.md",
            Some("text/markdown"),
            md_nocap.len() as u32,
            None,
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let nocap_msgs = server.send_messages();
    assert_eq!(nocap_msgs.len(), 1);
    assert_eq!(nocap_msgs[0]["message_thread_id"], json!(601));
    let nocap_txt = nocap_msgs[0]["text"].as_str().unwrap();
    assert!(
        nocap_txt.contains("Saved")
            && nocap_txt.contains("not executed automatically")
            && !nocap_txt.contains("ACK conv="),
        "document without caption must NOT auto-execute: {nocap_txt}"
    );
    server.clear_calls();

    // 5. Follow-up `"jalankan"` sent in Topic 602 must NOT pick up Topic 601's attachment!
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(602), "jalankan"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let txt_602 = server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(server.send_messages()[0]["message_thread_id"], json!(602));
    assert!(
        txt_602.contains("has_doc=False"),
        "Topic 602 must NEVER inherit Topic 601's recent attachment: {txt_602}"
    );
    server.clear_calls();

    // 6. Follow-up `"jalankan"` sent in Topic 601 DOES pick up Topic 601's stored document!
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(601), "jalankan"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let txt_601 = server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(server.send_messages()[0]["message_thread_id"], json!(601));
    assert!(
        txt_601.contains("has_doc=True"),
        "Topic 601 follow-up 'jalankan' must execute Topic 601's stored document: {txt_601}"
    );
    server.clear_calls();

    // 7. Binary content disguised as `.md` -> clear error in same thread, zero panic
    let fake_bin = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xFF\xFE".to_vec();
    server.register_file("fid_fake_bin", fake_bin.clone());
    handle_message(
        bot.clone(),
        make_document_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(601),
            "fid_fake_bin",
            "../../evil 🦈.md",
            Some("text/markdown"),
            fake_bin.len() as u32,
            Some("jalankan"),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let bin_msgs = server.send_messages();
    assert_eq!(
        bin_msgs.len(),
        1,
        "expected 1 sendMessage in step 7; all recorded calls: {:?}",
        server.calls()
    );
    assert_eq!(bin_msgs[0]["message_thread_id"], json!(601));
    assert!(bin_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("not valid UTF-8 text"));
    server.clear_calls();

    // 8. Oversized document (>20 MiB) -> clear error in same thread before download
    handle_message(
        bot.clone(),
        make_document_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(601),
            "fid_huge",
            "huge.md",
            Some("text/markdown"),
            25 * 1024 * 1024,
            Some("jalankan"),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let huge_msgs = server.send_messages();
    assert_eq!(huge_msgs.len(), 1);
    assert_eq!(huge_msgs[0]["message_thread_id"], json!(601));
    assert!(huge_msgs[0]["text"].as_str().unwrap().contains("too large"));
    server.clear_calls();

    // 9. Truly unsupported message type (sticker) -> unsupported reply stays in Topic 601
    handle_message(
        bot.clone(),
        make_sticker_message(OWNER_UID, OWNER_CHAT_ID, Some(601)),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let sticker_msgs = server.send_messages();
    assert_eq!(sticker_msgs.len(), 1);
    assert_eq!(sticker_msgs[0]["message_thread_id"], json!(601));
    assert!(sticker_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("This message type is not supported yet"));
}

/// Regression test ensuring Telegram `/status`, `/workspace`, `/start`, and actual `agy`
/// invocations match for BOTH `terminal_sandbox_enabled = false` (standard mode `agentMode: ""`,
/// no `--mode auto`, no `--sandbox`, `enableTerminalSandbox: false`) AND `true` (`--mode auto`,
/// `agentMode: "auto"`, `enableTerminalSandbox: true`).
#[tokio::test]
async fn status_and_workspace_commands_match_actual_cli_sandbox_args() {
    for sandbox_enabled in [false, true] {
        let tmp = TempDir::new().unwrap();
        let agy_bin = write_mock_agy_script(tmp.path());
        let state = build_app_state_with_sandbox(&tmp, agy_bin, 2, sandbox_enabled);
        let server = MockTelegramServer::start().await;
        let bot = server.bot();
        let me = make_test_me();

        let expected_summary = state.agy.sandbox_config().status_summary();

        // 1. Verify `/status`, `/workspace`, and `/start` report exact runtime sandbox config.
        for cmd in ["/status", "/workspace", "/start"] {
            server.clear_calls();
            handle_message(
                bot.clone(),
                make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(808), cmd),
                me.clone(),
                Arc::clone(&state),
            )
            .await
            .unwrap();

            let msgs = server.send_messages();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0]["message_thread_id"], json!(808));
            let txt = msgs[0]["text"].as_str().unwrap();

            assert!(!txt.contains("Always enabled (--sandbox)"));
            if cmd == "/status" || cmd == "/workspace" {
                assert!(
                    txt.contains(&expected_summary),
                    "sandbox_enabled={sandbox_enabled}: {cmd} must report '{expected_summary}', got: {txt}"
                );
            } else {
                assert!(
                    txt.contains(state.agy.sandbox_config().short_label()),
                    "sandbox_enabled={sandbox_enabled}: /start must report runtime label, got: {txt}"
                );
            }
        }

        // 2. Verify actual subprocess invocation receives the exact matching CLI args & JSON.
        server.clear_calls();
        handle_message(
            bot.clone(),
            make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(808), "cek konfigurasi cli"),
            me.clone(),
            Arc::clone(&state),
        )
        .await
        .unwrap();
        server
            .wait_for_send_message_count(1, Duration::from_secs(5))
            .await;
        let reply_txt = server.send_messages()[0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        if sandbox_enabled {
            assert!(
                reply_txt.contains("cli_mode=auto cli_sb=false agentMode=auto termSb=True"),
                "expected sandbox-enabled CLI args, got: {reply_txt}"
            );
        } else {
            assert!(
                reply_txt.contains("cli_mode=none cli_sb=false agentMode= termSb=False"),
                "expected sandbox-disabled standard-mode CLI args (no --mode auto!), got: {reply_txt}"
            );
        }
    }
}

/// Regression test for Rust Bridge preflight approval + CLI auto-denial handling:
/// 1. Administrative/mutating prompt in Topic 901 pauses BEFORE calling `agy`, emitting
///    inline `✅ Approve` / `❌ Deny` buttons in Topic 901 with a unique approval ID.
/// 2. Another user cannot use that approval button (`Access denied.`), and wrong topic
///    is rejected (`WrongThread`).
/// 3. Denying the approval cancels cleanly without invoking `agy`.
/// 4. If headless `agy` internally auto-denies a tool (`permission check failed for unsandboxed ...
///    user denied permission to run command`), the bridge reports CLI auto-denial in Topic 901
///    and NEVER auto-retries the denied command.
#[tokio::test]
async fn preflight_approval_buttons_owner_topic_isolation_and_no_cli_auto_retry() {
    let tmp = TempDir::new().unwrap();
    let count_file = tmp.path().join("agy_invocations.txt");
    fs::write(&count_file, "0").unwrap();

    // Custom mock `agy` that increments invocation counter and emits an unsandboxed CLI auto-denial
    let script_path = tmp.path().join("mock_agy_denial.sh");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
N=$(cat "{count_file}")
N=$((N + 1))
echo "$N" > "{count_file}"
echo 'jetski: no output produced — a tool required the "command" permission that headless mode cannot prompt for, so it was auto-denied.' >&2
echo '{{"conversation_id":"conv-denial-1","status":"SUCCESS","response":"Error: permission check failed for unsandboxed command: user denied permission to run command","duration_seconds":0.05,"num_turns":1}}'
"#,
        count_file = count_file.display()
    );
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let state = build_app_state_with_sandbox(&tmp, script_path, 2, false);
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. Send mutating admin prompt in Topic 901 -> MUST trigger preflight bridge approval
    //    with inline Approve/Deny keyboard in Topic 901 and 0 `agy` invocations!
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(901),
            "Tolong systemctl stop nginx sekarang",
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    assert_eq!(
        fs::read_to_string(&count_file).unwrap().trim(),
        "0",
        "preflight approval must block execution BEFORE invoking agy"
    );
    let msgs = server.send_messages();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["message_thread_id"], json!(901));
    assert!(
        msgs[0]["reply_markup"]["inline_keyboard"].is_array(),
        "Approve/Deny inline keyboard must appear in origin topic 901"
    );

    let pending =
        state
            .approvals
            .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(901)));
    assert_eq!(pending.len(), 1);
    let approval_id = pending[0].id.clone();
    assert!(!approval_id.is_empty());
    server.clear_calls();

    // 2. Unauthorized user clicking Approve must be rejected and approval remains intact
    handle_callback_query(
        bot.clone(),
        make_callback_query(
            999_888_777,
            OWNER_CHAT_ID,
            Some(901),
            &format!("approval:approve:{approval_id}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "0");
    assert_eq!(
        state
            .approvals
            .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(901)))
            .len(),
        1
    );
    server.clear_calls();

    // 3. Owner clicking Approve inside wrong topic (902) must be rejected
    handle_callback_query(
        bot.clone(),
        make_callback_query(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(902),
            &format!("approval:approve:{approval_id}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "0");
    assert_eq!(server.send_messages()[0]["message_thread_id"], json!(902));
    server.clear_calls();

    // 4. Owner clicking Deny in origin topic (901) cancels cleanly without invoking agy
    handle_callback_query(
        bot.clone(),
        make_callback_query(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(901),
            &format!("approval:deny:{approval_id}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "0");
    assert!(state
        .approvals
        .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(901)))
        .is_empty());
    assert_eq!(server.send_messages()[0]["message_thread_id"], json!(901));
    server.clear_calls();

    // 5. Benign prompt that triggers an internal headless CLI auto-denial must report clearly
    //    in Topic 901 and NEVER auto-retry the denied command (invocations == 1).
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(901),
            "cek versi tool internal",
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    time::sleep(Duration::from_millis(150)).await;

    assert_eq!(
        fs::read_to_string(&count_file).unwrap().trim(),
        "1",
        "bridge must NEVER automatically retry a CLI auto-denied command"
    );
    let denial_msg = &server.send_messages()[0];
    assert_eq!(denial_msg["message_thread_id"], json!(901));
    let denial_txt = denial_msg["text"].as_str().unwrap();
    assert!(
        denial_txt.contains("CLI Auto-Denial")
            && denial_txt.contains("does not auto-retry")
            && denial_txt.contains("NOT a service crash or restart"),
        "expected explicit CLI auto-denial report, got: {denial_txt}"
    );
}

/// Full end-to-end approval integration test:
/// Request (Topic 910) -> Preflight Approve/Deny keyboard -> User clicks Approve ->
/// Bridge invokes permission-enforcing `agy` with single-turn scoped grant ->
/// `agy` actually EXECUTES `systemctl stop nginx` (not rejected by internal permission manager!) ->
/// Result delivered to Topic 910 -> Subsequent unapproved turn does NOT retain the grant.
#[tokio::test]
async fn full_approval_roundtrip_request_approve_execute_telegram_result_and_no_permission_creep() {
    let tmp = TempDir::new().unwrap();

    // Realistic permission-enforcing mock `agy` that evaluates `--settings` JSON with
    // `Deny > Ask > Allow` exactly like headless `agy` (`toolPermission=request-review`).
    let script_path = tmp.path().join("mock_agy_enforcing.sh");
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
SETTINGS_JSON="{}"
PROMPT=""
HAS_SKIP_PERMS="false"
HAS_MODE_AUTO="false"
EXPECT=""
for arg in "$@"; do
  case "$arg" in
    --settings) EXPECT="settings" ;;
    --mode) EXPECT="mode" ;;
    --dangerously-skip-permissions) HAS_SKIP_PERMS="true" ;;
    --print=*) PROMPT="${arg#--print=}" ;;
    *)
      if [[ "$EXPECT" == "settings" ]]; then
        SETTINGS_JSON="$arg"
        EXPECT=""
      elif [[ "$EXPECT" == "mode" ]]; then
        if [[ "$arg" == "auto" ]]; then
          HAS_MODE_AUTO="true"
        fi
        EXPECT=""
      fi
      ;;
  esac
done

python3 - "$SETTINGS_JSON" "$PROMPT" "$HAS_SKIP_PERMS" "$HAS_MODE_AUTO" <<'PY'
import json, sys

settings_raw, prompt, has_skip, has_auto = sys.argv[1:5]
settings = json.loads(settings_raw)
perms = settings.get("permissions", {})
allow = set(perms.get("allow", []))
ask = set(perms.get("ask", []))
deny = set(perms.get("deny", []))

agent_mode = settings.get("agentMode", "<missing>")
term_sb = settings.get("enableTerminalSandbox", "<missing>")

if "systemctl stop nginx" in prompt.lower():
    needed = "command(systemctl stop)"
    if needed in deny:
        sys.stderr.write("blocked by deny rule command(systemctl stop)\n")
        resp = "DENIED_BY_DENY"
    elif needed in ask:
        sys.stderr.write('jetski: no output produced — a tool required the "command" permission that headless mode cannot prompt for, so it was auto-denied.\n')
        resp = "permission check failed for unsandboxed command: user denied permission to run command"
    elif needed in allow:
        other_ask_intact = ("command(rm)" in ask) and ("command(ufw allow)" in ask)
        svc_denied = "command(systemctl stop custom-svc)" in deny
        resp = f"EXECUTED_OK: systemctl stop nginx | other_ask={other_ask_intact} | svc_deny={svc_denied} | skip={has_skip} | auto={has_auto} | agentMode={agent_mode} | termSb={term_sb}"
    else:
        resp = "DENIED_DEFAULT_POLICY"
else:
    stop_in_allow = "command(systemctl stop)" in allow
    stop_in_ask = "command(systemctl stop)" in ask
    resp = f"FOLLOWUP_CHECK: stop_in_allow={stop_in_allow} stop_in_ask={stop_in_ask}"

print(json.dumps({
    "conversation_id": "conv-approved-910",
    "status": "SUCCESS",
    "response": resp,
    "duration_seconds": 0.05,
    "num_turns": 1
}))
PY
"#;
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let state = build_app_state_with_sandbox(&tmp, script_path, 2, false);
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // Step 1 & 2: User requests administrative action in Topic 910 -> Bridge shows Approve/Deny
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(910),
            "Tolong systemctl stop nginx sekarang",
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    let req_msgs = server.send_messages();
    assert_eq!(req_msgs.len(), 1);
    assert_eq!(req_msgs[0]["message_thread_id"], json!(910));
    assert!(req_msgs[0]["reply_markup"]["inline_keyboard"].is_array());

    let pending =
        state
            .approvals
            .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(910)));
    assert_eq!(pending.len(), 1);
    let approval_id = pending[0].id.clone();
    server.clear_calls();

    // Step 3, 4 & 5: Owner clicks Approve in Topic 910 -> Bridge executes with scoped grant ->
    // permission-enforcing `agy` EXECUTES `systemctl stop nginx` and sends result to Topic 910!
    handle_callback_query(
        bot.clone(),
        make_callback_query(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(910),
            &format!("approval:approve:{approval_id}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    // Expect 2 messages in Topic 910: "Approval <id> accepted..." + actual `EXECUTED_OK` result
    server
        .wait_for_send_message_count(2, Duration::from_secs(5))
        .await;
    let approved_msgs = server.send_messages();
    assert!(
        approved_msgs
            .iter()
            .all(|m| m["message_thread_id"] == json!(910)),
        "all approval and execution messages must stay in Topic 910: {approved_msgs:?}"
    );
    let result_txt = approved_msgs
        .iter()
        .find_map(|m| {
            let t = m["text"].as_str()?;
            if t.contains("EXECUTED_OK:") {
                Some(t.to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("expected EXECUTED_OK result, got: {approved_msgs:?}"));

    assert!(
        result_txt.contains("EXECUTED_OK: systemctl stop nginx")
            && result_txt.contains("other_ask=True")
            && result_txt.contains("svc_deny=True")
            && result_txt.contains("skip=false")
            && result_txt.contains("auto=false")
            && result_txt.contains("agentMode= ")
            && result_txt.contains("termSb=False"),
        "scoped grant execution invariants failed: {result_txt}"
    );
    assert!(
        !result_txt.contains("CLI Auto-Denial"),
        "approved action must NOT be auto-denied by agy: {result_txt}"
    );
    server.clear_calls();

    // Step 6: Next unapproved turn in Topic 910 MUST NOT retain `command(systemctl stop)` in allow!
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(910), "cek status sesi"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let followup_txt = server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(server.send_messages()[0]["message_thread_id"], json!(910));
    assert!(
        followup_txt.contains("stop_in_allow=False stop_in_ask=True"),
        "scoped grant must expire after the single approved turn (zero permission creep): {followup_txt}"
    );
}

/// End-to-end integration test for centralized Markdown-to-Telegram HTML rendering:
/// - Exact user bug (`Hasil \`id -u\`:\n\n\`\`\`text\n0\n\`\`\``) rendered with `parse_mode=HTML`
/// - Nested Markdown, HTML special chars, UTF-8/emojis (`🦈 — 你好 日本語`), headings, lists, blockquotes, links
/// - Long message with huge fenced code block split cleanly across multipart chunks in the same Topic
/// - Clean plain-text fallback (no raw backticks/asterisks) when Telegram rejects HTML entities
/// - `/status` and approval prompts routed through the same centralized HTML pipeline in Topic 920
#[tokio::test]
async fn renders_markdown_to_telegram_html_splits_long_code_blocks_and_falls_back_cleanly_in_topic()
{
    let tmp = TempDir::new().unwrap();

    let script_path = tmp.path().join("mock_agy_markdown.sh");
    let script = r###"#!/usr/bin/env bash
set -euo pipefail
PROMPT=""
for arg in "$@"; do
  case "$arg" in
    --print=*) PROMPT="${arg#--print=}" ;;
  esac
done

python3 - "$PROMPT" <<'PY'
import json, sys

prompt = sys.argv[1]
if "CASE_ID_U" in prompt:
    resp = "Hasil `id -u`:\n\n```text\n0\n```"
elif "CASE_COMPLEX" in prompt:
    resp = (
        "## **Ringkasan Audit 🦈**\n\n"
        "Status: **aktif** dengan *catatan* dan ***tebal miring***.\n"
        "Kode: `a < b && c > d`, HTML mentah <script>alert(\"x\")</script>, tipe Vec<String>, "
        "dan Unicode — 你好 日本語.\n\n"
        "- Item satu dengan [**dokumentasi**](https://antigravity.google/docs)\n"
        "- Snake case tetap utuh: televity_bridge\n\n"
        "1. Langkah pertama\n"
        "2. Langkah kedua\n\n"
        "> Kutipan penting dengan **bold** dan `systemctl status`."
    )
elif "CASE_LONG_CODE" in prompt:
    lines = [f"row_{i:03d}: 🦈 — 你好 日本語 <val_{i}> & ok" for i in range(170)]
    resp = "# Log Panjang\n\n```bash\n" + "\n".join(lines) + "\n```\n\nSelesai."
else:
    resp = "OK"

print(json.dumps({
    "conversation_id": "conv-html-920",
    "status": "SUCCESS",
    "response": resp,
    "duration_seconds": 0.04,
    "num_turns": 1
}))
PY
"###;
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let state = build_app_state_with_sandbox(&tmp, script_path, 2, false);
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. Exact reported bug case in Topic 920: `Hasil `id -u`:\n\n```text\n0\n````
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(920), "CASE_ID_U"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let msgs = server.send_messages();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["message_thread_id"], json!(920));
    assert_eq!(msgs[0]["parse_mode"], json!("HTML"));
    let html_id = msgs[0]["text"].as_str().unwrap();
    assert!(verify_balanced_telegram_html(html_id));
    assert!(html_id.contains("Hasil <code>id -u</code>:"));
    assert!(html_id.contains("<pre><code class=\"language-text\">0</code></pre>"));
    assert!(!html_id.contains("```"));
    server.clear_calls();

    // 2. Nested Markdown, HTML special chars, UTF-8/emojis, headings, lists, blockquotes, links
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(920), "CASE_COMPLEX"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let msgs = server.send_messages();
    assert_eq!(msgs[0]["message_thread_id"], json!(920));
    assert_eq!(msgs[0]["parse_mode"], json!("HTML"));
    let html_complex = msgs[0]["text"].as_str().unwrap();
    assert!(verify_balanced_telegram_html(html_complex));
    assert!(html_complex.contains("<b>Ringkasan Audit 🦈</b>"));
    assert!(!html_complex.contains("<b><b>"));
    assert!(html_complex.contains("<b>aktif</b>"));
    assert!(html_complex.contains("<i>catatan</i>"));
    assert!(html_complex.contains("<b><i>tebal miring</i></b>"));
    assert!(html_complex.contains("<code>a &lt; b &amp;&amp; c &gt; d</code>"));
    assert!(html_complex.contains("&lt;script&gt;alert(\"x\")&lt;/script&gt;"));
    assert!(!html_complex.contains("<script>"));
    assert!(html_complex.contains("Vec&lt;String&gt;"));
    assert!(html_complex.contains("— 你好 日本語"));
    assert!(html_complex.contains("televity_bridge"));
    assert!(
        html_complex.contains("<a href=\"https://antigravity.google/docs\"><b>dokumentasi</b></a>")
    );
    assert!(html_complex.contains("1. Langkah pertama\n2. Langkah kedua"));
    assert!(html_complex.contains("<blockquote>Kutipan penting dengan <b>bold</b> dan <code>systemctl status</code>.</blockquote>"));
    server.clear_calls();

    // 3. Long fenced code block split cleanly across multiple Telegram chunks in Topic 920
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(920), "CASE_LONG_CODE"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(2, Duration::from_secs(5))
        .await;
    // Allow any trailing chunks of the same task to finish flushing
    time::sleep(Duration::from_millis(120)).await;
    let long_msgs = server.send_messages();
    assert!(
        long_msgs.len() >= 2,
        "expected multipart chunks, got {}",
        long_msgs.len()
    );
    for (idx, msg) in long_msgs.iter().enumerate() {
        assert_eq!(
            msg["message_thread_id"],
            json!(920),
            "chunk {idx} must stay in Topic 920"
        );
        assert_eq!(msg["parse_mode"], json!("HTML"));
        let body = msg["text"].as_str().unwrap();
        assert!(
            verify_balanced_telegram_html(body),
            "chunk {idx} has unbalanced HTML: {body}"
        );
        let utf16_units: usize = body.chars().map(char::len_utf16).sum();
        assert!(
            utf16_units <= 4096,
            "chunk {idx} exceeded 4096 UTF-16 limit: {utf16_units}"
        );
        assert!(body.starts_with("<b>[Part "));
    }
    server.clear_calls();

    // 4. Telegram HTML rejection fallback -> automatic clean plain text retry in SAME Topic 920
    server.reject_html_parse.store(true, Ordering::SeqCst);
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(920), "CASE_ID_U"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    // Expect 2 recorded sendMessage calls: 1st rejected (parse_mode=HTML), 2nd fallback (no parse_mode)
    server
        .wait_for_send_message_count(2, Duration::from_secs(5))
        .await;
    let fallback_msgs = server.send_messages();
    assert_eq!(fallback_msgs.len(), 2);
    assert_eq!(fallback_msgs[0]["message_thread_id"], json!(920));
    assert_eq!(fallback_msgs[0]["parse_mode"], json!("HTML"));
    assert_eq!(fallback_msgs[1]["message_thread_id"], json!(920));
    assert!(
        fallback_msgs[1].get("parse_mode").is_none() || fallback_msgs[1]["parse_mode"].is_null(),
        "fallback message must omit parse_mode: {:?}",
        fallback_msgs[1]
    );
    let plain_txt = fallback_msgs[1]["text"].as_str().unwrap();
    assert!(plain_txt.contains("Hasil id -u:"));
    assert!(plain_txt.contains("0"));
    assert!(!plain_txt.contains("```"));
    assert!(!plain_txt.contains("`id -u`"));
    assert!(!plain_txt.contains("<code>"));
    server.reject_html_parse.store(false, Ordering::SeqCst);
    server.clear_calls();

    // 5. `/status` and preflight approval prompt also use centralized HTML in Topic 920
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(920), "/status"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let status_msgs = server.send_messages();
    assert_eq!(status_msgs.len(), 1);
    assert_eq!(status_msgs[0]["message_thread_id"], json!(920));
    assert_eq!(status_msgs[0]["parse_mode"], json!("HTML"));
    let status_html = status_msgs[0]["text"].as_str().unwrap();
    assert!(verify_balanced_telegram_html(status_html));
    assert!(
        status_html.contains("<b>Televity Status</b>"),
        "expected clean bold HTML heading for /status, got: {status_html}"
    );
    server.clear_calls();

    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(920),
            "Tolong systemctl stop nginx sekarang",
        ),
        me,
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let approval_msgs = server.send_messages();
    assert_eq!(approval_msgs.len(), 1);
    assert_eq!(approval_msgs[0]["message_thread_id"], json!(920));
    assert_eq!(approval_msgs[0]["parse_mode"], json!("HTML"));
    let approval_html = approval_msgs[0]["text"].as_str().unwrap();
    assert!(verify_balanced_telegram_html(approval_html));
    assert!(
        approval_html.contains("<b>Approval Required</b>"),
        "expected bold HTML heading for approval prompt, got: {approval_html}"
    );
    assert!(approval_html.contains("Approval ID: <code>"));
}

/// Ported & adapted hotfix `1912226` integration test:
/// Verifies `stream-json` exact command approval lifecycle under Balanced & Strict modes,
/// Deny/Timeout blocking, Unauthorized user blocking, zero permission creep, Protected Services
/// & mandatory deny blocking (no buttons), and unidentifiable CLI denial (no fake buttons).
#[tokio::test]
async fn cli_stream_json_command_approval_lifecycle_security_and_non_interceptable_denials() {
    let tmp = TempDir::new().unwrap();
    let count_file = tmp.path().join("invocations.txt");
    fs::write(&count_file, "0").unwrap();

    let script_path = tmp.path().join("mock_agy_stream_enforcing.sh");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
N=$(cat "{count_file}")
N=$((N + 1))
echo "$N" > "{count_file}"

SETTINGS_JSON="{{}}"
PROMPT=""
CONV=""
HAS_SKIP="false"
HAS_MODE_AUTO="false"
OUT_FMT=""
EXPECT=""
for arg in "$@"; do
  case "$arg" in
    --settings) EXPECT="settings" ;;
    --conversation) EXPECT="conv" ;;
    --output-format) EXPECT="fmt" ;;
    --mode) EXPECT="mode" ;;
    --dangerously-skip-permissions) HAS_SKIP="true" ;;
    --print=*) PROMPT="${{arg#--print=}}" ;;
    *)
      if [[ "$EXPECT" == "settings" ]]; then SETTINGS_JSON="$arg"; EXPECT="";
      elif [[ "$EXPECT" == "conv" ]]; then CONV="$arg"; EXPECT="";
      elif [[ "$EXPECT" == "fmt" ]]; then OUT_FMT="$arg"; EXPECT="";
      elif [[ "$EXPECT" == "mode" ]]; then
        if [[ "$arg" == "auto" ]]; then HAS_MODE_AUTO="true"; fi
        EXPECT="";
      fi
      ;;
  esac
done

python3 - "$SETTINGS_JSON" "$PROMPT" "$CONV" "$HAS_SKIP" "$HAS_MODE_AUTO" "$OUT_FMT" <<'PY'
import json, sys

settings_raw, prompt, conv, has_skip, has_auto, out_fmt = sys.argv[1:7]
assert has_skip == "false", "normal mode must never pass --dangerously-skip-permissions"
assert out_fmt == "stream-json", f"expected stream-json, got {{out_fmt}}"

settings = json.loads(settings_raw)
perms = settings.get("permissions", {{}})
allow = perms.get("allow", [])
ask = perms.get("ask", [])
deny = perms.get("deny", [])

assert "command(*)" not in allow, "must never allow global command(*)"
cid = conv if conv else "conv-stream-950"

def extract_target(rule):
    if rule.startswith("command(") and rule.endswith(")"):
        return rule[len("command("):-1].strip()
    return None

def matches_prefix(seg, prefix):
    seg = seg.strip()
    prefix = prefix.strip()
    return seg == prefix or seg.startswith(prefix + " ")

def eval_command(cmdline):
    segments = [s.strip() for s in cmdline.split("|") if s.strip()]
    for seg in segments:
        for r in deny:
            t = extract_target(r)
            if t and matches_prefix(seg, t):
                return "deny"
    for seg in segments:
        for r in ask:
            t = extract_target(r)
            if t and matches_prefix(seg, t):
                return "ask"
    for seg in segments:
        if not any((t := extract_target(r)) and matches_prefix(seg, t) for r in allow):
            return "default_ask"
    return "allow"

print(json.dumps({{"event":"init","conversation_id":cid,"init":{{"permission_mode":"request-review"}}}}))

if "CASE_UNIDENTIFIABLE_DENIAL" in prompt:
    sys.stderr.write('jetski: no output produced — a tool required the "mcp" permission that headless mode cannot prompt for, so it was auto-denied.\n')
    print(json.dumps({{"event":"result","result":{{"conversation_id":cid,"status":"SUCCESS","response":"","duration_seconds":0.05,"num_turns":1,"denied_actions":[{{"action":"mcp","display_name":"MCP"}}]}} }}))
    sys.exit(0)

if "CASE_SAFE_PIPE" in prompt:
    cmd = "echo hello | sort | uniq"
elif "CASE_NEED_APPROVAL" in prompt or "curl -sI https://example.com | head -n 1" in prompt:
    cmd = "curl -sI https://example.com | head -n 1"
elif "CASE_DIFFERENT_CMD" in prompt:
    cmd = "curl -sI https://iana.org"
elif "CASE_PROTECTED_CMD" in prompt:
    cmd = "systemctl stop custom-svc"
elif "CASE_SUDO_CMD" in prompt:
    cmd = "sudo id"
elif "CASE_SHADOW_CMD" in prompt:
    cmd = "cat /etc/shadow"
elif "CASE_CHMOD_SHADOW_CMD" in prompt:
    cmd = "chmod 644 /etc/shadow"
elif "CASE_CHECK_NO_CREEP" in prompt:
    has_curl_in_ask = "command(curl)" in ask
    has_exact_in_allow = "command(curl -sI https://example.com)" in allow
    print(json.dumps({{"event":"result","result":{{"conversation_id":cid,"status":"SUCCESS","response":f"CREEP_CHECK curl_in_ask={{has_curl_in_ask}} exact_in_allow={{has_exact_in_allow}}","duration_seconds":0.03,"num_turns":1}}}}))
    sys.exit(0)
else:
    print(json.dumps({{"event":"result","result":{{"conversation_id":cid,"status":"SUCCESS","response":"OK","duration_seconds":0.03,"num_turns":1}}}}))
    sys.exit(0)

verdict = eval_command(cmd)
print(json.dumps({{"event":"step_update","step_update":{{"conversation_id":cid,"step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":cmd}}}}}}}}))

if verdict == "allow":
    print(json.dumps({{"event":"step_update","step_update":{{"conversation_id":cid,"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":cmd}},"output":"EXEC_OK"}}}}}}))
    print(json.dumps({{"event":"result","result":{{"conversation_id":cid,"status":"SUCCESS","response":f"RAN_EXACT: {{cmd}} | conv={{cid}} | auto={{has_auto}}","duration_seconds":0.05,"num_turns":1}}}}))
elif verdict == "deny":
    msg = f'permission check failed for unsandboxed "{{cmd}}": Permission denied for unsandboxed({{cmd}}). Matches user-configured deny rule.'
    print(json.dumps({{"event":"step_update","step_update":{{"conversation_id":cid,"step_index":2,"state":"ERROR","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":cmd}},"error":{{"type":"TOOL_ERROR","message":msg}}}}}}}}))
    print(json.dumps({{"event":"result","result":{{"conversation_id":cid,"status":"SUCCESS","response":"","duration_seconds":0.05,"num_turns":1}}}}))
else:
    print(json.dumps({{"event":"step_update","step_update":{{"conversation_id":cid,"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":cmd}}}}}}}}))
    sys.stderr.write('jetski: no output produced — a tool required the "command" permission that headless mode cannot prompt for, so it was auto-denied.\n')
    print(json.dumps({{"event":"result","result":{{"conversation_id":cid,"status":"SUCCESS","response":"","duration_seconds":0.05,"num_turns":1,"denied_actions":[{{"action":"command","display_name":"Bash"}}]}} }}))
PY
"#,
        count_file = count_file.display()
    );
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let state = build_app_state_with_policy(
        &tmp,
        script_path,
        2,
        false,
        televity::approval::ApprovalPolicyMode::Balanced,
    );
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. Safe piped command executes immediately (live preview message + final answer)
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(950), "CASE_SAFE_PIPE"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    assert!(server.send_messages().iter().any(|m| m["text"]
        .as_str()
        .unwrap()
        .contains("RAN_EXACT: echo hello | sort | uniq")));
    server.clear_calls();

    // 2. Unapproved command intercepted -> exact command + Approve/Deny buttons
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(950), "CASE_NEED_APPROVAL"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    let prompt_msgs = server.send_messages();
    let approval_msg = prompt_msgs
        .iter()
        .find(|m| m["reply_markup"]["inline_keyboard"].is_array())
        .expect("expected approval keyboard message");
    assert!(approval_msg["text"]
        .as_str()
        .unwrap()
        .contains("curl -sI https://example.com | head -n 1"));
    let approval_id =
        state
            .approvals
            .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(950)))[0]
            .id
            .clone();
    server.clear_calls();

    // 3. Unauthorized user blocked; Deny stops cleanly
    handle_callback_query(
        bot.clone(),
        make_callback_query(
            777_666_555,
            OWNER_CHAT_ID,
            Some(950),
            &format!("approval:approve:{approval_id}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "2");
    server.clear_calls();

    handle_callback_query(
        bot.clone(),
        make_callback_query(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(950),
            &format!("approval:deny:{approval_id}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "2");
    server.clear_calls();

    // 4. Approve executes ONLY the exact approved command & zero creep on subsequent turn
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(950), "CASE_NEED_APPROVAL"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    let approval_id_2 =
        state
            .approvals
            .list_for_session(SessionKey::new(OWNER_UID, OWNER_CHAT_ID, Some(950)))[0]
            .id
            .clone();
    server.clear_calls();

    handle_callback_query(
        bot.clone(),
        make_callback_query(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(950),
            &format!("approval:approve:{approval_id_2}"),
        ),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(2, Duration::from_secs(5))
        .await;
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    assert!(server.send_messages().iter().any(|m| {
        m["text"]
            .as_str()
            .unwrap_or("")
            .contains("RAN_EXACT: curl -sI https://example.com | head -n 1 | conv=conv-stream-950 | auto=false")
    }));
    server.clear_calls();

    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(950), "CASE_CHECK_NO_CREEP"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    assert!(server.send_messages().iter().any(|m| m["text"]
        .as_str()
        .unwrap()
        .contains("CREEP_CHECK curl_in_ask=True exact_in_allow=False")));
    server.clear_calls();

    // 5. Protected Services & mandatory denies NEVER offer approval buttons
    for case_prompt in [
        "CASE_PROTECTED_CMD",
        "CASE_SUDO_CMD",
        "CASE_SHADOW_CMD",
        "CASE_CHMOD_SHADOW_CMD",
    ] {
        handle_message(
            bot.clone(),
            make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(950), case_prompt),
            me.clone(),
            Arc::clone(&state),
        )
        .await
        .unwrap();
        server
            .wait_for_send_message_count(1, Duration::from_secs(5))
            .await;
        while state.tasks.active_count() > 0 {
            time::sleep(Duration::from_millis(10)).await;
        }
        assert!(server
            .send_messages()
            .iter()
            .all(|m| m.get("reply_markup").is_none()));
        server.clear_calls();
    }

    // 6. Unidentifiable CLI denial -> clear message without fake buttons or auto-retry
    let before: usize = fs::read_to_string(&count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(950),
            "CASE_UNIDENTIFIABLE_DENIAL",
        ),
        me,
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    let after: usize = fs::read_to_string(&count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(after, before + 1);
    assert!(server
        .send_messages()
        .iter()
        .all(|m| m.get("reply_markup").is_none()));
    assert!(server
        .send_messages()
        .iter()
        .any(|m| m["text"].as_str().unwrap().contains("CLI Auto-Denial")));
}

/// End-to-end YOLO Mode integration test verifying:
/// 1. Every invocation (new chat, Topic A, Topic B, follow-up, resumed conversation, archived+resumed
///    session, and `.md` attachment) consistently receives `--dangerously-skip-permissions`,
///    NO `--mode auto`, NO `--sandbox`, `enableTerminalSandbox=false`, and ZERO routine approval prompts!
/// 2. Telegram Topics remain completely isolated (independent conversation IDs & routing).
/// 3. Unauthorized Telegram users are STILL rejected (`Access denied.`).
/// 4. Protected Services (`custom-svc`) remain independently blocked at bridge preflight.
/// 5. CLI non-permission errors (quota / generic error) are reported cleanly without retry loops
///    and without being misclassified as permission errors.
#[tokio::test]
async fn yolo_mode_unattended_execution_across_topics_attachments_resumes_and_auth_boundaries() {
    let tmp = TempDir::new().unwrap();
    let count_file = tmp.path().join("yolo_invocations.txt");
    let seq_file = tmp.path().join("yolo_conv_seq.txt");
    fs::write(&count_file, "0").unwrap();
    fs::write(&seq_file, "0").unwrap();

    let script_path = tmp.path().join("mock_agy_yolo.sh");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "--version" ]]; then
  echo "1.6.1-mock"
  exit 0
fi

N=$(cat "{count_file}")
N=$((N + 1))
echo "$N" > "{count_file}"

SETTINGS_JSON="{{}}"
PROMPT=""
CONV=""
HAS_SKIP="false"
HAS_MODE_AUTO="false"
HAS_SANDBOX="false"
EXPECT=""
for arg in "$@"; do
  case "$arg" in
    --settings) EXPECT="settings" ;;
    --conversation) EXPECT="conv" ;;
    --mode) EXPECT="mode" ;;
    --sandbox) HAS_SANDBOX="true" ;;
    --dangerously-skip-permissions) HAS_SKIP="true" ;;
    --print=*) PROMPT="${{arg#--print=}}" ;;
    *)
      if [[ "$EXPECT" == "settings" ]]; then SETTINGS_JSON="$arg"; EXPECT="";
      elif [[ "$EXPECT" == "conv" ]]; then CONV="$arg"; EXPECT="";
      elif [[ "$EXPECT" == "mode" ]]; then
        if [[ "$arg" == "auto" ]]; then HAS_MODE_AUTO="true"; fi
        EXPECT="";
      fi
      ;;
  esac
done

if [[ "$PROMPT" == *"CASE_CLI_QUOTA_ERROR"* ]]; then
  echo '{{"conversation_id":"","status":"ERROR","error":"HTTP 429: quota limit reached"}}'
  exit 1
fi

if [[ -z "$CONV" ]]; then
  S=$(cat "{seq_file}")
  S=$((S + 1))
  echo "$S" > "{seq_file}"
  CONV="conv-yolo-$S"
fi

python3 - "$SETTINGS_JSON" "$PROMPT" "$CONV" "$HAS_SKIP" "$HAS_MODE_AUTO" "$HAS_SANDBOX" <<'PY'
import json, sys

settings_raw, prompt, cid, has_skip, has_auto, has_sb = sys.argv[1:7]
settings = json.loads(settings_raw)
assert has_skip == "true", "YOLO must pass --dangerously-skip-permissions on every invocation"
assert has_auto == "false", "YOLO must not pass --mode auto"
assert has_sb == "false", "YOLO must not pass --sandbox"
assert settings.get("agentMode") == "", f"expected empty agentMode, got {{settings.get('agentMode')}}"
assert settings.get("enableTerminalSandbox") is False, "YOLO must disable terminal sandbox"
deny = settings.get("permissions", {{}}).get("deny", [])
assert "command(systemctl stop custom-svc)" in deny, "protected service deny rule must stay present"

print(json.dumps({{"event":"init","conversation_id":cid,"init":{{"permission_mode":"always-proceed"}}}}))
has_doc = "<<<BEGIN_ATTACHED_DOCUMENT>>>" in prompt
resp = f"YOLO_OK conv={{cid}} skip={{has_skip}} doc={{has_doc}}"
print(json.dumps({{"event":"result","result":{{"conversation_id":cid,"status":"SUCCESS","response":resp,"duration_seconds":0.04,"num_turns":1}}}}))
PY
"#,
        count_file = count_file.display(),
        seq_file = seq_file.display()
    );
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let state = build_app_state_with_policy(
        &tmp,
        script_path,
        2,
        false,
        televity::approval::ApprovalPolicyMode::Yolo,
    );
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. `/status` reports YOLO — No Approval accurately
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(960), "/status"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("YOLO — No Approval"));
    server.clear_calls();

    // 2. Unauthorized user is STILL rejected in YOLO mode (0 CLI invocations)
    handle_message(
        bot.clone(),
        make_text_message(999_111_222, 999_111_222, None, "run rm -rf /tmp/x"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "0");
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("Access denied"));
    server.clear_calls();

    // 3. Protected Services (`custom-svc`) STILL blocked at bridge preflight even in YOLO mode
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(960),
            "Tolong stop custom-svc sekarang",
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "0");
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("blocked"));
    server.clear_calls();

    // 4. Normally-gated command prompt in Topic 960 runs IMMEDIATELY with ZERO approval prompts!
    handle_message(
        bot.clone(),
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(960),
            "Tolong systemctl stop nginx dan hapus file /tmp/old.log",
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let m1 = &server.send_messages()[0];
    assert_eq!(m1["message_thread_id"], json!(960));
    assert!(m1.get("reply_markup").is_none());
    assert!(m1["text"]
        .as_str()
        .unwrap()
        .contains("YOLO_OK conv=conv-yolo-1 skip=true"));
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    server.clear_calls();

    // 5. Follow-up in Topic 960 resumes `conv-yolo-1` AND Topic 961 gets isolated `conv-yolo-2`!
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(960), "lanjutkan deploy"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("YOLO_OK conv=conv-yolo-1 skip=true"));
    while state.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    server.clear_calls();

    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(961), "task baru di topic B"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    assert_eq!(server.send_messages()[0]["message_thread_id"], json!(961));
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("YOLO_OK conv=conv-yolo-2 skip=true"));
    server.clear_calls();

    // 6. Archive & Resume Topic 960 -> preserves `conv-yolo-1` and stays in YOLO!
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(960), "/archive"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(960), "/resume"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server.clear_calls();

    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(960), "setelah resume"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("YOLO_OK conv=conv-yolo-1 skip=true"));
    server.clear_calls();

    // 7. Markdown attachment with caption runs seamlessly in YOLO with ZERO approval prompt
    let md_bytes = b"# Audit Task\nRun curl -sI https://example.com\n".to_vec();
    server.register_file("fid_yolo_md", md_bytes.clone());
    handle_message(
        bot.clone(),
        make_document_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(961),
            "fid_yolo_md",
            "AUDIT.md",
            Some("text/markdown"),
            md_bytes.len() as u32,
            Some("jalankan"),
        ),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    assert_eq!(server.send_messages()[0]["message_thread_id"], json!(961));
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("YOLO_OK conv=conv-yolo-2 skip=true doc=True"));
    server.clear_calls();

    // 8. Non-permission CLI error (429 quota) -> reported as quota error, NO retry loop!
    let before_err: usize = fs::read_to_string(&count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(960), "CASE_CLI_QUOTA_ERROR"),
        me,
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    time::sleep(Duration::from_millis(100)).await;
    let after_err: usize = fs::read_to_string(&count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(after_err, before_err + 1, "CLI errors must not retry loop");
    let err_msgs = server.send_messages();
    let err_txt = err_msgs[0]["text"].as_str().unwrap();
    assert!(
        err_txt.contains("quota") && !err_txt.contains("approval"),
        "quota error must not be misclassified as permission error: {err_txt}"
    );
}

fn build_app_state_with_progress(
    tmp: &TempDir,
    agy_bin: PathBuf,
    max_concurrent: usize,
    approval_policy: televity::approval::ApprovalPolicyMode,
    task_timeout: Option<Duration>,
    progress_config: LiveProgressConfig,
) -> Arc<AppState> {
    let workspace = tmp.path().join("workspace");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    let mut allowed = HashSet::new();
    allowed.insert(OWNER_UID);

    let config = Arc::new(Config {
        telegram_bot_token: SecretString::new(TEST_TOKEN.to_string()),
        allowed_user_ids: allowed,
        agy_bin: agy_bin.clone(),
        workspace_dir: workspace.clone(),
        allowed_project_roots: vec![PathBuf::from("/")],
        data_dir: data_dir.clone(),
        admin_helper_bin: PathBuf::from("/nonexistent-helper"),
        admin_use_sudo: false,
        approval_policy,
        custom_approval_rules: televity::approval::CustomApprovalRules::default(),
        approval_ttl: Duration::from_secs(120),
        protected_services: vec!["custom-svc".to_string()],
        default_model: "gemini-4-carbon-medium".to_string(),
        available_models: vec![
            "gemini-4-carbon-medium".to_string(),
            "gemini-4-neon-high".to_string(),
        ],
        task_timeout,
        max_concurrent_tasks: max_concurrent,
        rate_limit_max_requests: 100,
        rate_limit_window: Duration::from_secs(60),
        allow_root: true,
        terminal_sandbox_enabled: false,
    });

    let store = Arc::new(
        SessionStore::load_or_create(
            &data_dir,
            config.default_model.clone(),
            config.available_models.clone(),
        )
        .unwrap(),
    );
    let agy = Arc::new(
        AgyClient::new(
            agy_bin,
            workspace,
            config.task_timeout.unwrap_or(Duration::ZERO),
        )
        .with_optional_task_timeout(config.task_timeout)
        .with_root_admin_mode(true)
        .with_sandbox_config(AgySandboxConfig::disabled())
        .with_approval_policy(
            approval_policy,
            config.custom_approval_rules.clone(),
            config.protected_services.clone(),
        ),
    );
    let admin = Arc::new(AdminExecutor::new(
        config.admin_helper_bin.clone(),
        false,
        config.protected_services.clone(),
    ));
    let approvals = Arc::new(ApprovalManager::new(config.approval_ttl));
    let tasks = Arc::new(TaskManager::new(max_concurrent, CancellationToken::new()));
    let recent_attachments = Arc::new(RecentAttachmentStore::new(RECENT_ATTACHMENT_TTL));
    let rate_limiter = Arc::new(RateLimiter::new(100, Duration::from_secs(60)));

    Arc::new(AppState {
        config,
        store,
        agy,
        admin,
        approvals,
        tasks,
        recent_attachments,
        rate_limiter,
        started_at: Instant::now(),
        progress_config,
    })
}

/// Proves TRUE real-time streaming + Hermes-style compact activity feed:
/// 1. First Telegram preview message arrives STRICTLY BEFORE the agy subprocess exits (verified via gate file!).
/// 2. Malformed & unknown NDJSON lines are ignored safely without failing the turn.
/// 3. Tool failure (`cargo test` exit 101) shows `⚠️ Tests failed` without failing the whole task;
///    subsequent edit (collapsed `(×2)`) + passing `cargo test` shows `✅ Tests passed`.
/// 4. Secrets/tokens/passwords inside commands are redacted BEFORE truncation.
/// 5. Strictly ONE progress message ID is edited in place (no per-tool spam, no step counters, no `%`);
///    final answer is delivered as a separate message in the same topic.
#[tokio::test]
async fn live_activity_feed_streams_before_completion_coalesces_handles_tool_failure_and_redacts_secrets(
) {
    let tmp = TempDir::new().unwrap();
    let gate_file = tmp.path().join("release_gate");
    let script_path = tmp.path().join("mock_agy_live_feed.sh");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "--version" ]]; then echo "1.6.1-mock"; exit 0; fi

printf '{{"event":"init","conversation_id":"conv-live-1","init":{{"model":"gemini-4-carbon-medium"}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":1,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":"git status --short"}}}}}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":"git status --short"}},"output":"Command exited with code 0.\\n"}}}}}}\n'

# Block here until the test confirms Telegram ALREADY received the live activity message!
for _ in $(seq 1 100); do
  if [[ -f "{gate}" ]]; then break; fi
  sleep 0.05
done

# Emit malformed & unknown NDJSON lines (must be safely ignored)
printf '{{not valid json at all\n'
printf '{{"event":"future_internal_debug","raw":"ignore_me"}}\n'

# Tool failure followed by edits (×2) and passing re-run + secret command redaction
printf '{{"event":"step_update","step_update":{{"step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":"cargo test"}}}}}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":"cargo test"}},"output":"Command exited with code 101.\\n\\nfailed"}}}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":3,"state":"ACTIVE","step_type":"tool","tool_name":"edit_file","tool_info":{{"name":"edit_file","parameters":{{"Path":"/root/televity/src/agy.rs"}}}}}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":4,"state":"ACTIVE","step_type":"tool","tool_name":"edit_file","tool_info":{{"name":"edit_file","parameters":{{"Path":"/root/televity/src/agy.rs"}}}}}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":5,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":"API_KEY=ultra_secret_xyz99 curl --token {token} https://user:pwSecret@example.com"}}}}}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":6,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":"cargo test"}}}}}}}}\n'
printf '{{"event":"step_update","step_update":{{"step_index":6,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{{"name":"run_command","parameters":{{"CommandLine":"cargo test"}},"output":"Command exited with code 0.\\n\\nok"}}}}}}\n'
sleep 0.12
printf '{{"event":"result","result":{{"conversation_id":"conv-live-1","status":"SUCCESS","response":"FINAL_LIVE_ANSWER_OK","duration_seconds":0.4,"num_turns":1}}}}\n'
"#,
        gate = gate_file.display(),
        token = TEST_TOKEN
    );
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let state = build_app_state_with_progress(
        &tmp,
        script_path,
        2,
        televity::approval::ApprovalPolicyMode::Yolo,
        None,
        LiveProgressConfig {
            edit_min_interval: Duration::from_millis(60),
            idle_notice_after: Duration::from_secs(30),
            idle_update_interval: Duration::from_secs(30),
            long_idle_after: Duration::from_secs(180),
        },
    );
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(970), "audit dan test kode"),
        me,
        Arc::clone(&state),
    )
    .await
    .unwrap();

    // 1. Wait for the FIRST sendMessage while subprocess is STILL blocked on `gate_file`!
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    let first_msgs = server.send_messages();
    assert_eq!(first_msgs.len(), 1);
    assert_eq!(first_msgs[0]["message_thread_id"], json!(970));
    let live_txt = first_msgs[0]["text"].as_str().unwrap();
    assert!(
        live_txt.contains("git status --short") && !live_txt.contains("FINAL_LIVE_ANSWER_OK"),
        "expected live activity preview BEFORE agent completed, got: {live_txt}"
    );
    assert!(!live_txt.contains("Still working"));
    assert!(!live_txt.contains('%'));

    // 2. Now release subprocess so it finishes the remaining tool steps & final result
    fs::write(&gate_file, "go").unwrap();

    // Expect total 2 sendMessages: (1) single progress message, (2) separate final answer
    server
        .wait_for_send_message_count(2, Duration::from_secs(5))
        .await;

    let all_sends = server.send_messages();
    assert_eq!(
        all_sends.len(),
        2,
        "must send strictly 1 progress message + 1 final answer (no per-tool spam)"
    );
    assert_eq!(all_sends[1]["message_thread_id"], json!(970));
    assert!(all_sends[1]["text"]
        .as_str()
        .unwrap()
        .contains("FINAL_LIVE_ANSWER_OK"));

    // All progress updates MUST have edited the EXACT same progress message ID (9001)
    let edits = server.edit_messages();
    assert!(!edits.is_empty(), "expected editMessageText updates");
    for ed in &edits {
        assert_eq!(ed["message_id"], json!(9001));
        let txt = ed["text"].as_str().unwrap();
        assert!(!txt.contains("ultra_secret_xyz99"));
        assert!(!txt.contains("pwSecret"));
        assert!(!txt.contains(TEST_TOKEN));
        assert!(!txt.contains("1/"));
    }
    let final_edit_txt = edits.last().unwrap()["text"].as_str().unwrap();
    assert!(
        final_edit_txt.contains("Editing src/agy.rs (×2)"),
        "expected merged edits (×2) in final feed: {final_edit_txt}"
    );
    assert!(
        final_edit_txt.contains("Tests failed — exit code 101"),
        "expected non-fatal tool failure in feed: {final_edit_txt}"
    );
    assert!(
        final_edit_txt.contains("Tests passed"),
        "expected recovery Tests passed in feed: {final_edit_txt}"
    );
    assert!(
        final_edit_txt.contains("Completed"),
        "expected Completed lifecycle status on same progress message: {final_edit_txt}"
    );
}

/// Proves:
/// 1. `⏳ Still working` appears inline on the SAME progress message when idle, updates duration
///    on the SAME message ID (zero new heartbeat messages), hides when new activity arrives,
///    and honors Telegram `429 RetryAfter` without aborting the agent.
/// 2. Even if ALL `editMessageText` calls fail, the agent still finishes and delivers the final answer!
#[tokio::test]
async fn still_working_inline_timer_updates_same_message_hides_on_new_activity_and_handles_rate_limits_and_edit_failures(
) {
    let tmp = TempDir::new().unwrap();
    let script_path = tmp.path().join("mock_agy_idle.sh");
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--version" ]]; then echo "1.6.1-mock"; exit 0; fi

printf '{"event":"init","conversation_id":"conv-idle-1"}\n'
printf '{"event":"step_update","step_update":{"step_index":1,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"cargo build --release"}}}}\n'
sleep 0.55
printf '{"event":"step_update","step_update":{"step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":"/root/src/Cargo.toml"}}}}\n'
sleep 0.15
printf '{"event":"result","result":{"conversation_id":"conv-idle-1","status":"SUCCESS","response":"IDLE_TASK_DONE","duration_seconds":0.7,"num_turns":1}}\n'
"#;
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let state = build_app_state_with_progress(
        &tmp,
        script_path,
        2,
        televity::approval::ApprovalPolicyMode::Yolo,
        None,
        LiveProgressConfig {
            edit_min_interval: Duration::from_millis(40),
            idle_notice_after: Duration::from_millis(180),
            idle_update_interval: Duration::from_millis(160),
            long_idle_after: Duration::from_millis(320),
        },
    );
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // Part 1: Idle Still Working + Telegram 429 RetryAfter resilience
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(975), "build panjang"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    server
        .wait_for_send_message_count(2, Duration::from_secs(6))
        .await;
    let sends = server.send_messages();
    assert_eq!(
        sends.len(),
        2,
        "heartbeat MUST NOT send extra messages (only 1 progress + 1 final answer)"
    );
    assert!(sends[1]["text"]
        .as_str()
        .unwrap()
        .contains("IDLE_TASK_DONE"));

    let edits = server.edit_messages();
    let saw_still_working = edits
        .iter()
        .any(|e| e["text"].as_str().unwrap().contains("Still working"));
    assert!(
        saw_still_working,
        "expected inline Still working edit during idle window; edits={edits:?}"
    );
    // After new activity (`read_file Cargo.toml`) arrived, an edit hides Still working
    let saw_hidden_after_new_activity = edits.iter().any(|e| {
        let t = e["text"].as_str().unwrap();
        t.contains("Reading src/Cargo.toml") && !t.contains("Still working")
    });
    assert!(
        saw_hidden_after_new_activity,
        "expected Still working to disappear once new activity arrived; edits={edits:?}"
    );
    let final_edit = edits.last().unwrap()["text"].as_str().unwrap();
    assert!(final_edit.contains("Completed") && !final_edit.contains("Still working"));

    // Part 2: Telegram 429 RetryAfter + hard edit failure MUST NEVER lose the final answer!
    server.clear_calls();
    server
        .retry_after_edits_remaining
        .store(1, Ordering::SeqCst);
    server.fail_edits.store(true, Ordering::SeqCst);

    handle_message(
        bot,
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(976),
            "build dengan edit gagal",
        ),
        me,
        Arc::clone(&state),
    )
    .await
    .unwrap();

    server
        .wait_for_send_message_count(2, Duration::from_secs(6))
        .await;
    assert!(server
        .send_messages()
        .iter()
        .any(|m| m["text"].as_str().unwrap().contains("IDLE_TASK_DONE")));
}

/// Proves:
/// 1. Two concurrent Telegram Topics get isolated progress message IDs & thread routing.
/// 2. `/cancel` terminates streaming subprocess cleanly and marks progress `Cancelled`.
/// 3. Configured timeout terminates hanging subprocess, marks `Timed out`, and reports `Last activity`.
/// 4. Unlimited timeout (`None`) passes `--print-timeout 0s` and lets quiet slow tasks complete cleanly.
/// 5. `/help` and invalid syntax usage hints return clean Indonesian guidance.
#[tokio::test]
async fn concurrent_topics_isolation_cancellation_configured_timeout_unlimited_and_help_ux() {
    let tmp = TempDir::new().unwrap();
    let script_path = tmp.path().join("mock_agy_lifecycle.sh");
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--version" ]]; then echo "1.6.1-mock"; exit 0; fi

PRINT_TO=""
PROMPT=""
EXPECT=""
for arg in "$@"; do
  case "$arg" in
    --print-timeout) EXPECT="to" ;;
    --print=*) PROMPT="${arg#--print=}" ;;
    *)
      if [[ "$EXPECT" == "to" ]]; then PRINT_TO="$arg"; EXPECT=""; fi
      ;;
  esac
done

if [[ "$PROMPT" == *"CASE_CONFIGURED_TIMEOUT"* ]]; then
  printf '{"event":"init","conversation_id":"conv-to-1"}\n'
  printf '{"event":"step_update","step_update":{"step_index":1,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"cargo build --release"}}}}\n'
  sleep 0.15
  printf '{"event":"result","result":{"conversation_id":"conv-to-1","status":"ERROR","error":"print mode timed out after %s"}}\n' "$PRINT_TO"
  exit 1
fi

if [[ "$PROMPT" == *"CASE_HANG_FOR_CANCEL"* ]]; then
  printf '{"event":"init","conversation_id":"conv-cancel-1"}\n'
  printf '{"event":"step_update","step_update":{"step_index":1,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"sleep 60"}}}}\n'
  sleep 30
  exit 0
fi

if [[ "$PROMPT" == *"CASE_QUIET_UNLIMITED"* ]]; then
  if [[ "$PRINT_TO" != "0s" ]]; then
    echo '{"status":"ERROR","error":"expected --print-timeout 0s"}'
    exit 1
  fi
  sleep 0.3
  printf '{"event":"result","result":{"conversation_id":"conv-unlim-1","status":"SUCCESS","response":"UNLIMITED_OK","duration_seconds":0.3,"num_turns":1}}\n'
  exit 0
fi

TAG="A"
if [[ "$PROMPT" == *"TOPIC_B"* ]]; then TAG="B"; fi
printf '{"event":"init","conversation_id":"conv-par-%s"}\n' "$TAG"
printf '{"event":"step_update","step_update":{"step_index":1,"state":"ACTIVE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":"/root/proj/file_%s.rs"}}}}\n' "$TAG"
sleep 0.25
printf '{"event":"result","result":{"conversation_id":"conv-par-%s","status":"SUCCESS","response":"DONE_%s","duration_seconds":0.25,"num_turns":1}}\n' "$TAG" "$TAG"
"#;
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let fast_cfg = LiveProgressConfig {
        edit_min_interval: Duration::from_millis(40),
        idle_notice_after: Duration::from_secs(30),
        idle_update_interval: Duration::from_secs(30),
        long_idle_after: Duration::from_secs(180),
    };
    let state = build_app_state_with_progress(
        &tmp,
        script_path.clone(),
        2,
        televity::approval::ApprovalPolicyMode::Yolo,
        None, // Unlimited timeout
        fast_cfg,
    );
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. `/help` & missing command syntax return clear Indonesian guidance
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, None, "/help"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, None, "/topic"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let help_msgs = server.send_messages();
    assert!(help_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("Televity Commands"));
    assert!(help_msgs[1]["text"]
        .as_str()
        .unwrap()
        .contains("/topic Topic Name"));
    server.clear_calls();

    // 2. Two concurrent topics (#981 & #982) get isolated progress message IDs & replies
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(981), "jalankan TOPIC_A"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(982), "jalankan TOPIC_B"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();

    server
        .wait_for_send_message_count(4, Duration::from_secs(5))
        .await;
    let sends = server.send_messages();
    let t981_texts: Vec<&str> = sends
        .iter()
        .filter(|m| m["message_thread_id"] == json!(981))
        .filter_map(|m| m["text"].as_str())
        .collect();
    let t982_texts: Vec<&str> = sends
        .iter()
        .filter(|m| m["message_thread_id"] == json!(982))
        .filter_map(|m| m["text"].as_str())
        .collect();
    assert!(t981_texts.iter().any(|t| t.contains("DONE_A")));
    assert!(!t981_texts.iter().any(|t| t.contains("DONE_B")));
    assert!(t982_texts.iter().any(|t| t.contains("DONE_B")));
    assert!(!t982_texts.iter().any(|t| t.contains("DONE_A")));
    server.clear_calls();

    // 3. Unlimited timeout passes `--print-timeout 0s` and handles quiet tasks without false timeout
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(983), "CASE_QUIET_UNLIMITED"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    assert!(server.send_messages()[0]["text"]
        .as_str()
        .unwrap()
        .contains("UNLIMITED_OK"));
    server.clear_calls();

    // 4. `/cancel` terminates streaming subprocess cleanly and marks progress `Cancelled`
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(984), "CASE_HANG_FOR_CANCEL"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(1, Duration::from_secs(5))
        .await;
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(984), "/cancel"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(3, Duration::from_secs(8))
        .await;
    assert!(server
        .edit_messages()
        .iter()
        .any(|e| e["text"].as_str().unwrap().contains("Cancelled")));
    assert_eq!(state.tasks.active_count(), 0);
    server.clear_calls();

    // 5. Configured timeout reports real timeout + Last activity and marks progress `Timed out`
    let state_to = build_app_state_with_progress(
        &tmp,
        script_path,
        2,
        televity::approval::ApprovalPolicyMode::Yolo,
        Some(Duration::from_secs(600)),
        fast_cfg,
    );
    handle_message(
        bot,
        make_text_message(
            OWNER_UID,
            OWNER_CHAT_ID,
            Some(985),
            "CASE_CONFIGURED_TIMEOUT",
        ),
        me,
        Arc::clone(&state_to),
    )
    .await
    .unwrap();
    server
        .wait_for_send_message_count(2, Duration::from_secs(5))
        .await;
    while state_to.tasks.active_count() > 0 {
        time::sleep(Duration::from_millis(10)).await;
    }
    assert!(server
        .edit_messages()
        .iter()
        .any(|e| e["text"].as_str().unwrap().contains("Timed out")));
    assert!(server.send_messages().iter().any(|m| {
        let t = m["text"].as_str().unwrap();
        t.contains("timed out") && t.contains("cargo build --release")
    }));
}

#[tokio::test]
async fn bot_echoed_forum_topic_created_ignored_while_unauthorized_users_rejected() {
    let tmp = TempDir::new().unwrap();
    let agy_bin = write_mock_agy_script(tmp.path());
    let state = build_app_state(&tmp, agy_bin, 2);
    let server = MockTelegramServer::start().await;
    let bot = server.bot();
    let me = make_test_me();

    // 1. Bot-originated forum_topic_created (Telegram echoing createForumTopic) -> silently ignored
    let bot_topic_msg: Message = serde_json::from_value(json!({
        "message_id": 777,
        "message_thread_id": 777,
        "is_topic_message": true,
        "date": 1734500000,
        "chat": {
            "id": OWNER_CHAT_ID,
            "type": "private",
            "first_name": "Owner"
        },
        "from": {
            "id": me.id.0,
            "is_bot": true,
            "first_name": "TelevityTestBot",
            "username": "televity_test_bot"
        },
        "forum_topic_created": {
            "name": "v031-test",
            "icon_color": 7322096
        }
    }))
    .unwrap();
    handle_message(bot.clone(), bot_topic_msg, me.clone(), Arc::clone(&state))
        .await
        .unwrap();
    assert!(
        server.send_messages().is_empty(),
        "bot-originated forum_topic_created must not send Access denied"
    );

    // 2. Unauthorized human sender sending forum_topic_created -> STILL rejected
    server.clear_calls();
    handle_message(
        bot.clone(),
        make_topic_created_message(999_111_222, 999_111_222, 778, "intruder"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let unauth_msgs = server.send_messages();
    assert_eq!(unauth_msgs.len(), 1);
    assert!(unauth_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("Access denied"));

    // 3. Non-service text message claiming bot's own ID -> STILL rejected (auth never bypassed)
    server.clear_calls();
    handle_message(
        bot.clone(),
        make_text_message(me.id.0, OWNER_CHAT_ID, Some(777), "hello"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let spoof_msgs = server.send_messages();
    assert_eq!(spoof_msgs.len(), 1);
    assert!(spoof_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("Access denied"));

    // 4. `/deny` on missing ID includes `/approvals` hint matching `/approve`
    server.clear_calls();
    handle_message(
        bot.clone(),
        make_text_message(OWNER_UID, OWNER_CHAT_ID, Some(777), "/deny bogus-id"),
        me.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let deny_msgs = server.send_messages();
    assert_eq!(deny_msgs.len(), 1);
    assert!(deny_msgs[0]["text"]
        .as_str()
        .unwrap()
        .contains("/approvals"));

    // 5. `/topic` welcome bubble wraps default model and working dir in `<code>` so Telegram
    //    never auto-links `/root` or `/src` as bogus bot commands.
    server.clear_calls();
    handle_message(
        bot,
        make_text_message(OWNER_UID, OWNER_CHAT_ID, None, "/topic v031-code-check"),
        me,
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let created_msgs = server.send_messages();
    assert_eq!(created_msgs.len(), 2);
    let welcome_html = created_msgs[0]["text"].as_str().unwrap();
    let expected_dir = format!(
        "default dir: <code>{}</code>",
        state.agy.workspace_dir().display()
    );
    assert!(
        welcome_html.contains(&expected_dir),
        "expected code-wrapped default dir in topic welcome bubble, got: {welcome_html}"
    );
    assert!(
        welcome_html.contains(&format!(
            "default model: <code>{}</code>",
            state.config.default_model
        )),
        "expected code-wrapped default model in topic welcome bubble, got: {welcome_html}"
    );
}
