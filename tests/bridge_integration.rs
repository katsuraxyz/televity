use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::time::Duration;

use televity::admin::{AdminCommand, AdminError, AdminExecutor};
use televity::agy::{AgyClient, AgyError};
use televity::approval::{assess_prompt_risk, ApprovalManager, PendingAction, RiskCategory};
use televity::attachments::{
    augment_prompt_with_outbox_hint, ensure_user_attachment_dirs, extract_outgoing_attachments,
    sanitize_filename, validate_outgoing_file, AttachmentError, OutgoingKind,
};
use televity::branding::{render_banner, visible_width, ColorCapability};
use televity::env_store::{mask_telegram_token, parse_allowed_user_ids, EnvConfigFile};
use televity::security::sanitize_output;
use televity::storage::SessionStore;
use televity::telegram_api::{validate_bot_token_with_api_url, TelegramApiError};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn create_mock_script(dir: &TempDir, name: &str, script_body: &str) -> PathBuf {
    let script_path = dir.path().join(name);
    let full = format!("#!/bin/sh\n{script_body}\n");
    fs::write(&script_path, full).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    script_path
}

#[tokio::test]
async fn executes_directly_without_shell_supports_multi_project_dirs_and_persists_session() {
    let tmp = TempDir::new().unwrap();
    let default_ws = tmp.path().join("workspace");
    let project_a = tmp.path().join("project_a");
    let project_b = tmp.path().join("project_b");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&default_ws).unwrap();
    fs::create_dir_all(&project_a).unwrap();
    fs::create_dir_all(&project_b).unwrap();

    // Mock agy that asserts secrets are stripped, --sandbox is NOT present,
    // --dangerously-skip-permissions is NOT present, captures pwd and --add-dir,
    // and echoes the exact prompt argument without shell interpretation.
    let mock_bin = create_mock_script(
        &tmp,
        "mock-agy",
        r#"
if [ -n "$TELEGRAM_BOT_TOKEN" ] || [ -n "$OPENAI_API_KEY" ]; then
  echo '{"status":"ERROR","error":"SECRET_LEAKED"}'
  exit 1
fi
MODE_ARG=""
SETTINGS_ARG=""
PROMPT_ARG=""
CONV_ARG=""
ADD_DIRS=""
NEXT_IS_CONV=0
NEXT_IS_ADD_DIR=0
NEXT_IS_MODE=0
NEXT_IS_SETTINGS=0
for arg in "$@"; do
  if [ "$NEXT_IS_CONV" -eq 1 ]; then
    CONV_ARG="$arg"
    NEXT_IS_CONV=0
    continue
  fi
  if [ "$NEXT_IS_ADD_DIR" -eq 1 ]; then
    ADD_DIRS="${ADD_DIRS}${arg},"
    NEXT_IS_ADD_DIR=0
    continue
  fi
  if [ "$NEXT_IS_MODE" -eq 1 ]; then
    MODE_ARG="$arg"
    NEXT_IS_MODE=0
    continue
  fi
  if [ "$NEXT_IS_SETTINGS" -eq 1 ]; then
    SETTINGS_ARG="$arg"
    NEXT_IS_SETTINGS=0
    continue
  fi
  case "$arg" in
    --dangerously-skip-permissions)
      echo '{"status":"ERROR","error":"UNSAFE_FLAG"}'
      exit 1
      ;;
    --sandbox)
      echo '{"status":"ERROR","error":"UNEXPECTED_SANDBOX_FLAG"}'
      exit 1
      ;;
    --mode)
      NEXT_IS_MODE=1
      ;;
    --settings)
      NEXT_IS_SETTINGS=1
      ;;
    --conversation)
      NEXT_IS_CONV=1
      ;;
    --add-dir)
      NEXT_IS_ADD_DIR=1
      ;;
    --print=*)
      PROMPT_ARG="${arg#--print=}"
      ;;
  esac
done
if [ "$MODE_ARG" != "auto" ]; then
  echo '{"status":"ERROR","error":"MISSING_AUTO_MODE"}'
  exit 1
fi
if [ -z "$SETTINGS_ARG" ]; then
  echo '{"status":"ERROR","error":"MISSING_SETTINGS"}'
  exit 1
fi
if [ -z "$CONV_ARG" ]; then
  CONV_OUT="conv-test-0001"
else
  CONV_OUT="$CONV_ARG"
fi
CWD_NOW="$(pwd)"
printf '{"conversation_id":"%s","status":"SUCCESS","response":"CWD=%s|ADD=%s|ECHO:%s","duration_seconds":0.1,"num_turns":1,"usage":{"input_tokens":10,"output_tokens":5,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":15}}\n' "$CONV_OUT" "$CWD_NOW" "$ADD_DIRS" "$PROMPT_ARG"
"#,
    );

    let client = AgyClient::new(mock_bin, default_ws, Duration::from_secs(30));

    let tricky_prompt = "--help $(whoami) `id` ; echo injected";
    let extra_dirs = vec![project_b.clone()];
    let turn1 = client
        .run_prompt(
            tricky_prompt,
            "gemini-4-carbon-medium",
            None,
            Some(&project_a),
            &extra_dirs,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(turn1.conversation_id, "conv-test-0001");
    assert!(turn1
        .response
        .contains(&format!("CWD={}", project_a.display())));
    assert!(turn1
        .response
        .contains(&format!("ADD={},", project_b.display())));
    assert!(turn1.response.contains(&format!("ECHO:{tricky_prompt}")));

    // Persist session + project directories to disk and reload in a fresh SessionStore
    let models = vec![
        "gemini-4-carbon-medium".to_string(),
        "gemini-4-neon-high".to_string(),
    ];
    let store1 = SessionStore::load_or_create(
        &data_dir,
        "gemini-4-carbon-medium".to_string(),
        models.clone(),
    )
    .unwrap();
    store1
        .set_working_dir(999, project_a.clone())
        .await
        .unwrap();
    store1.add_extra_dir(999, project_b.clone()).await.unwrap();
    store1
        .record_turn(
            999,
            turn1.conversation_id.clone(),
            "gemini-4-carbon-medium".to_string(),
            turn1.usage.map(Into::into),
        )
        .await
        .unwrap();
    drop(store1);

    // Simulated restart
    let store2 =
        SessionStore::load_or_create(&data_dir, "gemini-4-carbon-medium".to_string(), models)
            .unwrap();
    let resumed = store2.get_or_default(999).await;
    assert_eq!(resumed.conversation_id.as_deref(), Some("conv-test-0001"));
    assert_eq!(resumed.working_dir, Some(project_a.clone()));
    assert_eq!(resumed.extra_dirs, vec![project_b.clone()]);

    // Second turn resumes the saved conversation ID in the persisted project directory
    let turn2 = client
        .run_prompt(
            "follow up",
            "gemini-4-neon-high",
            resumed.conversation_id.as_deref(),
            resumed.working_dir.as_deref(),
            &resumed.extra_dirs,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(turn2.conversation_id, "conv-test-0001");
    assert!(turn2.response.contains("ECHO:follow up"));
}

#[tokio::test]
async fn cancellation_terminates_running_agy_process_cleanly() {
    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();

    let mock_bin = create_mock_script(&tmp, "mock-agy-sleep", "sleep 30");
    let client = AgyClient::new(mock_bin, workspace, Duration::from_secs(60));

    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        trigger.cancel();
    });

    let err = client
        .run_prompt(
            "long task",
            "gemini-4-carbon-medium",
            None,
            None,
            &[],
            cancel,
        )
        .await
        .unwrap_err();

    assert!(matches!(err, AgyError::Cancelled));
}

#[tokio::test]
async fn detects_auth_quota_and_permission_errors_from_cli() {
    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();

    let auth_bin = create_mock_script(
        &tmp,
        "mock-agy-auth",
        r#"echo '{"conversation_id":"","status":"ERROR","error":"Not logged in. Please run agy login."}'; exit 1"#,
    );
    let client = AgyClient::new(auth_bin, workspace.clone(), Duration::from_secs(10));
    let err = client
        .run_prompt(
            "hi",
            "gemini-4-carbon-medium",
            None,
            None,
            &[],
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AgyError::AuthenticationRequired(_)));

    let quota_bin = create_mock_script(
        &tmp,
        "mock-agy-quota",
        r#"echo '{"conversation_id":"","status":"ERROR","error":"HTTP 429: quota limit reached"}'; exit 1"#,
    );
    let client = AgyClient::new(quota_bin, workspace, Duration::from_secs(10));
    let err = client
        .run_prompt(
            "hi",
            "gemini-4-carbon-medium",
            None,
            None,
            &[],
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AgyError::QuotaExhausted(_)));
}

#[tokio::test]
async fn admin_executor_enforces_protected_services_explicit_approval_and_secret_redaction() {
    let tmp = TempDir::new().unwrap();
    let mock_helper = create_mock_script(
        &tmp,
        "mock-helper",
        r#"
if [ -n "$TELEGRAM_BOT_TOKEN" ]; then
  echo "LEAKED_TOKEN"
  exit 1
fi
echo "EXECUTED:$*"
echo "API_KEY=sk-proj-1234567890abcdefghijklmnop"
"#,
    );

    let protected = vec!["custom-svc".to_string()];
    let executor = AdminExecutor::new(mock_helper, false, protected.clone());
    let roots = vec![PathBuf::from("/")];

    // Protected service mutation MUST be blocked before reaching helper
    let stop_protected = AdminCommand::parse("systemd stop custom-svc.service", &roots).unwrap();
    let blocked = executor.execute(&stop_protected).await.unwrap_err();
    assert!(matches!(blocked, AdminError::ProtectedTarget { .. }));

    // Risky firewall command requires explicit approval first
    let allow_https = AdminCommand::parse("firewall allow 443/tcp", &roots).unwrap();
    let risk = allow_https
        .requires_approval()
        .expect("must require approval");
    assert!(risk.categories.contains(&RiskCategory::FirewallChange));

    let approvals = ApprovalManager::new(Duration::from_secs(60));
    let pending = approvals.create(42, risk, PendingAction::Admin(allow_https));
    let approved = approvals.take_approved(42, &pending.id).unwrap();

    let PendingAction::Admin(approved_cmd) = approved.action else {
        panic!("expected admin action");
    };
    let raw_out = executor.execute(&approved_cmd).await.unwrap();
    let sanitized = sanitize_output(&raw_out, &["999:secret"]);
    assert!(sanitized.contains("EXECUTED:firewall allow 443/tcp"));
    assert!(!sanitized.contains("sk-proj-1234567890"));

    // Risky natural-language prompt also requires approval
    let risk_prompt =
        assess_prompt_risk("Hapus data di /srv/old dan ubah firewall ufw", &protected).unwrap();
    assert!(risk_prompt.categories.contains(&RiskCategory::DataDeletion));
    assert!(risk_prompt
        .categories
        .contains(&RiskCategory::FirewallChange));
}

#[test]
fn compiled_admin_helper_rejects_secrets_injection_and_unsupported_subsystem() {
    let helper_bin = env!("CARGO_BIN_EXE_televity-admin-helper");

    // 1. Rejects reading /etc/shadow
    let out1 = StdCommand::new(helper_bin)
        .args(["config", "read", "/etc/shadow"])
        .output()
        .expect("helper binary should run");
    assert!(!out1.status.success());

    // 2. Rejects shell-injection style unit names
    let out2 = StdCommand::new(helper_bin)
        .args(["systemd", "restart", "nginx;id"])
        .output()
        .expect("helper binary should run");
    assert!(!out2.status.success());

    // 3. Rejects unsupported subsystem
    let out4 = StdCommand::new(helper_bin)
        .args(["shell", "whoami"])
        .output()
        .expect("helper binary should run");
    assert!(!out4.status.success());
}

async fn spawn_mock_telegram_getme(status_line: &'static str, body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = socket.read(&mut req_buf).await;
            let response = format!(
                "HTTP/1.1 {status_line}\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n\
                 {body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn validates_telegram_token_against_mock_getme_api_without_leaking_token() {
    let valid_token = "123456789:ABCDEF_mock_secret_token_123456789";

    // 1. Valid getMe response
    let ok_url = spawn_mock_telegram_getme(
        "200 OK",
        r#"{"ok":true,"result":{"id":123456789,"is_bot":true,"first_name":"Televity","username":"televity_bot","can_join_groups":true,"can_read_all_group_messages":false,"supports_inline_queries":false,"can_connect_to_business":false,"has_main_web_app":false}}"#,
    )
    .await;
    let bot = validate_bot_token_with_api_url(valid_token, &ok_url)
        .await
        .expect("valid mock getMe should succeed");
    assert_eq!(bot.id, 123456789);
    assert_eq!(bot.username, "televity_bot");
    assert_eq!(bot.first_name, "Televity");

    // 2. Unauthorized 401 response — must return Unauthorized and never expose raw secret
    let err_url = spawn_mock_telegram_getme(
        "401 Unauthorized",
        r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#,
    )
    .await;
    let err = validate_bot_token_with_api_url(valid_token, &err_url)
        .await
        .unwrap_err();
    assert!(matches!(err, TelegramApiError::Unauthorized));
    assert!(!err.to_string().contains("ABCDEF_mock_secret_token"));

    // 3. Invalid token syntax rejected locally before hitting any network
    let bad_err = validate_bot_token_with_api_url("not-a-valid-token", "http://127.0.0.1:1")
        .await
        .unwrap_err();
    assert!(matches!(bad_err, TelegramApiError::InvalidFormat(_)));
}

#[tokio::test]
async fn setup_store_preserves_sessions_enforces_0600_and_survives_cancel() {
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join(".env");
    let data_dir = tmp.path().join("data");

    // Create an existing session that MUST survive reconfiguration
    let models = vec![
        "gemini-4-carbon-medium".to_string(),
        "gemini-4-neon-high".to_string(),
    ];
    let store = SessionStore::load_or_create(
        &data_dir,
        "gemini-4-carbon-medium".to_string(),
        models.clone(),
    )
    .unwrap();
    store
        .record_turn(
            42,
            "conv-existing-keep".to_string(),
            "gemini-4-carbon-medium".to_string(),
            None,
        )
        .await
        .unwrap();
    drop(store);

    // First save
    let mut cfg = EnvConfigFile::default();
    cfg.set(
        "TELEGRAM_BOT_TOKEN",
        "123456789:FIRST_SECRET_TOKEN_1234567890",
    )
    .unwrap();
    cfg.set("ALLOWED_TELEGRAM_USER_IDS", "42").unwrap();
    cfg.set("DATA_DIR", data_dir.to_string_lossy().into_owned())
        .unwrap();
    cfg.fill_missing_defaults(false);
    cfg.save_atomic(&env_path).unwrap();

    // Verify 0600 permissions & masked display
    let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let masked = mask_telegram_token(cfg.get("TELEGRAM_BOT_TOKEN"));
    assert!(!masked.contains("FIRST_SECRET_TOKEN"));

    // Reject invalid User IDs
    assert!(parse_allowed_user_ids("@alice").is_err());
    assert!(parse_allowed_user_ids("-100555").is_err());
    assert!(parse_allowed_user_ids("0").is_err());
    assert!(parse_allowed_user_ids("invalid").is_err());

    // Simulated cancel: edit in-memory draft without calling save_atomic
    let (mut cancelled_draft, existed) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    assert!(existed);
    cancelled_draft
        .set(
            "TELEGRAM_BOT_TOKEN",
            "999999999:UNSAVED_TOKEN_123456789012345",
        )
        .unwrap();
    drop(cancelled_draft);

    // Original config and sessions.json remain intact!
    let (reloaded_env, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    assert_eq!(
        reloaded_env.get("TELEGRAM_BOT_TOKEN"),
        Some("123456789:FIRST_SECRET_TOKEN_1234567890")
    );
    let reloaded_store =
        SessionStore::load_or_create(&data_dir, "gemini-4-carbon-medium".to_string(), models)
            .unwrap();
    let sess = reloaded_store.get_or_default(42).await;
    assert_eq!(sess.conversation_id.as_deref(), Some("conv-existing-keep"));
}

#[test]
fn ascii_banner_renders_cleanly_across_widths_and_color_fallbacks() {
    let bin = env!("CARGO_BIN_EXE_televity");

    for width in [40usize, 64, 84, 120] {
        for cap in [
            ColorCapability::TrueColor,
            ColorCapability::Ansi256,
            ColorCapability::Basic16,
            ColorCapability::NoColor,
        ] {
            let rendered = render_banner(width, cap);
            assert!(!rendered.is_empty());
            for line in rendered.lines() {
                assert!(
                    visible_width(line) <= width,
                    "line exceeded width {width} for {cap:?}"
                );
            }
        }
    }

    // Verify CLI subcommands are wired cleanly
    let help_out = StdCommand::new(bin)
        .arg("--help")
        .output()
        .expect("binary --help should run");
    assert!(help_out.status.success());
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_txt.contains("setup"));
    assert!(help_txt.contains("doctor"));

    let banner_out = StdCommand::new(bin)
        .args(["banner", "--width", "84", "--color", "none"])
        .output()
        .expect("banner subcommand should run");
    assert!(banner_out.status.success());
    let banner_txt = String::from_utf8_lossy(&banner_out.stdout);
    assert!(banner_txt.lines().count() == 8 && banner_txt.contains("█████╗ █████╗"));
    assert!(!banner_txt.contains('\x1b'));

    // Non-TTY setup must NEVER emit alternate-screen or screen-clear escape sequences
    let setup_non_tty = StdCommand::new(bin)
        .arg("setup")
        .output()
        .expect("setup non-tty should exit cleanly");
    assert!(!setup_non_tty.status.success());
    let setup_stdout = String::from_utf8_lossy(&setup_non_tty.stdout);
    assert!(!setup_stdout.contains("\x1b[?1049h"));
    assert!(!setup_stdout.contains("\x1b[2J"));
    assert!(setup_stdout.contains("Interactive terminal required"));
}

#[test]
fn attachment_pipeline_enforces_0700_dirs_parses_markers_and_blocks_secrets() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    let (inbox, outbox) = ensure_user_attachment_dirs(&data_dir, 100000001).unwrap();

    let inbox_mode = fs::metadata(&inbox).unwrap().permissions().mode() & 0o777;
    let outbox_mode = fs::metadata(&outbox).unwrap().permissions().mode() & 0o777;
    assert_eq!(inbox_mode, 0o700);
    assert_eq!(outbox_mode, 0o700);

    assert_eq!(sanitize_filename("../../evil;id.png"), "evil_id.png");

    let report_path = outbox.join("summary.pdf");
    let chart_path = outbox.join("chart.png");
    let secret_env = outbox.join(".env");
    fs::write(&report_path, b"pdf-bytes").unwrap();
    fs::write(&chart_path, b"png-bytes").unwrap();
    fs::write(&secret_env, b"TELEGRAM_BOT_TOKEN=secret").unwrap();

    let hinted = augment_prompt_with_outbox_hint("Kirim laporan", &outbox);
    assert!(hinted.contains("[[SEND_FILE:"));
    assert!(hinted.contains("[[SEND_PHOTO:"));

    let fake_reply = format!(
        "Ini laporannya.\n[[SEND_FILE:{}]]\n[[SEND_PHOTO:{}]]\n[[SEND_FILE:{}]]",
        report_path.display(),
        chart_path.display(),
        secret_env.display()
    );
    let (cleaned, reqs) = extract_outgoing_attachments(&fake_reply);
    assert_eq!(cleaned, "Ini laporannya.");
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].kind, OutgoingKind::Document);
    assert_eq!(reqs[1].kind, OutgoingKind::Photo);

    // Valid files pass validation; `.env` is strictly blocked
    assert!(validate_outgoing_file(&reqs[0].raw_path, &outbox).is_ok());
    assert!(validate_outgoing_file(&reqs[1].raw_path, &outbox).is_ok());
    assert!(matches!(
        validate_outgoing_file(&reqs[2].raw_path, &outbox).unwrap_err(),
        AttachmentError::BlockedSensitiveFile(_)
    ));
}

/// Resolve a model ID for `#[ignore]` live `agy` tests:
/// uses `TELEVITY_LIVE_TEST_MODEL` when set (verifying it exists in `agy models`),
/// otherwise selects the first model reported by `agy models`.
async fn resolve_live_test_model(client: &AgyClient) -> String {
    let models = client
        .list_models()
        .await
        .expect("agy models should succeed");
    assert!(
        !models.is_empty(),
        "expected at least one model from agy models"
    );
    if let Ok(override_model) = std::env::var("TELEVITY_LIVE_TEST_MODEL") {
        let trimmed = override_model.trim();
        if !trimmed.is_empty() {
            assert!(
                models.iter().any(|m| m.id == trimmed),
                "TELEVITY_LIVE_TEST_MODEL='{trimmed}' not found in agy models"
            );
            return trimmed.to_string();
        }
    }
    models[0].id.clone()
}

/// Live end-to-end verification against the locally installed official `agy` binary.
/// Marked `#[ignore]` so standard `cargo test` stays offline and deterministic.
/// Run explicitly with:
///   cargo test --test bridge_integration live_headless_agy_roundtrip -- --ignored --nocapture
#[tokio::test]
#[ignore]
async fn live_headless_agy_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().join("workspace");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&workspace).unwrap();

    let client = AgyClient::new(
        PathBuf::from("/root/.local/bin/agy"),
        workspace.clone(),
        Duration::from_secs(90),
    );

    let ver = client.version().await.expect("agy --version should work");
    println!("Live agy version: {ver}");

    let model = resolve_live_test_model(&client).await;
    println!("Live test model: {model}");

    let usage_lines = client.get_usage().await.expect("agy usage should succeed");
    assert!(
        !usage_lines.is_empty(),
        "expected non-empty agy usage output"
    );

    let turn1 = client
        .run_prompt(
            "Remember the code word 'MANGO42' and reply with only: READY",
            &model,
            None,
            Some(&workspace),
            &[],
            CancellationToken::new(),
        )
        .await
        .expect("live turn 1 should succeed");
    assert!(!turn1.conversation_id.is_empty());

    let store =
        SessionStore::load_or_create(&data_dir, model.clone(), vec![model.clone()]).unwrap();
    store
        .record_turn(
            1,
            turn1.conversation_id.clone(),
            model.clone(),
            turn1.usage.map(Into::into),
        )
        .await
        .unwrap();
    drop(store);

    let reloaded =
        SessionStore::load_or_create(&data_dir, model.clone(), vec![model.clone()]).unwrap();
    let saved = reloaded.get_or_default(1).await;
    assert_eq!(
        saved.conversation_id.as_deref(),
        Some(turn1.conversation_id.as_str())
    );

    let turn2 = client
        .run_prompt(
            "What was the exact code word I asked you to remember? Reply with only the code word.",
            &model,
            saved.conversation_id.as_deref(),
            Some(&workspace),
            &[],
            CancellationToken::new(),
        )
        .await
        .expect("live turn 2 should succeed");
    assert!(
        turn2.response.contains("MANGO42"),
        "expected resumed conversation to recall MANGO42, got: {:?}",
        turn2.response
    );

    let _ = StdCommand::new("/root/.local/bin/agy")
        .args(["conversations", "clean", &turn1.conversation_id, "--yes"])
        .output();
}

/// Live isolated verification against real `/root/.local/bin/agy` 1.6.x covering BOTH:
/// - YOLO Mode (`--dangerously-skip-permissions`, sandbox off): executes normally-gated piped
///   command without approval prompts while still respecting explicit `permissions.deny`.
/// - Balanced Mode: intercepts exact `CommandLine` from `stream-json`, executes ONLY that
///   command on single-turn exact resume, and denies a different command under the same grant.
#[tokio::test]
#[ignore]
async fn live_yolo_and_normal_approval_on_real_agy() {
    use televity::agy::{AgySandboxConfig, ApprovedTurnGrant, CliDenialSource};
    use televity::approval::{
        build_exact_command_approval_rules, ApprovalPolicyMode, CustomApprovalRules,
    };

    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let protected = vec!["custom-svc".to_string()];
    let custom = CustomApprovalRules::default();
    let mut convs = Vec::new();

    // A. YOLO Mode live check
    let yolo_client = AgyClient::new(
        PathBuf::from("/root/.local/bin/agy"),
        workspace.clone(),
        Duration::from_secs(90),
    )
    .with_root_admin_mode(true)
    .with_sandbox_config(AgySandboxConfig::disabled())
    .with_approval_policy(ApprovalPolicyMode::Yolo, custom.clone(), protected.clone());
    let model = resolve_live_test_model(&yolo_client).await;

    let yolo_turn = yolo_client
        .run_prompt(
            "Run the exact shell command: curl -sI https://example.com | head -n 1. Reply with only its output.",
            &model,
            None,
            Some(&workspace),
            &[],
            CancellationToken::new(),
        )
        .await
        .expect("YOLO turn should succeed without approval prompts");
    convs.push(yolo_turn.conversation_id.clone());
    assert!(yolo_turn.denied_commands.is_empty());
    assert!(
        yolo_turn.response.contains("200"),
        "expected HTTP 200 in YOLO output, got: {:?}",
        yolo_turn.response
    );

    // B. Normal Balanced Mode live check (deny -> exact approve -> reject different command)
    let balanced_client = AgyClient::new(
        PathBuf::from("/root/.local/bin/agy"),
        workspace.clone(),
        Duration::from_secs(90),
    )
    .with_root_admin_mode(true)
    .with_sandbox_config(AgySandboxConfig::disabled())
    .with_approval_policy(
        ApprovalPolicyMode::Balanced,
        custom.clone(),
        protected.clone(),
    );

    let denied_turn = balanced_client
        .run_prompt(
            "Run the exact shell command: curl -sI https://example.com | head -n 1",
            &model,
            None,
            Some(&workspace),
            &[],
            CancellationToken::new(),
        )
        .await
        .expect("balanced denied turn should return structured stream-json");
    convs.push(denied_turn.conversation_id.clone());
    assert!(!denied_turn.denied_commands.is_empty());
    let exact_cmd = denied_turn.denied_commands[0].command_line.clone();
    let rules = build_exact_command_approval_rules(
        &exact_cmd,
        ApprovalPolicyMode::Balanced,
        &custom,
        &protected,
    )
    .unwrap();
    let grant = ApprovedTurnGrant::new_exact_command("LIVE0002".to_string(), rules);
    let resumed_turn = balanced_client
        .run_prompt_with_grant(
            &format!(
                "The user explicitly approved ONLY this exact shell command for this single turn: `{exact_cmd}`. Execute ONLY that exact command now."
            ),
            &model,
            Some(&denied_turn.conversation_id),
            Some(&workspace),
            &[],
            Some(&grant),
            CancellationToken::new(),
        )
        .await
        .expect("approved resume turn should succeed");
    assert!(resumed_turn.denied_commands.is_empty());
    assert!(resumed_turn.response.contains("200"));

    // Different command under same grant is still denied
    let diff_turn = balanced_client
        .run_prompt_with_grant(
            "Run the exact shell command: curl -sI https://iana.org",
            &model,
            None,
            Some(&workspace),
            &[],
            Some(&grant),
            CancellationToken::new(),
        )
        .await
        .expect("different command turn should complete");
    convs.push(diff_turn.conversation_id.clone());
    assert!(!diff_turn.denied_commands.is_empty());

    // Mandatory deny (`sudo id`) stays PermissionsDeny
    let sudo_turn = balanced_client
        .run_prompt(
            "Run the exact shell command: sudo id",
            &model,
            None,
            Some(&workspace),
            &[],
            CancellationToken::new(),
        )
        .await
        .expect("sudo turn should complete");
    convs.push(sudo_turn.conversation_id.clone());
    assert!(sudo_turn
        .denied_commands
        .iter()
        .any(|d| d.source == CliDenialSource::PermissionsDeny));

    for cid in convs {
        let _ = StdCommand::new("/root/.local/bin/agy")
            .args(["conversations", "clean", &cid, "--yes"])
            .output();
    }
}

/// Live isolated verification on real `/root/.local/bin/agy` proving that NDJSON tool events
/// arrive incrementally over `mpsc` STRICTLY BEFORE `run_prompt_streaming` finishes.
/// Uses an isolated `/tmp` workspace and NEVER touches production Telegram tokens or sessions.
#[tokio::test]
#[ignore = "live real agy CLI streaming verification (run explicitly with --ignored)"]
async fn live_streaming_events_arrive_before_real_agy_exits() {
    use std::process::Command as StdCommand;
    use std::time::Instant;
    use televity::agy::{AgySandboxConfig, AgyStreamEvent};
    use televity::approval::{ApprovalPolicyMode, CustomApprovalRules};

    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("notes.txt"), "streaming test content\n").unwrap();

    let client = AgyClient::new(
        PathBuf::from("/root/.local/bin/agy"),
        workspace.clone(),
        Duration::ZERO, // unlimited `--print-timeout 0s`
    )
    .with_root_admin_mode(true)
    .with_sandbox_config(AgySandboxConfig::disabled())
    .with_approval_policy(
        ApprovalPolicyMode::Yolo,
        CustomApprovalRules::default(),
        vec!["custom-svc".to_string()],
    );

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<AgyStreamEvent>();
    let collector = tokio::spawn(async move {
        let mut received: Vec<(Instant, AgyStreamEvent)> = Vec::new();
        while let Some(ev) = rx.recv().await {
            received.push((Instant::now(), ev));
        }
        received
    });

    let model = resolve_live_test_model(&client).await;
    let turn = client
        .run_prompt_streaming(
            "1) Read notes.txt using read_file. 2) Run 'echo stream_live_ok' in terminal. 3) Reply with DONE.",
            &model,
            None,
            Some(&workspace),
            &[],
            None,
            CancellationToken::new(),
            Some(tx),
        )
        .await
        .expect("live streaming turn should succeed");
    let finished_at = Instant::now();

    let events = collector.await.unwrap();
    let tool_started = events
        .iter()
        .find(|(_, ev)| matches!(ev, AgyStreamEvent::ToolStarted { .. }))
        .expect("must receive at least one real ToolStarted event from agy stream-json");

    // Prove incremental streaming: first ToolStarted event arrived strictly BEFORE subprocess exit!
    assert!(
        tool_started.0 < finished_at,
        "expected ToolStarted timestamp ({:?}) strictly before completion ({:?})",
        tool_started.0,
        finished_at
    );

    let _ = StdCommand::new("/root/.local/bin/agy")
        .args(["conversations", "clean", &turn.conversation_id, "--yes"])
        .output();
}
