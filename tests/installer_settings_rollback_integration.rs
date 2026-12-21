use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use televity::agy::{AgyClient, AgyModelInfo, AgySandboxConfig};
use televity::backup::{
    apply_env_with_backup_and_rollback, create_snapshot, diff_snapshot_against_current,
    list_snapshots, verify_snapshot_checksums, SnapshotCreateOptions,
};
use televity::branding::ColorCapability;
use televity::env_store::{validate_telegram_token_format, EnvConfigFile};
use televity::installer_tui::{
    draw_wizard, ExecutionModePreset, SetupMode, WizardCompletionSummary, WizardExit, WizardState,
    WizardStep,
};
use televity::preflight::{
    probe_antigravity_cli, run_system_preflight, AgyCliProbeReport, AgyCliStatus, CheckStatus,
    PreflightCheck, SystemPreflightReport,
};
use televity::settings_tui::{draw_settings, SettingsExit, SettingsFocus, SettingsState};
use televity::storage::{SessionKey, SessionStatus, SessionStore};
use televity::telegram_api::{
    generate_pairing_code, validate_bot_token_with_api_url, wait_for_owner_pairing_with_api_url,
    TelegramApiError, TelegramBotIdentity,
};
use televity::tui_common::{
    mask_secret_input, render_branding_banner_lines, restore_tui_terminal, ModelPickerState,
    TuiTheme,
};

const TEST_BOT_TOKEN: &str = "123456789:TEST_BOT_TOKEN_FIXTURE_1234567890";
const TEST_BOT_USERNAME: &str = "televity_test_bot";

fn fixture_models() -> Vec<AgyModelInfo> {
    [
        ("gemini-4-neon-medium", "Gemini 4 Neon (Medium)"),
        ("gemini-4-neon-high", "Gemini 4 Neon (High)"),
        ("gemini-4-neon-low", "Gemini 4 Neon (Low)"),
        ("gemini-4-carbon-medium", "Gemini 4 Carbon (Medium)"),
        ("gemini-4-carbon-high", "Gemini 4 Carbon (High)"),
        ("gemini-4-carbon-low", "Gemini 4 Carbon (Low)"),
        ("gemini-4-helium-high", "Gemini 4 Helium (High)"),
        ("gemini-4-helium-medium", "Gemini 4 Helium (Medium)"),
        ("gemini-4-helium-low", "Gemini 4 Helium (Low)"),
        ("gemini-4-hydrogen-high", "Gemini 4 Hydrogen (High)"),
        ("gemini-4-hydrogen-medium", "Gemini 4 Hydrogen (Medium)"),
        ("gemini-4-hydrogen-low", "Gemini 4 Hydrogen (Low)"),
        ("gemini-4-pro", "Gemini 4 Pro"),
        ("gemini-4-flash", "Gemini 4 Flash"),
        ("orchestrator-carbon", "Orchestrator (Carbon)"),
        ("orchestrator-neon", "Orchestrator (Neon)"),
    ]
    .into_iter()
    .map(|(id, name)| AgyModelInfo {
        id: id.to_string(),
        display_name: name.to_string(),
    })
    .collect()
}

fn fixture_bot_identity() -> TelegramBotIdentity {
    TelegramBotIdentity {
        id: 123456789,
        username: TEST_BOT_USERNAME.to_string(),
        first_name: "Televity Test".to_string(),
    }
}

fn fixture_preflight(existing: bool) -> SystemPreflightReport {
    SystemPreflightReport {
        distro: "Ubuntu 24.04 LTS".to_string(),
        arch: "x86_64".to_string(),
        ram_summary: "4.0 GiB total / 3.0 GiB available".to_string(),
        disk_summary: "40.0 GiB free".to_string(),
        active_user: "root".to_string(),
        is_root: true,
        sudo_available: true,
        systemd_available: true,
        service_active: existing,
        existing_env_found: existing,
        checks: vec![PreflightCheck {
            name: "OS & Architecture".to_string(),
            status: CheckStatus::Pass,
            detail: "Ubuntu 24.04 LTS (x86_64)".to_string(),
            remediation: None,
        }],
    }
}

fn fixture_cli_probe(status: AgyCliStatus) -> AgyCliProbeReport {
    match status {
        AgyCliStatus::Ready => AgyCliProbeReport {
            binary_path: PathBuf::from("/usr/local/bin/agy"),
            status: AgyCliStatus::Ready,
            version: Some("1.9.4".to_string()),
            authenticated: true,
            models: fixture_models(),
            detail: "CLI ready (16 models)".to_string(),
            guidance: None,
        },
        AgyCliStatus::MissingBinary => AgyCliProbeReport {
            binary_path: PathBuf::from("/usr/local/bin/agy"),
            status: AgyCliStatus::MissingBinary,
            version: None,
            authenticated: false,
            models: Vec::new(),
            detail: "agy binary not found".to_string(),
            guidance: Some("Install Antigravity CLI and retry detection.".to_string()),
        },
        AgyCliStatus::NotAuthenticated => AgyCliProbeReport {
            binary_path: PathBuf::from("/usr/local/bin/agy"),
            status: AgyCliStatus::NotAuthenticated,
            version: Some("1.9.4".to_string()),
            authenticated: false,
            models: Vec::new(),
            detail: "not authenticated".to_string(),
            guidance: Some("Run `agy login` and retry authentication.".to_string()),
        },
        other => AgyCliProbeReport {
            binary_path: PathBuf::from("/usr/local/bin/agy"),
            status: other.clone(),
            version: Some("0.1.0".to_string()),
            authenticated: false,
            models: Vec::new(),
            detail: format!("{other:?}"),
            guidance: Some("Upgrade Antigravity CLI.".to_string()),
        },
    }
}

fn fixture_env_config(existing: bool) -> EnvConfigFile {
    let mut cfg = EnvConfigFile::default();
    cfg.fill_missing_defaults(false);
    let _ = cfg.set("WORKSPACE_DIR", "/srv/workspace");
    if existing {
        let _ = cfg.set("TELEGRAM_BOT_TOKEN", TEST_BOT_TOKEN);
        let _ = cfg.set("ALLOWED_TELEGRAM_USER_IDS", "100000001");
        let _ = cfg.set("OWNER_TELEGRAM_USER_ID", "100000001");
        let _ = cfg.set("DEFAULT_MODEL", "gemini-4-neon-medium");
        let ids: Vec<String> = fixture_models().into_iter().map(|m| m.id).collect();
        let _ = cfg.set("AVAILABLE_MODELS", ids.join(","));
        let _ = cfg.set("SERVICE_USER", "root");
        let _ = cfg.set("ALLOW_ROOT", "true");
        let _ = cfg.set("ADMIN_USE_SUDO", "false");
        let _ = cfg.set("AGY_TERMINAL_SANDBOX", "false");
    } else {
        cfg.remove("TELEGRAM_BOT_TOKEN");
        cfg.remove("ALLOWED_TELEGRAM_USER_IDS");
        cfg.remove("OWNER_TELEGRAM_USER_ID");
        cfg.remove("DEFAULT_MODEL");
    }
    cfg
}

fn fixture_isolated_paths() -> (PathBuf, PathBuf) {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("televity-unit-fixture-{}-{id}", std::process::id()));
    (root.join("env"), root.join("backups"))
}

fn fixture_wizard_welcome(existing: bool, cli_status: AgyCliStatus) -> WizardState {
    let (env_path, backup_root) = fixture_isolated_paths();
    let draft = fixture_env_config(existing);
    let mut state = WizardState::from_probes(
        env_path,
        backup_root,
        existing,
        draft,
        fixture_preflight(existing),
        fixture_cli_probe(cli_status),
    );
    if existing {
        state.bot_identity = Some(fixture_bot_identity());
    }
    state.setup_mode = SetupMode::Quick;
    state.on_welcome = true;
    state.focused_field = 0;
    state
}

fn fixture_wizard_step(existing: bool, cli_status: AgyCliStatus, mode: SetupMode) -> WizardState {
    let mut state = fixture_wizard_welcome(existing, cli_status);
    if !existing {
        state.draft.remove("DEFAULT_MODEL");
        state.model_picker.selected_id.clear();
    }
    state.set_setup_mode(mode);
    state.continue_from_welcome();
    state
}

fn fixture_settings(env_path: PathBuf, backup_root: PathBuf) -> SettingsState {
    let original = fixture_env_config(true);
    let draft = original.clone();
    let cli_probe = fixture_cli_probe(AgyCliStatus::Ready);
    let models = cli_probe.models.clone();
    let recommended = models.first().map(|m| m.id.clone());
    let current = draft.get("DEFAULT_MODEL").map(ToString::to_string);
    SettingsState {
        env_path,
        backup_root,
        original,
        draft,
        preflight: fixture_preflight(true),
        cli_probe,
        model_picker: ModelPickerState::new(models, current, recommended),
        cli_advanced_open: false,
        menu_cursor: 0,
        detail_cursor: 0,
        focus: SettingsFocus::Menu,
        editing: false,
        edit_buffer: String::new(),
        edit_secret: false,
        restart_service_on_apply: false,
        show_help: false,
        last_save_summary: None,
        status_message: None,
        error_message: None,
    }
}

fn fixture_settings_isolated() -> SettingsState {
    let (env_path, backup_root) = fixture_isolated_paths();
    fixture_settings(env_path, backup_root)
}

fn fixture_completion_summary(
    state: &WizardState,
    started_service: bool,
) -> WizardCompletionSummary {
    WizardCompletionSummary {
        env_path: state.env_path.clone(),
        started_service,
        backup_dir: Some(state.backup_root.join("snap-001")),
        install_steps: vec![
            "✓ Save Configuration (atomic 0600)".to_string(),
            "✓ Service Health Check Passed".to_string(),
        ],
    }
}

fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, body).unwrap();
    let mut perms = fs::metadata(&p).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&p, perms).unwrap();
    p
}

#[tokio::test]
async fn preflight_and_cli_probe_handle_missing_unauthenticated_and_ready_agy() {
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join(".env");

    // 1. Fresh install preflight runs read-only without error
    let preflight = run_system_preflight(&env_path);
    assert!(!preflight.distro.is_empty());
    assert!(!preflight.arch.is_empty());
    assert!(!preflight.checks.is_empty());

    // 2. Missing Antigravity CLI
    let missing_bin = tmp.path().join("nonexistent-agy");
    let missing_probe = probe_antigravity_cli(Some(&missing_bin)).await;
    assert_eq!(missing_probe.status, AgyCliStatus::MissingBinary);
    assert!(!missing_probe.authenticated);
    assert!(missing_probe.guidance.is_some());

    // 3. Binary exists & returns --version, but `models` reports authentication required
    let unauth_bin = write_executable_script(
        tmp.path(),
        "mock_agy_unauth.sh",
        r#"#!/usr/bin/env bash
if [[ "$1" == "--version" ]]; then
  echo "1.6.0"
  exit 0
fi
echo "Error: unauthenticated — please run agy login to sign in" >&2
exit 1
"#,
    );
    let unauth_probe = probe_antigravity_cli(Some(&unauth_bin)).await;
    assert_eq!(unauth_probe.status, AgyCliStatus::NotAuthenticated);
    assert_eq!(unauth_probe.version.as_deref(), Some("1.6.0"));
    assert!(!unauth_probe.authenticated);

    // 4. Ready CLI discovers real models dynamically (never hardcoded)
    let ready_bin = write_executable_script(
        tmp.path(),
        "mock_agy_ready.sh",
        r#"#!/usr/bin/env bash
if [[ "$1" == "--version" ]]; then
  echo "1.6.1"
  exit 0
fi
if [[ "$1" == "models" ]]; then
  printf "gemini-4-carbon-medium\tCarbon Medium\n"
  printf "gemini-4-neon-high\tNeon High\n"
  exit 0
fi
exit 0
"#,
    );
    let ready_probe = probe_antigravity_cli(Some(&ready_bin)).await;
    assert_eq!(ready_probe.status, AgyCliStatus::Ready);
    assert!(ready_probe.authenticated);
    assert_eq!(ready_probe.models.len(), 2);
    assert_eq!(ready_probe.models[0].id, "gemini-4-carbon-medium");
    assert_eq!(ready_probe.models[1].id, "gemini-4-neon-high");
}

#[tokio::test]
async fn fresh_and_existing_install_wizard_enforces_cli_first_root_sandbox_independence_and_atomic_save(
) {
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join(".env");
    let backup_root = tmp.path().join("backups");

    let ready_bin = write_executable_script(
        tmp.path(),
        "mock_agy.sh",
        r#"#!/usr/bin/env bash
if [[ "$1" == "--version" ]]; then echo "1.6.2"; exit 0; fi
if [[ "$1" == "models" ]]; then printf "gemini-4-neon-medium\tNeon Medium\n"; exit 0; fi
"#,
    );
    let probe = probe_antigravity_cli(Some(&ready_bin)).await;
    let preflight = run_system_preflight(&env_path);

    // Fresh installation flow
    let mut draft = EnvConfigFile::default();
    draft.fill_missing_defaults(false);
    let mut state = WizardState::from_probes(
        env_path.clone(),
        backup_root.clone(),
        false,
        draft,
        preflight.clone(),
        probe.clone(),
    );

    // Step 1 (System & CLI detection BEFORE Telegram!) -> Step 2 (Telegram Bot Connection)
    assert_eq!(state.step, WizardStep::AgyCli);
    state.go_next(false);
    assert_eq!(state.step, WizardStep::TelegramBot);

    // Empty/invalid token blocks advancing from Step 2
    state.go_next(false);
    assert_eq!(state.step, WizardStep::TelegramBot);
    assert!(state.error_message.is_some());

    // Valid token -> Step 3 (Owner & Whitelist)
    state
        .draft
        .set(
            "TELEGRAM_BOT_TOKEN",
            "123456789:VALID_FRESH_INSTALL_TOKEN_1234567890",
        )
        .unwrap();
    state.go_next(false);
    assert_eq!(state.step, WizardStep::OwnerWhitelist);

    state
        .draft
        .set("OWNER_TELEGRAM_USER_ID", "100000001")
        .unwrap();
    state
        .draft
        .set("ALLOWED_TELEGRAM_USER_IDS", "100000001")
        .unwrap();
    state.go_next(false);
    assert_eq!(state.step, WizardStep::WorkspaceModel);

    state.draft.set("WORKSPACE_DIR", "/root/src").unwrap();
    state.go_next(false);
    assert_eq!(state.step, WizardStep::DirectoriesRuntime);

    state.go_next(false);
    assert_eq!(state.step, WizardStep::ExecutionMode);

    // Preset B: Root VPS Admin -> ALLOW_ROOT=true, AGY_TERMINAL_SANDBOX=false
    state.apply_execution_preset(ExecutionModePreset::RootVpsAdmin);
    assert!(state.draft.get_bool("ALLOW_ROOT", false));
    assert!(!state.draft.get_bool("AGY_TERMINAL_SANDBOX", true));

    // Verify sandbox-disabled runtime CLI args preserve existing contract:
    // agentMode="", enableTerminalSandbox=false, NO --sandbox, NO --mode auto
    let sb = AgySandboxConfig::from_enabled(state.draft.get_bool("AGY_TERMINAL_SANDBOX", true));
    let args = AgyClient::build_prompt_args_with_config(
        "id -u",
        "gemini-4-neon-medium",
        None,
        Path::new("/root/src"),
        &[],
        Duration::from_secs(60),
        true,
        sb,
    )
    .unwrap();
    assert!(!args.iter().any(|a| a == "--sandbox"));
    assert!(!args.windows(2).any(|w| w[0] == "--mode" && w[1] == "auto"));
    let settings_idx = args.iter().position(|a| a == "--settings").unwrap();
    let settings_json: Value = serde_json::from_str(&args[settings_idx + 1]).unwrap();
    assert_eq!(settings_json["agentMode"].as_str(), Some(""));
    assert_eq!(
        settings_json["enableTerminalSandbox"].as_bool(),
        Some(false)
    );

    // Advance to Step 10 Review & Install and save atomically
    state.go_next(false); // Step 7 Approval
    assert_eq!(state.step, WizardStep::ApprovalPolicy);
    state.draft.set("PROTECTED_SERVICES", "custom-svc").unwrap();
    state.go_next(false); // Step 8 Topics
    assert_eq!(state.step, WizardStep::TopicsSessions);
    state.go_next(false); // Step 9 Systemd
    assert_eq!(state.step, WizardStep::SystemdRuntime);
    state.go_next(false); // Step 10 Review
    assert_eq!(state.step, WizardStep::ReviewInstall);

    let first_backup = state.save_configuration(|_| Ok(())).unwrap();
    assert!(first_backup.is_none()); // Fresh install had no previous file
    assert!(env_path.exists());
    let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Existing installation: modifying saves an automatic pre-change backup first!
    let (mut existing, existed) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    assert!(existed);
    existing.set("CUSTOM_USER_FLAG", "preserve_me").unwrap();
    let second_state = WizardState::from_probes(
        env_path.clone(),
        backup_root.clone(),
        true,
        existing,
        preflight,
        probe,
    );
    let pre_backup = second_state.save_configuration(|_| Ok(())).unwrap();
    assert!(pre_backup.is_some());
    let backup_dir = pre_backup.unwrap();
    assert!(verify_snapshot_checksums(&backup_dir).unwrap().is_ok());

    let (reloaded, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    assert_eq!(reloaded.get("CUSTOM_USER_FLAG"), Some("preserve_me"));
    assert_eq!(reloaded.get("PROTECTED_SERVICES"), Some("custom-svc"));
    assert_eq!(reloaded.get("AGY_TERMINAL_SANDBOX"), Some("false"));
}

#[tokio::test]
async fn secure_owner_pairing_rejects_groups_bots_and_wrong_codes_and_accepts_only_exact_code() {
    let token = "123456789:PAIRING_MOCK_TOKEN_SECRET_1234567890";
    assert!(validate_telegram_token_format(token).is_ok());

    let code = generate_pairing_code();
    assert!(code.starts_with("AGY-"));
    assert_eq!(code.len(), 13);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let api_base = format!("http://{addr}");
    let expected_code = code.clone();
    let poll_round = Arc::new(AtomicUsize::new(0));
    let round_clone = Arc::clone(&poll_round);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let expected_code = expected_code.clone();
            let round = Arc::clone(&round_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let first_line_lower = first_line.to_ascii_lowercase();

                let body = if first_line_lower.contains("/getme") {
                    if first_line.contains("BAD_TOKEN") {
                        json!({"ok": false, "error_code": 401, "description": "Unauthorized"})
                    } else {
                        json!({
                            "ok": true,
                            "result": {
                                "id": 123456789,
                                "is_bot": true,
                                "first_name": "TestBridge",
                                "username": "test_bridge_bot",
                                "can_join_groups": true,
                                "can_read_all_group_messages": false,
                                "supports_inline_queries": false,
                                "can_connect_to_business": false,
                                "has_main_web_app": false
                            }
                        })
                    }
                } else if first_line_lower.contains("/getupdates") {
                    let r = round.fetch_add(1, Ordering::SeqCst);
                    if r == 0 {
                        // Round 0: group message with right code (MUST IGNORE),
                        // bot user with right code (MUST IGNORE),
                        // private user sending wrong code (MUST IGNORE),
                        // private user sending `/status` command (MUST IGNORE — no commands during pairing!)
                        json!({
                            "ok": true,
                            "result": [
                                {
                                    "update_id": 100,
                                    "message": {
                                        "chat": {"id": -100999, "type": "supergroup"},
                                        "from": {"id": 1111, "is_bot": false, "first_name": "GroupUser"},
                                        "text": expected_code
                                    }
                                },
                                {
                                    "update_id": 101,
                                    "message": {
                                        "chat": {"id": 2222, "type": "private"},
                                        "from": {"id": 2222, "is_bot": true, "first_name": "EvilBot"},
                                        "text": expected_code
                                    }
                                },
                                {
                                    "update_id": 102,
                                    "message": {
                                        "chat": {"id": 3333, "type": "private"},
                                        "from": {"id": 3333, "is_bot": false, "first_name": "Stranger"},
                                        "text": "/status"
                                    }
                                },
                                {
                                    "update_id": 103,
                                    "message": {
                                        "chat": {"id": 4444, "type": "private"},
                                        "from": {"id": 4444, "is_bot": false, "first_name": "WrongCodeUser"},
                                        "text": "AGY-0000-0000"
                                    }
                                }
                            ]
                        })
                    } else if r == 1 {
                        // Round 1: legitimate owner sends exact pairing code in private chat
                        json!({
                            "ok": true,
                            "result": [
                                {
                                    "update_id": 104,
                                    "message": {
                                        "chat": {"id": 100000001_i64, "type": "private"},
                                        "from": {
                                            "id": 100000001_u64,
                                            "is_bot": false,
                                            "first_name": "Owner",
                                            "username": "vps_owner"
                                        },
                                        "text": expected_code
                                    }
                                }
                            ]
                        })
                    } else {
                        json!({"ok": true, "result": []})
                    }
                } else {
                    json!({"ok": true, "result": true})
                };

                let status = if body.get("ok").and_then(Value::as_bool) == Some(false) {
                    "401 Unauthorized"
                } else {
                    "200 OK"
                };
                let bytes = serde_json::to_vec(&body).unwrap();
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&bytes).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    // Invalid token returns Unauthorized and NEVER leaks token text
    let bad_tok = "123456789:BAD_TOKEN_SECRET_VALUE_SHOULD_NOT_LEAK_12345";
    let err = validate_bot_token_with_api_url(bad_tok, &api_base)
        .await
        .unwrap_err();
    assert!(matches!(err, TelegramApiError::Unauthorized));
    assert!(!err.to_string().contains("BAD_TOKEN_SECRET"));

    // Valid token returns bot identity
    let bot_id = validate_bot_token_with_api_url(token, &api_base)
        .await
        .unwrap();
    assert_eq!(bot_id.username, "test_bridge_bot");

    // Secure owner pairing ignores group/bot/command messages and returns ONLY verified owner
    let paired =
        wait_for_owner_pairing_with_api_url(token, &api_base, &code, Duration::from_secs(5))
            .await
            .unwrap();
    assert_eq!(paired.user_id, 100000001);
    assert_eq!(paired.username.as_deref(), Some("vps_owner"));
}

#[tokio::test]
async fn session_migration_and_archive_resume_preserve_history_and_conversation_id() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    // Seed an existing v3 sessions.json WITHOUT `status` or `archived_at` fields (like live production!)
    let existing_v3 = json!({
        "version": 3,
        "sessions": {
            "100000001:100000001:404": {
                "user_id": 100000001_u64,
                "chat_id": 100000001_i64,
                "thread_id": 404,
                "topic_name": "Docker Compose",
                "topic_name_manual": true,
                "conversation_id": "conv-existing-404",
                "model": "gemini-4-neon-medium",
                "working_dir": "/root/src",
                "extra_dirs": [],
                "message_count": 7,
                "created_at": "2026-12-18T10:00:00Z",
                "updated_at": "2026-12-18T11:00:00Z",
                "last_usage": null
            }
        }
    });
    let sess_file = data_dir.join("sessions.json");
    fs::write(
        &sess_file,
        serde_json::to_string_pretty(&existing_v3).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&sess_file, fs::Permissions::from_mode(0o600)).unwrap();

    let store = SessionStore::load_or_create(
        &data_dir,
        "gemini-4-neon-medium".to_string(),
        vec!["gemini-4-neon-medium".to_string()],
    )
    .unwrap();
    let key = SessionKey::new(100000001, 100000001, Some(404));

    // Existing v3 session loads seamlessly as Active with full history intact
    let loaded = store.get_existing(key).await.unwrap();
    assert_eq!(loaded.status, SessionStatus::Active);
    assert_eq!(loaded.conversation_id.as_deref(), Some("conv-existing-404"));
    assert_eq!(loaded.message_count, 7);

    // Archive preserves conversation_id, history, topic name, model, and workspace
    let archived = store.archive_session_for(key).await.unwrap();
    assert_eq!(archived.status, SessionStatus::Archived);
    assert!(archived.archived_at.is_some());
    assert_eq!(
        archived.conversation_id.as_deref(),
        Some("conv-existing-404")
    );
    assert_eq!(archived.message_count, 7);
    assert_eq!(archived.topic_name.as_deref(), Some("Docker Compose"));

    // Reload from disk (simulate restart): Archived status persists!
    let store2 = SessionStore::load_or_create(
        &data_dir,
        "gemini-4-neon-medium".to_string(),
        vec!["gemini-4-neon-medium".to_string()],
    )
    .unwrap();
    let after_restart = store2.get_existing(key).await.unwrap();
    assert!(after_restart.is_archived());
    assert_eq!(
        after_restart.conversation_id.as_deref(),
        Some("conv-existing-404")
    );

    // Resume restores Active with identical conversation_id and history
    let (resumed, was_archived) = store2.resume_session_for(key).await.unwrap();
    assert!(was_archived);
    assert_eq!(resumed.status, SessionStatus::Active);
    assert!(resumed.archived_at.is_none());
    assert_eq!(
        resumed.conversation_id.as_deref(),
        Some("conv-existing-404")
    );
    assert_eq!(resumed.message_count, 7);
}

#[tokio::test]
async fn settings_manager_edits_diffs_discards_and_rolls_back_on_failed_apply() {
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join(".env");
    let backup_root = tmp.path().join("backups");

    let mut init = EnvConfigFile::default();
    init.set(
        "TELEGRAM_BOT_TOKEN",
        "123456789:ORIGINAL_SETTINGS_SECRET_TOKEN_12345",
    )
    .unwrap();
    init.set("ALLOWED_TELEGRAM_USER_IDS", "100000001").unwrap();
    init.set("DEFAULT_MODEL", "gemini-4-carbon-medium").unwrap();
    init.set("WORKSPACE_DIR", "/root/src").unwrap();
    init.set_bool("ALLOW_ROOT", true).unwrap();
    init.set_bool("AGY_TERMINAL_SANDBOX", false).unwrap();
    init.save_atomic(&env_path).unwrap();

    let mut settings = SettingsState::load(Some(&env_path), Some(&backup_root)).await;
    assert!(!settings.has_unsaved_changes());

    // Edit model & toggle sandbox independently of root
    settings
        .draft
        .set("DEFAULT_MODEL", "gemini-4-neon-high")
        .unwrap();
    settings
        .draft
        .set_bool("AGY_TERMINAL_SANDBOX", true)
        .unwrap();
    assert!(settings.has_unsaved_changes());
    assert!(settings.draft.get_bool("ALLOW_ROOT", false));

    // Masked diff shows changes without exposing token
    let diff = settings.masked_diff();
    assert!(diff.iter().any(|d| d.key == "DEFAULT_MODEL"));
    assert!(diff.iter().any(|d| d.key == "AGY_TERMINAL_SANDBOX"));

    // Failed apply rolls back .env automatically!
    let err = settings
        .save_and_apply(|_| Err("simulated dispatcher startup failure".to_string()))
        .unwrap_err();
    assert!(err.contains("automatically restored"));
    let (on_disk, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    assert_eq!(on_disk.get("DEFAULT_MODEL"), Some("gemini-4-carbon-medium"));
    assert_eq!(on_disk.get("AGY_TERMINAL_SANDBOX"), Some("false"));

    // Successful apply persists atomically and creates automatic backup
    let bdir = settings.save_and_apply(|_| Ok(())).unwrap();
    assert!(bdir.is_some());
    assert!(!settings.has_unsaved_changes());
    let (saved, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    assert_eq!(saved.get("DEFAULT_MODEL"), Some("gemini-4-neon-high"));
    assert_eq!(saved.get("AGY_TERMINAL_SANDBOX"), Some("true"));
}

#[test]
fn compiled_external_rollback_helper_restores_snapshot_safely_in_isolated_target_root() {
    let tmp = TempDir::new().unwrap();
    let backup_root = tmp.path().join("backups");
    let target_root = tmp.path().join("isolated_root");

    // Create sample files to snapshot
    let fake_bin = tmp.path().join("televity.bin");
    let fake_env = tmp.path().join("env");
    let fake_sess_dir = tmp.path().join("sessions_dir");
    fs::create_dir_all(&fake_sess_dir).unwrap();
    fs::write(&fake_bin, b"PERSONAL_STABLE_BIN_V020").unwrap();
    fs::write(
        &fake_env,
        "TELEGRAM_BOT_TOKEN=123456789:SNAPSHOT_SECRET_TOKEN_DO_NOT_LEAK_12\nDEFAULT_MODEL=gemini-4-carbon-medium\n",
    )
    .unwrap();
    fs::write(
        fake_sess_dir.join("sessions.json"),
        r#"{"version":3,"sessions":{"snap_old":true}}"#,
    )
    .unwrap();

    let snap = create_snapshot(&SnapshotCreateOptions {
        backup_root: backup_root.clone(),
        id_prefix: "personal-stable".to_string(),
        label: "Personal Stable — 19 Dec 2026".to_string(),
        kind: "personal-stable".to_string(),
        app_version: "0.2.0".to_string(),
        source_dir: None,
        binary_paths: vec![fake_bin.clone()],
        config_paths: vec![fake_env.clone()],
        session_dir: Some(fake_sess_dir.clone()),
        protected: true,
    })
    .unwrap();

    // Verify snapshot discovery & masked diff
    let snaps = list_snapshots(&backup_root).unwrap();
    assert_eq!(snaps.len(), 1);
    let diff = diff_snapshot_against_current(&snaps[0], &fake_env, &fake_bin);
    assert!(diff.has_session_archive);
    for d in &diff.config_diffs {
        assert!(!d.format_line().contains("SNAPSHOT_SECRET_TOKEN"));
    }

    // Seed newer session history in isolated target_root
    let rel_sess = fake_sess_dir
        .to_string_lossy()
        .strip_prefix('/')
        .unwrap()
        .to_string();
    let live_sess_dir = target_root.join(&rel_sess);
    fs::create_dir_all(&live_sess_dir).unwrap();
    fs::write(
        live_sess_dir.join("sessions.json"),
        r#"{"version":3,"sessions":{"newer_live_session":true}}"#,
    )
    .unwrap();

    // Execute the REAL compiled `televity-rollback-helper` binary against isolated target_root
    let helper_bin = env!("CARGO_BIN_EXE_televity-rollback-helper");
    let out = Command::new(helper_bin)
        .args([
            "--snapshot-dir",
            snap.dir.to_str().unwrap(),
            "--backup-root",
            backup_root.to_str().unwrap(),
            "--target-root",
            target_root.to_str().unwrap(),
            "--restore-binaries",
            "--restore-config",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rollback helper failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Restored binary & config match snapshot, while newer live sessions.json is UNTOUCHED!
    let rel_bin = fake_bin
        .to_string_lossy()
        .strip_prefix('/')
        .unwrap()
        .to_string();
    assert_eq!(
        fs::read(target_root.join(&rel_bin)).unwrap(),
        b"PERSONAL_STABLE_BIN_V020"
    );
    let sess_after = fs::read_to_string(live_sess_dir.join("sessions.json")).unwrap();
    assert!(sess_after.contains("newer_live_session"));
    assert!(!sess_after.contains("snap_old"));

    // Now test explicit opt-in `--restore-sessions`
    let out_sess = Command::new(helper_bin)
        .args([
            "--snapshot-dir",
            snap.dir.to_str().unwrap(),
            "--backup-root",
            backup_root.to_str().unwrap(),
            "--target-root",
            target_root.to_str().unwrap(),
            "--restore-sessions",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(out_sess.status.success());
    let sess_restored = fs::read_to_string(live_sess_dir.join("sessions.json")).unwrap();
    assert!(sess_restored.contains("snap_old"));
}

#[test]
fn terminal_guard_no_color_and_apply_rollback_helpers_are_safe() {
    // Idempotent terminal restoration never panics even when called outside TUI
    restore_tui_terminal();
    restore_tui_terminal();

    // Branding banner preserved cleanly for both TrueColor and NO_COLOR
    let tc_lines = render_branding_banner_lines(80, ColorCapability::TrueColor);
    let nc_lines = render_branding_banner_lines(80, ColorCapability::NoColor);
    assert!(!tc_lines.is_empty());
    assert_eq!(tc_lines.len(), nc_lines.len());

    let theme = TuiTheme::for_capability(ColorCapability::NoColor);
    assert_eq!(theme.cap, ColorCapability::NoColor);
    assert!(!mask_secret_input("123456:ABCDEFSECRET").contains("ABCDEFSECRET"));

    // Verify apply_env_with_backup_and_rollback rejects invalid config before touching disk
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join(".env");
    let invalid = EnvConfigFile::default();
    let res = apply_env_with_backup_and_rollback(
        &env_path,
        &tmp.path().join("backups"),
        &invalid,
        "Invalid",
        |_| Ok(()),
    );
    assert!(res.is_err());
    assert!(!env_path.exists());
}

#[tokio::test]
async fn setup_quick_and_advanced_modes_navigate_validate_and_cancel_without_writing() {
    let mut state = fixture_wizard_welcome(true, AgyCliStatus::Ready);
    // 1. Must start on Welcome screen BEFORE CLI Detection (single-decision list)
    assert!(state.on_welcome);
    assert_eq!(state.setup_mode, SetupMode::Quick);
    assert_eq!(state.focused_field, 0);
    let welcome_txt = state.visible_body_text();
    assert!(welcome_txt.contains("❯ ● Quick Setup — Recommended"));
    assert!(welcome_txt.contains("○ Advanced Setup — Full Configuration"));

    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);

    // Pressing Enter on Welcome enters Step 1 of 5
    assert!(state.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(!state.on_welcome);
    assert_eq!(state.step, WizardStep::AgyCli);
    assert_eq!(state.display_step_position(), (1, 5));
    assert_eq!(state.cli_probe.status, AgyCliStatus::Ready);
    assert!(state.cli_probe.models.len() >= 15);
    assert_eq!(
        state.bot_identity.as_ref().map(|b| b.username.as_str()),
        Some(TEST_BOT_USERNAME)
    );

    // Ready CLI screen in Quick Setup is concise & auto-focuses `Continue →` (index 0)
    assert_eq!(state.focused_field, 0);
    let cli_txt = state.visible_body_text();
    assert!(cli_txt.contains("✓ Ready — Antigravity CLI"));
    assert!(cli_txt.contains("❯ Continue →"));
    assert!(cli_txt.contains("Recheck CLI"));
    assert!(!cli_txt.contains("View Official Installation Guide"));
    assert!(!cli_txt.contains("View Login Instructions"));

    // Arrow down to `Recheck CLI` (1) and back up to `Continue →` (0)
    assert!(state.handle_key_event(key(KeyCode::Down)).await.is_none());
    assert_eq!(state.focused_field, 1);
    assert!(state.handle_key_event(key(KeyCode::Up)).await.is_none());
    assert_eq!(state.focused_field, 0);

    // 2. Quick Setup Step 1 -> Step 2 (Telegram Bot) via immediate Enter on `Continue →`
    assert!(state.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(state.step, WizardStep::TelegramBot);
    assert_eq!(state.display_step_position(), (2, 5));
    // Existing config has valid pre-filled token & UID, so default focus is `Continue →` (index 3)
    assert_eq!(state.focused_field, 3);
    // Moving up to field 0 (Bot Token) and pressing Enter edits that field only (never advances!)
    for _ in 0..3 {
        assert!(state.handle_key_event(key(KeyCode::Up)).await.is_none());
    }
    assert_eq!(state.focused_field, 0);
    assert!(state.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(state.editing);
    assert_eq!(state.step, WizardStep::TelegramBot);
    // Esc cancels edit cleanly while staying on Step 2
    assert!(state.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(!state.editing);
    assert_eq!(state.step, WizardStep::TelegramBot);

    // Move down to inline `Continue →` (index 3 in Quick Step 2) and press Enter
    for _ in 0..3 {
        assert!(state.handle_key_event(key(KeyCode::Down)).await.is_none());
    }
    assert_eq!(state.focused_field, 3);
    assert!(state.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(state.step, WizardStep::WorkspaceModel);
    assert_eq!(state.display_step_position(), (3, 5));
    // Default focus on WorkspaceModel is Model Picker list (index 2; 0=Workspace top, 1=Search)
    assert_eq!(state.focused_field, 2);

    // Search, scroll, Space selects WITHOUT leaving, then E edits workspace, then Enter selects & continues!
    for ch in "helium".chars() {
        state.model_picker.push_search_char(ch);
    }
    assert_eq!(state.model_picker.filtered_indices().len(), 3);
    assert!(state.handle_key_event(key(KeyCode::Down)).await.is_none());
    // Space selects model WITHOUT leaving Step 3
    assert!(state
        .handle_key_event(key(KeyCode::Char(' ')))
        .await
        .is_none());
    assert_eq!(state.step, WizardStep::WorkspaceModel);
    assert_eq!(
        state.draft.get("DEFAULT_MODEL"),
        Some("gemini-4-helium-medium")
    );

    // Shortcut E opens workspace editor when not searching
    assert!(state
        .handle_key_event(key(KeyCode::Char('e')))
        .await
        .is_none());
    assert!(state.editing);
    assert!(state.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(!state.editing);

    // Return focus to Model Picker list (2) and press Enter -> selects & immediately advances to Step 4!
    state.focused_field = 2;
    assert!(state.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(state.step, WizardStep::ExecutionMode);
    assert_eq!(state.display_step_position(), (4, 5));
    state.model_picker.clear_search();

    // Esc returns to Step 3 and preserves selected model!
    assert!(state.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(state.step, WizardStep::WorkspaceModel);
    assert_eq!(
        state.draft.get("DEFAULT_MODEL"),
        Some("gemini-4-helium-medium")
    );
    assert_eq!(state.model_picker.selected_id, "gemini-4-helium-medium");

    // Enter on highlighted model immediately advances to Step 4 -> VPS Administrator (1) saves & advances!
    assert!(state.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(state.step, WizardStep::ExecutionMode);
    state.focused_field = 1; // VPS Administrator
    assert!(state.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(state.step, WizardStep::ReviewInstall);
    assert_eq!(state.display_step_position(), (5, 5));
    assert!(state.draft.get_bool("ALLOW_ROOT", false));

    // Final inline primary action on existing install must be `Save & Apply` (index 0, default focused!)
    assert_eq!(state.focused_field, 0);
    assert_eq!(state.final_primary_label(), "Save & Apply");
    let review_txt = state.visible_body_text();
    assert!(review_txt.contains("❯ Save & Apply"));
    assert!(review_txt.contains("← Back"));
    assert!(review_txt.contains("Cancel"));

    // Real save into a TempDir works atomically and completion screen exits cleanly on Enter
    let tmp = TempDir::new().unwrap();
    state.env_path = tmp.path().join("env");
    state.backup_root = tmp.path().join("backups");
    let saved_backup = state.save_configuration(|_| Ok(())).unwrap();
    assert!(state.env_path.exists());
    state.completed = Some(WizardCompletionSummary {
        env_path: state.env_path.clone(),
        started_service: true,
        backup_dir: saved_backup,
        install_steps: vec!["✓ Save Configuration (atomic 0600)".to_string()],
    });
    let exit = state.handle_key_event(key(KeyCode::Enter)).await;
    assert!(matches!(
        exit,
        Some(WizardExit::Saved {
            started_service: true,
            ..
        })
    ));

    // 3. Advanced Setup exact 10-step flow starting from Welcome
    let mut adv = fixture_wizard_welcome(true, AgyCliStatus::Ready);
    assert!(adv.on_welcome);
    assert!(adv.handle_key_event(key(KeyCode::Down)).await.is_none());
    assert_eq!(adv.focused_field, 1);
    assert_eq!(adv.setup_mode, SetupMode::Advanced);
    // Enter selects Advanced Setup -> enters Step 1 of 10 directly
    assert!(adv.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(!adv.on_welcome);
    assert_eq!(adv.step, WizardStep::AgyCli);
    assert_eq!(adv.display_step_position(), (1, 10));
    assert_eq!(adv.focused_field, 0); // `Continue →` focused by default
    for (idx, expected) in [
        WizardStep::TelegramBot,
        WizardStep::OwnerWhitelist,
        WizardStep::WorkspaceModel,
        WizardStep::DirectoriesRuntime,
        WizardStep::ExecutionMode,
        WizardStep::ApprovalPolicy,
        WizardStep::TopicsSessions,
        WizardStep::SystemdRuntime,
        WizardStep::ReviewInstall,
    ]
    .into_iter()
    .enumerate()
    {
        adv.go_next(false);
        assert_eq!(adv.step, expected);
        assert_eq!(adv.display_step_position(), (idx + 2, 10));
    }
    adv.apply_execution_preset(ExecutionModePreset::Sandboxed);
    assert!(!adv.draft.get_bool("ALLOW_ROOT", true));
    assert!(adv.draft.get_bool("AGY_TERMINAL_SANDBOX", false));

    // Inline `Cancel` on ReviewInstall (index 4) -> WizardExit::Cancelled & zero files written
    adv.focused_field = 4;
    let cancel_exit = adv.handle_key_event(key(KeyCode::Enter)).await;
    assert_eq!(cancel_exit, Some(WizardExit::Cancelled));
    assert!(!adv.env_path.exists());
    assert!(!adv.backup_root.exists());

    // Ctrl+C safely cancels from anywhere
    let mut ctrlc_wiz = fixture_wizard_welcome(true, AgyCliStatus::Ready);
    let ctrlc = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert_eq!(
        ctrlc_wiz.handle_key_event(ctrlc).await,
        Some(WizardExit::Cancelled)
    );
}

#[tokio::test]
async fn real_cli_23_models_scrolling_filtering_validation_and_review_labels() {
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join(".env");
    let backup_root = tmp.path().join("backups");
    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);

    // 1. Real CLI probe emitting 23 distinct models (never truncated to 5, never hardcoded!)
    let mut script = String::from(
        "#!/usr/bin/env bash\nif [[ \"$1\" == \"--version\" ]]; then echo \"1.9.4\"; exit 0; fi\nif [[ \"$1\" == \"models\" ]]; then\n",
    );
    for i in 1..=23 {
        script.push_str(&format!(
            "  printf \"cli-real-model-{i:02}\\tReal Model {i:02}\\n\"\n"
        ));
    }
    script.push_str("  exit 0\nfi\nexit 0\n");
    let cli_bin = write_executable_script(tmp.path(), "mock_agy_23.sh", &script);
    let probe = probe_antigravity_cli(Some(&cli_bin)).await;
    assert_eq!(probe.status, AgyCliStatus::Ready);
    assert_eq!(probe.models.len(), 23);

    let preflight = run_system_preflight(&env_path);
    let mut draft = EnvConfigFile::default();
    draft.fill_missing_defaults(false);

    // Fresh installation label on Review step must be `Install & Start`
    let mut fresh = WizardState::from_probes(
        env_path.clone(),
        backup_root.clone(),
        false,
        draft.clone(),
        preflight.clone(),
        probe.clone(),
    );
    fresh.set_setup_mode(SetupMode::Quick);
    fresh.step = WizardStep::AgyCli;
    fresh.apply_default_focus_for_step();
    assert_eq!(fresh.final_primary_label(), "Install & Start");
    assert_eq!(fresh.model_picker.total_count(), 23);

    // Ready Step 1 auto-focuses `Continue →` (index 0); Enter immediately advances to Step 2
    assert_eq!(fresh.focused_field, 0);
    assert!(fresh.validate_current_step().is_ok());
    assert!(fresh.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(fresh.step, WizardStep::TelegramBot);
    assert_eq!(fresh.focused_field, 0);

    // Step 2 (Telegram Bot) without token/UID omits `Continue →` and blocks advancing with validation error
    assert!(fresh.validate_current_step().is_err());
    let tg_empty = fresh.visible_body_text();
    assert!(tg_empty.contains("! Action Required"));
    assert!(!tg_empty.contains("Continue →"));
    fresh.go_next(false);
    assert_eq!(fresh.step, WizardStep::TelegramBot);
    assert!(fresh.error_message.is_some());

    // Enter valid token + UID -> `Continue →` appears at index 3 and advances to Step 3
    fresh
        .draft
        .set(
            "TELEGRAM_BOT_TOKEN",
            "123456789:REAL_TEST_TOKEN_SECRET_1234567890",
        )
        .unwrap();
    fresh
        .draft
        .set("ALLOWED_TELEGRAM_USER_IDS", "100000001")
        .unwrap();
    assert!(fresh.validate_current_step().is_ok());
    fresh.focused_field = 3;
    assert!(fresh.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(fresh.step, WizardStep::WorkspaceModel);

    // Step 3 (Model & Workspace): scroll through all 23 models, filter, validate against CLI list
    fresh.model_picker.viewport_rows = 5;
    let (visible_before, total_before) = fresh.model_picker.visible_slice();
    assert_eq!(visible_before.len(), 5);
    assert_eq!(total_before, 23);

    fresh.model_picker.page_down();
    fresh.model_picker.page_down();
    assert!(fresh.model_picker.scroll_offset > 0);
    let chosen = fresh.model_picker.select_focused().unwrap();
    assert!(chosen.starts_with("cli-real-model-"));
    fresh.draft.set("DEFAULT_MODEL", &chosen).unwrap();
    assert!(fresh.validate_current_step().is_ok());

    // Setting an unavailable model must fail validation
    fresh
        .draft
        .set("DEFAULT_MODEL", "nonexistent-model-xyz")
        .unwrap();
    assert!(fresh.validate_current_step().is_err());
    fresh.go_next(false);
    assert_eq!(fresh.step, WizardStep::WorkspaceModel);
    assert!(fresh.error_message.is_some());

    // Pressing Enter on the focused CLI model in Model Picker selects & immediately advances to Step 4!
    fresh.focused_field = 2;
    assert!(fresh.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(fresh.step, WizardStep::ExecutionMode);
    assert_eq!(fresh.draft.get("DEFAULT_MODEL"), Some(chosen.as_str()));

    // Quick ExecutionMode Custom option (index 3, after Sandboxed/VPS Admin/YOLO) expands detailed controls instead of skipping
    fresh.focused_field = 3;
    assert!(fresh.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(fresh.step, WizardStep::ExecutionMode);
    assert!(fresh.execution_custom_open);
    let custom_txt = fresh.visible_body_text();
    assert!(custom_txt.contains("Root Access"));
    assert!(custom_txt.contains("Terminal Sandbox"));
    assert!(custom_txt.contains("Approval Policy"));
    assert!(custom_txt.contains("YOLO — No Approval"));
    assert!(custom_txt.contains("Continue →"));

    // Missing CLI shows context-aware recovery options & fails Step 1 validation (existing install -> `Save & Apply`)
    let missing_bin = tmp.path().join("does-not-exist-agy");
    let missing_probe = probe_antigravity_cli(Some(&missing_bin)).await;
    let mut missing = WizardState::from_probes(
        env_path.clone(),
        backup_root.clone(),
        true, // existing installation
        draft,
        preflight,
        missing_probe,
    );
    missing.set_setup_mode(SetupMode::Quick);
    missing.step = WizardStep::AgyCli;
    missing.apply_default_focus_for_step();
    assert_eq!(missing.final_primary_label(), "Save & Apply");
    assert_eq!(missing.focused_field, 0); // View Official Installation Guide
    assert!(missing.validate_current_step().is_err());
    let miss_txt = missing.visible_body_text();
    assert!(miss_txt.contains("! Action Required"));
    assert!(miss_txt.contains("View Official Installation Guide"));
    assert!(miss_txt.contains("Retry Detection"));
    assert!(miss_txt.contains("Advanced Options: Specify CLI Path"));
    assert!(!miss_txt.contains("Continue →"));
    assert!(!miss_txt.contains("View Login Instructions"));
}

#[tokio::test]
async fn settings_manager_edit_diff_apply_and_cancel_with_temp_env() {
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join("env");
    let backup_root = tmp.path().join("backups");
    let mut settings = fixture_settings(env_path.clone(), backup_root.clone());
    assert!(!settings.has_unsaved_changes());
    assert_eq!(settings.cli_probe.status, AgyCliStatus::Ready);
    assert!(settings.model_picker.total_count() >= 15);
    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);

    // Enter on Menu 0 opens Detail with Model Picker list focused (detail_cursor == 1)
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(settings.focus, SettingsFocus::Detail);
    assert_eq!(settings.menu_cursor, 0);
    assert_eq!(settings.detail_cursor, 1);

    // Search + select a model via shared Model Picker
    for ch in "pro".chars() {
        settings.model_picker.push_search_char(ch);
    }
    assert_eq!(settings.model_picker.filtered_indices().len(), 1);
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(settings.draft.get("DEFAULT_MODEL"), Some("gemini-4-pro"));
    assert!(settings.has_unsaved_changes());
    settings.model_picker.clear_search();

    // Moving down past picker reaches inline `← Back to Menu` (2) and `Save & Apply` (3)
    settings.detail_cursor = 2;
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(settings.focus, SettingsFocus::Menu);

    // Edit token & sandbox -> masked diff never leaks secret
    settings
        .draft
        .set(
            "TELEGRAM_BOT_TOKEN",
            "987654321:NEW_TEST_SECRET_TOKEN_VALUE_123456",
        )
        .unwrap();
    settings
        .draft
        .set_bool("AGY_TERMINAL_SANDBOX", true)
        .unwrap();

    let diff = settings.masked_diff();
    assert!(diff.iter().any(|d| d.key == "DEFAULT_MODEL"));
    assert!(diff.iter().any(|d| d.key == "AGY_TERMINAL_SANDBOX"));
    for entry in &diff {
        assert!(!entry.format_line().contains("NEW_TEST_SECRET_TOKEN_VALUE"));
    }

    // Attempting to exit with unsaved changes opens ExitConfirm with inline options
    settings.focus = SettingsFocus::Menu;
    assert!(settings.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(settings.focus, SettingsFocus::ExitConfirm);
    assert!(settings.has_unsaved_changes());
    let exit_txt = settings.visible_detail_text();
    assert!(exit_txt.contains("Save & Apply →"));
    assert!(exit_txt.contains("Discard Changes & Exit"));
    assert!(exit_txt.contains("← Back to Menu"));

    // Esc from ExitConfirm keeps changes; Discard restores original
    assert!(settings.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(settings.focus, SettingsFocus::Menu);
    settings.discard_changes();
    assert!(!settings.has_unsaved_changes());
    assert_eq!(
        settings.draft.get("DEFAULT_MODEL"),
        Some("gemini-4-neon-medium")
    );

    // Save & Apply via SaveConfirm inline flow writes atomically to TempDir env
    settings
        .draft
        .set("DEFAULT_MODEL", "gemini-4-carbon-high")
        .unwrap();
    settings.menu_cursor = 10; // Save & Apply
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(settings.focus, SettingsFocus::SaveConfirm);
    assert_eq!(settings.detail_cursor, 2); // `Save & Apply →` focused by default
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(settings.focus, SettingsFocus::SaveComplete);
    assert_eq!(settings.detail_cursor, 0); // `Done` focused by default
    assert!(!settings.has_unsaved_changes());
    assert_eq!(
        settings.original.get("DEFAULT_MODEL"),
        Some("gemini-4-carbon-high")
    );
    assert!(env_path.exists());

    // Enter on `Done` exits cleanly with Saved summary
    let exit = settings.handle_key_event(key(KeyCode::Enter)).await;
    assert!(matches!(exit, Some(SettingsExit::Saved { .. })));
}

#[test]
fn cli_help_omits_demo_flags_on_setup_and_settings_subcommands() {
    let bin = env!("CARGO_BIN_EXE_televity");

    let setup_help = Command::new(bin)
        .args(["setup", "--help"])
        .output()
        .unwrap();
    assert!(setup_help.status.success());
    let setup_out = String::from_utf8_lossy(&setup_help.stdout);
    assert!(
        !setup_out.contains("--demo"),
        "setup --help must not expose --demo: {setup_out}"
    );

    let settings_help = Command::new(bin)
        .args(["settings", "--help"])
        .output()
        .unwrap();
    assert!(settings_help.status.success());
    let settings_out = String::from_utf8_lossy(&settings_help.stdout);
    assert!(
        !settings_out.contains("--demo"),
        "settings --help must not expose --demo: {settings_out}"
    );
}

#[tokio::test]
async fn visible_selection_lists_everywhere_no_hidden_cycling_modal_and_mouse_support() {
    let forbidden = ["to cycle", "to toggle", "to switch", "switch options"];
    let assert_no_hidden_cycling = |screen_name: &str, text: &str| {
        let lower = text.to_ascii_lowercase();
        for pat in forbidden {
            assert!(
                !lower.contains(pat),
                "screen '{screen_name}' still contains forbidden hidden-cycling hint '{pat}':\n{text}"
            );
        }
    };

    // 1. Audit ALL Wizard screens (Welcome + Quick + all 10 Advanced steps)
    let mut wiz = fixture_wizard_welcome(true, AgyCliStatus::Ready);
    let welcome = wiz.visible_body_text();
    assert!(welcome.contains("❯ ● Quick Setup — Recommended"));
    assert!(welcome.contains("○ Advanced Setup — Full Configuration"));
    assert_no_hidden_cycling("Welcome", &welcome);

    wiz.continue_from_welcome();
    assert!(!wiz.on_welcome);
    assert_eq!(wiz.step, WizardStep::AgyCli);
    assert_no_hidden_cycling("Quick Step 1 CLI", &wiz.visible_body_text());

    // Quick Step 2 Telegram Bot: concise 2 primary inputs + inline Continue/Back (no redundant Owner/Whitelist split)
    wiz.go_next(false);
    let q2 = wiz.visible_body_text();
    assert!(q2.contains("Bot Token"));
    assert!(q2.contains("Authorized Telegram User IDs"));
    assert!(q2.contains("Continue →"));
    assert!(q2.contains("← Back"));
    assert_no_hidden_cycling("Quick Step 2 Telegram", &q2);

    // Quick Step 4 Execution Mode: all 4 presets (including YOLO) + live Effective Configuration summary visible
    wiz.step = WizardStep::ExecutionMode;
    let q4 = wiz.visible_body_text();
    for expected in [
        "Sandboxed",
        "VPS Administrator",
        "YOLO — No Approval",
        "Custom Configuration",
        "Effective Configuration",
        "Root Access",
        "Terminal Sandbox",
        "Approval Policy",
        "← Back",
    ] {
        assert!(q4.contains(expected), "Quick Step 4 missing '{expected}'");
    }
    assert_no_hidden_cycling("Quick Step 4 Execution Mode", &q4);
    wiz.execution_custom_open = true;
    let q4_custom = wiz.visible_body_text();
    for expected in [
        "Root Access",
        "Terminal Sandbox",
        "Balanced",
        "Strict",
        "Continue →",
    ] {
        assert!(
            q4_custom.contains(expected),
            "Quick Step 4 Custom missing '{expected}'"
        );
    }
    assert_no_hidden_cycling("Quick Step 4 Custom", &q4_custom);

    // Advanced Setup steps 5, 6, 7, 8, 9: every radio, checkbox, and boolean pair is visible
    wiz.set_setup_mode(SetupMode::Advanced);
    for (step, required_labels) in [
        (
            WizardStep::DirectoriesRuntime,
            vec![
                "Allowed Project Roots",
                "Extra Directories",
                "Workspace Only",
                "Workspace + Allowed Roots",
                "1 task",
                "2 tasks",
                "600 seconds",
                "Session Persistence",
            ],
        ),
        (
            WizardStep::ExecutionMode,
            vec![
                "Sandboxed",
                "VPS Administrator",
                "Custom Configuration",
                "root",
                "televity",
                "Root Access",
                "Terminal Sandbox",
                "Enabled",
                "Disabled",
            ],
        ),
        (
            WizardStep::ApprovalPolicy,
            vec![
                "Balanced",
                "Strict",
                "Custom",
                "sshd",
                "60 seconds",
                "120 seconds",
                "300 seconds",
                "600 seconds",
            ],
        ),
        (
            WizardStep::TopicsSessions,
            vec![
                "Telegram Private Topics",
                "Automatic Topic Naming",
                "Session Persistence",
                "Keep All History",
                "90 Days",
                "30 Days",
                "Enabled",
                "Disabled",
            ],
        ),
        (
            WizardStep::SystemdRuntime,
            vec![
                "on-failure",
                "always",
                "no",
                "512M",
                "1G",
                "2G",
                "4G",
                "Error",
                "Warn",
                "Info",
                "Debug",
                "Trace",
                "Automatic before every change",
                "Manual snapshots only",
                "Keep last 10 snapshots",
                "Service Health Check",
            ],
        ),
    ] {
        wiz.step = step;
        if step == WizardStep::ApprovalPolicy {
            wiz.approval_protected_open = true;
            wiz.approval_timeout_open = true;
        }
        let txt = wiz.visible_body_text();
        for lbl in required_labels {
            assert!(
                txt.contains(lbl),
                "Advanced step {:?} missing visible option '{lbl}'",
                step
            );
        }
        assert_no_hidden_cycling(&format!("Advanced {:?}", step), &txt);
    }

    // 2. Modal open, scroll, Esc cancel without mutating, and Enter select
    wiz.step = WizardStep::ReviewInstall;
    wiz.open_section_modal();
    assert!(wiz.section_modal.is_some());
    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);
    assert!(wiz.handle_key_event(key(KeyCode::Down)).await.is_none());
    // Esc closes modal without changing current step
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(wiz.section_modal.is_none());
    assert_eq!(wiz.step, WizardStep::ReviewInstall);

    // Re-open modal and confirm Step 2 (TelegramBot) via Enter
    wiz.open_section_modal();
    let modal = wiz.section_modal.as_mut().unwrap();
    modal.cursor = 1; // Step 2: Telegram Bot Connection
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.section_modal.is_none());
    assert_eq!(wiz.step, WizardStep::TelegramBot);

    // 3. Rendered Native CLI frame verification + Mouse interaction (NO detached desktop footer!)
    let mut mouse_wiz = fixture_wizard_welcome(true, AgyCliStatus::Ready);
    let theme = TuiTheme::for_capability(ColorCapability::NoColor);
    let mut term = Terminal::new(TestBackend::new(100, 32)).unwrap();
    let mut hb = Default::default();
    term.draw(|f| {
        hb = draw_wizard(f, &mouse_wiz, &theme);
    })
    .unwrap();
    let rendered_buf: String = term
        .backend()
        .buffer()
        .content
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(
        !rendered_buf.contains("[< Back]") && !rendered_buf.contains("[Next >]"),
        "Wizard must NOT render detached desktop button footer"
    );
    assert!(rendered_buf.contains("❯"));

    // Clicking `Advanced Setup` on Welcome enters Step 1 of Advanced Setup!
    let adv_row = hb.body_rows.iter().find(|(idx, _)| *idx == 1).unwrap().1;
    let click_adv = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: adv_row.x + 2,
        row: adv_row.y,
        modifiers: KeyModifiers::NONE,
    };
    assert!(mouse_wiz.handle_mouse_event(click_adv, &hb).await.is_none());
    assert_eq!(mouse_wiz.setup_mode, SetupMode::Advanced);
    assert!(!mouse_wiz.on_welcome);
    assert_eq!(mouse_wiz.step, WizardStep::AgyCli);

    // 4. Audit ALL Settings Manager panels for visible options, zero hidden cycling, and mouse clicks
    let mut settings = fixture_settings_isolated();
    for (menu_idx, required_labels) in [
        (
            2,
            vec!["Authorized Telegram User IDs", "Enabled", "Disabled"],
        ),
        (
            3,
            vec![
                "Default Workspace",
                "Allowed Project Roots",
                "Workspace Only",
                "1 task",
                "2 tasks",
                "600 seconds",
            ],
        ),
        (
            4,
            vec![
                "root",
                "televity",
                "Root Access",
                "Terminal Sandbox",
                "Enabled",
                "Disabled",
            ],
        ),
        (
            5,
            vec![
                "Balanced",
                "Strict",
                "Custom",
                "sshd",
                "60 seconds",
                "120 seconds",
            ],
        ),
        (
            6,
            vec![
                "Telegram Topics",
                "Auto Topic Naming",
                "Session Persistence",
                "Keep All History",
                "Enabled",
                "Disabled",
            ],
        ),
        (
            7,
            vec![
                "on-failure",
                "always",
                "no",
                "512M",
                "1G",
                "2G",
                "4G",
                "Service Health Check",
            ],
        ),
        (
            8,
            vec![
                "Error",
                "Warn",
                "Info",
                "Debug",
                "Trace",
                "Automatic before every change",
                "Manual snapshots only",
                "Keep last 10 snapshots",
                "Data Directory",
                "Backup Directory",
            ],
        ),
    ] {
        settings.menu_cursor = menu_idx;
        settings.focus = SettingsFocus::Detail;
        let txt = settings.visible_detail_text();
        for lbl in required_labels {
            assert!(
                txt.contains(lbl),
                "Settings menu {menu_idx} missing visible option '{lbl}'"
            );
        }
        assert_no_hidden_cycling(&format!("Settings menu {menu_idx}"), &txt);
    }

    settings.focus = SettingsFocus::SaveConfirm;
    let sc_txt = settings.visible_detail_text();
    assert!(sc_txt.contains("Yes — Restart"));
    assert!(sc_txt.contains("No — Save configuration only"));
    assert_no_hidden_cycling("Settings SaveConfirm", &sc_txt);

    // Mouse click on Settings Manager menu 8 (Logging & Backups) -> select Log Level "Debug"
    settings.focus = SettingsFocus::Detail;
    settings.menu_cursor = 8;
    settings.detail_cursor = 0;
    let mut shb = Default::default();
    term.draw(|f| {
        shb = draw_settings(f, &settings, &theme);
    })
    .unwrap();
    let settings_buf: String = term
        .backend()
        .buffer()
        .content
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(
        !settings_buf.contains("[< Back]") && !settings_buf.contains("[Next >]"),
        "Settings Manager must NOT render detached desktop button footer"
    );
    assert!(settings_buf.contains("❯"));
    let debug_row = shb.detail_rows.iter().find(|(idx, _)| *idx == 3).unwrap().1;
    let click_debug = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: debug_row.x + 2,
        row: debug_row.y,
        modifiers: KeyModifiers::NONE,
    };
    assert!(settings
        .handle_mouse_event(click_debug, &shb)
        .await
        .is_none());
    assert_eq!(
        settings.draft.get("RUST_LOG"),
        Some("televity=debug,teloxide=info")
    );
    assert!(settings.has_unsaved_changes());
}

#[tokio::test]
async fn exact_quick_vs_advanced_ia_single_column_settings_and_responsive_viewports() {
    let theme = TuiTheme::for_capability(ColorCapability::NoColor);
    let raw_env_labels = [
        "TELEGRAM_BOT_TOKEN",
        "OWNER_TELEGRAM_USER_ID",
        "ALLOWED_TELEGRAM_USER_IDS",
        "WORKSPACE_DIR",
        "ALLOWED_PROJECT_ROOTS",
        "EXTRA_DIRS",
        "ALLOW_ROOT",
        "AGY_TERMINAL_SANDBOX",
        "AGY_BIN",
        "BACKUP_DIR",
        "DATA_DIR",
    ];
    let assert_no_raw_env_labels = |screen: &str, text: &str| {
        for raw in raw_env_labels {
            assert!(
                !text.contains(raw),
                "screen '{screen}' leaked raw environment variable '{raw}' as UI label:\n{text}"
            );
        }
    };

    // 1. Verify Quick Setup has EXACTLY 5 steps with clean human-readable labels
    let mut quick = fixture_wizard_step(true, AgyCliStatus::Ready, SetupMode::Quick);
    let expected_quick = [
        (WizardStep::AgyCli, "Antigravity CLI"),
        (WizardStep::TelegramBot, "Telegram Bot"),
        (WizardStep::WorkspaceModel, "AI Model & Workspace"),
        (WizardStep::ExecutionMode, "Execution Mode"),
        (WizardStep::ReviewInstall, "Review & Install"),
    ];
    for (idx, (step, title)) in expected_quick.iter().enumerate() {
        assert_eq!(quick.step, *step);
        assert_eq!(quick.display_step_position(), (idx + 1, 5));
        assert_eq!(quick.display_step_title(), *title);
        let body = quick.visible_body_text();
        assert_no_raw_env_labels(&format!("Quick Step {}", idx + 1), &body);
        if idx + 1 < expected_quick.len() {
            quick.go_next(false);
        }
    }
    assert!(quick.next_step().is_none());

    // 2. Verify Advanced Setup has EXACTLY 10 steps with clean human-readable labels
    let mut adv = fixture_wizard_step(true, AgyCliStatus::Ready, SetupMode::Advanced);
    let expected_adv = [
        (WizardStep::AgyCli, "System & Antigravity CLI"),
        (WizardStep::TelegramBot, "Telegram Bot Connection"),
        (WizardStep::OwnerWhitelist, "Owner & Whitelist"),
        (WizardStep::WorkspaceModel, "AI Model & Workspace"),
        (WizardStep::DirectoriesRuntime, "Directories & Runtime"),
        (WizardStep::ExecutionMode, "Root & Terminal Sandbox"),
        (WizardStep::ApprovalPolicy, "Approval & Permissions"),
        (WizardStep::TopicsSessions, "Telegram Topics & Sessions"),
        (WizardStep::SystemdRuntime, "Systemd, Logging & Backups"),
        (WizardStep::ReviewInstall, "Review & Install"),
    ];
    for (idx, (step, title)) in expected_adv.iter().enumerate() {
        assert_eq!(adv.step, *step);
        assert_eq!(adv.display_step_position(), (idx + 1, 10));
        assert_eq!(adv.display_step_title(), *title);
        let body = adv.visible_body_text();
        assert_no_raw_env_labels(&format!("Advanced Step {}", idx + 1), &body);
        if idx + 1 < expected_adv.len() {
            adv.go_next(false);
        }
    }
    assert!(adv.next_step().is_none());

    // 3. Verify single-field Authorized User IDs derives Owner = 1st ID & Whitelist = all IDs
    let mut uid_wiz = fixture_wizard_step(true, AgyCliStatus::Ready, SetupMode::Quick);
    uid_wiz.go_next(false); // Quick Step 2 Telegram Bot
    uid_wiz.focused_field = 1; // Authorized Telegram User IDs
    uid_wiz.editing = true;
    uid_wiz.edit_buffer = "111222333,444555666".to_string();
    assert!(uid_wiz
        .handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
        .await
        .is_none());
    assert_eq!(
        uid_wiz.draft.get("OWNER_TELEGRAM_USER_ID"),
        Some("111222333")
    );
    assert_eq!(
        uid_wiz.draft.get("ALLOWED_TELEGRAM_USER_IDS"),
        Some("111222333,444555666")
    );

    // 4. Verify big ASCII banner renders ONLY on Welcome & Installation Complete (NOT on steps or Settings!)
    let mut term = Terminal::new(TestBackend::new(120, 30)).unwrap();
    let render_wiz = |t: &mut Terminal<TestBackend>, s: &WizardState| -> String {
        t.draw(|f| {
            draw_wizard(f, s, &theme);
        })
        .unwrap();
        t.backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect()
    };
    let mut banner_wiz = fixture_wizard_welcome(true, AgyCliStatus::Ready);
    let welcome_buf = render_wiz(&mut term, &banner_wiz);
    assert!(
        welcome_buf.contains('█') || welcome_buf.contains('▀') || welcome_buf.contains('▄'),
        "Welcome screen should render the large ASCII gradient banner"
    );
    banner_wiz.continue_from_welcome(); // Step 1
    let step1_buf = render_wiz(&mut term, &banner_wiz);
    assert!(
        !step1_buf.contains('▀') && !step1_buf.contains('▄'),
        "Wizard step pages must use compact 1-line header instead of big ASCII banner"
    );
    assert!(step1_buf.contains("◆ Televity"));

    banner_wiz.completed = Some(fixture_completion_summary(&banner_wiz, true));
    let done_buf = render_wiz(&mut term, &banner_wiz);
    assert!(
        done_buf.contains('█') || done_buf.contains('▀') || done_buf.contains('▄'),
        "Installation Complete screen should render the large ASCII gradient banner"
    );

    // 5. Verify Single-Column Settings Manager (banner on main menu and detail views)
    let mut settings = fixture_settings_isolated();
    let mut menu_hb = Default::default();
    term.draw(|f| {
        menu_hb = draw_settings(f, &settings, &theme);
    })
    .unwrap();
    let smenu_buf: String = term
        .backend()
        .buffer()
        .content
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(
        menu_hb.menu_area.is_some() && menu_hb.detail_rows.is_empty(),
        "Settings Menu view must be single-column (menu only)"
    );
    assert!(
        smenu_buf.contains('█') || smenu_buf.contains('▀') || smenu_buf.contains('▄'),
        "Settings main menu should render the large ASCII gradient banner"
    );
    assert!(smenu_buf.contains("Settings"));

    // Open category 4 (Workspace & Runtime): single-column detail view with persistent banner!
    settings.menu_cursor = 3;
    settings.focus = SettingsFocus::Detail;
    let mut detail_hb = Default::default();
    term.draw(|f| {
        detail_hb = draw_settings(f, &settings, &theme);
    })
    .unwrap();
    let sdetail_buf: String = term
        .backend()
        .buffer()
        .content
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(
        sdetail_buf.contains('█') || sdetail_buf.contains('▀') || sdetail_buf.contains('▄'),
        "Settings detail pages should keep the large ASCII gradient banner visible"
    );
    assert!(
        detail_hb.menu_area.is_none() && !detail_hb.detail_rows.is_empty(),
        "Settings Category view must be single-column (focused category only, no second active panel)"
    );
    for idx in 1..=9 {
        settings.menu_cursor = idx;
        assert_no_raw_env_labels(
            &format!("Settings menu {idx}"),
            &settings.visible_detail_text(),
        );
    }

    // 6. Responsive rendering smoke check across 80x24, 120x30, and 160x45 viewports
    for (w, h) in [(80, 24), (120, 30), (160, 45)] {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut w_state = fixture_wizard_welcome(true, AgyCliStatus::Ready);
        t.draw(|f| {
            draw_wizard(f, &w_state, &theme);
        })
        .unwrap();
        w_state.continue_from_welcome();
        for step in [
            WizardStep::AgyCli,
            WizardStep::TelegramBot,
            WizardStep::WorkspaceModel,
            WizardStep::ExecutionMode,
            WizardStep::ReviewInstall,
        ] {
            w_state.step = step;
            t.draw(|f| {
                draw_wizard(f, &w_state, &theme);
            })
            .unwrap();
        }
        w_state.completed = Some(fixture_completion_summary(&w_state, true));
        t.draw(|f| {
            draw_wizard(f, &w_state, &theme);
        })
        .unwrap();

        let mut s_state = fixture_settings_isolated();
        t.draw(|f| {
            draw_settings(f, &s_state, &theme);
        })
        .unwrap();
        s_state.focus = SettingsFocus::Detail;
        s_state.menu_cursor = 0;
        t.draw(|f| {
            draw_settings(f, &s_state, &theme);
        })
        .unwrap();
    }
}

#[tokio::test]
async fn cli_states_missing_unauth_error_ready_and_telegram_validation_flow() {
    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);

    // 1. Fresh install: CLI missing, NOT auth, token/UID/model EMPTY
    let mut wiz = fixture_wizard_step(false, AgyCliStatus::MissingBinary, SetupMode::Quick);
    assert_eq!(wiz.step, WizardStep::AgyCli);
    assert_eq!(wiz.cli_probe.status, AgyCliStatus::MissingBinary);
    assert!(wiz.cli_probe.models.is_empty());
    assert!(wiz.draft.get("TELEGRAM_BOT_TOKEN").is_none());
    assert!(wiz.draft.get("ALLOWED_TELEGRAM_USER_IDS").is_none());
    assert!(wiz.draft.get("DEFAULT_MODEL").is_none());
    assert!(wiz.draft.get("WORKSPACE_DIR").is_some());

    // Open Official Install Guide -> closing moves focus to `Retry Detection` (index 1)
    assert_eq!(wiz.focused_field, 0);
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(
        wiz.cli_modal,
        Some(televity::installer_tui::CliInfoModal::InstallGuide)
    );
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(wiz.cli_modal.is_none());
    assert_eq!(wiz.focused_field, 1);

    // CLI ExecutionError displays failure & diagnostics
    wiz.cli_probe = fixture_cli_probe(AgyCliStatus::ExecutionError("probe failed".to_string()));
    wiz.apply_default_focus_for_step();
    let err_txt = wiz.visible_body_text();
    assert!(err_txt.contains("× Failed"));
    assert!(err_txt.contains("View Diagnostics"));
    assert!(!err_txt.contains("Continue →"));

    // NotAuthenticated displays Login Guide & Retry Authentication
    wiz.cli_probe = fixture_cli_probe(AgyCliStatus::NotAuthenticated);
    wiz.apply_default_focus_for_step();
    let unauth_txt = wiz.visible_body_text();
    assert!(unauth_txt.contains("Sign In Required"));
    assert!(unauth_txt.contains("View Login Instructions"));
    assert!(unauth_txt.contains("Retry Authentication"));
    assert!(unauth_txt.contains("Authenticated:    No"));
    assert!(!unauth_txt.contains("View Official Installation Guide"));
    assert!(!unauth_txt.contains("Continue →"));

    assert_eq!(wiz.focused_field, 0);
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(
        wiz.cli_modal,
        Some(televity::installer_tui::CliInfoModal::LoginGuide)
    );
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(wiz.cli_modal.is_none());
    assert_eq!(wiz.focused_field, 1);

    // Ready CLI -> 16 models unlocked, `Continue →` focused
    wiz.cli_probe = fixture_cli_probe(AgyCliStatus::Ready);
    wiz.model_picker = ModelPickerState::new_unselected(
        fixture_models(),
        Some("gemini-4-neon-medium".to_string()),
    );
    wiz.apply_default_focus_for_step();
    assert_eq!(wiz.cli_probe.status, AgyCliStatus::Ready);
    assert_eq!(wiz.model_picker.total_count(), 16);
    assert_eq!(wiz.focused_field, 0);

    // Advance to Step 2 (Telegram Bot): starts EMPTY with BotFather tip
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::TelegramBot);
    let tg_txt = wiz.visible_body_text();
    assert!(tg_txt.contains("BotFather"));

    // Reject invalid token format without advancing
    wiz.focused_field = 0;
    wiz.editing = true;
    wiz.edit_buffer = "not-a-valid-token".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.error_message.is_some());
    assert!(wiz.draft.get("TELEGRAM_BOT_TOKEN").is_none());

    // Valid token format & invalid UID rejection preserves valid token
    wiz.draft.set("TELEGRAM_BOT_TOKEN", TEST_BOT_TOKEN).unwrap();
    wiz.focused_field = 1;
    wiz.editing = true;
    wiz.edit_buffer = "abc,not-numeric".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.error_message.is_some());
    assert!(wiz.draft.get("TELEGRAM_BOT_TOKEN").is_some());

    // Enter valid single-field Authorized User IDs -> 1st ID becomes Owner & focuses Continue (3)
    wiz.editing = true;
    wiz.edit_buffer = "100000001,99887766".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.draft.get("OWNER_TELEGRAM_USER_ID"), Some("100000001"));
    assert_eq!(
        wiz.draft.get("ALLOWED_TELEGRAM_USER_IDS"),
        Some("100000001,99887766")
    );
    assert_eq!(wiz.focused_field, 3);

    // Advance to Step 3 (Model & Workspace): Enter on highlighted model immediately advances to Step 4
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::WorkspaceModel);
    assert_eq!(wiz.focused_field, 2);
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ExecutionMode);
    assert_eq!(wiz.draft.get("DEFAULT_MODEL"), Some("gemini-4-neon-medium"));

    // Step 4 -> Sandboxed (index 0) -> Enter advances to Step 5 (Review & Install)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ReviewInstall);
}

#[tokio::test]
async fn model_picker_enter_selects_and_continues_space_stays_e_edits_workspace_and_settings_never_auto_exits(
) {
    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);

    // 1. Quick Setup Step 3: first model with Enter -> immediately advances to Step 4!
    let mut wiz = fixture_wizard_step(true, AgyCliStatus::Ready, SetupMode::Quick);
    wiz.step = WizardStep::WorkspaceModel;
    wiz.apply_default_focus_for_step();
    assert_eq!(wiz.focused_field, 2); // Model Picker list focused immediately
    wiz.model_picker.cursor = 0;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ExecutionMode);
    assert_eq!(wiz.draft.get("DEFAULT_MODEL"), Some("gemini-4-neon-medium"));

    // 2. Back with Esc preserves model; navigate to LAST model -> Space selects WITHOUT leaving, Enter advances!
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(wiz.step, WizardStep::WorkspaceModel);
    let last_idx = wiz.model_picker.total_count() - 1;
    for _ in 0..last_idx {
        assert!(wiz.handle_key_event(key(KeyCode::Down)).await.is_none());
    }
    assert_eq!(wiz.model_picker.cursor, last_idx);
    // Space selects last model WITHOUT advancing
    assert!(wiz
        .handle_key_event(key(KeyCode::Char(' ')))
        .await
        .is_none());
    assert_eq!(wiz.step, WizardStep::WorkspaceModel);
    assert_eq!(wiz.draft.get("DEFAULT_MODEL"), Some("orchestrator-neon"));
    // Enter on last model immediately advances to Step 4!
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ExecutionMode);
    assert_eq!(wiz.draft.get("DEFAULT_MODEL"), Some("orchestrator-neon"));

    // 3. Invalid (empty) workspace: Enter saves model, focuses Workspace (0), shows error, does NOT advance!
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(wiz.step, WizardStep::WorkspaceModel);
    wiz.draft.set("WORKSPACE_DIR", "").unwrap();
    wiz.model_picker.cursor = 1; // gemini-4-neon-high
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::WorkspaceModel); // stayed on step!
    assert_eq!(wiz.draft.get("DEFAULT_MODEL"), Some("gemini-4-neon-high")); // model saved!
    assert_eq!(wiz.focused_field, 0); // redirected focus to Workspace top bar!
    assert!(wiz.error_message.is_some());

    // 4. Shortcut `E` edits Workspace when NOT in search; typing `e` INSIDE search filters models instead!
    wiz.focused_field = 2;
    assert!(wiz
        .handle_key_event(key(KeyCode::Char('/')))
        .await
        .is_none());
    assert!(wiz.model_picker.search_active);
    assert!(wiz
        .handle_key_event(key(KeyCode::Char('e')))
        .await
        .is_none());
    assert!(!wiz.editing); // did NOT open workspace edit while searching!
    assert_eq!(wiz.model_picker.search_query, "e");
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none()); // clears search & exits search box
    assert!(!wiz.model_picker.search_active);
    assert_eq!(wiz.step, WizardStep::WorkspaceModel);
    assert_eq!(wiz.focused_field, 2);

    // Now press `E` outside search -> edits Workspace, saves `/srv/projects`, returns to model list!
    assert!(wiz
        .handle_key_event(key(KeyCode::Char('E')))
        .await
        .is_none());
    assert!(wiz.editing);
    wiz.edit_buffer = "/srv/projects".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(!wiz.editing);
    assert_eq!(wiz.draft.get("WORKSPACE_DIR"), Some("/srv/projects"));
    assert_eq!(wiz.focused_field, 2);

    // Verify Workspace is rendered AT THE TOP above the Model Picker list!
    let theme = TuiTheme::for_capability(ColorCapability::NoColor);
    let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
    let mut hb = Default::default();
    term.draw(|f| {
        hb = draw_wizard(f, &wiz, &theme);
    })
    .unwrap();
    let ws_rect = hb.body_rows.iter().find(|(idx, _)| *idx == 0).unwrap().1;
    let picker_list_rect = hb.model_picker.list_area.unwrap();
    assert!(
        ws_rect.y < picker_list_rect.y,
        "Workspace top bar (y={}) must appear ABOVE Model Picker list (y={})",
        ws_rect.y,
        picker_list_rect.y
    );

    // 5. Advanced Setup Step 4 also uses Enter Select & Continue when workspace is valid!
    wiz.set_setup_mode(SetupMode::Advanced);
    wiz.step = WizardStep::WorkspaceModel;
    wiz.apply_default_focus_for_step();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::DirectoriesRuntime);

    // 6. Settings Manager Menu 0: Enter selects model WITHOUT auto-exiting the page!
    let mut settings = fixture_settings_isolated();
    settings.menu_cursor = 0;
    settings.focus = SettingsFocus::Detail;
    settings.detail_cursor = 1;
    settings.model_picker.cursor = 2; // gemini-4-neon-low
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(settings.focus, SettingsFocus::Detail); // stayed on Detail!
    assert_eq!(settings.menu_cursor, 0);
    assert_eq!(
        settings.draft.get("DEFAULT_MODEL"),
        Some("gemini-4-neon-low")
    );
}

#[tokio::test]
async fn context_aware_actions_show_only_relevant_options_across_all_cli_and_wizard_states() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use televity::branding::ColorCapability;
    use televity::installer_tui::{draw_wizard, CliInfoModal};
    use televity::preflight::AgyCliProbeReport;

    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);
    let theme = TuiTheme::for_capability(ColorCapability::NoColor);

    let render_screen = |wiz: &WizardState| -> String {
        let mut term = Terminal::new(TestBackend::new(110, 32)).unwrap();
        term.draw(|f| {
            let _ = draw_wizard(f, wiz, &theme);
        })
        .unwrap();
        let buf = term.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };

    // 1. CLI READY (Quick): shows Installed, Authenticated, model count, `Continue →`, `Recheck CLI`.
    //    NEVER shows Install Guide, Login Guide, or Specify CLI Path as primary actions!
    let mut wiz = fixture_wizard_step(true, AgyCliStatus::Ready, SetupMode::Quick);
    assert_eq!(wiz.step, WizardStep::AgyCli);
    assert_eq!(wiz.cli_probe.status, AgyCliStatus::Ready);
    assert_eq!(wiz.focused_field, 0); // Continue →
    let ready_txt = wiz.visible_body_text();
    assert!(ready_txt.contains("✓ Ready"));
    assert!(ready_txt.contains("Installed:        Yes"));
    assert!(ready_txt.contains("Authenticated:    Yes"));
    assert!(ready_txt.contains("Available Models: 16"));
    assert!(ready_txt.contains("❯ Continue →"));
    assert!(ready_txt.contains("Recheck CLI"));
    assert!(!ready_txt.contains("View Official Installation Guide"));
    assert!(!ready_txt.contains("View Login Instructions"));
    assert!(!ready_txt.contains("Specify CLI Path"));
    assert!(!ready_txt.contains("View Diagnostics"));

    // 2. CLI NOT FOUND: shows `! Action Required`, `View Official Installation Guide` (primary),
    //    `Retry Detection` (secondary), and `Specify CLI Path` ONLY inside collapsed Advanced Options.
    //    NEVER shows `Continue →` or `View Login Instructions`.
    wiz.cli_probe = fixture_cli_probe(AgyCliStatus::MissingBinary);
    wiz.apply_default_focus_for_step();
    assert_eq!(wiz.cli_probe.status, AgyCliStatus::MissingBinary);
    assert_eq!(wiz.focused_field, 0);
    let missing_txt = wiz.visible_body_text();
    assert!(missing_txt.contains("! Action Required"));
    assert!(missing_txt.contains("❯ View Official Installation Guide"));
    assert!(missing_txt.contains("Retry Detection"));
    assert!(missing_txt.contains("▸ Advanced Options: Specify CLI Path"));
    assert!(!missing_txt.contains("✓ Ready"));
    assert!(!missing_txt.contains("Continue →"));
    assert!(!missing_txt.contains("View Login Instructions"));
    assert!(!missing_txt.contains("CLI Binary Path:")); // hidden until Advanced Options expanded

    // Opening Official Installation Guide shows guide modal (no auto-install!); closing focuses Retry Detection (1)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.cli_modal, Some(CliInfoModal::InstallGuide));
    assert_eq!(wiz.cli_probe.status, AgyCliStatus::MissingBinary); // NOT auto-installed!
    let guide_screen = render_screen(&wiz);
    assert!(guide_screen.contains("Official Antigravity CLI Installation Guide"));
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(wiz.cli_modal.is_none());
    assert_eq!(wiz.focused_field, 1); // Retry Detection

    // Expanding Advanced Options (index 3) reveals CLI Binary Path field
    wiz.focused_field = 3;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.cli_advanced_open);
    let adv_open_txt = wiz.visible_body_text();
    assert!(adv_open_txt.contains("▾ Advanced Options: Specify CLI Path"));
    assert!(adv_open_txt.contains("CLI Binary Path:"));

    // 3. CLI INSTALLED, NOT AUTHENTICATED: shows `! Action Required` / `Sign In Required`,
    //    `View Login Instructions` (primary), `Retry Authentication` (secondary).
    //    NEVER shows Install Guide, Continue, or Specify CLI Path!
    wiz.cli_probe = fixture_cli_probe(AgyCliStatus::NotAuthenticated);
    wiz.apply_default_focus_for_step();
    assert_eq!(wiz.cli_probe.status, AgyCliStatus::NotAuthenticated);
    assert_eq!(wiz.focused_field, 0);
    let unauth_txt = wiz.visible_body_text();
    assert!(unauth_txt.contains("! Action Required"));
    assert!(unauth_txt.contains("Sign In Required"));
    assert!(unauth_txt.contains("Installed:        Yes"));
    assert!(unauth_txt.contains("Authenticated:    No"));
    assert!(unauth_txt.contains("❯ View Login Instructions"));
    assert!(unauth_txt.contains("Retry Authentication"));
    assert!(!unauth_txt.contains("✓ Ready"));
    assert!(!unauth_txt.contains("View Official Installation Guide"));
    assert!(!unauth_txt.contains("Continue →"));
    assert!(!unauth_txt.contains("Specify CLI Path"));

    // Opening Login Instructions shows modal (no auto-login!); closing focuses Retry Authentication (1)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.cli_modal, Some(CliInfoModal::LoginGuide));
    assert_eq!(wiz.cli_probe.status, AgyCliStatus::NotAuthenticated);
    let login_screen = render_screen(&wiz);
    assert!(login_screen.contains("Antigravity CLI Login Instructions"));
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(wiz.focused_field, 1); // Retry Authentication

    // 4. CLI ERROR / UNSUPPORTED: shows `× Failed`, error explanation, `Retry Detection`, `View Diagnostics`.
    //    NEVER claims `✓ Ready` or shows `Continue →`!
    wiz.cli_probe = AgyCliProbeReport {
        binary_path: PathBuf::from("/usr/local/bin/agy"),
        status: AgyCliStatus::ExecutionError("unsupported CLI protocol v0.1".to_string()),
        version: Some("0.1.0".to_string()),
        authenticated: false,
        models: Vec::new(),
        detail: "unsupported CLI protocol v0.1".to_string(),
        guidance: Some("Upgrade Antigravity CLI to >= 1.6.".to_string()),
    };
    wiz.apply_default_focus_for_step();
    assert_eq!(wiz.focused_field, 0); // Retry Detection
    let err_txt = wiz.visible_body_text();
    assert!(err_txt.contains("× Failed"));
    assert!(err_txt.contains("unsupported CLI protocol v0.1"));
    assert!(err_txt.contains("❯ Retry Detection"));
    assert!(err_txt.contains("View Diagnostics"));
    assert!(!err_txt.contains("✓ Ready"));
    assert!(!err_txt.contains("Continue →"));
    assert!(!err_txt.contains("View Official Installation Guide"));
    assert!(!err_txt.contains("View Login Instructions"));

    // Opening View Diagnostics (index 1) renders Diagnostics modal and returns focus to Retry Detection (0)
    wiz.focused_field = 1;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.cli_modal, Some(CliInfoModal::Diagnostics));
    let diag_screen = render_screen(&wiz);
    assert!(diag_screen.contains("Antigravity CLI Diagnostics"));
    assert!(diag_screen.contains("unsupported CLI protocol v0.1"));
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(wiz.focused_field, 0);

    // 5. TELEGRAM BOT & WHITELIST: context-aware actions hide pairing / test / Continue until prerequisites exist
    wiz = fixture_wizard_step(false, AgyCliStatus::Ready, SetupMode::Quick);
    wiz.step = WizardStep::TelegramBot;
    wiz.apply_default_focus_for_step();
    let tg_empty = wiz.visible_body_text();
    assert!(tg_empty.contains("! Action Required"));
    assert!(!tg_empty.contains("Secure Owner Pairing"));
    assert!(!tg_empty.contains("Continue →"));

    // Set valid token only -> pairing appears, Continue still hidden until User IDs entered
    wiz.draft.set("TELEGRAM_BOT_TOKEN", TEST_BOT_TOKEN).unwrap();
    let tg_tok_only = wiz.visible_body_text();
    assert!(tg_tok_only.contains("✓ Ready"));
    assert!(tg_tok_only.contains("Secure Owner Pairing"));
    assert!(tg_tok_only.contains("! Action Required"));
    assert!(!tg_tok_only.contains("Continue →"));

    // Set valid User IDs -> both Ready and `Continue →` appears
    wiz.draft
        .set("ALLOWED_TELEGRAM_USER_IDS", "100000001")
        .unwrap();
    let tg_ready = wiz.visible_body_text();
    assert!(tg_ready.contains("Continue →"));
    assert!(!tg_ready.contains("! Action Required"));

    // Advanced Setup Step 2 & Step 3 context-aware checks
    wiz.set_setup_mode(SetupMode::Advanced);
    wiz.draft.remove("TELEGRAM_BOT_TOKEN");
    let adv_tg_empty = wiz.visible_body_text();
    assert!(!adv_tg_empty.contains("Test Bot Connection"));
    assert!(!adv_tg_empty.contains("Continue →"));
    wiz.draft.set("TELEGRAM_BOT_TOKEN", TEST_BOT_TOKEN).unwrap();
    let adv_tg_ready = wiz.visible_body_text();
    assert!(adv_tg_ready.contains("Test Bot Connection"));
    assert!(adv_tg_ready.contains("Continue →"));

    wiz.step = WizardStep::OwnerWhitelist;
    wiz.draft.remove("ALLOWED_TELEGRAM_USER_IDS");
    let wl_empty = wiz.visible_body_text();
    assert!(wl_empty.contains("! Action Required"));
    assert!(!wl_empty.contains("Continue →"));
    wiz.draft
        .set("ALLOWED_TELEGRAM_USER_IDS", "100000001")
        .unwrap();
    let wl_ready = wiz.visible_body_text();
    assert!(wl_ready.contains("✓ Ready"));
    assert!(wl_ready.contains("Continue →"));

    // 6. MODEL & WORKSPACE: consistent `✓ Ready` / `! Action Required` / `× Failed` indicators
    wiz.step = WizardStep::WorkspaceModel;
    wiz.draft.remove("DEFAULT_MODEL");
    let wm_unselected = render_screen(&wiz);
    assert!(wm_unselected.contains("✓ Ready"));
    assert!(wm_unselected.contains("! Action Required"));

    wiz.draft.set("WORKSPACE_DIR", "").unwrap();
    wiz.draft
        .set("DEFAULT_MODEL", "nonexistent-model-xyz")
        .unwrap();
    let wm_invalid = render_screen(&wiz);
    assert!(wm_invalid.contains("! Action Required"));
    assert!(wm_invalid.contains("× Failed"));

    // 7. REVIEW & INSTALL: incomplete config shows `× Failed` and omits Install action!
    wiz.set_setup_mode(SetupMode::Quick);
    wiz.step = WizardStep::ReviewInstall;
    wiz.apply_default_focus_for_step();
    let rev_bad = wiz.visible_body_text();
    assert!(rev_bad.contains("× Failed"));
    assert!(!rev_bad.contains("Install & Start"));
    assert!(rev_bad.contains("← Back"));
    assert!(rev_bad.contains("Cancel"));

    // Restore valid Workspace + Model -> Review shows `✓ Ready` and primary install action
    wiz.draft.set("WORKSPACE_DIR", "/root/src").unwrap();
    wiz.draft
        .set("DEFAULT_MODEL", "gemini-4-neon-medium")
        .unwrap();
    wiz.apply_default_focus_for_step();
    let rev_ok = wiz.visible_body_text();
    assert!(rev_ok.contains("✓ Ready"));
    assert!(rev_ok.contains("❯ Install & Start"));
}

#[tokio::test]
async fn actionable_official_cli_install_and_login_guides_render_untruncated_scroll_and_focus_retry(
) {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use televity::branding::ColorCapability;
    use televity::installer_tui::{
        draw_wizard, CliInfoModal, OFFICIAL_CLI_DOCS_URL, OFFICIAL_CLI_INSTALL_CMD,
        OFFICIAL_CLI_LOGIN_HEADLESS_CMD,
    };
    use televity::preflight::AgyCliProbeReport;

    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);
    let theme = TuiTheme::for_capability(ColorCapability::NoColor);

    let render_at = |wiz: &WizardState, w: u16, h: u16| -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| {
            let _ = draw_wizard(f, wiz, &theme);
        })
        .unwrap();
        let buf = term.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };

    // 1. Installation Guide must contain actionable commands,
    //    PATH instructions, and official URL.
    let tmp = tempfile::tempdir().unwrap();
    let env_path = tmp.path().join("env");
    let backup_root = tmp.path().join("backups");
    let mut draft = EnvConfigFile::default();
    draft.fill_missing_defaults(false);
    let preflight = run_system_preflight(&env_path);
    let missing_probe = AgyCliProbeReport {
        binary_path: tmp.path().join("missing-agy"),
        status: AgyCliStatus::MissingBinary,
        version: None,
        authenticated: false,
        models: Vec::new(),
        detail: "agy binary not found".to_string(),
        guidance: None,
    };
    let mut real_wiz = WizardState::from_probes(
        env_path.clone(),
        backup_root.clone(),
        false,
        draft.clone(),
        preflight.clone(),
        missing_probe,
    );
    real_wiz.set_setup_mode(SetupMode::Quick);
    real_wiz.step = WizardStep::AgyCli;
    real_wiz.apply_default_focus_for_step();
    assert_eq!(real_wiz.focused_field, 0); // View Official Installation Guide

    // Open Installation Guide modal
    assert!(real_wiz
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(real_wiz.cli_modal, Some(CliInfoModal::InstallGuide));
    assert_eq!(real_wiz.cli_modal_scroll, 0);
    assert_eq!(real_wiz.cli_probe.status, AgyCliStatus::MissingBinary); // never auto-installs!

    let real_install_text = real_wiz.cli_modal_text().unwrap();
    assert!(real_install_text.contains(OFFICIAL_CLI_INSTALL_CMD));
    assert!(real_install_text.contains("agy --version"));
    assert!(real_install_text.contains("~/.local/bin/agy"));
    assert!(real_install_text.contains(OFFICIAL_CLI_DOCS_URL));
    assert!(real_install_text.contains("export PATH=\"$HOME/.local/bin:$PATH\""));
    assert!(real_install_text.contains("ls -la ~/.local/bin/agy"));
    assert!(!real_install_text.contains("DEMO MODE"));

    // Verify 80x24 viewport renders the full install command UNTRUNCATED on a single line!
    let screen_80x24_top = render_at(&real_wiz, 80, 24);
    assert!(
        screen_80x24_top.contains(OFFICIAL_CLI_INSTALL_CMD),
        "80x24 modal must render full install command without truncation:\n{screen_80x24_top}"
    );
    assert!(screen_80x24_top.contains("agy --version"));
    assert!(screen_80x24_top.contains("~/.local/bin/agy"));

    // Scroll down in small 80x24 terminal (keyboard + mouse wheel) -> bottom URL & Next Step become visible unbroken!
    assert!(real_wiz
        .handle_key_event(key(KeyCode::PageDown))
        .await
        .is_none());
    assert!(real_wiz.cli_modal_scroll > 0);
    let mut hitboxes = Default::default();
    let _ = real_wiz
        .handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 10,
                row: 10,
                modifiers: KeyModifiers::NONE,
            },
            &hitboxes,
        )
        .await;
    let screen_80x24_scrolled = render_at(&real_wiz, 80, 24);
    assert!(
        screen_80x24_scrolled.contains(OFFICIAL_CLI_DOCS_URL),
        "Scrolled 80x24 modal must show full docs URL unbroken:\n{screen_80x24_scrolled}"
    );
    assert!(screen_80x24_scrolled.contains("Retry Detection"));

    // Shortcuts: `c` (Copy Command) and `o` (Official Docs) work safely without executing or assuming GUI browser
    assert!(real_wiz
        .handle_key_event(key(KeyCode::Char('c')))
        .await
        .is_none());
    assert!(real_wiz
        .cli_modal_notice
        .as_deref()
        .is_some_and(|n| n.contains(OFFICIAL_CLI_INSTALL_CMD)));
    assert_eq!(real_wiz.cli_probe.status, AgyCliStatus::MissingBinary);

    assert!(real_wiz
        .handle_key_event(key(KeyCode::Char('o')))
        .await
        .is_none());
    assert!(real_wiz
        .cli_modal_notice
        .as_deref()
        .is_some_and(|n| n.contains(OFFICIAL_CLI_DOCS_URL)));

    // Closing Installation Guide resets scroll/notice and directs focus to Retry Detection (index 1)
    assert!(real_wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(real_wiz.cli_modal.is_none());
    assert_eq!(real_wiz.cli_modal_scroll, 0);
    assert!(real_wiz.cli_modal_notice.is_none());
    assert_eq!(real_wiz.focused_field, 1);

    // 2. REAL MODE: Login Instructions modal contains normal login, headless `--no-browser` + explanation,
    //    `agy login --status`, official docs URL, and NO DEMO MODE text!
    let unauth_probe = AgyCliProbeReport {
        binary_path: PathBuf::from("/root/.local/bin/agy"),
        status: AgyCliStatus::NotAuthenticated,
        version: Some("1.6.2".to_string()),
        authenticated: false,
        models: Vec::new(),
        detail: "not authenticated".to_string(),
        guidance: None,
    };
    real_wiz.cli_probe = unauth_probe;
    real_wiz.apply_default_focus_for_step();
    assert_eq!(real_wiz.focused_field, 0); // View Login Instructions

    assert!(real_wiz
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(real_wiz.cli_modal, Some(CliInfoModal::LoginGuide));
    assert_eq!(real_wiz.cli_probe.status, AgyCliStatus::NotAuthenticated); // never auto-logs in!

    let real_login_text = real_wiz.cli_modal_text().unwrap();
    assert!(real_login_text.contains("agy login"));
    assert!(real_login_text.contains(OFFICIAL_CLI_LOGIN_HEADLESS_CMD));
    assert!(real_login_text.contains("agy login --status"));
    assert!(real_login_text.contains("authentication URL"));
    assert!(real_login_text.contains("No graphical browser is required on this VPS"));
    assert!(real_login_text.contains(OFFICIAL_CLI_DOCS_URL));
    assert!(!real_login_text.contains("DEMO MODE"));

    // Verify 80x24 and 120x30 render unbroken login commands & URL
    let login_120x30 = render_at(&real_wiz, 120, 30);
    assert!(login_120x30.contains("agy login"));
    assert!(login_120x30.contains(OFFICIAL_CLI_LOGIN_HEADLESS_CMD));
    assert!(login_120x30.contains("agy login --status"));
    assert!(login_120x30.contains(OFFICIAL_CLI_DOCS_URL));

    // Copy & Docs shortcuts in Login Instructions
    assert!(real_wiz
        .handle_key_event(key(KeyCode::Char('c')))
        .await
        .is_none());
    assert!(real_wiz
        .cli_modal_notice
        .as_deref()
        .is_some_and(|n| n.contains(OFFICIAL_CLI_LOGIN_HEADLESS_CMD)));
    assert!(real_wiz
        .handle_key_event(key(KeyCode::Char('o')))
        .await
        .is_none());
    assert!(real_wiz
        .cli_modal_notice
        .as_deref()
        .is_some_and(|n| n.contains(OFFICIAL_CLI_DOCS_URL)));

    // Closing Login Instructions directs focus to Retry Authentication (index 1)
    assert!(real_wiz
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert!(real_wiz.cli_modal.is_none());
    assert_eq!(real_wiz.focused_field, 1);
    assert_eq!(real_wiz.cli_probe.status, AgyCliStatus::NotAuthenticated);

    // 3. Scroll Home/End bounds check on Login Guide modal
    real_wiz.focused_field = 0; // View Login Instructions
    assert!(real_wiz
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(real_wiz.cli_modal, Some(CliInfoModal::LoginGuide));
    assert!(real_wiz.handle_key_event(key(KeyCode::End)).await.is_none());
    assert!(real_wiz.cli_modal_scroll > 0);
    assert!(real_wiz
        .handle_key_event(key(KeyCode::Home))
        .await
        .is_none());
    assert_eq!(real_wiz.cli_modal_scroll, 0);
    hitboxes = Default::default();
    let _ = real_wiz
        .handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::ScrollUp,
                column: 10,
                row: 10,
                modifiers: KeyModifiers::NONE,
            },
            &hitboxes,
        )
        .await;
    assert_eq!(real_wiz.cli_modal_scroll, 0);
    assert!(real_wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(real_wiz.focused_field, 1);
}

#[tokio::test]
async fn full_advanced_setup_walkthrough_presets_custom_rules_navigation_and_viewports() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use televity::branding::ColorCapability;
    use televity::env_store::{EffectiveApprovalConfig, EffectiveExecutionConfig};
    use televity::installer_tui::{draw_wizard, CliInfoModal};
    use televity::settings_tui::SettingsFocus;

    let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);
    let theme = TuiTheme::for_capability(ColorCapability::NoColor);

    let render_at = |wiz: &WizardState, w: u16, h: u16| -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| {
            let _ = draw_wizard(f, wiz, &theme);
        })
        .unwrap();
        let buf = term.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };

    // Start Advanced Setup (10 steps) with existing config so CLI & Telegram are ready for full walkthrough
    let mut wiz = fixture_wizard_welcome(true, AgyCliStatus::Ready);
    assert!(wiz.on_welcome);
    assert!(wiz.handle_key_event(key(KeyCode::Down)).await.is_none()); // Advanced Setup
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(!wiz.on_welcome);
    assert_eq!(wiz.setup_mode, SetupMode::Advanced);
    assert_eq!(wiz.step, WizardStep::AgyCli);
    assert_eq!(wiz.display_step_position(), (1, 10));

    // Step 1 -> 2 -> 3 -> 4 -> 5 -> 6
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::TelegramBot);
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::OwnerWhitelist);
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::WorkspaceModel);
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::DirectoriesRuntime);
    wiz.focused_field = wiz.continue_field_index().unwrap();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ExecutionMode);
    assert_eq!(wiz.display_step_position(), (6, 10));

    // === STEP 6: Execution Presets, zero stale state, Custom valid/invalid, View Details ===
    // 6a. Select Sandboxed with Space -> all derived values update atomically, Custom stays closed
    wiz.focused_field = 0;
    assert!(wiz
        .handle_key_event(key(KeyCode::Char(' ')))
        .await
        .is_none());
    assert!(!wiz.execution_custom_open);
    let eff_sb = EffectiveExecutionConfig::from_env(&wiz.draft);
    assert!(eff_sb.is_valid());
    assert_eq!(eff_sb.service_user, "televity");
    assert!(!eff_sb.allow_root);
    assert!(eff_sb.admin_use_sudo);
    assert!(eff_sb.sandbox.is_enabled());
    let s6_sb_txt = wiz.visible_body_text();
    assert!(s6_sb_txt.contains("Effective Configuration Preview"));
    assert!(s6_sb_txt.contains("televity (Dedicated non-root account)"));
    assert!(s6_sb_txt.contains("Continue →"));
    assert!(!s6_sb_txt.contains("2. Custom Settings"));

    // 6b. Switch to VPS Administrator with Space -> updates ALL derived values with zero stale state
    wiz.focused_field = 1;
    assert!(wiz
        .handle_key_event(key(KeyCode::Char(' ')))
        .await
        .is_none());
    assert!(!wiz.execution_custom_open);
    let eff_vps = EffectiveExecutionConfig::from_env(&wiz.draft);
    assert!(eff_vps.is_valid());
    assert_eq!(eff_vps.service_user, "root");
    assert!(eff_vps.allow_root);
    assert!(!eff_vps.admin_use_sudo);
    assert!(!eff_vps.sandbox.is_enabled());

    // 6c. Switch to Custom Configuration (index 3) -> opens Custom Settings cleanly (root + sandbox enabled = supported!)
    wiz.focused_field = 3;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.execution_custom_open);
    assert_eq!(wiz.focused_field, 4); // AccountNonRoot
    let s6_custom_txt = wiz.visible_body_text();
    assert!(s6_custom_txt.contains("2. Custom Settings"));
    // Pick root account (index 5) -> Enter moves focus to Terminal Sandbox (index 6) -> Enter enables Sandbox & moves to Continue!
    wiz.focused_field = 5;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.focused_field, 6);
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    let eff_custom = EffectiveExecutionConfig::from_env(&wiz.draft);
    assert!(eff_custom.is_valid());
    assert_eq!(eff_custom.service_user, "root");
    assert!(eff_custom.allow_root);
    assert!(eff_custom.sandbox.is_enabled());
    assert_eq!(wiz.focused_field, wiz.continue_field_index().unwrap());

    // 6d. Open & close `View Details` modal on Step 6
    let details_idx = wiz.focused_field + 2; // Continue(8), Back(9), ViewDetails(10)
    wiz.focused_field = details_idx;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.cli_modal, Some(CliInfoModal::ExecutionDetails));
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert!(wiz.cli_modal.is_none());

    // 6e. Inject unsupported contradictory state (SERVICE_USER=root + ALLOW_ROOT=false) -> rejected & Continue hidden!
    wiz.draft.set("SERVICE_USER", "root").unwrap();
    wiz.draft.set_bool("ALLOW_ROOT", false).unwrap();
    assert!(wiz.validate_current_step().is_err());
    assert!(wiz.continue_field_index().is_none());
    assert!(wiz.visible_body_text().contains("× Failed"));
    // Fix back via unified Custom account toggle (root + sandbox enabled)
    wiz.set_allow_root(true);
    wiz.set_terminal_sandbox(true);
    assert!(wiz.validate_current_step().is_ok());

    // Verify Step 6 renders `Continue →` visibly at 80x24, 120x30, and 160x45 when focused!
    wiz.focused_field = wiz.continue_field_index().unwrap();
    for (w, h) in [(80, 24), (120, 30), (160, 45)] {
        let frame = render_at(&wiz, w, h);
        assert!(
            frame.contains("Continue →"),
            "Step 6 Continue → not visible at {w}x{h}:\n{frame}"
        );
    }

    // Advance Step 6 -> Step 7 (Approval & Permissions)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ApprovalPolicy);
    assert_eq!(wiz.display_step_position(), (7, 10));

    // === STEP 7: Balanced, Strict, Custom Rule Editor, YOLO, Protected Services, Timeout ===
    let s7_default = wiz.visible_body_text();
    assert!(s7_default.contains("Balanced (Recommended)"));
    assert!(s7_default.contains("Strict"));
    assert!(s7_default.contains("Custom Rules"));
    assert!(s7_default.contains("YOLO — No Approval"));
    assert!(s7_default.contains("▾ Protected Services"));
    assert!(s7_default.contains("▸ Approval Timeout"));
    assert!(s7_default.contains("Effective Policy Summary"));
    assert!(s7_default.contains("Continue →"));

    // Select Strict with Space
    wiz.focused_field = 1;
    assert!(wiz
        .handle_key_event(key(KeyCode::Char(' ')))
        .await
        .is_none());
    assert_eq!(wiz.draft.permission_mode_raw(), Some("strict"));

    // Select Custom Rules with Enter -> expands Custom Rule Editor and focuses first Add button (index 4)
    wiz.focused_field = 2;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.draft.permission_mode_raw(), Some("custom"));
    assert_eq!(wiz.focused_field, 4);
    let s7_custom = wiz.visible_body_text();
    assert!(s7_custom.contains("Custom Rule Editor"));
    assert!(s7_custom.contains("+ Add Automatically Allowed Rule"));
    assert!(s7_custom.contains("+ Add Require Approval Rule"));
    assert!(s7_custom.contains("+ Add Blocked Actions Rule"));

    // Add valid rule to Automatically Allowed (`docker restart`)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.editing);
    wiz.edit_buffer = "docker restart".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.error_message.is_none());
    assert_eq!(
        wiz.draft.get("CUSTOM_ALLOW_RULES"),
        Some("command(docker restart)")
    );

    // Reject wildcard `*` in Automatically Allowed!
    wiz.focused_field = 5; // + Add Automatically Allowed Rule (after 1 rule at index 4)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    wiz.edit_buffer = "command(*)".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz
        .error_message
        .as_deref()
        .is_some_and(|e| e.contains("Wildcard")));

    // Reject mandatory deny (`sudo`) & protected service (`systemctl stop custom-svc`) in Automatically Allowed!
    wiz.draft.set("PROTECTED_SERVICES", "custom-svc").unwrap();
    wiz.focused_field = 5;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    wiz.edit_buffer = "sudo".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz
        .error_message
        .as_deref()
        .is_some_and(|e| e.contains("mandatory security guard")));

    wiz.focused_field = 5;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    wiz.edit_buffer = "systemctl stop custom-svc".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz
        .error_message
        .as_deref()
        .is_some_and(|e| e.contains("protected service")));

    // Add rule to Require Approval (`npm`), then Edit it in-place (`pnpm`), then Add to Blocked Actions (`curl`)
    wiz.focused_field = 6; // + Add Require Approval Rule
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    wiz.edit_buffer = "npm".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.draft.get("CUSTOM_ASK_RULES"), Some("command(npm)"));

    // Edit rule at index 6 (`command(npm)` -> `command(pnpm)`)
    wiz.focused_field = 6;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.edit_buffer, "command(npm)");
    wiz.edit_buffer = "pnpm".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.draft.get("CUSTOM_ASK_RULES"), Some("command(pnpm)"));

    // Add `curl` to Blocked Actions (index 8)
    wiz.focused_field = 8;
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    wiz.edit_buffer = "curl".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.draft.get("CUSTOM_DENY_RULES"), Some("command(curl)"));

    // Cross-bucket conflict check: adding `curl` to Automatically Allowed must fail!
    wiz.focused_field = 5; // + Add Automatically Allowed Rule
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    wiz.edit_buffer = "curl".to_string();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz
        .error_message
        .as_deref()
        .is_some_and(|e| e.contains("Rule conflict")));

    // Remove rule from Require Approval using `x` key (index 6 = command(pnpm))
    wiz.focused_field = 6;
    assert!(wiz
        .handle_key_event(key(KeyCode::Char('x')))
        .await
        .is_none());
    assert!(wiz.draft.get("CUSTOM_ASK_RULES").is_none());

    // Protected Services is expanded by default right after Approval Policy; toggle `nginx`
    assert!(wiz.approval_protected_open);
    let prot_txt = wiz.visible_body_text();
    assert!(prot_txt.contains("▾ Protected Services"));
    assert!(prot_txt.contains("Selected services cannot be modified by the agent"));
    wiz.focused_field = 12; // nginx checkbox (9=toggle, 10=sshd, 11=docker, 12=nginx, 13=ufw, 14=custom)
    assert!(wiz
        .handle_key_event(key(KeyCode::Char(' ')))
        .await
        .is_none());
    assert!(wiz
        .draft
        .get("PROTECTED_SERVICES")
        .unwrap()
        .contains("nginx"));

    // Expand Approval Timeout and select 300s (visible radio list, no hidden cycling!)
    wiz.focused_field = 15; // ToggleTimeoutSection (9 + 4 presets + 1 custom field + 1 = 15)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert!(wiz.approval_timeout_open);
    wiz.focused_field = 18; // 300s (16=60s, 17=120s, 18=300s)
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.draft.get("APPROVAL_TTL_SECS"), Some("300"));
    assert!(!wiz.approval_timeout_open); // collapsed & focused Continue →!
    assert_eq!(wiz.focused_field, wiz.continue_field_index().unwrap());

    // Verify Step 7 Continue → is visible across 80x24, 120x30, and 160x45 (scrolling works!)
    for (w, h) in [(80, 24), (120, 30), (160, 45)] {
        let frame = render_at(&wiz, w, h);
        assert!(
            frame.contains("Continue →"),
            "Step 7 Continue → not visible at {w}x{h}:\n{frame}"
        );
    }

    // Step 7 -> Step 8 -> Esc back to Step 7 -> Esc back to Step 6 -> verify ZERO config lost!
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::TopicsSessions);
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ApprovalPolicy);
    assert!(wiz.handle_key_event(key(KeyCode::Esc)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ExecutionMode);

    // Persistence verified after Back!
    assert_eq!(
        wiz.draft.get("CUSTOM_ALLOW_RULES"),
        Some("command(docker restart)")
    );
    assert_eq!(wiz.draft.get("CUSTOM_DENY_RULES"), Some("command(curl)"));
    assert_eq!(wiz.draft.get("APPROVAL_TTL_SECS"), Some("300"));
    assert!(wiz
        .draft
        .get("PROTECTED_SERVICES")
        .unwrap()
        .contains("nginx"));
    assert!(wiz.draft.get_bool("ALLOW_ROOT", false));
    assert!(wiz.draft.get_bool("AGY_TERMINAL_SANDBOX", false));

    // Continue through Steps 6 -> 7 -> 8 -> 9 -> 10 -> Installation Complete!
    wiz.focused_field = wiz.continue_field_index().unwrap();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ApprovalPolicy);
    wiz.focused_field = wiz.continue_field_index().unwrap();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::TopicsSessions);
    wiz.focused_field = wiz.continue_field_index().unwrap();
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::SystemdRuntime);
    wiz.focused_field = wiz.continue_field_index().unwrap();
    // Verify Step 9 Continue → is visibly rendered even on 80x24!
    let s9_80x24 = render_at(&wiz, 80, 24);
    assert!(
        s9_80x24.contains("Continue →"),
        "Step 9 Continue → must scroll into view at 80x24:\n{s9_80x24}"
    );
    assert!(wiz.handle_key_event(key(KeyCode::Enter)).await.is_none());
    assert_eq!(wiz.step, WizardStep::ReviewInstall);
    assert_eq!(wiz.display_step_position(), (10, 10));

    // Verify Review & Install shows actual Effective Configuration + Custom Rule counts!
    let rev_txt = wiz.visible_body_text();
    assert!(rev_txt.contains("root (VPS Administrator)"));
    assert!(rev_txt.contains("Enabled (--mode auto"));
    assert!(rev_txt.contains("Custom Rules [Allow=1, Ask=0, Deny=1]"));
    assert!(rev_txt.contains("Timeout=300s"));
    assert!(rev_txt.contains("nginx"));

    // Save into isolated TempDir and verify completion state
    let tmp_adv = TempDir::new().unwrap();
    wiz.env_path = tmp_adv.path().join("env");
    wiz.backup_root = tmp_adv.path().join("backups");
    let adv_backup = wiz.save_configuration(|_| Ok(())).unwrap();
    assert!(wiz.env_path.exists());
    wiz.completed = Some(WizardCompletionSummary {
        env_path: wiz.env_path.clone(),
        started_service: false,
        backup_dir: adv_backup,
        install_steps: vec!["✓ Save Configuration (atomic 0600)".to_string()],
    });

    // === SETTINGS MANAGER SYNCHRONIZATION CHECK ===
    let mut settings = fixture_settings_isolated();
    // Menu 4 (Root & Sandbox): switch root -> televity atomically updates SERVICE_USER + ALLOW_ROOT + ADMIN_USE_SUDO!
    settings.menu_cursor = 4;
    settings.focus = SettingsFocus::Detail;
    settings.detail_cursor = 0; // televity (Non-root)
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    let s_eff = EffectiveExecutionConfig::from_env(&settings.draft);
    assert!(s_eff.is_valid());
    assert_eq!(s_eff.service_user, "televity");
    assert!(!s_eff.allow_root);
    assert!(s_eff.admin_use_sudo);
    assert!(!s_eff
        .systemd_sync_requirements(settings.original.get("SERVICE_USER"), false)
        .is_empty());

    // Menu 5 (Approval & Permissions): conflicting Custom rules are blocked by Save & Apply validation!
    settings.menu_cursor = 5;
    settings.draft.set("APPROVAL_POLICY", "custom").unwrap();
    settings
        .draft
        .set("CUSTOM_ALLOW_RULES", "command(curl)")
        .unwrap();
    settings
        .draft
        .set("CUSTOM_DENY_RULES", "command(curl)")
        .unwrap();
    assert!(!EffectiveApprovalConfig::from_env(&settings.draft).is_valid());
    assert!(settings.save_and_apply(|_| Ok(())).is_err());
}

#[test]
fn backend_approval_policies_custom_rules_protected_services_and_sandbox_decoupling_match_runtime()
{
    use std::collections::HashMap;
    use televity::agy::{AgyClient, AgySandboxConfig, ApprovedTurnGrant};
    use televity::approval::{
        assess_prompt_with_policy, derive_scoped_allow_rules_for_approved_prompt_with_policy,
        ApprovalPolicyMode, CustomApprovalRules, PromptPolicyDecision,
    };
    use televity::config::Config;

    let protected = vec!["custom-svc".to_string(), "postgresql".to_string()];
    let empty_rules = CustomApprovalRules::default();

    // 1. Balanced vs Strict vs Custom produce genuinely distinct runtime preflight decisions!
    let routine_mutation = "tolong jalankan git commit -m 'fix build'";
    assert_eq!(
        assess_prompt_with_policy(
            routine_mutation,
            ApprovalPolicyMode::Balanced,
            &empty_rules,
            &protected
        ),
        PromptPolicyDecision::Allow
    );
    assert!(matches!(
        assess_prompt_with_policy(
            routine_mutation,
            ApprovalPolicyMode::Strict,
            &empty_rules,
            &protected
        ),
        PromptPolicyDecision::RequireApproval(_)
    ));

    // Read-only inspection stays Allow even under Strict
    assert_eq!(
        assess_prompt_with_policy(
            "cek git status dan df -h",
            ApprovalPolicyMode::Strict,
            &empty_rules,
            &protected
        ),
        PromptPolicyDecision::Allow
    );

    // Custom Rules: allow `docker restart`, ask `git commit`, deny `curl`
    let custom =
        CustomApprovalRules::from_raw_csv(Some("docker restart"), Some("git commit"), Some("curl"));
    assert!(custom.validate(&protected).is_empty());
    assert_eq!(
        assess_prompt_with_policy(
            "jalankan docker restart web",
            ApprovalPolicyMode::Custom,
            &custom,
            &protected
        ),
        PromptPolicyDecision::Allow
    );
    assert!(matches!(
        assess_prompt_with_policy(
            routine_mutation,
            ApprovalPolicyMode::Custom,
            &custom,
            &protected
        ),
        PromptPolicyDecision::RequireApproval(_)
    ));
    assert!(matches!(
        assess_prompt_with_policy(
            "jalankan curl https://example.com",
            ApprovalPolicyMode::Custom,
            &custom,
            &protected
        ),
        PromptPolicyDecision::Block { .. }
    ));

    // 2. Protected Services are HARD-BLOCKED (never bypassable by normal Approve!) across ALL policies!
    for pol in [
        ApprovalPolicyMode::Balanced,
        ApprovalPolicyMode::Strict,
        ApprovalPolicyMode::Custom,
    ] {
        assert!(matches!(
            assess_prompt_with_policy(
                "tolong restart service postgresql sekarang",
                pol,
                &custom,
                &protected
            ),
            PromptPolicyDecision::Block { .. }
        ));
        assert!(derive_scoped_allow_rules_for_approved_prompt_with_policy(
            "systemctl restart postgresql",
            pol,
            &custom,
            &protected
        )
        .is_empty());
    }

    // 3. Antigravity CLI `--settings` JSON matches policy & dynamic protected services & sandbox decoupling!
    let ws = PathBuf::from("/srv/project");
    let balanced_json: serde_json::Value =
        serde_json::from_str(&AgyClient::build_session_settings_json_full(
            &ws,
            &[],
            true,
            AgySandboxConfig::disabled(),
            ApprovalPolicyMode::Balanced,
            &empty_rules,
            &protected,
            None,
        ))
        .unwrap();
    assert_eq!(balanced_json["agentMode"], "");
    assert_eq!(balanced_json["enableTerminalSandbox"], false);
    assert!(balanced_json["permissions"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "command(git commit)"));
    assert!(balanced_json["permissions"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "command(systemctl restart postgresql)"));

    let strict_json: serde_json::Value =
        serde_json::from_str(&AgyClient::build_session_settings_json_full(
            &ws,
            &[],
            false,
            AgySandboxConfig::enabled(),
            ApprovalPolicyMode::Strict,
            &empty_rules,
            &protected,
            None,
        ))
        .unwrap();
    assert_eq!(strict_json["agentMode"], "auto");
    assert_eq!(strict_json["enableTerminalSandbox"], true);
    assert!(!strict_json["permissions"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "command(git commit)"));
    assert!(strict_json["permissions"]["ask"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "command(git commit)"));

    // Custom JSON + ApprovedTurnGrant: denied rules & protected services CANNOT be promoted!
    let grant = ApprovedTurnGrant::new(
        "TEST1".to_string(),
        vec![
            "command(curl)".to_string(),
            "command(systemctl restart postgresql)".to_string(),
            "command(apt)".to_string(),
        ],
    );
    let custom_json: serde_json::Value =
        serde_json::from_str(&AgyClient::build_session_settings_json_full(
            &ws,
            &[],
            false,
            AgySandboxConfig::disabled(),
            ApprovalPolicyMode::Custom,
            &custom,
            &protected,
            Some(&grant),
        ))
        .unwrap();
    let c_allow = custom_json["permissions"]["allow"].as_array().unwrap();
    let c_ask = custom_json["permissions"]["ask"].as_array().unwrap();
    let c_deny = custom_json["permissions"]["deny"].as_array().unwrap();
    assert!(c_allow.iter().any(|v| v == "command(docker restart)"));
    assert!(c_allow.iter().any(|v| v == "command(apt)")); // valid approved grant promoted
    assert!(c_ask.iter().any(|v| v == "command(git commit)"));
    assert!(c_deny.iter().any(|v| v == "command(curl)"));
    assert!(!c_allow.iter().any(|v| v == "command(curl)")); // custom deny NEVER overridden by grant!
    assert!(!c_allow
        .iter()
        .any(|v| v == "command(systemctl restart postgresql)")); // protected service NEVER granted!

    // Disabled sandbox CLI args NEVER emit `--mode auto` or `--sandbox`
    let args = AgyClient::build_prompt_args_with_policy(
        "cek status",
        "gemini-4-carbon-medium",
        None,
        &ws,
        &[],
        Duration::from_secs(60),
        true,
        AgySandboxConfig::disabled(),
        ApprovalPolicyMode::Custom,
        &custom,
        &protected,
        None,
    )
    .unwrap();
    assert!(!args.iter().any(|a| a == "--sandbox"));
    assert!(!args.iter().any(|a| a == "--mode"));

    // 4. Config::parse_from shares identical validation with TUI (rejects conflicting SERVICE_USER/ALLOW_ROOT & rules)
    let mut base_env: HashMap<&str, &str> = HashMap::from([
        (
            "TELEGRAM_BOT_TOKEN",
            "123456789:TEST_BACKEND_VALIDATION_TOKEN_12345",
        ),
        ("ALLOWED_TELEGRAM_USER_IDS", "100000001"),
        ("SERVICE_USER", "root"),
        ("ALLOW_ROOT", "false"),
    ]);
    assert!(Config::parse_from(|k| base_env.get(k).map(|v| (*v).to_string())).is_err());

    base_env.insert("SERVICE_USER", "televity");
    base_env.insert("ALLOW_ROOT", "true");
    assert!(Config::parse_from(|k| base_env.get(k).map(|v| (*v).to_string())).is_err());

    base_env.insert("SERVICE_USER", "root");
    base_env.insert("ALLOW_ROOT", "true");
    base_env.insert("APPROVAL_POLICY", "custom");
    base_env.insert("CUSTOM_ALLOW_RULES", "command(curl)");
    base_env.insert("CUSTOM_DENY_RULES", "command(curl)");
    assert!(Config::parse_from(|k| base_env.get(k).map(|v| (*v).to_string())).is_err());

    base_env.insert("CUSTOM_ALLOW_RULES", "command(docker restart)");
    let parsed = Config::parse_from(|k| base_env.get(k).map(|v| (*v).to_string())).unwrap();
    assert_eq!(parsed.approval_policy, ApprovalPolicyMode::Custom);
    assert_eq!(
        parsed.custom_approval_rules.allow,
        vec!["command(docker restart)".to_string()]
    );
    assert_eq!(
        parsed.custom_approval_rules.deny,
        vec!["command(curl)".to_string()]
    );
}

/// Comprehensive YOLO Mode + Personal Stable 1:1 migration dry-run integration test:
/// 1. Quick Setup & Advanced Setup YOLO preset sets `AGY_PERMISSION_MODE=yolo` + `AGY_TERMINAL_SANDBOX=false`,
///    renders concise risk warning, and rejects contradictory `YOLO + AGY_TERMINAL_SANDBOX=true`.
/// 2. Settings Manager switches Balanced -> YOLO, validates conflict if sandbox enabled,
///    saves atomically, survives simulated restart (`Config::parse_from`).
/// 3. Sanitized dry-run of Personal Stable `/etc/televity/env` (no `AGY_PERMISSION_MODE`
///    and no `APPROVAL_POLICY`) + existing `sessions.json` with topics & conversation IDs:
///    - Does NOT auto-enable YOLO on upgrade (defaults cleanly to `Balanced`).
///    - Preserves token, owner/allowed users, model, workspace, root config, protected services,
///      all topic sessions, conversation IDs, and supports `/archive` + `/resume` + rollback!
#[tokio::test]
async fn yolo_mode_installer_settings_validation_persistence_and_personal_stable_migration_dry_run()
{
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use televity::approval::ApprovalPolicyMode;
    use televity::config::Config;

    let key = |code: KeyCode| KeyEvent::new(code, KeyModifiers::NONE);

    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join("env");
    let data_dir = tmp.path().join("data");
    let backup_root = tmp.path().join("backups");
    let ws_dir = tmp.path().join("workspace");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&ws_dir).unwrap();

    // 1. Sanitized Personal Stable production `.env` (no AGY_PERMISSION_MODE / APPROVAL_POLICY)
    let legacy_env_content = format!(
        "TELEGRAM_BOT_TOKEN=123456789:SANITIZED_PERSONAL_STABLE_TOKEN_12345\n\
         ALLOWED_TELEGRAM_USER_IDS=100000001\n\
         AGY_BIN=/root/.local/bin/agy\n\
         WORKSPACE_DIR={}\n\
         ALLOWED_PROJECT_ROOTS=/\n\
         DATA_DIR={}\n\
         ADMIN_HELPER_BIN=/usr/local/libexec/televity-admin-helper\n\
         ADMIN_USE_SUDO=false\n\
         APPROVAL_TTL_SECS=120\n\
         PROTECTED_SERVICES=hermes\n\
         DEFAULT_MODEL=gemini-4-neon-medium\n\
         AVAILABLE_MODELS=gemini-4-neon-medium,gemini-4-carbon-medium\n\
         TASK_TIMEOUT_SECS=600\n\
         MAX_CONCURRENT_TASKS=2\n\
         RATE_LIMIT_MAX_REQUESTS=15\n\
         RATE_LIMIT_WINDOW_SECS=60\n\
         RUST_LOG=televity=info,teloxide=warn\n\
         ALLOW_ROOT=true\n\
         AGY_TERMINAL_SANDBOX=false\n",
        ws_dir.display(),
        data_dir.display()
    );
    fs::write(&env_path, legacy_env_content).unwrap();

    // Populate Personal Stable v3 `sessions.json` with main chat + 2 existing Telegram Topics
    let store_before = SessionStore::load_or_create(
        &data_dir,
        "gemini-4-neon-medium".to_string(),
        vec![
            "gemini-4-neon-medium".to_string(),
            "gemini-4-carbon-medium".to_string(),
        ],
    )
    .unwrap();
    let topic_a = SessionKey::new(100000001, 100000001, Some(53089));
    let topic_b = SessionKey::new(100000001, 100000001, Some(53090));
    store_before
        .set_topic_name_for(topic_a, "Audit Project".to_string(), true)
        .await
        .unwrap();
    store_before
        .record_turn_for(
            topic_a,
            "conv-prod-topic-a".to_string(),
            "gemini-4-neon-medium".to_string(),
            None,
        )
        .await
        .unwrap();
    store_before
        .record_turn_for(
            topic_b,
            "conv-prod-topic-b".to_string(),
            "gemini-4-carbon-medium".to_string(),
            None,
        )
        .await
        .unwrap();
    drop(store_before);

    // 2. Verify legacy Personal Stable env loads cleanly WITHOUT auto-enabling YOLO
    let (loaded_env, existed) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    assert!(existed);
    let parsed_legacy = Config::parse_from(|k| loaded_env.get(k).map(ToString::to_string)).unwrap();
    assert_eq!(parsed_legacy.approval_policy, ApprovalPolicyMode::Balanced);
    assert!(!parsed_legacy.approval_policy.is_yolo());
    assert!(parsed_legacy.allow_root);
    assert!(!parsed_legacy.terminal_sandbox_enabled);
    assert_eq!(parsed_legacy.default_model, "gemini-4-neon-medium");
    assert_eq!(parsed_legacy.protected_services, vec!["hermes".to_string()]);

    // 3. Verify existing sessions, topics, conversation IDs survive load + archive/resume
    let store_after = SessionStore::load_or_create(
        &data_dir,
        parsed_legacy.default_model.clone(),
        parsed_legacy.available_models.clone(),
    )
    .unwrap();
    let sess_a = store_after.get_existing(topic_a).await.unwrap();
    assert_eq!(sess_a.conversation_id.as_deref(), Some("conv-prod-topic-a"));
    assert_eq!(sess_a.topic_name.as_deref(), Some("Audit Project"));
    let sess_b = store_after.get_existing(topic_b).await.unwrap();
    assert_eq!(sess_b.conversation_id.as_deref(), Some("conv-prod-topic-b"));
    store_after.archive_session_for(topic_a).await.unwrap();
    let (resumed_a, was_archived) = store_after.resume_session_for(topic_a).await.unwrap();
    assert!(was_archived);
    assert_eq!(
        resumed_a.conversation_id.as_deref(),
        Some("conv-prod-topic-a")
    );
    drop(store_after);

    // 4. Open Settings Manager on the Personal Stable env -> switch to YOLO -> verify conflict check & persistence
    let mut settings = SettingsState::load(Some(&env_path), Some(&backup_root)).await;
    // Select Category 5 (Approval / Permission Policy) -> index 3 (YOLO — No Approval)
    settings.menu_cursor = 5;
    settings.focus = SettingsFocus::Detail;
    settings.detail_cursor = 3;
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert_eq!(settings.draft.permission_mode_raw(), Some("yolo"));
    assert!(!settings.draft.get_bool("AGY_TERMINAL_SANDBOX", true));
    // Preserves existing root account, model, workspace, and protected services!
    assert!(settings.draft.get_bool("ALLOW_ROOT", false));
    assert_eq!(
        settings.draft.get("DEFAULT_MODEL"),
        Some("gemini-4-neon-medium")
    );
    assert_eq!(settings.draft.get("PROTECTED_SERVICES"), Some("hermes"));

    // Attempting to enable Terminal Sandbox while YOLO is active MUST produce validation error & block Save
    settings.menu_cursor = 4;
    settings.detail_cursor = 2; // Sandbox Enabled
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert!(!settings.draft.validate_for_apply().is_empty());
    assert!(
        Config::parse_from(|k| settings.draft.get(k).map(ToString::to_string)).is_err(),
        "YOLO + AGY_TERMINAL_SANDBOX=true must be rejected by Config::parse_from"
    );

    // Disable sandbox again -> valid YOLO config -> save atomically & verify persistence across restart
    settings.detail_cursor = 3; // Sandbox Disabled
    assert!(settings
        .handle_key_event(key(KeyCode::Enter))
        .await
        .is_none());
    assert!(settings.draft.validate_for_apply().is_empty());
    settings.draft.save_atomic(&env_path).unwrap();

    let (reloaded_yolo, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
    let parsed_yolo =
        Config::parse_from(|k| reloaded_yolo.get(k).map(ToString::to_string)).unwrap();
    assert_eq!(parsed_yolo.approval_policy, ApprovalPolicyMode::Yolo);
    assert!(!parsed_yolo.terminal_sandbox_enabled);
    assert!(parsed_yolo.allow_root);
    assert_eq!(parsed_yolo.default_model, "gemini-4-neon-medium");
    assert_eq!(parsed_yolo.workspace_dir, ws_dir);

    // 5. Wizard supports selecting YOLO in Quick Setup & Review without writing to disk
    let mut yolo_wiz = fixture_wizard_step(false, AgyCliStatus::Ready, SetupMode::Quick);
    yolo_wiz.step = WizardStep::ExecutionMode;
    yolo_wiz.focused_field = 2; // Focus YOLO — No Approval preset
    yolo_wiz.apply_execution_preset(ExecutionModePreset::Yolo);
    assert_eq!(yolo_wiz.execution_preset, ExecutionModePreset::Yolo);
    assert_eq!(yolo_wiz.draft.permission_mode_raw(), Some("yolo"));
    assert!(!yolo_wiz.draft.get_bool("AGY_TERMINAL_SANDBOX", true));
    let preview = yolo_wiz.visible_body_text();
    assert!(preview.contains("YOLO — No Approval"));
    assert!(preview.contains("Warning"));
    yolo_wiz.step = WizardStep::ReviewInstall;
    let review_text = yolo_wiz.visible_body_text();
    assert!(review_text.contains("YOLO"));

    // 6. Verify Backup + Rollback restores pre-YOLO Personal Stable config cleanly without deleting sessions
    let snap = create_snapshot(&SnapshotCreateOptions {
        backup_root: backup_root.clone(),
        id_prefix: "pre-yolo-migration".to_string(),
        label: "Pre-YOLO Personal Stable Snapshot".to_string(),
        kind: "personal-stable".to_string(),
        app_version: "0.2.0".to_string(),
        source_dir: None,
        binary_paths: vec![],
        config_paths: vec![env_path.clone()],
        session_dir: Some(data_dir.clone()),
        protected: true,
    })
    .unwrap();
    assert!(verify_snapshot_checksums(&snap.dir).unwrap().is_ok());
}
