use std::io;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;

use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::agy::AgyModelInfo;
use crate::approval::{ApprovalPolicyMode, CustomApprovalRules};
use crate::backup::{
    apply_env_with_backup_and_rollback, build_external_rollback_helper_args,
    diff_snapshot_against_current, list_snapshots, render_manual_ssh_restore_guide,
    resolve_backup_root, verify_snapshot_checksums, SnapshotDiff, SnapshotEntry,
    DEFAULT_ROLLBACK_HELPER_BIN,
};
use crate::config::DEFAULT_AVAILABLE_MODELS;
use crate::env_store::{
    mask_telegram_token, parse_allowed_user_ids, resolve_default_env_path,
    validate_telegram_token_format, ConfigDiffEntry, EffectiveApprovalConfig,
    EffectiveExecutionConfig, EnvConfigFile, DEFAULT_BACKUP_DIR, PRODUCTION_ENV_PATH,
};
use crate::preflight::{
    probe_antigravity_cli, run_system_preflight, AgyCliProbeReport, AgyCliStatus,
    SystemPreflightReport,
};
use crate::telegram_api::validate_bot_token;
use crate::tui_common::{
    compute_scroll_offset, compute_wrapped_layout, content_column, csv_contains,
    format_rust_log_for_level, mask_secret_input, parse_log_level, rect_contains,
    render_branding_banner_lines, render_cli_hint_footer, render_compact_header, render_help_modal,
    render_model_picker, toggle_csv_item, ModelPickerHitboxes, ModelPickerState, TuiTerminal,
    TuiTheme, APPROVAL_POLICY_OPTIONS, APPROVAL_TTL_OPTIONS, BACKUP_POLICY_OPTIONS,
    BACKUP_RETENTION_OPTIONS, CLI_TIMEOUT_OPTIONS, CONCURRENCY_OPTIONS, LOG_LEVEL_OPTIONS,
    MEMORY_LIMIT_OPTIONS, PROTECTED_SERVICE_PRESETS, RESTART_POLICY_OPTIONS,
    SESSION_RETENTION_OPTIONS, WORKDIR_POLICY_OPTIONS,
};

pub const SETTINGS_MENU_ITEMS: &[&str] = &[
    "1.  Antigravity CLI & Models",
    "2.  Telegram Connection",
    "3.  Authorized Users",
    "4.  Workspace & Runtime",
    "5.  Root & Sandbox",
    "6.  Approval & Permissions",
    "7.  Topics & Sessions",
    "8.  Systemd & Resources",
    "9.  Logs & Backups",
    "10. Diagnostics",
    "11. Save & Apply",
    "12. Exit",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsExit {
    Saved {
        env_path: PathBuf,
        restarted_service: bool,
        backup_dir: Option<PathBuf>,
    },
    Discarded,
    NoChanges,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsSaveSummary {
    pub env_path: PathBuf,
    pub restarted_service: bool,
    pub backup_dir: Option<PathBuf>,
    pub applied_diffs: Vec<ConfigDiffEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsFocus {
    Menu,
    Detail,
    SaveConfirm,
    SaveComplete,
    ExitConfirm,
}

#[derive(Debug, Clone)]
pub struct SettingsState {
    pub env_path: PathBuf,
    pub backup_root: PathBuf,
    pub original: EnvConfigFile,
    pub draft: EnvConfigFile,
    pub preflight: SystemPreflightReport,
    pub cli_probe: AgyCliProbeReport,
    pub model_picker: ModelPickerState,
    pub cli_advanced_open: bool,

    pub menu_cursor: usize,
    pub detail_cursor: usize,
    pub focus: SettingsFocus,
    pub editing: bool,
    pub edit_buffer: String,
    pub edit_secret: bool,
    pub restart_service_on_apply: bool,
    pub show_help: bool,
    pub last_save_summary: Option<SettingsSaveSummary>,
    pub status_message: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SettingsHitboxes {
    pub menu_area: Option<Rect>,
    pub detail_rows: Vec<(usize, Rect)>,
    pub model_picker: ModelPickerHitboxes,
}

fn build_settings_picker_models(
    draft: &EnvConfigFile,
    cli_models: &[AgyModelInfo],
) -> Vec<AgyModelInfo> {
    if !cli_models.is_empty() {
        return cli_models.to_vec();
    }
    let raw = draft
        .get("AVAILABLE_MODELS")
        .unwrap_or(DEFAULT_AVAILABLE_MODELS);
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| AgyModelInfo {
            id: s.to_string(),
            display_name: s.to_string(),
        })
        .collect()
}

impl SettingsState {
    pub async fn load(env_override: Option<&Path>, backup_override: Option<&Path>) -> Self {
        let env_path = resolve_default_env_path(env_override);
        let backup_root = resolve_backup_root(backup_override);
        let is_prod = env_path == Path::new(PRODUCTION_ENV_PATH);
        let (mut original, _) = EnvConfigFile::load_if_exists(&env_path)
            .unwrap_or_else(|_| (EnvConfigFile::default(), false));
        original.fill_missing_defaults(is_prod);
        let draft = original.clone();

        let preflight = run_system_preflight(&env_path);
        let custom_bin = draft.get("AGY_BIN").map(PathBuf::from);
        let cli_probe = probe_antigravity_cli(custom_bin.as_deref()).await;
        let models = build_settings_picker_models(&draft, &cli_probe.models);
        let recommended = models.first().map(|m| m.id.clone());
        let current = draft.get("DEFAULT_MODEL").map(ToString::to_string);
        let model_picker = ModelPickerState::new(models, current, recommended);

        let auto_restart =
            preflight.systemd_available && env_path == Path::new(PRODUCTION_ENV_PATH);
        Self {
            env_path,
            backup_root,
            original,
            draft,
            preflight,
            cli_probe,
            model_picker,
            cli_advanced_open: false,
            menu_cursor: 0,
            detail_cursor: 0,
            focus: SettingsFocus::Menu,
            editing: false,
            edit_buffer: String::new(),
            edit_secret: false,
            restart_service_on_apply: auto_restart,
            show_help: false,
            last_save_summary: None,
            status_message: None,
            error_message: None,
        }
    }

    pub fn has_unsaved_changes(&self) -> bool {
        self.draft != self.original
    }

    pub fn masked_diff(&self) -> Vec<ConfigDiffEntry> {
        self.original.diff(&self.draft)
    }

    pub fn discard_changes(&mut self) {
        self.draft = self.original.clone();
        if let Some(cur) = self.draft.get("DEFAULT_MODEL").map(ToString::to_string) {
            self.model_picker.set_selected_id(&cur);
        }
        self.model_picker.clear_search();
        self.error_message = None;
        self.status_message = Some("All unsaved changes discarded.".to_string());
    }

    /// Process a single keyboard event (exposed publicly for deterministic UX testing).
    pub async fn handle_key_event(&mut self, key: KeyEvent) -> Option<SettingsExit> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Some(if self.has_unsaved_changes() {
                SettingsExit::Discarded
            } else {
                SettingsExit::NoChanges
            });
        }

        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Enter | KeyCode::Char('q')
            ) {
                self.show_help = false;
            }
            return None;
        }

        if self.editing {
            handle_settings_edit_key(self, key).await;
            return None;
        }

        if self.focus == SettingsFocus::Detail
            && self.menu_cursor == 0
            && self.model_picker.search_active
        {
            handle_settings_model_search_key(self, key);
            return None;
        }

        handle_settings_key(self, key).await
    }

    /// Return plain text lines of the currently visible Settings detail panel (useful for
    /// regression tests confirming all radio/boolean options are visible without hidden cycling).
    pub fn visible_detail_text(&self) -> String {
        let theme = TuiTheme::for_capability(crate::branding::ColorCapability::NoColor);
        let (lines, _, _) = build_settings_detail_lines(self, false, &theme);
        lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Process a mouse event against the latest rendered hitboxes (exposed for testing & live TUI).
    pub async fn handle_mouse_event(
        &mut self,
        mouse: MouseEvent,
        hitboxes: &SettingsHitboxes,
    ) -> Option<SettingsExit> {
        handle_settings_mouse(self, mouse, hitboxes).await
    }

    pub fn save_and_apply<F>(&mut self, verify_fn: F) -> Result<Option<PathBuf>, String>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let backup = apply_env_with_backup_and_rollback(
            &self.env_path,
            &self.backup_root,
            &self.draft,
            "Settings Manager Automatic Backup",
            verify_fn,
        )?;
        self.original = self.draft.clone();
        self.model_picker.current_configured_id =
            self.original.get("DEFAULT_MODEL").map(ToString::to_string);
        Ok(backup.map(|b| b.dir))
    }
}

/// Launch the interactive 12-item Ratatui Settings Manager (`televity settings`).
pub async fn run_settings_manager(
    env_override: Option<&Path>,
    backup_override: Option<&Path>,
) -> io::Result<SettingsExit> {
    let mut state = SettingsState::load(env_override, backup_override).await;
    let theme = TuiTheme::detect();
    let mut tui = TuiTerminal::enter()?;
    let mut hitboxes = SettingsHitboxes::default();

    loop {
        tui.terminal.draw(|f| {
            hitboxes = draw_settings(f, &state, &theme);
        })?;

        if !event::poll(Duration::from_millis(120))? {
            continue;
        }
        match event::read()? {
            Event::Key(key) => {
                if let Some(exit) = state.handle_key_event(key).await {
                    return Ok(exit);
                }
            }
            Event::Mouse(mouse) => {
                if let Some(exit) = handle_settings_mouse(&mut state, mouse, &hitboxes).await {
                    return Ok(exit);
                }
            }
            _ => {}
        }
    }
}

async fn handle_settings_mouse(
    state: &mut SettingsState,
    mouse: MouseEvent,
    hitboxes: &SettingsHitboxes,
) -> Option<SettingsExit> {
    if state.show_help || state.editing {
        return None;
    }

    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => {
            if let Some(m_area) = hitboxes.menu_area {
                if rect_contains(m_area, mouse.column, mouse.row) {
                    let row = mouse.row.saturating_sub(m_area.y.saturating_add(1)) as usize;
                    if row < SETTINGS_MENU_ITEMS.len() {
                        state.menu_cursor = row;
                        state.model_picker.search_active = false;
                        match row {
                            10 => {
                                state.focus = SettingsFocus::SaveConfirm;
                                state.detail_cursor = 2;
                            }
                            11 => {
                                if state.has_unsaved_changes() {
                                    state.focus = SettingsFocus::ExitConfirm;
                                    state.detail_cursor = 0;
                                } else {
                                    return Some(SettingsExit::NoChanges);
                                }
                            }
                            _ => {
                                state.focus = SettingsFocus::Detail;
                                state.detail_cursor = if row == 0 { 1 } else { 0 };
                            }
                        }
                        return None;
                    }
                }
            }
            if state.menu_cursor == 0
                && matches!(state.focus, SettingsFocus::Menu | SettingsFocus::Detail)
            {
                if let Some(s_area) = hitboxes.model_picker.search_area {
                    if rect_contains(s_area, mouse.column, mouse.row) {
                        state.focus = SettingsFocus::Detail;
                        state.detail_cursor = 0;
                        state.model_picker.search_active = true;
                        return None;
                    }
                }
                for (filtered_idx, row_rect) in &hitboxes.model_picker.row_areas {
                    if rect_contains(*row_rect, mouse.column, mouse.row) {
                        state.focus = SettingsFocus::Detail;
                        state.detail_cursor = 1;
                        state.model_picker.search_active = false;
                        if let Some(model_id) =
                            state.model_picker.select_filtered_row(*filtered_idx)
                        {
                            let _ = state.draft.set("DEFAULT_MODEL", &model_id);
                            state.status_message = Some(format!(
                                "Selected default model: {model_id} (unsaved — choose Save & Apply)"
                            ));
                        }
                        return None;
                    }
                }
            }
            for (detail_idx, row_rect) in &hitboxes.detail_rows {
                if rect_contains(*row_rect, mouse.column, mouse.row) {
                    state.model_picker.search_active = false;
                    match state.focus {
                        SettingsFocus::SaveConfirm => {
                            state.detail_cursor = *detail_idx;
                            return activate_save_confirm(state);
                        }
                        SettingsFocus::ExitConfirm => {
                            state.detail_cursor = *detail_idx;
                            return activate_exit_confirm(state);
                        }
                        SettingsFocus::SaveComplete => {
                            state.detail_cursor = *detail_idx;
                            return activate_save_complete(state);
                        }
                        _ => {
                            state.focus = SettingsFocus::Detail;
                            state.detail_cursor = *detail_idx;
                            activate_settings_detail(state).await;
                            return None;
                        }
                    }
                }
            }
        }
        MouseEventKind::ScrollDown if state.menu_cursor == 0 => {
            state.model_picker.move_down();
        }
        MouseEventKind::ScrollUp if state.menu_cursor == 0 => {
            state.model_picker.move_up();
        }
        _ => {}
    }
    None
}

fn handle_settings_model_search_key(state: &mut SettingsState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            if state.model_picker.search_query.is_empty() {
                state.model_picker.search_active = false;
            } else {
                state.model_picker.clear_search();
            }
        }
        KeyCode::Enter | KeyCode::Down | KeyCode::Tab => {
            state.model_picker.search_active = false;
            state.detail_cursor = 1;
        }
        KeyCode::Backspace => state.model_picker.pop_search_char(),
        KeyCode::Char(c) => state.model_picker.push_search_char(c),
        _ => {}
    }
}

async fn handle_settings_edit_key(state: &mut SettingsState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            state.editing = false;
            state.edit_buffer.clear();
            state.edit_secret = false;
        }
        KeyCode::Backspace => {
            state.edit_buffer.pop();
        }
        KeyCode::Char(c) => {
            state.edit_buffer.push(c);
        }
        KeyCode::Enter => {
            let val = state.edit_buffer.trim().to_string();
            state.editing = false;
            state.edit_buffer.clear();
            state.edit_secret = false;
            commit_settings_edit(state, val).await;
        }
        _ => {}
    }
}

async fn commit_settings_edit(state: &mut SettingsState, val: String) {
    state.error_message = None;
    state.status_message = None;

    match (state.menu_cursor, state.detail_cursor) {
        (0, 5) => {
            if !val.is_empty() {
                let _ = state.draft.set("AGY_BIN", &val);
                let p = PathBuf::from(&val);
                state.cli_probe = probe_antigravity_cli(Some(&p)).await;
                if state.cli_probe.status == AgyCliStatus::Ready
                    && !state.cli_probe.models.is_empty()
                {
                    let ids: Vec<String> = state
                        .cli_probe
                        .models
                        .iter()
                        .map(|m| m.id.clone())
                        .collect();
                    let _ = state.draft.set("AVAILABLE_MODELS", ids.join(","));
                    state.model_picker.set_models(build_settings_picker_models(
                        &state.draft,
                        &state.cli_probe.models,
                    ));
                }
                state.status_message = Some(state.cli_probe.detail.clone());
            }
        }
        (1, 0) => {
            if let Err(err) = validate_telegram_token_format(&val) {
                state.error_message = Some(err);
                return;
            }
            let validated = validate_bot_token(&val).await;
            match validated {
                Ok(id) => {
                    let _ = state.draft.set("TELEGRAM_BOT_TOKEN", &val);
                    state.status_message = Some(format!("Token verified for @{}", id.username));
                }
                Err(err) => state.error_message = Some(format!("getMe failed: {err}")),
            }
        }
        (2, 0) => match parse_allowed_user_ids(&val) {
            Ok(ids) => {
                let joined = ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let _ = state.draft.set("ALLOWED_TELEGRAM_USER_IDS", &joined);
                let _ = state
                    .draft
                    .set("OWNER_TELEGRAM_USER_ID", ids[0].to_string());
                state.status_message = Some(format!(
                    "Authorized {} user(s) — Owner ID: {}",
                    ids.len(),
                    ids[0]
                ));
            }
            Err(err) => state.error_message = Some(err),
        },
        (3, 0) => {
            if !val.is_empty() {
                let _ = state.draft.set("WORKSPACE_DIR", &val);
            }
        }
        (3, 1) => {
            if !val.is_empty() {
                let _ = state.draft.set("ALLOWED_PROJECT_ROOTS", &val);
            }
        }
        (3, 2) => {
            let _ = state.draft.set("EXTRA_DIRS", &val);
        }
        (5, 4) => {
            let normalized =
                CustomApprovalRules::format_csv(&CustomApprovalRules::parse_csv(Some(&val)));
            let _ = state.draft.set("CUSTOM_ALLOW_RULES", &normalized);
            let eff = EffectiveApprovalConfig::from_env(&state.draft);
            if eff.is_valid() {
                state.status_message = Some("Updated Automatically Allowed rules.".to_string());
            } else {
                state.error_message = Some(eff.validation_errors.join(" | "));
            }
        }
        (5, 5) => {
            let normalized =
                CustomApprovalRules::format_csv(&CustomApprovalRules::parse_csv(Some(&val)));
            let _ = state.draft.set("CUSTOM_ASK_RULES", &normalized);
            let eff = EffectiveApprovalConfig::from_env(&state.draft);
            if eff.is_valid() {
                state.status_message = Some("Updated Require Approval rules.".to_string());
            } else {
                state.error_message = Some(eff.validation_errors.join(" | "));
            }
        }
        (5, 6) => {
            let normalized =
                CustomApprovalRules::format_csv(&CustomApprovalRules::parse_csv(Some(&val)));
            let _ = state.draft.set("CUSTOM_DENY_RULES", &normalized);
            let eff = EffectiveApprovalConfig::from_env(&state.draft);
            if eff.is_valid() {
                state.status_message = Some("Updated Blocked Actions rules.".to_string());
            } else {
                state.error_message = Some(eff.validation_errors.join(" | "));
            }
        }
        (5, 11) => {
            let _ = state.draft.set("PROTECTED_SERVICES", &val);
            let eff = EffectiveApprovalConfig::from_env(&state.draft);
            if eff.is_valid() {
                state.status_message = Some(format!(
                    "Protected services updated: {}",
                    if val.is_empty() { "(none)" } else { &val }
                ));
            } else {
                state.error_message = Some(eff.validation_errors.join(" | "));
            }
        }
        (8, 12) if !val.is_empty() => {
            let _ = state.draft.set("DATA_DIR", &val);
        }
        (8, 13) if !val.is_empty() => {
            let _ = state.draft.set("BACKUP_DIR", &val);
        }
        _ => {}
    }
}

async fn handle_settings_key(state: &mut SettingsState, key: KeyEvent) -> Option<SettingsExit> {
    if key.code == KeyCode::Char('?') {
        state.show_help = true;
        return None;
    }

    match state.focus {
        SettingsFocus::Menu => match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                state.menu_cursor = if state.menu_cursor == 0 {
                    SETTINGS_MENU_ITEMS.len() - 1
                } else {
                    state.menu_cursor - 1
                };
                state.detail_cursor = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                state.menu_cursor = (state.menu_cursor + 1) % SETTINGS_MENU_ITEMS.len();
                state.detail_cursor = 0;
            }
            KeyCode::Enter | KeyCode::Right => match state.menu_cursor {
                10 => {
                    state.focus = SettingsFocus::SaveConfirm;
                    state.detail_cursor = 2;
                }
                11 => {
                    if state.has_unsaved_changes() {
                        state.focus = SettingsFocus::ExitConfirm;
                        state.detail_cursor = 0;
                    } else {
                        return Some(SettingsExit::NoChanges);
                    }
                }
                _ => {
                    state.focus = SettingsFocus::Detail;
                    state.detail_cursor = if state.menu_cursor == 0 { 1 } else { 0 };
                }
            },
            KeyCode::Esc | KeyCode::Char('q') => {
                if state.has_unsaved_changes() {
                    state.focus = SettingsFocus::ExitConfirm;
                    state.detail_cursor = 0;
                } else {
                    return Some(SettingsExit::NoChanges);
                }
            }
            KeyCode::Char('d') => {
                state.discard_changes();
            }
            _ => {}
        },
        SettingsFocus::Detail => {
            if state.menu_cursor == 0 && state.detail_cursor == 1 {
                match key.code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        if !state.model_picker.move_up() {
                            state.detail_cursor = 0;
                        }
                        return None;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if !state.model_picker.move_down() {
                            state.detail_cursor = 2;
                        }
                        return None;
                    }
                    KeyCode::PageUp => {
                        state.model_picker.page_up();
                        return None;
                    }
                    KeyCode::PageDown => {
                        state.model_picker.page_down();
                        return None;
                    }
                    KeyCode::Char('/') => {
                        state.detail_cursor = 0;
                        state.model_picker.search_active = true;
                        return None;
                    }
                    KeyCode::Char(' ') | KeyCode::Enter => {
                        if let Some(model_id) = state.model_picker.select_focused() {
                            let _ = state.draft.set("DEFAULT_MODEL", &model_id);
                            state.status_message = Some(format!(
                                "Selected default model: {model_id} (choose Save & Apply to persist)"
                            ));
                        }
                        return None;
                    }
                    _ => {}
                }
            }
            if state.menu_cursor == 0 && state.detail_cursor == 0 && key.code == KeyCode::Char('/')
            {
                state.model_picker.search_active = true;
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Left => {
                    state.focus = SettingsFocus::Menu;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    state.detail_cursor = state.detail_cursor.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    let count = settings_detail_count(state);
                    if state.detail_cursor + 1 < count {
                        state.detail_cursor += 1;
                    }
                }
                KeyCode::Char(' ') | KeyCode::Enter => activate_settings_detail(state).await,
                _ => {}
            }
        }
        SettingsFocus::SaveConfirm => {
            let count = if state.has_unsaved_changes() { 5 } else { 4 };
            match key.code {
                KeyCode::Esc => state.focus = SettingsFocus::Menu,
                KeyCode::Up | KeyCode::Char('k') => {
                    state.detail_cursor = state.detail_cursor.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    if state.detail_cursor + 1 < count {
                        state.detail_cursor += 1;
                    }
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    return activate_save_confirm(state);
                }
                _ => {}
            }
        }
        SettingsFocus::SaveComplete => match key.code {
            KeyCode::Esc => {
                state.focus = SettingsFocus::Menu;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                state.detail_cursor = state.detail_cursor.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                if state.detail_cursor + 1 < 2 {
                    state.detail_cursor += 1;
                }
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                return activate_save_complete(state);
            }
            _ => {}
        },
        SettingsFocus::ExitConfirm => match key.code {
            KeyCode::Esc => state.focus = SettingsFocus::Menu,
            KeyCode::Up | KeyCode::Char('k') => {
                state.detail_cursor = state.detail_cursor.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                if state.detail_cursor + 1 < 3 {
                    state.detail_cursor += 1;
                }
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                return activate_exit_confirm(state);
            }
            _ => {}
        },
    }

    None
}

fn activate_save_confirm(state: &mut SettingsState) -> Option<SettingsExit> {
    match state.detail_cursor {
        0 => {
            state.restart_service_on_apply = true;
            None
        }
        1 => {
            state.restart_service_on_apply = false;
            None
        }
        2 => {
            execute_settings_save(state);
            None
        }
        3 => {
            state.focus = SettingsFocus::Menu;
            None
        }
        4 if state.has_unsaved_changes() => {
            state.discard_changes();
            state.focus = SettingsFocus::Menu;
            None
        }
        _ => None,
    }
}

fn activate_exit_confirm(state: &mut SettingsState) -> Option<SettingsExit> {
    match state.detail_cursor {
        0 => {
            state.focus = SettingsFocus::SaveConfirm;
            state.detail_cursor = 2;
            None
        }
        1 => Some(SettingsExit::Discarded),
        _ => {
            state.focus = SettingsFocus::Menu;
            None
        }
    }
}

fn activate_save_complete(state: &mut SettingsState) -> Option<SettingsExit> {
    if state.detail_cursor == 1 {
        state.focus = SettingsFocus::Menu;
        return None;
    }
    if let Some(summary) = &state.last_save_summary {
        Some(SettingsExit::Saved {
            env_path: summary.env_path.clone(),
            restarted_service: summary.restarted_service,
            backup_dir: summary.backup_dir.clone(),
        })
    } else {
        Some(SettingsExit::NoChanges)
    }
}

fn execute_settings_save(state: &mut SettingsState) {
    let pending_diffs = state.masked_diff();
    let restart = state.restart_service_on_apply
        && state.preflight.systemd_available
        && state.env_path == Path::new(PRODUCTION_ENV_PATH);
    match state.save_and_apply(|_| {
        if restart {
            let reload_ok = StdCommand::new("systemctl")
                .args(["daemon-reload"])
                .status()
                .is_ok_and(|s| s.success());
            if !reload_ok {
                return Err("systemctl daemon-reload failed".to_string());
            }
            let ok = StdCommand::new("systemctl")
                .args(["restart", "televity.service"])
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                return Err("systemctl restart failed".to_string());
            }
            let active = StdCommand::new("systemctl")
                .args(["is-active", "--quiet", "televity.service"])
                .status()
                .is_ok_and(|s| s.success());
            if !active {
                return Err("service health check failed after restart".to_string());
            }
        }
        Ok(())
    }) {
        Ok(backup_dir) => {
            state.last_save_summary = Some(SettingsSaveSummary {
                env_path: state.env_path.clone(),
                restarted_service: restart,
                backup_dir,
                applied_diffs: pending_diffs,
            });
            state.error_message = None;
            state.status_message =
                Some("Settings saved atomically (0600). Press Enter on Done to exit.".to_string());
            state.focus = SettingsFocus::SaveComplete;
            state.detail_cursor = 0;
        }
        Err(err) => {
            state.error_message = Some(err);
            state.focus = SettingsFocus::Menu;
        }
    }
}

fn settings_base_field_count(menu_cursor: usize) -> usize {
    match menu_cursor {
        1 => 2,  // Bot Token(0), Test Connection(1)
        2 => 3,  // Authorized UIDs(0), Private-Chat Enabled(1), Disabled(2)
        3 => 14, // Workspace(0), Roots(1), Extra(2), Policy(3..5), Concurrency(6..9), Timeout(10..13)
        4 => 4,  // Unified Service Account & Root(0..1), Terminal Sandbox(2..3)
        5 => 16, // Policy(0..3), Custom Allow/Ask/Deny(4..6), Protected checkboxes(7..10), Custom Protected(11), TTL(12..15)
        6 => 9,  // Topics(0..1), AutoName(2..3), Persistence(4..5), Retention(6..8)
        7 => 11, // AutoStart(0..1), Restart(2..4), Mem(5..8), HealthCheck(9..10)
        8 => 14, // LogLevel(0..4), BackupPolicy(5..7), BackupRetention(8..11), DataDir(12), BackupDir(13)
        9 => 0,  // Diagnostics info + inline actions
        _ => 0,
    }
}

fn settings_detail_count(state: &SettingsState) -> usize {
    match state.menu_cursor {
        0 => {
            if state.cli_advanced_open {
                7 // Search(0), Model list(1), Back(2), Save(3), Adv toggle(4), AGY_BIN(5), Re-check CLI(6)
            } else {
                5 // Search(0), Model list(1), Back(2), Save(3), Adv toggle(4)
            }
        }
        1..=9 => {
            let base = settings_base_field_count(state.menu_cursor);
            base + if state.has_unsaved_changes() { 3 } else { 2 }
        }
        _ => 0,
    }
}

async fn activate_settings_detail(state: &mut SettingsState) {
    if (1..=9).contains(&state.menu_cursor) {
        let base = settings_base_field_count(state.menu_cursor);
        if state.detail_cursor == base {
            state.focus = SettingsFocus::Menu;
            return;
        }
        if state.detail_cursor == base + 1 {
            state.focus = SettingsFocus::SaveConfirm;
            state.detail_cursor = 2;
            return;
        }
        if state.detail_cursor == base + 2 && state.has_unsaved_changes() {
            state.discard_changes();
            let max_idx = settings_detail_count(state).saturating_sub(1);
            if state.detail_cursor > max_idx {
                state.detail_cursor = max_idx;
            }
            return;
        }
    }

    match (state.menu_cursor, state.detail_cursor) {
        (0, 0) => state.model_picker.search_active = true,
        (0, 2) => state.focus = SettingsFocus::Menu,
        (0, 3) => {
            state.focus = SettingsFocus::SaveConfirm;
            state.detail_cursor = 2;
        }
        (0, 4) => {
            state.cli_advanced_open = !state.cli_advanced_open;
            let max_idx = settings_detail_count(state).saturating_sub(1);
            if state.detail_cursor > max_idx {
                state.detail_cursor = max_idx;
            }
        }
        (0, 5) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state.draft.get("AGY_BIN").unwrap_or("").to_string();
        }
        (0, 6) => {
            let custom = state.draft.get("AGY_BIN").map(PathBuf::from);
            state.cli_probe = probe_antigravity_cli(custom.as_deref()).await;
            if state.cli_probe.status == AgyCliStatus::Ready && !state.cli_probe.models.is_empty() {
                state.model_picker.set_models(build_settings_picker_models(
                    &state.draft,
                    &state.cli_probe.models,
                ));
            }
            state.status_message = Some(state.cli_probe.detail.clone());
        }
        (1, 0) => {
            state.editing = true;
            state.edit_secret = true;
            state.edit_buffer.clear();
        }
        (1, 1) => {
            state.error_message = None;
            state.status_message = None;
            match state.draft.get("TELEGRAM_BOT_TOKEN").map(str::to_string) {
                Some(tok) => {
                    let res = validate_bot_token(&tok).await;
                    match res {
                        Ok(id) => {
                            state.status_message = Some(format!(
                                "Connection OK: @{} ({})",
                                id.username, id.first_name
                            ));
                        }
                        Err(err) => {
                            state.error_message = Some(format!("Connection test failed: {err}"));
                        }
                    }
                }
                None => state.error_message = Some("Configure a Bot Token first.".to_string()),
            }
        }
        (2, 0) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state
                .draft
                .get("ALLOWED_TELEGRAM_USER_IDS")
                .unwrap_or("")
                .to_string();
        }
        (2, 1) => {
            let _ = state.draft.set_bool("PRIVATE_CHAT_ONLY", true);
        }
        (2, 2) => {
            let _ = state.draft.set_bool("PRIVATE_CHAT_ONLY", false);
        }
        (3, 0) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state.draft.get("WORKSPACE_DIR").unwrap_or("").to_string();
        }
        (3, 1) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state
                .draft
                .get("ALLOWED_PROJECT_ROOTS")
                .unwrap_or("/")
                .to_string();
        }
        (3, 2) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state.draft.get("EXTRA_DIRS").unwrap_or("").to_string();
        }
        (3, d @ 3..=5) => {
            let (val, _, _) = WORKDIR_POLICY_OPTIONS[d - 3];
            let _ = state.draft.set("WORKDIR_POLICY", val);
        }
        (3, d @ 6..=9) => {
            let (val, _) = CONCURRENCY_OPTIONS[d - 6];
            let _ = state.draft.set("MAX_CONCURRENT_TASKS", val);
        }
        (3, d @ 10..=13) => {
            let (val, _) = CLI_TIMEOUT_OPTIONS[d - 10];
            let _ = state.draft.set("TASK_TIMEOUT_SECS", val);
        }
        (4, 0) => {
            let _ = state.draft.set("SERVICE_USER", "televity");
            let _ = state.draft.set_bool("ALLOW_ROOT", false);
            let _ = state.draft.set_bool("ADMIN_USE_SUDO", true);
            state.error_message = None;
        }
        (4, 1) => {
            let _ = state.draft.set("SERVICE_USER", "root");
            let _ = state.draft.set_bool("ALLOW_ROOT", true);
            let _ = state.draft.set_bool("ADMIN_USE_SUDO", false);
            state.error_message = None;
        }
        (4, 2) => {
            let _ = state.draft.set_bool("AGY_TERMINAL_SANDBOX", true);
            let eff = EffectiveExecutionConfig::from_env(&state.draft);
            state.error_message = if eff.is_valid() {
                None
            } else {
                Some(eff.validation_errors.join(" | "))
            };
        }
        (4, 3) => {
            let _ = state.draft.set_bool("AGY_TERMINAL_SANDBOX", false);
            let eff = EffectiveExecutionConfig::from_env(&state.draft);
            state.error_message = if eff.is_valid() {
                None
            } else {
                Some(eff.validation_errors.join(" | "))
            };
        }
        (5, d @ 0..=3) => {
            let (val, _, _) = APPROVAL_POLICY_OPTIONS[d];
            let mode = ApprovalPolicyMode::from_env_or_default(Some(val));
            state.draft.set_permission_mode(mode);
            if mode.is_yolo() {
                state.status_message = Some(
                    "YOLO — No Approval selected (terminal sandbox disabled). Grants broad unattended execution under active OS service privileges."
                        .to_string(),
                );
            }
            let eff = EffectiveApprovalConfig::from_env(&state.draft);
            state.error_message = if eff.is_valid() {
                None
            } else {
                Some(eff.validation_errors.join(" | "))
            };
        }
        (5, 4) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state
                .draft
                .get("CUSTOM_ALLOW_RULES")
                .unwrap_or("")
                .to_string();
        }
        (5, 5) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state
                .draft
                .get("CUSTOM_ASK_RULES")
                .unwrap_or("")
                .to_string();
        }
        (5, 6) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state
                .draft
                .get("CUSTOM_DENY_RULES")
                .unwrap_or("")
                .to_string();
        }
        (5, d @ 7..=10) => {
            let (svc, _) = PROTECTED_SERVICE_PRESETS[d - 7];
            let next = toggle_csv_item(state.draft.get("PROTECTED_SERVICES"), svc);
            let _ = state.draft.set("PROTECTED_SERVICES", next);
            let eff = EffectiveApprovalConfig::from_env(&state.draft);
            state.error_message = if eff.is_valid() {
                None
            } else {
                Some(eff.validation_errors.join(" | "))
            };
        }
        (5, 11) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state
                .draft
                .get("PROTECTED_SERVICES")
                .unwrap_or("")
                .to_string();
        }
        (5, d @ 12..=15) => {
            let (ttl, _) = APPROVAL_TTL_OPTIONS[d - 12];
            let _ = state.draft.set("APPROVAL_TTL_SECS", ttl);
        }
        (6, 0) => {
            let _ = state.draft.set_bool("TOPICS_ENABLED", true);
        }
        (6, 1) => {
            let _ = state.draft.set_bool("TOPICS_ENABLED", false);
        }
        (6, 2) => {
            let _ = state.draft.set_bool("TOPIC_AUTO_NAME", true);
        }
        (6, 3) => {
            let _ = state.draft.set_bool("TOPIC_AUTO_NAME", false);
        }
        (6, 4) => {
            let _ = state.draft.set_bool("SESSION_PERSISTENCE", true);
        }
        (6, 5) => {
            let _ = state.draft.set_bool("SESSION_PERSISTENCE", false);
        }
        (6, d @ 6..=8) => {
            let (val, _, _) = SESSION_RETENTION_OPTIONS[d - 6];
            let _ = state.draft.set("SESSION_HISTORY_RETENTION", val);
        }
        (7, 0) => {
            let _ = state.draft.set_bool("SYSTEMD_AUTO_START", true);
        }
        (7, 1) => {
            let _ = state.draft.set_bool("SYSTEMD_AUTO_START", false);
        }
        (7, d @ 2..=4) => {
            let (val, _, _) = RESTART_POLICY_OPTIONS[d - 2];
            let _ = state.draft.set("SYSTEMD_RESTART_POLICY", val);
        }
        (7, d @ 5..=8) => {
            let (val, _) = MEMORY_LIMIT_OPTIONS[d - 5];
            let _ = state.draft.set("SYSTEMD_MEMORY_LIMIT", val);
        }
        (7, 9) => {
            let _ = state.draft.set_bool("SERVICE_HEALTH_CHECK", true);
        }
        (7, 10) => {
            let _ = state.draft.set_bool("SERVICE_HEALTH_CHECK", false);
        }
        (8, d @ 0..=4) => {
            let (lvl, _, _) = LOG_LEVEL_OPTIONS[d];
            let _ = state.draft.set("RUST_LOG", format_rust_log_for_level(lvl));
        }
        (8, d @ 5..=7) => {
            let (pol, _, _) = BACKUP_POLICY_OPTIONS[d - 5];
            let _ = state.draft.set("BACKUP_POLICY", pol);
        }
        (8, d @ 8..=11) => {
            let (ret, _) = BACKUP_RETENTION_OPTIONS[d - 8];
            let _ = state.draft.set("BACKUP_RETENTION", ret);
        }
        (8, 12) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state.draft.get("DATA_DIR").unwrap_or("").to_string();
        }
        (8, 13) => {
            state.editing = true;
            state.edit_secret = false;
            state.edit_buffer = state
                .draft
                .get("BACKUP_DIR")
                .unwrap_or(DEFAULT_BACKUP_DIR)
                .to_string();
        }
        _ => {}
    }
}

pub fn draw_settings(
    frame: &mut Frame<'_>,
    state: &SettingsState,
    theme: &TuiTheme,
) -> SettingsHitboxes {
    // Single-column layout; keep the large banner visible across Settings views when the terminal fits
    let col = content_column(frame.area(), 94);
    let banner = (col.height >= 24 && col.width >= 29)
        .then(|| render_branding_banner_lines(col.width.saturating_sub(2) as usize, theme.cap));
    let header_h: u16 = banner.as_ref().map_or(1, |lines| lines.len() as u16 + 2);
    let footer_h: u16 = 1;
    let avail_h = col.height.saturating_sub(header_h + footer_h).max(8);

    let desired_panel_h: u16 = match state.focus {
        SettingsFocus::Menu => (SETTINGS_MENU_ITEMS.len() as u16).saturating_add(2),
        SettingsFocus::Detail if state.menu_cursor == 0 => {
            if state.cli_advanced_open {
                23
            } else {
                20
            }
        }
        _ => {
            let (preview_lines, _, _) = build_settings_detail_lines(state, true, theme);
            (preview_lines.len() as u16).saturating_add(3).max(10)
        }
    };
    let panel_h = desired_panel_h.min(avail_h).max(8.min(avail_h));

    let vchunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_h),
            Constraint::Length(panel_h),
            Constraint::Length(footer_h),
            Constraint::Min(0),
        ])
        .split(col);

    if let Some(lines) = banner {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(theme.border));
        frame.render_widget(Paragraph::new(lines).block(block), vchunks[0]);
    } else {
        let hdr_section = match state.focus {
            SettingsFocus::Menu => "Televity Settings",
            SettingsFocus::SaveConfirm => "Settings — Save & Apply",
            SettingsFocus::SaveComplete => "Settings — Saved",
            SettingsFocus::ExitConfirm => "Settings — Unsaved Changes",
            SettingsFocus::Detail => SETTINGS_MENU_ITEMS
                .get(state.menu_cursor)
                .copied()
                .unwrap_or("Settings"),
        };
        let badge_owned = if state.has_unsaved_changes() {
            format!("[UNSAVED: {}]", state.masked_diff().len())
        } else {
            String::new()
        };
        let badge = (!badge_owned.is_empty()).then_some(badge_owned.as_str());
        render_compact_header(frame, vchunks[0], hdr_section, badge, theme);
    }

    let mut hitboxes = SettingsHitboxes::default();

    if state.focus == SettingsFocus::Menu {
        // Focused single-column menu view — no second competing panel!
        hitboxes.menu_area = Some(vchunks[1]);
        let unsaved_n = state.masked_diff().len();
        let menu_items: Vec<ListItem<'static>> = SETTINGS_MENU_ITEMS
            .iter()
            .enumerate()
            .map(|(i, label)| {
                let text = if i == 10 && unsaved_n > 0 {
                    format!(" {label}  ({unsaved_n} unsaved)")
                } else {
                    format!(" {label}")
                };
                ListItem::new(text)
            })
            .collect();
        let mut menu_state = ListState::default();
        menu_state.select(Some(state.menu_cursor));
        let menu_title = " Settings ";
        let mut menu_block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.telegram))
            .title(Span::styled(menu_title, theme.title_style()));
        let version_label = format!(" v{} ", env!("CARGO_PKG_VERSION"));
        let inner_w = vchunks[1].width.saturating_sub(2) as usize;
        let inner_h = vchunks[1].height.saturating_sub(2) as usize;
        let ver_w = version_label.len();
        if inner_w >= ver_w + 2 {
            let center_start = (inner_w - ver_w) / 2;
            if UnicodeWidthStr::width(menu_title) < center_start {
                menu_block = menu_block.title_top(
                    Line::from(Span::styled(version_label, theme.muted_style()))
                        .alignment(Alignment::Center),
                );
            }
        }
        if menu_items.len() > inner_h {
            let scroll_hint = format!(" ↑/↓ {}/{} ", state.menu_cursor + 1, menu_items.len());
            menu_block = menu_block.title_bottom(
                Line::from(Span::styled(scroll_hint, theme.muted_style()))
                    .alignment(Alignment::Right),
            );
        }
        let menu = List::new(menu_items)
            .block(menu_block)
            .highlight_style(theme.selected_style())
            .highlight_symbol("❯ ");
        frame.render_stateful_widget(menu, vchunks[1], &mut menu_state);
    } else {
        // Focused single-column category / confirmation / completion view
        draw_settings_detail_panel(frame, vchunks[1], state, theme, &mut hitboxes);
    }

    let hint = match state.focus {
        SettingsFocus::Menu => {
            if state.has_unsaved_changes() {
                "↑/↓ Move  ·  Enter Open  ·  d Discard  ·  Esc Exit  ·  Ctrl+C Cancel"
            } else {
                "↑/↓ Move  ·  Enter Open  ·  Esc Exit  ·  Ctrl+C Cancel"
            }
        }
        SettingsFocus::Detail => {
            "↑/↓ Move  ·  Enter Select/Edit  ·  Space Multi-Select  ·  Esc Back to Menu"
        }
        SettingsFocus::SaveConfirm | SettingsFocus::ExitConfirm | SettingsFocus::SaveComplete => {
            "↑/↓ Move  ·  Enter Confirm  ·  Esc Back to Menu"
        }
    };
    render_cli_hint_footer(
        frame,
        vchunks[2],
        state.error_message.as_deref(),
        state.status_message.as_deref(),
        hint,
        theme,
    );

    if state.show_help {
        render_help_modal(
            frame,
            "Settings Manager Controls",
            &[
                "↑ / ↓           : Move highlight through categories or options",
                "Enter           : Open category, select option, edit field, or confirm",
                "Space           : Check/uncheck multiple-selection items",
                "Esc / ←         : Return to category menu (prompts if unsaved changes exist)",
                "Ctrl+C          : Exit safely without writing changes",
                "",
                "All changes stay in draft until you select Save & Apply.",
                "Secrets are always masked in diffs and written atomically with 0600.",
            ],
            theme,
        );
    }

    hitboxes
}

fn push_settings_row(
    lines: &mut Vec<Line<'static>>,
    map: &mut Vec<(usize, usize)>,
    focused_line: &mut Option<usize>,
    detail_idx: usize,
    is_focused: bool,
    line: Line<'static>,
) {
    let idx = lines.len();
    if is_focused {
        *focused_line = Some(idx);
    }
    map.push((detail_idx, idx));
    lines.push(line);
}

fn settings_radio_line(
    focused: bool,
    selected: bool,
    label: &str,
    theme: &TuiTheme,
) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    let mark = if selected { "●" } else { "○" };
    let style = if focused {
        theme.selected_style()
    } else if selected {
        theme.ok_style()
    } else {
        Style::default()
    };
    Line::from(Span::styled(format!("{prefix}{mark} {label}"), style))
}

fn settings_checkbox_line(
    focused: bool,
    checked: bool,
    label: &str,
    theme: &TuiTheme,
) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    let mark = if checked { "[x]" } else { "[ ]" };
    let style = if focused {
        theme.selected_style()
    } else {
        Style::default()
    };
    Line::from(Span::styled(format!("{prefix}{mark} {label}"), style))
}

fn settings_field_line(focused: bool, label: &str, val: &str, theme: &TuiTheme) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    let style = if focused {
        theme.selected_style()
    } else {
        Style::default()
    };
    if val.is_empty() {
        Line::from(Span::styled(format!("{prefix}{label}"), style))
    } else {
        Line::from(Span::styled(format!("{prefix}{label}: {val}"), style))
    }
}

fn settings_action_line(
    focused: bool,
    label: &str,
    base_style: Style,
    theme: &TuiTheme,
) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    let style = if focused {
        theme.selected_style()
    } else {
        base_style
    };
    Line::from(Span::styled(format!("{prefix}{label}"), style))
}

fn build_settings_detail_lines(
    state: &SettingsState,
    active: bool,
    theme: &TuiTheme,
) -> (Vec<Line<'static>>, Vec<(usize, usize)>, Option<usize>) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut map: Vec<(usize, usize)> = Vec::new();
    let mut focused_line: Option<usize> = None;

    match state.focus {
        SettingsFocus::SaveConfirm => {
            let diffs = state.masked_diff();
            let save_label = "Save & Apply →";
            lines.push(Line::from(format!(
                "Target config: {}",
                state.env_path.display()
            )));
            lines.push(Line::from(format!(
                "Automatic backup dir: {}",
                state.backup_root.display()
            )));
            lines.push(Line::from(""));
            if diffs.is_empty() {
                lines.push(Line::from("No configuration changes detected."));
            } else {
                lines.push(Line::from(Span::styled(
                    format!("Pending Changes ({}):", diffs.len()),
                    theme.title_style(),
                )));
                for d in &diffs {
                    lines.push(Line::from(format!("  • {}", d.format_line())));
                }
            }
            let eff_exec = EffectiveExecutionConfig::from_env(&state.draft);
            if eff_exec.approval_policy.is_yolo() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "! YOLO Warning: Unattended CLI execution active (--dangerously-skip-permissions; sandbox disabled) under active OS service privileges.",
                    theme.warn_style(),
                )));
            }
            let sync_reqs =
                eff_exec.systemd_sync_requirements(state.original.get("SERVICE_USER"), false);
            if !sync_reqs.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "! Action Required — Service Account Changed (systemd & ownership sync):",
                    theme.warn_style(),
                )));
                for req in sync_reqs {
                    lines.push(Line::from(Span::styled(
                        format!("  • {req}"),
                        theme.warn_style(),
                    )));
                }
            }
            let val_errs = state.draft.validate_for_apply();
            if !val_errs.is_empty() {
                lines.push(Line::from(""));
                for err in val_errs {
                    lines.push(Line::from(Span::styled(
                        format!("  × Failed — {err}"),
                        theme.err_style(),
                    )));
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Restart televity.service after saving:",
                theme.title_style(),
            )));
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                0,
                state.detail_cursor == 0,
                settings_radio_line(
                    state.detail_cursor == 0,
                    state.restart_service_on_apply,
                    "Yes — Restart and verify service after saving",
                    theme,
                ),
            );
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                1,
                state.detail_cursor == 1,
                settings_radio_line(
                    state.detail_cursor == 1,
                    !state.restart_service_on_apply,
                    "No — Save configuration only without restarting",
                    theme,
                ),
            );
            lines.push(Line::from(""));
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                2,
                state.detail_cursor == 2,
                settings_action_line(
                    state.detail_cursor == 2,
                    save_label,
                    theme.ok_style(),
                    theme,
                ),
            );
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                3,
                state.detail_cursor == 3,
                settings_action_line(
                    state.detail_cursor == 3,
                    "← Back to Menu",
                    theme.muted_style(),
                    theme,
                ),
            );
            if state.has_unsaved_changes() {
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    4,
                    state.detail_cursor == 4,
                    settings_action_line(
                        state.detail_cursor == 4,
                        "Discard Changes",
                        theme.warn_style(),
                        theme,
                    ),
                );
            }
        }
        SettingsFocus::SaveComplete => {
            if let Some(summary) = &state.last_save_summary {
                lines.push(Line::from(Span::styled(
                    "✓ Settings saved and applied!",
                    theme.ok_style(),
                )));
                lines.push(Line::from(""));
                lines.push(Line::from(format!(
                    "Target Config  : {} (atomic 0600)",
                    summary.env_path.display()
                )));
                let backup_str = match &summary.backup_dir {
                    Some(d) => d.display().to_string(),
                    None => "(none)".to_string(),
                };
                lines.push(Line::from(format!("Backup Snapshot: {backup_str}")));
                let svc_str = if summary.restarted_service {
                    "televity.service -> restarted & active"
                } else {
                    "not restarted"
                };
                lines.push(Line::from(format!("Service Status : {svc_str}")));
                lines.push(Line::from(""));
                if summary.applied_diffs.is_empty() {
                    lines.push(Line::from("Applied Changes: (no diff — values unchanged)"));
                } else {
                    lines.push(Line::from(Span::styled(
                        format!("Applied Changes ({}):", summary.applied_diffs.len()),
                        theme.title_style(),
                    )));
                    for d in &summary.applied_diffs {
                        lines.push(Line::from(format!("  • {}", d.format_line())));
                    }
                }
            }
            lines.push(Line::from(""));
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                0,
                state.detail_cursor == 0,
                settings_action_line(
                    state.detail_cursor == 0,
                    "Done (Exit Settings Manager)",
                    theme.ok_style(),
                    theme,
                ),
            );
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                1,
                state.detail_cursor == 1,
                settings_action_line(
                    state.detail_cursor == 1,
                    "← Back to Settings Menu",
                    theme.muted_style(),
                    theme,
                ),
            );
        }
        SettingsFocus::ExitConfirm => {
            let save_label = "Save & Apply →";
            lines.push(Line::from(Span::styled(
                "You have unsaved configuration changes!",
                theme.warn_style(),
            )));
            lines.push(Line::from(""));
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                0,
                state.detail_cursor == 0,
                settings_action_line(
                    state.detail_cursor == 0,
                    save_label,
                    theme.ok_style(),
                    theme,
                ),
            );
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                1,
                state.detail_cursor == 1,
                settings_action_line(
                    state.detail_cursor == 1,
                    "Discard Changes & Exit",
                    theme.warn_style(),
                    theme,
                ),
            );
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                2,
                state.detail_cursor == 2,
                settings_action_line(
                    state.detail_cursor == 2,
                    "← Back to Menu",
                    theme.muted_style(),
                    theme,
                ),
            );
        }
        _ => match state.menu_cursor {
            1 => {
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    0,
                    active && state.detail_cursor == 0,
                    settings_field_line(
                        active && state.detail_cursor == 0,
                        "Bot Token",
                        &mask_telegram_token(state.draft.get("TELEGRAM_BOT_TOKEN")),
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    1,
                    active && state.detail_cursor == 1,
                    settings_action_line(
                        active && state.detail_cursor == 1,
                        "Test Bot Connection",
                        theme.title_style(),
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Token is always masked, validated via Telegram API, and never logged.",
                    theme.muted_style(),
                )));
            }
            2 => {
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    0,
                    active && state.detail_cursor == 0,
                    settings_field_line(
                        active && state.detail_cursor == 0,
                        "Authorized Telegram User IDs",
                        state
                            .draft
                            .get("ALLOWED_TELEGRAM_USER_IDS")
                            .unwrap_or("(unset)"),
                        theme,
                    ),
                );
                let owner_id = state
                    .draft
                    .get("ALLOWED_TELEGRAM_USER_IDS")
                    .and_then(|u| parse_allowed_user_ids(u).ok())
                    .map(|ids| ids[0].to_string())
                    .or_else(|| {
                        state
                            .draft
                            .get("OWNER_TELEGRAM_USER_ID")
                            .map(ToString::to_string)
                    })
                    .unwrap_or_else(|| "(unset)".to_string());
                lines.push(Line::from(Span::styled(
                    format!("  Owner ID (first ID): {owner_id} — approves sensitive actions"),
                    theme.muted_style(),
                )));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Private Chat Only:",
                    theme.title_style(),
                )));
                let pco = state.draft.get_bool("PRIVATE_CHAT_ONLY", true);
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    1,
                    active && state.detail_cursor == 1,
                    settings_radio_line(
                        active && state.detail_cursor == 1,
                        pco,
                        "Enabled — Allow only private 1-on-1 chats (recommended)",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    2,
                    active && state.detail_cursor == 2,
                    settings_radio_line(
                        active && state.detail_cursor == 2,
                        !pco,
                        "Disabled — Allow configured group chats",
                        theme,
                    ),
                );
            }
            3 => {
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    0,
                    active && state.detail_cursor == 0,
                    settings_field_line(
                        active && state.detail_cursor == 0,
                        "Default Workspace",
                        state.draft.get("WORKSPACE_DIR").unwrap_or("-"),
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    1,
                    active && state.detail_cursor == 1,
                    settings_field_line(
                        active && state.detail_cursor == 1,
                        "Allowed Project Roots",
                        state.draft.get("ALLOWED_PROJECT_ROOTS").unwrap_or("/"),
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    2,
                    active && state.detail_cursor == 2,
                    settings_field_line(
                        active && state.detail_cursor == 2,
                        "Extra Directories",
                        state.draft.get("EXTRA_DIRS").unwrap_or("(none)"),
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Working Directory Policy:",
                    theme.title_style(),
                )));
                let cur_wdp = state
                    .draft
                    .get("WORKDIR_POLICY")
                    .unwrap_or("workspace_and_roots");
                for (offset, (val, label, desc)) in WORKDIR_POLICY_OPTIONS.iter().enumerate() {
                    let idx = 3 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_wdp == *val,
                            &format!("{label} — {desc}"),
                            theme,
                        ),
                    );
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Max Concurrent Tasks:",
                    theme.title_style(),
                )));
                let cur_conc = state.draft.get("MAX_CONCURRENT_TASKS").unwrap_or("2");
                for (offset, (val, desc)) in CONCURRENCY_OPTIONS.iter().enumerate() {
                    let idx = 6 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_conc == *val,
                            desc,
                            theme,
                        ),
                    );
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "CLI Timeout:",
                    theme.title_style(),
                )));
                let cur_to = state.draft.get("TASK_TIMEOUT_SECS").unwrap_or("0");
                for (offset, (val, desc)) in CLI_TIMEOUT_OPTIONS.iter().enumerate() {
                    let idx = 10 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_to == *val,
                            desc,
                            theme,
                        ),
                    );
                }
            }
            4 => {
                let eff = EffectiveExecutionConfig::from_env(&state.draft);
                lines.push(Line::from(Span::styled(
                    "Service Account & Root Access:",
                    theme.title_style(),
                )));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    0,
                    active && state.detail_cursor == 0,
                    settings_radio_line(
                        active && state.detail_cursor == 0,
                        !eff.allow_root && eff.service_user != "root",
                        "televity (Non-root) — Dedicated non-root account, root access disabled",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    1,
                    active && state.detail_cursor == 1,
                    settings_radio_line(
                        active && state.detail_cursor == 1,
                        eff.allow_root && eff.service_user == "root",
                        "root (VPS Administrator) — Root systemd account, root access enabled",
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Terminal Sandbox (independent of approval policy):",
                    theme.title_style(),
                )));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    2,
                    active && state.detail_cursor == 2,
                    settings_radio_line(
                        active && state.detail_cursor == 2,
                        eff.sandbox.is_enabled(),
                        "Enabled — CLI runs with --mode auto & enableTerminalSandbox=true",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    3,
                    active && state.detail_cursor == 3,
                    settings_radio_line(
                        active && state.detail_cursor == 3,
                        !eff.sandbox.is_enabled(),
                        "Disabled — Direct execution (no --sandbox, no --mode auto)",
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Effective Configuration Preview:",
                    theme.title_style(),
                )));
                lines.push(Line::from(format!(
                    "  Service Account          : {}",
                    eff.service_account_label()
                )));
                lines.push(Line::from(format!(
                    "  Effective Root Privileges: {}",
                    eff.effective_root_label()
                )));
                lines.push(Line::from(format!(
                    "  Terminal Sandbox         : {}",
                    eff.sandbox_label()
                )));
                lines.push(Line::from(format!(
                    "  Permission Mode          : {}",
                    eff.approval_policy.label()
                )));
                if eff.approval_policy.is_yolo() {
                    lines.push(Line::from(Span::styled(
                        "  ! YOLO Warning: Broad unattended execution under active OS service account privileges.",
                        theme.warn_style(),
                    )));
                }
                if !eff.is_valid() {
                    for err in &eff.validation_errors {
                        lines.push(Line::from(Span::styled(
                            format!("  × Failed — {err}"),
                            theme.err_style(),
                        )));
                    }
                }
                for req in eff.systemd_sync_requirements(state.original.get("SERVICE_USER"), false)
                {
                    lines.push(Line::from(Span::styled(
                        format!("  ! {req}"),
                        theme.warn_style(),
                    )));
                }
            }
            5 => {
                let eff = EffectiveApprovalConfig::from_env(&state.draft);
                lines.push(Line::from(Span::styled(
                    "Approval Policy:",
                    theme.title_style(),
                )));
                let cur_pol = eff.policy.as_str();
                for (i, (val, label, desc)) in APPROVAL_POLICY_OPTIONS.iter().enumerate() {
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        i,
                        active && state.detail_cursor == i,
                        settings_radio_line(
                            active && state.detail_cursor == i,
                            cur_pol == *val,
                            &format!("{label} — {desc}"),
                            theme,
                        ),
                    );
                }
                if eff.policy.is_yolo() {
                    lines.push(Line::from(Span::styled(
                        "  ! Warning: YOLO grants broad unattended execution under active OS service account privileges (terminal sandbox disabled).",
                        theme.warn_style(),
                    )));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    if eff.policy == ApprovalPolicyMode::Custom {
                        "Custom Rules (active — comma-separated commands, no wildcards):"
                    } else {
                        "Custom Rules (active when Custom Rules policy is selected):"
                    },
                    theme.title_style(),
                )));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    4,
                    active && state.detail_cursor == 4,
                    settings_field_line(
                        active && state.detail_cursor == 4,
                        "Automatically Allowed",
                        state.draft.get("CUSTOM_ALLOW_RULES").unwrap_or("(none)"),
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    5,
                    active && state.detail_cursor == 5,
                    settings_field_line(
                        active && state.detail_cursor == 5,
                        "Require Approval",
                        state.draft.get("CUSTOM_ASK_RULES").unwrap_or("(none)"),
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    6,
                    active && state.detail_cursor == 6,
                    settings_field_line(
                        active && state.detail_cursor == 6,
                        "Blocked Actions",
                        state.draft.get("CUSTOM_DENY_RULES").unwrap_or("(none)"),
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Protected Services (selected services cannot be modified by the agent):",
                    theme.title_style(),
                )));
                let cur_prot = state.draft.get("PROTECTED_SERVICES");
                for (offset, (svc, desc)) in PROTECTED_SERVICE_PRESETS.iter().enumerate() {
                    let idx = 7 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_checkbox_line(
                            active && state.detail_cursor == idx,
                            csv_contains(cur_prot, svc),
                            &format!("{svc} — {desc}"),
                            theme,
                        ),
                    );
                }
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    11,
                    active && state.detail_cursor == 11,
                    settings_field_line(
                        active && state.detail_cursor == 11,
                        "Custom Protected Services (comma-separated, e.g. nginx,postgres)",
                        cur_prot.unwrap_or(""),
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Approval Timeout:",
                    theme.title_style(),
                )));
                let cur_ttl = state.draft.get("APPROVAL_TTL_SECS").unwrap_or("120");
                for (offset, (ttl, desc)) in APPROVAL_TTL_OPTIONS.iter().enumerate() {
                    let idx = 12 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_ttl == *ttl,
                            desc,
                            theme,
                        ),
                    );
                }
                if !eff.is_valid() {
                    lines.push(Line::from(""));
                    for err in &eff.validation_errors {
                        lines.push(Line::from(Span::styled(
                            format!("  × Failed — {err}"),
                            theme.err_style(),
                        )));
                    }
                }
            }
            6 => {
                let topics = state.draft.get_bool("TOPICS_ENABLED", true);
                let auto_name = state.draft.get_bool("TOPIC_AUTO_NAME", true);
                let persist = state.draft.get_bool("SESSION_PERSISTENCE", true);
                lines.push(Line::from(Span::styled(
                    "Telegram Topics:",
                    theme.title_style(),
                )));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    0,
                    active && state.detail_cursor == 0,
                    settings_radio_line(
                        active && state.detail_cursor == 0,
                        topics,
                        "Enabled — 1 Topic = 1 Independent Session",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    1,
                    active && state.detail_cursor == 1,
                    settings_radio_line(
                        active && state.detail_cursor == 1,
                        !topics,
                        "Disabled — Single shared private chat session",
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Auto Topic Naming:",
                    theme.title_style(),
                )));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    2,
                    active && state.detail_cursor == 2,
                    settings_radio_line(
                        active && state.detail_cursor == 2,
                        auto_name,
                        "Enabled — Auto-name topics (preserves /rename)",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    3,
                    active && state.detail_cursor == 3,
                    settings_radio_line(
                        active && state.detail_cursor == 3,
                        !auto_name,
                        "Disabled — Keep default Telegram topic names",
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Session Persistence:",
                    theme.title_style(),
                )));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    4,
                    active && state.detail_cursor == 4,
                    settings_radio_line(
                        active && state.detail_cursor == 4,
                        persist,
                        "Enabled — Persist sessions across restarts",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    5,
                    active && state.detail_cursor == 5,
                    settings_radio_line(
                        active && state.detail_cursor == 5,
                        !persist,
                        "Disabled — Ephemeral sessions only",
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Session History Retention:",
                    theme.title_style(),
                )));
                let cur_ret = state
                    .draft
                    .get("SESSION_HISTORY_RETENTION")
                    .unwrap_or("keep_all");
                for (offset, (val, label, desc)) in SESSION_RETENTION_OPTIONS.iter().enumerate() {
                    let idx = 6 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_ret == *val,
                            &format!("{label} — {desc}"),
                            theme,
                        ),
                    );
                }
            }
            7 => {
                let auto_start = state.draft.get_bool("SYSTEMD_AUTO_START", true);
                lines.push(Line::from(Span::styled(
                    "Auto-Start on Boot:",
                    theme.title_style(),
                )));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    0,
                    active && state.detail_cursor == 0,
                    settings_radio_line(
                        active && state.detail_cursor == 0,
                        auto_start,
                        "Enabled — Start automatically on VPS boot",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    1,
                    active && state.detail_cursor == 1,
                    settings_radio_line(
                        active && state.detail_cursor == 1,
                        !auto_start,
                        "Disabled — Start manually only",
                        theme,
                    ),
                );
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Restart Policy:",
                    theme.title_style(),
                )));
                let cur_rp = state
                    .draft
                    .get("SYSTEMD_RESTART_POLICY")
                    .unwrap_or("on-failure");
                for (offset, (val, label, desc)) in RESTART_POLICY_OPTIONS.iter().enumerate() {
                    let idx = 2 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_rp == *val,
                            &format!("{label} — {desc}"),
                            theme,
                        ),
                    );
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Memory Limit:",
                    theme.title_style(),
                )));
                let cur_mem = state.draft.get("SYSTEMD_MEMORY_LIMIT").unwrap_or("1G");
                for (offset, (val, desc)) in MEMORY_LIMIT_OPTIONS.iter().enumerate() {
                    let idx = 5 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_mem == *val,
                            desc,
                            theme,
                        ),
                    );
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Service Health Check & Auto-Rollback:",
                    theme.title_style(),
                )));
                let health_on = state.draft.get_bool("SERVICE_HEALTH_CHECK", true);
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    9,
                    active && state.detail_cursor == 9,
                    settings_radio_line(
                        active && state.detail_cursor == 9,
                        health_on,
                        "Enabled — Verify service readiness and rollback on error",
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    10,
                    active && state.detail_cursor == 10,
                    settings_radio_line(
                        active && state.detail_cursor == 10,
                        !health_on,
                        "Disabled — Skip post-restart health check",
                        theme,
                    ),
                );
            }
            8 => {
                lines.push(Line::from(Span::styled(
                    "Logging Level:",
                    theme.title_style(),
                )));
                let cur_lvl = parse_log_level(state.draft.get("RUST_LOG"));
                for (idx, (key, label, desc)) in LOG_LEVEL_OPTIONS.iter().enumerate() {
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_lvl == *key,
                            &format!("{label} — {desc}"),
                            theme,
                        ),
                    );
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Automatic Backup Policy:",
                    theme.title_style(),
                )));
                let cur_bp = state.draft.get("BACKUP_POLICY").unwrap_or("auto");
                for (offset, (val, label, desc)) in BACKUP_POLICY_OPTIONS.iter().enumerate() {
                    let idx = 5 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_bp == *val,
                            &format!("{label} — {desc}"),
                            theme,
                        ),
                    );
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Backup Retention:",
                    theme.title_style(),
                )));
                let cur_bret = state.draft.get("BACKUP_RETENTION").unwrap_or("10");
                for (offset, (val, desc)) in BACKUP_RETENTION_OPTIONS.iter().enumerate() {
                    let idx = 8 + offset;
                    push_settings_row(
                        &mut lines,
                        &mut map,
                        &mut focused_line,
                        idx,
                        active && state.detail_cursor == idx,
                        settings_radio_line(
                            active && state.detail_cursor == idx,
                            cur_bret == *val,
                            desc,
                            theme,
                        ),
                    );
                }
                lines.push(Line::from(""));
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    12,
                    active && state.detail_cursor == 12,
                    settings_field_line(
                        active && state.detail_cursor == 12,
                        "Data Directory",
                        state.draft.get("DATA_DIR").unwrap_or("-"),
                        theme,
                    ),
                );
                push_settings_row(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    13,
                    active && state.detail_cursor == 13,
                    settings_field_line(
                        active && state.detail_cursor == 13,
                        "Backup Directory",
                        state.draft.get("BACKUP_DIR").unwrap_or(DEFAULT_BACKUP_DIR),
                        theme,
                    ),
                );
            }
            9 => {
                lines.push(Line::from(format!(
                    "Distro: {} ({})",
                    state.preflight.distro, state.preflight.arch
                )));
                lines.push(Line::from(format!(
                    "RAM: {} | Disk: {}",
                    state.preflight.ram_summary, state.preflight.disk_summary
                )));
                lines.push(Line::from(format!(
                    "Systemd: {} | Service active: {}",
                    state.preflight.systemd_available, state.preflight.service_active
                )));
                lines.push(Line::from(format!("CLI: {}", state.cli_probe.detail)));
            }
            10 => {
                lines.push(Line::from(
                    "Press Enter to review configuration diffs and apply changes.",
                ));
            }
            _ => {
                lines.push(Line::from("Press Enter to exit Settings Manager."));
            }
        },
    }

    // Inline CLI navigation actions immediately below content for Menus 1..=9
    if matches!(state.focus, SettingsFocus::Menu | SettingsFocus::Detail)
        && (1..=9).contains(&state.menu_cursor)
    {
        let base = settings_base_field_count(state.menu_cursor);
        let save_label = if state.has_unsaved_changes() {
            format!("Save & Apply ({}) →", state.masked_diff().len())
        } else {
            "Save & Apply →".to_string()
        };
        lines.push(Line::from(""));
        push_settings_row(
            &mut lines,
            &mut map,
            &mut focused_line,
            base,
            active && state.detail_cursor == base,
            settings_action_line(
                active && state.detail_cursor == base,
                "← Back to Menu",
                theme.muted_style(),
                theme,
            ),
        );
        push_settings_row(
            &mut lines,
            &mut map,
            &mut focused_line,
            base + 1,
            active && state.detail_cursor == base + 1,
            settings_action_line(
                active && state.detail_cursor == base + 1,
                &save_label,
                theme.ok_style(),
                theme,
            ),
        );
        if state.has_unsaved_changes() {
            push_settings_row(
                &mut lines,
                &mut map,
                &mut focused_line,
                base + 2,
                active && state.detail_cursor == base + 2,
                settings_action_line(
                    active && state.detail_cursor == base + 2,
                    "Discard Changes",
                    theme.warn_style(),
                    theme,
                ),
            );
        }
    }

    if state.editing {
        let shown = if state.edit_secret {
            mask_secret_input(&state.edit_buffer)
        } else {
            state.edit_buffer.clone()
        };
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Edit > ", theme.title_style()),
            Span::raw(format!("{shown}_")),
            Span::styled("  (Enter commit, Esc cancel)", theme.muted_style()),
        ]));
    }

    (lines, map, focused_line)
}

fn draw_settings_detail_panel(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &SettingsState,
    theme: &TuiTheme,
    hitboxes: &mut SettingsHitboxes,
) {
    let title = match state.focus {
        SettingsFocus::SaveConfirm => " Save & Apply — Configuration Diff ",
        SettingsFocus::SaveComplete => " Save & Apply Complete ",
        SettingsFocus::ExitConfirm => " Unsaved Changes Warning ",
        _ => SETTINGS_MENU_ITEMS
            .get(state.menu_cursor)
            .copied()
            .unwrap_or("Settings"),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if state.focus != SettingsFocus::Menu {
            theme.telegram
        } else {
            theme.border
        }))
        .title(Span::styled(format!(" {title} "), theme.title_style()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let active = state.focus == SettingsFocus::Detail;

    // Menu 0 (CLI & Models) renders the shared full scrollable Model Picker directly
    if !matches!(
        state.focus,
        SettingsFocus::SaveConfirm | SettingsFocus::SaveComplete | SettingsFocus::ExitConfirm
    ) && state.menu_cursor == 0
    {
        let bottom_rows: u16 =
            4 + if state.cli_advanced_open { 2 } else { 0 } + if state.editing { 1 } else { 0 };
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(6), Constraint::Length(bottom_rows)])
            .split(inner);
        hitboxes.model_picker = render_model_picker(
            frame,
            split[0],
            &state.model_picker,
            active && state.detail_cursor == 0,
            active && state.detail_cursor == 1,
            theme,
        );
        let mut bottom: Vec<Line<'static>> = Vec::new();
        let mut bmap: Vec<(usize, usize)> = Vec::new();
        let mut bfocus: Option<usize> = None;
        bottom.push(Line::from(Span::styled(
            format!("CLI Status: {}", state.cli_probe.detail),
            if state.cli_probe.status == AgyCliStatus::Ready {
                theme.ok_style()
            } else {
                theme.warn_style()
            },
        )));
        push_settings_row(
            &mut bottom,
            &mut bmap,
            &mut bfocus,
            2,
            active && state.detail_cursor == 2,
            settings_action_line(
                active && state.detail_cursor == 2,
                "← Back to Menu",
                theme.muted_style(),
                theme,
            ),
        );
        let save_label = if state.has_unsaved_changes() {
            format!("Save & Apply ({}) →", state.masked_diff().len())
        } else {
            "Save & Apply →".to_string()
        };
        push_settings_row(
            &mut bottom,
            &mut bmap,
            &mut bfocus,
            3,
            active && state.detail_cursor == 3,
            settings_action_line(
                active && state.detail_cursor == 3,
                &save_label,
                theme.ok_style(),
                theme,
            ),
        );
        let adv_lbl = if state.cli_advanced_open {
            "▾ Advanced Settings: Custom CLI Binary Path"
        } else {
            "▸ Advanced Settings: Custom CLI Binary Path"
        };
        push_settings_row(
            &mut bottom,
            &mut bmap,
            &mut bfocus,
            4,
            active && state.detail_cursor == 4,
            settings_action_line(
                active && state.detail_cursor == 4,
                adv_lbl,
                theme.muted_style(),
                theme,
            ),
        );
        if state.cli_advanced_open {
            push_settings_row(
                &mut bottom,
                &mut bmap,
                &mut bfocus,
                5,
                active && state.detail_cursor == 5,
                settings_field_line(
                    active && state.detail_cursor == 5,
                    "  CLI Binary Path",
                    state.draft.get("AGY_BIN").unwrap_or("-"),
                    theme,
                ),
            );
            push_settings_row(
                &mut bottom,
                &mut bmap,
                &mut bfocus,
                6,
                active && state.detail_cursor == 6,
                settings_action_line(
                    active && state.detail_cursor == 6,
                    "  Re-check Antigravity CLI",
                    theme.title_style(),
                    theme,
                ),
            );
        }
        if state.editing {
            bottom.push(Line::from(vec![
                Span::styled("Edit > ", theme.title_style()),
                Span::raw(format!("{}_", state.edit_buffer)),
                Span::styled("  (Enter commit, Esc cancel)", theme.muted_style()),
            ]));
        }
        for (detail_idx, line_idx) in &bmap {
            if *line_idx < split[1].height as usize {
                hitboxes.detail_rows.push((
                    *detail_idx,
                    Rect {
                        x: split[1].x,
                        y: split[1].y.saturating_add(*line_idx as u16),
                        width: split[1].width,
                        height: 1,
                    },
                ));
            }
        }
        frame.render_widget(Paragraph::new(bottom).wrap(Wrap { trim: false }), split[1]);
        return;
    }

    let (lines, map, focused_line) = build_settings_detail_lines(state, active, theme);
    let vp_h = inner.height as usize;
    let (total_vis, focused_vis, vis_offsets) =
        compute_wrapped_layout(&lines, inner.width, focused_line);
    let scroll_y = compute_scroll_offset(focused_vis, total_vis, vp_h);
    for (detail_idx, line_idx) in &map {
        let vis_y = vis_offsets.get(*line_idx).copied().unwrap_or(*line_idx);
        if vis_y >= scroll_y as usize && vis_y < (scroll_y as usize) + vp_h {
            let rel_y = (vis_y - scroll_y as usize) as u16;
            hitboxes.detail_rows.push((
                *detail_idx,
                Rect {
                    x: inner.x,
                    y: inner.y.saturating_add(rel_y),
                    width: inner.width,
                    height: 1,
                },
            ));
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll_y, 0)),
        inner,
    );
}

fn resolve_backup_root_with_env_file(
    backup_override: Option<&Path>,
    env_path: Option<&Path>,
) -> PathBuf {
    if backup_override.is_some()
        || std::env::var("BACKUP_DIR")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    {
        return resolve_backup_root(backup_override);
    }
    if let Some(path) = env_path {
        if let Ok((cfg, true)) = EnvConfigFile::load_if_exists(path) {
            if let Some(dir) = cfg
                .get("BACKUP_DIR")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return PathBuf::from(dir);
            }
        }
    }
    resolve_backup_root(None)
}

/// Print verified list of snapshots for `televity backups`.
pub fn run_backups_list_cli(backup_override: Option<&Path>) -> bool {
    let env_path = resolve_default_env_path(None);
    let root = resolve_backup_root_with_env_file(backup_override, Some(&env_path));
    println!("Televity — Backups ({})", root.display());
    println!("────────────────────────────────────────────────────────────────");
    match list_snapshots(&root) {
        Ok(snaps) if snaps.is_empty() => {
            println!("No backup snapshots found in {}.", root.display());
            true
        }
        Ok(snaps) => {
            for (idx, snap) in snaps.iter().enumerate() {
                let verify = verify_snapshot_checksums(&snap.dir);
                let sha_badge = match verify {
                    Ok(v) if v.is_ok() => format!("SHA256 OK ({} files)", v.verified_files),
                    Ok(v) => format!("CORRUPTED ({} error(s))", v.failures.len()),
                    Err(_) => "SHA256 MISSING".to_string(),
                };
                let prot = if snap.metadata.protected {
                    " [PROTECTED]"
                } else {
                    ""
                };
                println!(
                    "{}. {} (v{}){prot}\n   ID: {} | Created: {} | {}",
                    idx + 1,
                    snap.metadata.label,
                    snap.metadata.app_version,
                    snap.metadata.id,
                    snap.metadata.created_at,
                    sha_badge
                );
            }
            println!("\nRun `televity rollback` to inspect diffs or restore a snapshot safely.");
            true
        }
        Err(err) => {
            eprintln!("Failed reading backups in {}: {err}", root.display());
            false
        }
    }
}

/// Interactive Rollback TUI (`televity rollback`).
/// Delegates live binary/config restoration to the external `televity-rollback-helper`
/// so a running binary never overwrites itself in-place, and keeps session restore strictly opt-in.
pub fn run_rollback_interactive(
    backup_override: Option<&Path>,
    env_override: Option<&Path>,
    snapshot_id: Option<&str>,
    dry_run: bool,
) -> io::Result<bool> {
    let env_path = resolve_default_env_path(env_override);
    let backup_root = resolve_backup_root_with_env_file(backup_override, Some(&env_path));
    let snaps = list_snapshots(&backup_root).map_err(|e| io::Error::other(e.to_string()))?;

    if snaps.is_empty() {
        eprintln!("No backup snapshots found in {}.", backup_root.display());
        return Ok(false);
    }

    // If `--snapshot <id>` was specified explicitly (or stdout is not a TTY), display plan & guide safely.
    if let Some(target_id) = snapshot_id {
        let Some(entry) = snaps.iter().find(|s| s.metadata.id == target_id) else {
            eprintln!(
                "Snapshot '{target_id}' not found in {}.",
                backup_root.display()
            );
            return Ok(false);
        };
        let verify =
            verify_snapshot_checksums(&entry.dir).map_err(|e| io::Error::other(e.to_string()))?;
        if !verify.is_ok() {
            eprintln!(
                "SHA-256 verification failed: {}",
                verify.failures.join("; ")
            );
            return Ok(false);
        }
        let diff =
            diff_snapshot_against_current(entry, &env_path, Path::new("/usr/local/bin/televity"));
        print_rollback_summary(entry, &diff, dry_run);
        return Ok(true);
    }

    let theme = TuiTheme::detect();
    let mut tui = TuiTerminal::enter()?;
    let mut cursor = 0usize;
    let mut restore_binaries = true;
    let mut restore_config = true;
    let mut restore_sessions = false;
    let mut status_msg: Option<String> = None;

    loop {
        let selected = &snaps[cursor];
        let diff = diff_snapshot_against_current(
            selected,
            &env_path,
            Path::new("/usr/local/bin/televity"),
        );
        let verify_ok = verify_snapshot_checksums(&selected.dir)
            .map(|v| v.is_ok())
            .unwrap_or(false);

        tui.terminal.draw(|f| {
            let area = f.area();
            let v = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(12), Constraint::Length(3)])
                .split(area);
            let h = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
                .split(v[0]);

            let items: Vec<ListItem<'static>> = snaps
                .iter()
                .map(|s| {
                    let tag = if s.metadata.protected { " ★" } else { "" };
                    ListItem::new(format!(" {}{tag} (v{})", s.metadata.label, s.metadata.app_version))
                })
                .collect();
            let mut st = ListState::default();
            st.select(Some(cursor));
            let list = List::new(items)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(theme.telegram))
                        .title(Span::styled(" Available Snapshots ", theme.title_style())),
                )
                .highlight_style(theme.selected_style())
                .highlight_symbol("▸");
            f.render_stateful_widget(list, h[0], &mut st);

            let mut detail = vec![
                Line::from(format!("Snapshot ID : {}", selected.metadata.id)),
                Line::from(format!("Created     : {}", selected.metadata.created_at)),
                Line::from(format!(
                    "Version     : {} (current: {})",
                    diff.snapshot_version, diff.current_version
                )),
                Line::from(vec![
                    Span::raw("SHA-256     : "),
                    Span::styled(
                        if verify_ok { "VERIFIED OK" } else { "FAILED" },
                        if verify_ok {
                            theme.ok_style()
                        } else {
                            theme.err_style()
                        },
                    ),
                ]),
                Line::from(""),
                Line::from(format!(
                    "[b] {} Restore Binaries",
                    if restore_binaries { "[x]" } else { "[ ]" }
                )),
                Line::from(format!(
                    "[c] {} Restore Configuration",
                    if restore_config { "[x]" } else { "[ ]" }
                )),
                Line::from(Span::styled(
                    format!(
                        "[s] {} Restore Session Data (SEPARATE OPT-IN — overwrites newer history!)",
                        if restore_sessions { "[x]" } else { "[ ]" }
                    ),
                    if restore_sessions {
                        theme.err_style()
                    } else {
                        theme.muted_style()
                    },
                )),
                Line::from(""),
                Line::from(Span::styled("Masked Config Diff:", theme.title_style())),
            ];
            if diff.config_diffs.is_empty() {
                detail.push(Line::from("  (identical or unavailable)"));
            } else {
                for d in diff.config_diffs.iter().take(6) {
                    detail.push(Line::from(format!("  • {}", d.format_line())));
                }
            }
            detail.push(Line::from(""));
            detail.push(Line::from(Span::styled(
                "Press Enter to launch safe external rollback helper (or 'm' for manual SSH steps).",
                theme.title_style(),
            )));

            let right = Paragraph::new(detail)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(theme.border))
                        .title(Span::styled(" Rollback Preview & Options ", theme.title_style())),
                )
                .wrap(Wrap { trim: false });
            f.render_widget(right, h[1]);

            let foot_text = status_msg.clone().unwrap_or_else(|| {
                "↑/↓: Select Snapshot | b/c/s: Toggle Restore Targets | Enter: Execute Rollback | Esc/q: Exit".to_string()
            });
            let footer = Paragraph::new(foot_text).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme.border)),
            );
            f.render_widget(footer, v[1]);
        })?;

        if !event::poll(Duration::from_millis(120))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Ok(true);
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(true),
            KeyCode::Up | KeyCode::Char('k') => {
                cursor = if cursor == 0 {
                    snaps.len() - 1
                } else {
                    cursor - 1
                };
            }
            KeyCode::Down | KeyCode::Char('j') => {
                cursor = (cursor + 1) % snaps.len();
            }
            KeyCode::Char('b') => restore_binaries = !restore_binaries,
            KeyCode::Char('c') => restore_config = !restore_config,
            KeyCode::Char('s') => restore_sessions = !restore_sessions,
            KeyCode::Char('m') => {
                drop(tui);
                println!("{}", render_manual_ssh_restore_guide(&snaps[cursor].dir));
                return Ok(true);
            }
            KeyCode::Enter => {
                if !verify_ok {
                    status_msg = Some("ABORTED: Snapshot SHA-256 verification failed.".to_string());
                    continue;
                }
                let snap_dir = snaps[cursor].dir.clone();
                let args = build_external_rollback_helper_args(
                    &snap_dir,
                    &backup_root,
                    restore_binaries,
                    restore_config,
                    restore_sessions,
                    !dry_run,
                );
                drop(tui);
                if dry_run {
                    println!("DRY RUN — external helper command:");
                    println!("  {DEFAULT_ROLLBACK_HELPER_BIN} {}", args.join(" "));
                    println!("\n{}", render_manual_ssh_restore_guide(&snap_dir));
                    return Ok(true);
                }
                let helper = Path::new(DEFAULT_ROLLBACK_HELPER_BIN);
                if helper.exists() {
                    let st = StdCommand::new(helper).args(&args).status()?;
                    return Ok(st.success());
                } else {
                    println!(
                        "External rollback helper '{}' is not installed yet.\nUse the manual SSH steps below:\n\n{}",
                        helper.display(),
                        render_manual_ssh_restore_guide(&snap_dir)
                    );
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
}

fn print_rollback_summary(entry: &SnapshotEntry, diff: &SnapshotDiff, dry_run: bool) {
    println!("Snapshot: {} ({})", entry.metadata.label, entry.metadata.id);
    println!(
        "Version : {} -> current {}",
        diff.snapshot_version, diff.current_version
    );
    println!(
        "Config diff (secrets masked): {} change(s)",
        diff.config_diffs.len()
    );
    for d in &diff.config_diffs {
        println!("  • {}", d.format_line());
    }
    if dry_run {
        println!("\n[DRY RUN] No files or services were modified.");
    }
    println!("\n{}", render_manual_ssh_restore_guide(&entry.dir));
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn settings_tracks_unsaved_changes_masks_diff_and_supports_discard() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");
        let backup_root = tmp.path().join("backups");

        let mut init = EnvConfigFile::default();
        init.set(
            "TELEGRAM_BOT_TOKEN",
            "123456789:OLD_SECRET_BOT_TOKEN_1234567890123",
        )
        .unwrap();
        init.set("ALLOWED_TELEGRAM_USER_IDS", "100000001").unwrap();
        init.set("DEFAULT_MODEL", "gemini-4-carbon-medium").unwrap();
        init.set("WORKSPACE_DIR", "/root/src").unwrap();
        init.save_atomic(&env_path).unwrap();

        let mut st = SettingsState::load(Some(&env_path), Some(&backup_root)).await;
        assert!(!st.has_unsaved_changes());

        st.draft.set("DEFAULT_MODEL", "gemini-4-neon-high").unwrap();
        st.draft
            .set(
                "TELEGRAM_BOT_TOKEN",
                "987654321:NEW_SECRET_BOT_TOKEN_1234567890123",
            )
            .unwrap();
        assert!(st.has_unsaved_changes());

        let diff = st.masked_diff();
        let joined = diff
            .iter()
            .map(ConfigDiffEntry::format_line)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("DEFAULT_MODEL"));
        assert!(joined.contains("REDACTED"));
        assert!(!joined.contains("OLD_SECRET_BOT_TOKEN"));
        assert!(!joined.contains("NEW_SECRET_BOT_TOKEN"));

        st.discard_changes();
        assert!(!st.has_unsaved_changes());
        assert_eq!(
            st.draft.get("DEFAULT_MODEL"),
            Some("gemini-4-carbon-medium")
        );
    }
}
