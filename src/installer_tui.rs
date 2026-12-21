use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::Duration;

use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::agy::AgyModelInfo;
use crate::approval::{
    mandatory_deny_conflict_reason, normalize_and_validate_rule, ApprovalPolicyMode,
    CustomApprovalRules,
};
use crate::backup::{apply_env_with_backup_and_rollback, resolve_backup_root};
use crate::config::{is_running_as_root, DEFAULT_AVAILABLE_MODELS};
use crate::env_store::{
    mask_telegram_token, parse_allowed_user_ids, resolve_default_env_path,
    validate_telegram_token_format, EffectiveApprovalConfig, EffectiveExecutionConfig,
    EnvConfigFile, DEFAULT_BACKUP_DIR, PRODUCTION_ENV_PATH,
};
use crate::preflight::{
    probe_antigravity_cli, run_system_preflight, AgyCliProbeReport, AgyCliStatus, CheckStatus,
    SystemPreflightReport,
};
use crate::telegram_api::{
    generate_pairing_code, validate_bot_token, wait_for_owner_pairing, TelegramBotIdentity,
};
use crate::tui_common::{
    compute_scroll_offset, compute_wrapped_layout, content_column, csv_contains,
    format_rust_log_for_level, mask_secret_input, parse_log_level, rect_contains,
    render_branding_banner_lines, render_cli_hint_footer, render_compact_header, render_help_modal,
    render_model_picker, render_scrollable_guide_modal, render_selector_modal,
    render_step_progress, toggle_csv_item, ModelPickerHitboxes, ModelPickerState,
    SelectorModalHitboxes, SelectorModalState, SelectorOption, TuiTerminal, TuiTheme,
    APPROVAL_POLICY_OPTIONS, APPROVAL_TTL_OPTIONS, BACKUP_POLICY_OPTIONS, BACKUP_RETENTION_OPTIONS,
    CLI_TIMEOUT_OPTIONS, CONCURRENCY_OPTIONS, LOG_LEVEL_OPTIONS, MEMORY_LIMIT_OPTIONS,
    PROTECTED_SERVICE_PRESETS, RESTART_POLICY_OPTIONS, SESSION_RETENTION_OPTIONS,
    WORKDIR_POLICY_OPTIONS,
};

pub const TOTAL_WIZARD_STEPS: usize = 10;
pub const QUICK_WIZARD_STEPS: usize = 5;
const MAX_CONTENT_WIDTH: u16 = 94;

pub const OFFICIAL_CLI_INSTALL_CMD: &str =
    "curl -fsSL https://antigravity.google/cli/install.sh | bash";
pub const OFFICIAL_CLI_DOCS_URL: &str = "https://antigravity.google/docs/getting-started/";
pub const OFFICIAL_CLI_LOGIN_HEADLESS_CMD: &str = "agy login --no-browser";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardStep {
    AgyCli = 1,
    TelegramBot = 2,
    OwnerWhitelist = 3,
    WorkspaceModel = 4,
    DirectoriesRuntime = 5,
    ExecutionMode = 6,
    ApprovalPolicy = 7,
    TopicsSessions = 8,
    SystemdRuntime = 9,
    ReviewInstall = 10,
}

impl WizardStep {
    pub fn number(self) -> usize {
        self as usize
    }

    pub fn title(self) -> &'static str {
        match self {
            WizardStep::AgyCli => "System & Antigravity CLI",
            WizardStep::TelegramBot => "Telegram Bot Connection",
            WizardStep::OwnerWhitelist => "Owner & Whitelist",
            WizardStep::WorkspaceModel => "AI Model & Workspace",
            WizardStep::DirectoriesRuntime => "Directories & Runtime",
            WizardStep::ExecutionMode => "Root & Terminal Sandbox",
            WizardStep::ApprovalPolicy => "Approval & Permissions",
            WizardStep::TopicsSessions => "Telegram Topics & Sessions",
            WizardStep::SystemdRuntime => "Systemd, Logging & Backups",
            WizardStep::ReviewInstall => "Review & Install",
        }
    }

    pub fn quick_title(self) -> &'static str {
        match self {
            WizardStep::AgyCli => "Antigravity CLI",
            WizardStep::TelegramBot => "Telegram Bot",
            WizardStep::WorkspaceModel => "AI Model & Workspace",
            WizardStep::ExecutionMode => "Execution Mode",
            WizardStep::ReviewInstall => "Review & Install",
            other => other.title(),
        }
    }

    pub fn next(self) -> Option<Self> {
        match self {
            WizardStep::AgyCli => Some(WizardStep::TelegramBot),
            WizardStep::TelegramBot => Some(WizardStep::OwnerWhitelist),
            WizardStep::OwnerWhitelist => Some(WizardStep::WorkspaceModel),
            WizardStep::WorkspaceModel => Some(WizardStep::DirectoriesRuntime),
            WizardStep::DirectoriesRuntime => Some(WizardStep::ExecutionMode),
            WizardStep::ExecutionMode => Some(WizardStep::ApprovalPolicy),
            WizardStep::ApprovalPolicy => Some(WizardStep::TopicsSessions),
            WizardStep::TopicsSessions => Some(WizardStep::SystemdRuntime),
            WizardStep::SystemdRuntime => Some(WizardStep::ReviewInstall),
            WizardStep::ReviewInstall => None,
        }
    }

    pub fn prev(self) -> Option<Self> {
        match self {
            WizardStep::AgyCli => None,
            WizardStep::TelegramBot => Some(WizardStep::AgyCli),
            WizardStep::OwnerWhitelist => Some(WizardStep::TelegramBot),
            WizardStep::WorkspaceModel => Some(WizardStep::OwnerWhitelist),
            WizardStep::DirectoriesRuntime => Some(WizardStep::WorkspaceModel),
            WizardStep::ExecutionMode => Some(WizardStep::DirectoriesRuntime),
            WizardStep::ApprovalPolicy => Some(WizardStep::ExecutionMode),
            WizardStep::TopicsSessions => Some(WizardStep::ApprovalPolicy),
            WizardStep::SystemdRuntime => Some(WizardStep::TopicsSessions),
            WizardStep::ReviewInstall => Some(WizardStep::SystemdRuntime),
        }
    }

    pub fn from_number(n: usize) -> Option<Self> {
        match n {
            1 => Some(WizardStep::AgyCli),
            2 => Some(WizardStep::TelegramBot),
            3 => Some(WizardStep::OwnerWhitelist),
            4 => Some(WizardStep::WorkspaceModel),
            5 => Some(WizardStep::DirectoriesRuntime),
            6 => Some(WizardStep::ExecutionMode),
            7 => Some(WizardStep::ApprovalPolicy),
            8 => Some(WizardStep::TopicsSessions),
            9 => Some(WizardStep::SystemdRuntime),
            10 => Some(WizardStep::ReviewInstall),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionModePreset {
    Sandboxed,
    RootVpsAdmin,
    Yolo,
    Custom,
}

impl ExecutionModePreset {
    pub fn label(self) -> &'static str {
        match self {
            ExecutionModePreset::Sandboxed => {
                "Sandboxed — Terminal sandbox enabled, minimal privilege, sensitive action approvals"
            }
            ExecutionModePreset::RootVpsAdmin => {
                "VPS Administrator — Explicit root access, terminal sandbox off, active approvals"
            }
            ExecutionModePreset::Yolo => {
                "YOLO — No Approval — Run Antigravity without routine tool approval prompts. Terminal sandbox is disabled."
            }
            ExecutionModePreset::Custom => {
                "Custom Configuration — Configure Root Access, Sandbox & Permission Mode individually"
            }
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            ExecutionModePreset::Sandboxed => "Sandboxed",
            ExecutionModePreset::RootVpsAdmin => "VPS Administrator",
            ExecutionModePreset::Yolo => "YOLO — No Approval",
            ExecutionModePreset::Custom => "Custom Configuration",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMode {
    Quick,
    Advanced,
}

impl SetupMode {
    pub fn label(self) -> &'static str {
        match self {
            SetupMode::Quick => "Quick Setup — Recommended (5 guided steps)",
            SetupMode::Advanced => "Advanced Setup — Full Configuration (10 steps)",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            SetupMode::Quick => "Quick Setup",
            SetupMode::Advanced => "Advanced Setup",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliInfoModal {
    InstallGuide,
    LoginGuide,
    Diagnostics,
    ExecutionDetails,
    ApprovalDetails,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutionAction {
    PresetSandboxed,
    PresetVpsAdmin,
    PresetYolo,
    PresetCustom,
    AccountNonRoot,
    AccountRoot,
    SandboxEnabled,
    SandboxDisabled,
    QuickApprovalBalanced,
    QuickApprovalStrict,
    QuickApprovalCustom,
    QuickApprovalYolo,
    Continue,
    Back,
    ViewDetails,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomRuleBucket {
    Allow,
    Ask,
    Deny,
}

impl CustomRuleBucket {
    fn env_key(self) -> &'static str {
        match self {
            Self::Allow => "CUSTOM_ALLOW_RULES",
            Self::Ask => "CUSTOM_ASK_RULES",
            Self::Deny => "CUSTOM_DENY_RULES",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Allow => "Automatically Allowed",
            Self::Ask => "Require Approval",
            Self::Deny => "Blocked Actions",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuleEditTarget {
    Add(CustomRuleBucket),
    Edit {
        bucket: CustomRuleBucket,
        index: usize,
    },
    ProtectedServices,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ApprovalAction {
    PolicyBalanced,
    PolicyStrict,
    PolicyCustom,
    PolicyYolo,
    RuleEntry {
        bucket: CustomRuleBucket,
        index: usize,
        rule: String,
    },
    AddRule(CustomRuleBucket),
    ToggleProtectedSection,
    ProtectedPreset(usize),
    EditCustomProtectedServices,
    ToggleTimeoutSection,
    TimeoutOption(usize),
    Continue,
    Back,
    ViewDetails,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliAction {
    Continue,
    Recheck,
    InstallGuide,
    LoginGuide,
    RetryDetection,
    RetryAuth,
    Diagnostics,
    ToggleAdvanced,
    SpecifyPath,
    Back,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TelegramAction {
    BotToken,
    AuthorizedUids,
    TestConnection,
    OwnerPairing,
    Continue,
    Back,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReviewAction {
    InstallOrApply,
    SaveOnly,
    EditSection,
    Back,
    Cancel,
}

fn cli_actions_for_state(state: &WizardState) -> Vec<CliAction> {
    match state.cli_probe.status {
        AgyCliStatus::Ready => {
            let mut out = vec![CliAction::Continue, CliAction::Recheck, CliAction::Back];
            if state.setup_mode == SetupMode::Advanced {
                out.push(CliAction::ToggleAdvanced);
                if state.cli_advanced_open {
                    out.push(CliAction::SpecifyPath);
                }
            }
            out
        }
        AgyCliStatus::MissingBinary | AgyCliStatus::NotExecutable => {
            let mut out = vec![
                CliAction::InstallGuide,
                CliAction::RetryDetection,
                CliAction::Back,
                CliAction::ToggleAdvanced,
            ];
            if state.cli_advanced_open {
                out.push(CliAction::SpecifyPath);
            }
            out
        }
        AgyCliStatus::NotAuthenticated => {
            vec![CliAction::LoginGuide, CliAction::RetryAuth, CliAction::Back]
        }
        AgyCliStatus::ExecutionError(_) => {
            let mut out = vec![
                CliAction::RetryDetection,
                CliAction::Diagnostics,
                CliAction::Back,
                CliAction::ToggleAdvanced,
            ];
            if state.cli_advanced_open {
                out.push(CliAction::SpecifyPath);
            }
            out
        }
    }
}

fn telegram_actions_for_state(state: &WizardState) -> Vec<TelegramAction> {
    let tok_valid = state
        .draft
        .get("TELEGRAM_BOT_TOKEN")
        .is_some_and(|t| validate_telegram_token_format(t).is_ok());
    if state.setup_mode == SetupMode::Quick {
        let uid_ok = state
            .draft
            .get("ALLOWED_TELEGRAM_USER_IDS")
            .is_some_and(|u| parse_allowed_user_ids(u).is_ok());
        let mut out = vec![TelegramAction::BotToken, TelegramAction::AuthorizedUids];
        if tok_valid {
            out.push(TelegramAction::OwnerPairing);
        }
        if tok_valid && uid_ok {
            out.push(TelegramAction::Continue);
        }
        out.push(TelegramAction::Back);
        out
    } else {
        let mut out = vec![TelegramAction::BotToken];
        if tok_valid {
            out.push(TelegramAction::TestConnection);
            out.push(TelegramAction::Continue);
        }
        out.push(TelegramAction::Back);
        out
    }
}

fn execution_actions_for_state(state: &WizardState) -> Vec<ExecutionAction> {
    let valid = EffectiveExecutionConfig::from_env(&state.draft).is_valid();
    let mut out = vec![
        ExecutionAction::PresetSandboxed,
        ExecutionAction::PresetVpsAdmin,
        ExecutionAction::PresetYolo,
        ExecutionAction::PresetCustom,
    ];
    if state.setup_mode == SetupMode::Quick {
        if state.execution_custom_open {
            out.extend([
                ExecutionAction::AccountNonRoot,
                ExecutionAction::AccountRoot,
                ExecutionAction::SandboxEnabled,
                ExecutionAction::SandboxDisabled,
                ExecutionAction::QuickApprovalBalanced,
                ExecutionAction::QuickApprovalStrict,
                ExecutionAction::QuickApprovalCustom,
                ExecutionAction::QuickApprovalYolo,
            ]);
            if valid {
                out.push(ExecutionAction::Continue);
            }
            out.push(ExecutionAction::Back);
        } else {
            out.push(ExecutionAction::Back);
        }
    } else {
        if state.execution_custom_open {
            out.extend([
                ExecutionAction::AccountNonRoot,
                ExecutionAction::AccountRoot,
                ExecutionAction::SandboxEnabled,
                ExecutionAction::SandboxDisabled,
            ]);
        }
        if valid {
            out.push(ExecutionAction::Continue);
        }
        out.push(ExecutionAction::Back);
        out.push(ExecutionAction::ViewDetails);
    }
    out
}

fn approval_actions_for_state(state: &WizardState) -> Vec<ApprovalAction> {
    let eff = EffectiveApprovalConfig::from_env(&state.draft);
    let mut out = vec![
        ApprovalAction::PolicyBalanced,
        ApprovalAction::PolicyStrict,
        ApprovalAction::PolicyCustom,
        ApprovalAction::PolicyYolo,
    ];
    if eff.policy == ApprovalPolicyMode::Custom {
        for (bucket, rules) in [
            (CustomRuleBucket::Allow, &eff.custom_rules.allow),
            (CustomRuleBucket::Ask, &eff.custom_rules.ask),
            (CustomRuleBucket::Deny, &eff.custom_rules.deny),
        ] {
            for (idx, rule) in rules.iter().enumerate() {
                out.push(ApprovalAction::RuleEntry {
                    bucket,
                    index: idx,
                    rule: rule.clone(),
                });
            }
            out.push(ApprovalAction::AddRule(bucket));
        }
    }
    out.push(ApprovalAction::ToggleProtectedSection);
    if state.approval_protected_open {
        for i in 0..PROTECTED_SERVICE_PRESETS.len() {
            out.push(ApprovalAction::ProtectedPreset(i));
        }
        out.push(ApprovalAction::EditCustomProtectedServices);
    }
    out.push(ApprovalAction::ToggleTimeoutSection);
    if state.approval_timeout_open {
        for i in 0..APPROVAL_TTL_OPTIONS.len() {
            out.push(ApprovalAction::TimeoutOption(i));
        }
    }
    if eff.is_valid() {
        out.push(ApprovalAction::Continue);
    }
    out.push(ApprovalAction::Back);
    out.push(ApprovalAction::ViewDetails);
    out
}

fn review_actions_for_state(state: &WizardState) -> Vec<ReviewAction> {
    let valid = state.validate_current_step().is_ok();
    if state.setup_mode == SetupMode::Quick {
        let mut out = Vec::new();
        if valid {
            out.push(ReviewAction::InstallOrApply);
        }
        out.push(ReviewAction::Back);
        out.push(ReviewAction::Cancel);
        out
    } else {
        let mut out = Vec::new();
        if valid {
            out.push(ReviewAction::InstallOrApply);
            out.push(ReviewAction::SaveOnly);
        }
        out.push(ReviewAction::EditSection);
        out.push(ReviewAction::Back);
        out.push(ReviewAction::Cancel);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizardCompletionSummary {
    pub env_path: PathBuf,
    pub started_service: bool,
    pub backup_dir: Option<PathBuf>,
    pub install_steps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizardExit {
    Saved {
        env_path: PathBuf,
        started_service: bool,
        backup_dir: Option<PathBuf>,
    },
    Cancelled,
}

/// Complete state of the Native CLI Interactive Installer Wizard.
/// Uses a single linear selection list per step (`❯`, `● / ○`, `[x] / [ ]`) with
/// inline `Continue →` and `← Back` actions right below the step content.
#[derive(Debug, Clone)]
pub struct WizardState {
    pub env_path: PathBuf,
    pub backup_root: PathBuf,
    pub existed_before: bool,
    pub on_welcome: bool,
    pub setup_mode: SetupMode,
    pub step: WizardStep,
    pub preflight: SystemPreflightReport,
    pub cli_probe: AgyCliProbeReport,
    pub bot_identity: Option<TelegramBotIdentity>,

    // Draft configuration values (mutated only in-memory until explicit Save / Install)
    pub draft: EnvConfigFile,
    pub execution_preset: ExecutionModePreset,

    // Shared scrollable + searchable model picker
    pub model_picker: ModelPickerState,

    // Optional expandable Advanced Settings (always collapsed by default for crisp navigation)
    pub cli_advanced_open: bool,
    pub workspace_advanced_open: bool,
    pub execution_custom_open: bool,
    pub approval_protected_open: bool,
    pub approval_timeout_open: bool,
    rule_edit_target: Option<RuleEditTarget>,
    original_service_user: Option<String>,

    // Scrollable modal selector for Jump-to-Section from Review & Install
    pub section_modal: Option<SelectorModalState>,

    // Single linear focus index inside the current step's interactive list
    pub focused_field: usize,
    pub editing: bool,
    pub edit_buffer: String,
    pub edit_secret: bool,
    pub show_help: bool,
    pub cli_modal: Option<CliInfoModal>,
    pub cli_modal_scroll: usize,
    pub cli_modal_notice: Option<String>,
    pub completed: Option<WizardCompletionSummary>,
    pub status_message: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct WizardHitboxes {
    pub body_rows: Vec<(usize, Rect)>,
    pub model_picker: ModelPickerHitboxes,
    pub modal: Option<SelectorModalHitboxes>,
}

struct BodyRenderResult {
    lines: Vec<Line<'static>>,
    field_line_map: Vec<(usize, usize)>,
    focused_line: Option<usize>,
}

impl WizardState {
    pub async fn initialize(env_override: Option<&Path>, backup_override: Option<&Path>) -> Self {
        let env_path = resolve_default_env_path(env_override);
        let backup_root = resolve_backup_root(backup_override);
        let is_prod = env_path == Path::new(PRODUCTION_ENV_PATH);
        let (mut draft, existed_before) = EnvConfigFile::load_if_exists(&env_path)
            .unwrap_or_else(|_| (EnvConfigFile::default(), false));
        draft.fill_missing_defaults(is_prod);

        let preflight = run_system_preflight(&env_path);
        let custom_bin = draft.get("AGY_BIN").map(PathBuf::from);
        let cli_probe = probe_antigravity_cli(custom_bin.as_deref()).await;

        let mut state = Self::from_probes(
            env_path,
            backup_root,
            existed_before,
            draft,
            preflight,
            cli_probe,
        );
        state.setup_mode = SetupMode::Quick;
        state.on_welcome = true;
        state.focused_field = 0;
        state
    }

    pub fn from_probes(
        env_path: PathBuf,
        backup_root: PathBuf,
        existed_before: bool,
        mut draft: EnvConfigFile,
        preflight: SystemPreflightReport,
        cli_probe: AgyCliProbeReport,
    ) -> Self {
        let configured_before = draft.get("DEFAULT_MODEL").map(ToString::to_string);
        let mut model_unavailable_notice: Option<String> = None;
        if cli_probe.status == AgyCliStatus::Ready {
            let _ = draft.set("AGY_BIN", cli_probe.binary_path.display().to_string());
            if !cli_probe.models.is_empty() {
                let ids: Vec<String> = cli_probe.models.iter().map(|m| m.id.clone()).collect();
                let _ = draft.set("AVAILABLE_MODELS", ids.join(","));
                if draft
                    .get("DEFAULT_MODEL")
                    .map_or(true, |cur| !ids.iter().any(|m| m == cur))
                {
                    let _ = draft.set("DEFAULT_MODEL", ids[0].clone());
                    if let Some(prev) = configured_before.as_deref() {
                        model_unavailable_notice = Some(format!(
                            "Configured model '{prev}' is unavailable for this Antigravity account; selected '{}'. Confirm your preferred model in AI Model & Workspace.",
                            ids[0]
                        ));
                    }
                }
            }
        }
        if draft.get("BACKUP_POLICY").is_none() {
            let _ = draft.set("BACKUP_POLICY", "auto");
        }

        let picker_models = build_picker_models(&draft, &cli_probe.models);
        let recommended = picker_models.first().map(|m| m.id.clone());
        let current_model = draft
            .get("DEFAULT_MODEL")
            .map(ToString::to_string)
            .or(configured_before);
        let model_picker = ModelPickerState::new(picker_models, current_model, recommended);
        if !model_picker.selected_id.is_empty() {
            let _ = draft.set("DEFAULT_MODEL", model_picker.selected_id.clone());
        }

        let execution_preset = infer_execution_preset(&draft);
        let execution_custom_open = execution_preset == ExecutionModePreset::Custom;
        let original_service_user = existed_before
            .then(|| draft.get("SERVICE_USER").map(ToString::to_string))
            .flatten();

        let mut state = Self {
            env_path,
            backup_root,
            existed_before,
            on_welcome: false,
            setup_mode: SetupMode::Advanced,
            step: WizardStep::AgyCli,
            preflight,
            cli_probe,
            bot_identity: None,
            draft,
            execution_preset,
            model_picker,
            cli_advanced_open: false,
            workspace_advanced_open: false,
            execution_custom_open,
            approval_protected_open: true,
            approval_timeout_open: false,
            rule_edit_target: None,
            original_service_user,
            section_modal: None,
            focused_field: 0,
            editing: false,
            edit_buffer: String::new(),
            edit_secret: false,
            show_help: false,
            cli_modal: None,
            cli_modal_scroll: 0,
            cli_modal_notice: None,
            completed: None,
            status_message: model_unavailable_notice,
            error_message: None,
        };
        state.apply_default_focus_for_step();
        state
    }

    pub fn continue_from_welcome(&mut self) {
        self.on_welcome = false;
        self.error_message = None;
        self.status_message = None;
        self.step = WizardStep::AgyCli;
        self.set_setup_mode(self.setup_mode);
        self.apply_default_focus_for_step();
    }

    pub fn display_step_position(&self) -> (usize, usize) {
        if self.setup_mode == SetupMode::Quick {
            let idx = match self.step {
                WizardStep::AgyCli => 1,
                WizardStep::TelegramBot | WizardStep::OwnerWhitelist => 2,
                WizardStep::WorkspaceModel | WizardStep::DirectoriesRuntime => 3,
                WizardStep::ExecutionMode
                | WizardStep::ApprovalPolicy
                | WizardStep::TopicsSessions
                | WizardStep::SystemdRuntime => 4,
                WizardStep::ReviewInstall => 5,
            };
            (idx, QUICK_WIZARD_STEPS)
        } else {
            (self.step.number(), TOTAL_WIZARD_STEPS)
        }
    }

    pub fn display_step_title(&self) -> &'static str {
        if self.on_welcome {
            return "Welcome";
        }
        if self.setup_mode == SetupMode::Quick {
            self.step.quick_title()
        } else {
            self.step.title()
        }
    }

    pub fn next_step(&self) -> Option<WizardStep> {
        if self.setup_mode == SetupMode::Quick {
            match self.step {
                WizardStep::AgyCli => Some(WizardStep::TelegramBot),
                WizardStep::TelegramBot | WizardStep::OwnerWhitelist => {
                    Some(WizardStep::WorkspaceModel)
                }
                WizardStep::WorkspaceModel | WizardStep::DirectoriesRuntime => {
                    Some(WizardStep::ExecutionMode)
                }
                WizardStep::ExecutionMode
                | WizardStep::ApprovalPolicy
                | WizardStep::TopicsSessions
                | WizardStep::SystemdRuntime => Some(WizardStep::ReviewInstall),
                WizardStep::ReviewInstall => None,
            }
        } else {
            self.step.next()
        }
    }

    pub fn prev_step(&self) -> Option<WizardStep> {
        if self.setup_mode == SetupMode::Quick {
            match self.step {
                WizardStep::AgyCli => None,
                WizardStep::TelegramBot | WizardStep::OwnerWhitelist => Some(WizardStep::AgyCli),
                WizardStep::WorkspaceModel | WizardStep::DirectoriesRuntime => {
                    Some(WizardStep::TelegramBot)
                }
                WizardStep::ExecutionMode
                | WizardStep::ApprovalPolicy
                | WizardStep::TopicsSessions
                | WizardStep::SystemdRuntime => Some(WizardStep::WorkspaceModel),
                WizardStep::ReviewInstall => Some(WizardStep::ExecutionMode),
            }
        } else {
            self.step.prev()
        }
    }

    pub fn final_primary_label(&self) -> &'static str {
        if self.existed_before {
            "Save & Apply"
        } else {
            "Install & Start"
        }
    }

    fn can_return_to_welcome(&self) -> bool {
        self.step == WizardStep::AgyCli
    }

    /// Return the field index of the inline `Continue →` item for steps that have one.
    pub fn continue_field_index(&self) -> Option<usize> {
        if self.on_welcome || self.completed.is_some() {
            return None;
        }
        match self.step {
            WizardStep::AgyCli => cli_actions_for_state(self)
                .iter()
                .position(|a| *a == CliAction::Continue),
            WizardStep::TelegramBot => telegram_actions_for_state(self)
                .iter()
                .position(|a| *a == TelegramAction::Continue),
            WizardStep::OwnerWhitelist => {
                let uid_ok = self
                    .draft
                    .get("ALLOWED_TELEGRAM_USER_IDS")
                    .is_some_and(|u| parse_allowed_user_ids(u).is_ok());
                uid_ok.then_some(4)
            }
            WizardStep::WorkspaceModel => None, // Enter on any model selects & continues immediately!
            WizardStep::DirectoriesRuntime => Some(15),
            WizardStep::ExecutionMode => execution_actions_for_state(self)
                .iter()
                .position(|a| *a == ExecutionAction::Continue),
            WizardStep::ApprovalPolicy => approval_actions_for_state(self)
                .iter()
                .position(|a| *a == ApprovalAction::Continue),
            WizardStep::TopicsSessions => Some(9),
            WizardStep::SystemdRuntime => Some(25),
            WizardStep::ReviewInstall => review_actions_for_state(self)
                .iter()
                .position(|a| *a == ReviewAction::InstallOrApply),
        }
    }

    /// Choose the clearest initial focus when entering each step.
    pub fn apply_default_focus_for_step(&mut self) {
        self.editing = false;
        self.edit_buffer.clear();
        self.edit_secret = false;
        self.model_picker.search_active = false;
        self.section_modal = None;
        self.cli_modal = None;

        if self.completed.is_some() {
            self.focused_field = 0;
            return;
        }
        if self.on_welcome {
            self.focused_field = if self.setup_mode == SetupMode::Quick {
                0
            } else {
                1
            };
            return;
        }

        let valid = self.validate_current_step().is_ok();
        self.focused_field = match self.step {
            WizardStep::AgyCli => 0, // Context-aware primary action (Continue / Guide / Retry)
            WizardStep::ReviewInstall => 0,
            WizardStep::ExecutionMode => match self.execution_preset {
                ExecutionModePreset::Sandboxed => 0,
                ExecutionModePreset::RootVpsAdmin => 1,
                ExecutionModePreset::Yolo => 2,
                ExecutionModePreset::Custom => 3,
            },
            WizardStep::ApprovalPolicy => {
                match ApprovalPolicyMode::from_env_or_default(self.draft.permission_mode_raw()) {
                    ApprovalPolicyMode::Balanced => 0,
                    ApprovalPolicyMode::Strict => 1,
                    ApprovalPolicyMode::Custom => 2,
                    ApprovalPolicyMode::Yolo => 3,
                }
            }
            WizardStep::WorkspaceModel => 2, // Model Picker list (0=Workspace top bar, 1=Search, 2=Model list)
            WizardStep::TelegramBot if self.setup_mode == SetupMode::Quick => {
                if valid {
                    self.continue_field_index().unwrap_or(0)
                } else {
                    let tok_ok = self
                        .draft
                        .get("TELEGRAM_BOT_TOKEN")
                        .is_some_and(|t| validate_telegram_token_format(t).is_ok());
                    if tok_ok {
                        1
                    } else {
                        0
                    }
                }
            }
            _ => {
                if valid {
                    self.continue_field_index().unwrap_or(0)
                } else {
                    0
                }
            }
        };
    }

    pub fn model_choices(&self) -> Vec<(String, String)> {
        self.model_picker
            .models
            .iter()
            .map(|m| {
                let label = if !m.display_name.is_empty() && m.display_name != m.id {
                    format!("{} — {}", m.id, m.display_name)
                } else {
                    m.id.clone()
                };
                (m.id.clone(), label)
            })
            .collect()
    }

    fn sync_models_from_probe(&mut self) {
        if self.cli_probe.status == AgyCliStatus::Ready && !self.cli_probe.models.is_empty() {
            let ids: Vec<String> = self.cli_probe.models.iter().map(|m| m.id.clone()).collect();
            let _ = self.draft.set("AVAILABLE_MODELS", ids.join(","));
            if self
                .draft
                .get("DEFAULT_MODEL")
                .map_or(true, |cur| !ids.iter().any(|m| m == cur))
            {
                let prev = self.draft.get("DEFAULT_MODEL").map(ToString::to_string);
                let _ = self.draft.set("DEFAULT_MODEL", ids[0].clone());
                if let Some(prev) = prev {
                    self.status_message = Some(format!(
                        "Configured model '{prev}' is unavailable for this Antigravity account; selected '{}'. Confirm your preferred model in AI Model & Workspace.",
                        ids[0]
                    ));
                }
            }
            self.model_picker.set_models_with_auto_select(
                build_picker_models(&self.draft, &self.cli_probe.models),
                true,
            );
            if let Some(cur) = self.draft.get("DEFAULT_MODEL").map(ToString::to_string) {
                self.model_picker.set_selected_id(&cur);
            }
        }
    }

    pub fn apply_execution_preset(&mut self, preset: ExecutionModePreset) {
        self.execution_preset = preset;
        self.error_message = None;
        let current_mode =
            ApprovalPolicyMode::from_env_or_default(self.draft.permission_mode_raw());
        match preset {
            ExecutionModePreset::Sandboxed => {
                self.execution_custom_open = false;
                let _ = self.draft.set_bool("ALLOW_ROOT", false);
                let _ = self.draft.set_bool("AGY_TERMINAL_SANDBOX", true);
                let _ = self.draft.set("SERVICE_USER", "televity");
                let _ = self.draft.set_bool("ADMIN_USE_SUDO", true);
                if current_mode.is_yolo() || self.draft.permission_mode_raw().is_none() {
                    self.draft.set_permission_mode(ApprovalPolicyMode::Balanced);
                }
            }
            ExecutionModePreset::RootVpsAdmin => {
                self.execution_custom_open = false;
                let _ = self.draft.set_bool("ALLOW_ROOT", true);
                let _ = self.draft.set_bool("AGY_TERMINAL_SANDBOX", false);
                let _ = self.draft.set("SERVICE_USER", "root");
                let _ = self.draft.set_bool("ADMIN_USE_SUDO", false);
                if current_mode.is_yolo() || self.draft.permission_mode_raw().is_none() {
                    self.draft.set_permission_mode(ApprovalPolicyMode::Balanced);
                }
            }
            ExecutionModePreset::Yolo => {
                self.execution_custom_open = false;
                let allow_root = self.draft.get_bool("ALLOW_ROOT", false);
                let _ = self
                    .draft
                    .set("SERVICE_USER", if allow_root { "root" } else { "televity" });
                let _ = self.draft.set_bool("ALLOW_ROOT", allow_root);
                let _ = self.draft.set_bool("ADMIN_USE_SUDO", !allow_root);
                self.draft.set_permission_mode(ApprovalPolicyMode::Yolo);
            }
            ExecutionModePreset::Custom => {
                self.execution_custom_open = true;
                // Ensure derived keys are populated cleanly without contradictory values
                let allow_root = self.draft.get_bool("ALLOW_ROOT", false);
                let _ = self
                    .draft
                    .set("SERVICE_USER", if allow_root { "root" } else { "televity" });
                let _ = self.draft.set_bool("ADMIN_USE_SUDO", !allow_root);
            }
        }
    }

    pub fn set_allow_root(&mut self, enabled: bool) {
        self.error_message = None;
        let _ = self.draft.set_bool("ALLOW_ROOT", enabled);
        let _ = self
            .draft
            .set("SERVICE_USER", if enabled { "root" } else { "televity" });
        let _ = self.draft.set_bool("ADMIN_USE_SUDO", !enabled);
        self.execution_preset = infer_execution_preset(&self.draft);
    }

    pub fn set_terminal_sandbox(&mut self, enabled: bool) {
        self.error_message = None;
        let _ = self.draft.set_bool("AGY_TERMINAL_SANDBOX", enabled);
        self.execution_preset = infer_execution_preset(&self.draft);
    }

    pub fn toggle_terminal_sandbox(&mut self) {
        let next = !self.draft.get_bool("AGY_TERMINAL_SANDBOX", true);
        self.set_terminal_sandbox(next);
    }

    pub fn toggle_allow_root(&mut self) {
        let next = !self.draft.get_bool("ALLOW_ROOT", false);
        self.set_allow_root(next);
    }

    pub fn validate_current_step(&self) -> Result<(), String> {
        if self.on_welcome {
            return Ok(());
        }
        match self.step {
            WizardStep::AgyCli => {
                if self.cli_probe.status == AgyCliStatus::Ready {
                    Ok(())
                } else {
                    Err(format!(
                        "Antigravity CLI is not ready ({}). Retry, install/login, or choose binary.",
                        self.cli_probe.detail
                    ))
                }
            }
            WizardStep::TelegramBot => {
                let tok = self
                    .draft
                    .get("TELEGRAM_BOT_TOKEN")
                    .ok_or_else(|| "Enter a valid Bot Token first.".to_string())?;
                validate_telegram_token_format(tok)?;
                if self.setup_mode == SetupMode::Quick {
                    let uids = self.draft.get("ALLOWED_TELEGRAM_USER_IDS").ok_or_else(|| {
                        "Enter at least one numeric Authorized User ID first.".to_string()
                    })?;
                    parse_allowed_user_ids(uids)?;
                }
                Ok(())
            }
            WizardStep::OwnerWhitelist => {
                let uids = self.draft.get("ALLOWED_TELEGRAM_USER_IDS").ok_or_else(|| {
                    "Enter at least one numeric Authorized User ID first.".to_string()
                })?;
                parse_allowed_user_ids(uids)?;
                Ok(())
            }
            WizardStep::WorkspaceModel => {
                if self
                    .draft
                    .get("WORKSPACE_DIR")
                    .map_or(true, |w| w.trim().is_empty())
                {
                    return Err("Default workspace directory is required.".to_string());
                }
                let selected = self
                    .draft
                    .get("DEFAULT_MODEL")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Select a default AI model from the list.".to_string())?;
                if !self.model_picker.models.is_empty()
                    && !self.model_picker.models.iter().any(|m| m.id == selected)
                {
                    return Err(format!(
                        "Selected model '{selected}' is not in the available CLI model list."
                    ));
                }
                Ok(())
            }
            WizardStep::ExecutionMode => {
                let eff = EffectiveExecutionConfig::from_env(&self.draft);
                if eff.is_valid() {
                    Ok(())
                } else {
                    Err(eff.validation_errors.join(" | "))
                }
            }
            WizardStep::ApprovalPolicy => {
                let eff = EffectiveApprovalConfig::from_env(&self.draft);
                if eff.is_valid() {
                    Ok(())
                } else {
                    Err(eff.validation_errors.join(" | "))
                }
            }
            WizardStep::DirectoriesRuntime
            | WizardStep::TopicsSessions
            | WizardStep::SystemdRuntime => Ok(()),
            WizardStep::ReviewInstall => {
                let mut errs = Vec::new();
                if self.cli_probe.status != AgyCliStatus::Ready {
                    errs.push("Antigravity CLI is not ready".to_string());
                }
                errs.extend(self.draft.validate_for_apply());
                if errs.is_empty() {
                    Ok(())
                } else {
                    Err(errs.join(" | "))
                }
            }
        }
    }

    pub fn save_configuration<F>(&self, verify_fn: F) -> Result<Option<PathBuf>, String>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let backup = apply_env_with_backup_and_rollback(
            &self.env_path,
            &self.backup_root,
            &self.draft,
            "Pre-Installer Setup Backup",
            verify_fn,
        )?;
        Ok(backup.map(|b| b.dir))
    }

    pub fn go_next(&mut self, force_skip_cli_gate: bool) {
        if self.on_welcome {
            self.continue_from_welcome();
            return;
        }
        self.error_message = None;
        self.status_message = None;
        if !(force_skip_cli_gate && self.step == WizardStep::AgyCli) {
            if let Err(err) = self.validate_current_step() {
                self.error_message = Some(err);
                return;
            }
        }
        if let Some(next) = self.next_step() {
            self.step = next;
            if self.step == WizardStep::WorkspaceModel {
                if let Some(cur) = self.draft.get("DEFAULT_MODEL").map(ToString::to_string) {
                    self.model_picker.set_selected_id(&cur);
                }
            }
            self.apply_default_focus_for_step();
        }
    }

    pub fn go_prev(&mut self) {
        if self.on_welcome {
            return;
        }
        self.error_message = None;
        self.status_message = None;
        if let Some(prev) = self.prev_step() {
            self.step = prev;
            if self.step == WizardStep::WorkspaceModel {
                if let Some(cur) = self.draft.get("DEFAULT_MODEL").map(ToString::to_string) {
                    self.model_picker.set_selected_id(&cur);
                }
            }
            self.apply_default_focus_for_step();
        } else if self.can_return_to_welcome() {
            self.on_welcome = true;
            self.apply_default_focus_for_step();
        }
    }

    pub fn set_setup_mode(&mut self, mode: SetupMode) {
        self.setup_mode = mode;
        if mode == SetupMode::Advanced {
            self.workspace_advanced_open = true;
        } else {
            self.workspace_advanced_open = false;
            self.execution_custom_open = self.execution_preset == ExecutionModePreset::Custom;
        }
    }

    pub fn open_section_modal(&mut self) {
        let options = if self.setup_mode == SetupMode::Quick {
            vec![
                SelectorOption::new("1", "Step 1: Antigravity CLI", "CLI detection & models"),
                SelectorOption::new(
                    "2",
                    "Step 2: Telegram Bot",
                    "Bot token & authorized user IDs",
                ),
                SelectorOption::new(
                    "4",
                    "Step 3: AI Model & Workspace",
                    "Model picker & default workspace",
                ),
                SelectorOption::new(
                    "6",
                    "Step 4: Execution Mode",
                    "Sandboxed, VPS Administrator, or Custom",
                ),
            ]
        } else {
            vec![
                SelectorOption::new(
                    "1",
                    "Step 1: System & Antigravity CLI",
                    "OS, dependencies, CLI detection & models",
                ),
                SelectorOption::new(
                    "2",
                    "Step 2: Telegram Bot Connection",
                    "Bot token & API validation",
                ),
                SelectorOption::new(
                    "3",
                    "Step 3: Owner & Whitelist",
                    "Authorized user IDs, pairing & private chat",
                ),
                SelectorOption::new(
                    "4",
                    "Step 4: AI Model & Workspace",
                    "Full model picker & default workspace",
                ),
                SelectorOption::new(
                    "5",
                    "Step 5: Directories & Runtime",
                    "Allowed roots, extra dirs, concurrency & timeout",
                ),
                SelectorOption::new(
                    "6",
                    "Step 6: Root & Terminal Sandbox",
                    "Linux privilege, root access & sandbox",
                ),
                SelectorOption::new(
                    "7",
                    "Step 7: Approval & Permissions",
                    "Approval policy, protected services & timeout",
                ),
                SelectorOption::new(
                    "8",
                    "Step 8: Telegram Topics & Sessions",
                    "Topics, auto-naming, persistence & retention",
                ),
                SelectorOption::new(
                    "9",
                    "Step 9: Systemd, Logging & Backups",
                    "Auto-start, restart, memory, logs & backups",
                ),
            ]
        };
        self.section_modal = Some(SelectorModalState::open(
            "Jump to Section",
            options,
            self.step.number().to_string(),
        ));
    }

    pub fn visible_body_text(&self) -> String {
        let theme = TuiTheme::for_capability(crate::branding::ColorCapability::NoColor);
        let body = build_step_body_lines(self, &theme);
        body.lines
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

    pub fn cli_modal_text(&self) -> Option<String> {
        let modal_kind = self.cli_modal?;
        let theme = TuiTheme::for_capability(crate::branding::ColorCapability::NoColor);
        let lines = build_cli_modal_lines(self, modal_kind, &theme);
        Some(
            lines
                .iter()
                .map(|l| {
                    l.spans
                        .iter()
                        .map(|s| s.content.as_ref())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }

    /// Process a single keyboard event (exposed publicly for deterministic regression testing).
    pub async fn handle_key_event(&mut self, key: KeyEvent) -> Option<WizardExit> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if let Some(done) = &self.completed {
                return Some(WizardExit::Saved {
                    env_path: done.env_path.clone(),
                    started_service: done.started_service,
                    backup_dir: done.backup_dir.clone(),
                });
            }
            return Some(WizardExit::Cancelled);
        }

        if let Some(done) = self.completed.clone() {
            match key.code {
                KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Esc | KeyCode::Char('q') => {
                    return Some(WizardExit::Saved {
                        env_path: done.env_path,
                        started_service: done.started_service,
                        backup_dir: done.backup_dir,
                    });
                }
                _ => {}
            }
            return None;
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

        if let Some(modal_kind) = self.cli_modal {
            let no_color = TuiTheme::for_capability(crate::branding::ColorCapability::NoColor);
            let total_lines = build_cli_modal_lines(self, modal_kind, &no_color).len();
            let max_scroll = total_lines.saturating_sub(1);
            match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                    self.cli_modal = None;
                    self.cli_modal_scroll = 0;
                    self.cli_modal_notice = None;
                    // After closing a guide, move focus directly to the Retry action!
                    match modal_kind {
                        CliInfoModal::InstallGuide | CliInfoModal::LoginGuide => {
                            self.focused_field = 1; // Retry Detection / Retry Authentication
                        }
                        CliInfoModal::Diagnostics => {
                            self.focused_field = 0; // Retry Detection
                        }
                        CliInfoModal::ExecutionDetails | CliInfoModal::ApprovalDetails => {}
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.cli_modal_scroll = self.cli_modal_scroll.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.cli_modal_scroll = (self.cli_modal_scroll + 1).min(max_scroll);
                }
                KeyCode::PageUp => {
                    self.cli_modal_scroll = self.cli_modal_scroll.saturating_sub(5);
                }
                KeyCode::PageDown => {
                    self.cli_modal_scroll = (self.cli_modal_scroll + 5).min(max_scroll);
                }
                KeyCode::Home => {
                    self.cli_modal_scroll = 0;
                }
                KeyCode::End => {
                    self.cli_modal_scroll = max_scroll;
                }
                KeyCode::Char('c') | KeyCode::Char('C') => match modal_kind {
                    CliInfoModal::InstallGuide => {
                        self.cli_modal_notice =
                            Some(try_copy_guide_command(OFFICIAL_CLI_INSTALL_CMD));
                    }
                    CliInfoModal::LoginGuide => {
                        self.cli_modal_notice =
                            Some(try_copy_guide_command(OFFICIAL_CLI_LOGIN_HEADLESS_CMD));
                    }
                    CliInfoModal::Diagnostics
                    | CliInfoModal::ExecutionDetails
                    | CliInfoModal::ApprovalDetails => {}
                },
                KeyCode::Char('o') | KeyCode::Char('O') => {
                    if matches!(
                        modal_kind,
                        CliInfoModal::InstallGuide | CliInfoModal::LoginGuide
                    ) {
                        self.cli_modal_notice = Some(try_open_official_docs());
                    }
                }
                _ => {}
            }
            return None;
        }

        if let Some(modal) = &mut self.section_modal {
            match key.code {
                KeyCode::Esc => {
                    self.section_modal = None;
                }
                KeyCode::Up | KeyCode::Char('k') => modal.move_up(),
                KeyCode::Down | KeyCode::Char('j') => modal.move_down(),
                KeyCode::PageUp => modal.page_up(),
                KeyCode::PageDown => modal.page_down(),
                KeyCode::Enter | KeyCode::Char(' ') => {
                    if let Some(val) = modal.confirm_focused() {
                        if let Ok(num) = val.parse::<usize>() {
                            if let Some(target) = WizardStep::from_number(num) {
                                self.step = target;
                                self.section_modal = None;
                                self.apply_default_focus_for_step();
                                return None;
                            }
                        }
                    }
                    self.section_modal = None;
                }
                _ => {}
            }
            return None;
        }

        if self.editing {
            handle_edit_key(self, key).await;
            return None;
        }

        if !self.on_welcome
            && self.step == WizardStep::WorkspaceModel
            && self.model_picker.search_active
        {
            handle_model_search_key(self, key);
            return None;
        }

        handle_navigation_key(self, key).await
    }

    pub async fn handle_mouse_event(
        &mut self,
        mouse: MouseEvent,
        hitboxes: &WizardHitboxes,
    ) -> Option<WizardExit> {
        if self.show_help || self.editing {
            return None;
        }

        if let Some(modal_kind) = self.cli_modal {
            let no_color = TuiTheme::for_capability(crate::branding::ColorCapability::NoColor);
            let max_scroll = build_cli_modal_lines(self, modal_kind, &no_color)
                .len()
                .saturating_sub(1);
            match mouse.kind {
                MouseEventKind::ScrollUp => {
                    self.cli_modal_scroll = self.cli_modal_scroll.saturating_sub(2);
                }
                MouseEventKind::ScrollDown => {
                    self.cli_modal_scroll = (self.cli_modal_scroll + 2).min(max_scroll);
                }
                _ => {}
            }
            return None;
        }

        if let Some(modal) = &mut self.section_modal {
            match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) => {
                    if let Some(mhb) = &hitboxes.modal {
                        for (idx, rect) in &mhb.row_areas {
                            if rect_contains(*rect, mouse.column, mouse.row) {
                                if let Some(val) = modal.select_index(*idx) {
                                    if let Ok(num) = val.parse::<usize>() {
                                        if let Some(target) = WizardStep::from_number(num) {
                                            self.step = target;
                                            self.section_modal = None;
                                            self.apply_default_focus_for_step();
                                            return None;
                                        }
                                    }
                                }
                                self.section_modal = None;
                                return None;
                            }
                        }
                        if !rect_contains(mhb.modal_area, mouse.column, mouse.row) {
                            self.section_modal = None;
                        }
                    }
                }
                MouseEventKind::ScrollDown => modal.move_down(),
                MouseEventKind::ScrollUp => modal.move_up(),
                _ => {}
            }
            return None;
        }

        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(done) = self.completed.clone() {
                    for (field_idx, row_rect) in &hitboxes.body_rows {
                        if rect_contains(*row_rect, mouse.column, mouse.row) {
                            self.focused_field = *field_idx;
                            return Some(WizardExit::Saved {
                                env_path: done.env_path,
                                started_service: done.started_service,
                                backup_dir: done.backup_dir,
                            });
                        }
                    }
                    return Some(WizardExit::Saved {
                        env_path: done.env_path,
                        started_service: done.started_service,
                        backup_dir: done.backup_dir,
                    });
                }
                if !self.on_welcome && self.step == WizardStep::WorkspaceModel {
                    if let Some(s_area) = hitboxes.model_picker.search_area {
                        if rect_contains(s_area, mouse.column, mouse.row) {
                            self.focused_field = 1;
                            self.model_picker.search_active = true;
                            return None;
                        }
                    }
                    for (filtered_idx, row_rect) in &hitboxes.model_picker.row_areas {
                        if rect_contains(*row_rect, mouse.column, mouse.row) {
                            self.focused_field = 2;
                            self.model_picker.search_active = false;
                            if let Some(model_id) =
                                self.model_picker.select_filtered_row(*filtered_idx)
                            {
                                let _ = self.draft.set("DEFAULT_MODEL", &model_id);
                                self.error_message = None;
                                self.status_message = Some(format!(
                                    "Selected default model: {model_id} (press Enter to continue or E to edit workspace)"
                                ));
                            }
                            return None;
                        }
                    }
                }
                for (field_idx, row_rect) in &hitboxes.body_rows {
                    if rect_contains(*row_rect, mouse.column, mouse.row) {
                        self.focused_field = *field_idx;
                        self.model_picker.search_active = false;
                        return activate_content_field(self, true).await;
                    }
                }
            }
            MouseEventKind::ScrollDown
                if !self.on_welcome
                    && self.step == WizardStep::WorkspaceModel
                    && self.completed.is_none() =>
            {
                self.model_picker.move_down();
            }
            MouseEventKind::ScrollUp
                if !self.on_welcome
                    && self.step == WizardStep::WorkspaceModel
                    && self.completed.is_none() =>
            {
                self.model_picker.move_up();
            }
            _ => {}
        }
        None
    }
}

fn build_picker_models(draft: &EnvConfigFile, cli_models: &[AgyModelInfo]) -> Vec<AgyModelInfo> {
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

fn infer_execution_preset(draft: &EnvConfigFile) -> ExecutionModePreset {
    let allow_root = draft.get_bool("ALLOW_ROOT", false);
    let perm_mode = ApprovalPolicyMode::from_env_or_default(draft.permission_mode_raw());
    let sandbox = draft.get_bool("AGY_TERMINAL_SANDBOX", !allow_root && !perm_mode.is_yolo());
    if perm_mode.is_yolo() && !sandbox {
        ExecutionModePreset::Yolo
    } else if !allow_root && sandbox {
        ExecutionModePreset::Sandboxed
    } else if allow_root && !sandbox {
        ExecutionModePreset::RootVpsAdmin
    } else {
        ExecutionModePreset::Custom
    }
}

pub async fn run_interactive_installer(
    env_override: Option<&Path>,
    backup_override: Option<&Path>,
) -> io::Result<WizardExit> {
    let mut state = WizardState::initialize(env_override, backup_override).await;
    let theme = TuiTheme::detect();
    let mut tui = TuiTerminal::enter()?;
    let mut hitboxes = WizardHitboxes::default();

    loop {
        tui.terminal.draw(|f| {
            hitboxes = draw_wizard(f, &state, &theme);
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
                if let Some(exit) = state.handle_mouse_event(mouse, &hitboxes).await {
                    return Ok(exit);
                }
            }
            _ => {}
        }
    }
}

fn handle_model_search_key(state: &mut WizardState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            if state.model_picker.search_query.is_empty() {
                state.model_picker.search_active = false;
            } else {
                state.model_picker.clear_search();
            }
            state.focused_field = 2;
        }
        KeyCode::Enter | KeyCode::Down | KeyCode::Tab => {
            state.model_picker.search_active = false;
            state.focused_field = 2; // Return focus directly to the filtered Model Picker list
        }
        KeyCode::Backspace => state.model_picker.pop_search_char(),
        KeyCode::Char(c) => state.model_picker.push_search_char(c),
        _ => {}
    }
}

async fn handle_edit_key(state: &mut WizardState, key: KeyEvent) {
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
            commit_edited_field(state, val).await;
        }
        _ => {}
    }
}

async fn commit_edited_field(state: &mut WizardState, val: String) {
    state.error_message = None;
    state.status_message = None;

    match state.step {
        WizardStep::AgyCli => {
            if !val.is_empty() {
                let p = PathBuf::from(&val);
                let _ = state.draft.set("AGY_BIN", &val);
                state.cli_probe = probe_antigravity_cli(Some(&p)).await;
                if state.cli_probe.status == AgyCliStatus::Ready {
                    state.sync_models_from_probe();
                    state.status_message = Some(state.cli_probe.detail.clone());
                    state.focused_field = 0; // Focus `Continue →`
                } else {
                    state.error_message = Some(state.cli_probe.detail.clone());
                }
            }
        }
        WizardStep::TelegramBot => match state.focused_field {
            0 => {
                if let Err(err) = validate_telegram_token_format(&val) {
                    state.error_message = Some(err);
                    return;
                }
                let validated = validate_bot_token(&val).await;
                match validated {
                    Ok(id) => {
                        let _ = state.draft.set("TELEGRAM_BOT_TOKEN", &val);
                        state.status_message = Some(format!(
                            "Connected to @{} ({}) via Telegram getMe",
                            id.username, id.first_name
                        ));
                        state.bot_identity = Some(id);
                        // Multi-input page: confirm field and move focus to next required field
                        if state.setup_mode == SetupMode::Quick {
                            let uid_ok = state
                                .draft
                                .get("ALLOWED_TELEGRAM_USER_IDS")
                                .is_some_and(|u| parse_allowed_user_ids(u).is_ok());
                            state.focused_field = if uid_ok {
                                state.continue_field_index().unwrap_or(1)
                            } else {
                                1
                            };
                        } else {
                            state.focused_field = state.continue_field_index().unwrap_or(0);
                        }
                    }
                    Err(err) => {
                        state.error_message = Some(format!("Token validation failed: {err}"));
                    }
                }
            }
            1 if state.setup_mode == SetupMode::Quick => match parse_allowed_user_ids(&val) {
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
                    if let Some(cont_idx) = state.continue_field_index() {
                        state.focused_field = cont_idx;
                    }
                }
                Err(err) => state.error_message = Some(err),
            },
            _ => {}
        },
        WizardStep::OwnerWhitelist => {
            if state.focused_field == 0 {
                match parse_allowed_user_ids(&val) {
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
                        state.focused_field = 4; // Move focus cleanly to `Continue →`
                    }
                    Err(err) => state.error_message = Some(err),
                }
            }
        }
        WizardStep::WorkspaceModel => {
            if state.focused_field == 0 {
                if val.trim().is_empty() {
                    let _ = state.draft.set("WORKSPACE_DIR", "");
                    state.error_message = Some(
                        "Workspace directory cannot be empty — enter a valid path.".to_string(),
                    );
                } else {
                    let _ = state.draft.set("WORKSPACE_DIR", &val);
                    state.status_message = Some(format!(
                        "Workspace set to {val} — press Enter on any model to select & continue"
                    ));
                    state.focused_field = 2; // Return focus to Model Picker list
                }
            }
        }
        WizardStep::DirectoriesRuntime => match state.focused_field {
            0 if !val.is_empty() => {
                let _ = state.draft.set("ALLOWED_PROJECT_ROOTS", &val);
                state.status_message = Some(format!("Allowed project roots updated: {val}"));
            }
            1 => {
                let _ = state.draft.set("EXTRA_DIRS", &val);
                state.status_message = Some("Extra directories updated.".to_string());
            }
            _ => {}
        },
        WizardStep::ApprovalPolicy => {
            let target = state.rule_edit_target.take();
            match target {
                Some(RuleEditTarget::ProtectedServices) => {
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
                Some(RuleEditTarget::Add(bucket)) => {
                    apply_custom_rule_mutation(state, bucket, None, &val);
                }
                Some(RuleEditTarget::Edit { bucket, index }) => {
                    apply_custom_rule_mutation(state, bucket, Some(index), &val);
                }
                None => {}
            }
        }
        WizardStep::SystemdRuntime => match state.focused_field {
            23 if !val.is_empty() => {
                let _ = state.draft.set("DATA_DIR", &val);
            }
            24 if !val.is_empty() => {
                let _ = state.draft.set("BACKUP_DIR", &val);
            }
            _ => {}
        },
        _ => {}
    }
}

async fn handle_navigation_key(state: &mut WizardState, key: KeyEvent) -> Option<WizardExit> {
    if key.code == KeyCode::Char('?') {
        state.show_help = true;
        return None;
    }

    if key.code == KeyCode::Esc {
        if state.on_welcome {
            return Some(WizardExit::Cancelled);
        }
        if state.prev_step().is_some() || state.can_return_to_welcome() {
            state.go_prev();
            return None;
        }
        return Some(WizardExit::Cancelled);
    }

    // Specialized ergonomic Model Picker navigation (Workspace at TOP, Model List below):
    // - ↑/↓: navigate models (Up from top focuses Search; Up from Search focuses Workspace)
    // - Enter: select highlighted model AND immediately continue if workspace is valid
    // - Space: select highlighted model WITHOUT leaving the page
    // - E/e: edit workspace directly (when not typing in Search)
    // - /: activate Search filter
    if !state.on_welcome && state.step == WizardStep::WorkspaceModel {
        match key.code {
            KeyCode::Char('e') | KeyCode::Char('E') => {
                state.focused_field = 0;
                state.editing = true;
                state.edit_secret = false;
                state.edit_buffer = state.draft.get("WORKSPACE_DIR").unwrap_or("").to_string();
                return None;
            }
            KeyCode::Char('/') => {
                state.focused_field = 1;
                state.model_picker.search_active = true;
                return None;
            }
            _ => {}
        }

        if state.focused_field == 2 {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    if !state.model_picker.move_up() {
                        state.focused_field = 1; // Up to Search models
                    }
                    return None;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    state.model_picker.move_down(); // Clamps cleanly at bottom of list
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
                KeyCode::Char(' ') => {
                    // Space selects model WITHOUT leaving the page
                    if let Some(model_id) = state.model_picker.select_focused() {
                        let _ = state.draft.set("DEFAULT_MODEL", &model_id);
                        state.error_message = None;
                        state.status_message = Some(format!(
                            "Selected model: {model_id} — press Enter to continue or E to edit workspace"
                        ));
                    }
                    return None;
                }
                KeyCode::Enter => {
                    // Enter selects model AND immediately advances if workspace is valid!
                    if let Some(model_id) = state.model_picker.select_focused() {
                        let _ = state.draft.set("DEFAULT_MODEL", &model_id);
                        let ws_valid = state
                            .draft
                            .get("WORKSPACE_DIR")
                            .is_some_and(|w| !w.trim().is_empty());
                        if !ws_valid {
                            state.focused_field = 0; // Focus Workspace top bar!
                            state.status_message = Some(format!("Selected model: {model_id}"));
                            state.error_message = Some(
                                "Workspace directory is required — press E or Enter to set a valid path."
                                    .to_string(),
                            );
                        } else {
                            state.go_next(false);
                        }
                    } else {
                        state.error_message = Some(
                            "No matching model highlighted — clear search or select a model."
                                .to_string(),
                        );
                    }
                    return None;
                }
                _ => {}
            }
        } else if state.focused_field == 1 {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    state.focused_field = 0; // Up to Workspace top bar
                    return None;
                }
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    state.focused_field = 2; // Down to Model Picker list
                    return None;
                }
                KeyCode::Enter => {
                    state.model_picker.search_active = true;
                    return None;
                }
                _ => {}
            }
        } else if state.focused_field == 0 {
            match key.code {
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    state.focused_field = 1; // Down to Search
                    return None;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    state.focused_field = 2; // Wrap to Model list
                    return None;
                }
                KeyCode::Enter => {
                    state.editing = true;
                    state.edit_secret = false;
                    state.edit_buffer = state.draft.get("WORKSPACE_DIR").unwrap_or("").to_string();
                    return None;
                }
                _ => {}
            }
        }
    }

    let count = field_count_for_step(state);
    match key.code {
        KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
            if count > 0 {
                state.focused_field = (state.focused_field + 1) % count;
                if state.on_welcome && state.focused_field < 2 {
                    state.set_setup_mode(if state.focused_field == 0 {
                        SetupMode::Quick
                    } else {
                        SetupMode::Advanced
                    });
                }
            }
            None
        }
        KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => {
            if count > 0 {
                state.focused_field = if state.focused_field == 0 {
                    count - 1
                } else {
                    state.focused_field - 1
                };
                if state.on_welcome && state.focused_field < 2 {
                    state.set_setup_mode(if state.focused_field == 0 {
                        SetupMode::Quick
                    } else {
                        SetupMode::Advanced
                    });
                }
            }
            None
        }
        KeyCode::Delete | KeyCode::Backspace | KeyCode::Char('x')
            if !state.on_welcome && state.step == WizardStep::ApprovalPolicy =>
        {
            let actions = approval_actions_for_state(state);
            if let Some(ApprovalAction::RuleEntry { bucket, index, .. }) =
                actions.get(state.focused_field).cloned()
            {
                apply_custom_rule_mutation(state, bucket, Some(index), "");
                let new_count = approval_actions_for_state(state).len();
                if new_count > 0 && state.focused_field >= new_count {
                    state.focused_field = new_count - 1;
                }
            }
            None
        }
        KeyCode::Char(' ') => activate_content_field(state, false).await,
        KeyCode::Enter => activate_content_field(state, true).await,
        _ => None,
    }
}

fn apply_custom_rule_mutation(
    state: &mut WizardState,
    bucket: CustomRuleBucket,
    edit_index: Option<usize>,
    raw_input: &str,
) {
    state.error_message = None;
    state.status_message = None;

    let mut rules = CustomApprovalRules::from_raw_csv(
        state.draft.get("CUSTOM_ALLOW_RULES"),
        state.draft.get("CUSTOM_ASK_RULES"),
        state.draft.get("CUSTOM_DENY_RULES"),
    );
    let protected_services: Vec<String> = state
        .draft
        .get("PROTECTED_SERVICES")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    // Empty input on Edit removes the rule cleanly
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        if let Some(idx) = edit_index {
            let list = match bucket {
                CustomRuleBucket::Allow => &mut rules.allow,
                CustomRuleBucket::Ask => &mut rules.ask,
                CustomRuleBucket::Deny => &mut rules.deny,
            };
            if idx < list.len() {
                let removed = list.remove(idx);
                let _ = state
                    .draft
                    .set(bucket.env_key(), CustomApprovalRules::format_csv(list));
                state.status_message =
                    Some(format!("Removed '{}' from {}.", removed, bucket.label()));
            }
        } else {
            state.error_message = Some("Rule cannot be empty.".to_string());
        }
        return;
    }

    let canonical = match normalize_and_validate_rule(trimmed) {
        Ok(c) => c,
        Err(err) => {
            state.error_message = Some(err);
            return;
        }
    };

    if matches!(bucket, CustomRuleBucket::Allow | CustomRuleBucket::Ask) {
        if let Some(reason) = mandatory_deny_conflict_reason(&canonical, &protected_services) {
            state.error_message = Some(format!("{} rejected: {reason}", bucket.label()));
            return;
        }
    }

    // Check cross-bucket Allow / Ask / Deny conflicts before committing
    let other_buckets = match bucket {
        CustomRuleBucket::Allow => [
            (CustomRuleBucket::Ask, &rules.ask),
            (CustomRuleBucket::Deny, &rules.deny),
        ],
        CustomRuleBucket::Ask => [
            (CustomRuleBucket::Allow, &rules.allow),
            (CustomRuleBucket::Deny, &rules.deny),
        ],
        CustomRuleBucket::Deny => [
            (CustomRuleBucket::Allow, &rules.allow),
            (CustomRuleBucket::Ask, &rules.ask),
        ],
    };
    for (other_b, other_list) in other_buckets {
        if other_list
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&canonical))
        {
            state.error_message = Some(format!(
                "Rule conflict: '{canonical}' is already in {}. Remove it there first.",
                other_b.label()
            ));
            return;
        }
    }

    let list = match bucket {
        CustomRuleBucket::Allow => &mut rules.allow,
        CustomRuleBucket::Ask => &mut rules.ask,
        CustomRuleBucket::Deny => &mut rules.deny,
    };

    if let Some(idx) = edit_index {
        if idx < list.len() {
            if list
                .iter()
                .enumerate()
                .any(|(i, existing)| i != idx && existing.eq_ignore_ascii_case(&canonical))
            {
                state.error_message = Some(format!(
                    "Rule '{canonical}' already exists in {}.",
                    bucket.label()
                ));
                return;
            }
            list[idx] = canonical.clone();
            let _ = state
                .draft
                .set(bucket.env_key(), CustomApprovalRules::format_csv(list));
            state.status_message = Some(format!("Updated {} rule: '{canonical}'", bucket.label()));
        }
    } else {
        if list
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&canonical))
        {
            state.error_message = Some(format!(
                "Rule '{canonical}' already exists in {}.",
                bucket.label()
            ));
            return;
        }
        list.push(canonical.clone());
        let _ = state
            .draft
            .set(bucket.env_key(), CustomApprovalRules::format_csv(list));
        state.status_message = Some(format!("Added to {}: '{canonical}'", bucket.label()));
    }
}

fn field_count_for_step(state: &WizardState) -> usize {
    if state.on_welcome {
        return 3; // Quick Setup, Advanced Setup, Cancel
    }
    match state.step {
        WizardStep::AgyCli => cli_actions_for_state(state).len(),
        WizardStep::TelegramBot => telegram_actions_for_state(state).len(),
        WizardStep::OwnerWhitelist => {
            let uid_ok = state
                .draft
                .get("ALLOWED_TELEGRAM_USER_IDS")
                .is_some_and(|u| parse_allowed_user_ids(u).is_ok());
            if uid_ok {
                6 // Authorized UIDs(0), Pair(1), Private-Chat(2..3), Continue(4), Back(5)
            } else {
                5 // Authorized UIDs(0), Pair(1), Private-Chat(2..3), Back(4)
            }
        }
        WizardStep::WorkspaceModel => 3, // Workspace(0), Search(1), Model Picker list(2)
        WizardStep::DirectoriesRuntime => 17, // Roots(0), Extra(1), Policy(2..4), Concurrency(5..8), Timeout(9..12), Persist(13..14), Continue(15), Back(16)
        WizardStep::ExecutionMode => execution_actions_for_state(state).len(),
        WizardStep::ApprovalPolicy => approval_actions_for_state(state).len(),
        WizardStep::TopicsSessions => 11, // Topics(0..1), AutoName(2..3), Persistence(4..5), Retention(6..8), Continue(9), Back(10)
        WizardStep::SystemdRuntime => 27, // AutoStart(0..1), Restart(2..4), Mem(5..8), Log(9..13), BackupPol(14..16), Retention(17..20), Health(21..22), DataDir(23), BackupDir(24), Continue(25), Back(26)
        WizardStep::ReviewInstall => review_actions_for_state(state).len(),
    }
}

async fn trigger_owner_pairing(state: &mut WizardState) {
    state.error_message = None;
    state.status_message = None;
    if state.preflight.service_active {
        state.error_message = Some(
            "Pairing paused: televity.service is active (avoids dual Telegram polling)."
                .to_string(),
        );
        return;
    }
    let Some(tok) = state.draft.get("TELEGRAM_BOT_TOKEN").map(str::to_string) else {
        state.error_message =
            Some("Configure a valid Telegram Bot Token first before pairing.".to_string());
        return;
    };
    let code = generate_pairing_code();
    state.status_message = Some(format!(
        "Pairing active (20s): Send `{code}` to your bot in private chat..."
    ));
    match wait_for_owner_pairing(&tok, &code, Duration::from_secs(20)).await {
        Ok(paired) => {
            let uid_str = paired.user_id.to_string();
            let _ = state.draft.set("OWNER_TELEGRAM_USER_ID", &uid_str);
            let _ = state.draft.set("ALLOWED_TELEGRAM_USER_IDS", &uid_str);
            state.status_message = Some(format!(
                "Paired owner: {} (UID {})",
                paired.first_name, paired.user_id
            ));
        }
        Err(err) => {
            state.error_message = Some(format!("Pairing did not complete: {err}"));
        }
    }
}

async fn reprobe_cli(state: &mut WizardState) {
    state.error_message = None;
    state.status_message = None;
    let custom = state.draft.get("AGY_BIN").map(PathBuf::from);
    state.cli_probe = probe_antigravity_cli(custom.as_deref()).await;
    if state.cli_probe.status == AgyCliStatus::Ready {
        state.sync_models_from_probe();
        state.status_message = Some(state.cli_probe.detail.clone());
        state.focused_field = 0; // Focus `Continue →`
    } else {
        state.error_message = Some(state.cli_probe.detail.clone());
        state.focused_field = 0;
    }
}

async fn retry_cli_auth(state: &mut WizardState) {
    state.error_message = None;
    state.status_message = None;
    reprobe_cli(state).await;
}

async fn activate_content_field(state: &mut WizardState, via_enter: bool) -> Option<WizardExit> {
    if state.on_welcome {
        match state.focused_field {
            0 => {
                state.set_setup_mode(SetupMode::Quick);
                if via_enter {
                    state.continue_from_welcome();
                }
            }
            1 => {
                state.set_setup_mode(SetupMode::Advanced);
                if via_enter {
                    state.continue_from_welcome();
                }
            }
            2 => return Some(WizardExit::Cancelled),
            _ => {}
        }
        return None;
    }

    match state.step {
        WizardStep::AgyCli => {
            let actions = cli_actions_for_state(state);
            if let Some(&action) = actions.get(state.focused_field) {
                match action {
                    CliAction::Continue => state.go_next(false),
                    CliAction::Recheck | CliAction::RetryDetection => reprobe_cli(state).await,
                    CliAction::RetryAuth => retry_cli_auth(state).await,
                    CliAction::InstallGuide => {
                        state.cli_modal = Some(CliInfoModal::InstallGuide);
                        state.cli_modal_scroll = 0;
                        state.cli_modal_notice = None;
                    }
                    CliAction::LoginGuide => {
                        state.cli_modal = Some(CliInfoModal::LoginGuide);
                        state.cli_modal_scroll = 0;
                        state.cli_modal_notice = None;
                    }
                    CliAction::Diagnostics => {
                        state.cli_modal = Some(CliInfoModal::Diagnostics);
                        state.cli_modal_scroll = 0;
                        state.cli_modal_notice = None;
                    }
                    CliAction::ToggleAdvanced => {
                        state.cli_advanced_open = !state.cli_advanced_open;
                        let max_idx = cli_actions_for_state(state).len().saturating_sub(1);
                        if state.focused_field > max_idx {
                            state.focused_field = max_idx;
                        }
                    }
                    CliAction::SpecifyPath => {
                        state.editing = true;
                        state.edit_secret = false;
                        state.edit_buffer = state
                            .draft
                            .get("AGY_BIN")
                            .unwrap_or("/root/.local/bin/agy")
                            .to_string();
                    }
                    CliAction::Back => state.go_prev(),
                }
            }
        }
        WizardStep::TelegramBot => {
            let actions = telegram_actions_for_state(state);
            if let Some(&action) = actions.get(state.focused_field) {
                match action {
                    TelegramAction::BotToken => {
                        state.editing = true;
                        state.edit_secret = true;
                        state.edit_buffer.clear();
                    }
                    TelegramAction::AuthorizedUids => {
                        state.editing = true;
                        state.edit_secret = false;
                        state.edit_buffer = state
                            .draft
                            .get("ALLOWED_TELEGRAM_USER_IDS")
                            .unwrap_or("")
                            .to_string();
                    }
                    TelegramAction::OwnerPairing => {
                        trigger_owner_pairing(state).await;
                        if let Some(cont_idx) = state.continue_field_index() {
                            state.focused_field = cont_idx;
                        }
                    }
                    TelegramAction::TestConnection => {
                        state.error_message = None;
                        state.status_message = None;
                        match state.draft.get("TELEGRAM_BOT_TOKEN").map(str::to_string) {
                            Some(tok) => {
                                let res = validate_bot_token(&tok).await;
                                match res {
                                    Ok(id) => {
                                        state.status_message = Some(format!(
                                            "✓ Ready — Connected: @{} ({})",
                                            id.username, id.first_name
                                        ));
                                        state.bot_identity = Some(id);
                                    }
                                    Err(err) => {
                                        state.error_message =
                                            Some(format!("× Failed — Connection test: {err}"));
                                    }
                                }
                            }
                            None => {
                                state.error_message = Some(
                                    "! Action Required — Enter a Bot Token first.".to_string(),
                                );
                            }
                        }
                    }
                    TelegramAction::Continue => state.go_next(false),
                    TelegramAction::Back => state.go_prev(),
                }
            }
        }
        WizardStep::OwnerWhitelist => {
            let uid_ok = state
                .draft
                .get("ALLOWED_TELEGRAM_USER_IDS")
                .is_some_and(|u| parse_allowed_user_ids(u).is_ok());
            match state.focused_field {
                0 => {
                    state.editing = true;
                    state.edit_secret = false;
                    state.edit_buffer = state
                        .draft
                        .get("ALLOWED_TELEGRAM_USER_IDS")
                        .unwrap_or("")
                        .to_string();
                }
                1 => {
                    trigger_owner_pairing(state).await;
                    if let Some(cont_idx) = state.continue_field_index() {
                        state.focused_field = cont_idx;
                    }
                }
                2 => {
                    let _ = state.draft.set_bool("PRIVATE_CHAT_ONLY", true);
                }
                3 => {
                    let _ = state.draft.set_bool("PRIVATE_CHAT_ONLY", false);
                }
                4 if uid_ok => state.go_next(false),
                4 | 5 => state.go_prev(),
                _ => {}
            }
        }
        WizardStep::WorkspaceModel => match state.focused_field {
            0 => {
                state.editing = true;
                state.edit_secret = false;
                state.edit_buffer = state.draft.get("WORKSPACE_DIR").unwrap_or("").to_string();
            }
            1 => state.model_picker.search_active = true,
            _ => {}
        },
        WizardStep::DirectoriesRuntime => match state.focused_field {
            0 => {
                state.editing = true;
                state.edit_secret = false;
                state.edit_buffer = state
                    .draft
                    .get("ALLOWED_PROJECT_ROOTS")
                    .unwrap_or("/")
                    .to_string();
            }
            1 => {
                state.editing = true;
                state.edit_secret = false;
                state.edit_buffer = state.draft.get("EXTRA_DIRS").unwrap_or("").to_string();
            }
            2..=4 => {
                let (val, _, _) = WORKDIR_POLICY_OPTIONS[state.focused_field - 2];
                let _ = state.draft.set("WORKDIR_POLICY", val);
            }
            5..=8 => {
                let (val, _) = CONCURRENCY_OPTIONS[state.focused_field - 5];
                let _ = state.draft.set("MAX_CONCURRENT_TASKS", val);
            }
            9..=12 => {
                let (val, _) = CLI_TIMEOUT_OPTIONS[state.focused_field - 9];
                let _ = state.draft.set("TASK_TIMEOUT_SECS", val);
            }
            13 => {
                let _ = state.draft.set_bool("SESSION_PERSISTENCE", true);
            }
            14 => {
                let _ = state.draft.set_bool("SESSION_PERSISTENCE", false);
            }
            15 => state.go_next(false),
            16 => state.go_prev(),
            _ => {}
        },
        WizardStep::ExecutionMode => {
            let actions = execution_actions_for_state(state);
            if let Some(&action) = actions.get(state.focused_field) {
                match action {
                    ExecutionAction::PresetSandboxed => {
                        state.apply_execution_preset(ExecutionModePreset::Sandboxed);
                        if via_enter {
                            state.go_next(false);
                        }
                    }
                    ExecutionAction::PresetVpsAdmin => {
                        state.apply_execution_preset(ExecutionModePreset::RootVpsAdmin);
                        if via_enter {
                            state.go_next(false);
                        }
                    }
                    ExecutionAction::PresetYolo => {
                        state.apply_execution_preset(ExecutionModePreset::Yolo);
                        if via_enter {
                            state.go_next(false);
                        }
                    }
                    ExecutionAction::PresetCustom => {
                        state.apply_execution_preset(ExecutionModePreset::Custom);
                        state.focused_field = 4; // Move cleanly into Custom Settings
                    }
                    ExecutionAction::AccountNonRoot => {
                        state.set_allow_root(false);
                        state.execution_preset = ExecutionModePreset::Custom;
                        if via_enter {
                            state.focused_field = 6; // Move cleanly to Terminal Sandbox
                        }
                    }
                    ExecutionAction::AccountRoot => {
                        state.set_allow_root(true);
                        state.execution_preset = ExecutionModePreset::Custom;
                        if via_enter {
                            state.focused_field = 6; // Move cleanly to Terminal Sandbox
                        }
                    }
                    ExecutionAction::SandboxEnabled => {
                        state.set_terminal_sandbox(true);
                        state.execution_preset = ExecutionModePreset::Custom;
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ExecutionAction::SandboxDisabled => {
                        state.set_terminal_sandbox(false);
                        state.execution_preset = ExecutionModePreset::Custom;
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ExecutionAction::QuickApprovalBalanced => {
                        state
                            .draft
                            .set_permission_mode(ApprovalPolicyMode::Balanced);
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ExecutionAction::QuickApprovalStrict => {
                        state.draft.set_permission_mode(ApprovalPolicyMode::Strict);
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ExecutionAction::QuickApprovalCustom => {
                        state.draft.set_permission_mode(ApprovalPolicyMode::Custom);
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ExecutionAction::QuickApprovalYolo => {
                        state.draft.set_permission_mode(ApprovalPolicyMode::Yolo);
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ExecutionAction::Continue => state.go_next(false),
                    ExecutionAction::Back => state.go_prev(),
                    ExecutionAction::ViewDetails => {
                        state.cli_modal = Some(CliInfoModal::ExecutionDetails);
                        state.cli_modal_scroll = 0;
                        state.cli_modal_notice = None;
                    }
                }
            }
        }
        WizardStep::ApprovalPolicy => {
            let actions = approval_actions_for_state(state);
            if let Some(action) = actions.get(state.focused_field).cloned() {
                match action {
                    ApprovalAction::PolicyBalanced => {
                        state.error_message = None;
                        state
                            .draft
                            .set_permission_mode(ApprovalPolicyMode::Balanced);
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ApprovalAction::PolicyStrict => {
                        state.error_message = None;
                        state.draft.set_permission_mode(ApprovalPolicyMode::Strict);
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ApprovalAction::PolicyCustom => {
                        state.error_message = None;
                        state.draft.set_permission_mode(ApprovalPolicyMode::Custom);
                        if via_enter {
                            // Focus first Custom Rule Editor item (index 4)
                            state.focused_field = 4;
                        }
                    }
                    ApprovalAction::PolicyYolo => {
                        state.error_message = None;
                        state.draft.set_permission_mode(ApprovalPolicyMode::Yolo);
                        state.execution_preset = infer_execution_preset(&state.draft);
                        if via_enter {
                            if let Some(cont) = state.continue_field_index() {
                                state.focused_field = cont;
                            }
                        }
                    }
                    ApprovalAction::RuleEntry {
                        bucket,
                        index,
                        rule,
                    } => {
                        state.rule_edit_target = Some(RuleEditTarget::Edit { bucket, index });
                        state.editing = true;
                        state.edit_secret = false;
                        state.edit_buffer = rule;
                    }
                    ApprovalAction::AddRule(bucket) => {
                        state.rule_edit_target = Some(RuleEditTarget::Add(bucket));
                        state.editing = true;
                        state.edit_secret = false;
                        state.edit_buffer.clear();
                    }
                    ApprovalAction::ToggleProtectedSection => {
                        state.approval_protected_open = !state.approval_protected_open;
                        let max_idx = approval_actions_for_state(state).len().saturating_sub(1);
                        if state.focused_field > max_idx {
                            state.focused_field = max_idx;
                        }
                    }
                    ApprovalAction::ProtectedPreset(i) => {
                        if let Some((svc, _)) = PROTECTED_SERVICE_PRESETS.get(i) {
                            let next = toggle_csv_item(state.draft.get("PROTECTED_SERVICES"), svc);
                            let _ = state.draft.set("PROTECTED_SERVICES", next);
                            let eff = EffectiveApprovalConfig::from_env(&state.draft);
                            state.error_message = if eff.is_valid() {
                                None
                            } else {
                                Some(eff.validation_errors.join(" | "))
                            };
                        }
                    }
                    ApprovalAction::EditCustomProtectedServices => {
                        state.rule_edit_target = Some(RuleEditTarget::ProtectedServices);
                        state.editing = true;
                        state.edit_secret = false;
                        state.edit_buffer = state
                            .draft
                            .get("PROTECTED_SERVICES")
                            .unwrap_or("")
                            .to_string();
                    }
                    ApprovalAction::ToggleTimeoutSection => {
                        state.approval_timeout_open = !state.approval_timeout_open;
                        let max_idx = approval_actions_for_state(state).len().saturating_sub(1);
                        if state.focused_field > max_idx {
                            state.focused_field = max_idx;
                        }
                    }
                    ApprovalAction::TimeoutOption(i) => {
                        if let Some((ttl, _)) = APPROVAL_TTL_OPTIONS.get(i) {
                            let _ = state.draft.set("APPROVAL_TTL_SECS", *ttl);
                            state.status_message =
                                Some(format!("Approval timeout set to {ttl} seconds."));
                            if via_enter {
                                state.approval_timeout_open = false;
                                if let Some(cont) = state.continue_field_index() {
                                    state.focused_field = cont;
                                }
                            }
                        }
                    }
                    ApprovalAction::Continue => state.go_next(false),
                    ApprovalAction::Back => state.go_prev(),
                    ApprovalAction::ViewDetails => {
                        state.cli_modal = Some(CliInfoModal::ApprovalDetails);
                        state.cli_modal_scroll = 0;
                        state.cli_modal_notice = None;
                    }
                }
            }
        }
        WizardStep::TopicsSessions => match state.focused_field {
            0 => {
                let _ = state.draft.set_bool("TOPICS_ENABLED", true);
            }
            1 => {
                let _ = state.draft.set_bool("TOPICS_ENABLED", false);
            }
            2 => {
                let _ = state.draft.set_bool("TOPIC_AUTO_NAME", true);
            }
            3 => {
                let _ = state.draft.set_bool("TOPIC_AUTO_NAME", false);
            }
            4 => {
                let _ = state.draft.set_bool("SESSION_PERSISTENCE", true);
            }
            5 => {
                let _ = state.draft.set_bool("SESSION_PERSISTENCE", false);
            }
            6..=8 => {
                let (val, _, _) = SESSION_RETENTION_OPTIONS[state.focused_field - 6];
                let _ = state.draft.set("SESSION_HISTORY_RETENTION", val);
            }
            9 => state.go_next(false),
            10 => state.go_prev(),
            _ => {}
        },
        WizardStep::SystemdRuntime => match state.focused_field {
            0 => {
                let _ = state.draft.set_bool("SYSTEMD_AUTO_START", true);
            }
            1 => {
                let _ = state.draft.set_bool("SYSTEMD_AUTO_START", false);
            }
            2..=4 => {
                let (val, _, _) = RESTART_POLICY_OPTIONS[state.focused_field - 2];
                let _ = state.draft.set("SYSTEMD_RESTART_POLICY", val);
            }
            5..=8 => {
                let (val, _) = MEMORY_LIMIT_OPTIONS[state.focused_field - 5];
                let _ = state.draft.set("SYSTEMD_MEMORY_LIMIT", val);
            }
            9..=13 => {
                let (lvl, _, _) = LOG_LEVEL_OPTIONS[state.focused_field - 9];
                let _ = state.draft.set("RUST_LOG", format_rust_log_for_level(lvl));
            }
            14..=16 => {
                let (pol, _, _) = BACKUP_POLICY_OPTIONS[state.focused_field - 14];
                let _ = state.draft.set("BACKUP_POLICY", pol);
            }
            17..=20 => {
                let (ret, _) = BACKUP_RETENTION_OPTIONS[state.focused_field - 17];
                let _ = state.draft.set("BACKUP_RETENTION", ret);
            }
            21 => {
                let _ = state.draft.set_bool("SERVICE_HEALTH_CHECK", true);
            }
            22 => {
                let _ = state.draft.set_bool("SERVICE_HEALTH_CHECK", false);
            }
            23 => {
                state.editing = true;
                state.edit_buffer = state
                    .draft
                    .get("DATA_DIR")
                    .unwrap_or("/var/lib/televity/data")
                    .to_string();
            }
            24 => {
                state.editing = true;
                state.edit_buffer = state
                    .draft
                    .get("BACKUP_DIR")
                    .unwrap_or(DEFAULT_BACKUP_DIR)
                    .to_string();
            }
            25 => state.go_next(false),
            26 => state.go_prev(),
            _ => {}
        },
        WizardStep::ReviewInstall => {
            let actions = review_actions_for_state(state);
            if let Some(&action) = actions.get(state.focused_field) {
                match action {
                    ReviewAction::InstallOrApply => execute_final_install(state, true),
                    ReviewAction::SaveOnly => execute_final_install(state, false),
                    ReviewAction::EditSection => state.open_section_modal(),
                    ReviewAction::Back => state.go_prev(),
                    ReviewAction::Cancel => return Some(WizardExit::Cancelled),
                }
            }
        }
    }
    None
}

const SYSTEMD_UNIT_NAME: &str = "televity.service";
const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/televity.service";

#[derive(Debug, Clone, PartialEq, Eq)]
enum ServiceActivationPlan {
    SkipConfigOnly,
    SkipSystemdUnavailable,
    ErrorMissingUnit,
    ErrorRequiresRoot,
    EnableAndStart,
    Restart,
}

fn plan_service_activation(
    start_service: bool,
    is_prod_env: bool,
    systemd_available: bool,
    unit_exists: bool,
    is_root: bool,
    is_enabled: bool,
) -> ServiceActivationPlan {
    if !start_service || !is_prod_env {
        return ServiceActivationPlan::SkipConfigOnly;
    }
    if !systemd_available {
        return ServiceActivationPlan::SkipSystemdUnavailable;
    }
    if !unit_exists {
        return ServiceActivationPlan::ErrorMissingUnit;
    }
    if !is_root {
        return ServiceActivationPlan::ErrorRequiresRoot;
    }
    if is_enabled {
        ServiceActivationPlan::Restart
    } else {
        ServiceActivationPlan::EnableAndStart
    }
}

fn execute_final_install(state: &mut WizardState, start_service: bool) {
    let is_prod_env = state.env_path == Path::new(PRODUCTION_ENV_PATH);
    let unit_exists = Path::new(SYSTEMD_UNIT_PATH).exists();
    let is_root = is_running_as_root();
    let is_enabled = if is_prod_env && state.preflight.systemd_available && unit_exists {
        StdCommand::new("systemctl")
            .args(["is-enabled", "--quiet", SYSTEMD_UNIT_NAME])
            .status()
            .is_ok_and(|s| s.success())
    } else {
        false
    };

    let plan = plan_service_activation(
        start_service,
        is_prod_env,
        state.preflight.systemd_available,
        unit_exists,
        is_root,
        is_enabled,
    );

    match plan {
        ServiceActivationPlan::ErrorMissingUnit => {
            state.error_message = Some(format!(
                "Systemd unit {SYSTEMD_UNIT_PATH} is not installed yet. Run 'sudo bash deploy/install.sh' to install binaries and the service unit, or choose Save Configuration Only."
            ));
            return;
        }
        ServiceActivationPlan::ErrorRequiresRoot => {
            state.error_message = Some(
                "Enabling or starting televity.service requires root privileges. Re-run with sudo, choose Save Configuration Only, or run: sudo systemctl enable --now televity"
                    .to_string(),
            );
            return;
        }
        _ => {}
    }

    let activate_systemd = matches!(
        plan,
        ServiceActivationPlan::EnableAndStart | ServiceActivationPlan::Restart
    );
    let needs_enable = plan == ServiceActivationPlan::EnableAndStart;

    match state.save_configuration(|_| {
        if activate_systemd {
            let reload_ok = StdCommand::new("systemctl")
                .args(["daemon-reload"])
                .status()
                .is_ok_and(|s| s.success());
            if !reload_ok {
                return Err("systemctl daemon-reload failed".to_string());
            }
            if needs_enable {
                let enable_ok = StdCommand::new("systemctl")
                    .args(["enable", SYSTEMD_UNIT_NAME])
                    .status()
                    .is_ok_and(|s| s.success());
                if !enable_ok {
                    return Err(format!("systemctl enable {SYSTEMD_UNIT_NAME} failed"));
                }
            }
            let ok = StdCommand::new("systemctl")
                .args(["restart", SYSTEMD_UNIT_NAME])
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                return Err(format!("systemctl restart {SYSTEMD_UNIT_NAME} failed"));
            }
            let active = StdCommand::new("systemctl")
                .args(["is-active", "--quiet", SYSTEMD_UNIT_NAME])
                .status()
                .is_ok_and(|s| s.success());
            if !active {
                return Err(format!(
                    "{SYSTEMD_UNIT_NAME} failed health check after restart (check: journalctl -u televity -n 50)"
                ));
            }
        }
        Ok(())
    }) {
        Ok(backup_dir) => {
            let mut steps = vec!["✓ Save Configuration (atomic 0600)".to_string()];
            match plan {
                ServiceActivationPlan::EnableAndStart => {
                    steps.push(format!("✓ Enable Service ({SYSTEMD_UNIT_NAME})"));
                    steps.push(format!("✓ Start Service ({SYSTEMD_UNIT_NAME})"));
                    steps.push("✓ Service Health Check Passed".to_string());
                }
                ServiceActivationPlan::Restart => {
                    steps.push(format!("✓ Restart Service ({SYSTEMD_UNIT_NAME})"));
                    steps.push("✓ Service Health Check Passed".to_string());
                }
                ServiceActivationPlan::SkipSystemdUnavailable => {
                    steps.push(
                        "• Service Start skipped (systemd unavailable — configuration saved only)"
                            .to_string(),
                    );
                }
                _ => {
                    steps.push("• Service Start skipped (configuration saved only)".to_string());
                }
            }
            state.completed = Some(WizardCompletionSummary {
                env_path: state.env_path.clone(),
                started_service: activate_systemd,
                backup_dir,
                install_steps: steps,
            });
            state.focused_field = 0;
            state.error_message = None;
            state.status_message = Some("Installation complete. Press Enter to exit.".to_string());
        }
        Err(err) => state.error_message = Some(err),
    }
}

pub fn draw_wizard(frame: &mut Frame<'_>, state: &WizardState, theme: &TuiTheme) -> WizardHitboxes {
    let col = content_column(frame.area(), MAX_CONTENT_WIDTH);
    // Big ASCII logo is rendered ONLY on Welcome Screen and Installation Complete
    let wants_big_banner = state.on_welcome || state.completed.is_some();
    let banner = (wants_big_banner && col.height >= 24 && col.width >= 29)
        .then(|| render_branding_banner_lines(col.width.saturating_sub(2) as usize, theme.cap));
    let header_h = banner.as_ref().map_or(1, |lines| lines.len() as u16 + 2);
    let progress_h: u16 = if state.on_welcome {
        0
    } else if col.height >= 26 {
        3
    } else {
        1
    };
    let footer_h: u16 = 1;
    let max_body_h = col
        .height
        .saturating_sub(header_h + progress_h + footer_h)
        .max(8);

    // Compact adaptive body height so navigation items stay close to content without giant blank gaps
    let desired_body_h: u16 = if state.completed.is_some()
        || (!state.on_welcome && state.step == WizardStep::WorkspaceModel)
    {
        max_body_h.min(20)
    } else {
        let preview = build_step_body_lines(state, theme);
        let (vis_rows, _, _) =
            compute_wrapped_layout(&preview.lines, col.width.saturating_sub(2), None);
        (vis_rows as u16).saturating_add(3).clamp(8, max_body_h)
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_h),
            Constraint::Length(progress_h),
            Constraint::Length(desired_body_h),
            Constraint::Length(footer_h),
            Constraint::Min(0),
        ])
        .split(col);

    let (step_idx, total_steps) = state.display_step_position();
    if let Some(lines) = banner {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(theme.border));
        frame.render_widget(Paragraph::new(lines).block(block), chunks[0]);
    } else {
        let hdr_title = if state.on_welcome {
            "Televity Setup".to_string()
        } else if state.completed.is_some() {
            "Setup Summary".to_string()
        } else {
            format!(
                "{} — Step {step_idx} of {total_steps}",
                state.setup_mode.short_name()
            )
        };
        render_compact_header(frame, chunks[0], &hdr_title, None, theme);
    }

    if progress_h >= 3 {
        let progress_title = if state.completed.is_some() {
            "Setup Summary".to_string()
        } else {
            format!(
                "{} — {}",
                state.display_step_title(),
                state.setup_mode.short_name()
            )
        };
        render_step_progress(
            frame,
            chunks[1],
            if state.completed.is_some() {
                total_steps
            } else {
                step_idx
            },
            total_steps,
            &progress_title,
            theme,
        );
    } else if progress_h == 1 {
        let pct = ((if state.completed.is_some() {
            total_steps
        } else {
            step_idx
        } * 100)
            / total_steps.max(1))
        .min(100);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(
                    " Step {step_idx}/{total_steps} ({pct}%) — {}",
                    state.display_step_title()
                ),
                theme.muted_style(),
            ))),
            chunks[1],
        );
    }

    let mut hitboxes = WizardHitboxes::default();
    if let Some(done) = &state.completed {
        draw_installation_complete(frame, chunks[2], state, done, theme, &mut hitboxes);
    } else {
        draw_step_body(frame, chunks[2], state, theme, &mut hitboxes);
    }

    let hint = if state.completed.is_some() {
        "Enter: Done  ·  Esc: Exit"
    } else if !state.on_welcome && state.step == WizardStep::WorkspaceModel {
        "↑/↓ Move  ·  Enter Select & Continue  ·  Space Select  ·  / Search  ·  E Edit Workspace  ·  Esc Back"
    } else {
        "↑/↓ Move  ·  Enter Select  ·  Space Toggle  ·  Esc Back  ·  Ctrl+C Cancel"
    };
    render_cli_hint_footer(
        frame,
        chunks[3],
        state.error_message.as_deref(),
        state.status_message.as_deref(),
        hint,
        theme,
    );

    if let Some(modal) = &state.section_modal {
        hitboxes.modal = Some(render_selector_modal(frame, modal, theme));
    } else if state.show_help {
        render_help_modal(
            frame,
            "Keyboard Controls",
            &[
                "↑ / ↓           : Move highlight through the list",
                "Enter           : Select highlighted option or edit field",
                "Space           : Toggle checkbox / select option",
                "Esc             : Go back one step or close modal",
                "Ctrl+C          : Cancel safely without saving changes",
                "",
                "Press Enter or Esc to close.",
            ],
            theme,
        );
    } else if let Some(modal_kind) = state.cli_modal {
        let title = match modal_kind {
            CliInfoModal::InstallGuide => "Official Antigravity CLI Installation Guide",
            CliInfoModal::LoginGuide => "Antigravity CLI Login Instructions",
            CliInfoModal::Diagnostics => "Antigravity CLI Diagnostics",
            CliInfoModal::ExecutionDetails => "Execution Mode, Privileges & Sandbox Details",
            CliInfoModal::ApprovalDetails => "Approval Policy, Custom Rules & Guardrails Details",
        };
        let footer_hint = match modal_kind {
            CliInfoModal::InstallGuide => {
                "↑/↓ Scroll · c Copy Install Cmd · o Official Docs · Enter/Esc Close"
            }
            CliInfoModal::LoginGuide => {
                "↑/↓ Scroll · c Copy Login Cmd · o Official Docs · Enter/Esc Close"
            }
            CliInfoModal::Diagnostics
            | CliInfoModal::ExecutionDetails
            | CliInfoModal::ApprovalDetails => "↑/↓ Scroll · Enter/Esc Close",
        };
        let modal_lines = build_cli_modal_lines(state, modal_kind, theme);
        render_scrollable_guide_modal(
            frame,
            title,
            modal_lines,
            state.cli_modal_scroll,
            state.cli_modal_notice.as_deref(),
            footer_hint,
            theme,
        );
    }

    hitboxes
}

fn build_cli_modal_lines(
    state: &WizardState,
    modal_kind: CliInfoModal,
    theme: &TuiTheme,
) -> Vec<Line<'static>> {
    let cmd_style = Style::default().fg(theme.ok).add_modifier(Modifier::BOLD);
    let url_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::UNDERLINED);

    match modal_kind {
        CliInfoModal::InstallGuide => vec![
            Line::from(Span::styled(
                "Official Installation Command (Linux / VPS):",
                theme.title_style(),
            )),
            Line::from(Span::styled(
                format!("  {OFFICIAL_CLI_INSTALL_CMD}"),
                cmd_style,
            )),
            Line::from(""),
            Line::from(Span::styled("Verify Installation:", theme.title_style())),
            Line::from(Span::styled("  agy --version", cmd_style)),
            Line::from(""),
            Line::from(Span::styled("Default Binary Path:", theme.title_style())),
            Line::from(Span::styled("  ~/.local/bin/agy", cmd_style)),
            Line::from(""),
            Line::from(Span::styled(
                "If `agy` is not found in PATH:",
                theme.title_style(),
            )),
            Line::from("  Check that the binary exists and inspect your shell PATH:"),
            Line::from(Span::styled("  ls -la ~/.local/bin/agy", cmd_style)),
            Line::from(Span::styled("  which agy || echo \"$PATH\"", cmd_style)),
            Line::from("  Add ~/.local/bin to your shell profile (~/.bashrc / ~/.zshrc):"),
            Line::from(Span::styled(
                "  export PATH=\"$HOME/.local/bin:$PATH\"",
                cmd_style,
            )),
            Line::from("  Or set a custom path via Advanced Options: Specify CLI Path."),
            Line::from(""),
            Line::from(Span::styled("Official Documentation:", theme.title_style())),
            Line::from(Span::styled(
                format!("  {OFFICIAL_CLI_DOCS_URL}"),
                url_style,
            )),
            Line::from(""),
            Line::from(Span::styled("Next Step:", theme.title_style())),
            Line::from("  Close this guide (Enter / Esc) and select Retry Detection."),
        ],
        CliInfoModal::LoginGuide => vec![
            Line::from(Span::styled(
                "Normal Authentication (local machine with browser):",
                theme.title_style(),
            )),
            Line::from(Span::styled("  agy login", cmd_style)),
            Line::from(""),
            Line::from(Span::styled(
                "Headless VPS / SSH Authentication (recommended on VPS):",
                theme.title_style(),
            )),
            Line::from(Span::styled(
                format!("  {OFFICIAL_CLI_LOGIN_HEADLESS_CMD}"),
                cmd_style,
            )),
            Line::from(""),
            Line::from(Span::styled("How --no-browser works:", theme.title_style())),
            Line::from("  Running `agy login --no-browser` prints an authentication URL"),
            Line::from("  in your terminal. Open that URL in the browser on your own"),
            Line::from("  laptop or phone, sign in, and follow the prompt to finish."),
            Line::from("  No graphical browser is required on this VPS."),
            Line::from(""),
            Line::from(Span::styled("Verify Authentication:", theme.title_style())),
            Line::from(Span::styled("  agy login --status", cmd_style)),
            Line::from(Span::styled("  agy models", cmd_style)),
            Line::from(""),
            Line::from(Span::styled("Official Documentation:", theme.title_style())),
            Line::from(Span::styled(
                format!("  {OFFICIAL_CLI_DOCS_URL}"),
                url_style,
            )),
            Line::from(""),
            Line::from(Span::styled("Next Step:", theme.title_style())),
            Line::from("  Close this guide (Enter / Esc) and select Retry Authentication."),
        ],
        CliInfoModal::Diagnostics => {
            let guidance = state.cli_probe.guidance.clone().unwrap_or_else(|| {
                "Run `agy --version` and `agy login --status` manually to inspect CLI output."
                    .to_string()
            });
            vec![
                Line::from(Span::styled("Binary Path:", theme.title_style())),
                Line::from(format!("  {}", state.cli_probe.binary_path.display())),
                Line::from(""),
                Line::from(Span::styled("CLI Version:", theme.title_style())),
                Line::from(format!(
                    "  {}",
                    state
                        .cli_probe
                        .version
                        .as_deref()
                        .unwrap_or("(unavailable)")
                )),
                Line::from(""),
                Line::from(Span::styled("Error Detail:", theme.title_style())),
                Line::from(Span::styled(
                    format!("  {}", state.cli_probe.detail),
                    theme.err_style(),
                )),
                Line::from(""),
                Line::from(Span::styled("Recommended Fix:", theme.title_style())),
                Line::from(format!("  {guidance}")),
                Line::from(""),
                Line::from("Close this modal (Enter / Esc) and select Retry Detection."),
            ]
        }
        CliInfoModal::ExecutionDetails => vec![
            Line::from(Span::styled(
                "How Presets & Custom Mode Work:",
                theme.title_style(),
            )),
            Line::from("  • Sandboxed: runs systemd as dedicated non-root `televity`,"),
            Line::from("    ALLOW_ROOT=false, terminal sandbox ON (--mode auto)."),
            Line::from("  • VPS Administrator: runs systemd as `root`, ALLOW_ROOT=true,"),
            Line::from("    terminal sandbox OFF (standard mode; no --sandbox / --mode auto)."),
            Line::from("  • YOLO — No Approval: disables terminal sandbox and passes"),
            Line::from("    `--dangerously-skip-permissions` for unattended tool execution"),
            Line::from("    under the configured OS service account privileges."),
            Line::from("  • Custom: lets you combine a supported Service Account with"),
            Line::from("    Terminal Sandbox Enabled or Disabled independently."),
            Line::from(""),
            Line::from(Span::styled(
                "Unsupported Combinations Blocked:",
                theme.title_style(),
            )),
            Line::from("  • YOLO cannot be combined with Terminal Sandbox Enabled."),
            Line::from("  • SERVICE_USER=root with ALLOW_ROOT=false is refused at startup."),
            Line::from("  • ALLOW_ROOT=true cannot elevate a non-root systemd user to root."),
            Line::from("  • Switching Service Account requires updating systemd `User=`"),
            Line::from("    and DATA_DIR / WORKSPACE_DIR / .env ownership (not just .env)."),
            Line::from(""),
            Line::from(Span::styled(
                "Protection Boundaries in YOLO Mode:",
                theme.title_style(),
            )),
            Line::from("  • Guaranteed by bridge: Telegram UID whitelist, private-chat check,"),
            Line::from("    env secret stripping, output redaction, /admin Protected Services,"),
            Line::from("    and /send credential blocks remain active."),
            Line::from("  • CLI deny rules are still passed, but indirect commands/scripts"),
            Line::from("    can run with the OS service account's full privileges."),
            Line::from(""),
            Line::from("Press Enter or Esc to return to Step 6."),
        ],
        CliInfoModal::ApprovalDetails => vec![
            Line::from(Span::styled("Runtime Policy Modes:", theme.title_style())),
            Line::from("  • Balanced: routine reads/builds run automatically; sensitive"),
            Line::from("    mutations (rm, ufw, apt, systemctl stop, git push) ask Telegram."),
            Line::from("  • Strict: only pure read-only inspection runs automatically;"),
            Line::from("    all bridge-checked mutations & writes require Telegram approval."),
            Line::from("  • Custom Rules: adds your Allow / Ask / Deny rules onto Balanced."),
            Line::from("  • YOLO — No Approval: skips routine tool approval prompts via"),
            Line::from("    --dangerously-skip-permissions (sandbox disabled). Bridge UID"),
            Line::from("    auth, secret scrubbing, and Protected Services remain active,"),
            Line::from("    but indirect commands run with the OS service account's access."),
            Line::from(""),
            Line::from(Span::styled(
                "Precedence & Mandatory Protections:",
                theme.title_style(),
            )),
            Line::from("  • Precedence is always: Mandatory/Protected Deny > Custom Deny"),
            Line::from("    > Custom Ask > Custom Allow."),
            Line::from("  • Global wildcards (`*`) are never created or accepted."),
            Line::from("  • Protected Services are hard-blocked in bridge preflight, /admin,"),
            Line::from("    and CLI permissions.deny (cannot be bypassed by normal Approve)."),
            Line::from("  • ApprovedTurnGrant unlocks only the exact approved command for"),
            Line::from("    a single turn (never weakens deny or unrelated ask rules)."),
            Line::from(""),
            Line::from(Span::styled(
                "Rule Syntax & Backend Scope:",
                theme.title_style(),
            )),
            Line::from("  • Enter plain commands (e.g. `docker restart`, `curl`, `npm`) or"),
            Line::from("    `command(...)`, `read_file(/path)`, `write_file(/path)`."),
            Line::from("  • Bridge preflight evaluates prompt intent + /admin; CLI enforces"),
            Line::from("    exact command/file rules inside `--settings` permissions JSON."),
            Line::from(""),
            Line::from("Press Enter or Esc to return to Step 7."),
        ],
    }
}

/// Copy a guide command to a local graphical clipboard when available (NEVER executes the command
/// and NEVER assumes a graphical session exists on a headless VPS).
fn try_copy_guide_command(command: &str) -> String {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
    let has_x11 = std::env::var_os("DISPLAY").is_some();
    let candidates: &[(&str, &[&str])] = if has_wayland {
        &[("wl-copy", &[]), ("xclip", &["-selection", "clipboard"])]
    } else if has_x11 {
        &[
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    } else {
        &[]
    };
    for (bin, args) in candidates {
        if let Ok(mut child) = StdCommand::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(command.as_bytes()).is_ok() {
                    drop(stdin);
                    return format!("Copied to clipboard: {command}");
                }
            }
        }
    }
    format!("Headless SSH (no clipboard tool) — select & copy: {command}")
}

/// Open the official documentation URL ONLY when a graphical desktop session exists.
/// On a headless VPS/SSH, never assumes a browser exists and shows the URL directly.
fn try_open_official_docs() -> String {
    let has_gui =
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    if has_gui
        && StdCommand::new("xdg-open")
            .arg(OFFICIAL_CLI_DOCS_URL)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    {
        return format!("Opened official docs in browser: {OFFICIAL_CLI_DOCS_URL}");
    }
    format!("Headless VPS (no browser) — open on your device: {OFFICIAL_CLI_DOCS_URL}")
}

fn with_centered_version_title<'a>(
    block: Block<'a>,
    area_width: u16,
    left_title_width: usize,
    theme: &TuiTheme,
) -> Block<'a> {
    let version_label = format!(" v{} ", env!("CARGO_PKG_VERSION"));
    let inner_w = area_width.saturating_sub(2) as usize;
    let ver_w = version_label.len();
    if inner_w < ver_w + 2 {
        return block;
    }
    let center_start = (inner_w - ver_w) / 2;
    if left_title_width < center_start {
        block.title_top(
            Line::from(Span::styled(version_label, theme.muted_style()))
                .alignment(Alignment::Center),
        )
    } else {
        block
    }
}

fn draw_step_body(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &WizardState,
    theme: &TuiTheme,
    hitboxes: &mut WizardHitboxes,
) {
    let title = if state.on_welcome {
        " Welcome ".to_string()
    } else {
        let (step_idx, total_steps) = state.display_step_position();
        format!(
            " Step {step_idx} of {total_steps} — {} ",
            state.display_step_title()
        )
    };
    if !state.on_welcome && state.step == WizardStep::WorkspaceModel {
        let left_w = UnicodeWidthStr::width(title.as_str());
        let block = with_centered_version_title(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(title, theme.title_style())),
            area.width,
            left_w,
            theme,
        );
        let inner = block.inner(area);
        frame.render_widget(block, area);
        draw_workspace_model_step(frame, inner, state, theme, hitboxes);
        return;
    }

    let body = build_step_body_lines(state, theme);
    let inner_w = area.width.saturating_sub(2).max(1);
    let viewport_h = area.height.saturating_sub(2) as usize;
    let (total_visual_lines, focused_visual, visual_offsets) =
        compute_wrapped_layout(&body.lines, inner_w, body.focused_line);
    let scroll_y = compute_scroll_offset(focused_visual, total_visual_lines, viewport_h);
    let block_title = if total_visual_lines > viewport_h && viewport_h > 0 {
        let start = (scroll_y as usize) + 1;
        let end = ((scroll_y as usize) + viewport_h).min(total_visual_lines);
        let up = if scroll_y > 0 { "↑" } else { " " };
        let dn = if end < total_visual_lines { "↓" } else { " " };
        format!("{title}[{up}{dn} {start}-{end}/{total_visual_lines}] ")
    } else {
        title
    };
    let left_w = UnicodeWidthStr::width(block_title.as_str());
    let mut base_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.border));
    if !block_title.is_empty() {
        base_block = base_block.title(Span::styled(block_title, theme.title_style()));
    }
    let block = with_centered_version_title(base_block, area.width, left_w, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    for (field_idx, line_idx) in &body.field_line_map {
        let vis_y = visual_offsets.get(*line_idx).copied().unwrap_or(*line_idx);
        if vis_y >= scroll_y as usize && vis_y < (scroll_y as usize) + viewport_h {
            let rel_y = (vis_y - scroll_y as usize) as u16;
            hitboxes.body_rows.push((
                *field_idx,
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
        Paragraph::new(body.lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll_y, 0)),
        inner,
    );
}

fn push_interactive(
    lines: &mut Vec<Line<'static>>,
    map: &mut Vec<(usize, usize)>,
    focused_line: &mut Option<usize>,
    field_idx: usize,
    is_focused: bool,
    line: Line<'static>,
) {
    let idx = lines.len();
    if is_focused {
        *focused_line = Some(idx);
    }
    map.push((field_idx, idx));
    lines.push(line);
}

fn continue_action_line(state: &WizardState, focused: bool, theme: &TuiTheme) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    match state.validate_current_step() {
        Ok(()) => {
            let style = if focused {
                theme.selected_style()
            } else {
                theme.ok_style()
            };
            Line::from(Span::styled(format!("{prefix}Continue →"), style))
        }
        Err(reason) => {
            let style = if focused {
                theme.warn_style()
            } else {
                theme.muted_style()
            };
            Line::from(Span::styled(
                format!("{prefix}Continue →  ({reason})"),
                style,
            ))
        }
    }
}

fn build_step_body_lines(state: &WizardState, theme: &TuiTheme) -> BodyRenderResult {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut map: Vec<(usize, usize)> = Vec::new();
    let mut focused_line: Option<usize> = None;

    if state.on_welcome {
        lines.push(Line::from(Span::styled(
            "Select setup mode (Enter to start):",
            theme.title_style(),
        )));
        lines.push(Line::from(""));
        push_interactive(
            &mut lines,
            &mut map,
            &mut focused_line,
            0,
            state.focused_field == 0,
            selectable_radio(
                state.focused_field == 0,
                state.setup_mode == SetupMode::Quick,
                SetupMode::Quick.label(),
                theme,
            ),
        );
        push_interactive(
            &mut lines,
            &mut map,
            &mut focused_line,
            1,
            state.focused_field == 1,
            selectable_radio(
                state.focused_field == 1,
                state.setup_mode == SetupMode::Advanced,
                SetupMode::Advanced.label(),
                theme,
            ),
        );
        lines.push(Line::from(""));
        push_interactive(
            &mut lines,
            &mut map,
            &mut focused_line,
            2,
            state.focused_field == 2,
            selectable_action(state.focused_field == 2, "Cancel", false, theme),
        );
        return BodyRenderResult {
            lines,
            field_line_map: map,
            focused_line,
        };
    }

    match state.step {
        WizardStep::AgyCli => {
            if state.setup_mode == SetupMode::Advanced {
                lines.push(Line::from(Span::styled(
                    "System & Dependencies:",
                    theme.title_style(),
                )));
                for chk in &state.preflight.checks {
                    let badge_style = match chk.status {
                        CheckStatus::Pass => theme.ok_style(),
                        CheckStatus::Warning => theme.warn_style(),
                        CheckStatus::Failed => theme.err_style(),
                    };
                    lines.push(Line::from(vec![
                        Span::styled(format!("  [{:4}] ", chk.status.badge()), badge_style),
                        Span::styled(
                            format!("{}: ", chk.name),
                            Style::default().add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(chk.detail.clone()),
                    ]));
                }
                lines.push(Line::from(""));
            }

            match &state.cli_probe.status {
                AgyCliStatus::Ready => {
                    lines.push(Line::from(Span::styled(
                        "✓ Ready — Antigravity CLI",
                        theme.ok_style(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(Line::from("  Installed:        Yes"));
                    lines.push(Line::from(format!(
                        "  Version:          {}",
                        state.cli_probe.version.as_deref().unwrap_or("detected")
                    )));
                    lines.push(Line::from("  Authenticated:    Yes"));
                    lines.push(Line::from(format!(
                        "  Available Models: {}",
                        state.cli_probe.models.len()
                    )));
                    if state.setup_mode == SetupMode::Advanced {
                        lines.push(Line::from(format!(
                            "  Diagnostics:      {}",
                            state.cli_probe.detail
                        )));
                    }
                }
                AgyCliStatus::MissingBinary | AgyCliStatus::NotExecutable => {
                    lines.push(Line::from(Span::styled(
                        "! Action Required — Antigravity CLI Not Found",
                        theme.warn_style(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(Line::from("  Installed:        No"));
                    lines.push(Line::from("  Authenticated:    No"));
                    lines.push(Line::from("  Available Models: 0"));
                    lines.push(Line::from(Span::styled(
                        "  Install the official Antigravity CLI (`agy`), then select Retry Detection.",
                        theme.muted_style(),
                    )));
                }
                AgyCliStatus::NotAuthenticated => {
                    lines.push(Line::from(Span::styled(
                        "! Action Required — Sign In Required",
                        theme.warn_style(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(Line::from("  Installed:        Yes"));
                    if let Some(ver) = &state.cli_probe.version {
                        lines.push(Line::from(format!("  Version:          {ver}")));
                    }
                    lines.push(Line::from("  Authenticated:    No"));
                    lines.push(Line::from("  Available Models: 0"));
                    lines.push(Line::from(Span::styled(
                        "  Sign in with `agy login`, then select Retry Authentication.",
                        theme.muted_style(),
                    )));
                }
                AgyCliStatus::ExecutionError(err) => {
                    lines.push(Line::from(Span::styled(
                        "× Failed — Antigravity CLI Error",
                        theme.err_style(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        format!("  {err}"),
                        theme.err_style(),
                    )));
                    if let Some(g) = &state.cli_probe.guidance {
                        lines.push(Line::from(Span::styled(
                            format!("  {g}"),
                            theme.muted_style(),
                        )));
                    }
                }
            }

            lines.push(Line::from(""));
            let actions = cli_actions_for_state(state);
            let is_error = matches!(state.cli_probe.status, AgyCliStatus::ExecutionError(_));
            for (idx, action) in actions.iter().enumerate() {
                let focused = state.focused_field == idx;
                let line = match action {
                    CliAction::Continue => continue_action_line(state, focused, theme),
                    CliAction::Recheck => selectable_action(focused, "Recheck CLI", false, theme),
                    CliAction::InstallGuide => {
                        selectable_action(focused, "View Official Installation Guide", true, theme)
                    }
                    CliAction::LoginGuide => {
                        selectable_action(focused, "View Login Instructions", true, theme)
                    }
                    CliAction::RetryDetection => {
                        selectable_action(focused, "Retry Detection", is_error, theme)
                    }
                    CliAction::RetryAuth => {
                        selectable_action(focused, "Retry Authentication", false, theme)
                    }
                    CliAction::Diagnostics => {
                        selectable_action(focused, "View Diagnostics", false, theme)
                    }
                    CliAction::ToggleAdvanced => {
                        lines.push(Line::from(""));
                        selectable_action(
                            focused,
                            if state.cli_advanced_open {
                                "▾ Advanced Options: Specify CLI Path"
                            } else {
                                "▸ Advanced Options: Specify CLI Path"
                            },
                            false,
                            theme,
                        )
                    }
                    CliAction::SpecifyPath => selectable_field(
                        focused,
                        "  CLI Binary Path",
                        state.draft.get("AGY_BIN").unwrap_or("/root/.local/bin/agy"),
                        theme,
                    ),
                    CliAction::Back => selectable_action(focused, "← Back", false, theme),
                };
                push_interactive(&mut lines, &mut map, &mut focused_line, idx, focused, line);
            }
        }
        WizardStep::TelegramBot => {
            lines.push(Line::from(if state.setup_mode == SetupMode::Quick {
                "Connect your Telegram Bot and authorize your Telegram User ID(s):"
            } else {
                "Configure your @BotFather token and verify Telegram Bot API connectivity:"
            }));
            if state.draft.get("TELEGRAM_BOT_TOKEN").is_none() {
                lines.push(Line::from(Span::styled(
                    "BotFather tip: Open @BotFather in Telegram -> /newbot -> copy the HTTP API token.",
                    theme.muted_style(),
                )));
            }
            lines.push(Line::from(""));

            let raw_tok = state.draft.get("TELEGRAM_BOT_TOKEN");
            let tok_valid = raw_tok.is_some_and(|t| validate_telegram_token_format(t).is_ok());
            let raw_uids = state.draft.get("ALLOWED_TELEGRAM_USER_IDS");
            let parsed_uids = raw_uids.and_then(|u| parse_allowed_user_ids(u).ok());

            let actions = telegram_actions_for_state(state);
            for (idx, action) in actions.iter().enumerate() {
                let focused = state.focused_field == idx;
                match action {
                    TelegramAction::BotToken => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_field(
                                focused,
                                "Bot Token",
                                &mask_telegram_token(raw_tok),
                                theme,
                            ),
                        );
                        let (bot_line, bot_style) = match &state.bot_identity {
                            Some(id) => (
                                format!(
                                    "    ✓ Ready — Connected: @{} ({})",
                                    id.username, id.first_name
                                ),
                                theme.ok_style(),
                            ),
                            None if tok_valid => (
                                "    ✓ Ready — Bot Token format valid".to_string(),
                                theme.ok_style(),
                            ),
                            None if raw_tok.is_some() => (
                                "    × Failed — Invalid Bot Token format".to_string(),
                                theme.err_style(),
                            ),
                            None => (
                                "    ! Action Required — Press Enter above to enter your @BotFather token"
                                    .to_string(),
                                theme.warn_style(),
                            ),
                        };
                        lines.push(Line::from(Span::styled(bot_line, bot_style)));
                    }
                    TelegramAction::AuthorizedUids => {
                        lines.push(Line::from(""));
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_field(
                                focused,
                                "Authorized Telegram User IDs",
                                raw_uids.unwrap_or("(unset)"),
                                theme,
                            ),
                        );
                        let (uid_line, uid_style) = match &parsed_uids {
                            Some(ids) => (
                                format!(
                                    "    ✓ Ready — {} authorized user(s), Owner: {} (Private Chat Only)",
                                    ids.len(),
                                    ids[0]
                                ),
                                theme.ok_style(),
                            ),
                            None if raw_uids.is_some() => (
                                "    × Failed — Invalid User ID list (use comma-separated numeric IDs)"
                                    .to_string(),
                                theme.err_style(),
                            ),
                            None => (
                                "    ! Action Required — Enter one or more numeric IDs (first ID becomes Owner)"
                                    .to_string(),
                                theme.warn_style(),
                            ),
                        };
                        lines.push(Line::from(Span::styled(uid_line, uid_style)));
                    }
                    TelegramAction::OwnerPairing => {
                        lines.push(Line::from(""));
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(
                                focused,
                                "Secure Owner Pairing (optional single-use code)",
                                false,
                                theme,
                            ),
                        );
                    }
                    TelegramAction::TestConnection => {
                        lines.push(Line::from(""));
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(focused, "Test Bot Connection", false, theme),
                        );
                    }
                    TelegramAction::Continue => {
                        lines.push(Line::from(""));
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            continue_action_line(state, focused, theme),
                        );
                    }
                    TelegramAction::Back => {
                        if !actions.contains(&TelegramAction::Continue) {
                            lines.push(Line::from(""));
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(focused, "← Back", false, theme),
                        );
                    }
                }
            }
        }
        WizardStep::OwnerWhitelist => {
            lines.push(Line::from(
                "Authorize Telegram users with a single list (the first ID becomes the Owner):",
            ));
            lines.push(Line::from(""));
            let raw_uids = state.draft.get("ALLOWED_TELEGRAM_USER_IDS");
            let parsed_uids = raw_uids.and_then(|u| parse_allowed_user_ids(u).ok());
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                0,
                state.focused_field == 0,
                selectable_field(
                    state.focused_field == 0,
                    "Authorized Telegram User IDs",
                    raw_uids.unwrap_or("(unset)"),
                    theme,
                ),
            );
            let (uid_status, uid_style) = match &parsed_uids {
                Some(ids) => (
                    format!(
                        "    ✓ Ready — Owner ID: {} ({} authorized user(s); only Owner can approve sensitive actions)",
                        ids[0],
                        ids.len()
                    ),
                    theme.ok_style(),
                ),
                None if raw_uids.is_some() => (
                    "    × Failed — Invalid User ID list (enter comma-separated numeric IDs)"
                        .to_string(),
                    theme.err_style(),
                ),
                None => (
                    "    ! Action Required — Enter at least one numeric Telegram User ID"
                        .to_string(),
                    theme.warn_style(),
                ),
            };
            lines.push(Line::from(Span::styled(uid_status, uid_style)));
            lines.push(Line::from(""));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                1,
                state.focused_field == 1,
                selectable_action(
                    state.focused_field == 1,
                    "Start Secure Owner Pairing (optional single-use code)",
                    false,
                    theme,
                ),
            );
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Private Chat Only:",
                theme.title_style(),
            )));
            let pco = state.draft.get_bool("PRIVATE_CHAT_ONLY", true);
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                2,
                state.focused_field == 2,
                selectable_radio(
                    state.focused_field == 2,
                    pco,
                    "Enabled — Allow only private 1-on-1 chats (recommended)",
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                3,
                state.focused_field == 3,
                selectable_radio(
                    state.focused_field == 3,
                    !pco,
                    "Disabled — Allow configured group chats",
                    theme,
                ),
            );
            lines.push(Line::from(""));
            if parsed_uids.is_some() {
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    4,
                    state.focused_field == 4,
                    continue_action_line(state, state.focused_field == 4, theme),
                );
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    5,
                    state.focused_field == 5,
                    selectable_action(state.focused_field == 5, "← Back", false, theme),
                );
            } else {
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    4,
                    state.focused_field == 4,
                    selectable_action(state.focused_field == 4, "← Back", false, theme),
                );
            }
        }
        WizardStep::DirectoriesRuntime => {
            lines.push(Line::from(Span::styled(
                "Project Directories:",
                theme.title_style(),
            )));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                0,
                state.focused_field == 0,
                selectable_field(
                    state.focused_field == 0,
                    "Allowed Project Roots",
                    state.draft.get("ALLOWED_PROJECT_ROOTS").unwrap_or("/"),
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                1,
                state.focused_field == 1,
                selectable_field(
                    state.focused_field == 1,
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
                let fidx = 2 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(
                        state.focused_field == fidx,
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
                let fidx = 5 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(state.focused_field == fidx, cur_conc == *val, desc, theme),
                );
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "CLI Timeout:",
                theme.title_style(),
            )));
            let cur_to = state.draft.get("TASK_TIMEOUT_SECS").unwrap_or("0");
            for (offset, (val, desc)) in CLI_TIMEOUT_OPTIONS.iter().enumerate() {
                let fidx = 9 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(state.focused_field == fidx, cur_to == *val, desc, theme),
                );
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Session Persistence:",
                theme.title_style(),
            )));
            let persist = state.draft.get_bool("SESSION_PERSISTENCE", true);
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                13,
                state.focused_field == 13,
                selectable_radio(
                    state.focused_field == 13,
                    persist,
                    "Enabled — Persist conversation sessions across restarts",
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                14,
                state.focused_field == 14,
                selectable_radio(
                    state.focused_field == 14,
                    !persist,
                    "Disabled — Ephemeral sessions only",
                    theme,
                ),
            );
            lines.push(Line::from(""));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                15,
                state.focused_field == 15,
                continue_action_line(state, state.focused_field == 15, theme),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                16,
                state.focused_field == 16,
                selectable_action(state.focused_field == 16, "← Back", false, theme),
            );
        }
        WizardStep::ExecutionMode => {
            let actions = execution_actions_for_state(state);
            let heading = if !state.execution_custom_open {
                "1. Execution Preset (Enter selects & continues; Space previews):"
            } else {
                "1. Execution Preset:"
            };
            lines.push(Line::from(Span::styled(heading, theme.title_style())));

            // Live-computed preview: when hovering Sandboxed / VPS Admin in preset mode, preview its
            // exact resulting config; otherwise compute directly from actual draft!
            let preview_draft = if !state.execution_custom_open {
                let mut temp = state.draft.clone();
                match actions.get(state.focused_field) {
                    Some(ExecutionAction::PresetSandboxed) => {
                        let _ = temp.set("SERVICE_USER", "televity");
                        let _ = temp.set_bool("ALLOW_ROOT", false);
                        let _ = temp.set_bool("AGY_TERMINAL_SANDBOX", true);
                        if ApprovalPolicyMode::from_env_or_default(temp.permission_mode_raw())
                            .is_yolo()
                        {
                            temp.set_permission_mode(ApprovalPolicyMode::Balanced);
                        }
                    }
                    Some(ExecutionAction::PresetVpsAdmin) => {
                        let _ = temp.set("SERVICE_USER", "root");
                        let _ = temp.set_bool("ALLOW_ROOT", true);
                        let _ = temp.set_bool("AGY_TERMINAL_SANDBOX", false);
                        if ApprovalPolicyMode::from_env_or_default(temp.permission_mode_raw())
                            .is_yolo()
                        {
                            temp.set_permission_mode(ApprovalPolicyMode::Balanced);
                        }
                    }
                    Some(ExecutionAction::PresetYolo) => {
                        temp.set_permission_mode(ApprovalPolicyMode::Yolo);
                    }
                    _ => {}
                }
                temp
            } else {
                state.draft.clone()
            };
            let eff = EffectiveExecutionConfig::from_env(&preview_draft);
            let actual_eff = EffectiveExecutionConfig::from_env(&state.draft);
            let mut printed_custom_hdr = false;
            let mut printed_sandbox_hdr = false;
            let mut printed_quick_appr_hdr = false;
            let mut printed_eff_summary = false;

            let push_effective_preview =
                |lines: &mut Vec<Line<'static>>, eff: &EffectiveExecutionConfig| {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        "Effective Configuration Preview:",
                        theme.title_style(),
                    )));
                    if eff.is_valid() {
                        lines.push(Line::from(format!(
                            "  Service Account   : {}",
                            eff.service_account_label()
                        )));
                        lines.push(Line::from(format!(
                            "  Root Access       : {}",
                            eff.effective_root_label()
                        )));
                        lines.push(Line::from(format!(
                            "  Terminal Sandbox  : {}",
                            eff.sandbox_label()
                        )));
                        lines.push(Line::from(format!(
                            "  Approval Policy   : {}",
                            eff.approval_policy.label()
                        )));
                        if eff.approval_policy.is_yolo() {
                            lines.push(Line::from(Span::styled(
                                "  ! Warning: YOLO grants broad unattended execution under active OS service privileges.",
                                theme.warn_style(),
                            )));
                        }
                    } else {
                        for err in &eff.validation_errors {
                            lines.push(Line::from(Span::styled(
                                format!("  × Failed — {err}"),
                                theme.err_style(),
                            )));
                        }
                    }
                    lines.push(Line::from(""));
                };

            for (idx, action) in actions.iter().enumerate() {
                let focused = state.focused_field == idx;
                match action {
                    ExecutionAction::PresetSandboxed => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                state.execution_preset == ExecutionModePreset::Sandboxed,
                                "Sandboxed — Non-root account, root disabled, terminal sandbox enabled, approvals active",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::PresetVpsAdmin => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                state.execution_preset == ExecutionModePreset::RootVpsAdmin,
                                "VPS Administrator — Root service account, sandbox disabled, approvals active",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::PresetYolo => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                state.execution_preset == ExecutionModePreset::Yolo,
                                "YOLO — No Approval — Run Antigravity without routine tool approval prompts. Terminal sandbox is disabled.",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::PresetCustom => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                state.execution_preset == ExecutionModePreset::Custom,
                                "Custom Configuration — Choose service account & terminal sandbox separately",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::AccountNonRoot => {
                        if !printed_custom_hdr {
                            printed_custom_hdr = true;
                            lines.push(Line::from(""));
                            lines.push(Line::from(Span::styled(
                                "2. Custom Settings — Service Account & Root Access:",
                                theme.title_style(),
                            )));
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                !actual_eff.allow_root && actual_eff.service_user != "root",
                                "televity (Non-root) — Dedicated non-root account, root access disabled",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::AccountRoot => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                actual_eff.allow_root && actual_eff.service_user == "root",
                                "root (VPS Administrator) — Root systemd account, root access enabled",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::SandboxEnabled => {
                        if !printed_sandbox_hdr {
                            printed_sandbox_hdr = true;
                            lines.push(Line::from(""));
                            lines.push(Line::from(Span::styled(
                                "Terminal Sandbox (independent of approval policy):",
                                theme.title_style(),
                            )));
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                actual_eff.sandbox.is_enabled(),
                                "Enabled — CLI uses --mode auto & enableTerminalSandbox=true",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::SandboxDisabled => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                !actual_eff.sandbox.is_enabled(),
                                "Disabled — Direct execution (no --sandbox, no --mode auto)",
                                theme,
                            ),
                        );
                    }
                    ExecutionAction::QuickApprovalBalanced
                    | ExecutionAction::QuickApprovalStrict
                    | ExecutionAction::QuickApprovalCustom
                    | ExecutionAction::QuickApprovalYolo => {
                        if !printed_quick_appr_hdr {
                            printed_quick_appr_hdr = true;
                            lines.push(Line::from(""));
                            lines.push(Line::from(Span::styled(
                                "Approval Policy:",
                                theme.title_style(),
                            )));
                        }
                        let opt_idx = match action {
                            ExecutionAction::QuickApprovalBalanced => 0,
                            ExecutionAction::QuickApprovalStrict => 1,
                            ExecutionAction::QuickApprovalCustom => 2,
                            _ => 3,
                        };
                        let (val, label, desc) = APPROVAL_POLICY_OPTIONS[opt_idx];
                        let cur_pol = state.draft.permission_mode_raw().unwrap_or("balanced");
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                cur_pol == val,
                                &format!("{label} — {desc}"),
                                theme,
                            ),
                        );
                        if matches!(action, ExecutionAction::QuickApprovalYolo) {
                            lines.push(Line::from(Span::styled(
                                "  Tip: Protect specific services anytime using `televity settings`.",
                                theme.muted_style(),
                            )));
                        }
                    }
                    ExecutionAction::Continue => {
                        if !printed_eff_summary {
                            printed_eff_summary = true;
                            push_effective_preview(&mut lines, &eff);
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            continue_action_line(state, focused, theme),
                        );
                    }
                    ExecutionAction::Back => {
                        if !printed_eff_summary {
                            printed_eff_summary = true;
                            push_effective_preview(&mut lines, &eff);
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(focused, "← Back", false, theme),
                        );
                    }
                    ExecutionAction::ViewDetails => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(focused, "View Details", false, theme),
                        );
                    }
                }
            }
        }
        WizardStep::ApprovalPolicy => {
            let eff = EffectiveApprovalConfig::from_env(&state.draft);
            let actions = approval_actions_for_state(state);

            lines.push(Line::from(Span::styled(
                "1. Approval Policy:",
                theme.title_style(),
            )));

            let mut printed_bucket: Option<CustomRuleBucket> = None;
            let mut printed_mandatory_note = false;
            let mut printed_summary = false;

            let push_policy_summary =
                |lines: &mut Vec<Line<'static>>, eff: &EffectiveApprovalConfig| {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        "Effective Policy Summary:",
                        theme.title_style(),
                    )));
                    if eff.is_valid() {
                        lines.push(Line::from(Span::styled(
                            format!("  ✓ Ready — Policy: {}", eff.policy.label()),
                            theme.ok_style(),
                        )));
                        lines.push(Line::from(format!(
                            "  Runtime Behavior  : {}",
                            eff.policy.runtime_summary()
                        )));
                        if eff.policy == ApprovalPolicyMode::Custom {
                            lines.push(Line::from(format!(
                                "  Custom Rules      : Allow={} · Require Approval={} · Blocked={}",
                                eff.custom_rules.allow.len(),
                                eff.custom_rules.ask.len(),
                                eff.custom_rules.deny.len()
                            )));
                        }
                        lines.push(Line::from(format!(
                            "  Protected Services: {} (cannot be modified by agent)",
                            if eff.protected_services.is_empty() {
                                "(none)".to_string()
                            } else {
                                eff.protected_services.join(", ")
                            }
                        )));
                        lines.push(Line::from(format!(
                            "  Approval Timeout  : {}s",
                            eff.approval_ttl_secs
                        )));
                    } else {
                        for err in &eff.validation_errors {
                            lines.push(Line::from(Span::styled(
                                format!("  × Failed — {err}"),
                                theme.err_style(),
                            )));
                        }
                    }
                    lines.push(Line::from(""));
                };

            for (idx, action) in actions.iter().enumerate() {
                let focused = state.focused_field == idx;
                match action {
                    ApprovalAction::PolicyBalanced
                    | ApprovalAction::PolicyStrict
                    | ApprovalAction::PolicyCustom
                    | ApprovalAction::PolicyYolo => {
                        let opt_idx = match action {
                            ApprovalAction::PolicyBalanced => 0,
                            ApprovalAction::PolicyStrict => 1,
                            ApprovalAction::PolicyCustom => 2,
                            _ => 3,
                        };
                        let (val, label, desc) = APPROVAL_POLICY_OPTIONS[opt_idx];
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_radio(
                                focused,
                                eff.policy.as_str() == val,
                                &format!("{label} — {desc}"),
                                theme,
                            ),
                        );
                    }
                    ApprovalAction::RuleEntry { bucket, rule, .. } => {
                        if printed_bucket != Some(*bucket) {
                            if printed_bucket.is_none() {
                                lines.push(Line::from(""));
                                lines.push(Line::from(Span::styled(
                                    "2. Custom Rule Editor (Enter: Edit · x/Del: Remove · no JSON needed):",
                                    theme.title_style(),
                                )));
                            }
                            printed_bucket = Some(*bucket);
                            lines.push(Line::from(Span::styled(
                                format!("  {}:", bucket.label()),
                                theme.title_style(),
                            )));
                        }
                        let prefix = if focused { "❯ " } else { "  " };
                        let suffix = if focused {
                            "   [Enter: Edit · x/Del: Remove]"
                        } else {
                            ""
                        };
                        let style = if focused {
                            theme.selected_style()
                        } else {
                            Style::default()
                        };
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            Line::from(Span::styled(format!("{prefix}  • {rule}{suffix}"), style)),
                        );
                    }
                    ApprovalAction::AddRule(bucket) => {
                        if printed_bucket != Some(*bucket) {
                            if printed_bucket.is_none() {
                                lines.push(Line::from(""));
                                lines.push(Line::from(Span::styled(
                                    "2. Custom Rule Editor (Enter: Edit · x/Del: Remove · no JSON needed):",
                                    theme.title_style(),
                                )));
                            }
                            printed_bucket = Some(*bucket);
                            lines.push(Line::from(Span::styled(
                                format!("  {}:", bucket.label()),
                                theme.title_style(),
                            )));
                            lines.push(Line::from(Span::styled(
                                "    (no custom rules configured yet)",
                                theme.muted_style(),
                            )));
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(
                                focused,
                                &format!("  + Add {} Rule", bucket.label()),
                                false,
                                theme,
                            ),
                        );
                    }
                    ApprovalAction::ToggleProtectedSection => {
                        if eff.policy == ApprovalPolicyMode::Custom && !printed_mandatory_note {
                            printed_mandatory_note = true;
                            lines.push(Line::from(Span::styled(
                                "  Mandatory Guardrails (locked): sudo/su/mkfs/dd/reboot, credentials, and Protected Services remain blocked.",
                                theme.muted_style(),
                            )));
                        }
                        lines.push(Line::from(""));
                        let cur_prot = if eff.protected_services.is_empty() {
                            "(none)".to_string()
                        } else {
                            eff.protected_services.join(", ")
                        };
                        let arrow = if state.approval_protected_open {
                            "▾"
                        } else {
                            "▸"
                        };
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(
                                focused,
                                &format!("{arrow} Protected Services: {cur_prot}"),
                                false,
                                theme,
                            ),
                        );
                        if state.approval_protected_open {
                            lines.push(Line::from(Span::styled(
                                "  Selected services cannot be modified by the agent (cannot be bypassed by normal Approve).",
                                theme.muted_style(),
                            )));
                        }
                    }
                    ApprovalAction::ProtectedPreset(i) => {
                        if let Some((svc, desc)) = PROTECTED_SERVICE_PRESETS.get(*i) {
                            let cur_prot = state.draft.get("PROTECTED_SERVICES");
                            push_interactive(
                                &mut lines,
                                &mut map,
                                &mut focused_line,
                                idx,
                                focused,
                                selectable_checkbox(
                                    focused,
                                    &format!("{svc} — {desc}"),
                                    csv_contains(cur_prot, svc),
                                    theme,
                                ),
                            );
                        }
                    }
                    ApprovalAction::EditCustomProtectedServices => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_field(
                                focused,
                                "Custom Protected Services (comma-separated, e.g. nginx,postgres)",
                                state.draft.get("PROTECTED_SERVICES").unwrap_or(""),
                                theme,
                            ),
                        );
                    }
                    ApprovalAction::ToggleTimeoutSection => {
                        let arrow = if state.approval_timeout_open {
                            "▾"
                        } else {
                            "▸"
                        };
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(
                                focused,
                                &format!("{arrow} Approval Timeout: {}s", eff.approval_ttl_secs),
                                false,
                                theme,
                            ),
                        );
                    }
                    ApprovalAction::TimeoutOption(i) => {
                        if let Some((ttl, desc)) = APPROVAL_TTL_OPTIONS.get(*i) {
                            let cur_ttl = state.draft.get("APPROVAL_TTL_SECS").unwrap_or("120");
                            push_interactive(
                                &mut lines,
                                &mut map,
                                &mut focused_line,
                                idx,
                                focused,
                                selectable_radio(focused, cur_ttl == *ttl, desc, theme),
                            );
                        }
                    }
                    ApprovalAction::Continue => {
                        if !printed_summary {
                            printed_summary = true;
                            push_policy_summary(&mut lines, &eff);
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            continue_action_line(state, focused, theme),
                        );
                    }
                    ApprovalAction::Back => {
                        if !printed_summary {
                            printed_summary = true;
                            push_policy_summary(&mut lines, &eff);
                        }
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(focused, "← Back", false, theme),
                        );
                    }
                    ApprovalAction::ViewDetails => {
                        push_interactive(
                            &mut lines,
                            &mut map,
                            &mut focused_line,
                            idx,
                            focused,
                            selectable_action(focused, "View Details", false, theme),
                        );
                    }
                }
            }
        }
        WizardStep::TopicsSessions => {
            let topics_on = state.draft.get_bool("TOPICS_ENABLED", true);
            let auto_name_on = state.draft.get_bool("TOPIC_AUTO_NAME", true);
            let persist_on = state.draft.get_bool("SESSION_PERSISTENCE", true);

            lines.push(Line::from(Span::styled(
                "Telegram Private Topics (1 Topic = 1 Independent Session):",
                theme.title_style(),
            )));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                0,
                state.focused_field == 0,
                selectable_radio(
                    state.focused_field == 0,
                    topics_on,
                    "Enabled — Isolate each topic into its own independent session",
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                1,
                state.focused_field == 1,
                selectable_radio(
                    state.focused_field == 1,
                    !topics_on,
                    "Disabled — Use a single shared private chat session",
                    theme,
                ),
            );
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Automatic Topic Naming:",
                theme.title_style(),
            )));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                2,
                state.focused_field == 2,
                selectable_radio(
                    state.focused_field == 2,
                    auto_name_on,
                    "Enabled — Automatically name new topics (preserves /rename)",
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                3,
                state.focused_field == 3,
                selectable_radio(
                    state.focused_field == 3,
                    !auto_name_on,
                    "Disabled — Keep default Telegram topic names",
                    theme,
                ),
            );
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Session Persistence:",
                theme.title_style(),
            )));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                4,
                state.focused_field == 4,
                selectable_radio(
                    state.focused_field == 4,
                    persist_on,
                    "Enabled — Persist sessions losslessly across restarts",
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                5,
                state.focused_field == 5,
                selectable_radio(
                    state.focused_field == 5,
                    !persist_on,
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
                let fidx = 6 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(
                        state.focused_field == fidx,
                        cur_ret == *val,
                        &format!("{label} — {desc}"),
                        theme,
                    ),
                );
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  Archive / Resume: Archiving never deletes the Telegram thread or session history; delete requires confirmation.",
                theme.muted_style(),
            )));
            lines.push(Line::from(""));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                9,
                state.focused_field == 9,
                continue_action_line(state, state.focused_field == 9, theme),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                10,
                state.focused_field == 10,
                selectable_action(state.focused_field == 10, "← Back", false, theme),
            );
        }
        WizardStep::SystemdRuntime => {
            let auto_start = state.draft.get_bool("SYSTEMD_AUTO_START", true);
            lines.push(Line::from(Span::styled(
                "Auto-Start on Boot:",
                theme.title_style(),
            )));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                0,
                state.focused_field == 0,
                selectable_radio(
                    state.focused_field == 0,
                    auto_start,
                    "Enabled — Start automatically on VPS boot",
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                1,
                state.focused_field == 1,
                selectable_radio(
                    state.focused_field == 1,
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
                let fidx = 2 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(
                        state.focused_field == fidx,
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
                let fidx = 5 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(state.focused_field == fidx, cur_mem == *val, desc, theme),
                );
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Logging Level:",
                theme.title_style(),
            )));
            let cur_lvl = parse_log_level(state.draft.get("RUST_LOG"));
            for (offset, (key, label, desc)) in LOG_LEVEL_OPTIONS.iter().enumerate() {
                let fidx = 9 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(
                        state.focused_field == fidx,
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
                let fidx = 14 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(
                        state.focused_field == fidx,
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
                let fidx = 17 + offset;
                push_interactive(
                    &mut lines,
                    &mut map,
                    &mut focused_line,
                    fidx,
                    state.focused_field == fidx,
                    selectable_radio(state.focused_field == fidx, cur_bret == *val, desc, theme),
                );
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Service Health Check & Auto-Rollback:",
                theme.title_style(),
            )));
            let health_on = state.draft.get_bool("SERVICE_HEALTH_CHECK", true);
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                21,
                state.focused_field == 21,
                selectable_radio(
                    state.focused_field == 21,
                    health_on,
                    "Enabled — Verify service readiness and auto-rollback on failure",
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                22,
                state.focused_field == 22,
                selectable_radio(
                    state.focused_field == 22,
                    !health_on,
                    "Disabled — Skip post-restart health probe",
                    theme,
                ),
            );
            lines.push(Line::from(""));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                23,
                state.focused_field == 23,
                selectable_field(
                    state.focused_field == 23,
                    "Data Directory",
                    state
                        .draft
                        .get("DATA_DIR")
                        .unwrap_or("/var/lib/televity/data"),
                    theme,
                ),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                24,
                state.focused_field == 24,
                selectable_field(
                    state.focused_field == 24,
                    "Backup Directory",
                    state.draft.get("BACKUP_DIR").unwrap_or(DEFAULT_BACKUP_DIR),
                    theme,
                ),
            );
            lines.push(Line::from(""));
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                25,
                state.focused_field == 25,
                continue_action_line(state, state.focused_field == 25, theme),
            );
            push_interactive(
                &mut lines,
                &mut map,
                &mut focused_line,
                26,
                state.focused_field == 26,
                selectable_action(state.focused_field == 26, "← Back", false, theme),
            );
        }
        WizardStep::ReviewInstall => {
            let cli_display = match &state.cli_probe.status {
                AgyCliStatus::Ready => format!(
                    "✓ Ready ({} · {} models)",
                    state.cli_probe.version.as_deref().unwrap_or("detected"),
                    state.cli_probe.models.len()
                ),
                AgyCliStatus::ExecutionError(err) => format!("× Failed ({err})"),
                _ => format!("! Action Required ({})", state.cli_probe.detail),
            };
            let bot_display = match &state.bot_identity {
                Some(id) => format!("✓ Ready (@{})", id.username),
                None if state
                    .draft
                    .get("TELEGRAM_BOT_TOKEN")
                    .is_some_and(|t| validate_telegram_token_format(t).is_ok()) =>
                {
                    format!(
                        "✓ Ready ({})",
                        mask_telegram_token(state.draft.get("TELEGRAM_BOT_TOKEN"))
                    )
                }
                None => "! Action Required (Bot Token unset or invalid)".to_string(),
            };
            let users_display = match state
                .draft
                .get("ALLOWED_TELEGRAM_USER_IDS")
                .and_then(|u| parse_allowed_user_ids(u).ok())
            {
                Some(ids) => format!("✓ Ready ({} user(s), Owner: {})", ids.len(), ids[0]),
                None => "! Action Required (Authorized User IDs unset)".to_string(),
            };
            let model_display = match state
                .draft
                .get("DEFAULT_MODEL")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(m) => format!("✓ Ready ({m})"),
                None => "! Action Required (Model unset)".to_string(),
            };
            let ws_display = match state
                .draft
                .get("WORKSPACE_DIR")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(w) => format!("✓ Ready ({w})"),
                None => "! Action Required (Workspace unset)".to_string(),
            };

            let review_check = state.validate_current_step();
            match &review_check {
                Ok(()) => lines.push(Line::from(Span::styled(
                    "✓ Ready — Review Configuration:",
                    theme.ok_style(),
                ))),
                Err(err) => lines.push(Line::from(Span::styled(
                    format!("× Failed — Configuration Incomplete: {err}"),
                    theme.err_style(),
                ))),
            }
            lines.push(Line::from(""));
            lines.push(Line::from(format!("  Antigravity CLI : {cli_display}")));
            lines.push(Line::from(format!("  Telegram Bot    : {bot_display}")));
            lines.push(Line::from(format!("  Authorized Users: {users_display}")));
            lines.push(Line::from(format!("  Default Model   : {model_display}")));
            lines.push(Line::from(format!("  Workspace       : {ws_display}")));
            let eff_exec = EffectiveExecutionConfig::from_env(&state.draft);
            let eff_appr = EffectiveApprovalConfig::from_env(&state.draft);
            lines.push(Line::from(format!(
                "  Execution Mode  : {}  (Account: {})",
                state.execution_preset.short_name(),
                eff_exec.service_account_label()
            )));
            lines.push(Line::from(format!(
                "  Root Privileges : {}",
                eff_exec.effective_root_label()
            )));
            lines.push(Line::from(format!(
                "  Terminal Sandbox: {}",
                eff_exec.sandbox_label()
            )));
            let custom_counts = if eff_appr.policy == ApprovalPolicyMode::Custom {
                format!(
                    " [Allow={}, Ask={}, Deny={}]",
                    eff_appr.custom_rules.allow.len(),
                    eff_appr.custom_rules.ask.len(),
                    eff_appr.custom_rules.deny.len()
                )
            } else {
                String::new()
            };
            lines.push(Line::from(format!(
                "  Permission Mode : {}{custom_counts} · Timeout={}s · Protected={}",
                eff_appr.policy.label(),
                eff_appr.approval_ttl_secs,
                if eff_appr.protected_services.is_empty() {
                    "(none)".to_string()
                } else {
                    eff_appr.protected_services.join(",")
                }
            )));
            if eff_appr.policy.is_yolo() {
                lines.push(Line::from(Span::styled(
                    "  ! YOLO Warning  : Unattended CLI execution active under configured OS service account privileges.",
                    theme.warn_style(),
                )));
            }
            let sync_reqs = eff_exec.systemd_sync_requirements(
                state.original_service_user.as_deref(),
                !state.existed_before,
            );
            if !sync_reqs.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("  Systemd Sync    : {}", sync_reqs.join(" | ")),
                    theme.warn_style(),
                )));
            }
            if state.setup_mode == SetupMode::Advanced {
                let raw_to = state.draft.get("TASK_TIMEOUT_SECS").unwrap_or("0").trim();
                let to_display = if raw_to == "0"
                    || raw_to.eq_ignore_ascii_case("unlimited")
                    || raw_to.eq_ignore_ascii_case("none")
                {
                    "unlimited timeout".to_string()
                } else {
                    format!("{raw_to}s timeout")
                };
                lines.push(Line::from(format!(
                    "  Runtime         : {} concurrent · {to_display} · Topics={}",
                    state.draft.get("MAX_CONCURRENT_TASKS").unwrap_or("2"),
                    if state.draft.get_bool("TOPICS_ENABLED", true) {
                        "Enabled"
                    } else {
                        "Disabled"
                    }
                )));
                lines.push(Line::from(format!(
                    "  Systemd & Logs  : User={} · Restart={} · Memory={} · Log={}",
                    state.draft.get("SERVICE_USER").unwrap_or("root"),
                    state
                        .draft
                        .get("SYSTEMD_RESTART_POLICY")
                        .unwrap_or("on-failure"),
                    state.draft.get("SYSTEMD_MEMORY_LIMIT").unwrap_or("1G"),
                    parse_log_level(state.draft.get("RUST_LOG"))
                )));
                lines.push(Line::from(format!(
                    "  Backups         : {} (retain {}) · Target: {}",
                    state.draft.get("BACKUP_POLICY").unwrap_or("auto"),
                    state.draft.get("BACKUP_RETENTION").unwrap_or("10"),
                    state.env_path.display()
                )));
            }
            lines.push(Line::from(""));
            let actions = review_actions_for_state(state);
            for (idx, action) in actions.iter().enumerate() {
                let focused = state.focused_field == idx;
                let line = match action {
                    ReviewAction::InstallOrApply => {
                        selectable_action(focused, state.final_primary_label(), true, theme)
                    }
                    ReviewAction::SaveOnly => selectable_action(
                        focused,
                        "Save Configuration Only (Do Not Restart Service)",
                        false,
                        theme,
                    ),
                    ReviewAction::EditSection => {
                        selectable_action(focused, "Edit Section...", false, theme)
                    }
                    ReviewAction::Back => selectable_action(focused, "← Back", false, theme),
                    ReviewAction::Cancel => selectable_action(focused, "Cancel", false, theme),
                };
                push_interactive(&mut lines, &mut map, &mut focused_line, idx, focused, line);
            }
        }
        WizardStep::WorkspaceModel => {}
    }

    if state.editing {
        let shown = if state.edit_secret {
            mask_secret_input(&state.edit_buffer)
        } else {
            state.edit_buffer.clone()
        };
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Input > ", theme.title_style()),
            Span::raw(format!("{shown}_")),
            Span::styled("   (Enter save, Esc cancel)", theme.muted_style()),
        ]));
    }

    BodyRenderResult {
        lines,
        field_line_map: map,
        focused_line,
    }
}

fn draw_workspace_model_step(
    frame: &mut Frame<'_>,
    inner: Rect,
    state: &WizardState,
    theme: &TuiTheme,
    hitboxes: &mut WizardHitboxes,
) {
    // Workspace is rendered AT THE TOP above the model list so users NEVER have to
    // scroll past 16–23 models to edit workspace or continue!
    let top_h: u16 = if state.editing { 4 } else { 3 };

    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(top_h), Constraint::Min(6)])
        .split(inner);

    let ws_raw = state.draft.get("WORKSPACE_DIR").unwrap_or("").trim();
    let ws_valid = !ws_raw.is_empty();
    let ws_display = if ws_valid {
        format!("{ws_raw}   [✓ Ready · press E to edit]")
    } else {
        "! Action Required — unset (press E to edit)".to_string()
    };

    let mut top_lines: Vec<Line<'static>> = Vec::new();
    let mut top_map: Vec<(usize, usize)> = Vec::new();
    let mut top_focus: Option<usize> = None;

    push_interactive(
        &mut top_lines,
        &mut top_map,
        &mut top_focus,
        0,
        state.focused_field == 0,
        selectable_field(
            state.focused_field == 0,
            "Default Workspace",
            &ws_display,
            theme,
        ),
    );
    if state.editing {
        top_lines.push(Line::from(vec![
            Span::styled("  Edit Workspace > ", theme.title_style()),
            Span::raw(format!("{}_", state.edit_buffer)),
            Span::styled("   (Enter save, Esc cancel)", theme.muted_style()),
        ]));
    } else {
        let cur_model = state
            .draft
            .get("DEFAULT_MODEL")
            .filter(|s| !s.trim().is_empty());
        let model_in_catalog = cur_model.is_some_and(|m| {
            state.model_picker.models.is_empty()
                || state.model_picker.models.iter().any(|x| x.id == m)
        });
        let (model_status, model_style) = match cur_model {
            Some(m) if model_in_catalog => (
                format!(
                    "  ✓ Ready — Selected Model: {m}   (Enter: select & continue · Space: select · /: search)"
                ),
                theme.ok_style(),
            ),
            Some(m) => (
                format!("  × Failed — Model '{m}' is unavailable in CLI catalog; select another"),
                theme.err_style(),
            ),
            None => (
                "  ! Action Required — Select a model below (Enter: select & continue · Space: select)"
                    .to_string(),
                theme.warn_style(),
            ),
        };
        top_lines.push(Line::from(Span::styled(model_status, model_style)));
    }
    top_lines.push(Line::from(""));

    for (field_idx, line_idx) in &top_map {
        if *line_idx < split[0].height as usize {
            hitboxes.body_rows.push((
                *field_idx,
                Rect {
                    x: split[0].x,
                    y: split[0].y.saturating_add(*line_idx as u16),
                    width: split[0].width,
                    height: 1,
                },
            ));
        }
    }
    frame.render_widget(Paragraph::new(top_lines), split[0]);

    hitboxes.model_picker = render_model_picker(
        frame,
        split[1],
        &state.model_picker,
        state.focused_field == 1,
        state.focused_field == 2,
        theme,
    );
}

fn draw_installation_complete(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &WizardState,
    done: &WizardCompletionSummary,
    theme: &TuiTheme,
    hitboxes: &mut WizardHitboxes,
) {
    let title = " Televity Setup Summary ";
    let left_w = UnicodeWidthStr::width(title);
    let block = with_centered_version_title(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.ok))
            .title(Span::styled(title, theme.ok_style())),
        area.width,
        left_w,
        theme,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let bot_summary = match &state.bot_identity {
        Some(id) => format!(
            "@{} ({}) | {}",
            id.username,
            id.first_name,
            mask_telegram_token(state.draft.get("TELEGRAM_BOT_TOKEN"))
        ),
        None => mask_telegram_token(state.draft.get("TELEGRAM_BOT_TOKEN")),
    };
    let service_summary = if done.started_service {
        "televity.service -> enabled/restarted & verified active"
    } else {
        "not started (configuration saved only)"
    };

    let mut lines: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            if done.started_service {
                "✓ Televity installation complete!"
            } else {
                "Televity configuration saved. Service was not started."
            },
            theme.ok_style(),
        )),
        Line::from(""),
    ];
    for step_line in &done.install_steps {
        lines.push(Line::from(Span::styled(
            format!("  {step_line}"),
            theme.ok_style(),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "  Setup Mode      : {}  |  Bot: {bot_summary}",
        state.setup_mode.short_name()
    )));
    lines.push(Line::from(format!(
        "  Default Model   : {}  |  Workspace: {}",
        state.draft.get("DEFAULT_MODEL").unwrap_or("-"),
        state.draft.get("WORKSPACE_DIR").unwrap_or("-")
    )));
    lines.push(Line::from(format!("  Service Status  : {service_summary}")));
    lines.push(Line::from(Span::styled(
        "  Next: Manage settings anytime with `televity settings`.",
        theme.muted_style(),
    )));
    lines.push(Line::from(""));

    let mut map: Vec<(usize, usize)> = Vec::new();
    let mut focused_line: Option<usize> = None;
    push_interactive(
        &mut lines,
        &mut map,
        &mut focused_line,
        0,
        state.focused_field == 0,
        selectable_action(state.focused_field == 0, "Done", true, theme),
    );

    let vp_h = inner.height as usize;
    let scroll_y = compute_scroll_offset(focused_line, lines.len(), vp_h);
    for (field_idx, line_idx) in &map {
        if *line_idx >= scroll_y as usize && *line_idx < (scroll_y as usize) + vp_h {
            let rel_y = (*line_idx - scroll_y as usize) as u16;
            hitboxes.body_rows.push((
                *field_idx,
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

fn selectable_field(focused: bool, label: &str, value: &str, theme: &TuiTheme) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    let style = if focused {
        theme.selected_style()
    } else {
        Style::default()
    };
    Line::from(Span::styled(format!("{prefix}{label}: {value}"), style))
}

fn selectable_action(focused: bool, label: &str, primary: bool, theme: &TuiTheme) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    let style = if focused {
        theme.selected_style()
    } else if primary {
        theme.ok_style()
    } else {
        theme.title_style()
    };
    Line::from(Span::styled(format!("{prefix}{label}"), style))
}

fn selectable_checkbox(
    focused: bool,
    label: &str,
    checked: bool,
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

fn selectable_radio(focused: bool, selected: bool, label: &str, theme: &TuiTheme) -> Line<'static> {
    let prefix = if focused { "❯ " } else { "  " };
    let mark = if selected { "●" } else { "○" };
    let style = if focused {
        theme.selected_style()
    } else if selected {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    Line::from(Span::styled(format!("{prefix}{mark} {label}"), style))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn mock_probe(status: AgyCliStatus) -> AgyCliProbeReport {
        let ready = status == AgyCliStatus::Ready;
        AgyCliProbeReport {
            binary_path: PathBuf::from("/root/.local/bin/agy"),
            status,
            version: if ready {
                Some("1.6.0".to_string())
            } else {
                None
            },
            authenticated: ready,
            models: if ready {
                vec![
                    AgyModelInfo {
                        id: "gemini-4-carbon-medium".to_string(),
                        display_name: "Carbon Medium".to_string(),
                    },
                    AgyModelInfo {
                        id: "gemini-4-neon-high".to_string(),
                        display_name: "Neon High".to_string(),
                    },
                ]
            } else {
                Vec::new()
            },
            detail: "mock".to_string(),
            guidance: None,
        }
    }

    #[test]
    fn enforces_cli_detection_before_telegram_and_root_sandbox_independence() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");
        let backup_root = tmp.path().join("backups");
        let preflight = run_system_preflight(&env_path);

        let mut missing_state = WizardState::from_probes(
            env_path.clone(),
            backup_root.clone(),
            false,
            EnvConfigFile::default(),
            preflight.clone(),
            mock_probe(AgyCliStatus::MissingBinary),
        );
        missing_state.step = WizardStep::AgyCli;
        missing_state.go_next(false);
        assert_eq!(missing_state.step, WizardStep::AgyCli);
        assert!(missing_state.error_message.is_some());

        let mut state = WizardState::from_probes(
            env_path,
            backup_root,
            false,
            EnvConfigFile::default(),
            preflight,
            mock_probe(AgyCliStatus::Ready),
        );
        assert_eq!(state.step, WizardStep::AgyCli);
        assert_eq!(state.model_choices().len(), 2);
        state.go_next(false);
        assert_eq!(state.step, WizardStep::TelegramBot);

        state.apply_execution_preset(ExecutionModePreset::RootVpsAdmin);
        assert!(state.draft.get_bool("ALLOW_ROOT", false));
        assert!(!state.draft.get_bool("AGY_TERMINAL_SANDBOX", true));
        assert_eq!(state.draft.permission_mode_raw(), Some("balanced"));

        state.toggle_terminal_sandbox();
        assert!(state.draft.get_bool("ALLOW_ROOT", false));
        assert!(state.draft.get_bool("AGY_TERMINAL_SANDBOX", false));
        assert_eq!(state.draft.permission_mode_raw(), Some("balanced"));
        assert_eq!(state.execution_preset, ExecutionModePreset::Custom);
    }

    #[test]
    fn cancel_never_mutates_existing_config_on_disk() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");
        let backup_root = tmp.path().join("backups");
        fs_write_sample_env(&env_path);

        let (draft, existed) = EnvConfigFile::load_if_exists(&env_path).unwrap();
        let mut state = WizardState::from_probes(
            env_path.clone(),
            backup_root,
            existed,
            draft,
            run_system_preflight(&env_path),
            mock_probe(AgyCliStatus::Ready),
        );
        state
            .draft
            .set("DEFAULT_MODEL", "gemini-4-neon-high")
            .unwrap();
        drop(state);

        let (on_disk, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
        assert_eq!(on_disk.get("DEFAULT_MODEL"), Some("gemini-4-carbon-medium"));
    }

    fn fs_write_sample_env(path: &Path) {
        let mut cfg = EnvConfigFile::default();
        cfg.set(
            "TELEGRAM_BOT_TOKEN",
            "123456789:ORIGINAL_TOKEN_VALUE_1234567890123",
        )
        .unwrap();
        cfg.set("ALLOWED_TELEGRAM_USER_IDS", "100000001").unwrap();
        cfg.set("DEFAULT_MODEL", "gemini-4-carbon-medium").unwrap();
        cfg.set("WORKSPACE_DIR", "/root/src").unwrap();
        cfg.save_atomic(path).unwrap();
    }

    #[test]
    fn default_backup_dir_and_timeout_match_runtime_constants() {
        assert_eq!(DEFAULT_BACKUP_DIR, crate::admin::BACKUP_ROOT);
        assert_eq!(DEFAULT_BACKUP_DIR, "/var/backups/televity");
        assert_eq!(crate::config::DEFAULT_TASK_TIMEOUT_SECS, 0);

        let mut cfg = EnvConfigFile::default();
        cfg.fill_missing_defaults(true);
        assert_eq!(cfg.get("BACKUP_DIR"), Some("/var/backups/televity"));
        assert_eq!(cfg.get("TASK_TIMEOUT_SECS"), Some("0"));
        assert_eq!(
            cfg.get("DEFAULT_MODEL"),
            Some(crate::config::DEFAULT_MODEL_FALLBACK)
        );
    }

    #[test]
    fn unavailable_default_model_shows_explicit_notice_and_picks_valid_model() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");
        let backup_root = tmp.path().join("backups");
        let mut draft = EnvConfigFile::default();
        draft.set("DEFAULT_MODEL", "legacy-removed-model").unwrap();

        let state = WizardState::from_probes(
            env_path.clone(),
            backup_root,
            true,
            draft,
            run_system_preflight(&env_path),
            mock_probe(AgyCliStatus::Ready),
        );
        assert_eq!(
            state.draft.get("DEFAULT_MODEL"),
            Some("gemini-4-carbon-medium")
        );
        let msg = state
            .status_message
            .as_deref()
            .expect("should warn when configured default model is unavailable");
        assert!(msg.contains("legacy-removed-model"));
        assert!(msg.contains("gemini-4-carbon-medium"));
    }

    #[test]
    fn service_activation_plan_handles_fresh_reinstall_missing_unit_and_non_root() {
        assert_eq!(
            plan_service_activation(false, true, true, true, true, false),
            ServiceActivationPlan::SkipConfigOnly
        );
        assert_eq!(
            plan_service_activation(true, false, true, true, true, false),
            ServiceActivationPlan::SkipConfigOnly
        );
        assert_eq!(
            plan_service_activation(true, true, false, false, true, false),
            ServiceActivationPlan::SkipSystemdUnavailable
        );
        assert_eq!(
            plan_service_activation(true, true, true, false, true, false),
            ServiceActivationPlan::ErrorMissingUnit
        );
        assert_eq!(
            plan_service_activation(true, true, true, true, false, false),
            ServiceActivationPlan::ErrorRequiresRoot
        );
        assert_eq!(
            plan_service_activation(true, true, true, true, true, false),
            ServiceActivationPlan::EnableAndStart
        );
        assert_eq!(
            plan_service_activation(true, true, true, true, true, true),
            ServiceActivationPlan::Restart
        );
    }
}
