use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use console::Term;
use dialoguer::theme::ColorfulTheme;
use dialoguer::{Confirm, Input, Password, Select};

use crate::agy::{AgyClient, AgyModelInfo};
use crate::branding::{
    detect_terminal_width, render_banner, style_err, style_highlight, style_hint, style_info,
    style_ok, style_warn, ColorCapability,
};
use crate::config::{is_running_as_root, validate_workspace_path, DEFAULT_MODEL_FALLBACK};
use crate::doctor::run_doctor;
use crate::env_store::{
    detect_preferred_agy_bin, is_executable_file, mask_telegram_token, parse_allowed_user_ids,
    resolve_default_env_path, validate_telegram_token_format, EnvConfigFile, PRODUCTION_ENV_PATH,
};
use crate::telegram_api::{validate_bot_token, TelegramBotIdentity};

const ENTER_ALT_SCREEN: &str = "\x1b[?1049h";
const LEAVE_ALT_SCREEN: &str = "\x1b[?1049l";
const CLEAR_AND_HOME: &str = "\x1b[2J\x1b[H";
const HIDE_CURSOR: &str = "\x1b[?25l";
const SHOW_CURSOR: &str = "\x1b[?25h";

static ALT_SCREEN_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
static SAVED_TERMIOS: Mutex<Option<libc::termios>> = Mutex::new(None);

/// RAII guard for the terminal alternate screen buffer.
/// Guarantees the primary terminal buffer, cooked termios state, and cursor visibility are
/// restored on normal exit, cancellation, errors, or Ctrl+C — without ever invoking `clear`.
struct AlternateScreenGuard;

impl AlternateScreenGuard {
    fn enter() -> Self {
        #[cfg(unix)]
        save_termios();

        let mut out = io::stdout().lock();
        let _ = write!(out, "{ENTER_ALT_SCREEN}{CLEAR_AND_HOME}");
        let _ = out.flush();
        ALT_SCREEN_ACTIVE.store(true, Ordering::SeqCst);
        Self
    }

    fn hide_cursor(&self) {
        let mut out = io::stdout().lock();
        let _ = write!(out, "{HIDE_CURSOR}");
        let _ = out.flush();
    }

    fn show_cursor(&self) {
        let mut out = io::stdout().lock();
        let _ = write!(out, "{SHOW_CURSOR}");
        let _ = out.flush();
    }

    fn clear_and_home(&self) {
        let mut out = io::stdout().lock();
        let _ = write!(out, "{CLEAR_AND_HOME}");
        let _ = out.flush();
    }
}

impl Drop for AlternateScreenGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

#[cfg(unix)]
fn save_termios() {
    let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: STDIN_FILENO is a valid TTY fd verified by `is_terminal()` prior to entry.
    let rc = unsafe { libc::tcgetattr(libc::STDIN_FILENO, termios.as_mut_ptr()) };
    if rc == 0 {
        // SAFETY: tcgetattr succeeded and initialized `termios`.
        let saved = unsafe { termios.assume_init() };
        if let Ok(mut guard) = SAVED_TERMIOS.lock() {
            *guard = Some(saved);
        }
    }
}

#[cfg(unix)]
fn restore_termios() {
    if let Ok(mut guard) = SAVED_TERMIOS.lock() {
        if let Some(saved) = guard.take() {
            // SAFETY: restores the previously saved valid termios struct to STDIN_FILENO.
            unsafe {
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &saved);
            }
        }
    }
}

/// Idempotently restore termios, cursor visibility, and leave the alternate screen buffer.
fn restore_terminal() {
    if ALT_SCREEN_ACTIVE.swap(false, Ordering::SeqCst) {
        #[cfg(unix)]
        restore_termios();

        let _ = Term::stdout().show_cursor();
        let mut out = io::stdout().lock();
        let _ = write!(out, "{SHOW_CURSOR}{LEAVE_ALT_SCREEN}");
        let _ = out.flush();
    }
}

struct AgyProbe {
    bin: PathBuf,
    version: Option<String>,
    models: Vec<AgyModelInfo>,
    auth_ok: bool,
}

#[derive(Default)]
struct SetupOutcome {
    success: bool,
    saved_path: Option<PathBuf>,
    bot_username: Option<String>,
    service_note: Option<String>,
    cancelled: bool,
    error: Option<String>,
}

/// Entry point for `televity setup`.
/// Runs inside a clean full-screen alternate terminal buffer with the full Antigravity × Telegram
/// banner, streamlined prompts, and guaranteed terminal restoration on exit or Ctrl+C.
pub async fn run_setup_wizard(env_file_override: Option<&Path>) -> bool {
    let cap = ColorCapability::detect();

    // Never emit interactive screen control sequences when stdin/stdout is not a TTY.
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        println!(
            "{}",
            style_err(
                "Interactive terminal required:",
                "run `televity setup` inside a TTY.",
                cap
            )
        );
        return false;
    }

    let screen = AlternateScreenGuard::enter();

    // Dedicated signal watcher on its own Tokio task so Ctrl+C / SIGTERM restores the terminal
    // immediately even while `dialoguer` is blocking on stdin in raw mode.
    let signal_task = tokio::spawn(async move {
        wait_for_interrupt_signal().await;
        restore_terminal();
        println!(
            "{}",
            style_warn("Setup cancelled:", "existing configuration untouched.", cap)
        );
        std::process::exit(130);
    });

    let outcome = run_setup_interactive(&screen, env_file_override, cap).await;
    signal_task.abort();

    // Explicitly leave alternate screen before printing concise post-exit summary to primary screen.
    drop(screen);

    print_primary_screen_summary(&outcome, cap);
    outcome.success
}

async fn wait_for_interrupt_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match (sigint.as_mut(), sigterm.as_mut()) {
            (Some(i), Some(t)) => {
                tokio::select! {
                    _ = i.recv() => {},
                    _ = t.recv() => {},
                }
            }
            (Some(i), None) => {
                let _ = i.recv().await;
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn draw_screen_header(
    screen: &AlternateScreenGuard,
    probe: Option<&AgyProbe>,
    env_path: &Path,
    cap: ColorCapability,
) {
    let width = detect_terminal_width();
    screen.clear_and_home();
    println!("{}", render_banner(width, cap));
    if let Some(p) = probe {
        print_compact_status(p, env_path, cap);
    }
    println!();
}

async fn run_setup_interactive(
    screen: &AlternateScreenGuard,
    env_file_override: Option<&Path>,
    cap: ColorCapability,
) -> SetupOutcome {
    let env_path = resolve_default_env_path(env_file_override);
    let is_prod_path = env_path == Path::new(PRODUCTION_ENV_PATH);

    // Draw the full banner immediately while silently probing `agy` CLI and auth status.
    screen.hide_cursor();
    draw_screen_header(screen, None, &env_path, cap);
    println!("{}", style_info("Checking Antigravity CLI...", "", cap));

    let (draft, existed) = match EnvConfigFile::load_if_exists(&env_path) {
        Ok(pair) => pair,
        Err(err) => {
            screen.show_cursor();
            return SetupOutcome {
                success: false,
                error: Some(format!("Config read error: {err}")),
                ..SetupOutcome::default()
            };
        }
    };
    let mut draft = draft;

    let allow_root_configured = draft
        .get("ALLOW_ROOT")
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    let preferred_agy = draft
        .get("AGY_BIN")
        .map(PathBuf::from)
        .filter(|p| {
            // In non-root production systemd env, avoid keeping `/root/.local/bin/agy` when
            // the bind-mounted `/usr/local/lib/antigravity/agy` is available. When running
            // in explicit root VPS admin mode (`ALLOW_ROOT=true`), prefer `/root/.local/bin/agy`.
            if is_prod_path
                && !allow_root_configured
                && !is_running_as_root()
                && p == Path::new("/root/.local/bin/agy")
                && is_executable_file(Path::new("/usr/local/lib/antigravity/agy"))
            {
                return false;
            }
            is_executable_file(p)
        })
        .unwrap_or_else(detect_preferred_agy_bin);
    let probe = probe_agy(&preferred_agy).await;
    let _ = draft.set("AGY_BIN", probe.bin.to_string_lossy().into_owned());

    screen.show_cursor();
    draw_screen_header(screen, Some(&probe), &env_path, cap);

    let theme = ColorfulTheme::default();

    if !existed {
        return run_quick_setup(
            screen,
            &theme,
            &env_path,
            is_prod_path,
            &mut draft,
            &probe,
            false,
            cap,
        )
        .await;
    }

    run_existing_config_menu(
        screen,
        &theme,
        &env_path,
        is_prod_path,
        &mut draft,
        &probe,
        cap,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_existing_config_menu(
    screen: &AlternateScreenGuard,
    theme: &ColorfulTheme,
    env_path: &Path,
    is_prod_path: bool,
    draft: &mut EnvConfigFile,
    probe: &AgyProbe,
    cap: ColorCapability,
) -> SetupOutcome {
    let mut last_outcome = SetupOutcome {
        success: true,
        ..SetupOutcome::default()
    };

    loop {
        draw_screen_header(screen, Some(probe), env_path, cap);

        let items = [
            "Quick Setup",
            "Change Token",
            "Change UID",
            "Change Model",
            "Advanced",
            "Exit",
        ];

        let choice = match Select::with_theme(theme)
            .with_prompt("Setup")
            .items(&items)
            .default(0)
            .interact_opt()
        {
            Ok(Some(idx)) => idx,
            Ok(None) | Err(_) => {
                if last_outcome.saved_path.is_none() {
                    last_outcome.cancelled = true;
                }
                return last_outcome;
            }
        };

        match choice {
            0 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                return run_quick_setup(
                    screen,
                    theme,
                    env_path,
                    is_prod_path,
                    draft,
                    probe,
                    true,
                    cap,
                )
                .await;
            }
            1 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                if let Some((token, bot)) = prompt_token(screen, theme, None, cap).await {
                    let mut next = draft.clone();
                    if next.set("TELEGRAM_BOT_TOKEN", token).is_ok() {
                        let out = save_and_finish(
                            theme,
                            env_path,
                            is_prod_path,
                            &mut next,
                            bot.as_ref(),
                            cap,
                        );
                        if out.saved_path.is_some() {
                            *draft = next;
                            last_outcome = out;
                            return last_outcome;
                        }
                    }
                }
            }
            2 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                if let Some(ids) =
                    prompt_user_ids(theme, draft.get("ALLOWED_TELEGRAM_USER_IDS"), cap)
                {
                    let mut next = draft.clone();
                    if next.set("ALLOWED_TELEGRAM_USER_IDS", ids).is_ok() {
                        let out =
                            save_and_finish(theme, env_path, is_prod_path, &mut next, None, cap);
                        if out.saved_path.is_some() {
                            *draft = next;
                            last_outcome = out;
                            return last_outcome;
                        }
                    }
                }
            }
            3 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                if let Some((model, avail)) =
                    prompt_model(theme, &probe.models, draft.get("DEFAULT_MODEL"))
                {
                    let mut next = draft.clone();
                    if next.set("DEFAULT_MODEL", model).is_ok()
                        && next.set("AVAILABLE_MODELS", avail).is_ok()
                    {
                        let out =
                            save_and_finish(theme, env_path, is_prod_path, &mut next, None, cap);
                        if out.saved_path.is_some() {
                            *draft = next;
                            last_outcome = out;
                            return last_outcome;
                        }
                    }
                }
            }
            4 => {
                if let Some(out) =
                    run_advanced_menu(screen, theme, env_path, is_prod_path, draft, probe, cap)
                        .await
                {
                    last_outcome = out;
                }
            }
            _ => return last_outcome,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_advanced_menu(
    screen: &AlternateScreenGuard,
    theme: &ColorfulTheme,
    env_path: &Path,
    is_prod_path: bool,
    draft: &mut EnvConfigFile,
    probe: &AgyProbe,
    cap: ColorCapability,
) -> Option<SetupOutcome> {
    let mut latest: Option<SetupOutcome> = None;

    loop {
        draw_screen_header(screen, Some(probe), env_path, cap);
        let items = [
            "Change Workspace",
            "Systemd Service",
            "Test Connections",
            "Run Doctor Diagnostics",
            "View Config Details",
            "Back",
        ];

        let choice = match Select::with_theme(theme)
            .with_prompt("Advanced")
            .items(&items)
            .default(0)
            .interact_opt()
        {
            Ok(Some(idx)) => idx,
            Ok(None) | Err(_) => return latest,
        };

        match choice {
            0 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                if let Some(ws) =
                    prompt_workspace(theme, draft.get("WORKSPACE_DIR"), is_prod_path, cap)
                {
                    let mut next = draft.clone();
                    if next.set("WORKSPACE_DIR", ws).is_ok() {
                        let out =
                            save_and_finish(theme, env_path, is_prod_path, &mut next, None, cap);
                        if out.saved_path.is_some() {
                            *draft = next;
                            latest = Some(out);
                        }
                    }
                }
            }
            1 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                manage_systemd_service(theme, cap);
                wait_for_continue(theme);
            }
            2 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                test_connections(screen, draft, probe, cap).await;
                wait_for_continue(theme);
            }
            3 => {
                screen.clear_and_home();
                let _ = run_doctor(Some(env_path)).await;
                wait_for_continue(theme);
            }
            4 => {
                draw_screen_header(screen, Some(probe), env_path, cap);
                print_config_details(env_path, draft, cap);
                wait_for_continue(theme);
            }
            _ => return latest,
        }
    }
}

/// Fast 4-prompt guided setup: Bot Token -> Telegram User ID -> Model -> Workspace -> Save & Start.
#[allow(clippy::too_many_arguments)]
async fn run_quick_setup(
    screen: &AlternateScreenGuard,
    theme: &ColorfulTheme,
    env_path: &Path,
    is_prod_path: bool,
    draft: &mut EnvConfigFile,
    probe: &AgyProbe,
    allow_keep_existing_token: bool,
    cap: ColorCapability,
) -> SetupOutcome {
    let mut next = draft.clone();
    next.fill_missing_defaults(is_prod_path);

    let existing_token = allow_keep_existing_token
        .then(|| next.get("TELEGRAM_BOT_TOKEN").map(ToString::to_string))
        .flatten()
        .filter(|t| validate_telegram_token_format(t).is_ok());

    let Some((token, bot)) = prompt_token(screen, theme, existing_token.as_deref(), cap).await
    else {
        return SetupOutcome {
            success: false,
            cancelled: true,
            ..SetupOutcome::default()
        };
    };
    let _ = next.set("TELEGRAM_BOT_TOKEN", token);

    let Some(user_ids) = prompt_user_ids(theme, next.get("ALLOWED_TELEGRAM_USER_IDS"), cap) else {
        return SetupOutcome {
            success: false,
            cancelled: true,
            ..SetupOutcome::default()
        };
    };
    let _ = next.set("ALLOWED_TELEGRAM_USER_IDS", user_ids);

    let Some((model, avail)) = prompt_model(theme, &probe.models, next.get("DEFAULT_MODEL")) else {
        return SetupOutcome {
            success: false,
            cancelled: true,
            ..SetupOutcome::default()
        };
    };
    let _ = next.set("DEFAULT_MODEL", model);
    let _ = next.set("AVAILABLE_MODELS", avail);

    let Some(ws) = prompt_workspace(theme, next.get("WORKSPACE_DIR"), is_prod_path, cap) else {
        return SetupOutcome {
            success: false,
            cancelled: true,
            ..SetupOutcome::default()
        };
    };
    let _ = next.set("WORKSPACE_DIR", ws);

    let out = save_and_finish(theme, env_path, is_prod_path, &mut next, bot.as_ref(), cap);
    if out.saved_path.is_some() {
        *draft = next;
    }
    out
}

async fn probe_agy(bin: &Path) -> AgyProbe {
    if !is_executable_file(bin) {
        return AgyProbe {
            bin: bin.to_path_buf(),
            version: None,
            models: Vec::new(),
            auth_ok: false,
        };
    }

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
    let client = AgyClient::new(bin.to_path_buf(), cwd, Duration::from_secs(15));
    let version = client.version().await.ok();
    let models = if version.is_some() {
        client.list_models().await.unwrap_or_default()
    } else {
        Vec::new()
    };
    let auth_ok = !models.is_empty();

    AgyProbe {
        bin: bin.to_path_buf(),
        version,
        models,
        auth_ok,
    }
}

fn print_compact_status(probe: &AgyProbe, env_path: &Path, cap: ColorCapability) {
    match (&probe.version, probe.auth_ok) {
        (Some(ver), true) => {
            println!(
                "{}",
                style_ok(
                    &format!("agy v{ver}"),
                    &format!("· Google Auth OK · {}", env_path.display()),
                    cap
                )
            );
        }
        (Some(ver), false) => {
            println!(
                "{}",
                style_warn(
                    &format!("agy v{ver}"),
                    &format!("· not signed in (run `agy login`) · {}", env_path.display()),
                    cap
                )
            );
        }
        (None, _) => {
            println!(
                "{}",
                style_warn(
                    "agy CLI not found:",
                    &format!("{} · run `doctor` for details", probe.bin.display()),
                    cap
                )
            );
        }
    }
}

async fn prompt_token(
    screen: &AlternateScreenGuard,
    theme: &ColorfulTheme,
    existing_token: Option<&str>,
    cap: ColorCapability,
) -> Option<(String, Option<TelegramBotIdentity>)> {
    let prompt_label = if existing_token.is_some() {
        "Telegram Bot Token (hidden, Enter to keep current)"
    } else {
        "Telegram Bot Token (hidden)"
    };

    loop {
        let entered = match Password::with_theme(theme)
            .with_prompt(prompt_label)
            .allow_empty_password(existing_token.is_some())
            .interact()
        {
            Ok(v) => v.trim().to_string(),
            Err(_) => return None,
        };

        if entered.is_empty() {
            if let Some(prev) = existing_token {
                screen.hide_cursor();
                let bot = validate_bot_token(prev).await.ok();
                screen.show_cursor();
                if let Some(b) = &bot {
                    println!(
                        "{}",
                        style_ok("Telegram bot:", &format!("@{}", b.username), cap)
                    );
                }
                return Some((prev.to_string(), bot));
            }
        }

        if let Err(reason) = validate_telegram_token_format(&entered) {
            println!("{}", style_err("Invalid token:", &reason, cap));
            continue;
        }

        screen.hide_cursor();
        let validation = validate_bot_token(&entered).await;
        screen.show_cursor();

        match validation {
            Ok(bot) => {
                println!(
                    "{}",
                    style_ok(
                        "Verified:",
                        &format!("@{} (ID: {})", bot.username, bot.id),
                        cap
                    )
                );
                return Some((entered, Some(bot)));
            }
            Err(err) => {
                println!(
                    "{}",
                    style_err("Token check failed:", &err.to_string(), cap)
                );
                let retry = Confirm::with_theme(theme)
                    .with_prompt("Try another token?")
                    .default(true)
                    .interact_opt()
                    .unwrap_or(None)
                    .unwrap_or(false);
                if !retry {
                    return None;
                }
            }
        }
    }
}

fn prompt_user_ids(
    theme: &ColorfulTheme,
    current: Option<&str>,
    cap: ColorCapability,
) -> Option<String> {
    let default_val = current.unwrap_or("").trim().to_string();
    loop {
        let mut input =
            Input::<String>::with_theme(theme).with_prompt("Telegram User ID (numeric)");
        if !default_val.is_empty() {
            input = input.default(default_val.clone());
        }

        let raw = match input.interact_text() {
            Ok(v) => v,
            Err(_) => return None,
        };

        match parse_allowed_user_ids(&raw) {
            Ok(ids) => {
                let normalized = ids.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
                return Some(normalized);
            }
            Err(reason) => {
                println!("{}", style_err("Invalid User ID:", &reason, cap));
            }
        }
    }
}

fn prompt_model(
    theme: &ColorfulTheme,
    cli_models: &[AgyModelInfo],
    current_default: Option<&str>,
) -> Option<(String, String)> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    for m in cli_models {
        let lower = m.id.to_ascii_lowercase();
        if lower.contains("carbon") || lower.contains("neon") {
            candidates.push((m.id.clone(), format!("{} ({})", m.id, m.display_name)));
        }
    }

    if candidates.is_empty() {
        candidates.push((
            "gemini-4-carbon-medium".to_string(),
            "gemini-4-carbon-medium (Carbon · fast default)".to_string(),
        ));
        candidates.push((
            "gemini-4-neon-high".to_string(),
            "gemini-4-neon-high (Neon · deep reasoning)".to_string(),
        ));
    }

    let current = current_default.unwrap_or(DEFAULT_MODEL_FALLBACK);
    let default_idx = candidates
        .iter()
        .position(|(id, _)| id == current)
        .unwrap_or(0);
    let labels: Vec<&str> = candidates.iter().map(|(_, lbl)| lbl.as_str()).collect();

    let chosen = Select::with_theme(theme)
        .with_prompt("Default Model")
        .items(&labels)
        .default(default_idx)
        .interact_opt()
        .ok()??;

    let selected = candidates[chosen].0.clone();
    let avail = candidates
        .iter()
        .map(|(id, _)| id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    Some((selected, avail))
}

fn prompt_workspace(
    theme: &ColorfulTheme,
    current: Option<&str>,
    is_prod_path: bool,
    cap: ColorCapability,
) -> Option<String> {
    let default_ws = current
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(if is_prod_path {
            "/var/lib/televity/workspace"
        } else {
            "./workspace"
        })
        .to_string();

    loop {
        let raw = match Input::<String>::with_theme(theme)
            .with_prompt("Workspace")
            .default(default_ws.clone())
            .interact_text()
        {
            Ok(v) => v.trim().to_string(),
            Err(_) => return None,
        };

        match validate_workspace_path(Path::new(&raw)) {
            Ok(()) => return Some(raw),
            Err(err) => println!("{}", style_err("Invalid workspace:", &err.to_string(), cap)),
        }
    }
}

fn save_and_finish(
    theme: &ColorfulTheme,
    env_path: &Path,
    is_prod_path: bool,
    cfg: &mut EnvConfigFile,
    bot: Option<&TelegramBotIdentity>,
    cap: ColorCapability,
) -> SetupOutcome {
    cfg.fill_missing_defaults(is_prod_path);

    println!();
    let bot_label = match bot {
        Some(b) => format!(
            "@{} ({})",
            b.username,
            mask_telegram_token(cfg.get("TELEGRAM_BOT_TOKEN"))
        ),
        None => mask_telegram_token(cfg.get("TELEGRAM_BOT_TOKEN")),
    };
    println!("{}", style_info("Bot:", &bot_label, cap));
    println!(
        "{}",
        style_info(
            "User ID:",
            cfg.get("ALLOWED_TELEGRAM_USER_IDS").unwrap_or("(not set)"),
            cap
        )
    );
    println!(
        "{}",
        style_info(
            "Model:",
            cfg.get("DEFAULT_MODEL").unwrap_or(DEFAULT_MODEL_FALLBACK),
            cap
        )
    );
    println!(
        "{}",
        style_info(
            "Workspace:",
            cfg.get("WORKSPACE_DIR").unwrap_or("./workspace"),
            cap
        )
    );
    println!();

    let has_systemd = cfg!(target_os = "linux") && Path::new("/run/systemd/system").exists();
    let actions: &[&str] = if has_systemd {
        &["Save & Start", "Save only", "Cancel"]
    } else {
        &["Save", "Cancel"]
    };

    let picked = match Select::with_theme(theme)
        .with_prompt("Apply configuration")
        .items(actions)
        .default(0)
        .interact_opt()
    {
        Ok(Some(idx)) => idx,
        Ok(None) | Err(_) => {
            return SetupOutcome {
                success: false,
                cancelled: true,
                ..SetupOutcome::default()
            };
        }
    };

    let is_cancel = (has_systemd && picked == 2) || (!has_systemd && picked == 1);
    if is_cancel {
        return SetupOutcome {
            success: false,
            cancelled: true,
            ..SetupOutcome::default()
        };
    }

    if let Err(err) = cfg.save_atomic(env_path) {
        return SetupOutcome {
            success: false,
            error: Some(format!("Save failed: {err}")),
            ..SetupOutcome::default()
        };
    }

    let service_note = if has_systemd && picked == 0 {
        Some(start_or_hint_systemd())
    } else {
        None
    };

    SetupOutcome {
        success: true,
        saved_path: Some(env_path.to_path_buf()),
        bot_username: bot.map(|b| b.username.clone()),
        service_note,
        cancelled: false,
        error: None,
    }
}

fn start_or_hint_systemd() -> String {
    let unit_path = Path::new("/etc/systemd/system/televity.service");
    if !unit_path.exists() {
        return "Install & start service: sudo bash deploy/install.sh && sudo systemctl enable --now televity".to_string();
    }

    if !is_running_as_root() {
        return "Start service: sudo systemctl enable --now televity".to_string();
    }

    let en = StdCommand::new("/usr/bin/systemctl")
        .args(["enable", "televity"])
        .status();
    let res = StdCommand::new("/usr/bin/systemctl")
        .args(["restart", "televity"])
        .status();

    if en.is_ok_and(|s| s.success()) && res.is_ok_and(|s| s.success()) {
        "televity.service enabled & started (unrelated services untouched)".to_string()
    } else {
        "Service start failed — check `sudo journalctl -u televity -n 30`".to_string()
    }
}

fn manage_systemd_service(theme: &ColorfulTheme, cap: ColorCapability) {
    if !cfg!(target_os = "linux") || !Path::new("/run/systemd/system").exists() {
        println!(
            "{}",
            style_info("Systemd:", "not available on this host.", cap)
        );
        return;
    }

    let unit_path = Path::new("/etc/systemd/system/televity.service");
    if !unit_path.exists() {
        let install_script = Path::new("deploy/install.sh");
        if is_running_as_root() && install_script.is_file() {
            let ok = Confirm::with_theme(theme)
                .with_prompt(
                    "Run `deploy/install.sh` to install systemd service? (unrelated services untouched)",
                )
                .default(true)
                .interact_opt()
                .unwrap_or(None)
                .unwrap_or(false);
            if ok {
                match StdCommand::new("/usr/bin/bash")
                    .arg(install_script)
                    .status()
                {
                    Ok(s) if s.success() => {
                        println!("{}", style_ok("Installed:", "systemd unit ready", cap));
                    }
                    _ => println!(
                        "{}",
                        style_err("Install failed:", "check script output", cap)
                    ),
                }
            }
        } else {
            println!("{}", style_hint("Run: sudo bash deploy/install.sh", cap));
        }
        return;
    }

    let actions = ["Enable & Restart", "Status", "Back"];
    let choice = Select::with_theme(theme)
        .with_prompt("Systemd Service (televity)")
        .items(&actions)
        .default(0)
        .interact_opt()
        .unwrap_or(None)
        .unwrap_or(2);

    match choice {
        0 => {
            let note = start_or_hint_systemd();
            println!("{}", style_info("Service:", &note, cap));
        }
        1 => {
            let active = StdCommand::new("/usr/bin/systemctl")
                .args(["is-active", "televity"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            println!("{}", style_info("Service state:", &active, cap));
        }
        _ => {}
    }
}

async fn test_connections(
    screen: &AlternateScreenGuard,
    cfg: &EnvConfigFile,
    probe: &AgyProbe,
    cap: ColorCapability,
) {
    match (&probe.version, probe.auth_ok) {
        (Some(v), true) => println!(
            "{}",
            style_ok(
                "Antigravity:",
                &format!("v{v} · {} models available", probe.models.len()),
                cap
            )
        ),
        (Some(v), false) => println!(
            "{}",
            style_warn(
                "Antigravity:",
                &format!("v{v} · login required (`agy login`)"),
                cap
            )
        ),
        (None, _) => println!("{}", style_err("Antigravity:", "CLI not found", cap)),
    }

    match cfg.get("TELEGRAM_BOT_TOKEN") {
        Some(tok) => {
            screen.hide_cursor();
            let res = validate_bot_token(tok).await;
            screen.show_cursor();
            match res {
                Ok(bot) => println!(
                    "{}",
                    style_ok(
                        "Telegram:",
                        &format!("@{} (ID: {})", bot.username, bot.id),
                        cap
                    )
                ),
                Err(err) => println!("{}", style_err("Telegram:", &err.to_string(), cap)),
            }
        }
        None => println!("{}", style_warn("Telegram:", "token not configured", cap)),
    }
    println!();
}

fn print_config_details(env_path: &Path, cfg: &EnvConfigFile, cap: ColorCapability) {
    println!(
        "{}",
        style_info("File:", &env_path.display().to_string(), cap)
    );
    println!(
        "{}",
        style_info(
            "Token:",
            &mask_telegram_token(cfg.get("TELEGRAM_BOT_TOKEN")),
            cap
        )
    );
    println!(
        "{}",
        style_info(
            "User IDs:",
            cfg.get("ALLOWED_TELEGRAM_USER_IDS").unwrap_or("(not set)"),
            cap
        )
    );
    println!(
        "{}",
        style_info(
            "Model:",
            cfg.get("DEFAULT_MODEL").unwrap_or(DEFAULT_MODEL_FALLBACK),
            cap
        )
    );
    println!(
        "{}",
        style_info(
            "Workspace:",
            cfg.get("WORKSPACE_DIR").unwrap_or("./workspace"),
            cap
        )
    );
    println!(
        "{}",
        style_info(
            "AGY_BIN:",
            cfg.get("AGY_BIN").unwrap_or("/root/.local/bin/agy"),
            cap
        )
    );
    println!(
        "{}",
        style_info(
            "Protected:",
            cfg.get("PROTECTED_SERVICES").unwrap_or(""),
            cap
        )
    );
    println!();
}

fn wait_for_continue(theme: &ColorfulTheme) {
    let _ = Input::<String>::with_theme(theme)
        .with_prompt("Press Enter to return")
        .allow_empty(true)
        .interact_text();
}

fn print_primary_screen_summary(outcome: &SetupOutcome, cap: ColorCapability) {
    if let Some(err) = &outcome.error {
        println!("{}", style_err("Setup error:", err, cap));
        return;
    }
    if let Some(path) = &outcome.saved_path {
        println!(
            "{}",
            style_ok("Saved:", &format!("{} (mode 0600)", path.display()), cap)
        );
        if let Some(note) = &outcome.service_note {
            println!("{}", style_info("Service:", note, cap));
        }
        if let Some(username) = &outcome.bot_username {
            println!(
                "{}",
                style_ok(
                    "Test bot:",
                    &format!(
                        "open {} and send /start",
                        style_highlight(&format!("https://t.me/{username}"), cap)
                    ),
                    cap
                )
            );
        } else {
            println!(
                "{}",
                style_hint(
                    "Test in private Telegram chat with /start or run `televity doctor`.",
                    cap
                )
            );
        }
        return;
    }
    if outcome.cancelled {
        println!(
            "{}",
            style_warn("Setup cancelled:", "existing configuration untouched.", cap)
        );
    }
}
