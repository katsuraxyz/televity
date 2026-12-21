use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use teloxide::dispatching::{Dispatcher, UpdateFilterExt};
use teloxide::dptree;
use teloxide::prelude::*;
use teloxide::utils::command::BotCommands;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use televity::admin::AdminExecutor;
use televity::agy::{AgyClient, AgySandboxConfig};
use televity::approval::ApprovalManager;
use televity::attachments::{RecentAttachmentStore, RECENT_ATTACHMENT_TTL};
use televity::branding::{detect_terminal_width, render_banner, ColorCapability};
use televity::config::Config;
use televity::doctor::run_doctor;
use televity::installer_tui::{run_interactive_installer, WizardExit};
use televity::security::{sanitize_output, RateLimiter};
use televity::settings_tui::{
    run_backups_list_cli, run_rollback_interactive, run_settings_manager, SettingsExit,
};
use televity::setup::run_setup_wizard;
use televity::storage::SessionStore;
use televity::tasks::TaskManager;
use televity::telegram::{
    handle_callback_query, handle_message, AppState, Command, LiveProgressConfig,
};

#[derive(Debug, Parser)]
#[command(
    name = "televity",
    version,
    about = "Televity — Secure Telegram-to-Antigravity CLI VPS Administrator",
    long_about = "Run without arguments (or with `run`) to start the Telegram bridge daemon.\nUse `setup` for the interactive configuration wizard and `doctor` for system health checks."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<CliCommand>,
}

#[derive(Debug, Subcommand)]
enum CliCommand {
    /// Start the Telegram bridge daemon (default when no subcommand is given)
    Run,

    /// Launch the interactive Ratatui installation & setup wizard (Quick Setup & Advanced Setup)
    Setup {
        /// Optional path to target .env config file (defaults to ./.env or /etc/televity/env)
        #[arg(long, value_name = "PATH")]
        env_file: Option<PathBuf>,

        /// Optional backup directory for automatic pre-change snapshots
        #[arg(long, value_name = "DIR")]
        backup_dir: Option<PathBuf>,

        /// Use the classic line-prompt wizard instead of the full Ratatui TUI
        #[arg(long, default_value_t = false)]
        classic: bool,
    },

    /// Launch the interactive Settings Manager TUI (edit config, view diffs, backup & apply)
    Settings {
        /// Optional path to target .env config file
        #[arg(long, value_name = "PATH")]
        env_file: Option<PathBuf>,

        /// Optional backup directory for automatic pre-change snapshots
        #[arg(long, value_name = "DIR")]
        backup_dir: Option<PathBuf>,
    },

    /// List verified backup snapshots (Personal Stable, Pre-Installer, Config backups)
    Backups {
        /// Optional backup directory (defaults to $BACKUP_DIR or /var/backups/televity)
        #[arg(long, value_name = "DIR")]
        backup_dir: Option<PathBuf>,
    },

    /// Inspect diffs and safely roll back to a verified snapshot (via external rollback helper)
    Rollback {
        /// Optional backup directory (defaults to $BACKUP_DIR or /var/backups/televity)
        #[arg(long, value_name = "DIR")]
        backup_dir: Option<PathBuf>,

        /// Optional current .env path for masked diff preview
        #[arg(long, value_name = "PATH")]
        env_file: Option<PathBuf>,

        /// Optional snapshot ID to inspect directly without opening the interactive TUI
        #[arg(long, value_name = "ID")]
        snapshot: Option<String>,

        /// Preview rollback command and manual SSH steps without making changes
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// Diagnose CLI installation, Google auth, Telegram token, permissions, and systemd service
    Doctor {
        /// Optional path to target .env config file
        #[arg(long, value_name = "PATH")]
        env_file: Option<PathBuf>,
    },

    /// Render the Televity terminal banner (for previewing width/color fallbacks)
    Banner {
        /// Override simulated terminal width in columns
        #[arg(long)]
        width: Option<usize>,

        /// Override color capability mode
        #[arg(long, value_enum, default_value_t = ColorArg::Auto)]
        color: ColorArg,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ColorArg {
    Auto,
    Truecolor,
    Ansi256,
    Basic16,
    None,
}

impl From<ColorArg> for ColorCapability {
    fn from(value: ColorArg) -> Self {
        match value {
            ColorArg::Auto => ColorCapability::detect(),
            ColorArg::Truecolor => ColorCapability::TrueColor,
            ColorArg::Ansi256 => ColorCapability::Ansi256,
            ColorArg::Basic16 => ColorCapability::Basic16,
            ColorArg::None => ColorCapability::NoColor,
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(CliCommand::Setup {
            env_file,
            backup_dir,
            classic,
        }) => {
            if classic || !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
                let ok = run_setup_wizard(env_file.as_deref()).await;
                if !ok {
                    std::process::exit(1);
                }
            } else {
                match run_interactive_installer(env_file.as_deref(), backup_dir.as_deref()).await {
                    Ok(WizardExit::Saved {
                        env_path,
                        started_service,
                        backup_dir,
                    }) => {
                        println!(
                            "Configuration saved atomically (0600): {}",
                            env_path.display()
                        );
                        if let Some(b) = backup_dir {
                            println!("Pre-change backup created: {}", b.display());
                        }
                        if started_service {
                            println!("Service televity.service restarted and verified.");
                        }
                    }
                    Ok(WizardExit::Cancelled) => {
                        println!("Setup cancelled. No files were modified.");
                    }
                    Err(err) => {
                        eprintln!("Interactive installer error: {err}");
                        std::process::exit(1);
                    }
                }
            }
        }
        Some(CliCommand::Settings {
            env_file,
            backup_dir,
        }) => match run_settings_manager(env_file.as_deref(), backup_dir.as_deref()).await {
            Ok(SettingsExit::Saved {
                env_path,
                restarted_service,
                backup_dir,
            }) => {
                println!("Settings saved atomically (0600): {}", env_path.display());
                if let Some(b) = backup_dir {
                    println!("Automatic backup created: {}", b.display());
                }
                if restarted_service {
                    println!("Service televity.service restarted and verified.");
                }
            }
            Ok(SettingsExit::Discarded) => {
                println!("Unsaved changes discarded. Configuration untouched.");
            }
            Ok(SettingsExit::NoChanges) => {
                println!("Exited Settings Manager (no changes).");
            }
            Err(err) => {
                eprintln!("Settings Manager error: {err}");
                std::process::exit(1);
            }
        },
        Some(CliCommand::Backups { backup_dir }) => {
            let ok = run_backups_list_cli(backup_dir.as_deref());
            if !ok {
                std::process::exit(1);
            }
        }
        Some(CliCommand::Rollback {
            backup_dir,
            env_file,
            snapshot,
            dry_run,
        }) => match run_rollback_interactive(
            backup_dir.as_deref(),
            env_file.as_deref(),
            snapshot.as_deref(),
            dry_run,
        ) {
            Ok(true) => {}
            Ok(false) => std::process::exit(1),
            Err(err) => {
                eprintln!("Rollback error: {err}");
                std::process::exit(1);
            }
        },
        Some(CliCommand::Doctor { env_file }) => {
            let ok = run_doctor(env_file.as_deref()).await;
            if !ok {
                std::process::exit(1);
            }
        }
        Some(CliCommand::Banner { width, color }) => {
            let cols = width.unwrap_or_else(detect_terminal_width);
            let cap: ColorCapability = color.into();
            println!("{}", render_banner(cols, cap));
        }
        None | Some(CliCommand::Run) => {
            // Auto-launch interactive first-time setup if running interactively on a fresh install
            if cli.command.is_none()
                && std::io::stdout().is_terminal()
                && std::io::stdin().is_terminal()
                && std::env::var("TELEGRAM_BOT_TOKEN").is_err()
                && !std::path::Path::new(".env").exists()
                && !std::path::Path::new(televity::env_store::PRODUCTION_ENV_PATH).exists()
            {
                match run_interactive_installer(None, None).await {
                    Ok(WizardExit::Saved { env_path, .. }) => {
                        println!(
                            "First-time setup completed ({}). Run `televity run` to start the bridge.",
                            env_path.display()
                        );
                        return;
                    }
                    Ok(WizardExit::Cancelled) => {
                        println!("First-time setup cancelled.");
                        return;
                    }
                    Err(err) => {
                        eprintln!("Failed launching interactive installer: {err}");
                        std::process::exit(1);
                    }
                }
            }
            run_bridge().await;
        }
    }
}

async fn run_bridge() {
    init_tracing();

    let config = match Config::load() {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            error!(
                error = %err,
                "Configuration error (run `televity setup` to configure interactively)"
            );
            std::process::exit(1);
        }
    };

    let allowed_roots_str = config
        .allowed_project_roots
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(",");

    let timeout_log = config
        .task_timeout
        .map(|d| format!("{}s", d.as_secs()))
        .unwrap_or_else(|| "unlimited".to_string());

    info!(
        agy_bin = %config.agy_bin.display(),
        default_workspace = %config.workspace_dir.display(),
        allowed_project_roots = %allowed_roots_str,
        data_dir = %config.data_dir.display(),
        admin_helper = %config.admin_helper_bin.display(),
        admin_use_sudo = config.admin_use_sudo,
        protected_services = %config.protected_services.join(","),
        approval_policy = %config.approval_policy.as_str(),
        approval_ttl_secs = config.approval_ttl.as_secs(),
        default_model = %config.default_model,
        allowed_users = config.allowed_user_ids.len(),
        max_concurrent = config.max_concurrent_tasks,
        task_timeout = %timeout_log,
        terminal_sandbox = config.terminal_sandbox_enabled,
        "Starting Televity"
    );

    let root_admin_mode = config.allow_root && televity::config::is_running_as_root();
    let sandbox_config = AgySandboxConfig::from_enabled(config.terminal_sandbox_enabled);
    let agy = Arc::new(
        AgyClient::new(
            config.agy_bin.clone(),
            config.workspace_dir.clone(),
            config.task_timeout.unwrap_or(Duration::ZERO),
        )
        .with_optional_task_timeout(config.task_timeout)
        .with_root_admin_mode(root_admin_mode)
        .with_sandbox_config(sandbox_config)
        .with_approval_policy(
            config.approval_policy,
            config.custom_approval_rules.clone(),
            config.protected_services.clone(),
        ),
    );

    // Startup health check for `agy` CLI (non-fatal if offline, but logged clearly).
    match agy.version().await {
        Ok(ver) => info!(version = %ver, "Verified official Antigravity CLI"),
        Err(err) => warn!(
            error = %err,
            "Could not verify `agy --version` at startup; check AGY_BIN and permissions on /root/.local/bin/agy"
        ),
    }

    match agy.list_models().await {
        Ok(models) => {
            let default_available = models.iter().any(|m| m.id == config.default_model);
            if default_available {
                info!(
                    model = %config.default_model,
                    total_cli_models = models.len(),
                    "Default model confirmed available in Antigravity CLI"
                );
            } else {
                warn!(
                    model = %config.default_model,
                    "Configured DEFAULT_MODEL was not found in `agy models` output; check plan or model name"
                );
            }
        }
        Err(err) => warn!(
            error = %err,
            "Could not fetch `agy models` at startup (user may need `agy login` or network access)"
        ),
    }

    let admin = Arc::new(AdminExecutor::new(
        config.admin_helper_bin.clone(),
        config.admin_use_sudo,
        config.protected_services.clone(),
    ));
    if admin.helper_available() {
        info!(
            helper = %admin.helper_bin().display(),
            use_sudo = config.admin_use_sudo,
            "Verified scoped privileged admin helper binary"
        );
    } else {
        warn!(
            helper = %admin.helper_bin().display(),
            "Scoped admin helper binary not found yet; run `sudo bash deploy/install.sh` to enable privileged /admin actions"
        );
    }

    let store = match SessionStore::load_or_create(
        &config.data_dir,
        config.default_model.clone(),
        config.available_models.clone(),
    ) {
        Ok(store) => Arc::new(store),
        Err(err) => {
            error!(error = %err, "Failed to initialize persistent session store");
            std::process::exit(1);
        }
    };

    let shutdown_token = CancellationToken::new();
    let tasks = Arc::new(TaskManager::new(
        config.max_concurrent_tasks,
        shutdown_token.clone(),
    ));
    let approvals = Arc::new(ApprovalManager::new(config.approval_ttl));
    let recent_attachments = Arc::new(RecentAttachmentStore::new(RECENT_ATTACHMENT_TTL));
    let rate_limiter = Arc::new(RateLimiter::new(
        config.rate_limit_max_requests,
        config.rate_limit_window,
    ));

    let state = Arc::new(AppState {
        config: Arc::clone(&config),
        store,
        agy,
        admin,
        approvals,
        tasks: Arc::clone(&tasks),
        recent_attachments,
        rate_limiter,
        started_at: Instant::now(),
        progress_config: LiveProgressConfig::default(),
    });

    let bot = Bot::new(config.telegram_bot_token.expose());

    // Register slash commands in Telegram UI menu.
    if let Err(err) = bot.set_my_commands(Command::bot_commands()).await {
        let safe_err = sanitize_output(&err.to_string(), &[config.telegram_bot_token.expose()]);
        warn!(error = %safe_err, "Failed to register Telegram bot command menu");
    }

    let handler = dptree::entry()
        .branch(Update::filter_message().endpoint(handle_message))
        .branch(Update::filter_callback_query().endpoint(handle_callback_query));

    let mut dispatcher = Dispatcher::builder(bot, handler)
        .dependencies(dptree::deps![state])
        .build();

    let dispatcher_shutdown = dispatcher.shutdown_token();

    // Handle SIGINT and SIGTERM for clean systemd shutdown.
    let signal_tasks = Arc::clone(&tasks);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("Shutdown signal received; stopping dispatcher and active Antigravity tasks");
        signal_tasks.cancel_all();
        if let Ok(fut) = dispatcher_shutdown.shutdown() {
            fut.await;
        }
    });

    info!("Telegram long-polling dispatcher started");
    dispatcher.dispatch().await;

    // Give any cancelled `agy` child processes a brief grace window to finish terminating cleanly.
    let deadline = Instant::now() + Duration::from_secs(6);
    while tasks.active_count() > 0 && Instant::now() < deadline {
        time::sleep(Duration::from_millis(200)).await;
    }

    info!("Televity shut down cleanly");
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("televity=info,teloxide=warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .init();
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        tokio::select! {
            _ = sigterm.recv() => {},
            _ = sigint.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
