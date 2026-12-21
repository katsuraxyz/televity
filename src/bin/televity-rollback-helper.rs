use std::path::PathBuf;
use std::process::Command;

use clap::Parser;

use televity::backup::{
    execute_rollback_plan, render_manual_ssh_restore_guide, verify_snapshot_checksums, RollbackPlan,
};

/// External rollback helper binary for Televity.
///
/// Runs independently of the main `televity` daemon so a running executable never
/// overwrites itself in-place and rollback remains available even if the main app fails.
#[derive(Debug, Parser)]
#[command(
    name = "televity-rollback-helper",
    version,
    about = "Safe external snapshot rollback helper for Televity"
)]
struct Args {
    /// Path to the snapshot directory (e.g. /var/backups/televity/personal-stable-...)
    #[arg(long)]
    snapshot_dir: PathBuf,

    /// Root directory where pre-rollback safety backups will be stored
    #[arg(long, default_value = televity::env_store::DEFAULT_BACKUP_DIR)]
    backup_root: PathBuf,

    /// Extraction root directory (defaults to `/` for live system; use temp dir for testing)
    #[arg(long, default_value = "/")]
    target_root: PathBuf,

    /// Restore production binary, admin helper, and rollback helper
    #[arg(long, default_value_t = false)]
    restore_binaries: bool,

    /// Restore configuration, systemd unit, and sudoers
    #[arg(long, default_value_t = false)]
    restore_config: bool,

    /// Explicitly restore session data (WARNING: overwrites newer session history!)
    #[arg(long, default_value_t = false)]
    restore_sessions: bool,

    /// Stop systemd service before extracting and restart + verify afterwards
    #[arg(long, default_value_t = false)]
    manage_systemd: bool,

    /// Systemd unit name to manage when `--manage-systemd` is enabled
    #[arg(long, default_value = "televity.service")]
    service_name: String,

    /// Confirm non-interactive execution
    #[arg(long, default_value_t = false)]
    yes: bool,
}

fn main() {
    let args = Args::parse();

    if !args.restore_binaries && !args.restore_config && !args.restore_sessions {
        eprintln!("Nothing selected to restore. Pass at least one of --restore-binaries, --restore-config, or --restore-sessions.");
        std::process::exit(2);
    }

    if !args.yes {
        eprintln!("Refusing to execute rollback without explicit --yes confirmation.");
        std::process::exit(2);
    }

    println!("Verifying snapshot SHA-256 checksums...");
    match verify_snapshot_checksums(&args.snapshot_dir) {
        Ok(ver) if ver.is_ok() => {
            println!("SHA-256 verified OK ({} files).", ver.verified_files);
        }
        Ok(ver) => {
            eprintln!("ABORT: snapshot checksum verification failed:");
            for f in ver.failures {
                eprintln!("  - {f}");
            }
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("ABORT: unable to verify snapshot: {err}");
            std::process::exit(1);
        }
    }

    if args.manage_systemd {
        println!("Stopping {}...", args.service_name);
        let _ = Command::new("systemctl")
            .args(["stop", &args.service_name])
            .status();
    }

    let plan = RollbackPlan {
        snapshot_dir: args.snapshot_dir.clone(),
        backup_root: args.backup_root.clone(),
        target_root: args.target_root.clone(),
        restore_binaries: args.restore_binaries,
        restore_config: args.restore_config,
        restore_sessions: args.restore_sessions,
        current_binary_paths: vec![
            PathBuf::from("/usr/local/bin/televity"),
            PathBuf::from("/usr/local/libexec/televity-admin-helper"),
            PathBuf::from("/usr/local/libexec/televity-rollback-helper"),
        ],
        current_config_paths: vec![
            PathBuf::from("/etc/televity"),
            PathBuf::from("/etc/systemd/system/televity.service"),
            PathBuf::from("/etc/sudoers.d/televity"),
        ],
        current_session_dir: Some(PathBuf::from("/var/lib/televity/data")),
    };

    match execute_rollback_plan(&plan) {
        Ok(report) => {
            println!(
                "Rollback extracted cleanly from snapshot: {}",
                report.snapshot_id
            );
            println!(
                "Pre-rollback safety backup saved at: {}",
                report.safety_backup_dir.display()
            );
            println!(
                "Restored: binaries={}, config={}, sessions={}",
                report.restored_binaries, report.restored_config, report.restored_sessions
            );
        }
        Err(err) => {
            eprintln!("Rollback failed: {err}");
            eprintln!("\n{}", render_manual_ssh_restore_guide(&args.snapshot_dir));
            std::process::exit(1);
        }
    }

    if args.manage_systemd {
        println!(
            "Reloading systemd daemon and starting {}...",
            args.service_name
        );
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let start_ok = Command::new("systemctl")
            .args(["start", &args.service_name])
            .status()
            .is_ok_and(|s| s.success());
        let active_ok = Command::new("systemctl")
            .args(["is-active", "--quiet", &args.service_name])
            .status()
            .is_ok_and(|s| s.success());

        if !start_ok || !active_ok {
            eprintln!(
                "WARNING: {} did not report active after rollback. Check `journalctl -u {} -n 40`.",
                args.service_name, args.service_name
            );
            std::process::exit(1);
        }
        println!("Service {} is active and healthy.", args.service_name);
    }
}
