use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use chrono::Local;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::env_store::{ConfigDiffEntry, EnvConfigFile, DEFAULT_BACKUP_DIR};

pub const DEFAULT_ROLLBACK_HELPER_BIN: &str = "/usr/local/libexec/televity-rollback-helper";

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("failed parsing snapshot metadata '{path}': {source}")]
    MetadataParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("archive command failed: {0}")]
    ArchiveFailed(String),

    #[error("checksum verification failed: {0}")]
    ChecksumMismatch(String),

    #[error("refusing to overwrite protected snapshot '{0}'")]
    ProtectedSnapshot(String),

    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),

    #[error("rollback failed: {0}")]
    RollbackFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SnapshotApplication {
    #[serde(rename = "televity")]
    Televity,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotArchives {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub binaries: Option<String>,
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub sessions: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotMetadata {
    pub application: SnapshotApplication,
    pub id: String,
    pub label: String,
    pub kind: String,
    pub created_at: String,
    pub app_version: String,
    #[serde(default)]
    pub git_commit: Option<String>,
    #[serde(default)]
    pub git_branch: Option<String>,
    pub archives: SnapshotArchives,
    pub checksum_file: String,
    #[serde(default)]
    pub protected: bool,
}

#[derive(Debug, Clone)]
pub struct SnapshotEntry {
    pub dir: PathBuf,
    pub metadata: SnapshotMetadata,
}

#[derive(Debug, Clone)]
pub struct ChecksumVerification {
    pub verified_files: usize,
    pub failures: Vec<String>,
}

impl ChecksumVerification {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty() && self.verified_files > 0
    }
}

#[derive(Debug, Clone)]
pub struct SnapshotCreateOptions {
    pub backup_root: PathBuf,
    pub id_prefix: String,
    pub label: String,
    pub kind: String,
    pub app_version: String,
    pub source_dir: Option<PathBuf>,
    pub binary_paths: Vec<PathBuf>,
    pub config_paths: Vec<PathBuf>,
    pub session_dir: Option<PathBuf>,
    pub protected: bool,
}

#[derive(Debug, Clone)]
pub struct SnapshotDiff {
    pub snapshot_version: String,
    pub current_version: String,
    pub binary_differs: Option<bool>,
    pub config_diffs: Vec<ConfigDiffEntry>,
    pub has_session_archive: bool,
}

#[derive(Debug, Clone)]
pub struct RollbackPlan {
    pub snapshot_dir: PathBuf,
    pub backup_root: PathBuf,
    pub target_root: PathBuf,
    pub restore_binaries: bool,
    pub restore_config: bool,
    /// Must stay `false` by default so newer session history is NEVER overwritten accidentally.
    pub restore_sessions: bool,
    pub current_binary_paths: Vec<PathBuf>,
    pub current_config_paths: Vec<PathBuf>,
    pub current_session_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RollbackReport {
    pub snapshot_id: String,
    pub safety_backup_dir: PathBuf,
    pub verified_files: usize,
    pub restored_binaries: bool,
    pub restored_config: bool,
    pub restored_sessions: bool,
}

/// Compute lowercase hex SHA-256 digest of a file using pure Rust (streaming 64 KiB buffer).
pub fn compute_file_sha256(path: &Path) -> Result<String, BackupError> {
    let mut file = File::open(path).map_err(|source| BackupError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|source| BackupError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify every entry listed in `<snapshot_dir>/SHA256SUMS` using pure Rust SHA-256.
pub fn verify_snapshot_checksums(snapshot_dir: &Path) -> Result<ChecksumVerification, BackupError> {
    let meta_path = snapshot_dir.join("snapshot.json");
    let meta = fs::read(&meta_path).map_err(|source| BackupError::Io {
        path: meta_path.clone(),
        source,
    })?;
    serde_json::from_slice::<SnapshotMetadata>(&meta).map_err(|source| {
        BackupError::MetadataParse {
            path: meta_path,
            source,
        }
    })?;
    let sums_path = snapshot_dir.join("SHA256SUMS");
    let raw = fs::read_to_string(&sums_path).map_err(|source| BackupError::Io {
        path: sums_path.clone(),
        source,
    })?;

    let mut verified_files = 0usize;
    let mut failures = Vec::new();

    for (line_no, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let expected_hash = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let rel_name = parts.next().unwrap_or("").trim().trim_start_matches('*');
        if expected_hash.len() != 64 || rel_name.is_empty() {
            failures.push(format!("line {}: malformed SHA256SUMS entry", line_no + 1));
            continue;
        }
        // Prevent path traversal inside SHA256SUMS
        if rel_name.contains("..") || rel_name.starts_with('/') {
            failures.push(format!("unsafe path in SHA256SUMS: {rel_name}"));
            continue;
        }

        let file_path = snapshot_dir.join(rel_name);
        match compute_file_sha256(&file_path) {
            Ok(actual) if actual == expected_hash => {
                verified_files += 1;
            }
            Ok(actual) => {
                failures.push(format!(
                    "{rel_name}: SHA256 mismatch (expected {expected_hash}, got {actual})"
                ));
            }
            Err(err) => {
                failures.push(format!("{rel_name}: unreadable ({err})"));
            }
        }
    }

    Ok(ChecksumVerification {
        verified_files,
        failures,
    })
}

/// Discover all snapshots inside `backup_root`, placing `personal-stable` first and then
/// newest snapshots descending by creation timestamp.
pub fn list_snapshots(backup_root: &Path) -> Result<Vec<SnapshotEntry>, BackupError> {
    if !backup_root.exists() {
        return Ok(Vec::new());
    }
    let read_dir = fs::read_dir(backup_root).map_err(|source| BackupError::Io {
        path: backup_root.to_path_buf(),
        source,
    })?;

    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let meta_path = dir.join("snapshot.json");
        if meta_path.is_file() {
            let raw = fs::read_to_string(&meta_path).map_err(|source| BackupError::Io {
                path: meta_path.clone(),
                source,
            })?;
            let metadata: SnapshotMetadata =
                serde_json::from_str(&raw).map_err(|source| BackupError::MetadataParse {
                    path: meta_path,
                    source,
                })?;
            entries.push(SnapshotEntry { dir, metadata });
        }
    }

    entries.sort_by(|a, b| {
        let a_personal = a.metadata.kind == "personal-stable";
        let b_personal = b.metadata.kind == "personal-stable";
        b_personal
            .cmp(&a_personal)
            .then_with(|| b.metadata.created_at.cmp(&a.metadata.created_at))
            .then_with(|| b.metadata.id.cmp(&a.metadata.id))
    });

    Ok(entries)
}

/// Create a verified snapshot directory (`0700`) with `0600` archives, `snapshot.json`,
/// `BACKUP_MANIFEST.md`, and `SHA256SUMS`. Never overwrites an existing protected snapshot.
pub fn create_snapshot(opts: &SnapshotCreateOptions) -> Result<SnapshotEntry, BackupError> {
    ensure_dir_0700(&opts.backup_root)?;

    let stamp = Local::now().format("%Y%m%d_%H%M%S_%3f");
    let id = format!("{}-{stamp}", opts.id_prefix);
    let snap_dir = opts.backup_root.join(&id);
    if snap_dir.exists() {
        let meta_path = snap_dir.join("snapshot.json");
        if let Ok(raw) = fs::read_to_string(&meta_path) {
            if let Ok(meta) = serde_json::from_str::<SnapshotMetadata>(&raw) {
                if meta.protected {
                    return Err(BackupError::ProtectedSnapshot(meta.id));
                }
            }
        }
    }
    ensure_dir_0700(&snap_dir)?;

    let mut archives = SnapshotArchives {
        source: None,
        binaries: None,
        config: None,
        sessions: None,
    };
    let mut files_to_hash: Vec<String> = Vec::new();

    if let Some(src_dir) = &opts.source_dir {
        if src_dir.exists() {
            let name = "source-televity.tar.gz".to_string();
            let archive_path = snap_dir.join(&name);
            let parent = src_dir.parent().unwrap_or_else(|| Path::new("/"));
            let base = src_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("televity");
            let exclude_arg = format!("{base}/target");
            run_tar_create(
                &archive_path,
                parent,
                &[base.to_string()],
                Some(&exclude_arg),
            )?;
            set_file_mode_0600(&archive_path)?;
            archives.source = Some(name.clone());
            files_to_hash.push(name);
        }
    }

    let existing_bins: Vec<PathBuf> = opts
        .binary_paths
        .iter()
        .filter(|p| p.exists())
        .cloned()
        .collect();
    if !existing_bins.is_empty() {
        let name = "binaries.tar.gz".to_string();
        let archive_path = snap_dir.join(&name);
        let rels = paths_relative_to_root(&existing_bins);
        run_tar_create(&archive_path, Path::new("/"), &rels, None)?;
        set_file_mode_0600(&archive_path)?;
        archives.binaries = Some(name.clone());
        files_to_hash.push(name);
    }

    let existing_cfgs: Vec<PathBuf> = opts
        .config_paths
        .iter()
        .filter(|p| p.exists())
        .cloned()
        .collect();
    if !existing_cfgs.is_empty() {
        let name = "config-secrets.tar.gz".to_string();
        let archive_path = snap_dir.join(&name);
        let rels = paths_relative_to_root(&existing_cfgs);
        run_tar_create(&archive_path, Path::new("/"), &rels, None)?;
        set_file_mode_0600(&archive_path)?;
        archives.config = Some(name.clone());
        files_to_hash.push(name);
    }

    if let Some(sess_dir) = &opts.session_dir {
        if sess_dir.exists() {
            let name = "session-data.tar.gz".to_string();
            let archive_path = snap_dir.join(&name);
            let rels = paths_relative_to_root(std::slice::from_ref(sess_dir));
            run_tar_create(&archive_path, Path::new("/"), &rels, None)?;
            set_file_mode_0600(&archive_path)?;
            archives.sessions = Some(name.clone());
            files_to_hash.push(name);
        }
    }

    let created_at = Local::now().to_rfc3339();
    let metadata = SnapshotMetadata {
        application: SnapshotApplication::Televity,
        id: id.clone(),
        label: opts.label.clone(),
        kind: opts.kind.clone(),
        created_at: created_at.clone(),
        app_version: opts.app_version.clone(),
        git_commit: None,
        git_branch: None,
        archives,
        checksum_file: "SHA256SUMS".to_string(),
        protected: opts.protected,
    };

    let meta_path = snap_dir.join("snapshot.json");
    let meta_json =
        serde_json::to_string_pretty(&metadata).map_err(|source| BackupError::MetadataParse {
            path: meta_path.clone(),
            source,
        })?;
    write_file_0600(&meta_path, meta_json.as_bytes())?;
    files_to_hash.push("snapshot.json".to_string());

    let manifest = render_manifest_md(&snap_dir, &metadata);
    let manifest_path = snap_dir.join("BACKUP_MANIFEST.md");
    write_file_0600(&manifest_path, manifest.as_bytes())?;
    files_to_hash.push("BACKUP_MANIFEST.md".to_string());

    let mut sums_content = String::new();
    for rel in &files_to_hash {
        let digest = compute_file_sha256(&snap_dir.join(rel))?;
        sums_content.push_str(&format!("{digest}  {rel}\n"));
    }
    let sums_path = snap_dir.join("SHA256SUMS");
    write_file_0600(&sums_path, sums_content.as_bytes())?;

    let verify = verify_snapshot_checksums(&snap_dir)?;
    if !verify.is_ok() {
        return Err(BackupError::ChecksumMismatch(verify.failures.join("; ")));
    }

    Ok(SnapshotEntry {
        dir: snap_dir,
        metadata,
    })
}

/// Create a lightweight verified configuration backup before applying installer/settings edits.
pub fn create_config_backup(
    backup_root: &Path,
    env_path: &Path,
    label: &str,
    kind: &str,
) -> Result<SnapshotEntry, BackupError> {
    let mut cfg_paths = Vec::new();
    if env_path.exists() {
        cfg_paths.push(env_path.to_path_buf());
    }
    create_snapshot(&SnapshotCreateOptions {
        backup_root: backup_root.to_path_buf(),
        id_prefix: kind.to_string(),
        label: label.to_string(),
        kind: kind.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        source_dir: None,
        binary_paths: Vec::new(),
        config_paths: cfg_paths,
        session_dir: None,
        protected: false,
    })
}

/// Atomically apply an updated `EnvConfigFile` with automatic pre-backup and automatic rollback
/// if validation or the `post_apply_verify` hook fails.
pub fn apply_env_with_backup_and_rollback<F>(
    env_path: &Path,
    backup_root: &Path,
    new_cfg: &EnvConfigFile,
    backup_label: &str,
    post_apply_verify: F,
) -> Result<Option<SnapshotEntry>, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let validation_errors = new_cfg.validate_for_apply();
    if !validation_errors.is_empty() {
        return Err(format!(
            "Configuration validation failed:\n- {}",
            validation_errors.join("\n- ")
        ));
    }

    let previous_raw = if env_path.exists() {
        Some(fs::read(env_path).map_err(|e| {
            format!(
                "failed reading previous config '{}': {e}",
                env_path.display()
            )
        })?)
    } else {
        None
    };

    let backup = if env_path.exists() {
        Some(
            create_config_backup(backup_root, env_path, backup_label, "config-backup")
                .map_err(|e| format!("failed creating pre-change backup: {e}"))?,
        )
    } else {
        None
    };

    if let Err(err) = new_cfg.save_atomic(env_path) {
        return Err(format!("failed writing configuration atomically: {err}"));
    }

    if let Err(verify_err) = post_apply_verify(env_path) {
        // Automatic rollback of `.env` on apply/startup verification failure!
        if let Some(prev_bytes) = previous_raw {
            let _ = write_file_0600(env_path, &prev_bytes);
        } else {
            let _ = fs::remove_file(env_path);
        }
        return Err(format!(
            "Apply verification failed ({verify_err}); previous configuration was automatically restored."
        ));
    }

    Ok(backup)
}

/// Compare a snapshot against the currently installed env file & binary without leaking secrets.
pub fn diff_snapshot_against_current(
    entry: &SnapshotEntry,
    current_env_path: &Path,
    current_bin_path: &Path,
) -> SnapshotDiff {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let current_cfg = EnvConfigFile::load_if_exists(current_env_path)
        .map(|(c, _)| c)
        .unwrap_or_default();

    let mut config_diffs = Vec::new();
    if let Some(cfg_arch) = &entry.metadata.archives.config {
        let arch_path = entry.dir.join(cfg_arch);
        if let Some(snap_env_str) = extract_env_text_from_archive(&arch_path) {
            let snap_cfg = EnvConfigFile::parse_str(&snap_env_str);
            config_diffs = current_cfg.diff(&snap_cfg);
        }
    }

    let binary_differs = entry.metadata.archives.binaries.as_ref().and_then(|arch| {
        if !current_bin_path.exists() {
            return Some(true);
        }
        let current_sha = compute_file_sha256(current_bin_path).ok()?;
        let snap_bin_sha =
            compute_archived_file_sha256(&entry.dir.join(arch), "usr/local/bin/televity")?;
        Some(current_sha != snap_bin_sha)
    });

    SnapshotDiff {
        snapshot_version: entry.metadata.app_version.clone(),
        current_version,
        binary_differs,
        config_diffs,
        has_session_archive: entry.metadata.archives.sessions.is_some(),
    }
}

/// Execute a verified rollback plan into `plan.target_root`:
/// 1. Verifies SHA-256 checksums of the target snapshot (aborts if corrupted).
/// 2. Creates a pre-rollback safety snapshot of the current state FIRST.
/// 3. Restores ONLY the selected archives (`binaries`, `config`, and ONLY if explicitly
///    requested, `sessions` — never auto-overwriting newer session data).
pub fn execute_rollback_plan(plan: &RollbackPlan) -> Result<RollbackReport, BackupError> {
    if !plan.snapshot_dir.is_dir() {
        return Err(BackupError::SnapshotNotFound(
            plan.snapshot_dir.display().to_string(),
        ));
    }

    let meta_path = plan.snapshot_dir.join("snapshot.json");
    let raw_meta = fs::read_to_string(&meta_path).map_err(|source| BackupError::Io {
        path: meta_path.clone(),
        source,
    })?;
    let meta: SnapshotMetadata =
        serde_json::from_str(&raw_meta).map_err(|source| BackupError::MetadataParse {
            path: meta_path,
            source,
        })?;

    // 1. Verify snapshot checksums BEFORE modifying anything.
    let verify = verify_snapshot_checksums(&plan.snapshot_dir)?;
    if !verify.is_ok() {
        return Err(BackupError::ChecksumMismatch(verify.failures.join("; ")));
    }

    // 2. Back up current state before rolling back.
    let safety = create_snapshot(&SnapshotCreateOptions {
        backup_root: plan.backup_root.clone(),
        id_prefix: "pre-rollback-safety".to_string(),
        label: format!(
            "Pre-Rollback Safety — {}",
            Local::now().format("%d %b %Y %H:%M")
        ),
        kind: "pre-rollback-safety".to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        source_dir: None,
        binary_paths: plan.current_binary_paths.clone(),
        config_paths: plan.current_config_paths.clone(),
        session_dir: if plan.restore_sessions {
            plan.current_session_dir.clone()
        } else {
            None
        },
        protected: false,
    })?;

    let mut restored_binaries = false;
    let mut restored_config = false;
    let mut restored_sessions = false;

    // 3. Extract selected archives preserving ownership & permissions.
    //    Use `--unlink-first` ONLY for `binaries.tar.gz` (regular executable files; prevents ETXTBSY
    //    when replacing running helpers) — NEVER on directory archives like config/sessions!
    if plan.restore_binaries {
        if let Some(arch) = &meta.archives.binaries {
            let arch_path = plan.snapshot_dir.join(arch);
            run_tar_extract(&arch_path, &plan.target_root, true)?;
            // If rolling back to a pre-migration snapshot that did not ship `televity-rollback-helper`,
            // remove the newer helper from `target_root` so the binary set matches the snapshot 1:1
            // (already preserved in the pre-rollback safety snapshot above; unlinking a running binary
            // on Linux succeeds cleanly and frees its inode on process exit).
            let rollback_member = DEFAULT_ROLLBACK_HELPER_BIN.trim_start_matches('/');
            if !archive_contains_member(&arch_path, rollback_member) {
                let installed_helper = plan.target_root.join(rollback_member);
                if installed_helper.exists() {
                    let _ = fs::remove_file(&installed_helper);
                }
            }
            restored_binaries = true;
        }
    }

    if plan.restore_config {
        if let Some(arch) = &meta.archives.config {
            run_tar_extract(&plan.snapshot_dir.join(arch), &plan.target_root, false)?;
            restored_config = true;
        }
    }

    if plan.restore_sessions {
        if let Some(arch) = &meta.archives.sessions {
            run_tar_extract(&plan.snapshot_dir.join(arch), &plan.target_root, false)?;
            restored_sessions = true;
        }
    }

    Ok(RollbackReport {
        snapshot_id: meta.id,
        safety_backup_dir: safety.dir,
        verified_files: verify.verified_files,
        restored_binaries,
        restored_config,
        restored_sessions,
    })
}

/// Build the command arguments to hand off a live rollback safely to the external
/// `televity-rollback-helper` binary so the running binary never overwrites itself in-place.
pub fn build_external_rollback_helper_args(
    snapshot_dir: &Path,
    backup_root: &Path,
    restore_binaries: bool,
    restore_config: bool,
    restore_sessions: bool,
    manage_systemd: bool,
) -> Vec<String> {
    let mut args = vec![
        "--snapshot-dir".to_string(),
        snapshot_dir.display().to_string(),
        "--backup-root".to_string(),
        backup_root.display().to_string(),
        "--yes".to_string(),
    ];
    if restore_binaries {
        args.push("--restore-binaries".to_string());
    }
    if restore_config {
        args.push("--restore-config".to_string());
    }
    if restore_sessions {
        args.push("--restore-sessions".to_string());
    }
    if manage_systemd {
        args.push("--manage-systemd".to_string());
    }
    args
}

/// Render an application-independent SSH manual rollback guide for any snapshot.
pub fn render_manual_ssh_restore_guide(snapshot_dir: &Path) -> String {
    let snap = snapshot_dir.display();
    format!(
        "Manual SSH Restore (works even if the app binary fails):\n\
         \n\
         SNAP=\"{snap}\"\n\
         (cd \"$SNAP\" && sha256sum -c SHA256SUMS)\n\
         systemctl stop televity.service\n\
         tar --unlink-first -xzpf \"$SNAP/binaries.tar.gz\" -C /\n\
         if ! tar -tzf \"$SNAP/binaries.tar.gz\" | grep -qx 'usr/local/libexec/televity-rollback-helper'; then rm -f /usr/local/libexec/televity-rollback-helper; fi\n\
         tar -xzpf \"$SNAP/config-secrets.tar.gz\" -C /\n\
         # OPTIONAL (only if you explicitly want to roll back session history):\n\
         # tar -xzpf \"$SNAP/session-data.tar.gz\" -C /\n\
         systemctl daemon-reload\n\
         systemctl start televity.service\n\
         systemctl status televity.service --no-pager"
    )
}

pub fn resolve_backup_root(override_dir: Option<&Path>) -> PathBuf {
    if let Some(p) = override_dir {
        return p.to_path_buf();
    }
    if let Ok(env_val) = std::env::var("BACKUP_DIR") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(DEFAULT_BACKUP_DIR)
}

fn ensure_dir_0700(dir: &Path) -> Result<(), BackupError> {
    fs::create_dir_all(dir).map_err(|source| BackupError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            BackupError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn set_file_mode_0600(path: &Path) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            BackupError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|source| BackupError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    f.write_all(bytes).map_err(|source| BackupError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    f.sync_all().map_err(|source| BackupError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    set_file_mode_0600(path)?;
    Ok(())
}

fn paths_relative_to_root(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| {
            let s = p.to_string_lossy();
            s.strip_prefix('/').unwrap_or(&s).to_string()
        })
        .collect()
}

fn run_tar_create(
    archive_path: &Path,
    base_dir: &Path,
    rel_paths: &[String],
    exclude: Option<&str>,
) -> Result<(), BackupError> {
    let mut cmd = StdCommand::new("tar");
    cmd.arg("-czpf").arg(archive_path);
    if let Some(ex) = exclude {
        cmd.arg("--exclude").arg(ex);
    }
    cmd.arg("-C").arg(base_dir);
    for rel in rel_paths {
        cmd.arg(rel);
    }
    let output = cmd.output().map_err(|source| BackupError::Io {
        path: archive_path.to_path_buf(),
        source,
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(BackupError::ArchiveFailed(stderr.trim().to_string()));
    }
    Ok(())
}

fn run_tar_extract(
    archive_path: &Path,
    target_root: &Path,
    unlink_first: bool,
) -> Result<(), BackupError> {
    fs::create_dir_all(target_root).map_err(|source| BackupError::Io {
        path: target_root.to_path_buf(),
        source,
    })?;
    let mut cmd = StdCommand::new("tar");
    if unlink_first {
        cmd.arg("--unlink-first");
    }
    let output = cmd
        .arg("-xzpf")
        .arg(archive_path)
        .arg("-C")
        .arg(target_root)
        .output()
        .map_err(|source| BackupError::Io {
            path: archive_path.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(BackupError::RollbackFailed(format!(
            "tar extract '{}' failed: {}",
            archive_path.display(),
            stderr.trim()
        )));
    }
    Ok(())
}

fn archive_contains_member(archive_path: &Path, member: &str) -> bool {
    let Ok(list_out) = StdCommand::new("tar")
        .arg("-tzf")
        .arg(archive_path)
        .output()
    else {
        return false;
    };
    if !list_out.status.success() {
        return false;
    }
    let normalized = member.trim_start_matches("./").trim_start_matches('/');
    String::from_utf8_lossy(&list_out.stdout)
        .lines()
        .any(|line| line.trim_start_matches("./").trim_start_matches('/') == normalized)
}

fn extract_env_text_from_archive(archive_path: &Path) -> Option<String> {
    let list_out = StdCommand::new("tar")
        .arg("-tzf")
        .arg(archive_path)
        .output()
        .ok()?;
    if !list_out.status.success() {
        return None;
    }
    let list = String::from_utf8_lossy(&list_out.stdout);
    let env_member = list
        .lines()
        .find(|l| {
            let norm = l.trim_start_matches("./").trim_start_matches('/');
            norm == "etc/televity/env"
        })
        .or_else(|| {
            list.lines().find(|l| {
                l.ends_with("/env") || l.ends_with("/.env") || *l == "env" || *l == ".env"
            })
        })?
        .to_string();

    let out = StdCommand::new("tar")
        .arg("-xOzf")
        .arg(archive_path)
        .arg(&env_member)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn compute_archived_file_sha256(archive_path: &Path, member: &str) -> Option<String> {
    let out = StdCommand::new("tar")
        .arg("-xOzf")
        .arg(archive_path)
        .arg(member)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(&out.stdout);
    Some(hex::encode(hasher.finalize()))
}

fn render_manifest_md(snap_dir: &Path, meta: &SnapshotMetadata) -> String {
    let mut rows = BTreeMap::new();
    if let Some(a) = &meta.archives.source {
        rows.insert(a.as_str(), "Source code snapshot (excluding target/)");
    }
    if let Some(a) = &meta.archives.binaries {
        rows.insert(a.as_str(), "Production binaries & helpers");
    }
    if let Some(a) = &meta.archives.config {
        rows.insert(a.as_str(), "Configuration & systemd/sudoers files (0600)");
    }
    if let Some(a) = &meta.archives.sessions {
        rows.insert(a.as_str(), "Session storage snapshot (optional restore)");
    }

    let mut table = String::new();
    for (file, desc) in rows {
        table.push_str(&format!("| `{file}` | `0600` | {desc} |\n"));
    }

    format!(
        "# Backup Manifest — {}\n\n\
         - **Snapshot ID:** `{}`\n\
         - **Kind:** `{}`\n\
         - **Created At:** {}\n\
         - **App Version:** {}\n\
         - **Protected:** {}\n\n\
         ## Inventory\n\n\
         | File | Permissions | Contents |\n\
         | --- | --- | --- |\n\
         {table}\n\
         ## Manual SSH Restore\n\n\
         ```bash\n\
         {}\n\
         ```\n",
        meta.label,
        meta.id,
        meta.kind,
        meta.created_at,
        meta.app_version,
        meta.protected,
        render_manual_ssh_restore_guide(snap_dir)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn creates_verifies_and_detects_tampering_in_backup_snapshot() {
        let tmp = TempDir::new().unwrap();
        let backup_root = tmp.path().join("backups");
        let fake_env = tmp.path().join("env");
        fs::write(
            &fake_env,
            "TELEGRAM_BOT_TOKEN=123456789:SECRET_TOKEN_VALUE_DO_NOT_LEAK_12345\nDEFAULT_MODEL=gemini-4-neon-medium\n",
        )
        .unwrap();

        let snap = create_config_backup(
            &backup_root,
            &fake_env,
            "Pre-Installer Upgrade",
            "pre-installer",
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&snap.dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let sums_mode = fs::metadata(snap.dir.join("SHA256SUMS"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(sums_mode, 0o600);
        }

        // Manifest MUST NOT leak Telegram token!
        let manifest = fs::read_to_string(snap.dir.join("BACKUP_MANIFEST.md")).unwrap();
        assert!(!manifest.contains("SECRET_TOKEN_VALUE_DO_NOT_LEAK"));

        let verify = verify_snapshot_checksums(&snap.dir).unwrap();
        assert!(verify.is_ok());
        assert!(verify.verified_files >= 3);

        // Tamper with archive and confirm SHA-256 catches corruption
        let cfg_arch = snap.dir.join("config-secrets.tar.gz");
        let mut bytes = fs::read(&cfg_arch).unwrap();
        bytes.push(0xFF);
        fs::write(&cfg_arch, bytes).unwrap();
        let tampered = verify_snapshot_checksums(&snap.dir).unwrap();
        assert!(!tampered.is_ok());
        assert!(tampered
            .failures
            .iter()
            .any(|f| f.contains("SHA256 mismatch")));
    }

    #[test]
    fn rollback_restores_config_and_binaries_without_overwriting_newer_sessions_by_default() {
        let tmp = TempDir::new().unwrap();
        let backup_root = tmp.path().join("backups");
        let target_root = tmp.path().join("restore_root");

        let bin_file = tmp.path().join("mybin");
        let cfg_file = tmp.path().join("env");
        let sess_dir = tmp.path().join("sessions_src");
        fs::create_dir_all(&sess_dir).unwrap();
        fs::write(&bin_file, b"V1_PERSONAL_STABLE_BINARY").unwrap();
        fs::write(
            &cfg_file,
            "TELEGRAM_BOT_TOKEN=123456789:OLD_SECRET_TOKEN_123456789012345\nDEFAULT_MODEL=gemini-4-carbon-medium\n",
        )
        .unwrap();
        fs::write(
            sess_dir.join("sessions.json"),
            r#"{"version":3,"sessions":{"old":true}}"#,
        )
        .unwrap();

        let snap = create_snapshot(&SnapshotCreateOptions {
            backup_root: backup_root.clone(),
            id_prefix: "personal-stable".to_string(),
            label: "Personal Stable — 19 Dec 2026".to_string(),
            kind: "personal-stable".to_string(),
            app_version: "0.2.0".to_string(),
            source_dir: None,
            binary_paths: vec![bin_file.clone()],
            config_paths: vec![cfg_file.clone()],
            session_dir: Some(sess_dir.clone()),
            protected: true,
        })
        .unwrap();

        // Simulate newer live state inside target_root with newer sessions.json
        let rel_sess = sess_dir
            .to_string_lossy()
            .strip_prefix('/')
            .unwrap()
            .to_string();
        let live_sess_dir = target_root.join(&rel_sess);
        fs::create_dir_all(&live_sess_dir).unwrap();
        fs::write(
            live_sess_dir.join("sessions.json"),
            r#"{"version":3,"sessions":{"newer_live_history":true}}"#,
        )
        .unwrap();

        // Execute rollback with default `restore_sessions: false`
        let report = execute_rollback_plan(&RollbackPlan {
            snapshot_dir: snap.dir.clone(),
            backup_root: backup_root.clone(),
            target_root: target_root.clone(),
            restore_binaries: true,
            restore_config: true,
            restore_sessions: false,
            current_binary_paths: vec![bin_file.clone()],
            current_config_paths: vec![cfg_file.clone()],
            current_session_dir: Some(sess_dir.clone()),
        })
        .unwrap();

        assert!(report.restored_binaries);
        assert!(report.restored_config);
        assert!(!report.restored_sessions);
        assert!(report.safety_backup_dir.is_dir());

        // Newer sessions.json MUST remain untouched!
        let live_sessions = fs::read_to_string(live_sess_dir.join("sessions.json")).unwrap();
        assert!(live_sessions.contains("newer_live_history"));
        assert!(!live_sessions.contains("\"old\""));

        // Restored binary & config MUST match snapshot
        let rel_bin = bin_file
            .to_string_lossy()
            .strip_prefix('/')
            .unwrap()
            .to_string();
        assert_eq!(
            fs::read(target_root.join(&rel_bin)).unwrap(),
            b"V1_PERSONAL_STABLE_BINARY"
        );
    }

    #[test]
    fn rollback_restores_all_three_binaries_and_cleans_absent_rollback_helper() {
        let tmp = TempDir::new().unwrap();
        let backup_root = tmp.path().join("backups");

        // Build a synthetic pre-migration snapshot containing ONLY main + admin helper (no rollback helper)
        let pre_mig_dir = tmp.path().join("pre_mig_src");
        let pre_bin_dir = pre_mig_dir.join("usr/local/bin");
        let pre_libexec_dir = pre_mig_dir.join("usr/local/libexec");
        fs::create_dir_all(&pre_bin_dir).unwrap();
        fs::create_dir_all(&pre_libexec_dir).unwrap();
        fs::write(pre_bin_dir.join("televity"), b"OLD_MAIN_BIN").unwrap();
        fs::write(
            pre_libexec_dir.join("televity-admin-helper"),
            b"OLD_ADMIN_HELPER",
        )
        .unwrap();

        let snap_pre = backup_root.join("pre-migration-test");
        ensure_dir_0700(&snap_pre).unwrap();
        let bin_arch = snap_pre.join("binaries.tar.gz");
        run_tar_create(
            &bin_arch,
            &pre_mig_dir,
            &[
                "usr/local/bin/televity".to_string(),
                "usr/local/libexec/televity-admin-helper".to_string(),
            ],
            None,
        )
        .unwrap();
        let meta = SnapshotMetadata {
            application: SnapshotApplication::Televity,
            id: "pre-migration-test".to_string(),
            label: "Pre-Migration Test".to_string(),
            kind: "pre-migration".to_string(),
            created_at: "2026-12-19T23:00:00+07:00".to_string(),
            app_version: "0.2.0".to_string(),
            git_commit: Some("90dbd0a".to_string()),
            git_branch: Some("personal-stable".to_string()),
            archives: SnapshotArchives {
                source: None,
                binaries: Some("binaries.tar.gz".to_string()),
                config: None,
                sessions: None,
            },
            checksum_file: "SHA256SUMS".to_string(),
            protected: true,
        };
        let meta_path = snap_pre.join("snapshot.json");
        fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        let sums = format!(
            "{}  binaries.tar.gz\n{}  snapshot.json\n",
            compute_file_sha256(&bin_arch).unwrap(),
            compute_file_sha256(&meta_path).unwrap(),
        );
        fs::write(snap_pre.join("SHA256SUMS"), sums).unwrap();

        // Simulate post-migration target_root where ALL THREE binaries are installed
        let target_root = tmp.path().join("target_root");
        fs::create_dir_all(target_root.join("usr/local/bin")).unwrap();
        fs::create_dir_all(target_root.join("usr/local/libexec")).unwrap();
        fs::write(target_root.join("usr/local/bin/televity"), b"NEW_MAIN_BIN").unwrap();
        fs::write(
            target_root.join("usr/local/libexec/televity-admin-helper"),
            b"NEW_ADMIN_HELPER",
        )
        .unwrap();
        fs::write(
            target_root.join("usr/local/libexec/televity-rollback-helper"),
            b"NEW_ROLLBACK_HELPER",
        )
        .unwrap();

        // Case A: Rollback to pre-migration snapshot restores main + admin helper AND removes absent rollback helper
        let report_a = execute_rollback_plan(&RollbackPlan {
            snapshot_dir: snap_pre.clone(),
            backup_root: backup_root.clone(),
            target_root: target_root.clone(),
            restore_binaries: true,
            restore_config: false,
            restore_sessions: false,
            current_binary_paths: vec![],
            current_config_paths: vec![],
            current_session_dir: None,
        })
        .unwrap();
        assert!(report_a.restored_binaries);
        assert_eq!(
            fs::read(target_root.join("usr/local/bin/televity")).unwrap(),
            b"OLD_MAIN_BIN"
        );
        assert_eq!(
            fs::read(target_root.join("usr/local/libexec/televity-admin-helper")).unwrap(),
            b"OLD_ADMIN_HELPER"
        );
        assert!(
            !target_root
                .join("usr/local/libexec/televity-rollback-helper")
                .exists(),
            "rollback-helper introduced after pre-migration snapshot must be removed on rollback"
        );

        // Case B: Rollback to a snapshot containing ALL THREE binaries restores ALL THREE cleanly
        fs::write(
            pre_libexec_dir.join("televity-rollback-helper"),
            b"V2_ROLLBACK_HELPER",
        )
        .unwrap();
        let snap_v2 = backup_root.join("v2-all-three-test");
        ensure_dir_0700(&snap_v2).unwrap();
        let bin_arch_v2 = snap_v2.join("binaries.tar.gz");
        run_tar_create(
            &bin_arch_v2,
            &pre_mig_dir,
            &[
                "usr/local/bin/televity".to_string(),
                "usr/local/libexec/televity-admin-helper".to_string(),
                "usr/local/libexec/televity-rollback-helper".to_string(),
            ],
            None,
        )
        .unwrap();
        let meta_v2 = SnapshotMetadata {
            id: "v2-all-three-test".to_string(),
            ..meta
        };
        let meta_v2_path = snap_v2.join("snapshot.json");
        fs::write(
            &meta_v2_path,
            serde_json::to_string_pretty(&meta_v2).unwrap(),
        )
        .unwrap();
        let sums_v2 = format!(
            "{}  binaries.tar.gz\n{}  snapshot.json\n",
            compute_file_sha256(&bin_arch_v2).unwrap(),
            compute_file_sha256(&meta_v2_path).unwrap(),
        );
        fs::write(snap_v2.join("SHA256SUMS"), sums_v2).unwrap();

        let report_b = execute_rollback_plan(&RollbackPlan {
            snapshot_dir: snap_v2,
            backup_root: backup_root.clone(),
            target_root: target_root.clone(),
            restore_binaries: true,
            restore_config: false,
            restore_sessions: false,
            current_binary_paths: vec![],
            current_config_paths: vec![],
            current_session_dir: None,
        })
        .unwrap();
        assert!(report_b.restored_binaries);
        assert_eq!(
            fs::read(target_root.join("usr/local/bin/televity")).unwrap(),
            b"OLD_MAIN_BIN"
        );
        assert_eq!(
            fs::read(target_root.join("usr/local/libexec/televity-admin-helper")).unwrap(),
            b"OLD_ADMIN_HELPER"
        );
        assert_eq!(
            fs::read(target_root.join("usr/local/libexec/televity-rollback-helper")).unwrap(),
            b"V2_ROLLBACK_HELPER"
        );
    }

    #[test]
    fn failed_apply_automatically_rolls_back_previous_env() {
        let tmp = TempDir::new().unwrap();
        let backup_root = tmp.path().join("backups");
        let env_path = tmp.path().join(".env");

        let mut original = EnvConfigFile::default();
        original
            .set(
                "TELEGRAM_BOT_TOKEN",
                "123456789:ORIGINAL_TOKEN_VALUE_1234567890123",
            )
            .unwrap();
        original
            .set("ALLOWED_TELEGRAM_USER_IDS", "100000001")
            .unwrap();
        original
            .set("DEFAULT_MODEL", "gemini-4-carbon-medium")
            .unwrap();
        original.set("WORKSPACE_DIR", "/root/src").unwrap();
        original.save_atomic(&env_path).unwrap();

        let mut updated = original.clone();
        updated.set("DEFAULT_MODEL", "gemini-4-neon-high").unwrap();

        let res = apply_env_with_backup_and_rollback(
            &env_path,
            &backup_root,
            &updated,
            "Pre-Settings Edit",
            |_path| Err("simulated systemd startup failure".to_string()),
        );
        assert!(res.is_err());

        // Original config MUST have been restored cleanly!
        let (reloaded, _) = EnvConfigFile::load_if_exists(&env_path).unwrap();
        assert_eq!(
            reloaded.get("DEFAULT_MODEL"),
            Some("gemini-4-carbon-medium")
        );
        assert_eq!(
            reloaded.get("TELEGRAM_BOT_TOKEN"),
            Some("123456789:ORIGINAL_TOKEN_VALUE_1234567890123")
        );
    }
}
