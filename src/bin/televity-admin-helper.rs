//! Scoped, least-privilege root helper binary for Antigravity VPS Administration.
//!
//! Invoked via `sudo -n /usr/local/libexec/televity-admin-helper <subsystem> <args...>`
//! ONLY for operations that genuinely require elevated permissions.
//!
//! Security properties:
//! - Never invokes a shell interpreter (`/bin/sh` / `bash`).
//! - Independently validates every subcommand, unit/container name, firewall rule, and file path.
//! - Canonicalizes paths to block symlink escapes and path traversal (`..`).
//! - Refuses to read or expose sensitive credential/secret files and sanitizes output.
//! - Enforces protected-service guard (default: empty / opt-in) from a root-owned policy file so
//!   configured critical services cannot be disrupted prematurely.
//! - Creates automatic `0600` backups before modifying server configuration files.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use chrono::Utc;

use televity::admin::{
    validate_backup_file_path, validate_server_config_path, ALLOWED_SERVER_CONFIG_ROOTS,
    BACKUP_ROOT,
};
use televity::security::{
    is_protected_service, is_sensitive_credential_path, sanitize_output, validate_docker_name,
    validate_firewall_rule, validate_firewall_rule_number, validate_project_dir_path,
    validate_systemd_unit, validate_unit_pattern,
};

const MAX_CONFIG_READ_BYTES: u64 = 64 * 1024;
const MAX_CONFIG_APPLY_BYTES: u64 = 1024 * 1024;
const PROTECTED_POLICY_FILE: &str = "/etc/televity/protected-services";
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: televity-admin-helper <systemd|docker|firewall|config|system> ...");
        return ExitCode::from(2);
    }

    let protected = load_protected_services();

    match dispatch(&args, &protected) {
        Ok(output) => {
            let safe = sanitize_output(&output, &[]);
            if !safe.is_empty() {
                println!("{safe}");
            }
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            let safe = sanitize_output(&msg, &[]);
            eprintln!("{safe}");
            ExitCode::from(code)
        }
    }
}

fn load_protected_services() -> Vec<String> {
    let policy_path = Path::new(PROTECTED_POLICY_FILE);
    if let Ok(content) = fs::read_to_string(policy_path) {
        let mut items = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            for part in trimmed.split(',') {
                let name = part.trim().to_ascii_lowercase();
                if !name.is_empty() && !items.contains(&name) {
                    items.push(name);
                }
            }
        }
        return items;
    }
    Vec::new()
}

fn dispatch(args: &[String], protected: &[String]) -> Result<String, (u8, String)> {
    match args[0].as_str() {
        "systemd" => handle_systemd(&args[1..], protected),
        "docker" => handle_docker(&args[1..], protected),
        "firewall" => handle_firewall(&args[1..]),
        "config" => handle_config(&args[1..], protected),
        "system" => handle_system(&args[1..]),
        other => Err((2, format!("unsupported subsystem '{other}'"))),
    }
}

fn handle_systemd(args: &[String], protected: &[String]) -> Result<String, (u8, String)> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err((2, "missing systemd action".to_string()));
    };

    match action {
        "status" => {
            let unit = require_valid_unit(args.get(1))?;
            exec_capture(
                "/usr/bin/systemctl",
                &["status", "--no-pager", "--full", unit],
                &[0, 3],
            )
        }
        "list" => {
            let mut cmd_args = vec!["list-units", "--type=service", "--no-pager", "--no-legend"];
            if let Some(pat) = args.get(1) {
                if !validate_unit_pattern(pat) {
                    return Err((2, format!("invalid unit pattern '{pat}'")));
                }
                cmd_args.push(pat.as_str());
            }
            exec_capture("/usr/bin/systemctl", &cmd_args, &[0])
        }
        "logs" => {
            let unit = require_valid_unit(args.get(1))?;
            let lines = parse_lines(args.get(2))?.to_string();
            exec_capture(
                "/usr/bin/journalctl",
                &["-u", unit, "-n", &lines, "--no-pager"],
                &[0],
            )
        }
        "start" | "stop" | "restart" | "reload" | "enable" | "disable" => {
            let unit = require_valid_unit(args.get(1))?;
            if is_protected_service(unit, protected) {
                return Err((
                    3,
                    format!(
                        "blocked: unit '{unit}' is protected ({PROTECTED_POLICY_FILE}). \
                         Remove it from {PROTECTED_POLICY_FILE} (and PROTECTED_SERVICES) only if you intend to modify it."
                    ),
                ));
            }
            exec_capture("/usr/bin/systemctl", &[action, unit], &[0])?;
            Ok(format!("systemctl {action} {unit}: OK"))
        }
        other => Err((2, format!("unsupported systemd action '{other}'"))),
    }
}

fn handle_docker(args: &[String], protected: &[String]) -> Result<String, (u8, String)> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err((2, "missing docker action".to_string()));
    };

    let docker_bin = resolve_existing_bin(&["/usr/bin/docker", "/usr/local/bin/docker"])
        .ok_or_else(|| (1, "docker binary is not installed on this VPS".to_string()))?;

    match action {
        "ps" => exec_capture(
            docker_bin,
            &[
                "ps",
                "-a",
                "--format",
                "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}",
            ],
            &[0],
        ),
        "logs" => {
            let container = require_valid_container(args.get(1))?;
            let lines = parse_lines(args.get(2))?.to_string();
            exec_capture(docker_bin, &["logs", "--tail", &lines, container], &[0])
        }
        "inspect" => {
            let container = require_valid_container(args.get(1))?;
            // Intentionally inspect ONLY `.State` so container environment secrets never leak.
            exec_capture(
                docker_bin,
                &["inspect", "--format", "{{json .State}}", container],
                &[0],
            )
        }
        "start" | "stop" | "restart" => {
            let container = require_valid_container(args.get(1))?;
            if is_protected_service(container, protected) {
                return Err((
                    3,
                    format!("blocked: container '{container}' is protected by policy"),
                ));
            }
            exec_capture(docker_bin, &[action, container], &[0])?;
            Ok(format!("docker {action} {container}: OK"))
        }
        "compose" => {
            if args.len() != 3 {
                return Err((
                    2,
                    "usage: docker compose <project_dir> <ps|logs|up|restart|down>".to_string(),
                ));
            }
            let dir = validate_project_dir_path(Path::new(&args[1]), &[PathBuf::from("/")])
                .map_err(|e| (2, e))?;
            let has_compose_file = [
                "compose.yaml",
                "compose.yml",
                "docker-compose.yaml",
                "docker-compose.yml",
            ]
            .iter()
            .any(|f| dir.join(f).is_file());
            if !has_compose_file {
                return Err((
                    2,
                    format!(
                        "directory '{}' does not contain a docker compose file",
                        dir.display()
                    ),
                ));
            }
            let dir_str = dir.to_string_lossy().into_owned();
            let sub = args[2].as_str();
            let mutating = matches!(sub, "up" | "restart" | "down");
            if mutating && is_protected_service(&dir_str, protected) {
                return Err((
                    3,
                    format!("blocked: compose project '{dir_str}' is protected by policy"),
                ));
            }

            match sub {
                "ps" => exec_capture(
                    docker_bin,
                    &["compose", "--project-directory", &dir_str, "ps"],
                    &[0],
                ),
                "logs" => exec_capture(
                    docker_bin,
                    &[
                        "compose",
                        "--project-directory",
                        &dir_str,
                        "logs",
                        "--tail",
                        "100",
                        "--no-color",
                    ],
                    &[0],
                ),
                "up" => exec_capture(
                    docker_bin,
                    &["compose", "--project-directory", &dir_str, "up", "-d"],
                    &[0],
                ),
                "restart" => exec_capture(
                    docker_bin,
                    &["compose", "--project-directory", &dir_str, "restart"],
                    &[0],
                ),
                "down" => exec_capture(
                    docker_bin,
                    &["compose", "--project-directory", &dir_str, "down"],
                    &[0],
                ),
                other => Err((2, format!("unsupported compose action '{other}'"))),
            }
        }
        other => Err((2, format!("unsupported docker action '{other}'"))),
    }
}

fn handle_firewall(args: &[String]) -> Result<String, (u8, String)> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err((2, "missing firewall action".to_string()));
    };
    let ufw_bin = resolve_existing_bin(&["/usr/sbin/ufw", "/usr/bin/ufw"])
        .ok_or_else(|| (1, "ufw binary is not installed on this VPS".to_string()))?;

    match action {
        "status" => exec_capture(ufw_bin, &["status", "numbered"], &[0]),
        "allow" | "deny" => {
            let Some(rule) = args.get(1).map(String::as_str) else {
                return Err((2, format!("missing firewall rule for '{action}'")));
            };
            if args.len() != 2 || !validate_firewall_rule(rule) {
                return Err((2, format!("invalid firewall rule '{rule}'")));
            }
            exec_capture(ufw_bin, &[action, rule], &[0])
        }
        "delete" => {
            let Some(raw_num) = args.get(1).map(String::as_str) else {
                return Err((2, "missing firewall rule number".to_string()));
            };
            let Some(num) = validate_firewall_rule_number(raw_num) else {
                return Err((2, format!("invalid firewall rule number '{raw_num}'")));
            };
            let num_str = num.to_string();
            exec_capture(ufw_bin, &["--force", "delete", &num_str], &[0])
        }
        "reload" => exec_capture(ufw_bin, &["reload"], &[0]),
        other => Err((2, format!("unsupported firewall action '{other}'"))),
    }
}

fn handle_config(args: &[String], protected: &[String]) -> Result<String, (u8, String)> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err((2, "missing config action".to_string()));
    };

    match action {
        "read" => {
            let Some(raw) = args.get(1) else {
                return Err((2, "missing config file path".to_string()));
            };
            let path = PathBuf::from(raw);
            validate_server_config_path(&path).map_err(|e| (2, e))?;

            let canonical = fs::canonicalize(&path)
                .map_err(|e| (1, format!("cannot open '{}': {e}", path.display())))?;
            validate_server_config_path(&canonical).map_err(|e| (3, e))?;

            let meta = fs::metadata(&canonical)
                .map_err(|e| (1, format!("cannot stat '{}': {e}", canonical.display())))?;
            if !meta.is_file() {
                return Err((
                    2,
                    format!("'{}' is not a regular file", canonical.display()),
                ));
            }
            if meta.len() > MAX_CONFIG_READ_BYTES {
                return Err((
                    2,
                    format!(
                        "file '{}' exceeds max read limit ({MAX_CONFIG_READ_BYTES} bytes)",
                        canonical.display()
                    ),
                ));
            }
            let content = fs::read_to_string(&canonical)
                .map_err(|e| (1, format!("failed reading '{}': {e}", canonical.display())))?;
            Ok(content)
        }
        "test" => {
            let Some(target) = args.get(1).map(String::as_str) else {
                return Err((
                    2,
                    "missing config test target (nginx|sshd|systemd)".to_string(),
                ));
            };
            match target {
                "nginx" => {
                    let bin = resolve_existing_bin(&["/usr/sbin/nginx", "/usr/bin/nginx"])
                        .ok_or_else(|| (1, "nginx is not installed".to_string()))?;
                    exec_capture(bin, &["-t"], &[0])
                }
                "sshd" => {
                    let bin = resolve_existing_bin(&["/usr/sbin/sshd", "/usr/bin/sshd"])
                        .ok_or_else(|| (1, "sshd is not installed".to_string()))?;
                    exec_capture(bin, &["-t"], &[0]).map(|s| {
                        if s.is_empty() {
                            "sshd -t: syntax OK".to_string()
                        } else {
                            s
                        }
                    })
                }
                "systemd" => exec_capture("/usr/bin/systemctl", &["daemon-reload"], &[0])
                    .map(|_| "systemctl daemon-reload: OK".to_string()),
                other => Err((2, format!("unsupported config test target '{other}'"))),
            }
        }
        "apply" => {
            if args.len() != 3 {
                return Err((2, "usage: config apply <target> <source>".to_string()));
            }
            let target = PathBuf::from(&args[1]);
            let source = PathBuf::from(&args[2]);
            validate_server_config_path(&target).map_err(|e| (2, e))?;

            let safe_target = resolve_safe_config_target(&target)?;
            if is_protected_service(&safe_target.to_string_lossy(), protected) {
                return Err((
                    3,
                    format!(
                        "blocked: config target '{}' belongs to a protected service",
                        safe_target.display()
                    ),
                ));
            }

            let src_meta = fs::symlink_metadata(&source)
                .map_err(|e| (1, format!("cannot stat source '{}': {e}", source.display())))?;
            if src_meta.file_type().is_symlink() || !src_meta.is_file() {
                return Err((
                    2,
                    "source config must be a regular non-symlink file".to_string(),
                ));
            }
            if src_meta.len() > MAX_CONFIG_APPLY_BYTES {
                return Err((
                    2,
                    "source config file exceeds 1 MiB safety limit".to_string(),
                ));
            }
            let canonical_src = fs::canonicalize(&source).map_err(|e| {
                (
                    1,
                    format!("cannot resolve source '{}': {e}", source.display()),
                )
            })?;
            if is_sensitive_credential_path(&canonical_src) {
                return Err((
                    3,
                    "refusing to read sensitive credential source".to_string(),
                ));
            }

            let new_bytes =
                fs::read(&canonical_src).map_err(|e| (1, format!("failed reading source: {e}")))?;

            let backup_note = if safe_target.exists() {
                let bak = create_backup(&safe_target)?;
                format!("Backup created: {}", bak.display())
            } else {
                "No previous file existed; created new config file.".to_string()
            };

            let mode = fs::metadata(&safe_target)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644);
            atomic_write_file(&safe_target, &new_bytes, mode)?;
            Ok(format!(
                "Applied configuration to {}\n{backup_note}",
                safe_target.display()
            ))
        }
        "restore" => {
            if args.len() != 3 {
                return Err((2, "usage: config restore <target> <backup>".to_string()));
            }
            let target = PathBuf::from(&args[1]);
            let backup = PathBuf::from(&args[2]);
            validate_server_config_path(&target).map_err(|e| (2, e))?;
            validate_backup_file_path(&backup).map_err(|e| (2, e))?;

            let safe_target = resolve_safe_config_target(&target)?;
            if is_protected_service(&safe_target.to_string_lossy(), protected) {
                return Err((
                    3,
                    format!(
                        "blocked: config target '{}' belongs to a protected service",
                        safe_target.display()
                    ),
                ));
            }

            let canonical_backup = fs::canonicalize(&backup)
                .map_err(|e| (1, format!("cannot open backup '{}': {e}", backup.display())))?;
            validate_backup_file_path(&canonical_backup).map_err(|e| (3, e))?;
            let meta = fs::metadata(&canonical_backup)
                .map_err(|e| (1, format!("cannot stat backup: {e}")))?;
            if !meta.is_file() || meta.len() > MAX_CONFIG_APPLY_BYTES {
                return Err((2, "invalid backup file".to_string()));
            }

            let bytes = fs::read(&canonical_backup)
                .map_err(|e| (1, format!("failed reading backup: {e}")))?;
            let mode = fs::metadata(&safe_target)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644);
            atomic_write_file(&safe_target, &bytes, mode)?;
            Ok(format!(
                "Restored {} from {}",
                safe_target.display(),
                canonical_backup.display()
            ))
        }
        other => Err((2, format!("unsupported config action '{other}'"))),
    }
}

fn handle_system(args: &[String]) -> Result<String, (u8, String)> {
    match args.first().map(String::as_str) {
        Some("health") => {
            let uptime = exec_capture("/usr/bin/uptime", &[], &[0]).unwrap_or_default();
            let mem = exec_capture("/usr/bin/free", &["-h"], &[0]).unwrap_or_default();
            let disk = exec_capture(
                "/usr/bin/df",
                &["-h", "-x", "tmpfs", "-x", "devtmpfs"],
                &[0],
            )
            .unwrap_or_default();
            Ok(format!(
                "Uptime:\n{uptime}\n\nMemory:\n{mem}\n\nDisk:\n{disk}"
            ))
        }
        _ => Err((
            2,
            "unsupported system action (expected: health)".to_string(),
        )),
    }
}

fn resolve_safe_config_target(target: &Path) -> Result<PathBuf, (u8, String)> {
    let parent = target
        .parent()
        .ok_or_else(|| (2, "target path has no parent directory".to_string()))?;
    let file_name = target
        .file_name()
        .ok_or_else(|| (2, "target path has no filename".to_string()))?;

    let canonical_parent = fs::canonicalize(parent).map_err(|e| {
        (
            1,
            format!(
                "parent directory '{}' does not exist: {e}",
                parent.display()
            ),
        )
    })?;

    let allowed_parent = ALLOWED_SERVER_CONFIG_ROOTS
        .iter()
        .any(|root| canonical_parent.starts_with(Path::new(root)));
    if !allowed_parent {
        return Err((
            3,
            format!(
                "resolved parent '{}' is outside allowed server config roots",
                canonical_parent.display()
            ),
        ));
    }

    let resolved = canonical_parent.join(file_name);
    if is_sensitive_credential_path(&resolved) {
        return Err((
            3,
            "refusing to modify sensitive credential path".to_string(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&resolved) {
        if meta.file_type().is_symlink() {
            return Err((3, "refusing to overwrite a symlink target".to_string()));
        }
    }
    Ok(resolved)
}

fn create_backup(target: &Path) -> Result<PathBuf, (u8, String)> {
    let backup_dir = Path::new(BACKUP_ROOT);
    if !backup_dir.exists() {
        fs::create_dir_all(backup_dir)
            .map_err(|e| (1, format!("failed creating backup dir {BACKUP_ROOT}: {e}")))?;
    }
    fs::set_permissions(backup_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| (1, format!("failed setting backup dir perms: {e}")))?;

    let sanitized_name: String = target
        .to_string_lossy()
        .trim_start_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let bak_path = backup_dir.join(format!("{sanitized_name}.{ts}.bak"));

    let existing = fs::read(target)
        .map_err(|e| (1, format!("failed reading existing target for backup: {e}")))?;
    atomic_write_file(&bak_path, &existing, 0o600)?;
    Ok(bak_path)
}

fn atomic_write_file(dest: &Path, data: &[u8], mode: u32) -> Result<(), (u8, String)> {
    let parent = dest
        .parent()
        .ok_or_else(|| (1, "destination has no parent directory".to_string()))?;
    let tmp_name = format!(
        ".televity-tmp.{}.{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp_path = parent.join(tmp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|e| (1, format!("failed creating temp file: {e}")))?;

    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err((1, format!("failed writing temp file: {e}")));
    }
    drop(file);

    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))
        .map_err(|e| (1, format!("failed setting permissions: {e}")))?;

    fs::rename(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        (1, format!("failed replacing target file: {e}"))
    })?;
    Ok(())
}

fn require_valid_unit(raw: Option<&String>) -> Result<&str, (u8, String)> {
    let Some(unit) = raw.map(String::as_str) else {
        return Err((2, "missing systemd unit name".to_string()));
    };
    if !validate_systemd_unit(unit) {
        return Err((2, format!("invalid systemd unit name '{unit}'")));
    }
    Ok(unit)
}

fn require_valid_container(raw: Option<&String>) -> Result<&str, (u8, String)> {
    let Some(name) = raw.map(String::as_str) else {
        return Err((2, "missing docker container name".to_string()));
    };
    if !validate_docker_name(name) {
        return Err((2, format!("invalid docker container name '{name}'")));
    }
    Ok(name)
}

fn parse_lines(raw: Option<&String>) -> Result<u16, (u8, String)> {
    match raw {
        None => Ok(50),
        Some(v) => {
            let n: u16 = v
                .parse()
                .map_err(|_| (2, format!("invalid line count '{v}'")))?;
            Ok(n.clamp(1, 200))
        }
    }
}

fn resolve_existing_bin<'a>(candidates: &'a [&'a str]) -> Option<&'a str> {
    candidates.iter().copied().find(|p| Path::new(p).is_file())
}

fn exec_capture(bin: &str, args: &[&str], accepted_codes: &[i32]) -> Result<String, (u8, String)> {
    let output = Command::new(bin)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C.UTF-8")
        .output()
        .map_err(|e| (1, format!("failed executing {bin}: {e}")))?;

    let code = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if accepted_codes.contains(&code) {
        let combined = match (stdout.is_empty(), stderr.is_empty()) {
            (true, true) => String::new(),
            (false, true) => stdout,
            (true, false) => stderr,
            (false, false) => format!("{stdout}\n{stderr}"),
        };
        Ok(combined)
    } else {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err((
            u8::try_from(code).unwrap_or(1).max(1),
            if detail.is_empty() {
                format!("{bin} exited with code {code}")
            } else {
                detail
            },
        ))
    }
}
