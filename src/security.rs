use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const BLOCKED_PSEUDO_FS_ROOTS: &[&str] = &["/proc", "/sys", "/dev"];
const BLOCKED_SECRET_DIRS: &[&str] = &[
    "/etc/antigravity-telegram",
    "/etc/televity",
    "/etc/sudoers.d",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    Allowed { user_id: u64 },
    RejectedNonPrivateChat { chat_id: i64 },
    RejectedMissingSender { chat_id: i64 },
    RejectedUnauthorizedUser { user_id: u64, chat_id: i64 },
}

/// Authorize a Telegram update strictly: private chat ONLY + explicitly allowlisted user ID.
pub fn authorize_request(
    is_private_chat: bool,
    chat_id: i64,
    user_id: Option<u64>,
    allowed_user_ids: &HashSet<u64>,
) -> AuthDecision {
    if !is_private_chat {
        return AuthDecision::RejectedNonPrivateChat { chat_id };
    }
    let Some(uid) = user_id else {
        return AuthDecision::RejectedMissingSender { chat_id };
    };
    if !allowed_user_ids.contains(&uid) {
        return AuthDecision::RejectedUnauthorizedUser {
            user_id: uid,
            chat_id,
        };
    }
    AuthDecision::Allowed { user_id: uid }
}

/// Validate a model identifier before passing it as an argument to `agy`.
pub fn validate_model_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 || id.starts_with('-') {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate a conversation identifier before passing it to `--conversation`.
pub fn validate_conversation_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 || id.starts_with('-') {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate a systemd unit name (strictly prevents flag injection, path traversal, or shell chars).
pub fn validate_systemd_unit(unit: &str) -> bool {
    if unit.is_empty()
        || unit.len() > 128
        || unit.starts_with('-')
        || unit.starts_with('.')
        || unit.contains("..")
    {
        return false;
    }
    unit.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b':'))
}

/// Validate an optional systemd list-units glob pattern.
pub fn validate_unit_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 64 || pattern.starts_with('-') {
        return false;
    }
    pattern
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'?' | b'@'))
}

/// Validate a Docker container name or ID.
pub fn validate_docker_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.starts_with('-') || name.starts_with('.') {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate a UFW allow/deny rule token such as `443/tcp`, `80`, `8000:8080/tcp`, or `OpenSSH`.
pub fn validate_firewall_rule(rule: &str) -> bool {
    if rule.is_empty() || rule.len() > 64 || rule.starts_with('-') {
        return false;
    }

    // Port or port range with optional /tcp or /udp
    if let Some((port_part, proto_opt)) = match rule.split_once('/') {
        Some((p, proto)) => Some((p, Some(proto))),
        None => Some((rule, None)),
    } {
        let valid_proto = matches!(proto_opt, None | Some("tcp") | Some("udp"));
        if valid_proto {
            if let Some((start_s, end_s)) = port_part.split_once(':') {
                if let (Ok(start), Ok(end)) = (start_s.parse::<u16>(), end_s.parse::<u16>()) {
                    return start > 0 && end >= start;
                }
                return false;
            }
            if let Ok(port) = port_part.parse::<u16>() {
                return port > 0;
            }
        }
    }

    // Otherwise allow simple UFW application profile names (no whitespace, no shell chars)
    rule.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate a UFW numeric rule index (used for `ufw --force delete <num>`).
pub fn validate_firewall_rule_number(raw: &str) -> Option<u32> {
    let val: u32 = raw.parse().ok()?;
    if (1..=10_000).contains(&val) {
        Some(val)
    } else {
        None
    }
}

/// Return true if a file or directory path points to sensitive credentials/secrets that must
/// never be exposed via Telegram or admin read commands.
pub fn is_sensitive_credential_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().to_ascii_lowercase();

    for exact in [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/shadow-",
        "/etc/gshadow-",
        "/etc/sudoers",
    ] {
        if normalized == exact {
            return true;
        }
    }

    for dir in [
        "/etc/antigravity-telegram", // Protect credentials from an earlier installation.
        "/etc/televity",
        "/etc/sudoers.d",
        "/.ssh/",
        "/.gemini/",
        "/.aws/",
        "/.gnupg/",
    ] {
        if normalized == dir.trim_end_matches('/') || normalized.contains(dir) {
            return true;
        }
    }
    if normalized.ends_with("/.ssh")
        || normalized.ends_with("/.gemini")
        || normalized.ends_with("/.aws")
        || normalized.ends_with("/.gnupg")
    {
        return true;
    }

    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower == ".env"
            || lower.starts_with(".env.")
            || lower.ends_with(".env")
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
            || lower.ends_with(".p12")
            || lower.ends_with(".pfx")
            || lower.ends_with(".kdbx")
            || lower == "id_rsa"
            || lower == "id_ed25519"
            || lower == "id_ecdsa"
            || lower == "id_dsa"
            || lower == "authorized_keys"
            || lower == "credentials.json"
            || lower == "secrets.json"
            || lower == "secrets.yaml"
            || lower == "secrets.yml"
            || lower == ".netrc"
            || lower == ".pgpass"
        {
            return true;
        }
    }

    false
}

/// Validate a project working directory anywhere on the VPS filesystem.
/// Resolves symlinks via `canonicalize`, checks directory existence, rejects virtual pseudo-fs
/// and sensitive credential directories, and enforces `allowed_roots` (defaulting to `/`).
pub fn validate_project_dir_path(
    raw_path: &Path,
    allowed_roots: &[PathBuf],
) -> Result<PathBuf, String> {
    let raw_str = raw_path.to_string_lossy();
    if raw_str.trim().is_empty() {
        return Err("path cannot be empty".to_string());
    }
    if raw_str.contains('\0') {
        return Err("path contains invalid NUL byte".to_string());
    }
    if !raw_path.is_absolute() {
        return Err("please specify an absolute path starting with '/'".to_string());
    }

    let canonical = fs::canonicalize(raw_path)
        .map_err(|err| format!("cannot access directory '{}': {err}", raw_path.display()))?;

    if !canonical.is_dir() {
        return Err(format!("'{}' is not a directory", canonical.display()));
    }

    for pseudo in BLOCKED_PSEUDO_FS_ROOTS {
        let pseudo_path = Path::new(pseudo);
        if canonical == pseudo_path || canonical.starts_with(pseudo_path) {
            return Err(format!(
                "virtual kernel filesystem '{}' cannot be used as a project directory",
                canonical.display()
            ));
        }
    }

    for blocked in BLOCKED_SECRET_DIRS {
        let blocked_path = Path::new(blocked);
        if canonical == blocked_path || canonical.starts_with(blocked_path) {
            return Err(format!(
                "restricted system secret directory '{}' cannot be used as a project directory",
                canonical.display()
            ));
        }
    }

    if is_sensitive_credential_path(&canonical) {
        return Err(format!(
            "credential directory '{}' is blocked for security",
            canonical.display()
        ));
    }

    if !allowed_roots.is_empty() {
        let within_allowed = allowed_roots.iter().any(|root| {
            let resolved_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            canonical == resolved_root || canonical.starts_with(&resolved_root)
        });
        if !within_allowed {
            return Err(format!(
                "directory '{}' is outside ALLOWED_PROJECT_ROOTS",
                canonical.display()
            ));
        }
    }

    Ok(canonical)
}

/// Return true if a service, container, or config path matches a protected service name
/// (for example, `nginx` or `postgres`, so it cannot be disrupted by automated actions).
pub fn is_protected_service(target: &str, protected_prefixes: &[String]) -> bool {
    let lower = target.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    // Check individual path/unit components as well as full normalized target
    let segments: Vec<&str> = lower.split(['/', '\\']).filter(|s| !s.is_empty()).collect();

    for raw_prefix in protected_prefixes {
        let prefix = raw_prefix.trim().to_ascii_lowercase();
        if prefix.is_empty() {
            continue;
        }

        for seg in &segments {
            let base = seg.strip_suffix(".service").unwrap_or(seg);
            if base == prefix
                || base.starts_with(&format!("{prefix}-"))
                || base.starts_with(&format!("{prefix}_"))
                || base.starts_with(&format!("{prefix}."))
                || base.ends_with(&format!("-{prefix}"))
                || base.ends_with(&format!("_{prefix}"))
                || base.contains(&format!("-{prefix}-"))
                || base.contains(&format!("_{prefix}_"))
            {
                return true;
            }
        }
    }

    false
}

/// Ensure a secret value (such as the Telegram bot token) is never echoed in logs or messages.
pub fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    text.replace(secret, "[REDACTED]")
}

/// Comprehensive redaction for Telegram replies and logs: strips explicit secrets plus
/// common credential patterns (Telegram tokens, PEM private keys, Bearer tokens, API keys,
/// URL passwords, and KEY=VALUE secret assignments).
pub fn sanitize_output(text: &str, extra_secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in extra_secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out = redact_pem_blocks(&out);
    out = redact_telegram_tokens(&out);
    out = redact_bearer_tokens(&out);
    out = redact_prefixed_api_keys(&out);
    out = redact_url_credentials(&out);
    out = redact_kv_secret_lines(&out);
    out
}

fn redact_pem_blocks(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let header_end = after_begin
            .find("-----")
            .map(|_| after_begin.find('\n').unwrap_or(after_begin.len()));

        let header = &after_begin[..header_end.unwrap_or(after_begin.len())];
        if header.contains("PRIVATE KEY") {
            result.push_str(&rest[..start]);
            result.push_str("[REDACTED PRIVATE KEY BLOCK]");
            if let Some(end_marker) = after_begin.find("-----END ") {
                let tail = &after_begin[end_marker..];
                if let Some(marker_finish) = tail.find("-----") {
                    // Skip past the closing `-----END ... PRIVATE KEY-----`
                    let after_end_prefix = &tail[marker_finish + 5..];
                    if let Some(closing) = after_end_prefix.find("-----") {
                        rest = &after_end_prefix[closing + 5..];
                        continue;
                    }
                }
            }
            // No closing marker found; redact remainder of suspicious block to be safe
            return result;
        } else {
            let advance = start + "-----BEGIN ".len();
            result.push_str(&rest[..advance]);
            rest = &rest[advance..];
        }
    }
    result.push_str(rest);
    result
}

fn redact_telegram_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            // Ensure previous char is not alphanumeric/underscore
            let prev_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            if prev_ok {
                let mut j = start;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                let digit_len = j - start;
                if (6..=15).contains(&digit_len) && j < bytes.len() && bytes[j] == b':' {
                    let mut k = j + 1;
                    while k < bytes.len()
                        && (bytes[k].is_ascii_alphanumeric()
                            || bytes[k] == b'_'
                            || bytes[k] == b'-')
                    {
                        k += 1;
                    }
                    let secret_len = k - (j + 1);
                    if secret_len >= 25 {
                        out.push_str("[REDACTED_BOT_TOKEN]");
                        i = k;
                        continue;
                    }
                }
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        // Compare on raw bytes so multi-byte UTF-8 characters (e.g. '🦈', '—', CJK) can NEVER
        // trigger a non-char-boundary slice panic at `i + 7`.
        if bytes
            .get(i..i + 7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"bearer "))
        {
            let token_start = i + 7;
            // `token_start` is guaranteed to be a UTF-8 char boundary because `b"bearer "` is pure ASCII.
            let token_len = input[token_start..]
                .char_indices()
                .find(|&(_, ch)| {
                    ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ')' | ']' | '}')
                })
                .map(|(offset, _)| offset)
                .unwrap_or(input.len() - token_start);
            let token_end = token_start + token_len;
            if token_len >= 12 {
                out.push_str(&input[i..token_start]);
                out.push_str("[REDACTED]");
                i = token_end;
                continue;
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_prefixed_api_keys(input: &str) -> String {
    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("ghu_", 20),
        ("ghs_", 20),
        ("ghr_", 20),
        ("glpat-", 16),
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-", 20),
        ("AIza", 20),
        ("AKIA", 16),
        ("ASIA", 16),
        ("xoxb-", 16),
        ("xoxp-", 16),
        ("xoxa-", 16),
        ("xoxr-", 16),
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let mut matched = false;
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');

        if prev_ok {
            for &(prefix, min_rest) in PREFIXES {
                if input[i..].starts_with(prefix) {
                    let mut j = i + prefix.len();
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
                    {
                        j += 1;
                    }
                    if j - (i + prefix.len()) >= min_rest {
                        out.push_str("[REDACTED_KEY]");
                        i = j;
                        matched = true;
                        break;
                    }
                }
            }
        }

        if !matched {
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];

        // Look for `@` before the first `/`, whitespace, or quote
        let authority_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '"' | '\'' | ')' | '>'))
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if userinfo.contains(':') {
                out.push_str("[REDACTED]@");
                rest = &rest[at_pos + 1..];
                continue;
            }
        }
    }

    out.push_str(rest);
    out
}

fn redact_kv_secret_lines(input: &str) -> String {
    const SENSITIVE_KEY_MARKERS: &[&str] = &[
        "BOT_TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "SECRET_KEY",
        "CLIENT_SECRET",
        "AUTH_TOKEN",
        "PASSWORD",
        "PASSWD",
        "DB_PASS",
        "SECRET",
        "TOKEN",
    ];

    let mut out_lines = Vec::new();
    for line in input.split('\n') {
        if let Some(redacted) = maybe_redact_kv_line(line, SENSITIVE_KEY_MARKERS) {
            out_lines.push(redacted);
        } else {
            out_lines.push(line.to_string());
        }
    }
    out_lines.join("\n")
}

fn maybe_redact_kv_line(line: &str, markers: &[&str]) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let candidate = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let sep_pos = candidate.find('=').or_else(|| candidate.find(':'))?;
    let sep = candidate.as_bytes()[sep_pos] as char;
    let key = candidate[..sep_pos].trim().trim_matches(['"', '\'']);
    let val = candidate[sep_pos + 1..].trim();

    if key.is_empty()
        || key.len() > 64
        || key.contains(' ')
        || val.is_empty()
        || val == "[REDACTED]"
        || val == "null"
        || val == "false"
        || val == "true"
        || val.starts_with('{')
    {
        return None;
    }

    let upper_key = key.to_ascii_uppercase();
    // Avoid redacting benign counters or descriptions like "total_tokens: 123" or "thinking_tokens: 0"
    if upper_key.ends_with("_TOKENS") || upper_key == "TOKENS" || upper_key.contains("TOKEN_USAGE")
    {
        return None;
    }

    if markers.iter().any(|m| upper_key.contains(m)) {
        let prefix_len = line.len().saturating_sub(candidate.len()) + sep_pos + 1;
        if let Some(prefix) = line.get(..prefix_len) {
            let space = if sep == ':' { " " } else { "" };
            return Some(format!("{prefix}{space}[REDACTED]"));
        }
    }

    None
}

/// Simple per-user sliding-window rate limiter.
pub struct RateLimiter {
    max_requests: usize,
    window: Duration,
    history: Mutex<HashMap<u64, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            max_requests,
            window,
            history: Mutex::new(HashMap::new()),
        }
    }

    /// Record a request at `now` or return how long the user must wait before retrying.
    pub fn check_and_record(&self, user_id: u64) -> Result<(), Duration> {
        self.check_and_record_at(user_id, Instant::now())
    }

    pub fn check_and_record_at(&self, user_id: u64, now: Instant) -> Result<(), Duration> {
        let mut map = self
            .history
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let queue = map.entry(user_id).or_default();

        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= self.max_requests {
            let oldest = queue.front().copied().unwrap_or(now);
            let elapsed = now.saturating_duration_since(oldest);
            let wait = self.window.saturating_sub(elapsed);
            return Err(wait.max(Duration::from_secs(1)));
        }

        queue.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn authorization_rejects_group_chats_even_for_allowed_user() {
        let allowed = HashSet::from([42]);
        assert_eq!(
            authorize_request(false, -10012345, Some(42), &allowed),
            AuthDecision::RejectedNonPrivateChat { chat_id: -10012345 }
        );
    }

    #[test]
    fn authorization_rejects_unlisted_user() {
        let allowed = HashSet::from([42]);
        assert_eq!(
            authorize_request(true, 99, Some(99), &allowed),
            AuthDecision::RejectedUnauthorizedUser {
                user_id: 99,
                chat_id: 99
            }
        );
    }

    #[test]
    fn authorization_accepts_allowed_private_user() {
        let allowed = HashSet::from([42]);
        assert_eq!(
            authorize_request(true, 42, Some(42), &allowed),
            AuthDecision::Allowed { user_id: 42 }
        );
    }

    #[test]
    fn validates_model_and_conversation_ids_strictly() {
        assert!(validate_model_id("gemini-4-carbon-medium"));
        assert!(validate_model_id("gemini-4-neon-high"));
        assert!(!validate_model_id("--dangerously-skip-permissions"));
        assert!(!validate_model_id("foo; rm -rf /"));
        assert!(!validate_model_id(""));

        assert!(validate_conversation_id(
            "e371570b-5580-43d5-be1a-c18e3d20eaa8"
        ));
        assert!(!validate_conversation_id("--sandbox"));
        assert!(!validate_conversation_id("../etc/passwd"));
    }

    #[test]
    fn validates_systemd_docker_and_firewall_inputs_against_injection() {
        assert!(validate_systemd_unit("nginx.service"));
        assert!(validate_systemd_unit("postgresql@16-main"));
        assert!(!validate_systemd_unit("--all"));
        assert!(!validate_systemd_unit("nginx; rm -rf /"));
        assert!(!validate_systemd_unit("../etc/passwd"));

        assert!(validate_docker_name("web_app-1.prod"));
        assert!(!validate_docker_name("--privileged"));
        assert!(!validate_docker_name("app$(whoami)"));

        assert!(validate_firewall_rule("443/tcp"));
        assert!(validate_firewall_rule("80"));
        assert!(validate_firewall_rule("8000:8080/udp"));
        assert!(validate_firewall_rule("OpenSSH"));
        assert!(!validate_firewall_rule("--force"));
        assert!(!validate_firewall_rule("80/tcp; iptables -F"));
        assert!(!validate_firewall_rule("0/tcp"));
        assert!(!validate_firewall_rule("9000:8000/tcp"));
        assert_eq!(validate_firewall_rule_number("3"), Some(3));
        assert_eq!(validate_firewall_rule_number("0"), None);
        assert_eq!(validate_firewall_rule_number("3;id"), None);
    }

    #[test]
    fn detects_sensitive_credential_paths_and_protected_services() {
        assert!(is_sensitive_credential_path(Path::new("/etc/shadow")));
        assert!(is_sensitive_credential_path(Path::new("/srv/app/.env")));
        assert!(is_sensitive_credential_path(Path::new(
            "/home/user/.ssh/id_ed25519"
        )));
        assert!(is_sensitive_credential_path(Path::new(
            "/etc/nginx/ssl/server.key"
        )));
        assert!(!is_sensitive_credential_path(Path::new(
            "/etc/nginx/nginx.conf"
        )));

        let protected = vec!["custom-svc".to_string()];
        assert!(is_protected_service("custom-svc", &protected));
        assert!(is_protected_service("custom-svc.service", &protected));
        assert!(is_protected_service("custom-svc-gateway", &protected));
        assert!(is_protected_service(
            "/etc/systemd/system/custom-svc-bot.service",
            &protected
        ));
        assert!(!is_protected_service("nginx.service", &protected));
    }

    #[test]
    fn validates_project_dirs_across_filesystem_and_blocks_pseudo_fs() {
        let tmp = TempDir::new().unwrap();
        let allowed = vec![PathBuf::from("/")];
        assert!(validate_project_dir_path(tmp.path(), &allowed).is_ok());
        assert!(validate_project_dir_path(Path::new("/proc"), &allowed).is_err());
        assert!(validate_project_dir_path(Path::new("/sys"), &allowed).is_err());
        assert!(validate_project_dir_path(Path::new("relative/dir"), &allowed).is_err());
    }

    #[test]
    fn rate_limiter_blocks_and_recovers_after_window() {
        let rl = RateLimiter::new(2, Duration::from_secs(10));
        let t0 = Instant::now();

        assert!(rl.check_and_record_at(1, t0).is_ok());
        assert!(rl
            .check_and_record_at(1, t0 + Duration::from_secs(1))
            .is_ok());

        let wait = rl
            .check_and_record_at(1, t0 + Duration::from_secs(2))
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(8));

        // Different user is independent
        assert!(rl
            .check_and_record_at(2, t0 + Duration::from_secs(2))
            .is_ok());

        // Original user allowed again once window passes
        assert!(rl
            .check_and_record_at(1, t0 + Duration::from_secs(11))
            .is_ok());
    }

    #[test]
    fn redacts_secrets_and_credential_patterns() {
        let redacted = redact_secret(
            "error calling https://api.telegram.org/bot123:XYZ/send",
            "123:XYZ",
        );
        assert!(!redacted.contains("123:XYZ"));
        assert!(redacted.contains("[REDACTED]"));

        let sample = "\
TELEGRAM_BOT_TOKEN=123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789\n\
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload\n\
DATABASE_URL=postgres://admin:SuperSecretPass@db.internal:5432/prod\n\
OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop\n\
-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n\
-----END OPENSSH PRIVATE KEY-----\n\
total_tokens: 9187\n\
normal_line: hello world";

        let clean = sanitize_output(sample, &["my-extra-secret"]);
        assert!(!clean.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"));
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiIs"));
        assert!(!clean.contains("SuperSecretPass"));
        assert!(!clean.contains("sk-proj-1234567890"));
        assert!(!clean.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(clean.contains("total_tokens: 9187"));
        assert!(clean.contains("normal_line: hello world"));
    }

    #[test]
    fn sanitize_output_never_panics_on_multibyte_unicode_and_emojis() {
        // Exact regression cases for byte-index-7 char boundary panics (`🦈`, `—`, CJK, ZWJ emoji)
        let samples = [
            "Halo 🦈!",
            "abcde🦈xyz",
            "123456🦈789",
            "Status — aktif — siap!",
            "a—b—c—d—e—f—g",
            "你好世界 — こんにちは日本語 🦈🚀🔥",
            "Keluarga 👨‍👩‍👧‍👦 Indonesia 🇮🇩 — tes bearer token",
            "🦈Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload🦈",
            "你好 Bearer super_secret_bearer_token_12345 — 日本語",
            "日本語: API_KEY=sk-proj-1234567890abcdefghijklmnop 🦈",
            "Token 🦈: 123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789 — selesai",
            "🚀",
            "—",
            "🦈",
            "你好",
            "日本語",
        ];

        for s in samples {
            let out = sanitize_output(s, &["999999:EXTRA_SECRET"]);
            assert!(!out.contains("eyJhbGciOiJIUzI1NiIs"));
            assert!(!out.contains("super_secret_bearer_token_12345"));
            assert!(!out.contains("sk-proj-1234567890"));
            assert!(!out.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"));
        }

        // Exhaustive sliding-offset fuzz across every prefix padding 0..16 bytes
        for pad in 0..=16 {
            let prefix = "x".repeat(pad);
            for token in ["🦈", "—", "你好", "日本語", "👨‍👩‍👧‍👦", "🇮🇩"]
            {
                let text =
                    format!("{prefix}{token} teks — Bearer secret_token_value_99999 {token}");
                let cleaned = sanitize_output(&text, &[]);
                assert!(cleaned.contains(token));
                assert!(!cleaned.contains("secret_token_value_99999"));
                assert!(cleaned.contains("[REDACTED]"));
            }
        }
    }
}
