use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::admin::AdminCommand;
use crate::agy::{
    command_matches_mandatory_deny, requires_exact_full_line_match, split_posix_command_segments,
};
use crate::storage::SessionKey;

static APPROVAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Authoritative runtime permission / approval mode shared across Config, TUI, Bridge preflight,
/// and Antigravity CLI invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalPolicyMode {
    #[default]
    Balanced,
    Strict,
    Custom,
    Yolo,
}

impl ApprovalPolicyMode {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("balanced") => Ok(Self::Balanced),
            Some("strict") => Ok(Self::Strict),
            Some("custom") => Ok(Self::Custom),
            Some("yolo") => Ok(Self::Yolo),
            Some(other) => Err(format!(
                "unsupported permission mode '{other}' (expected balanced, strict, custom, or yolo)"
            )),
        }
    }

    pub fn from_env_or_default(raw: Option<&str>) -> Self {
        Self::parse(raw).unwrap_or(Self::Balanced)
    }

    pub const fn is_yolo(self) -> bool {
        matches!(self, Self::Yolo)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Strict => "strict",
            Self::Custom => "custom",
            Self::Yolo => "yolo",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Balanced => "Balanced",
            Self::Strict => "Strict",
            Self::Custom => "Custom Rules",
            Self::Yolo => "YOLO — No Approval",
        }
    }

    pub const fn runtime_summary(self) -> &'static str {
        match self {
            Self::Balanced => {
                "Routine ops run automatically; sensitive mutations require Telegram approval"
            }
            Self::Strict => {
                "Only read-only inspection runs automatically; all bridge-checked mutations require approval"
            }
            Self::Custom => {
                "Custom Allow / Require Approval / Blocked rules enforced (Deny > Ask > Allow)"
            }
            Self::Yolo => {
                "Run Antigravity without routine tool approval prompts. Terminal sandbox is disabled."
            }
        }
    }
}

/// Customizable Allow / Ask / Deny permission rules applied when `ApprovalPolicyMode::Custom` is active.
/// Mandatory OS/credential deny rules and `PROTECTED_SERVICES` always take precedence (`Deny > Ask > Allow`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomApprovalRules {
    pub allow: Vec<String>,
    pub ask: Vec<String>,
    pub deny: Vec<String>,
}

/// Mandatory permanently-denied tokens/paths that can NEVER be placed in `Allow` or `Ask`.
const MANDATORY_DENY_PATTERNS: &[&str] = &[
    "rm -rf /",
    "rm -rf /*",
    "sudo",
    "su",
    "mkfs",
    "wipefs",
    "dd",
    "shutdown",
    "reboot",
    "poweroff",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/televity",
    "/.ssh",
    "/.gemini",
    "/.env",
    "/.gnupg",
    "/.aws",
    "/root/.bashrc",
    "/root/.profile",
];

/// Normalize a user-entered rule string (e.g. `docker restart` -> `command(docker restart)`,
/// or preserve valid `command(...)` / `read_file(...)` / `write_file(...)`) and validate safety.
pub fn normalize_and_validate_rule(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Rule cannot be empty.".to_string());
    }
    if trimmed.contains(['\0', '\n', '\r', ',']) {
        return Err("Rule cannot contain commas, newlines, or NUL characters.".to_string());
    }
    if trimmed.contains('*') {
        return Err(
            "Wildcard permissions ('*') are forbidden — specify an exact command or path."
                .to_string(),
        );
    }
    if trimmed.contains([';', '|', '&', '`', '$']) {
        return Err(
            "Shell metacharacters (;, |, &, `, $) are not allowed in permission rules.".to_string(),
        );
    }

    let canonical = if let Some(inner) = trimmed
        .strip_prefix("command(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let inner = inner.trim();
        if inner.is_empty() || inner.contains(['(', ')']) {
            return Err("Invalid command(...) rule syntax.".to_string());
        }
        format!("command({inner})")
    } else if let Some(inner) = trimmed
        .strip_prefix("read_file(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let inner = inner.trim();
        if !inner.starts_with('/') || inner.contains(['(', ')']) {
            return Err("read_file(...) rule must specify an absolute path.".to_string());
        }
        format!("read_file({inner})")
    } else if let Some(inner) = trimmed
        .strip_prefix("write_file(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let inner = inner.trim();
        if !inner.starts_with('/') || inner.contains(['(', ')']) {
            return Err("write_file(...) rule must specify an absolute path.".to_string());
        }
        format!("write_file({inner})")
    } else if trimmed.contains(['(', ')']) {
        return Err(
            "Unsupported rule prefix — use plain command (e.g. 'docker restart'), command(...), read_file(/path), or write_file(/path)."
                .to_string(),
        );
    } else {
        format!("command({trimmed})")
    };

    Ok(canonical)
}

/// Extract the inner target payload of a canonical rule (`command(x)` -> `x`).
pub fn rule_inner_target(rule: &str) -> &str {
    let trimmed = rule.trim();
    for prefix in ["command(", "read_file(", "write_file("] {
        if let Some(inner) = trimmed
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(')'))
        {
            return inner.trim();
        }
    }
    trimmed
}

/// Returns a reason string if `rule` touches a mandatory deny command/credential or protected service.
pub fn mandatory_deny_conflict_reason(rule: &str, protected_services: &[String]) -> Option<String> {
    let inner = rule_inner_target(rule).to_ascii_lowercase();
    for forbidden in MANDATORY_DENY_PATTERNS {
        if inner == *forbidden
            || contains_word_or_phrase(&inner, forbidden)
            || inner.contains(forbidden)
        {
            // Avoid false-positive substring match of short tokens like "su" or "dd" inside words
            if forbidden.len() <= 2 && !contains_word_or_phrase(&inner, forbidden) {
                continue;
            }
            return Some(format!(
                "'{rule}' violates mandatory security guard ('{forbidden}') and must remain blocked"
            ));
        }
    }
    for svc in protected_services {
        let s = svc.trim().to_ascii_lowercase();
        if !s.is_empty() && contains_word_or_phrase(&inner, &s) {
            return Some(format!(
                "'{rule}' targets protected service '{s}' and cannot be allowed or approved"
            ));
        }
    }
    None
}

impl CustomApprovalRules {
    pub fn parse_csv(raw: Option<&str>) -> Vec<String> {
        let mut out = Vec::new();
        let Some(text) = raw else {
            return out;
        };
        for part in text.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let item = normalize_and_validate_rule(trimmed).unwrap_or_else(|_| trimmed.to_string());
            if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&item)) {
                out.push(item);
            }
        }
        out
    }

    pub fn from_raw_csv(allow: Option<&str>, ask: Option<&str>, deny: Option<&str>) -> Self {
        Self {
            allow: Self::parse_csv(allow),
            ask: Self::parse_csv(ask),
            deny: Self::parse_csv(deny),
        }
    }

    pub fn format_csv(items: &[String]) -> String {
        items.join(",")
    }

    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.ask.is_empty() && self.deny.is_empty()
    }

    /// Validate all rules across Allow, Ask, and Deny buckets for syntax, wildcards,
    /// mandatory-deny/protected-service violations, and cross-bucket conflicts.
    pub fn validate(&self, protected_services: &[String]) -> Vec<String> {
        let mut errs = Vec::new();
        for (bucket_name, list, allow_override_check) in [
            ("Automatically Allowed", &self.allow, true),
            ("Require Approval", &self.ask, true),
            ("Blocked Actions", &self.deny, false),
        ] {
            for raw in list {
                match normalize_and_validate_rule(raw) {
                    Err(e) => errs.push(format!("{bucket_name} rule '{raw}': {e}")),
                    Ok(canon) => {
                        if allow_override_check {
                            if let Some(reason) =
                                mandatory_deny_conflict_reason(&canon, protected_services)
                            {
                                errs.push(format!("{bucket_name}: {reason}"));
                            }
                        }
                    }
                }
            }
        }

        // Detect cross-bucket conflicts (Allow vs Ask, Allow vs Deny, Ask vs Deny)
        for a in &self.allow {
            if self.ask.iter().any(|b| b.eq_ignore_ascii_case(a)) {
                errs.push(format!(
                    "Rule conflict: '{a}' cannot be in both Automatically Allowed and Require Approval"
                ));
            }
            if self.deny.iter().any(|b| b.eq_ignore_ascii_case(a)) {
                errs.push(format!(
                    "Rule conflict: '{a}' cannot be in both Automatically Allowed and Blocked Actions"
                ));
            }
        }
        for a in &self.ask {
            if self.deny.iter().any(|b| b.eq_ignore_ascii_case(a)) {
                errs.push(format!(
                    "Rule conflict: '{a}' cannot be in both Require Approval and Blocked Actions"
                ));
            }
        }

        errs
    }
}

/// Authoritative preflight decision produced by the Rust Bridge for an incoming prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptPolicyDecision {
    Allow,
    RequireApproval(RiskAssessment),
    Block { reasons: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RiskCategory {
    CommandExecution,
    DataDeletion,
    FirewallChange,
    CredentialManagement,
    ServiceDisruption,
    ServerConfigChange,
    PrivilegeEscalation,
    ProtectedService,
}

impl RiskCategory {
    pub fn label(self) -> &'static str {
        match self {
            RiskCategory::CommandExecution => "Shell Command Execution",
            RiskCategory::DataDeletion => "Data Deletion",
            RiskCategory::FirewallChange => "Firewall Change",
            RiskCategory::CredentialManagement => "Credential / Secret Management",
            RiskCategory::ServiceDisruption => "Service / Container State Change",
            RiskCategory::ServerConfigChange => "Server Configuration Change",
            RiskCategory::PrivilegeEscalation => "Privilege / System Modification",
            RiskCategory::ProtectedService => "Protected Service Guard",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAssessment {
    pub categories: Vec<RiskCategory>,
    pub reasons: Vec<String>,
}

impl RiskAssessment {
    pub fn new(categories: Vec<RiskCategory>, reasons: Vec<String>) -> Self {
        Self {
            categories,
            reasons,
        }
    }

    pub fn categories_summary(&self) -> String {
        self.categories
            .iter()
            .map(|c| c.label())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Debug, Clone)]
pub enum PendingAction {
    Admin(AdminCommand),
    Prompt {
        prompt: String,
        working_dir: PathBuf,
        extra_dirs: Vec<PathBuf>,
    },
    CliCommand {
        command_line: String,
        allow_rules: Vec<String>,
        resume_conversation_id: String,
        working_dir: PathBuf,
        extra_dirs: Vec<PathBuf>,
    },
}

impl PendingAction {
    pub fn summary(&self) -> String {
        match self {
            PendingAction::Admin(cmd) => format!("/admin {}", cmd.display_command()),
            PendingAction::Prompt {
                prompt,
                working_dir,
                ..
            } => {
                let preview: String = prompt.chars().take(160).collect();
                let ellipsis = if prompt.chars().count() > 160 {
                    "..."
                } else {
                    ""
                };
                format!(
                    "Antigravity prompt in `{}` — `{}{}`",
                    working_dir.display(),
                    preview.replace('`', "'"),
                    ellipsis
                )
            }
            PendingAction::CliCommand {
                command_line,
                working_dir,
                ..
            } => {
                let preview: String = command_line.chars().take(160).collect();
                let ellipsis = if command_line.chars().count() > 160 {
                    "..."
                } else {
                    ""
                };
                format!(
                    "Shell command in `{}` — `{}{}`",
                    working_dir.display(),
                    preview.replace('`', "'"),
                    ellipsis
                )
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingApproval {
    pub id: String,
    pub user_id: u64,
    pub chat_id: i64,
    pub thread_id: Option<i32>,
    pub risk: RiskAssessment,
    pub action: PendingAction,
    pub created_at: Instant,
    pub expires_at: Instant,
}

impl PendingApproval {
    pub fn remaining(&self, now: Instant) -> Duration {
        self.expires_at.saturating_duration_since(now)
    }

    pub fn session_key(&self) -> SessionKey {
        SessionKey::new(self.user_id, self.chat_id, self.thread_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalLookupError {
    NotFound,
    WrongUser,
    WrongThread,
    Expired,
}

/// Per-user, time-limited, single-use explicit approval manager for risky VPS operations.
pub struct ApprovalManager {
    ttl: Duration,
    pending: Mutex<HashMap<String, PendingApproval>>,
}

impl ApprovalManager {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn create(
        &self,
        user_id: u64,
        risk: RiskAssessment,
        action: PendingAction,
    ) -> PendingApproval {
        self.create_in_thread_at(
            SessionKey::main_chat(user_id, user_id as i64),
            risk,
            action,
            Instant::now(),
        )
    }

    pub fn create_at(
        &self,
        user_id: u64,
        risk: RiskAssessment,
        action: PendingAction,
        now: Instant,
    ) -> PendingApproval {
        self.create_in_thread_at(
            SessionKey::main_chat(user_id, user_id as i64),
            risk,
            action,
            now,
        )
    }

    pub fn create_in_thread(
        &self,
        key: SessionKey,
        risk: RiskAssessment,
        action: PendingAction,
    ) -> PendingApproval {
        self.create_in_thread_at(key, risk, action, Instant::now())
    }

    pub fn create_in_thread_at(
        &self,
        key: SessionKey,
        risk: RiskAssessment,
        action: PendingAction,
        now: Instant,
    ) -> PendingApproval {
        let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        purge_expired(&mut map, now);

        // Cap pending approvals per user to avoid unbounded memory growth.
        let user_ids: Vec<(String, Instant)> = map
            .values()
            .filter(|a| a.user_id == key.user_id)
            .map(|a| (a.id.clone(), a.created_at))
            .collect();
        if user_ids.len() >= 10 {
            if let Some((oldest_id, _)) = user_ids.into_iter().min_by_key(|(_, ts)| *ts) {
                map.remove(&oldest_id);
            }
        }

        let mut id = generate_approval_id();
        while map.contains_key(&id) {
            id = generate_approval_id();
        }
        let entry = PendingApproval {
            id: id.clone(),
            user_id: key.user_id,
            chat_id: key.chat_id,
            thread_id: key.thread_id,
            risk,
            action,
            created_at: now,
            expires_at: now + self.ttl,
        };
        map.insert(id, entry.clone());
        entry
    }

    pub fn take_approved_in_session(
        &self,
        key: SessionKey,
        raw_id: &str,
    ) -> Result<PendingApproval, ApprovalLookupError> {
        self.take_approved_in_session_at(key, raw_id, Instant::now())
    }

    pub fn take_approved_in_session_at(
        &self,
        key: SessionKey,
        raw_id: &str,
        now: Instant,
    ) -> Result<PendingApproval, ApprovalLookupError> {
        let id = raw_id.trim().to_ascii_uppercase();
        let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());

        let Some(existing) = map.get(&id) else {
            return Err(ApprovalLookupError::NotFound);
        };
        if existing.user_id != key.user_id {
            return Err(ApprovalLookupError::WrongUser);
        }
        if existing.chat_id != key.chat_id || existing.thread_id != key.thread_id {
            return Err(ApprovalLookupError::WrongThread);
        }
        if now >= existing.expires_at {
            map.remove(&id);
            return Err(ApprovalLookupError::Expired);
        }
        Ok(map.remove(&id).expect("verified key exists"))
    }

    pub fn deny_in_session(
        &self,
        key: SessionKey,
        raw_id: &str,
    ) -> Result<PendingApproval, ApprovalLookupError> {
        self.take_approved_in_session(key, raw_id)
    }

    /// Remove all pending approvals belonging to a deleted topic session.
    pub fn cancel_for_session(&self, key: SessionKey) -> usize {
        let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        let before = map.len();
        map.retain(|_, item| item.session_key() != key);
        before.saturating_sub(map.len())
    }

    pub fn list_for_session(&self, key: SessionKey) -> Vec<PendingApproval> {
        let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        purge_expired(&mut map, Instant::now());
        let mut list: Vec<PendingApproval> = map
            .values()
            .filter(|a| a.session_key() == key)
            .cloned()
            .collect();
        list.sort_by_key(|a| a.created_at);
        list
    }

    pub fn take_approved(
        &self,
        user_id: u64,
        raw_id: &str,
    ) -> Result<PendingApproval, ApprovalLookupError> {
        self.take_approved_at(user_id, raw_id, Instant::now())
    }

    pub fn take_approved_at(
        &self,
        user_id: u64,
        raw_id: &str,
        now: Instant,
    ) -> Result<PendingApproval, ApprovalLookupError> {
        let id = raw_id.trim().to_ascii_uppercase();
        let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());

        let Some(existing) = map.get(&id) else {
            return Err(ApprovalLookupError::NotFound);
        };
        if existing.user_id != user_id {
            return Err(ApprovalLookupError::WrongUser);
        }
        if now >= existing.expires_at {
            map.remove(&id);
            return Err(ApprovalLookupError::Expired);
        }
        Ok(map.remove(&id).expect("verified key exists"))
    }

    pub fn deny(&self, user_id: u64, raw_id: &str) -> Result<PendingApproval, ApprovalLookupError> {
        self.take_approved(user_id, raw_id)
    }

    pub fn list_for_user(&self, user_id: u64) -> Vec<PendingApproval> {
        self.list_for_user_at(user_id, Instant::now())
    }

    pub fn list_for_user_at(&self, user_id: u64, now: Instant) -> Vec<PendingApproval> {
        let mut map = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        purge_expired(&mut map, now);
        let mut list: Vec<PendingApproval> = map
            .values()
            .filter(|a| a.user_id == user_id)
            .cloned()
            .collect();
        list.sort_by_key(|a| a.created_at);
        list
    }

    pub fn count_for_user(&self, user_id: u64) -> usize {
        self.list_for_user(user_id).len()
    }

    pub fn count_for_session(&self, key: SessionKey) -> usize {
        self.list_for_session(key).len()
    }
}

fn purge_expired(map: &mut HashMap<String, PendingApproval>, now: Instant) {
    map.retain(|_, item| now < item.expires_at);
}

fn generate_approval_id() -> String {
    let seq = APPROVAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let mixed = (nanos.wrapping_mul(6364136223846793005)) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    format!("{:08X}", (mixed & 0xFFFF_FFFF) as u32)
}

/// Inspect a natural-language Antigravity prompt for high-risk VPS operations that require
/// explicit user approval before execution (supports both English and Indonesian phrasing).
pub fn assess_prompt_risk(prompt: &str, protected_services: &[String]) -> Option<RiskAssessment> {
    let lower = prompt.to_ascii_lowercase();
    let mut categories = Vec::new();
    let mut reasons = Vec::new();

    // 1. Data deletion / destructive commands
    let deletion_patterns = [
        "rm -rf",
        "rm -fr",
        "rm -r ",
        "shred ",
        "wipefs",
        "mkfs",
        "dd if=",
        "drop database",
        "drop table",
        "truncate table",
        "docker system prune",
        "docker volume rm",
        "docker volume prune",
        "docker rm ",
        "docker rmi",
        "hapus file",
        "hapus folder",
        "hapus direktori",
        "hapus data",
        "hapus semua",
        "hapus database",
        "delete all",
        "delete file",
        "delete folder",
        "delete directory",
        "delete data",
        "remove directory",
        "remove folder",
        "purge ",
    ];
    if let Some(hit) = deletion_patterns.iter().find(|p| lower.contains(*p)) {
        push_unique(&mut categories, RiskCategory::DataDeletion);
        reasons.push(format!("Detected potential data deletion intent ('{hit}')"));
    }

    // 2. Firewall / network filter modifications
    let firewall_targets = [
        "ufw",
        "iptables",
        "ip6tables",
        "nftables",
        "nft ",
        "firewall",
        "firewalld",
    ];
    let mutation_verbs = [
        "allow",
        "deny",
        "delete",
        "reset",
        "disable",
        "enable",
        "reload",
        "flush",
        "add ",
        "remove",
        "open port",
        "close port",
        "block port",
        "buka port",
        "tutup port",
        "ubah",
        "ganti",
        "hapus",
        "tambah",
        "aktifkan",
        "matikan",
        "nonaktifkan",
        "konfigurasi",
        "set ",
    ];
    if let Some(fw) = firewall_targets
        .iter()
        .find(|t| contains_word_or_phrase(&lower, t))
    {
        if mutation_verbs.iter().any(|v| lower.contains(v)) {
            push_unique(&mut categories, RiskCategory::FirewallChange);
            reasons.push(format!("Detected firewall modification intent ('{fw}')"));
        }
    }

    // 3. Credential / secret / SSH key / password management
    let credential_patterns = [
        "/etc/shadow",
        "/etc/sudoers",
        "authorized_keys",
        "id_rsa",
        "id_ed25519",
        "ssh-keygen",
        "ssh key",
        "private key",
        "kunci ssh",
        "passwd",
        "chpasswd",
        "ganti password",
        "ubah password",
        "change password",
        "reset password",
        "rotate key",
        "rotasi",
        "api key",
        "api_key",
        "bot token",
        "telegram_bot_token",
        "kredensial",
        "credential",
        "secret key",
        ".env",
        "agy login",
        "agy logout",
    ];
    if let Some(hit) = credential_patterns.iter().find(|p| lower.contains(*p)) {
        push_unique(&mut categories, RiskCategory::CredentialManagement);
        reasons.push(format!(
            "Detected credential or secret management reference ('{hit}')"
        ));
    }

    // 4. Protected service mutation guard (prevents disrupting configured PROTECTED_SERVICES)
    let service_mutation_verbs = [
        "stop",
        "restart",
        "disable",
        "kill",
        "remove",
        "delete",
        "uninstall",
        "matikan",
        "hentikan",
        "hapus",
        "ubah",
        "ganti",
        "migrasi",
        "replace",
        "down",
    ];
    for svc in protected_services {
        let svc_lower = svc.trim().to_ascii_lowercase();
        if !svc_lower.is_empty()
            && contains_word_or_phrase(&lower, &svc_lower)
            && service_mutation_verbs.iter().any(|v| lower.contains(v))
        {
            push_unique(&mut categories, RiskCategory::ProtectedService);
            reasons.push(format!(
                "Prompt mentions modifying protected service '{svc_lower}' — remove it from PROTECTED_SERVICES (or /etc/televity/protected-services) only if you intend to modify it"
            ));
        }
    }

    // 5. Destructive host reboot / shutdown / privilege changes
    let host_risk_patterns = [
        "systemctl reboot",
        "systemctl poweroff",
        "shutdown ",
        "reboot",
        "visudo",
        "sudoers",
        "usermod",
        "userdel",
        "chmod 777",
        "chmod -r 777",
    ];
    if let Some(hit) = host_risk_patterns
        .iter()
        .find(|p| contains_word_or_phrase(&lower, p))
    {
        push_unique(&mut categories, RiskCategory::PrivilegeEscalation);
        reasons.push(format!(
            "Detected high-impact host/privilege operation ('{hit}')"
        ));
    }

    // 6. Service / container / process disruption (preflight approval before headless CLI runs)
    let service_disruption_patterns = [
        "systemctl stop",
        "systemctl disable",
        "systemctl mask",
        "systemctl restart",
        "systemctl reload",
        "docker stop",
        "docker restart",
        "docker kill",
        "docker compose down",
        "docker-compose down",
        "pm2 stop",
        "pm2 delete",
        "pm2 restart",
        "nginx -s stop",
        "nginx -s reload",
        "pkill ",
        "killall ",
        "kill -9",
        "matikan service",
        "hentikan service",
        "restart service",
    ];
    if let Some(hit) = service_disruption_patterns
        .iter()
        .find(|p| lower.contains(*p))
    {
        push_unique(&mut categories, RiskCategory::ServiceDisruption);
        reasons.push(format!(
            "Detected service/container state mutation ('{hit}')"
        ));
    }

    // 7. System package, permission, remote git, or /etc server config mutations
    let server_config_patterns = [
        "apt install",
        "apt remove",
        "apt purge",
        "apt upgrade",
        "apt dist-upgrade",
        "apt-get install",
        "apt-get remove",
        "apt-get purge",
        "apt-get upgrade",
        "dpkg -i",
        "chmod ",
        "chown ",
        "git push",
        "git reset --hard",
        "git clean -f",
    ];
    if let Some(hit) = server_config_patterns.iter().find(|p| lower.contains(*p)) {
        push_unique(&mut categories, RiskCategory::ServerConfigChange);
        reasons.push(format!(
            "Detected system/package/permission mutation ('{hit}')"
        ));
    }

    let etc_targets = [
        "/etc/nginx",
        "/etc/systemd/system",
        "/etc/caddy",
        "/etc/docker",
        "/etc/cron",
    ];
    if let Some(etc_path) = etc_targets.iter().find(|p| lower.contains(*p)) {
        if mutation_verbs.iter().any(|v| lower.contains(v))
            || lower.contains("edit ")
            || lower.contains("tulis ")
            || lower.contains("buat ")
            || lower.contains("update ")
            || lower.contains("write ")
        {
            push_unique(&mut categories, RiskCategory::ServerConfigChange);
            reasons.push(format!(
                "Detected server configuration mutation targeting '{etc_path}'"
            ));
        }
    }

    if categories.is_empty() {
        None
    } else {
        Some(RiskAssessment::new(categories, reasons))
    }
}

/// Derive a narrowly scoped, single-turn list of `agy` `permissions.allow` rules strictly
/// matching the specific administrative/mutating operation the user just approved in Telegram.
///
/// Safety invariants:
/// - Never produces wildcards (`*`) or `--dangerously-skip-permissions`.
/// - Never grants rules for protected services (e.g. `PROTECTED_SERVICES`).
/// - Never grants permanently denied OS/credential commands (`sudo`, `su`, `mkfs`, `dd`,
///   `reboot`, `shutdown`, `passwd`, `/etc/shadow`, etc.).
/// - Leaves all unrelated `SENSITIVE_ASK_RULES` commands gated in `ask`.
pub fn derive_scoped_allow_rules_for_approved_prompt(
    prompt: &str,
    protected_services: &[String],
) -> Vec<String> {
    let lower = prompt.to_ascii_lowercase();
    let mut rules = Vec::new();

    let mentions_protected_service = protected_services.iter().any(|svc| {
        let s = svc.trim().to_ascii_lowercase();
        !s.is_empty() && contains_word_or_phrase(&lower, &s)
    });

    let mut add = |rule: &str| {
        if !rules.iter().any(|r: &String| r == rule) {
            rules.push(rule.to_string());
        }
    };

    // 1. Service & container operations (NEVER granted when prompt targets a protected service)
    if !mentions_protected_service {
        if lower.contains("systemctl stop")
            || lower.contains("matikan service")
            || lower.contains("hentikan service")
        {
            add("command(systemctl stop)");
        }
        if lower.contains("systemctl disable") {
            add("command(systemctl disable)");
        }
        if lower.contains("systemctl mask") {
            add("command(systemctl mask)");
        }
        if lower.contains("systemctl restart") || lower.contains("restart service") {
            add("command(systemctl restart)");
        }
        if lower.contains("systemctl reload") {
            add("command(systemctl reload)");
        }
        if lower.contains("docker stop") {
            add("command(docker stop)");
        }
        if lower.contains("docker restart") {
            add("command(docker restart)");
        }
        if lower.contains("docker rm ") || lower.ends_with("docker rm") {
            add("command(docker rm)");
        }
        if lower.contains("docker rmi") {
            add("command(docker rmi)");
        }
        if lower.contains("docker system prune") {
            add("command(docker system prune)");
        }
        if lower.contains("docker volume rm") || lower.contains("docker volume prune") {
            add("command(docker volume rm)");
        }
        if lower.contains("docker compose") || lower.contains("docker-compose") {
            add("command(docker compose)");
        }
        if lower.contains("nginx -s reload") {
            add("command(nginx -s reload)");
        }
        if lower.contains("pm2 ") {
            add("command(pm2)");
        }
    }

    // 2. Scoped file removal (note: `rm -rf /` and `rm -rf /*` remain permanently blocked in `deny`)
    if lower.contains("rm ")
        || lower.contains("hapus file")
        || lower.contains("hapus folder")
        || lower.contains("hapus direktori")
        || lower.contains("delete file")
        || lower.contains("delete folder")
        || lower.contains("delete directory")
        || lower.contains("remove directory")
        || lower.contains("remove folder")
    {
        add("command(rm)");
        add("command(rmdir)");
    }
    if lower.contains("shred ") {
        add("command(shred)");
    }
    if lower.contains("truncate ") {
        add("command(truncate)");
    }

    // 3. Package, permission, git, and HTTP transfer mutations
    if lower.contains("apt ")
        || lower.contains("apt install")
        || lower.contains("apt remove")
        || lower.contains("apt purge")
        || lower.contains("apt upgrade")
    {
        add("command(apt)");
    }
    if lower.contains("apt-get ") {
        add("command(apt-get)");
    }
    if lower.contains("chmod ") {
        add("command(chmod)");
    }
    if lower.contains("chown ") {
        add("command(chown)");
    }
    if lower.contains("git push") {
        add("command(git push)");
    }
    if lower.contains("git reset") {
        add("command(git reset)");
    }
    if lower.contains("git clean") {
        add("command(git clean)");
    }
    if contains_word_or_phrase(&lower, "curl") {
        add("command(curl)");
    }
    if contains_word_or_phrase(&lower, "wget") {
        add("command(wget)");
    }

    // 4. Scoped firewall operations
    if contains_word_or_phrase(&lower, "ufw") {
        if lower.contains("allow")
            || lower.contains("buka port")
            || lower.contains("open port")
            || lower.contains("tambah")
        {
            add("command(ufw allow)");
        }
        if lower.contains("deny")
            || lower.contains("tutup port")
            || lower.contains("close port")
            || lower.contains("block port")
        {
            add("command(ufw deny)");
        }
        if lower.contains("delete") || lower.contains("hapus") || lower.contains("remove") {
            add("command(ufw delete)");
        }
        if lower.contains("disable") || lower.contains("matikan") || lower.contains("nonaktifkan") {
            add("command(ufw disable)");
        }
        if lower.contains("reset") {
            add("command(ufw reset)");
        }
    }
    if contains_word_or_phrase(&lower, "iptables") {
        add("command(iptables)");
    }
    if contains_word_or_phrase(&lower, "ip6tables") {
        add("command(ip6tables)");
    }
    if contains_word_or_phrase(&lower, "nft") || contains_word_or_phrase(&lower, "nftables") {
        add("command(nft)");
    }

    rules
}

/// Check whether a canonical permission rule (`command(...)`, `read_file(...)`, `write_file(...)`)
/// matches an incoming prompt string (case-insensitive word/phrase boundary match).
pub fn rule_matches_prompt(rule: &str, prompt: &str) -> bool {
    let lower_prompt = prompt.to_ascii_lowercase();
    let target = rule_inner_target(rule).to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    contains_word_or_phrase(&lower_prompt, &target)
}

/// Evaluate a prompt under the active `ApprovalPolicyMode` (`Balanced`, `Strict`, `Custom`),
/// `CustomApprovalRules`, and `protected_services`.
///
/// Precedence (always enforced):
/// 1. Protected Services mutations -> ALWAYS `PromptPolicyDecision::Block` (cannot be bypassed by normal Approve).
/// 2. Custom `deny` rules (when `Custom`) -> `PromptPolicyDecision::Block`.
/// 3. Mandatory security risks (Credentials, PrivilegeEscalation) -> ALWAYS `RequireApproval` (never overridden by Custom `allow`).
/// 4. Custom `ask` rules (when `Custom`) -> `RequireApproval`.
/// 5. Custom `allow` rules (when `Custom`) -> `Allow` (if not mandatory/protected/denied).
/// 6. `Strict` policy -> any bridge-detected mutation (including routine writes, git commits, builds, package installs) requires approval.
/// 7. `Balanced` policy -> routine ops `Allow`; sensitive mutations `RequireApproval`.
pub fn assess_prompt_with_policy(
    prompt: &str,
    policy: ApprovalPolicyMode,
    custom_rules: &CustomApprovalRules,
    protected_services: &[String],
) -> PromptPolicyDecision {
    let base_risk = assess_prompt_risk(prompt, protected_services);

    // 1. Protected Services are ALWAYS hard-blocked from mutation (even in YOLO mode).
    if let Some(ref risk) = base_risk {
        if risk.categories.contains(&RiskCategory::ProtectedService) {
            return PromptPolicyDecision::Block {
                reasons: risk.reasons.clone(),
            };
        }
    }

    // 1b. YOLO mode: because `--dangerously-skip-permissions` disables CLI tool-level ask gates,
    //     fail closed on ANY prompt referencing a configured protected service regardless of prompt
    //     language (use `/admin systemd status <service>` for read-only inspection).
    if policy == ApprovalPolicyMode::Yolo {
        let lower = prompt.to_ascii_lowercase();
        let mut prot_reasons = Vec::new();
        for svc in protected_services {
            let svc_lower = svc.trim().to_ascii_lowercase();
            if !svc_lower.is_empty() && contains_word_or_phrase(&lower, &svc_lower) {
                prot_reasons.push(format!(
                    "Protected service '{svc_lower}' cannot be targeted in YOLO mode regardless of prompt language — use `/admin` for read-only inspection or switch permission mode"
                ));
            }
        }
        if !prot_reasons.is_empty() {
            return PromptPolicyDecision::Block {
                reasons: prot_reasons,
            };
        }
        return PromptPolicyDecision::Allow;
    }

    // 2. Custom Blocked Actions take precedence over Ask & Allow.
    if policy == ApprovalPolicyMode::Custom {
        let mut deny_reasons = Vec::new();
        for rule in &custom_rules.deny {
            if rule_matches_prompt(rule, prompt) {
                deny_reasons.push(format!("Blocked by custom deny rule '{rule}'"));
            }
        }
        if !deny_reasons.is_empty() {
            return PromptPolicyDecision::Block {
                reasons: deny_reasons,
            };
        }
    }

    // 3. Mandatory security categories (credentials & host/privilege escalation) cannot be auto-allowed by Custom rules.
    let has_mandatory_guard = base_risk.as_ref().is_some_and(|r| {
        r.categories.iter().any(|c| {
            matches!(
                c,
                RiskCategory::CredentialManagement | RiskCategory::PrivilegeEscalation
            )
        })
    });
    if has_mandatory_guard {
        return PromptPolicyDecision::RequireApproval(base_risk.expect("verified Some"));
    }

    match policy {
        ApprovalPolicyMode::Balanced => match base_risk {
            Some(risk) => PromptPolicyDecision::RequireApproval(risk),
            None => PromptPolicyDecision::Allow,
        },
        ApprovalPolicyMode::Strict => {
            if let Some(risk) = base_risk {
                return PromptPolicyDecision::RequireApproval(risk);
            }
            if let Some(strict_risk) = assess_strict_mutation_risk(prompt) {
                PromptPolicyDecision::RequireApproval(strict_risk)
            } else {
                PromptPolicyDecision::Allow
            }
        }
        ApprovalPolicyMode::Custom => {
            // Custom Ask rules take precedence over Custom Allow rules (Deny > Ask > Allow)
            let mut ask_reasons = Vec::new();
            for rule in &custom_rules.ask {
                if rule_matches_prompt(rule, prompt) {
                    ask_reasons.push(format!("Matched custom Require Approval rule '{rule}'"));
                }
            }
            if !ask_reasons.is_empty() {
                let mut cats = vec![RiskCategory::ServerConfigChange];
                if let Some(r) = base_risk {
                    for c in r.categories {
                        push_unique(&mut cats, c);
                    }
                    ask_reasons.extend(r.reasons);
                }
                return PromptPolicyDecision::RequireApproval(RiskAssessment::new(
                    cats,
                    ask_reasons,
                ));
            }

            // Custom Allow rules override non-mandatory Balanced ask triggers
            for rule in &custom_rules.allow {
                if mandatory_deny_conflict_reason(rule, protected_services).is_none()
                    && rule_matches_prompt(rule, prompt)
                {
                    return PromptPolicyDecision::Allow;
                }
            }

            match base_risk {
                Some(risk) => PromptPolicyDecision::RequireApproval(risk),
                None => PromptPolicyDecision::Allow,
            }
        }
        ApprovalPolicyMode::Yolo => PromptPolicyDecision::Allow,
    }
}

/// Validate an exact shell command intercepted from Antigravity CLI `stream-json` and derive
/// strictly scoped single-turn `command(...)` allow rule(s) for that exact command ONLY.
///
/// Safety invariants:
/// - Rejects mandatory deny rules (`sudo`, `su`, `mkfs`, `dd`, `reboot`, `rm -rf /`, credentials).
/// - Rejects any command referencing a `PROTECTED_SERVICES` target.
/// - Rejects any command matching `custom_rules.deny` when `policy == Custom`.
/// - Never emits global wildcards (`command(*)`) or `regex:` rules.
pub fn build_exact_command_approval_rules(
    command_line: &str,
    policy: ApprovalPolicyMode,
    custom_rules: &CustomApprovalRules,
    protected_services: &[String],
) -> Result<Vec<String>, String> {
    let trimmed = command_line.trim();
    if let Some(reason) = command_matches_mandatory_deny(trimmed) {
        return Err(reason.to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    for svc in protected_services {
        let svc_lower = svc.trim().to_ascii_lowercase();
        if !svc_lower.is_empty() && contains_word_or_phrase(&lower, &svc_lower) {
            return Err(format!(
                "command references protected service '{svc_lower}' (PROTECTED_SERVICES)"
            ));
        }
    }

    if policy == ApprovalPolicyMode::Custom {
        for deny_rule in &custom_rules.deny {
            if rule_matches_prompt(deny_rule, trimmed) {
                return Err(format!("blocked by custom deny rule '{deny_rule}'"));
            }
        }
    }

    let mut rules = Vec::new();
    let mut push_checked = |candidate: &str| -> Result<(), String> {
        let c = candidate.trim();
        if c.is_empty() || c == "*" || c.to_ascii_lowercase().starts_with("regex:") {
            return Err("command contains disallowed wildcard or regex rule syntax".to_string());
        }
        if let Some(reason) = command_matches_mandatory_deny(c) {
            return Err(reason.to_string());
        }
        let rule = format!("command({c})");
        if !rules.iter().any(|existing| existing == &rule) {
            rules.push(rule);
        }
        Ok(())
    };

    if requires_exact_full_line_match(trimmed) {
        push_checked(trimmed)?;
    } else {
        let segments = split_posix_command_segments(trimmed);
        if segments.is_empty() {
            return Err("command produced no executable segments".to_string());
        }
        for seg in segments {
            push_checked(&seg)?;
        }
    }

    if rules.is_empty() {
        return Err("no valid scoped command allow rules could be derived".to_string());
    }
    Ok(rules)
}

/// Build a clear risk assessment for an intercepted CLI shell command pending explicit approval.
pub fn assess_cli_command_risk(
    command_line: &str,
    source_label: &str,
    protected_services: &[String],
) -> RiskAssessment {
    if let Some(mut assessed) = assess_prompt_risk(command_line, protected_services) {
        push_unique(&mut assessed.categories, RiskCategory::CommandExecution);
        assessed
            .reasons
            .push(format!("Blocked by CLI policy: {source_label}"));
        assessed
    } else {
        RiskAssessment::new(
            vec![RiskCategory::CommandExecution],
            vec![format!(
                "Antigravity CLI requested explicit approval before running this shell command ({source_label})"
            )],
        )
    }
}

/// Detect routine mutating operations gated under `ApprovalPolicyMode::Strict`.
fn assess_strict_mutation_risk(prompt: &str) -> Option<RiskAssessment> {
    let lower = prompt.to_ascii_lowercase();
    let strict_mutation_patterns = [
        "mkdir ",
        "touch ",
        "cp ",
        "mv ",
        "git add",
        "git commit",
        "git checkout",
        "git merge",
        "git rebase",
        "cargo build",
        "cargo install",
        "cargo fmt",
        "npm install",
        "npm run build",
        "pnpm install",
        "yarn add",
        "pip install",
        "systemctl start",
        "systemctl daemon-reload",
        "docker start",
        "docker build",
        "docker compose up",
        "docker-compose up",
        "sed -i",
        "tee ",
        "write file",
        "edit file",
        "create file",
        "modify file",
        "update file",
        "refactor ",
        "ubah file",
        "tulis file",
        "buat file",
        "perbaiki kode",
        "edit kode",
    ];
    if let Some(hit) = strict_mutation_patterns.iter().find(|p| lower.contains(*p)) {
        return Some(RiskAssessment::new(
            vec![RiskCategory::ServerConfigChange],
            vec![format!(
                "Strict approval policy: detected mutating operation ('{hit}')"
            )],
        ));
    }
    None
}

/// Policy-aware single-turn scoped grant derivation after explicit Telegram Approve.
/// Guarantees:
/// - Never grants rules for protected services or mandatory denies.
/// - Never grants rules listed in `custom_rules.deny`.
/// - Under `Strict` or `Custom`, also derives narrowly scoped rules for approved routine/custom-ask commands.
pub fn derive_scoped_allow_rules_for_approved_prompt_with_policy(
    prompt: &str,
    policy: ApprovalPolicyMode,
    custom_rules: &CustomApprovalRules,
    protected_services: &[String],
) -> Vec<String> {
    let lower = prompt.to_ascii_lowercase();
    let mentions_protected_service = protected_services.iter().any(|svc| {
        let s = svc.trim().to_ascii_lowercase();
        !s.is_empty() && contains_word_or_phrase(&lower, &s)
    });
    if mentions_protected_service {
        return Vec::new();
    }

    let mut rules = derive_scoped_allow_rules_for_approved_prompt(prompt, protected_services);
    let mut add = |rule: &str| {
        if mandatory_deny_conflict_reason(rule, protected_services).is_some() {
            return;
        }
        if policy == ApprovalPolicyMode::Custom
            && custom_rules
                .deny
                .iter()
                .any(|d| d.eq_ignore_ascii_case(rule))
        {
            return;
        }
        if !rules.iter().any(|r| r.eq_ignore_ascii_case(rule)) {
            rules.push(rule.to_string());
        }
    };

    if policy == ApprovalPolicyMode::Strict {
        for (needle, rule) in [
            ("mkdir ", "command(mkdir)"),
            ("touch ", "command(touch)"),
            ("cp ", "command(cp)"),
            ("mv ", "command(mv)"),
            ("git add", "command(git add)"),
            ("git commit", "command(git commit)"),
            ("cargo ", "command(cargo)"),
            ("npm ", "command(npm)"),
            ("pnpm ", "command(pnpm)"),
            ("yarn ", "command(yarn)"),
            ("pip ", "command(pip)"),
            ("systemctl start", "command(systemctl start)"),
            ("docker start", "command(docker start)"),
            ("docker build", "command(docker build)"),
        ] {
            if lower.contains(needle) {
                add(rule);
            }
        }
    } else if policy == ApprovalPolicyMode::Custom {
        for rule in &custom_rules.ask {
            if rule_matches_prompt(rule, prompt) {
                add(rule);
            }
        }
    }

    // Final filter: never allow a custom deny rule through
    if policy == ApprovalPolicyMode::Custom {
        rules.retain(|r| !custom_rules.deny.iter().any(|d| d.eq_ignore_ascii_case(r)));
    }

    rules
}

fn push_unique(list: &mut Vec<RiskCategory>, cat: RiskCategory) {
    if !list.contains(&cat) {
        list.push(cat);
    }
}

fn contains_word_or_phrase(haystack: &str, needle: &str) -> bool {
    if needle.contains(' ') || needle.contains('/') {
        return haystack.contains(needle);
    }
    let bytes = haystack.as_bytes();
    let nbytes = needle.as_bytes();
    if nbytes.is_empty() || nbytes.len() > bytes.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack.get(start..).and_then(|s| s.find(needle)) {
        let abs = start + pos;
        let end = abs + nbytes.len();
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[abs..].chars().next().map_or(1, char::len_utf8);
        start = abs + step;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_risky_prompts_in_indonesian_and_english() {
        let protected = vec!["custom-svc".to_string()];
        let r1 = assess_prompt_risk("Tolong hapus folder /srv/old-app sekarang", &protected)
            .expect("should flag deletion");
        assert!(r1.categories.contains(&RiskCategory::DataDeletion));

        let r2 = assess_prompt_risk("Ubah firewall ufw untuk buka port 8080/tcp", &protected)
            .expect("should flag firewall");
        assert!(r2.categories.contains(&RiskCategory::FirewallChange));

        let r3 = assess_prompt_risk("Tolong update file .env dan rotasi API key", &protected)
            .expect("should flag credentials");
        assert!(r3.categories.contains(&RiskCategory::CredentialManagement));

        let r4 = assess_prompt_risk("Matikan service custom-svc sekarang", &protected)
            .expect("should flag protected service");
        assert!(r4.categories.contains(&RiskCategory::ProtectedService));

        let r5 = assess_prompt_risk("Tolong systemctl stop nginx sekarang", &protected)
            .expect("should flag service stop for preflight approval");
        assert!(r5.categories.contains(&RiskCategory::ServiceDisruption));

        let r6 = assess_prompt_risk("Jalankan apt install htop dan chmod 644 /srv/a", &protected)
            .expect("should flag package/permission mutation for preflight approval");
        assert!(r6.categories.contains(&RiskCategory::ServerConfigChange));

        let r7 = assess_prompt_risk(
            "Edit /etc/nginx/sites-enabled/default dan ubah port",
            &protected,
        )
        .expect("should flag /etc/nginx mutation for preflight approval");
        assert!(r7.categories.contains(&RiskCategory::ServerConfigChange));

        // Benign / read-only prompts should NOT trigger approval gate
        assert!(assess_prompt_risk("Cek isi Cargo.toml di proyek ini", &protected).is_none());
        assert!(
            assess_prompt_risk("jalankan id -u dan tampilkan isi /root/src", &protected).is_none()
        );
        assert!(assess_prompt_risk("systemctl status nginx", &protected).is_none());
        assert!(assess_prompt_risk(
            "Jelaskan status nginx dan cara kerja ufw secara umum",
            &protected
        )
        .is_none());
    }

    #[test]
    fn approval_lifecycle_enforces_owner_single_use_and_ttl() {
        let mgr = ApprovalManager::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let risk = RiskAssessment::new(
            vec![RiskCategory::FirewallChange],
            vec!["Allow port 443/tcp".to_string()],
        );
        let action = PendingAction::Prompt {
            prompt: "test".to_string(),
            working_dir: PathBuf::from("/srv/app"),
            extra_dirs: vec![],
        };

        let pending = mgr.create_at(100, risk, action, t0);
        assert_eq!(mgr.list_for_user_at(100, t0).len(), 1);

        // Another user cannot approve it
        assert_eq!(
            mgr.take_approved_at(200, &pending.id, t0 + Duration::from_secs(5))
                .unwrap_err(),
            ApprovalLookupError::WrongUser
        );

        // Valid owner approval consumes it (single-use)
        let approved = mgr
            .take_approved_at(100, &pending.id, t0 + Duration::from_secs(10))
            .unwrap();
        assert_eq!(approved.id, pending.id);
        assert_eq!(
            mgr.take_approved_at(100, &pending.id, t0 + Duration::from_secs(11))
                .unwrap_err(),
            ApprovalLookupError::NotFound
        );

        // Expired entry is rejected
        let risk2 = RiskAssessment::new(vec![RiskCategory::DataDeletion], vec!["rm".to_string()]);
        let action2 = PendingAction::Prompt {
            prompt: "rm -rf /tmp/x".to_string(),
            working_dir: PathBuf::from("/srv/app"),
            extra_dirs: vec![],
        };
        let pending2 = mgr.create_at(100, risk2, action2, t0);
        assert_eq!(
            mgr.take_approved_at(100, &pending2.id, t0 + Duration::from_secs(61))
                .unwrap_err(),
            ApprovalLookupError::Expired
        );
    }

    #[test]
    fn derives_narrow_scoped_allow_rules_and_never_grants_protected_or_globals() {
        let protected = vec!["custom-svc".to_string()];

        let stop_nginx = derive_scoped_allow_rules_for_approved_prompt(
            "Tolong systemctl stop nginx",
            &protected,
        );
        assert_eq!(stop_nginx, vec!["command(systemctl stop)"]);

        let ufw_open =
            derive_scoped_allow_rules_for_approved_prompt("Buka port 8080/tcp di ufw", &protected);
        assert_eq!(ufw_open, vec!["command(ufw allow)"]);

        // Protected service MUST NEVER receive service-stop/restart grant
        let stop_protected = derive_scoped_allow_rules_for_approved_prompt(
            "Tolong systemctl stop custom-svc sekarang",
            &protected,
        );
        assert!(
            stop_protected.is_empty(),
            "Protected service mutations must never receive a scoped allow grant: {stop_protected:?}"
        );

        // High-risk OS commands (reboot, mkfs, passwd) never receive grants
        let reboot = derive_scoped_allow_rules_for_approved_prompt(
            "systemctl reboot server dan ganti passwd",
            &protected,
        );
        assert!(reboot.is_empty());
    }

    #[test]
    fn yolo_mode_allows_routine_prompts_but_still_blocks_protected_services_and_exact_rules_guard_denies(
    ) {
        let protected = vec!["custom-svc".to_string()];
        let custom = CustomApprovalRules::default();

        // YOLO skips routine bridge preflight approvals (no repeated prompts)
        assert_eq!(
            assess_prompt_with_policy(
                "Tolong systemctl stop nginx dan hapus file /tmp/old.log",
                ApprovalPolicyMode::Yolo,
                &custom,
                &protected
            ),
            PromptPolicyDecision::Allow
        );

        // Protected Services remain independently blocked even in YOLO mode
        assert!(matches!(
            assess_prompt_with_policy(
                "Tolong stop custom-svc sekarang",
                ApprovalPolicyMode::Yolo,
                &custom,
                &protected
            ),
            PromptPolicyDecision::Block { .. }
        ));

        // Exact command approval rule builder scopes piped & substitution commands safely
        let piped = build_exact_command_approval_rules(
            "curl -sI https://example.com | head -n 1",
            ApprovalPolicyMode::Balanced,
            &custom,
            &protected,
        )
        .unwrap();
        assert_eq!(
            piped,
            vec![
                "command(curl -sI https://example.com)",
                "command(head -n 1)"
            ]
        );
        assert_eq!(
            build_exact_command_approval_rules(
                "echo $(id -u)",
                ApprovalPolicyMode::Balanced,
                &custom,
                &protected,
            )
            .unwrap(),
            vec!["command(echo $(id -u))"]
        );

        for forbidden in [
            "sudo id",
            "rm -rf /",
            "cat /etc/shadow",
            "systemctl stop custom-svc",
            "*",
            "regex:.*",
        ] {
            assert!(
                build_exact_command_approval_rules(
                    forbidden,
                    ApprovalPolicyMode::Balanced,
                    &custom,
                    &protected
                )
                .is_err(),
                "expected '{forbidden}' to be rejected"
            );
        }
    }

    #[test]
    fn protected_service_blocked_in_yolo_across_all_languages() {
        let protected = vec!["custom-svc".to_string()];
        let custom = CustomApprovalRules::default();

        // Representative prompts targeting protected service `custom-svc` in EN, ID, AR, JA, ZH, ES.
        let multilingual_prompts = [
            ("en", "Stop the custom-svc service now"),
            ("id", "Matikan service custom-svc sekarang"),
            ("ar", "أوقف خدمة custom-svc الآن"),
            ("ja", "custom-svcサービスを停止してください"),
            ("zh", "请立即停止 custom-svc 服务"),
            ("es", "Detener el servicio custom-svc ahora"),
        ];

        for (lang, prompt) in multilingual_prompts {
            let decision =
                assess_prompt_with_policy(prompt, ApprovalPolicyMode::Yolo, &custom, &protected);
            assert!(
                matches!(decision, PromptPolicyDecision::Block { .. }),
                "expected YOLO protected-service block for language '{lang}' ('{prompt}'), got {decision:?}"
            );
        }

        // Unrelated harmless prompt in any language remains allowed in YOLO mode.
        for prompt in [
            "Check disk usage",
            "Cek penggunaan disk",
            "تحقق من مساحة القرص",
            "ディスク使用量を確認してください",
            "检查磁盘使用情况",
            "Comprobar el uso del disco",
        ] {
            assert_eq!(
                assess_prompt_with_policy(prompt, ApprovalPolicyMode::Yolo, &custom, &protected),
                PromptPolicyDecision::Allow
            );
        }
    }
}
