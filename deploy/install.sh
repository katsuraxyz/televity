#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Televity — Personal Root VPS Installer
# ==============================================================================
# Run as root when ready to deploy:
#   sudo bash deploy/install.sh
#
# Optional flags:
#   --no-wizard   Install binaries, directories, config defaults, and systemd unit
#                 without launching the interactive setup wizard automatically.
#   --wizard      Explicitly launch the interactive setup wizard after installation
#                 (default when running interactively on a TTY).
#
# Optional environment overrides (intended for isolated staging tests):
#   INSTALL_ROOT   Prefix directory for all installed paths (default: empty = `/`)
#   SOURCE_AGY_BIN Path to the official Antigravity CLI (default: /root/.local/bin/agy)
#
# What this script does:
#   1. Verifies all three compiled release binaries AND existing /root/.local/bin/agy.
#   2. Installs:
#        - /usr/local/bin/televity             (0755 root:root)
#        - /usr/local/libexec/televity-admin-helper     (0750 root:root)
#        - /usr/local/libexec/televity-rollback-helper  (0750 root:root)
#        - /etc/televity/protected-services    (0644 root:root, protected services list)
#        - /etc/televity/env                   (0600 root:root, preserved if present)
#        - /var/lib/televity/data              (0700 root:root)
#        - /var/backups/televity               (0700 root:root)
#        - /etc/systemd/system/televity.service (User=root, WorkingDirectory=/root/src)
#        - /etc/apparmor.d/televity-agy                 (narrow userns profile for --sandbox)
#   3. Reloads systemd and (when interactive on a TTY) launches the setup wizard so you can
#      configure Telegram/CLI, save atomically, enable/start the service, and verify health.
#
# SAFETY:
#   - Does NOT touch, stop, or modify existing unrelated services.
#   - Preserves existing /etc/televity/env, protected-services, and session history.
#   - Retains Telegram User ID whitelist, private-chat-only, credential redaction,
#     audit logging, explicit /approve for destructive/credential/firewall ops,
#     and protected-service guards.

WIZARD_MODE="auto"
for arg in "$@"; do
  case "${arg}" in
    --no-wizard) WIZARD_MODE="never" ;;
    --wizard)    WIZARD_MODE="always" ;;
    -h|--help)
      sed -n '4,18p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "Error: Unknown argument '${arg}'. Use --wizard, --no-wizard, or --help." >&2
      exit 1
      ;;
  esac
done

INSTALL_ROOT="${INSTALL_ROOT:-}"
INSTALL_ROOT="${INSTALL_ROOT%/}"
SOURCE_AGY_BIN="${SOURCE_AGY_BIN:-/root/.local/bin/agy}"

REAL_PREFIX=""
IS_STAGING=0
if [[ -n "${INSTALL_ROOT}" ]]; then
  IS_STAGING=1
  REAL_PREFIX="${INSTALL_ROOT}"
fi

LIBEXEC_DIR="${REAL_PREFIX}/usr/local/libexec"
INSTALL_BIN="${REAL_PREFIX}/usr/local/bin/televity"
HELPER_BIN="${LIBEXEC_DIR}/televity-admin-helper"
ROLLBACK_HELPER_BIN="${LIBEXEC_DIR}/televity-rollback-helper"
CONFIG_DIR="${REAL_PREFIX}/etc/televity"
CONFIG_FILE="${CONFIG_DIR}/env"
PROTECTED_FILE="${CONFIG_DIR}/protected-services"
BACKUP_DIR="${REAL_PREFIX}/var/backups/televity"
STATE_DIR="${REAL_PREFIX}/var/lib/televity"
DATA_DIR="${STATE_DIR}/data"
WORKSPACE_DIR="${REAL_PREFIX}/root/src"
SYSTEMD_DIR="${REAL_PREFIX}/etc/systemd/system"
SYSTEMD_DEST="${SYSTEMD_DIR}/televity.service"
APPARMOR_DIR="${REAL_PREFIX}/etc/apparmor.d"

# Values written inside /etc/televity/env (always unprefixed runtime paths)
RUNTIME_CONFIG_FILE="/etc/televity/env"
RUNTIME_HELPER_BIN="/usr/local/libexec/televity-admin-helper"
RUNTIME_BACKUP_DIR="/var/backups/televity"
RUNTIME_DATA_DIR="/var/lib/televity/data"
RUNTIME_WORKSPACE_DIR="/root/src"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Detect binary directory:
#   1. Source build (`target/release/`) — primary path
#   2. Extracted release tarball root (alongside `deploy/`)
#   3. Directly inside `deploy/`
BIN_DIR="${PROJECT_DIR}/target/release"
if [[ ! -x "${BIN_DIR}/televity" || ! -x "${BIN_DIR}/televity-admin-helper" || ! -x "${BIN_DIR}/televity-rollback-helper" ]]; then
  if [[ -x "${PROJECT_DIR}/televity" && -x "${PROJECT_DIR}/televity-admin-helper" && -x "${PROJECT_DIR}/televity-rollback-helper" ]]; then
    BIN_DIR="${PROJECT_DIR}"
  elif [[ -x "${SCRIPT_DIR}/televity" && -x "${SCRIPT_DIR}/televity-admin-helper" && -x "${SCRIPT_DIR}/televity-rollback-helper" ]]; then
    BIN_DIR="${SCRIPT_DIR}"
  fi
fi

RELEASE_BIN="${BIN_DIR}/televity"
RELEASE_HELPER="${BIN_DIR}/televity-admin-helper"
RELEASE_ROLLBACK_HELPER="${BIN_DIR}/televity-rollback-helper"

if [[ "${IS_STAGING}" -eq 0 && "${EUID}" -ne 0 ]]; then
  echo "Error: Please run this installer as root (e.g. sudo bash deploy/install.sh)." >&2
  exit 1
fi

if [[ ! -x "${RELEASE_BIN}" || ! -x "${RELEASE_HELPER}" || ! -x "${RELEASE_ROLLBACK_HELPER}" ]]; then
  echo "Error: One or more release binaries are missing." >&2
  echo "Checked: ${PROJECT_DIR}/target/release/, ${PROJECT_DIR}/, and ${SCRIPT_DIR}/" >&2
  echo "Expected:" >&2
  echo "  - televity" >&2
  echo "  - televity-admin-helper" >&2
  echo "  - televity-rollback-helper" >&2
  echo "Build them first with 'cargo build --release' or run from an extracted release archive." >&2
  exit 1
fi

if [[ ! -x "${SOURCE_AGY_BIN}" ]]; then
  echo "Error: Existing Antigravity CLI not found or not executable at ${SOURCE_AGY_BIN}." >&2
  echo "Install and authenticate the Antigravity CLI first, then re-run this script." >&2
  exit 1
fi

maybe_chown_root() {
  local target="$1"
  if [[ "${IS_STAGING}" -eq 0 ]]; then
    chown root:root "${target}"
  fi
}

install_file() {
  local mode="$1"
  local src="$2"
  local dest="$3"
  if [[ "${IS_STAGING}" -eq 0 ]]; then
    install -m "${mode}" -o root -g root "${src}" "${dest}"
  else
    install -m "${mode}" "${src}" "${dest}"
  fi
}

install_dir() {
  local mode="$1"
  local dir="$2"
  if [[ "${IS_STAGING}" -eq 0 ]]; then
    install -d -m "${mode}" -o root -g root "${dir}"
  else
    install -d -m "${mode}" "${dir}"
  fi
}

IS_REINSTALL=0
if [[ -f "${CONFIG_FILE}" || -f "${INSTALL_BIN}" || -f "${SYSTEMD_DEST}" ]]; then
  IS_REINSTALL=1
fi

echo "[1/5] Installing bridge binary, admin helper, and rollback helper..."
install_dir 0755 "${REAL_PREFIX}/usr/local/bin"
install_file 0755 "${RELEASE_BIN}" "${INSTALL_BIN}"
install_dir 0755 "${LIBEXEC_DIR}"
install_file 0750 "${RELEASE_HELPER}" "${HELPER_BIN}"
install_file 0750 "${RELEASE_ROLLBACK_HELPER}" "${ROLLBACK_HELPER_BIN}"

echo "[2/5] Preparing state, workspace, and backup directories..."
install_dir 0700 "${STATE_DIR}"
install_dir 0700 "${DATA_DIR}"
if [[ "${IS_STAGING}" -eq 0 ]]; then
  chown -R root:root "${DATA_DIR}"
fi
install_dir 0700 "${BACKUP_DIR}"
if [[ ! -d "${WORKSPACE_DIR}" ]]; then
  install_dir 0755 "${WORKSPACE_DIR}"
fi

echo "[3/5] Preparing configuration and protected-services policy..."
install_dir 0750 "${CONFIG_DIR}"

if [[ ! -f "${PROTECTED_FILE}" ]]; then
  cat > "${PROTECTED_FILE}" <<'EOF'
# Services protected from mutation by televity-admin-helper.
# Add one service name per line (or comma-separated), e.g.:
# nginx
# postgres
EOF
  maybe_chown_root "${PROTECTED_FILE}"
  chmod 0644 "${PROTECTED_FILE}"
  echo "Created ${PROTECTED_FILE} (no protected services configured by default)."
else
  maybe_chown_root "${PROTECTED_FILE}"
  chmod 0644 "${PROTECTED_FILE}"
  echo "Preserved existing ${PROTECTED_FILE}."
fi

if [[ ! -f "${CONFIG_FILE}" ]]; then
  cat > "${CONFIG_FILE}" <<EOF
# Televity Environment (Personal Root VPS Mode)
TELEGRAM_BOT_TOKEN=123456789:REPLACE_WITH_YOUR_BOTFATHER_TOKEN
ALLOWED_TELEGRAM_USER_IDS=

# Uses the existing /root/.local/bin/agy installation directly
AGY_BIN=${SOURCE_AGY_BIN}

# Default starting directory; use /cd <path> and /adddir <path> to manage projects across the VPS
WORKSPACE_DIR=${RUNTIME_WORKSPACE_DIR}
ALLOWED_PROJECT_ROOTS=/
DATA_DIR=${RUNTIME_DATA_DIR}
BACKUP_DIR=${RUNTIME_BACKUP_DIR}

# Validated admin helper invoked directly by root (retains validation, backups, and protected-service guards)
ADMIN_HELPER_BIN=${RUNTIME_HELPER_BIN}
ADMIN_USE_SUDO=false
APPROVAL_TTL_SECS=120

# Comma-separated services blocked from mutation (default: empty, e.g. nginx,postgres)
PROTECTED_SERVICES=

# Aligned with src/config.rs and .env.example (wizard validates against your account's \`agy models\`)
DEFAULT_MODEL=gemini-4-carbon-medium
AVAILABLE_MODELS=gemini-4-carbon-medium,gemini-4-neon-high

# 0 = unlimited (no fixed overall wall-clock timeout for long-running tasks)
TASK_TIMEOUT_SECS=0
MAX_CONCURRENT_TASKS=2
RATE_LIMIT_MAX_REQUESTS=15
RATE_LIMIT_WINDOW_SECS=60
RUST_LOG=televity=info,teloxide=warn
ALLOW_ROOT=true
AGY_TERMINAL_SANDBOX=false
EOF
  maybe_chown_root "${CONFIG_FILE}"
  chmod 0600 "${CONFIG_FILE}"
  echo "Created ${CONFIG_FILE} (mode 0600)."
else
  maybe_chown_root "${CONFIG_FILE}"
  chmod 0600 "${CONFIG_FILE}"
  echo "Preserved existing ${CONFIG_FILE} (enforced mode 0600)."
fi

echo "[4/5] Installing systemd service unit and narrow AppArmor userns profile..."
install_dir 0755 "${SYSTEMD_DIR}"
install_file 0644 "${SCRIPT_DIR}/televity.service" "${SYSTEMD_DEST}"
if [[ "${IS_STAGING}" -eq 0 ]]; then
  if command -v apparmor_parser >/dev/null 2>&1 && [[ -d /etc/apparmor.d ]] && [[ -f "${SCRIPT_DIR}/televity-agy.apparmor" ]]; then
    install_file 0644 "${SCRIPT_DIR}/televity-agy.apparmor" "${APPARMOR_DIR}/televity-agy"
    if apparmor_parser -r "${APPARMOR_DIR}/televity-agy" 2>/dev/null; then
      echo "Loaded narrow AppArmor userns profile for Antigravity CLI."
    else
      echo "Note: could not load AppArmor profile automatically; --settings allow rules still active."
    fi
  fi
elif [[ -f "${SCRIPT_DIR}/televity-agy.apparmor" ]]; then
  install_dir 0755 "${APPARMOR_DIR}"
  install_file 0644 "${SCRIPT_DIR}/televity-agy.apparmor" "${APPARMOR_DIR}/televity-agy"
fi

echo "[5/5] Reloading systemd daemon..."
SYSTEMD_OK=0
if [[ "${IS_STAGING}" -eq 0 ]]; then
  if command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload; then
    SYSTEMD_OK=1
  else
    echo "Base files installed, but systemd daemon-reload failed or systemctl is unavailable." >&2
    exit 1
  fi
else
  echo "(staging mode: skipped systemctl daemon-reload)"
fi

echo ""
echo "============================================================================"
if [[ "${IS_REINSTALL}" -eq 1 ]]; then
  echo "Reinstall/upgrade files updated! (Existing env/sessions preserved; unrelated services untouched.)"
else
  echo "Base installation complete! (Existing unrelated services were NOT touched or restarted.)"
fi
echo "============================================================================"

if [[ "${IS_STAGING}" -eq 0 && "${WIZARD_MODE}" != "never" ]]; then
  if [[ "${WIZARD_MODE}" == "always" || ( -t 0 && -t 1 ) ]]; then
    echo ""
    echo "Launching interactive setup wizard..."
    exec "${INSTALL_BIN}" setup --env-file "${RUNTIME_CONFIG_FILE}" --backup-dir "${RUNTIME_BACKUP_DIR}"
  fi
fi

echo ""
echo "Next steps:"
echo "  1. Run setup wizard (configures & enables/starts service):"
echo "       sudo ${INSTALL_BIN} setup --env-file ${RUNTIME_CONFIG_FILE}"
echo "  2. Verify health:"
echo "       sudo ${INSTALL_BIN} doctor --env-file ${RUNTIME_CONFIG_FILE}"
echo "  3. Tail logs:"
echo "       sudo journalctl -u televity -f"
if [[ "${SYSTEMD_OK}" -eq 1 ]]; then
  echo "  4. Or enable & start service manually after configuring:"
  echo "       sudo systemctl enable --now televity"
fi
echo ""
