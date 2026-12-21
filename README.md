# Televity

**An open-source Telegram bridge for Antigravity CLI, built in Rust.**

[![CI](https://github.com/katsuraxyz/televity/actions/workflows/ci.yml/badge.svg)](https://github.com/katsuraxyz/televity/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/Version-v0.3.0-informational)
![Rust](https://img.shields.io/badge/Built%20with-Rust-orange)
![Platform](https://img.shields.io/badge/Platform-Linux%20%2F%20systemd-informational)

Televity is an open-source Rust application that connects the Antigravity CLI (`agy`) to a private Telegram bot. Send prompts, work across directories on your server, watch what the agent is doing, and receive its answers and files without keeping an SSH terminal open.

> [!IMPORTANT]
> **This is an independent community project, not an official Google or Telegram product.** It runs commands with the privileges of the account hosting the bridge. Read [Security and execution modes](#security-and-execution-modes) before using it on a server.

## Highlights

- **Live activity feed** — See CLI tool activity as it happens. One Telegram message is edited in place instead of sending a new message for every tool.
- **Still working indicator** — When no new activity arrives for 30 seconds, the same message displays elapsed time. A quiet CLI process is not automatically treated as a failed one.
- **Clear task states** — Distinguishes ongoing work, tool failures, approvals, completion, cancellation, and actual timeouts.
- **Interactive terminal wizard** — Quick Setup (5 guided steps), Advanced Setup (10 steps), and classic line-prompt fallback.
- **Settings and diagnostics** — Interactive Settings Manager, health checks (`doctor`), configuration backups, and rollback interfaces.
- **Telegram sessions and topics** — Separate conversations and project contexts, with archive/resume and session persistence.
- **Project and model controls** — Switch working directories, attach additional directories, and select configured models from Telegram.
- **File exchange** — Send attachments to the agent and request files back from the server.
- **Execution policies** — Sandboxed, VPS Administrator, YOLO — No Approval, and Custom Configuration presets, with different permissions and risks.

### How it works

```text
   Your Telegram chat
          |
          v
  Televity (Rust)
          |             \
          |              +-- Session state / topics / attachments
          |              +-- Compact live activity message
          v
     Antigravity CLI (agy)
          |
          v
    Your configured workspace
```

The activity feed is a compact preview of events exposed by `agy --output-format stream-json`, **not** a full terminal log or an estimated progress bar. It does not expose the agent's internal reasoning.

## Requirements

- A **Linux server with systemd** for the included deployment script (the current script targets a root-admin VPS setup).
- A current stable **Rust toolchain** (`1.88+`) with Cargo to build from source.
- An installed, authenticated **Antigravity CLI (`agy`)** and an account with access to the models you intend to use.
- A Telegram bot token from [@BotFather](https://t.me/BotFather) and your **numeric Telegram user ID**.
- Git, a terminal/SSH connection, and access to install system services.

> [!NOTE]
> The supplied `deploy/install.sh` currently expects an executable Antigravity CLI at **`/root/.local/bin/agy`**. Installing `agy` for a different Linux account is not automatically handled by that script. Consult the [Antigravity CLI getting-started documentation](https://antigravity.google/docs/getting-started/) for its installation and sign-in flow.

## Installation

**Build from Source (Recommended)** — Audit the source code and compile locally on Linux/systemd. The steps below describe the current root-admin deployment path implemented by `deploy/install.sh`, intended for a personal/test VPS rather than a hardened multi-user host.

<details>
<summary><strong>Using a low-RAM VPS (1–2 GB)?</strong> Install from a verified prebuilt release</summary>

Compiling Rust with LTO can run out of memory on small VPS hosts. You can use the static Linux (`musl`) release archive built by GitHub Actions instead:

1. Download the archive for your architecture (`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/katsuraxyz/televity/releases).
2. Verify the checksum before extracting (and optionally verify build provenance with `gh`):

   ```bash
   sha256sum -c --ignore-missing SHA256SUMS.txt
   # Optional: verify GitHub Actions build provenance
   gh attestation verify televity-v0.3.0-x86_64-unknown-linux-musl.tar.gz --repo katsuraxyz/televity
   ```

3. Extract the archive, review `deploy/install.sh`, and run the installer (make sure `agy` is installed and authenticated at `/root/.local/bin/agy` first — see step 1 below):

   ```bash
   tar -xzf televity-v0.3.0-x86_64-unknown-linux-musl.tar.gz
   cd televity-v0.3.0-x86_64-unknown-linux-musl
   less deploy/install.sh
   sudo bash deploy/install.sh
   ```

`deploy/install.sh` automatically detects the three prebuilt binaries (`televity`, `televity-admin-helper`, `televity-rollback-helper`) inside the extracted folder.

</details>

### 1. Install and authenticate `agy`

Follow the official CLI installation instructions, then verify that the CLI works **for the Linux account the service will run as**. With the included root-admin deployment, that account is `root`.

```bash
sudo /root/.local/bin/agy --version
sudo /root/.local/bin/agy login --no-browser
sudo /root/.local/bin/agy models
```

If `agy` is already authenticated as root, you can skip the login command. Do not copy OAuth tokens between accounts manually.

### 2. Clone and build

```bash
git clone https://github.com/katsuraxyz/televity.git
cd televity
cargo build --release
```

The build produces three binaries:

```text
target/release/televity
target/release/televity-admin-helper
target/release/televity-rollback-helper
```

### 3. Install and launch the setup wizard

Review the installation script before running it with elevated permissions:

```bash
less deploy/install.sh
sudo bash deploy/install.sh
```

This script verifies and installs all three release binaries and host prerequisites:

- `/usr/local/bin/televity` (`0755 root:root`)
- `/usr/local/libexec/televity-admin-helper` (`0750 root:root`)
- `/usr/local/libexec/televity-rollback-helper` (`0750 root:root`)
- `/etc/televity/env` (mode `0600`, **preserved** on reinstall) and `/etc/televity/protected-services` (empty by default, **preserved** on reinstall)
- `/var/lib/televity/data` (`0700`), `/var/backups/televity` (`0700`), and `/root/src` (if absent)
- `/etc/systemd/system/televity.service` (configured with `User=root`)
- `/etc/apparmor.d/televity-agy` (loaded if `apparmor_parser` and `/etc/apparmor.d` are present)

On a fresh install, the initial `/etc/televity/env` matches runtime defaults: `TASK_TIMEOUT_SECS=0` (unlimited), `DEFAULT_MODEL=gemini-4-carbon-medium`, `AVAILABLE_MODELS=gemini-4-carbon-medium,gemini-4-neon-high`, `BACKUP_DIR=/var/backups/televity`, `ALLOW_ROOT=true`, `AGY_TERMINAL_SANDBOX=false`, `ADMIN_USE_SUDO=false`, and `PROTECTED_SERVICES=` (empty).

When run in an interactive SSH terminal, `deploy/install.sh` reloads systemd and launches the interactive setup wizard automatically (pass `--no-wizard` to skip and run `setup` later):

1. Choose **Quick Setup** (5 guided steps) or **Advanced Setup** (10 steps).
2. Configure Antigravity CLI readiness, Telegram bot token, authorized numeric user IDs, model/workspace, and execution mode. Quick Setup includes a note reminding you that specific services can be protected anytime via `televity settings`. In Advanced Setup, the **Approval & Permissions** step expands **Protected Services** by default with presets (`sshd`, `docker`, `nginx`, `ufw`) and a comma-separated custom field. If a configured `DEFAULT_MODEL` is unavailable for your Antigravity account, the wizard warns you and switches to a valid model from `agy models` so you can confirm it.
3. Choose **Install & Start** (fresh install) or **Save & Apply** (existing install) to save `/etc/televity/env` atomically (mode `0600`), reload systemd, enable `televity.service` (if not yet enabled), restart it, and verify it is active.

If you skipped the wizard with `--no-wizard` (or ran non-interactively), launch it manually:

```bash
sudo /usr/local/bin/televity setup \
  --env-file /etc/televity/env
```

Re-running `sudo bash deploy/install.sh` on an existing installation updates all three binaries and the unit file without overwriting `/etc/televity/env`, `protected-services`, or session data.

### 4. Verify the running service

```bash
sudo /usr/local/bin/televity doctor \
  --env-file /etc/televity/env
sudo systemctl status televity
```

Open your bot in Telegram, send `/start`, then try `/status` and a simple prompt. For logs:

```bash
sudo journalctl -u televity -f
```

If you need to inspect or change the task timeout later, `TASK_TIMEOUT_SECS=0` (or `unlimited`, `none`, `off`, `disabled`) means **no fixed overall task timeout**; a positive integer (`10..=86400`) enforces a limit.

**Do not commit or share** `/etc/televity/env`, Telegram bot tokens, CLI credentials, or session files.

You can also use `setup --classic` for the line-prompt configuration flow, or `banner` to preview terminal branding.

## Telegram commands

Send a normal message to ask the agent to work in the active directory. Commands control the bridge's context and operations.

| Command | Purpose |
| --- | --- |
| `/start`, `/help` | Welcome screen and command guide |
| `/status`, `/usage` | Runtime/session status and Antigravity quota/token usage |
| `/model [name]` | View or change the model for the conversation |
| `/new`, `/reset` | New conversation (keeps model & dirs); or reset conversation, model, and dirs |
| `/cancel` | Cancel the running task in the current topic/session |
| `/workspace [path]`, `/cd <path>` | Inspect or switch the active project directory |
| `/adddir <path>` | Add a directory accessible to the CLI (`--add-dir`) |
| `/adddir list`, `/adddir remove <path>`, `/adddir clear` | Manage additional directories |
| `/topics`, `/topic <name>`, `/rename <name>` | List, create, or rename Telegram topics |
| `/archive`, `/resume` | Archive a session temporarily or resume it with conversation history |
| `/delete`, `/deletesession` | Delete the current topic session (and Telegram topic if supported) |
| `/send <path> [caption]` | Send a server file to Telegram |
| `/admin ...` | Structured VPS admin commands (`systemd`, `docker`, `firewall`, `config`, `system`) |
| `/approvals`, `/approve <id>`, `/deny <id>` | Review or resolve pending approvals for the current topic |

Some topic commands require a Telegram forum/topic context and appropriate bot permissions. The set of available models depends on the account and bridge configuration. Use `/help` in the bot for the live command reference.

### Live activity preview

A task may display a compact feed such as:

```text
💻 terminal
`cargo test`
🔧 Editing src/agy.rs (×2)
📖 Reading Cargo.toml
⏳ Still working — 4m
```

When a tool event arrives, the feed is updated in place (showing up to the latest 6 entries, with older entries collapsed into a count). When no event arrives for 30 seconds, the same Telegram message displays **Still working** and total elapsed time; after 180 seconds idle it also shows the last activity summary and idle duration. It is not sent again as a new message every minute. The activity summary remains visible after completion, while the final answer and attachments are delivered separately.

Tool errors do not necessarily mean the entire task has failed: the agent may inspect the error and continue. Timeout, failure, and cancellation messages reflect the actual runtime outcome when it is known.

## Configuration and maintenance

Use the interactive manager for existing installations:

```bash
sudo televity settings \
  --env-file /etc/televity/env
sudo televity doctor \
  --env-file /etc/televity/env
sudo televity backups
sudo televity rollback --dry-run
```

Settings creates a snapshot before applying configuration changes. When running against `/etc/televity/env` on a systemd host, **Save & Apply** defaults to running `systemctl daemon-reload`, restarting `televity.service`, and verifying it is active so changes such as `PROTECTED_SERVICES` take effect immediately. Store snapshots privately because they can contain the bot token and session data. Use `televity backups` to find a snapshot ID. Preview it with `sudo televity rollback --snapshot ID --dry-run`, then run `sudo televity rollback` to select what to restore. Session restoration requires explicit selection.

Important configuration values include:

| Setting | Meaning |
| --- | --- |
| `TELEGRAM_BOT_TOKEN` | BotFather token; keep secret |
| `ALLOWED_TELEGRAM_USER_IDS` | Comma-separated numeric Telegram user IDs allowed to access the bot |
| `AGY_BIN` | Path to the `agy` executable (default `/root/.local/bin/agy`) |
| `WORKSPACE_DIR` | Initial working directory (default `./workspace`; `deploy/install.sh` writes `/root/src`) |
| `DEFAULT_MODEL`, `AVAILABLE_MODELS` | Default model (`gemini-4-carbon-medium`, must appear in `AVAILABLE_MODELS`) and selectable IDs |
| `TASK_TIMEOUT_SECS` | Total task time limit in seconds: `0`/`unlimited`/`none`/`off`/`disabled` for no fixed limit (default `0`), or `10..=86400` |
| `AGY_TERMINAL_SANDBOX` | Terminal sandbox toggle (defaults to `false` when `ALLOW_ROOT=true` or `AGY_PERMISSION_MODE=yolo`, otherwise `true`) |
| `AGY_PERMISSION_MODE` | Effective CLI permission mode: `balanced` (default), `strict`, `custom`, or `yolo` (falls back to legacy `APPROVAL_POLICY`) |
| `ALLOW_ROOT` | Explicitly allows the bridge to run as root (`false` by default in runtime; `true` in root-admin `deploy/install.sh`) |
| `PROTECTED_SERVICES` | Comma-separated services blocked from mutation (default empty; presets in TUI: `sshd`, `docker`, `nginx`, `ufw`; e.g. `nginx,postgres`) |
| `APPROVAL_TTL_SECS` | Approval request lifetime in seconds (`30..=900`, default `120`) |
| `DATA_DIR` | Persistent sessions and attachment state (default `./data`; `deploy/install.sh` writes `/var/lib/televity/data`) |
| `BACKUP_DIR` | Unified snapshot & backup directory used by the installer, wizard, Settings Manager, `backups`, `rollback`, and admin helper (default `/var/backups/televity`) |

The [`.env.example`](.env.example) is a starting point, but not all newer wizard options (such as `AGY_PERMISSION_MODE`, `CUSTOM_*_RULES`, and topic/systemd settings) are represented there. Prefer the wizard and check the effective configuration with `doctor` and `/status`.

### Security and execution modes

| Preset | Intended behavior | Important risk |
| --- | --- | --- |
| **Sandboxed** | Uses terminal sandboxing, minimal privilege, and sensitive-action approvals | Actual isolation depends on the CLI and host configuration |
| **VPS Administrator** | Explicit root access with terminal sandbox disabled and active approvals | Destructive operations may affect the host |
| **YOLO — No Approval** | Skips routine CLI tool approval prompts and disables terminal sandboxing (`AGY_PERMISSION_MODE=yolo` cannot be combined with `AGY_TERMINAL_SANDBOX=true`) | **High risk**, especially when running as root |
| **Custom Configuration** | Individually selected root access, sandbox, and permission mode (`balanced`, `strict`, `custom`, `yolo`) | Safety depends on the configuration |

The included `deploy/install.sh` and systemd unit currently run the service as **root**. Selecting a different mode in the wizard **does not automatically turn that deployment into a non-root, least-privilege systemd service**. Verify the unit, account, filesystem access, and effective CLI settings separately.

The bot restricts access to allowed Telegram users (private chats only) and implements approval, path-blocking, and secret-redaction features, but **those controls are not a security boundary equivalent to an unprivileged OS account**. Protect your Telegram account, bot token, and server. Avoid YOLO/root mode on sensitive or shared machines.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `agy` not found | Run `/root/.local/bin/agy --version`; the installer expects that path |
| CLI not authenticated | Run `agy login --no-browser` as the service's Linux user, then use `doctor` |
| Bot does not reply | Check BotFather token, allowed Telegram user ID, `/status`, and `journalctl` |
| Wrong model or model unavailable | Run `agy models`, then update the wizard/Settings Manager selection |
| Task stops after a fixed duration | Check `TASK_TIMEOUT_SECS` (default is `0` / unlimited; older configs may still have `600`) |
| Config error on YOLO + sandbox | `AGY_PERMISSION_MODE=yolo` rejects `AGY_TERMINAL_SANDBOX=true`; disable sandbox or switch permission mode |
| No new activity in the feed | `Still working` may indicate a live but quiet process; inspect logs if it stays unresponsive |
| Service does not start | Run `doctor`, `systemctl status`, and `journalctl -u televity` |
| Files cannot be accessed | Check the service's Unix permissions and the allowed project roots |

For suspected hangs, check both the bridge service and any running `agy` subprocess before assuming the task is dead. Do not share raw environment files or credentials in bug reports.

## Current limitations

1. `deploy/install.sh` provisions a root-based systemd service (`User=root`, `ALLOW_ROOT=true`, `AGY_TERMINAL_SANDBOX=false`, `ADMIN_USE_SUDO=false`). A fully non-root deployment requires additional service-account, permission, and CLI-auth setup.
2. `deploy/install.sh` expects the official `agy` binary at `/root/.local/bin/agy`.
3. The interactive setup wizard configures the application and enables/starts/verifies an installed `/etc/televity/env`-backed service; it does not replace `deploy/install.sh` for installing binaries or the systemd unit file.
4. Televity uses separate configuration, service and backup paths. Existing installations are left in place. Create a fresh Televity configuration and snapshot before using rollback. Rollback requires a snapshot marked as created by Televity. Keep earlier snapshots with the installation that created them.
5. [`.env.example`](.env.example) does not enumerate every newer wizard-only key (such as `AGY_PERMISSION_MODE`, `CUSTOM_*_RULES`, and topic/systemd options). Prefer the setup wizard or Settings Manager.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

On Linux, the current suite runs 127 passing unit and integration tests (with 3 live `agy` integration tests marked `#[ignore]` by default). Some integration tests require live `agy` credentials or loopback sockets and depend on the host environment. Check the test report rather than assuming every external integration was exercised.

Issues and pull requests are welcome. When reporting a bug, include the relevant command, sanitized logs, Linux distribution, and expected/actual behavior—**never credentials or session data**.

## License

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 [katsuraxyz](https://github.com/katsuraxyz).

This project is independent of Google Antigravity and Telegram. Product names and trademarks belong to their respective owners.
