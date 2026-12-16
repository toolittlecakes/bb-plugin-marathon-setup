# Marathon Setup

One-click onboarding wizard for BB + OpenCode with native OS sandboxing and automatic approval review ("Approve for me") on Windows (no WSL required), macOS, and Linux.

## What it configures

- **OpenCode CLI (`v2.5.1`)** installed to `~/.local/bin/` and added to your user `PATH`.
- **Native OS Sandbox (`codex sandbox`, Apache 2.0, no OpenAI account needed)** installed to `~/.bb-sandbox/codex/`:
  - Writes allowed inside the current workspace folder only; everything outside is read-only at the OS level, and network access is disabled by default.
  - On Windows: uses `unelevated` by default (0 UAC prompts, works without admin rights) with an optional one-click upgrade to `elevated` Windows Firewall mode when admin privileges are available.
- **Self-contained `bb-sandbox-guard.js` OpenCode plugin**:
  - Wraps `shell` in `codex sandbox` with `sandbox_permissions="require_escalated"` + `justification`.
  - Enforces canonical `realpath` confinement (blocks `..` and symlink escapes) and secret-file blocking (`.env*`, `*.key`, `*.pem`, `~/.ssh`, `~/.aws`) on `read`, `write`, `edit`, `patch`, `glob`, and `grep`.
  - Runs a built-in 2-stage LLM security reviewer with prompt-injection stripping (works with both OpenCode Go and free OpenCode models).
- **BB configuration**: saves your optional OpenCode Go API key into BB machine environment (`OPENCODE_API_KEY`), enables the curated marathon builtin BB plugins, selects `acp-opencode` as default provider, and launches your first chat in `Personal`.

## Safe to uninstall

Every installed binary and config lives in standard user paths outside the plugin's storage directory. Once setup finishes, you can uninstall **Marathon Setup** and everything keeps working.
