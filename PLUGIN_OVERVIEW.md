# Marathon Setup

One-click onboarding wizard for BB + OpenCode with native OS sandboxing and automatic approval review ("Approve for me") on Windows (no WSL required), macOS, and Linux.

## What it configures

- **OpenCode CLI (`v2.5.1`, SHA-256 verified)** installed to `~/.local/bin/`.
- **Native OS Sandbox (`codex sandbox`, Apache 2.0, SHA-256 verified, no OpenAI account needed)** installed to `~/.opencode-sandbox/codex/`:
  - Active in BB's **Approve (`accept-edits`)** mode and standalone OpenCode CLI; switching a thread to **Full** honors genuine unsandboxed Full mode.
  - Writes allowed inside the current workspace folder only; everything outside is read-only at the OS level, and network access is disabled by default.
  - On Windows: uses `unelevated` by default (0 UAC prompts, works without admin rights) with an optional one-click upgrade to `elevated` when admin privileges are available.
- **Self-contained `opencode-sandbox-guard` OpenCode plugin + fail-closed launcher (`~/.opencode-sandbox/`)**:
  - Wraps `shell`, `write`, `edit`, and `patch` in `codex sandbox` with `sandbox_permissions="require_escalated"` + `justification`.
  - Runs a strict LLM security reviewer returning `ALLOW`, `DENY`, or native BB `ASK` confirmation cards (works with both OpenCode Go and free OpenCode models).
  - Disables project-local OpenCode plugins (`OPENCODE_CONFIG_PROJECT_DISABLE=1`), native OpenCode automations/formatters, Code Mode `execute`, and internal OpenCode `subagent` (in favor of BB sub-threads).
- **BB configuration**: saves your optional OpenCode Go API key into BB machine environment (`OPENCODE_API_KEY`), enables the curated marathon builtin BB plugins, configures `provider-acp`, selects `acp-opencode` as default provider, and launches your first chat in `Personal`.

## Safe to uninstall

Every installed binary and config lives in standard user paths (`~/.local/bin/`, `~/.opencode-sandbox/`, `~/.config/opencode/`) outside the plugin's storage directory. Once setup finishes, you can uninstall **Marathon Setup** and everything keeps working.
