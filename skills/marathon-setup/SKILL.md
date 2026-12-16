---
name: marathon-setup
description: Inspect the AI Marathon one-click setup status (OpenCode CLI, Codex OS sandbox, opencode-sandbox-guard plugin, OpenCode Go API key, and recommended BB plugins).
---

# Marathon Setup

Use `bb marathon-setup status [--json]` to inspect whether OpenCode v2.5.1, the native OS sandbox (`codex sandbox`), the `opencode-sandbox-guard` plugin + fail-closed launcher, `OPENCODE_API_KEY`, and the recommended BB builtin plugins are configured on this machine.

All installed files live in standard user paths (`~/.local/bin/`, `~/.opencode-sandbox/`, `~/.config/opencode/`) so the setup plugin can be safely uninstalled once setup is complete.
