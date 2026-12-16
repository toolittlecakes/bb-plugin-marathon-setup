---
name: marathon-setup
description: Inspect the AI Marathon one-click setup status (OpenCode CLI, Codex OS sandbox, bb-sandbox-guard reviewer plugin, OpenCode Go API key, and recommended BB plugins).
---

# Marathon Setup

Use `bb marathon-setup status [--json]` to inspect whether OpenCode, the native OS sandbox (`codex sandbox`), the `bb-sandbox-guard.js` OpenCode plugin, `OPENCODE_API_KEY`, and the recommended BB builtin plugins are configured on this machine.

All installed files live in standard user paths (`~/.local/bin/opencode`, `~/.bb-sandbox/`, `~/.config/opencode/`) so the setup plugin can be safely uninstalled once setup is complete.
