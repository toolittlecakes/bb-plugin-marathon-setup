---
name: marathon-setup
description: Inspect the AI Marathon one-click setup status (OpenCode CLI, Codex OS sandbox, opencode-sandbox-guard plugin, OpenCode Go API key, and recommended BB plugins).
---

# Marathon Setup

Use `bb marathon-setup status [--json]` to inspect Git on Windows, Interface Language, OpenCode v2.5.1, the native OS sandbox (`codex sandbox`), the `opencode-sandbox-guard` plugin + fail-closed launcher, `OPENCODE_API_KEY`, and the recommended BB builtin plugins. The CLI can verify the translator is running. Check the language in the user's BB window because the preference is client-local.

Removing Marathon Setup leaves the installed tools and settings in place, including PortableGit under `~/.local/share/marathon-setup/` on Windows and the separate Interface Language plugin.
