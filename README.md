# bb-plugin-marathon-setup

One-click BB installer plugin for the AI Marathon: installs pinned OpenCode (`v2.5.1`), native OS sandbox (`codex sandbox` — macOS, Linux, and Windows without WSL), the standalone `opencode-sandbox-guard` OpenCode plugin + fail-closed launcher (active in BB `Approve` / `accept-edits` mode; honest unsandboxed `Full` mode), and enables the recommended BB builtin plugins.

Safe to uninstall immediately after setup finishes — all installed files live in standard user paths (`~/.local/bin/`, `~/.opencode-sandbox/`, `~/.config/opencode/`).

## Development

```bash
npm run build:runtime
npm run typecheck
npm test
npm run build
bb plugin publish --check
```
