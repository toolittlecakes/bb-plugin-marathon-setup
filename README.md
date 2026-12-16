# bb-plugin-marathon-setup

One-click BB installer plugin for the AI Marathon: installs OpenCode, native OS sandbox (`codex sandbox` — macOS, Linux, and Windows without WSL), a self-contained `bb-sandbox-guard.js` OpenCode plugin (OS sandbox + `realpath` file confinement + 2-stage LLM auto-mode reviewer), and enables the recommended BB builtin plugins.

Safe to uninstall immediately after setup finishes — all installed files live in standard user paths (`~/.local/bin/`, `~/.bb-sandbox/`, `~/.config/opencode/`).

## Development

```bash
npm run typecheck
npm test
bb plugin build
bb plugin publish --check
```
