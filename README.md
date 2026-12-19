# bb-plugin-marathon-setup

One-click BB installer plugin for the AI Marathon: installs pinned OpenCode (`v2.5.1`), native OS sandbox (`codex sandbox` — macOS, Linux, and Windows without WSL), the standalone `opencode-sandbox-guard` OpenCode plugin + fail-closed launcher (active in BB `Approve` / `accept-edits` mode; honest unsandboxed `Full` mode), and enables the recommended BB builtin plugins.

## First run

Use the prebuilt npm package `npm:bb-plugin-marathon-setup` in BB. Installing the wizard itself from a Git URL requires Git up front. Open **Настройка марафона**, leave the optional Go key empty for the free model and click **Установить и настроить всё**.

On Windows the wizard reuses Git on PATH or installs SHA-256 checked PortableGit under `~/.local/share/marathon-setup/` and adds its `cmd` directory to the user's PATH. On macOS and Linux install Git first. No system Node.js install is required by the wizard.

The wizard ships [Interface Language 0.12.38](https://github.com/arzner/bb-plugin-i18n/tree/659a302adc933782002ff7d002be35ff7dbf7fcb) by nick8cyber and Alexander Arzner. It copies the prebundled plugin to `~/.local/share/marathon-setup/interface-language-0.12.38/` and registers this independent directory in BB. BB may download its own plugin toolchain when registering a local plugin. The local copy has no npm dependencies or automatic update channel. An existing installation from the upstream Git repository is reused. An unrelated plugin with the same ID blocks setup.

Clicking setup selects Russian in this BB client. Change it in Settings → Interface Language. Some labels remain in English. The translator is a full-trust BB plugin. Leave it enabled when removing the wizard.

Removing Marathon Setup leaves the tools, settings, PATH entries, Interface Language and OpenCode configuration in place. The sandbox uses `~/.opencode-sandbox/`. The default OpenCode config directory is `~/.config/opencode/`.

## Translation bundle

Run `bun run build:language` only to refresh the files in `vendor/interface-language`. The build verifies the source archive digest, uses the upstream npm lockfile with install scripts disabled, bundles the app and server, and preserves BB's shared UI imports. The upstream [MIT license](vendor/interface-language/LICENSE), [dictionary notices](vendor/interface-language/THIRD_PARTY_NOTICES.md) and [dependency licenses](vendor/interface-language/DEPENDENCY_LICENSES.txt) ship with both copies.

## Development

```bash
npm run build:runtime
npm run typecheck
npm test
npm run build
bb plugin publish --check
```
