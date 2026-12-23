# bb-plugin-marathon-setup

One-click BB installer plugin for the AI Marathon: installs pinned OpenCode (`v2.5.1`), native OS sandbox (`codex sandbox` — macOS, Linux, and Windows without WSL), the standalone `opencode-sandbox-guard` OpenCode plugin + fail-closed launcher (active in BB `Approve` / `accept-edits` mode; honest unsandboxed `Full` mode), and enables the recommended BB builtin plugins.

## First run

Use the prebuilt npm package `npm:bb-plugin-marathon-setup` in BB. Installing the wizard itself from a Git URL requires Git up front. Open **Настройка марафона**, click **Установить и настроить всё**, then **Открыть первый чат**. The free model requires no key.

To use a paid plan, expand **Подключить OpenCode Go**, paste your personal API key and click **Применить ключ** (or **Установить с ключом** for a fresh install). Ordinary setup preserves a saved key. Select DeepSeek Flash from OpenCode Go in a new chat. A saved key does not verify the subscription.

No system Git or Node.js install is required to start the npm wizard. It reuses working Git. If Git is missing, it verifies the SHA-256 digest and installs a private copy in `~/.local/share/marathon-setup/`. On Windows it adds PortableGit's `cmd` directory to the user PATH. On macOS and Linux it uses [GitHub Desktop's packaged Git](https://github.com/desktop/dugite-native/releases/tag/v2.56.1-1) for x64 or arm64, links its launcher in `~/.local/bin`, and makes it available to OpenCode, including in login shells. It leaves shell profiles alone. External terminals need `~/.local/bin` on PATH before Apple's Git stub to use that copy.

On macOS a Git stub alone does not count as installed developer tools. Linux builds target Ubuntu. The wizard does not replace broken installations or overwrite an existing Git link. The portable copy remains installed until explicitly removed and has no automatic updater.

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

Run `bun run scripts/test-portable-git.ts` on macOS or Linux for a separate network test. It downloads the native Git archive, installs twice in a temporary directory and verifies commits, local cloning and login-shell resolution.

## Releases

Each push to `main` queues a release in `.github/workflows/publish.yml`. Tests and packaging run without publish credentials. The separate publish job uses npm Trusted Publishing via the GitHub environment `npm`, restricted to `main`. It verifies the archive before publishing and compares the public `latest` version and integrity afterward. No npm token, local login, Git tag or version commit is needed.

The version in package.json is the base for this workflow. Run 1 publishes 0.3.0, run 2 publishes 0.3.1, and so on. The patch offset is the workflow run number minus one. Failed runs can leave gaps. A rerun keeps its version, so check npm before retrying. Never retry an old unpublished run after a newer version has gone live.
