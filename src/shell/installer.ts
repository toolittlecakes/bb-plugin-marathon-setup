import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import {
  buildCodexSandboxConfigToml,
  buildGuardConfigJson,
  buildWelcomePrompt,
  DEFAULT_FREE_MODEL,
  DEFAULT_FREE_REVIEWER,
  DEFAULT_GO_MODEL,
  DEFAULT_GO_REVIEWER,
  MARATHON_BUILTIN_PLUGINS,
  mergeAgentsMd,
  mergeOpencodeConfig,
} from "../core/configs";
import { renderSandboxGuardPluginSource } from "../core/guard-bundle";
import {
  detectWindowsSandboxModeFromToml,
  mergePathEntries,
  resolveCodexAsset,
  resolveInstallPaths,
  resolveOpencodeAsset,
  resolvePlatformTarget,
  type DownloadAsset,
  type InstallPaths,
  type SupportedPlatform,
  type WindowsSandboxMode,
} from "../core/platform";
import { domainError, err, ok, type Result } from "../core/result";
import { execCommand } from "./exec";
import { probeWindowsAdmin } from "./system-probe";

export interface ProgressEvent {
  readonly step: string;
  readonly message: string;
  readonly percent: number;
}

export type ProgressReporter = (event: ProgressEvent) => void;

export interface RunInstallInput {
  readonly apiKey?: string;
  readonly forceReinstall?: boolean;
}

export interface RunInstallOutput {
  readonly opencodeBin: string;
  readonly codexBin: string;
  readonly defaultModel: string;
  readonly enabledPlugins: readonly string[];
  readonly skippedPlugins: readonly string[];
  readonly apiKeySaved: boolean;
}

const DOWNLOAD_TIMEOUT_MS = 180_000;

async function downloadFile(
  asset: DownloadAsset,
  destPath: string,
): Promise<Result<void>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DOWNLOAD_TIMEOUT_MS);
  try {
    const response = await fetch(asset.url, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "bb-plugin-marathon-setup" },
    });
    if (!response.ok || !response.body) {
      return err(
        domainError(
          "download.http_error",
          `Failed to download ${asset.filename} (HTTP ${response.status}).`,
          { url: asset.url, status: response.status },
        ),
      );
    }
    fs.mkdirSync(path.dirname(destPath), { recursive: true });
    const tmpPath = `${destPath}.part`;
    const fileStream = fs.createWriteStream(tmpPath);
    await pipeline(
      Readable.fromWeb(response.body as Parameters<typeof Readable.fromWeb>[0]),
      fileStream,
    );
    fs.renameSync(tmpPath, destPath);
    return ok(undefined);
  } catch (cause) {
    return err(
      domainError(
        "download.failed",
        `Download failed for ${asset.filename}: ${cause instanceof Error ? cause.message : String(cause)}`,
        { url: asset.url },
      ),
    );
  } finally {
    clearTimeout(timer);
  }
}

async function extractArchive(
  archivePath: string,
  destDir: string,
  kind: "zip" | "tar.gz",
  platform: SupportedPlatform,
): Promise<Result<void>> {
  fs.mkdirSync(destDir, { recursive: true });
  let res;
  if (kind === "tar.gz") {
    const tarBin = platform === "win32" ? "tar.exe" : "tar";
    res = await execCommand(tarBin, ["-xzf", archivePath, "-C", destDir], {
      timeoutMs: 120_000,
    });
  } else if (platform === "win32") {
    // Windows 10/11 ships bsdtar (`tar.exe`) which unpacks .zip much faster than PowerShell Expand-Archive
    res = await execCommand("tar.exe", ["-xf", archivePath, "-C", destDir], {
      timeoutMs: 120_000,
    });
  } else {
    res = await execCommand("unzip", ["-oq", archivePath, "-d", destDir], {
      timeoutMs: 120_000,
    });
  }

  if (res.spawnError || res.timedOut || res.code !== 0) {
    return err(
      domainError(
        "archive.extract_failed",
        `Failed to unpack ${path.basename(archivePath)}: ${res.spawnError ?? (res.timedOut ? "timed out" : res.stderr.trim() || `exit ${res.code}`)}`,
      ),
    );
  }
  return ok(undefined);
}

function findFileRecursive(
  rootDir: string,
  predicate: (name: string) => boolean,
  maxDepth = 4,
): string | null {
  if (maxDepth < 0 || !fs.existsSync(rootDir)) return null;
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, entry.name);
    if (entry.isFile() && predicate(entry.name)) {
      return full;
    }
    if (entry.isDirectory()) {
      const nested = findFileRecursive(full, predicate, maxDepth - 1);
      if (nested) return nested;
    }
  }
  return null;
}

async function ensureLocalBinInUserPath(
  localBinDir: string,
  platform: SupportedPlatform,
  homeDir: string,
): Promise<void> {
  // Update current BB process PATH immediately so provider-acp discovers opencode without restart
  const currentProcessPath = process.env.PATH ?? process.env.Path ?? "";
  const procMerged = mergePathEntries(currentProcessPath, localBinDir, platform);
  if (procMerged.changed) {
    process.env.PATH = procMerged.nextPath;
    if (platform === "win32") {
      process.env.Path = procMerged.nextPath;
    }
  }

  if (platform === "win32") {
    const escapedDir = localBinDir.replace(/'/g, "''");
    const psScript = [
      `$dir = '${escapedDir}'`,
      `$cur = [Environment]::GetEnvironmentVariable('Path', 'User')`,
      `if (-not $cur) { $cur = '' }`,
      `$parts = $cur -split ';' | Where-Object { $_ -and $_.Trim() -ne '' }`,
      `$exists = $parts | Where-Object { $_.Trim().TrimEnd('\\') -ieq $dir.TrimEnd('\\') }`,
      `if (-not $exists) { [Environment]::SetEnvironmentVariable('Path', ($dir + ';' + $cur).TrimEnd(';'), 'User') }`,
    ].join("; ");
    await execCommand(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", psScript],
      { timeoutMs: 15_000 },
    );
    return;
  }

  const exportLine = 'export PATH="$HOME/.local/bin:$PATH"';
  const rcFiles =
    platform === "darwin"
      ? [path.join(homeDir, ".zshrc"), path.join(homeDir, ".zprofile")]
      : [path.join(homeDir, ".bashrc"), path.join(homeDir, ".profile")];
  for (const rcPath of rcFiles) {
    try {
      const existing = fs.existsSync(rcPath) ? fs.readFileSync(rcPath, "utf8") : "";
      if (!existing.includes(".local/bin")) {
        const prefix = existing.length > 0 && !existing.endsWith("\n") ? "\n" : "";
        fs.appendFileSync(rcPath, `${prefix}${exportLine}\n`, "utf8");
      }
    } catch {}
  }
}

async function installOpencodeBinary(
  paths: InstallPaths,
  platform: SupportedPlatform,
  arch: "x64" | "arm64",
  forceReinstall: boolean,
  report: ProgressReporter,
): Promise<Result<string>> {
  if (!forceReinstall && fs.existsSync(paths.opencodeBin)) {
    const check = await execCommand(paths.opencodeBin, ["--version"], {
      timeoutMs: 10_000,
    });
    if (!check.spawnError && !check.timedOut && check.code === 0) {
      report({ step: "opencode", message: "OpenCode уже установлен", percent: 25 });
      return ok(paths.opencodeBin);
    }
  }

  const asset = resolveOpencodeAsset({ platform, arch });
  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), "bb-opencode-"));
  try {
    const archivePath = path.join(stageDir, asset.filename);
    report({
      step: "opencode",
      message: `Скачиваю OpenCode (${asset.filename})...`,
      percent: 12,
    });
    const dl = await downloadFile(asset, archivePath);
    if (!dl.ok) return dl;

    report({ step: "opencode", message: "Распаковываю OpenCode...", percent: 22 });
    const unpackDir = path.join(stageDir, "unpacked");
    const ex = await extractArchive(archivePath, unpackDir, asset.archiveKind, platform);
    if (!ex.ok) return ex;

    const expectedName = platform === "win32" ? "opencode.exe" : "opencode";
    const foundBin = findFileRecursive(
      unpackDir,
      (name) => name.toLowerCase() === expectedName,
    );
    if (!foundBin) {
      return err(
        domainError(
          "opencode.binary_missing",
          `Unpacked archive did not contain ${expectedName}.`,
        ),
      );
    }

    fs.mkdirSync(paths.localBinDir, { recursive: true });
    fs.copyFileSync(foundBin, paths.opencodeBin);
    if (platform !== "win32") {
      fs.chmodSync(paths.opencodeBin, 0o755);
    }
    return ok(paths.opencodeBin);
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

async function installCodexBinary(
  paths: InstallPaths,
  platform: SupportedPlatform,
  arch: "x64" | "arm64",
  forceReinstall: boolean,
  report: ProgressReporter,
): Promise<Result<string>> {
  if (!forceReinstall && fs.existsSync(paths.codexBin)) {
    const check = await execCommand(paths.codexBin, ["--version"], {
      timeoutMs: 10_000,
    });
    if (!check.spawnError && !check.timedOut && check.code === 0) {
      report({ step: "codex", message: "OS-песочница Codex уже установлена", percent: 55 });
      return ok(paths.codexBin);
    }
  }

  const asset = resolveCodexAsset({ platform, arch });
  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), "bb-codex-"));
  try {
    const archivePath = path.join(stageDir, asset.filename);
    report({
      step: "codex",
      message: `Скачиваю OS-песочницу Codex (${asset.filename})...`,
      percent: 38,
    });
    const dl = await downloadFile(asset, archivePath);
    if (!dl.ok) return dl;

    report({ step: "codex", message: "Распаковываю OS-песочницу...", percent: 52 });
    const unpackDir = path.join(stageDir, "unpacked");
    const ex = await extractArchive(archivePath, unpackDir, asset.archiveKind, platform);
    if (!ex.ok) return ex;

    fs.mkdirSync(path.dirname(paths.codexBin), { recursive: true });

    if (platform === "win32") {
      // Preserve full codex-package layout (bin/codex.exe + codex-resources/*)
      const foundExe = findFileRecursive(
        unpackDir,
        (name) => name.toLowerCase() === "codex.exe",
      );
      if (!foundExe) {
        return err(
          domainError(
            "codex.binary_missing",
            "Unpacked Windows codex-package did not contain codex.exe.",
          ),
        );
      }
      const packageRoot = path.dirname(path.dirname(foundExe));
      fs.rmSync(paths.codexDir, { recursive: true, force: true });
      fs.mkdirSync(paths.codexDir, { recursive: true });
      fs.cpSync(packageRoot, paths.codexDir, { recursive: true });
    } else {
      const foundBin = findFileRecursive(
        unpackDir,
        (name) => name === "codex" || name.startsWith("codex-"),
      );
      if (!foundBin) {
        return err(
          domainError(
            "codex.binary_missing",
            "Unpacked Codex archive did not contain codex binary.",
          ),
        );
      }
      fs.copyFileSync(foundBin, paths.codexBin);
      fs.chmodSync(paths.codexBin, 0o755);
    }

    return ok(paths.codexBin);
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

export async function runFullSetup(
  bb: BbPluginApi,
  input: RunInstallInput,
  report: ProgressReporter,
): Promise<Result<RunInstallOutput>> {
  const targetRes = resolvePlatformTarget(process.platform, process.arch);
  if (!targetRes.ok) return targetRes;
  const { platform, arch } = targetRes.value;
  const paths = resolveInstallPaths(os.homedir(), platform);

  // 1. Install OpenCode binary + PATH
  const ocRes = await installOpencodeBinary(
    paths,
    platform,
    arch,
    Boolean(input.forceReinstall),
    report,
  );
  if (!ocRes.ok) return ocRes;
  await ensureLocalBinInUserPath(paths.localBinDir, platform, paths.homeDir);

  // 2. Install Codex sandbox binary
  const codexRes = await installCodexBinary(
    paths,
    platform,
    arch,
    Boolean(input.forceReinstall),
    report,
  );
  if (!codexRes.ok) return codexRes;

  // 3. Save API key first (if provided) so we know whether Go or Free mode is active
  let apiKeySaved = false;
  const trimmedKey = input.apiKey?.trim() ?? "";
  if (trimmedKey.length > 0) {
    report({ step: "api_key", message: "Сохраняю ключ OpenCode Go в BB...", percent: 64 });
    await bb.sdk.system.setMachineEnvironmentVariable({
      name: "OPENCODE_API_KEY",
      value: trimmedKey,
      note: "OpenCode Go (Marathon Setup)",
    });
    apiKeySaved = true;
  } else {
    try {
      const envList = await bb.sdk.system.machineEnvironment();
      apiKeySaved = envList.variables.some((v) => v.name === "OPENCODE_API_KEY");
    } catch {}
  }

  // 4. Write sandbox configs + bb-sandbox-guard.js + opencode.jsonc + AGENTS.md
  report({
    step: "configs",
    message: "Настраиваю песочницу и авто-ревьювер OpenCode...",
    percent: 72,
  });
  fs.mkdirSync(paths.codexHomeDir, { recursive: true });
  fs.mkdirSync(paths.opencodePluginsDir, { recursive: true });

  const existingToml = fs.existsSync(paths.codexConfigPath)
    ? fs.readFileSync(paths.codexConfigPath, "utf8")
    : null;
  const windowsMode: WindowsSandboxMode =
    platform === "win32"
      ? detectWindowsSandboxModeFromToml(existingToml) ?? "unelevated"
      : "unelevated";
  fs.writeFileSync(
    paths.codexConfigPath,
    buildCodexSandboxConfigToml(platform, windowsMode),
    "utf8",
  );

  const defaultModel = apiKeySaved ? DEFAULT_GO_MODEL : DEFAULT_FREE_MODEL;
  const reviewerModel = apiKeySaved ? DEFAULT_GO_REVIEWER : DEFAULT_FREE_REVIEWER;

  fs.writeFileSync(
    paths.guardConfigPath,
    buildGuardConfigJson({
      version: 1,
      codexBin: paths.codexBin,
      codexHome: paths.codexHomeDir,
      profile: "ws",
      logPath: paths.guardLogPath,
      reviewerModel,
    }),
    "utf8",
  );

  fs.writeFileSync(
    paths.guardPluginPath,
    renderSandboxGuardPluginSource(),
    "utf8",
  );

  const existingOpencodeRaw = fs.existsSync(paths.opencodeConfigPath)
    ? fs.readFileSync(paths.opencodeConfigPath, "utf8")
    : null;
  if (existingOpencodeRaw) {
    fs.writeFileSync(`${paths.opencodeConfigPath}.bak`, existingOpencodeRaw, "utf8");
  }
  const mergedConfig = mergeOpencodeConfig(existingOpencodeRaw, { defaultModel });
  if (!mergedConfig.ok) return mergedConfig;
  fs.writeFileSync(paths.opencodeConfigPath, mergedConfig.value, "utf8");

  const existingAgents = fs.existsSync(paths.opencodeAgentsMdPath)
    ? fs.readFileSync(paths.opencodeAgentsMdPath, "utf8")
    : null;
  fs.writeFileSync(
    paths.opencodeAgentsMdPath,
    mergeAgentsMd(existingAgents),
    "utf8",
  );

  // 5. Enable curated marathon BB builtin plugins
  report({
    step: "bb_plugins",
    message: "Включаю рекомендованные плагины BB для марафона...",
    percent: 84,
  });
  const enabledPlugins: string[] = [];
  const skippedPlugins: string[] = [];
  const pluginList = await bb.sdk.plugins.list();
  const byId = new Map(pluginList.plugins.map((entry) => [entry.id, entry]));

  for (const pluginId of MARATHON_BUILTIN_PLUGINS) {
    const entry = byId.get(pluginId);
    if (!entry) {
      skippedPlugins.push(pluginId);
      continue;
    }
    if (!entry.enabled) {
      try {
        await bb.sdk.plugins.enable({ pluginId });
      } catch (cause) {
        bb.log.warn(`Failed to enable builtin plugin ${pluginId}: ${String(cause)}`);
        skippedPlugins.push(pluginId);
        continue;
      }
    }
    enabledPlugins.push(pluginId);
  }

  // 6. Set acp-opencode enabled & default provider
  report({
    step: "bb_defaults",
    message: "Выбираю OpenCode провайдером по умолчанию...",
    percent: 94,
  });
  try {
    await bb.sdk.providers.setEnabled({ providerId: "acp-opencode", enabled: true });
  } catch (cause) {
    bb.log.warn(`providers.setEnabled(acp-opencode) warning: ${String(cause)}`);
  }

  try {
    const sysCfg = await bb.sdk.system.config();
    const currentOrder = sysCfg.generalSettings.providerOrder.filter(
      (id) => id !== "acp-opencode",
    );
    await bb.sdk.system.updateGeneralSettings({
      ...sysCfg.generalSettings,
      defaultProviderId: "acp-opencode",
      providerOrder: ["acp-opencode", ...currentOrder],
    });
  } catch (cause) {
    bb.log.warn(`updateGeneralSettings warning: ${String(cause)}`);
  }

  report({ step: "done", message: "Готово! Всё установлено и настроено.", percent: 100 });
  return ok({
    opencodeBin: paths.opencodeBin,
    codexBin: paths.codexBin,
    defaultModel,
    enabledPlugins,
    skippedPlugins,
    apiKeySaved,
  });
}

export async function enableWindowsElevatedSandbox(
  bb: BbPluginApi,
): Promise<Result<{ readonly mode: "elevated" }>> {
  if (process.platform !== "win32") {
    return err(
      domainError(
        "windows_elevated.not_windows",
        "Elevated Windows Firewall sandbox is only applicable on Windows.",
      ),
    );
  }

  const admin = await probeWindowsAdmin();
  if (!admin.inAdministratorsGroup) {
    return err(
      domainError(
        "windows_elevated.no_admin_rights",
        "На этом аккаунте Windows нет прав администратора. Базовая защита (unelevated) уже работает.",
      ),
    );
  }

  const paths = resolveInstallPaths(os.homedir(), "win32");
  if (!fs.existsSync(paths.codexBin)) {
    return err(
      domainError(
        "windows_elevated.codex_missing",
        "Сначала выполните основную установку.",
      ),
    );
  }

  const previousToml = fs.existsSync(paths.codexConfigPath)
    ? fs.readFileSync(paths.codexConfigPath, "utf8")
    : null;

  const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), "bb-elev-probe-"));
  const helperScript = path.join(probeDir, "run-elevated-setup.ps1");
  const resultFile = path.join(probeDir, "result.txt");

  try {
    fs.mkdirSync(paths.codexHomeDir, { recursive: true });
    fs.writeFileSync(
      paths.codexConfigPath,
      buildCodexSandboxConfigToml("win32", "elevated"),
      "utf8",
    );

    const escapePs = (v: string) => v.replace(/'/g, "''");
    const psBody = [
      `$env:CODEX_HOME = '${escapePs(paths.codexHomeDir)}'`,
      `$out = & '${escapePs(paths.codexBin)}' sandbox -P ws -C '${escapePs(probeDir)}' -- cmd.exe /c echo ELEVATED_OK 2>&1`,
      `$code = $LASTEXITCODE`,
      `Set-Content -Path '${escapePs(resultFile)}' -Value ("EXIT=$code\`n" + ($out -join "\`n")) -Encoding UTF8`,
      `exit $code`,
    ].join("\r\n");
    fs.writeFileSync(helperScript, psBody, "utf8");

    if (admin.isCurrentlyElevated) {
      const direct = await execCommand(
        "powershell.exe",
        ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", helperScript],
        { timeoutMs: 120_000 },
      );
      if (direct.spawnError || direct.timedOut || direct.code !== 0) {
        throw new Error(direct.stderr.trim() || direct.stdout.trim() || `exit ${direct.code}`);
      }
    } else {
      const launch = await execCommand(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','${escapePs(helperScript)}' -Verb RunAs -PassThru -Wait; exit $p.ExitCode`,
        ],
        { timeoutMs: 120_000 },
      );
      if (launch.spawnError || launch.timedOut || launch.code !== 0) {
        const msg = `${launch.stderr} ${launch.stdout}`.trim();
        const cancelled = /canceled by the user|отменена пользователем|1223/i.test(msg);
        if (previousToml !== null) {
          fs.writeFileSync(paths.codexConfigPath, previousToml, "utf8");
        }
        return err(
          domainError(
            cancelled ? "windows_elevated.uac_cancelled" : "windows_elevated.setup_failed",
            cancelled
              ? "Окно UAC было отменено. Осталась базовая защита (unelevated)."
              : `Не удалось настроить elevated-фаервол: ${msg || `exit ${launch.code}`}`,
          ),
        );
      }
    }

    // Verify elevated mode works from our normal process after one-time setup
    const verify = await execCommand(
      paths.codexBin,
      ["sandbox", "-P", "ws", "-C", probeDir, "--", "cmd.exe", "/c", "echo", "VERIFY_OK"],
      {
        env: { ...process.env, CODEX_HOME: paths.codexHomeDir },
        timeoutMs: 30_000,
      },
    );
    if (verify.code !== 0 || !verify.stdout.includes("VERIFY_OK")) {
      if (previousToml !== null) {
        fs.writeFileSync(paths.codexConfigPath, previousToml, "utf8");
      }
      return err(
        domainError(
          "windows_elevated.verify_failed",
          `Проверка elevated-песочницы не прошла: ${verify.stderr.trim() || `exit ${verify.code}`}`,
        ),
      );
    }

    bb.log.info("Windows elevated sandbox enabled and verified.");
    return ok({ mode: "elevated" });
  } catch (cause) {
    if (previousToml !== null) {
      fs.writeFileSync(paths.codexConfigPath, previousToml, "utf8");
    }
    return err(
      domainError(
        "windows_elevated.setup_failed",
        cause instanceof Error ? cause.message : String(cause),
      ),
    );
  } finally {
    fs.rmSync(probeDir, { recursive: true, force: true });
  }
}

export async function startWelcomeThreadInPersonal(
  bb: BbPluginApi,
): Promise<Result<{ readonly threadId: string }>> {
  const projects = await bb.sdk.projects.list({ includePersonal: true });
  const personal =
    projects.find(
      (project) =>
        project.kind === "personal" ||
        project.id === "proj_personal" ||
        project.name.toLowerCase() === "personal",
    ) ?? projects[0];

  if (!personal) {
    return err(
      domainError(
        "welcome_chat.no_personal_project",
        "Не найден проект Personal в BB. Проверьте, что плагин Personal Workspace включён.",
      ),
    );
  }

  let hasApiKey = false;
  try {
    const envList = await bb.sdk.system.machineEnvironment();
    hasApiKey = envList.variables.some((v) => v.name === "OPENCODE_API_KEY");
  } catch {}

  const model = hasApiKey ? DEFAULT_GO_MODEL : DEFAULT_FREE_MODEL;
  const thread = await bb.sdk.threads.spawn({
    projectId: personal.id,
    environment: { type: "project-default" },
    providerId: "acp-opencode",
    model,
    permissionMode: "full",
    title: "Добро пожаловать на марафон",
    prompt: buildWelcomePrompt({ hasApiKey, model }),
  });

  return ok({ threadId: thread.id });
}
