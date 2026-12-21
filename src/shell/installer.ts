import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import {
  buildCodexSandboxConfigToml,
  buildGuardConfigJson,
  buildGuardPluginPackageJson,
  buildTrustedBunfigToml,
  buildWelcomePrompt,
  DEFAULT_FREE_MODEL,
  DEFAULT_GO_MODEL,
  FREE_MODEL_REF,
  GO_MODEL_REF,
  LANGUAGE_PLUGIN_ID,
  LANGUAGE_VERSION,
  MARATHON_BUILTIN_PLUGINS,
  mergeOpencodeConfig,
  mergeProviderAcpCustomAgents,
} from "../core/configs";
import {
  detectWindowsSandboxModeFromToml,
  isExactPinnedOpencodeVersion,
  mergePathEntries,
  resolveCodexAsset,
  resolveDugiteAsset,
  resolveInstallPaths,
  resolveOpencodeAsset,
  resolvePortableGitAsset,
  resolvePlatformTarget,
  type VerifiedDownload,
  type InstallPaths,
  type PosixPlatform,
  type SupportedArch,
  type SupportedPlatform,
  type WindowsSandboxMode,
} from "../core/platform";
import { domainError, err, ok, type Result } from "../core/result";
import { RUNTIME_ARTIFACTS } from "../generated/runtime-artifacts";
import { buildShellArgs } from "./command";
import { execCommand } from "./exec";
import { buildGitScript, probePosixGit } from "./git";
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
  readonly verified: boolean;
}

const DOWNLOAD_TIMEOUT_MS = 180_000;

export function computeFileSha256(filePath: string): string {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

async function downloadAndVerifyAsset(
  asset: VerifiedDownload,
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

    const actualSha = computeFileSha256(tmpPath);
    if (actualSha !== asset.sha256) {
      fs.rmSync(tmpPath, { force: true });
      return err(
        domainError(
          "download.sha256_mismatch",
          `SHA-256 verification failed for ${asset.filename} (expected ${asset.sha256.slice(0, 12)}, got ${actualSha.slice(0, 12)}).`,
          { filename: asset.filename },
        ),
      );
    }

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

/**
 * Updates current process PATH (all platforms) and Windows User PATH (via encoded PowerShell).
 * On macOS/Linux BB 0.52 already resolves `~/.local/bin`, so shell rc files are not modified.
 */
async function ensureLocalBinInPath(
  localBinDir: string,
  platform: SupportedPlatform,
): Promise<void> {
  if (platform === "win32") {
    const escapedDir = localBinDir.replace(/'/g, "''");
    const psScript = [
      "$ErrorActionPreference = 'Stop'",
      `$dir = '${escapedDir}'`,
      `$cur = [Environment]::GetEnvironmentVariable('Path', 'User')`,
      `if (-not $cur) { $cur = '' }`,
      `function HasEntry($value) { ($value -split ';' | ForEach-Object { $_.Trim().TrimEnd('\\') }) -contains $dir.TrimEnd('\\') }`,
      `if (-not (HasEntry $cur)) { [Environment]::SetEnvironmentVariable('Path', ($dir + ';' + $cur).TrimEnd(';'), 'User') }`,
      `$saved = [Environment]::GetEnvironmentVariable('Path', 'User')`,
      `if (-not (HasEntry $saved)) { throw 'Windows did not persist the PATH entry.' }`,
    ].join("; ");
    const encoded = Buffer.from(psScript, "utf16le").toString("base64");
    const result = await execCommand(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
      { timeoutMs: 120_000 },
    );
    if (result.code !== 0 || result.timedOut) {
      const reason = result.timedOut ? "PowerShell не ответил за 2 минуты" : result.spawnError ?? (result.stderr.trim() || `код ${result.code}`);
      throw new Error(`Не удалось подтвердить изменение PATH пользователя Windows. ${reason}`);
    }
  }

  // On retry, Git must not appear available solely because of a failed PATH update.
  const currentProcessPath = process.env["PATH"] ?? process.env["Path"] ?? "";
  const procMerged = mergePathEntries(currentProcessPath, localBinDir, platform);
  if (procMerged.changed) {
    process.env["PATH"] = procMerged.nextPath;
    if (platform === "win32") process.env["Path"] = procMerged.nextPath;
  }
}

async function ensureWindowsGit(
  paths: InstallPaths,
  arch: "x64" | "arm64",
  report: ProgressReporter,
): Promise<Result<void>> {
  const existing = await execCommand("git.exe", ["--version"], { timeoutMs: 10_000 });
  if (existing.code === 0 && existing.stdout.startsWith("git version ")) return ok(undefined);
  if (!existing.spawnError?.includes("ENOENT")) {
    return err(domainError("git.invalid", "Установленный Git не отвечает. Проверьте команду git --version."));
  }

  const asset = resolvePortableGitAsset(arch);
  const parent = path.join(paths.homeDir, ".local", "share", "marathon-setup");
  const dest = path.join(parent, asset.filename.replace(/\.7z\.exe$/, ""));
  const cmd = path.join(dest, "cmd");
  if (!fs.existsSync(dest)) {
    report({ step: "git", message: "Скачиваю и проверяю Git для Windows…", percent: 6 });
    fs.mkdirSync(parent, { recursive: true });
    const stage = fs.mkdtempSync(path.join(parent, ".git-"));
    try {
      const exe = path.join(stage, asset.filename);
      const downloaded = await downloadAndVerifyAsset(asset, exe);
      if (!downloaded.ok) return downloaded;
      report({ step: "git", message: "Устанавливаю Git для текущего пользователя…", percent: 8 });
      const unpacked = path.join(stage, "unpacked");
      const result = await execCommand(exe, ["-y", `-o${unpacked}`], { timeoutMs: 600_000 });
      if (result.code !== 0 || !fs.existsSync(path.join(unpacked, "cmd", "git.exe"))) {
        const reason = result.timedOut ? "Истекли 10 минут ожидания." : result.spawnError ?? result.stderr.trim();
        return err(domainError("git.extract_failed", `Не удалось распаковать Git для Windows. ${reason}`));
      }
      fs.renameSync(unpacked, dest);
    } finally {
      fs.rmSync(stage, { recursive: true, force: true });
    }
  }
  await ensureLocalBinInPath(cmd, "win32");
  const check = await execCommand("git.exe", ["--version"], { timeoutMs: 10_000 });
  if (check.code !== 0 || !check.stdout.startsWith("git version ")) {
    return err(domainError("git.unavailable", "После установки Git недоступен в PATH. Проверьте настройки Windows."));
  }
  return ok(undefined);
}

export async function ensurePosixGit(
  paths: InstallPaths,
  platform: PosixPlatform,
  arch: SupportedArch,
  report: ProgressReporter,
  searchPath = process.env["PATH"] ?? "",
): Promise<Result<string | undefined>> {
  const existing = await probePosixGit(platform, paths.localBinDir, searchPath);
  if (!existing.ok) return existing;
  if (existing.value) return ok(existing.value.gitBinDir);

  const asset = resolveDugiteAsset(platform, arch);
  const parent = path.join(paths.homeDir, ".local", "share", "marathon-setup");
  const dest = path.join(parent, asset.filename.replace(/\.tar\.gz$/, ""));
  const bin = path.join(dest, "shim");
  const script = path.join(bin, "git");
  const link = path.join(paths.localBinDir, "git");
  if (fs.lstatSync(link, { throwIfNoEntry: false })) {
    return err(domainError("git.conflict", `Путь ${link} занят. Проверьте существующую ссылку на Git.`));
  }
  const content = buildGitScript(dest, platform);
  if (!fs.existsSync(dest)) {
    report({ step: "git", message: "Скачиваю и проверяю Git из GitHub Desktop…", percent: 6 });
    fs.mkdirSync(parent, { recursive: true });
    const stage = fs.mkdtempSync(path.join(parent, ".git-"));
    try {
      const archive = path.join(stage, asset.filename);
      const downloaded = await downloadAndVerifyAsset(asset, archive);
      if (!downloaded.ok) return downloaded;
      report({ step: "git", message: "Устанавливаю Git для текущего пользователя…", percent: 8 });
      const unpacked = path.join(stage, "unpacked");
      const extracted = await extractArchive(archive, unpacked, asset.archiveKind, platform);
      if (!extracted.ok) return extracted;
      fs.mkdirSync(path.join(unpacked, "shim"));
      fs.writeFileSync(path.join(unpacked, "shim", "git"), content, { mode: 0o755 });
      fs.renameSync(unpacked, dest);
    } finally {
      fs.rmSync(stage, { recursive: true, force: true });
    }
  }
  if (!fs.existsSync(script) || fs.readFileSync(script, "utf8") !== content) {
    return err(domainError("git.conflict", `Проверьте содержимое ${dest}. Папка уже занята.`));
  }
  const check = await execCommand(script, ["--version"], { timeoutMs: 10_000 });
  if (check.code !== 0 || check.stdout.trim() !== "git version 2.56.1") {
    return err(domainError("git.unavailable", `Не удалось запустить Git 2.56.1. ${check.spawnError ?? check.stderr.trim()}`));
  }
  fs.mkdirSync(paths.localBinDir, { recursive: true });
  fs.symlinkSync(script, link);
  return ok(fs.realpathSync(bin));
}

export async function ensureLanguagePlugin(bb: BbPluginApi, homeDir: string): Promise<Result<void>> {
  const { plugins } = await bb.sdk.plugins.list();
  const current = plugins.find((p) => p.id === LANGUAGE_PLUGIN_ID);
  const parent = path.join(homeDir, ".local", "share", "marathon-setup");
  const target = path.join(parent, `interface-language-${LANGUAGE_VERSION}`);
  const source = `path:${target}`;
  if (current && current.source !== source && !current.source.startsWith("git:https://github.com/arzner/bb-plugin-i18n.git@")) {
    return err(domainError("i18n.conflict", "Идентификатор i18n занят другим плагином. Проверьте его в разделе Plugins."));
  }

  if (!current) {
    const wizard = plugins.find((p) => p.id === bb.pluginId);
    if (!wizard) return err(domainError("i18n.source", "BB не нашёл папку Marathon Setup."));
    const bundled = path.join(wizard.rootDir, "vendor", "interface-language");
    // The registered plugin must outlive both this wizard and its npm cache.
    if (!fs.existsSync(target)) {
      fs.mkdirSync(parent, { recursive: true });
      const stage = fs.mkdtempSync(path.join(parent, ".language-"));
      try {
        fs.cpSync(bundled, stage, { recursive: true });
        fs.renameSync(stage, target);
      } finally {
        fs.rmSync(stage, { force: true, recursive: true });
      }
    }
    for (const file of ["package.json", "app.js", "server.js"]) {
      if (computeFileSha256(path.join(target, file)) !== computeFileSha256(path.join(bundled, file))) {
        return err(domainError("i18n.integrity", "Файлы Interface Language отличаются от поставки мастера. Проверьте папку " + target));
      }
    }
  }
  let plugin = current ?? await bb.sdk.plugins.install({ source });
  if (plugin.id !== LANGUAGE_PLUGIN_ID) {
    return err(domainError("i18n.unexpected", "BB установил плагин с неожиданным идентификатором."));
  }
  if (!plugin.enabled) plugin = await bb.sdk.plugins.enable({ pluginId: LANGUAGE_PLUGIN_ID });
  if (!plugin.enabled || plugin.status !== "running" || !plugin.app.bundle?.compatible) {
    return err(domainError("i18n.unavailable", `Не удалось включить Interface Language. ${plugin.statusDetail ?? plugin.status}`));
  }
  return ok(undefined);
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
    const out = `${check.stdout}\n${check.stderr}`;
    if (!check.spawnError && !check.timedOut && check.code === 0 && isExactPinnedOpencodeVersion(out)) {
      report({ step: "opencode", message: "OpenCode v2.5.1 уже установлен", percent: 22 });
      return ok(paths.opencodeBin);
    }
  }

  const asset = resolveOpencodeAsset({ platform, arch });
  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), "bb-opencode-"));
  try {
    const archivePath = path.join(stageDir, asset.filename);
    report({
      step: "opencode",
      message: `Скачиваю и проверяю SHA-256 OpenCode (${asset.filename})...`,
      percent: 12,
    });
    const dl = await downloadAndVerifyAsset(asset, archivePath);
    if (!dl.ok) return dl;

    report({ step: "opencode", message: "Распаковываю OpenCode...", percent: 20 });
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
      report({ step: "codex", message: "OS-песочница Codex уже установлена", percent: 50 });
      return ok(paths.codexBin);
    }
  }

  const asset = resolveCodexAsset({ platform, arch });
  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), "bb-codex-"));
  try {
    const archivePath = path.join(stageDir, asset.filename);
    report({
      step: "codex",
      message: `Скачиваю и проверяю SHA-256 OS-песочницы (${asset.filename})...`,
      percent: 34,
    });
    const dl = await downloadAndVerifyAsset(asset, archivePath);
    if (!dl.ok) return dl;

    report({ step: "codex", message: "Распаковываю OS-песочницу...", percent: 48 });
    const unpackDir = path.join(stageDir, "unpacked");
    const ex = await extractArchive(archivePath, unpackDir, asset.archiveKind, platform);
    if (!ex.ok) return ex;

    fs.mkdirSync(path.dirname(paths.codexBin), { recursive: true });

    if (platform === "win32") {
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

/**
 * Authoritative post-install verification: proves real OS sandbox enforcement
 * (write inside succeeds, write outside fails) and confirms BB provider + Personal exist.
 */
export async function verifyInstalledStack(
  bb: BbPluginApi,
  paths: InstallPaths,
  platform: SupportedPlatform,
  gitBinDir?: string,
): Promise<Result<void>> {
  fs.mkdirSync(paths.sandboxRootDir, { recursive: true });
  const probeRoot = fs.mkdtempSync(path.join(paths.sandboxRootDir, ".verify-probe-"));
  const probeWs = path.join(probeRoot, "ws");
  fs.mkdirSync(probeWs, { recursive: true });

  try {
    const insideFile = path.join(probeWs, "inside.txt");
    const outsideFile = path.join(probeRoot, "outside.txt");
    const env = { ...process.env, CODEX_HOME: paths.codexHomeDir };

    if (platform !== "win32") {
      const git = await execCommand(paths.codexBin, [
        "sandbox", "-P", "ws", "-C", probeWs, "--", ...buildShellArgs("git --version", gitBinDir),
      ], { cwd: probeWs, env, timeoutMs: 25_000 });
      if (git.code !== 0 || !/^git version /m.test(git.stdout)) {
        return err(domainError("verify.git", `Git недоступен из песочницы OpenCode. ${git.spawnError ?? git.stderr.trim()}`));
      }
    }

    // 1. Write inside temp workspace MUST succeed
    const writeInArgs =
      platform === "win32"
        ? ["sandbox", "-P", "ws", "-C", probeWs, "--", "cmd.exe", "/c", `echo ok > "${insideFile}"`]
        : ["sandbox", "-P", "ws", "-C", probeWs, "--", "/bin/sh", "-c", `echo ok > "${insideFile}"`];
    const inRes = await execCommand(paths.codexBin, writeInArgs, { cwd: probeWs, env, timeoutMs: 25_000 });
    if (inRes.code !== 0 || !fs.existsSync(insideFile)) {
      return err(
        domainError(
          "verify.sandbox_write_inside_failed",
          `OS sandbox smoke test failed to write inside workspace: ${inRes.stderr.trim() || `exit ${inRes.code}`}`,
        ),
      );
    }

    // 2. Write outside temp workspace MUST be blocked by OS
    const writeOutArgs =
      platform === "win32"
        ? ["sandbox", "-P", "ws", "-C", probeWs, "--", "cmd.exe", "/c", `echo bad > "${outsideFile}"`]
        : ["sandbox", "-P", "ws", "-C", probeWs, "--", "/bin/sh", "-c", `echo bad > "${outsideFile}"`];
    const outRes = await execCommand(paths.codexBin, writeOutArgs, { cwd: probeWs, env, timeoutMs: 25_000 });
    if (outRes.code === 0 || fs.existsSync(outsideFile)) {
      return err(
        domainError(
          "verify.sandbox_write_outside_not_blocked",
          "OS sandbox verification failed: write outside workspace was NOT blocked.",
        ),
      );
    }

    // 3. Verify launcher & fs-helper run under BUN_BE_BUN=1 with trusted --config=<path> --no-env-file
    const helperProbe = await execCommand(
      paths.opencodeBin,
      [`--config=${paths.trustedBunfigPath}`, "--no-env-file", "-e", "console.log('HELPER_OK')"],
      {
        cwd: probeWs,
        env: { ...process.env, BUN_BE_BUN: "1" },
        timeoutMs: 15_000,
      },
    );
    if (helperProbe.code !== 0 || !helperProbe.stdout.includes("HELPER_OK")) {
      return err(
        domainError(
          "verify.bun_runtime_failed",
          `OpenCode embedded Bun runtime check failed: ${helperProbe.stderr.trim() || `exit ${helperProbe.code}`}`,
        ),
      );
    }

    // 4. Verify Personal workspace exists
    const projects = await bb.sdk.projects.list({ includePersonal: true });
    if (!projects.some((p) => p.kind === "personal")) {
      return err(
        domainError(
          "verify.personal_project_missing",
          "Personal project not found in BB (ensure Personal Workspace plugin is enabled).",
        ),
      );
    }

    return ok(undefined);
  } finally {
    fs.rmSync(probeRoot, { recursive: true, force: true });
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
  const paths = resolveInstallPaths(os.homedir(), platform, process.env);

  let gitBinDir: string | undefined;
  if (platform === "win32") {
    const git = await ensureWindowsGit(paths, arch, report);
    if (!git.ok) return git;
  } else {
    const git = await ensurePosixGit(paths, platform, arch, report);
    if (!git.ok) return git;
    gitBinDir = git.value;
  }

  report({ step: "language", message: "Подключаю русский интерфейс BB (Interface Language)…", percent: 10 });
  const language = await ensureLanguagePlugin(bb, paths.homeDir);
  if (!language.ok) return language;

  // 1. Install pinned OpenCode v2.5.1 + PATH
  const ocRes = await installOpencodeBinary(
    paths,
    platform,
    arch,
    Boolean(input.forceReinstall),
    report,
  );
  if (!ocRes.ok) return ocRes;
  await ensureLocalBinInPath(paths.localBinDir, platform);

  // 2. Install pinned Codex rust-v0.178.0 sandbox binary
  const codexRes = await installCodexBinary(
    paths,
    platform,
    arch,
    Boolean(input.forceReinstall),
    report,
  );
  if (!codexRes.ok) return codexRes;

  // 3. Configure BB machine environment (API key + OPENCODE_CONFIG_PROJECT_DISABLE=1)
  report({ step: "env", message: "Настраиваю переменные окружения BB...", percent: 58 });
  await bb.sdk.system.setMachineEnvironmentVariable({
    name: "OPENCODE_CONFIG_PROJECT_DISABLE",
    value: "1",
    note: "Disable untrusted project-local OpenCode configs/plugins (Marathon Setup)",
  });

  let apiKeySaved = false;
  const trimmedKey = input.apiKey?.trim() ?? "";
  if (trimmedKey.length > 0) {
    await bb.sdk.system.setMachineEnvironmentVariable({
      name: "OPENCODE_API_KEY",
      value: trimmedKey,
      note: "OpenCode Go (Marathon Setup)",
    });
    apiKeySaved = true;
  } else {
    const envList = await bb.sdk.system.machineEnvironment();
    apiKeySaved = envList.variables.some((v) => v.name === "OPENCODE_API_KEY");
  }

  // 4. Write sandbox configs + bundled guard plugin, fs-helper, launcher, trusted bunfig, empty reviewer-cwd
  report({
    step: "configs",
    message: "Устанавливаю guard-плагин, launcher и конфиги песочницы...",
    percent: 68,
  });
  fs.mkdirSync(paths.codexHomeDir, { recursive: true });
  fs.mkdirSync(paths.guardPluginDir, { recursive: true });
  fs.mkdirSync(paths.reviewerEmptyDir, { recursive: true });
  fs.mkdirSync(paths.opencodeConfigDir, { recursive: true });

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

  const fileMode = platform === "win32" ? undefined : 0o600;
  fs.writeFileSync(paths.trustedBunfigPath, buildTrustedBunfigToml(), {
    encoding: "utf8",
    mode: fileMode,
  });
  fs.writeFileSync(paths.guardPluginPackageJsonPath, buildGuardPluginPackageJson(), "utf8");
  fs.writeFileSync(paths.guardPluginEntryPath, RUNTIME_ARTIFACTS.guardPlugin.code, "utf8");
  fs.writeFileSync(paths.fsHelperPath, RUNTIME_ARTIFACTS.fsHelper.code, "utf8");
  fs.writeFileSync(paths.launcherPath, RUNTIME_ARTIFACTS.launcher.code, "utf8");

  const defaultModel = apiKeySaved ? DEFAULT_GO_MODEL : DEFAULT_FREE_MODEL;
  const reviewerModel = apiKeySaved ? GO_MODEL_REF : FREE_MODEL_REF;
  const codexBinSha256 = computeFileSha256(paths.codexBin);

  fs.writeFileSync(
    paths.guardConfigPath,
    buildGuardConfigJson({
      version: 2,
      gitBinDir,
      opencodeBin: paths.opencodeBin,
      codexBin: paths.codexBin,
      codexBinSha256,
      codexHome: paths.codexHomeDir,
      profile: "ws",
      fsHelperPath: paths.fsHelperPath,
      fsHelperSha256: RUNTIME_ARTIFACTS.fsHelper.sha256,
      guardPluginDir: paths.guardPluginDir,
      guardPluginEntryPath: paths.guardPluginEntryPath,
      guardPluginSha256: RUNTIME_ARTIFACTS.guardPlugin.sha256,
      trustedBunfigPath: paths.trustedBunfigPath,
      reviewerEmptyDir: paths.reviewerEmptyDir,
      opencodeConfigDir: paths.opencodeConfigDir,
      logPath: paths.guardLogPath,
      reviewerModel,
    }),
    { encoding: "utf8", mode: fileMode },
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

  // 5. Enable curated marathon BB builtin plugins
  report({
    step: "bb_plugins",
    message: "Включаю рекомендованные плагины BB для марафона...",
    percent: 78,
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
      await bb.sdk.plugins.enable({ pluginId });
    }
    enabledPlugins.push(pluginId);
  }

  // 6. Configure provider-acp guarded opencode launcher + set default provider (fail visibly on error)
  report({
    step: "bb_defaults",
    message: "Подключаю защищённый launcher OpenCode в BB...",
    percent: 86,
  });
  const acpSettings = await bb.sdk.plugins.getSettings({ pluginId: "provider-acp" });
  const existingCustomAgents = (acpSettings.values as Record<string, unknown> | undefined)?.[
    "customAgents"
  ];
  const mergedAgents = mergeProviderAcpCustomAgents(
    typeof existingCustomAgents === "string" ? existingCustomAgents : undefined,
    paths,
  );
  if (!mergedAgents.ok) return mergedAgents;

  await bb.sdk.plugins.updateSettings({
    pluginId: "provider-acp",
    values: { customAgents: mergedAgents.value },
  });

  await bb.sdk.providers.setEnabled({ providerId: "acp-opencode", enabled: true });

  const sysCfg = await bb.sdk.system.config();
  const currentOrder = sysCfg.generalSettings.providerOrder.filter(
    (id) => id !== "acp-opencode",
  );
  await bb.sdk.system.updateGeneralSettings({
    ...sysCfg.generalSettings,
    defaultProviderId: "acp-opencode",
    providerOrder: ["acp-opencode", ...currentOrder],
  });

  // 7. Authoritative post-install verification
  report({
    step: "verify",
    message: "Проверяю реальную работу OS-песочницы и окружения...",
    percent: 94,
  });
  const verifyRes = await verifyInstalledStack(bb, paths, platform, gitBinDir);
  if (!verifyRes.ok) return verifyRes;

  report({ step: "done", message: "Готово! Всё установлено, настроено и проверено.", percent: 100 });
  return ok({
    opencodeBin: paths.opencodeBin,
    codexBin: paths.codexBin,
    defaultModel,
    enabledPlugins,
    skippedPlugins,
    apiKeySaved,
    verified: true,
  });
}

export async function enableWindowsElevatedSandbox(
  bb: BbPluginApi,
): Promise<Result<{ readonly mode: "elevated"; readonly detail: string }>> {
  if (process.platform !== "win32") {
    return err(
      domainError(
        "windows_elevated.not_windows",
        "Elevated Windows sandbox mode is only applicable on Windows.",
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

  const paths = resolveInstallPaths(os.homedir(), "win32", process.env);
  if (!fs.existsSync(paths.codexBin)) {
    return err(
      domainError("windows_elevated.codex_missing", "Сначала выполните основную установку."),
    );
  }

  const previousToml = fs.existsSync(paths.codexConfigPath)
    ? fs.readFileSync(paths.codexConfigPath, "utf8")
    : null;
  const rollback = () => {
    if (previousToml !== null) {
      fs.writeFileSync(paths.codexConfigPath, previousToml, "utf8");
    }
  };

  // Step 1: Unsandboxed HTTP control probe BEFORE elevating (distinguishes offline/proxy from sandbox block)
  const control = await execCommand(
    "curl.exe",
    ["--noproxy", "*", "-sS", "--max-time", "4", "-w", "\nHTTP_CODE=%{http_code}\n", "-o", "NUL", "http://1.1.1.1"],
    { timeoutMs: 8_000 },
  );
  if (control.code !== 0 || !/HTTP_CODE=[23]\d\d/.test(control.stdout)) {
    return err(
      domainError(
        "windows_elevated.control_inconclusive",
        "Прямой контрольный HTTP-запрос (http://1.1.1.1) не прошёл (нет сети или корпоративный прокси). Невозможно достоверно проверить сетевую изоляцию elevated — оставлена базовая защита unelevated.",
      ),
    );
  }

  const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), "bb-elev-probe-"));
  const resultFile = path.join(probeDir, "result.txt");

  try {
    fs.mkdirSync(paths.codexHomeDir, { recursive: true });
    fs.writeFileSync(
      paths.codexConfigPath,
      buildCodexSandboxConfigToml("win32", "elevated"),
      "utf8",
    );

    const escapePs = (v: string) => v.replace(/'/g, "''");
    const innerScript = [
      `$env:CODEX_HOME = '${escapePs(paths.codexHomeDir)}'`,
      `$out = & '${escapePs(paths.codexBin)}' sandbox -P ws -C '${escapePs(probeDir)}' -- cmd.exe /c echo ELEVATED_OK 2>&1`,
      `$code = $LASTEXITCODE`,
      `Set-Content -Path '${escapePs(resultFile)}' -Value ("EXIT=$code\`n" + ($out -join "\`n")) -Encoding UTF8`,
      `exit $code`,
    ].join("; ");
    const innerEncoded = Buffer.from(innerScript, "utf16le").toString("base64");

    if (admin.isCurrentlyElevated) {
      const direct = await execCommand(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", innerEncoded],
        { timeoutMs: 120_000 },
      );
      if (direct.spawnError || direct.timedOut || direct.code !== 0) {
        const diag = fs.existsSync(resultFile) ? fs.readFileSync(resultFile, "utf8").trim() : "";
        rollback();
        return err(
          domainError(
            "windows_elevated.setup_failed",
            `Не удалось инициализировать elevated-режим: ${diag || direct.stderr.trim() || `exit ${direct.code}`}`,
          ),
        );
      }
    } else {
      const outerScript = `$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','${innerEncoded}' -Verb RunAs -PassThru -Wait; exit $p.ExitCode`;
      const outerEncoded = Buffer.from(outerScript, "utf16le").toString("base64");
      const launch = await execCommand(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", outerEncoded],
        { timeoutMs: 120_000 },
      );
      if (launch.spawnError || launch.timedOut || launch.code !== 0) {
        const diag = fs.existsSync(resultFile) ? fs.readFileSync(resultFile, "utf8").trim() : "";
        const msg = `${launch.stderr} ${launch.stdout} ${diag}`.trim();
        const cancelled = /canceled by the user|отменена пользователем|1223/i.test(msg);
        rollback();
        return err(
          domainError(
            cancelled ? "windows_elevated.uac_cancelled" : "windows_elevated.setup_failed",
            cancelled
              ? "Окно UAC было отменено. Осталась базовая защита (unelevated)."
              : `Не удалось настроить elevated-режим: ${msg || `exit ${launch.code}`}`,
          ),
        );
      }
    }

    // Step 2: Verify sandboxed execution works from normal (non-elevated) process
    const execCheck = await execCommand(
      paths.codexBin,
      ["sandbox", "-P", "ws", "-C", probeDir, "--", "cmd.exe", "/c", "echo", "VERIFY_OK"],
      {
        env: { ...process.env, CODEX_HOME: paths.codexHomeDir },
        timeoutMs: 30_000,
      },
    );
    if (execCheck.code !== 0 || !execCheck.stdout.includes("VERIFY_OK")) {
      rollback();
      return err(
        domainError(
          "windows_elevated.verify_failed",
          `Проверка elevated-песочницы не прошла: ${execCheck.stderr.trim() || `exit ${execCheck.code}`}`,
        ),
      );
    }

    // Step 3: Verify sandboxed outbound HTTP probe fails with CURLE_COULDNT_CONNECT (exit 7)
    const netCheck = await execCommand(
      paths.codexBin,
      [
        "sandbox",
        "-P",
        "ws",
        "-C",
        probeDir,
        "--",
        "curl.exe",
        "--noproxy",
        "*",
        "-sS",
        "--max-time",
        "4",
        "-o",
        "NUL",
        "http://1.1.1.1",
      ],
      {
        env: { ...process.env, CODEX_HOME: paths.codexHomeDir },
        timeoutMs: 15_000,
      },
    );
    if (netCheck.code !== 7) {
      rollback();
      return err(
        domainError(
          "windows_elevated.inconclusive",
          `Сетевая проба в elevated-песочнице дала неожиданный код ${String(netCheck.code)} вместо 7 (CURLE_COULDNT_CONNECT). Откатил обратно в unelevated.`,
        ),
      );
    }

    const detail =
      "Режим elevated включён: исходящая HTTP-проба из песочницы отклонена (код 7), тогда как прямой контрольный запрос на хосте прошёл успешно.";
    bb.log.info(detail);
    return ok({ mode: "elevated", detail });
  } catch (cause) {
    rollback();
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
  const personal = projects.find((project) => project.kind === "personal");

  if (!personal) {
    return err(
      domainError(
        "welcome_chat.no_personal_project",
        "Не найден проект Personal в BB. Включите плагин Personal Workspace и повторите.",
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
    permissionMode: "accept-edits",
    title: "Добро пожаловать на марафон",
    prompt: buildWelcomePrompt({ hasApiKey, model }),
  });

  return ok({ threadId: thread.id });
}
