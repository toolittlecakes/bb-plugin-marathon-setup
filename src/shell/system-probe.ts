import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { LANGUAGE_PLUGIN_ID, MARATHON_BUILTIN_PLUGINS, type GuardConfigFile } from "../core/configs";
import {
  detectWindowsSandboxModeFromToml,
  isExactPinnedOpencodeVersion,
  parseWindowsAdminEligibility,
  resolveInstallPaths,
  resolvePlatformTarget,
  type SupportedArch,
  type SupportedPlatform,
  type WindowsSandboxMode,
} from "../core/platform";
import { execCommand } from "./exec";
import { probePosixGit } from "./git";

export interface SetupStatusSnapshot {
  readonly supported: boolean;
  readonly unsupportedReason: string | null;
  readonly platform: SupportedPlatform | string;
  readonly arch: SupportedArch | string;
  readonly remoteHostWarning: string | null;
  readonly gitVersion: string | null;
  readonly opencode: {
    readonly installed: boolean;
    readonly exactVersionMatch: boolean;
    readonly version: string | null;
    readonly binaryPath: string | null;
  };
  readonly codexSandbox: {
    readonly installed: boolean;
    readonly version: string | null;
    readonly binaryPath: string | null;
    readonly configured: boolean;
    readonly windowsMode: WindowsSandboxMode | null;
    readonly windowsCanElevate: boolean;
    readonly windowsIsElevated: boolean;
  };
  readonly guardPlugin: {
    readonly installed: boolean;
    readonly integrityOk: boolean;
    readonly launcherConfigured: boolean;
    readonly path: string | null;
  };
  readonly bb: {
    readonly languagePluginRunning: boolean;
    readonly hasOpencodeApiKey: boolean;
    readonly hasProjectConfigDisable: boolean;
    readonly acpOpencodeAvailable: boolean;
    readonly defaultProviderIsOpencode: boolean;
    readonly personalProjectFound: boolean;
    readonly marathonPluginsEnabled: number;
    readonly marathonPluginsTotal: number;
    readonly missingPluginIds: readonly string[];
  };
  readonly readyForChat: boolean;
}

function sha256File(filePath: string): string {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

async function probeBinaryVersion(
  binPath: string,
): Promise<{ readonly ok: boolean; readonly version: string | null }> {
  const res = await execCommand(binPath, ["--version"], { timeoutMs: 10_000 });
  if (res.spawnError || res.timedOut || res.code !== 0) {
    return { ok: false, version: null };
  }
  const firstLine = `${res.stdout}\n${res.stderr}`
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  return { ok: true, version: firstLine ?? null };
}

export async function probeWindowsAdmin(): Promise<{
  readonly inAdministratorsGroup: boolean;
  readonly isCurrentlyElevated: boolean;
}> {
  if (process.platform !== "win32") {
    return { inAdministratorsGroup: false, isCurrentlyElevated: false };
  }
  const res = await execCommand("whoami.exe", ["/groups"], { timeoutMs: 8_000 });
  if (res.spawnError || res.timedOut || res.code !== 0) {
    return { inAdministratorsGroup: false, isCurrentlyElevated: false };
  }
  return parseWindowsAdminEligibility(res.stdout);
}

function checkGuardIntegrity(guardConfigPath: string, launcherPath: string, bunfigPath: string): boolean {
  if (
    !fs.existsSync(guardConfigPath) ||
    !fs.existsSync(launcherPath) ||
    !fs.existsSync(bunfigPath)
  ) {
    return false;
  }
  try {
    const cfg = JSON.parse(fs.readFileSync(guardConfigPath, "utf8")) as Partial<GuardConfigFile>;
    if (
      cfg.version !== 2 ||
      !cfg.codexBin ||
      !cfg.codexBinSha256 ||
      !cfg.guardPluginEntryPath ||
      !cfg.guardPluginSha256 ||
      !cfg.fsHelperPath ||
      !cfg.fsHelperSha256
    ) {
      return false;
    }
    if (!fs.existsSync(cfg.codexBin) || sha256File(cfg.codexBin) !== cfg.codexBinSha256) {
      return false;
    }
    if (
      !fs.existsSync(cfg.guardPluginEntryPath) ||
      sha256File(cfg.guardPluginEntryPath) !== cfg.guardPluginSha256
    ) {
      return false;
    }
    if (!fs.existsSync(cfg.fsHelperPath) || sha256File(cfg.fsHelperPath) !== cfg.fsHelperSha256) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export async function probeSetupStatus(
  bb: BbPluginApi,
): Promise<SetupStatusSnapshot> {
  const targetResult = resolvePlatformTarget(process.platform, process.arch);
  if (!targetResult.ok) {
    return {
      supported: false,
      unsupportedReason: targetResult.error.message,
      platform: process.platform,
      arch: process.arch,
      remoteHostWarning: null,
      gitVersion: null,
      opencode: { installed: false, exactVersionMatch: false, version: null, binaryPath: null },
      codexSandbox: {
        installed: false,
        version: null,
        binaryPath: null,
        configured: false,
        windowsMode: null,
        windowsCanElevate: false,
        windowsIsElevated: false,
      },
      guardPlugin: { installed: false, integrityOk: false, launcherConfigured: false, path: null },
      bb: {
        languagePluginRunning: false,
        hasOpencodeApiKey: false,
        hasProjectConfigDisable: false,
        acpOpencodeAvailable: false,
        defaultProviderIsOpencode: false,
        personalProjectFound: false,
        marathonPluginsEnabled: 0,
        marathonPluginsTotal: MARATHON_BUILTIN_PLUGINS.length,
        missingPluginIds: [...MARATHON_BUILTIN_PLUGINS],
      },
      readyForChat: false,
    };
  }

  const target = targetResult.value;
  const paths = resolveInstallPaths(os.homedir(), target.platform, process.env);
  let gitVersion: string | null = null;
  if (target.platform === "win32") {
    gitVersion = (await probeBinaryVersion("git.exe")).version;
  } else {
    const git = await probePosixGit(target.platform, paths.localBinDir);
    if (git.ok) gitVersion = git.value?.version ?? null;
    else bb.log.warn(git.error.message);
  }

  let opencodePath: string | null = null;
  let opencodeVersion: string | null = null;
  if (fs.existsSync(paths.opencodeBin)) {
    const v = await probeBinaryVersion(paths.opencodeBin);
    if (v.ok) {
      opencodePath = paths.opencodeBin;
      opencodeVersion = v.version;
    }
  }
  const exactVersionMatch = isExactPinnedOpencodeVersion(opencodeVersion);

  let codexPath: string | null = null;
  let codexVersion: string | null = null;
  if (fs.existsSync(paths.codexBin)) {
    const v = await probeBinaryVersion(paths.codexBin);
    if (v.ok) {
      codexPath = paths.codexBin;
      codexVersion = v.version;
    }
  }

  const codexToml = fs.existsSync(paths.codexConfigPath)
    ? fs.readFileSync(paths.codexConfigPath, "utf8")
    : null;
  const windowsMode =
    target.platform === "win32"
      ? detectWindowsSandboxModeFromToml(codexToml)
      : null;
  const windowsAdmin = await probeWindowsAdmin();
  const guardInstalled =
    fs.existsSync(paths.guardPluginEntryPath) && fs.existsSync(paths.guardConfigPath);
  const integrityOk = checkGuardIntegrity(
    paths.guardConfigPath,
    paths.launcherPath,
    paths.trustedBunfigPath,
  );

  let hasOpencodeApiKey = false;
  let hasProjectConfigDisable = false;
  try {
    const envList = await bb.sdk.system.machineEnvironment();
    hasOpencodeApiKey = envList.variables.some((v) => v.name === "OPENCODE_API_KEY");
    hasProjectConfigDisable = envList.variables.some(
      (v) => v.name === "OPENCODE_CONFIG_PROJECT_DISABLE",
    );
  } catch (cause) {
    bb.log.warn(`machineEnvironment probe failed: ${String(cause)}`);
  }

  let defaultProviderIsOpencode = false;
  let remoteHostWarning: string | null = null;
  try {
    const cfg = await bb.sdk.system.config();
    defaultProviderIsOpencode = cfg.generalSettings.defaultProviderId === "acp-opencode";
    const primaryHostId = (cfg as { primaryHostId?: string | null }).primaryHostId;
    if (primaryHostId === null) {
      remoteHostWarning =
        "Сервер BB не привязан к локальному хосту — установка применяется к машине, на которой запущен сервер BB.";
    }
  } catch (cause) {
    bb.log.warn(`system.config probe failed: ${String(cause)}`);
  }

  let launcherConfigured = false;
  try {
    const acpSettings = await bb.sdk.plugins.getSettings({ pluginId: "provider-acp" });
    const rawAgents = (acpSettings.values as Record<string, unknown> | undefined)?.["customAgents"];
    if (typeof rawAgents === "string" && rawAgents.trim().length > 0) {
      const parsed: unknown = JSON.parse(rawAgents);
      if (Array.isArray(parsed)) {
        launcherConfigured = parsed.some(
          (entry) =>
            Boolean(entry) &&
            typeof entry === "object" &&
            (entry as Record<string, unknown>)["id"] === "opencode" &&
            Array.isArray((entry as Record<string, unknown>)["args"]) &&
            ((entry as Record<string, unknown>)["args"] as unknown[]).includes(paths.launcherPath),
        );
      }
    }
  } catch (cause) {
    bb.log.warn(`provider-acp settings probe failed: ${String(cause)}`);
  }

  let acpOpencodeAvailable = false;
  try {
    const providers = await bb.sdk.providers.list();
    acpOpencodeAvailable = providers.some(
      (provider) => provider.id === "acp-opencode" && provider.available,
    );
  } catch (cause) {
    bb.log.warn(`providers.list probe failed: ${String(cause)}`);
  }

  let personalProjectFound = false;
  try {
    const projects = await bb.sdk.projects.list({ includePersonal: true });
    personalProjectFound = projects.some((p) => p.kind === "personal");
  } catch (cause) {
    bb.log.warn(`projects.list probe failed: ${String(cause)}`);
  }

  const missingPluginIds: string[] = [];
  let languagePluginRunning = false;
  let marathonPluginsEnabled = 0;
  let marathonPluginsTotal: number = MARATHON_BUILTIN_PLUGINS.length;
  try {
    const pluginList = await bb.sdk.plugins.list();
    languagePluginRunning = pluginList.plugins.some((entry) =>
      entry.id === LANGUAGE_PLUGIN_ID && entry.enabled && entry.status === "running" && entry.app.bundle?.compatible,
    );
    const enabledById = new Map(
      pluginList.plugins.map((entry) => [entry.id, entry.enabled]),
    );
    const availableIds = MARATHON_BUILTIN_PLUGINS.filter((id) => enabledById.has(id));
    marathonPluginsTotal = availableIds.length > 0 ? availableIds.length : MARATHON_BUILTIN_PLUGINS.length;
    for (const id of availableIds) {
      if (enabledById.get(id) === true) {
        marathonPluginsEnabled += 1;
      } else {
        missingPluginIds.push(id);
      }
    }
  } catch (cause) {
    bb.log.warn(`plugins.list probe failed: ${String(cause)}`);
    missingPluginIds.push(...MARATHON_BUILTIN_PLUGINS);
  }

  const readyForChat =
    gitVersion !== null &&
    languagePluginRunning &&
    exactVersionMatch &&
    codexPath !== null &&
    codexToml !== null &&
    guardInstalled &&
    integrityOk &&
    launcherConfigured &&
    hasProjectConfigDisable &&
    acpOpencodeAvailable &&
    defaultProviderIsOpencode &&
    personalProjectFound;

  return {
    supported: true,
    unsupportedReason: null,
    platform: target.platform,
    arch: target.arch,
    remoteHostWarning,
    gitVersion,
    opencode: {
      installed: opencodePath !== null,
      exactVersionMatch,
      version: opencodeVersion,
      binaryPath: opencodePath,
    },
    codexSandbox: {
      installed: codexPath !== null,
      version: codexVersion,
      binaryPath: codexPath,
      configured: codexToml !== null,
      windowsMode,
      windowsCanElevate: windowsAdmin.inAdministratorsGroup,
      windowsIsElevated: windowsAdmin.isCurrentlyElevated,
    },
    guardPlugin: {
      installed: guardInstalled,
      integrityOk,
      launcherConfigured,
      path: guardInstalled ? paths.guardPluginEntryPath : null,
    },
    bb: {
      languagePluginRunning,
      hasOpencodeApiKey,
      hasProjectConfigDisable,
      acpOpencodeAvailable,
      defaultProviderIsOpencode,
      personalProjectFound,
      marathonPluginsEnabled,
      marathonPluginsTotal,
      missingPluginIds,
    },
    readyForChat,
  };
}
