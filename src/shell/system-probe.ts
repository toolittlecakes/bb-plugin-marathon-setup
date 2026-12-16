import fs from "node:fs";
import os from "node:os";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { MARATHON_BUILTIN_PLUGINS } from "../core/configs";
import {
  detectWindowsSandboxModeFromToml,
  parseWindowsAdminEligibility,
  resolveInstallPaths,
  resolvePlatformTarget,
  type SupportedArch,
  type SupportedPlatform,
  type WindowsSandboxMode,
} from "../core/platform";
import { execCommand } from "./exec";

export interface SetupStatusSnapshot {
  readonly supported: boolean;
  readonly unsupportedReason: string | null;
  readonly platform: SupportedPlatform | string;
  readonly arch: SupportedArch | string;
  readonly opencode: {
    readonly installed: boolean;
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
    readonly path: string | null;
  };
  readonly bb: {
    readonly hasOpencodeApiKey: boolean;
    readonly acpOpencodeAvailable: boolean;
    readonly defaultProviderIsOpencode: boolean;
    readonly marathonPluginsEnabled: number;
    readonly marathonPluginsTotal: number;
    readonly missingPluginIds: readonly string[];
  };
  readonly readyForChat: boolean;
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
      opencode: { installed: false, version: null, binaryPath: null },
      codexSandbox: {
        installed: false,
        version: null,
        binaryPath: null,
        configured: false,
        windowsMode: null,
        windowsCanElevate: false,
        windowsIsElevated: false,
      },
      guardPlugin: { installed: false, path: null },
      bb: {
        hasOpencodeApiKey: false,
        acpOpencodeAvailable: false,
        defaultProviderIsOpencode: false,
        marathonPluginsEnabled: 0,
        marathonPluginsTotal: MARATHON_BUILTIN_PLUGINS.length,
        missingPluginIds: [...MARATHON_BUILTIN_PLUGINS],
      },
      readyForChat: false,
    };
  }

  const target = targetResult.value;
  const paths = resolveInstallPaths(os.homedir(), target.platform);

  // Check opencode at our managed path first, then PATH fallback
  let opencodePath: string | null = null;
  let opencodeVersion: string | null = null;
  if (fs.existsSync(paths.opencodeBin)) {
    const v = await probeBinaryVersion(paths.opencodeBin);
    if (v.ok) {
      opencodePath = paths.opencodeBin;
      opencodeVersion = v.version;
    }
  }
  if (!opencodePath) {
    const fallbackCmd = target.platform === "win32" ? "opencode.exe" : "opencode";
    const v = await probeBinaryVersion(fallbackCmd);
    if (v.ok) {
      opencodePath = fallbackCmd;
      opencodeVersion = v.version;
    }
  }

  // Check codex sandbox binary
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
    fs.existsSync(paths.guardPluginPath) && fs.existsSync(paths.guardConfigPath);

  // Check BB state via SDK (defensive against individual API errors)
  let hasOpencodeApiKey = false;
  try {
    const envList = await bb.sdk.system.machineEnvironment();
    hasOpencodeApiKey = envList.variables.some(
      (variable) => variable.name === "OPENCODE_API_KEY",
    );
  } catch (cause) {
    bb.log.warn(`machineEnvironment probe failed: ${String(cause)}`);
  }

  let defaultProviderIsOpencode = false;
  try {
    const cfg = await bb.sdk.system.config();
    defaultProviderIsOpencode = cfg.generalSettings.defaultProviderId === "acp-opencode";
  } catch (cause) {
    bb.log.warn(`system.config probe failed: ${String(cause)}`);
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

  const missingPluginIds: string[] = [];
  let marathonPluginsEnabled = 0;
  try {
    const pluginList = await bb.sdk.plugins.list();
    const enabledById = new Map(
      pluginList.plugins.map((entry) => [entry.id, entry.enabled]),
    );
    for (const id of MARATHON_BUILTIN_PLUGINS) {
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
    opencodePath !== null &&
    codexPath !== null &&
    codexToml !== null &&
    guardInstalled;

  return {
    supported: true,
    unsupportedReason: null,
    platform: target.platform,
    arch: target.arch,
    opencode: {
      installed: opencodePath !== null,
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
      path: guardInstalled ? paths.guardPluginPath : null,
    },
    bb: {
      hasOpencodeApiKey,
      acpOpencodeAvailable,
      defaultProviderIsOpencode,
      marathonPluginsEnabled,
      marathonPluginsTotal: MARATHON_BUILTIN_PLUGINS.length,
      missingPluginIds,
    },
    readyForChat,
  };
}
