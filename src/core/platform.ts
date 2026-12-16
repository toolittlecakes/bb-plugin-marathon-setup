import path from "node:path";
import { domainError, err, ok, type Result } from "./result";

export type SupportedPlatform = "win32" | "darwin" | "linux";
export type SupportedArch = "x64" | "arm64";
export type WindowsSandboxMode = "unelevated" | "elevated";

export const OPENCODE_RELEASE_TAG = "v2.5.1";
export const CODEX_RELEASE_TAG = "rust-v0.178.0";

export interface PlatformTarget {
  readonly platform: SupportedPlatform;
  readonly arch: SupportedArch;
}

export interface DownloadAsset {
  readonly url: string;
  readonly filename: string;
  readonly archiveKind: "zip" | "tar.gz";
}

export interface InstallPaths {
  readonly homeDir: string;
  readonly localBinDir: string;
  readonly opencodeBin: string;
  readonly sandboxRootDir: string;
  readonly codexDir: string;
  readonly codexBin: string;
  readonly codexSetupExe: string | null;
  readonly codexHomeDir: string;
  readonly codexConfigPath: string;
  readonly guardConfigPath: string;
  readonly guardLogPath: string;
  readonly opencodeConfigDir: string;
  readonly opencodeConfigPath: string;
  readonly opencodePluginsDir: string;
  readonly guardPluginPath: string;
  readonly opencodeAgentsMdPath: string;
}

export function resolvePlatformTarget(
  platform: string,
  arch: string,
): Result<PlatformTarget> {
  if (platform !== "win32" && platform !== "darwin" && platform !== "linux") {
    return err(
      domainError(
        "platform.unsupported_os",
        `Unsupported operating system: ${platform}. Supported: Windows, macOS, Linux.`,
        { platform, arch },
      ),
    );
  }
  if (arch !== "x64" && arch !== "arm64") {
    return err(
      domainError(
        "platform.unsupported_arch",
        `Unsupported CPU architecture: ${arch}. Supported: x64, arm64.`,
        { platform, arch },
      ),
    );
  }
  return ok({ platform, arch });
}

export function resolveOpencodeAsset(target: PlatformTarget): DownloadAsset {
  const base = `https://github.com/anomalyco/opencode/releases/download/${OPENCODE_RELEASE_TAG}`;
  if (target.platform === "win32") {
    const filename = `opencode-windows-${target.arch}.zip`;
    return { url: `${base}/${filename}`, filename, archiveKind: "zip" };
  }
  if (target.platform === "darwin") {
    const filename = `opencode-darwin-${target.arch}.zip`;
    return { url: `${base}/${filename}`, filename, archiveKind: "zip" };
  }
  const filename = `opencode-linux-${target.arch}.tar.gz`;
  return { url: `${base}/${filename}`, filename, archiveKind: "tar.gz" };
}

export function resolveCodexAsset(target: PlatformTarget): DownloadAsset {
  const base = `https://github.com/openai/codex/releases/download/${CODEX_RELEASE_TAG}`;
  const rustArch = target.arch === "arm64" ? "aarch64" : "x86_64";
  if (target.platform === "win32") {
    const filename = `codex-package-${rustArch}-pc-windows-msvc.tar.gz`;
    return { url: `${base}/${filename}`, filename, archiveKind: "tar.gz" };
  }
  if (target.platform === "darwin") {
    const filename = `codex-${rustArch}-apple-darwin.tar.gz`;
    return { url: `${base}/${filename}`, filename, archiveKind: "tar.gz" };
  }
  const filename = `codex-${rustArch}-unknown-linux-musl.tar.gz`;
  return { url: `${base}/${filename}`, filename, archiveKind: "tar.gz" };
}

export function resolveInstallPaths(
  homeDir: string,
  platform: SupportedPlatform,
): InstallPaths {
  const p = platform === "win32" ? path.win32 : path.posix;
  const localBinDir = p.join(homeDir, ".local", "bin");
  const opencodeBin = p.join(
    localBinDir,
    platform === "win32" ? "opencode.exe" : "opencode",
  );
  const sandboxRootDir = p.join(homeDir, ".bb-sandbox");
  const codexDir = p.join(sandboxRootDir, "codex");
  const codexBin = p.join(
    codexDir,
    "bin",
    platform === "win32" ? "codex.exe" : "codex",
  );
  const codexSetupExe =
    platform === "win32"
      ? p.join(codexDir, "codex-resources", "codex-windows-sandbox-setup.exe")
      : null;
  const codexHomeDir = p.join(sandboxRootDir, "codex-home");
  const codexConfigPath = p.join(codexHomeDir, "config.toml");
  const guardConfigPath = p.join(sandboxRootDir, "guard-config.json");
  const guardLogPath = p.join(sandboxRootDir, "guard-events.log");
  const opencodeConfigDir = p.join(homeDir, ".config", "opencode");
  const opencodeConfigPath = p.join(opencodeConfigDir, "opencode.jsonc");
  const opencodePluginsDir = p.join(opencodeConfigDir, "plugins");
  const guardPluginPath = p.join(opencodePluginsDir, "bb-sandbox-guard.js");
  const opencodeAgentsMdPath = p.join(opencodeConfigDir, "AGENTS.md");

  return {
    homeDir,
    localBinDir,
    opencodeBin,
    sandboxRootDir,
    codexDir,
    codexBin,
    codexSetupExe,
    codexHomeDir,
    codexConfigPath,
    guardConfigPath,
    guardLogPath,
    opencodeConfigDir,
    opencodeConfigPath,
    opencodePluginsDir,
    guardPluginPath,
    opencodeAgentsMdPath,
  };
}

/**
 * Checks `whoami /groups` output for the Windows local Administrators group SID (S-1-5-32-544).
 * Present both when already elevated and on a split-token UAC admin account (where clicking "Yes"
 * in UAC grants elevation without requiring separate IT admin credentials).
 */
export function parseWindowsAdminEligibility(whoamiGroupsOutput: string): {
  readonly inAdministratorsGroup: boolean;
  readonly isCurrentlyElevated: boolean;
} {
  const inAdministratorsGroup = /\bS-1-5-32-544\b/i.test(whoamiGroupsOutput);
  const isCurrentlyElevated = /\bS-1-16-12288\b/i.test(whoamiGroupsOutput);
  return { inAdministratorsGroup, isCurrentlyElevated };
}

export function mergePathEntries(
  currentPath: string,
  entryToPrepend: string,
  platform: SupportedPlatform,
): { readonly nextPath: string; readonly changed: boolean } {
  const sep = platform === "win32" ? ";" : ":";
  const normalize = (value: string) => {
    const trimmed = value.trim().replace(/[\\/]+$/, "");
    return platform === "win32" ? trimmed.toLowerCase() : trimmed;
  };
  const targetNorm = normalize(entryToPrepend);
  const parts = currentPath
    .split(sep)
    .map((segment) => segment.trim())
    .filter((segment) => segment.length > 0);
  if (parts.some((segment) => normalize(segment) === targetNorm)) {
    return { nextPath: currentPath, changed: false };
  }
  return {
    nextPath: [entryToPrepend, ...parts].join(sep),
    changed: true,
  };
}

export function detectWindowsSandboxModeFromToml(
  tomlContent: string | null,
): WindowsSandboxMode | null {
  if (!tomlContent) return null;
  const match = tomlContent.match(/^\s*sandbox\s*=\s*"(elevated|unelevated)"/m);
  if (!match) return null;
  return match[1] === "elevated" ? "elevated" : "unelevated";
}
