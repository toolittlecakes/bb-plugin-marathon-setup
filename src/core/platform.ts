import path from "node:path";
import { domainError, err, ok, type Result } from "./result";

export type SupportedPlatform = "win32" | "darwin" | "linux";
export type SupportedArch = "x64" | "arm64";
export type WindowsSandboxMode = "unelevated" | "elevated";

export const OPENCODE_RELEASE_TAG = "v2.5.1";
export const OPENCODE_PINNED_VERSION = "2.5.1";
export const CODEX_RELEASE_TAG = "rust-v0.178.0";

export interface PlatformTarget {
  readonly platform: SupportedPlatform;
  readonly arch: SupportedArch;
}

export interface VerifiedDownload {
  readonly url: string;
  readonly filename: string;
  readonly sha256: string;
}

export interface DownloadAsset extends VerifiedDownload {
  readonly archiveKind: "zip" | "tar.gz";
}

export type PosixPlatform = Exclude<SupportedPlatform, "win32">;

const DUGITE_SHA256 = {
  darwin: {
    arm64: "50d3cc0c2370304a137f52083912607b458fd05b2e1fed323379a8d264b5582a",
    x64: "4522e2bdcc52c8f205f5fe561d337a24fa0a16d190ac47eb85fcc09a5fdb9da4",
  },
  linux: {
    arm64: "6b6ee4dd181bc513d4a5b63be9ddfd11c629c870a6bcd4fa5485ab9348f6e8be",
    x64: "ec5d29407d0cf0a0cbd00bbd89b79a91a8213c03581893fcc5e3709387c9ca19",
  },
};

export function resolveDugiteAsset(platform: PosixPlatform, arch: SupportedArch): DownloadAsset {
  const os = platform === "darwin" ? "macOS" : "ubuntu";
  const filename = `dugite-native-v2.56.1-43cd244-${os}-${arch}.tar.gz`;
  return {
    filename,
    url: `https://github.com/desktop/dugite-native/releases/download/v2.56.1-1/${filename}`,
    sha256: DUGITE_SHA256[platform][arch],
    archiveKind: "tar.gz",
  };
}

export function resolvePortableGitAsset(arch: SupportedArch): VerifiedDownload {
  const filename = `PortableGit-2.56.1.2-${arch === "x64" ? "64-bit" : "arm64"}.7z.exe`;
  return {
    filename,
    url: `https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/${filename}`,
    sha256: arch === "x64"
      ? "61c3b2828a05e801c8b0f70abfd6df3d8af8c25dfd117d96aadb28f6f326f391"
      : "6f417e0941afd7fb2db81ffea2984bb77b8df23e595cb183bc38fb3b6d43e30e",
  };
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
  readonly guardPluginDir: string;
  readonly guardPluginPackageJsonPath: string;
  readonly guardPluginEntryPath: string;
  readonly fsHelperPath: string;
  readonly launcherPath: string;
  readonly trustedBunfigPath: string;
  readonly reviewerEmptyDir: string;
  readonly opencodeConfigDir: string;
  readonly opencodeConfigPath: string;
}

const OPENCODE_SHA256: Readonly<Record<string, string>> = {
  "opencode-darwin-arm64.zip":
    "f24bb17c7176a9064827b5098d953583aed4df89b01432ae99abfe3e6068e5ca",
  "opencode-darwin-x64.zip":
    "efc0f085c91830c1de26c9022b1e0f4e620695a66f0ff4dc6070afa0236d14a2",
  "opencode-linux-arm64.tar.gz":
    "6afc1b953127381518082622e338aec53d4f11f4840d99c3123e3b8845f23372",
  "opencode-linux-x64.tar.gz":
    "44fb9fb3de611c98ea42a1f5b5fc016952044f69afafd392b86f867b64291def",
  "opencode-windows-arm64.zip":
    "a541edc0d6fd12d8ce5c3c768edbbeb92810dc0bb7b56e44b7909a2f3b8f759c",
  "opencode-windows-x64.zip":
    "0072544b2a8bc9c8abbd866c7989bf41e70e8ff003b077acec8edbe63e7fe430",
};

const CODEX_SHA256: Readonly<Record<string, string>> = {
  "codex-aarch64-apple-darwin.tar.gz":
    "a28d9ea62b56fd3a14769f045f433020f654ebc72255cb998d82b59ae0bcbbf7",
  "codex-x86_64-apple-darwin.tar.gz":
    "da66febe75ecab86284f1207544d395cd04a64f91e7dce96b147630eebe8ac49",
  "codex-aarch64-unknown-linux-musl.tar.gz":
    "bb12c2b70cfbdddf9a3026799980a02657e91bf295a94a1490b54f760b869dea",
  "codex-x86_64-unknown-linux-musl.tar.gz":
    "0509630fd2a65c6dd96b3bb6fdd7e3922c78899b324be86748f6fc3535b8705f",
  "codex-package-aarch64-pc-windows-msvc.tar.gz":
    "278d697205e3da28496c7178b88522d2bb098b8b7035124eb30f65f17c5a3600",
  "codex-package-x86_64-pc-windows-msvc.tar.gz":
    "b46485bda8f31d2368e59f6afab21dacc0497b2324c72c64ed36e3cbc017ba64",
};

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
  let filename: string;
  let archiveKind: "zip" | "tar.gz";
  if (target.platform === "win32") {
    filename = `opencode-windows-${target.arch}.zip`;
    archiveKind = "zip";
  } else if (target.platform === "darwin") {
    filename = `opencode-darwin-${target.arch}.zip`;
    archiveKind = "zip";
  } else {
    filename = `opencode-linux-${target.arch}.tar.gz`;
    archiveKind = "tar.gz";
  }
  const sha256 = OPENCODE_SHA256[filename];
  if (!sha256) {
    throw new Error(`Missing pinned SHA-256 digest for ${filename}`);
  }
  return { url: `${base}/${filename}`, filename, archiveKind, sha256 };
}

export function resolveCodexAsset(target: PlatformTarget): DownloadAsset {
  const base = `https://github.com/openai/codex/releases/download/${CODEX_RELEASE_TAG}`;
  const rustArch = target.arch === "arm64" ? "aarch64" : "x86_64";
  let filename: string;
  if (target.platform === "win32") {
    filename = `codex-package-${rustArch}-pc-windows-msvc.tar.gz`;
  } else if (target.platform === "darwin") {
    filename = `codex-${rustArch}-apple-darwin.tar.gz`;
  } else {
    filename = `codex-${rustArch}-unknown-linux-musl.tar.gz`;
  }
  const sha256 = CODEX_SHA256[filename];
  if (!sha256) {
    throw new Error(`Missing pinned SHA-256 digest for ${filename}`);
  }
  return { url: `${base}/${filename}`, filename, archiveKind: "tar.gz", sha256 };
}

/**
 * Matches OpenCode v2.5.1's global configuration directory resolution:
 * `OPENCODE_CONFIG_DIR` -> `$XDG_CONFIG_HOME/opencode` -> `~/.config/opencode`.
 */
export function resolveOpencodeConfigDir(
  homeDir: string,
  platform: SupportedPlatform,
  env: Readonly<Record<string, string | undefined>> = {},
): string {
  const p = platform === "win32" ? path.win32 : path.posix;
  const explicit = env["OPENCODE_CONFIG_DIR"]?.trim();
  if (explicit) {
    return p.isAbsolute(explicit) ? p.normalize(explicit) : p.resolve(homeDir, explicit);
  }
  const xdg = env["XDG_CONFIG_HOME"]?.trim();
  if (xdg) {
    return p.join(xdg, "opencode");
  }
  return p.join(homeDir, ".config", "opencode");
}

export function resolveInstallPaths(
  homeDir: string,
  platform: SupportedPlatform,
  env: Readonly<Record<string, string | undefined>> = {},
): InstallPaths {
  const p = platform === "win32" ? path.win32 : path.posix;
  const localBinDir = p.join(homeDir, ".local", "bin");
  const opencodeBin = p.join(
    localBinDir,
    platform === "win32" ? "opencode.exe" : "opencode",
  );
  const sandboxRootDir = p.join(homeDir, ".opencode-sandbox");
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
  const guardPluginDir = p.join(sandboxRootDir, "guard-plugin");
  const guardPluginPackageJsonPath = p.join(guardPluginDir, "package.json");
  const guardPluginEntryPath = p.join(guardPluginDir, "index.js");
  const fsHelperPath = p.join(sandboxRootDir, "sandbox-fs-helper.js");
  const launcherPath = p.join(sandboxRootDir, "launcher.js");
  const trustedBunfigPath = p.join(sandboxRootDir, "bunfig.toml");
  const reviewerEmptyDir = p.join(sandboxRootDir, "reviewer-cwd");
  const opencodeConfigDir = resolveOpencodeConfigDir(homeDir, platform, env);
  const opencodeConfigPath = p.join(opencodeConfigDir, "opencode.jsonc");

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
    guardPluginDir,
    guardPluginPackageJsonPath,
    guardPluginEntryPath,
    fsHelperPath,
    launcherPath,
    trustedBunfigPath,
    reviewerEmptyDir,
    opencodeConfigDir,
    opencodeConfigPath,
  };
}

export function isExactPinnedOpencodeVersion(versionOutput: string | null): boolean {
  if (!versionOutput) return false;
  const match = versionOutput.match(/\bv?(\d+\.\d+\.\d+)\b/);
  return match?.[1] === OPENCODE_PINNED_VERSION;
}

/**
 * Checks `whoami /groups` output for the Windows local Administrators group SID (S-1-5-32-544).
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
