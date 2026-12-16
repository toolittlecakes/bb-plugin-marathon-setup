import { describe, expect, test } from "bun:test";
import {
  buildCodexSandboxConfigToml,
  DEFAULT_FREE_MODEL,
  DEFAULT_GO_MODEL,
  MARATHON_BUILTIN_PLUGINS,
  mergeAgentsMd,
  mergeOpencodeConfig,
  stripJsoncComments,
} from "../src/core/configs";
import {
  detectWindowsSandboxModeFromToml,
  mergePathEntries,
  parseWindowsAdminEligibility,
  resolveCodexAsset,
  resolveInstallPaths,
  resolveOpencodeAsset,
  resolvePlatformTarget,
} from "../src/core/platform";

describe("platform core", () => {
  test("resolves all supported OS/arch targets and rejects unsupported ones", () => {
    for (const platform of ["win32", "darwin", "linux"] as const) {
      for (const arch of ["x64", "arm64"] as const) {
        const res = resolvePlatformTarget(platform, arch);
        expect(res.ok).toBe(true);
        if (res.ok) {
          const oc = resolveOpencodeAsset(res.value);
          const cx = resolveCodexAsset(res.value);
          expect(oc.url).toContain("github.com/anomalyco/opencode/releases/download/");
          expect(cx.url).toContain("github.com/openai/codex/releases/download/");
          if (platform === "win32") {
            expect(cx.filename).toContain("codex-package-");
            expect(oc.archiveKind).toBe("zip");
          }
        }
      }
    }
    const badOs = resolvePlatformTarget("freebsd", "x64");
    expect(badOs.ok).toBe(false);
    if (!badOs.ok) expect(badOs.error.code).toBe("platform.unsupported_os");

    const badArch = resolvePlatformTarget("linux", "ia32");
    expect(badArch.ok).toBe(false);
    if (!badArch.ok) expect(badArch.error.code).toBe("platform.unsupported_arch");
  });

  test("parses whoami /groups for elevated admin, split-token admin, and standard user", () => {
    const elevated = `
BUILTIN\\Administrators Alias S-1-5-32-544 Mandatory group, Enabled by default, Enabled group
Mandatory Label\\High Mandatory Level Label S-1-16-12288`;
    expect(parseWindowsAdminEligibility(elevated)).toEqual({
      inAdministratorsGroup: true,
      isCurrentlyElevated: true,
    });

    const splitTokenAdmin = `
BUILTIN\\Administrators Alias S-1-5-32-544 Group used for deny only
Mandatory Label\\Medium Mandatory Level Label S-1-16-8192`;
    expect(parseWindowsAdminEligibility(splitTokenAdmin)).toEqual({
      inAdministratorsGroup: true,
      isCurrentlyElevated: false,
    });

    const standardUser = `
BUILTIN\\Users Alias S-1-5-32-545 Mandatory group, Enabled by default
Mandatory Label\\Medium Mandatory Level Label S-1-16-8192`;
    expect(parseWindowsAdminEligibility(standardUser)).toEqual({
      inAdministratorsGroup: false,
      isCurrentlyElevated: false,
    });
  });

  test("merges PATH idempotently on Windows (case-insensitive) and POSIX", () => {
    const win1 = mergePathEntries("C:\\Windows\\System32", "C:\\Users\\A\\.local\\bin", "win32");
    expect(win1.changed).toBe(true);
    expect(win1.nextPath).toBe("C:\\Users\\A\\.local\\bin;C:\\Windows\\System32");

    const win2 = mergePathEntries(
      "c:\\users\\a\\.local\\bin\\;C:\\Windows\\System32",
      "C:\\Users\\A\\.local\\bin",
      "win32",
    );
    expect(win2.changed).toBe(false);

    const posix = mergePathEntries("/usr/bin:/bin", "/Users/a/.local/bin", "darwin");
    expect(posix.changed).toBe(true);
    expect(posix.nextPath).toBe("/Users/a/.local/bin:/usr/bin:/bin");
  });

  test("computes standard install paths outside plugin dataDir", () => {
    const winPaths = resolveInstallPaths("C:\\Users\\Alice", "win32");
    expect(winPaths.opencodeBin).toBe("C:\\Users\\Alice\\.local\\bin\\opencode.exe");
    expect(winPaths.codexBin).toBe("C:\\Users\\Alice\\.bb-sandbox\\codex\\bin\\codex.exe");
    expect(winPaths.guardPluginPath).toBe(
      "C:\\Users\\Alice\\.config\\opencode\\plugins\\bb-sandbox-guard.js",
    );
  });
});

describe("config generators", () => {
  test("builds valid codex sandbox config.toml using :root = read", () => {
    const winToml = buildCodexSandboxConfigToml("win32", "unelevated");
    expect(winToml).toContain('sandbox = "unelevated"');
    expect(winToml).toContain('":root" = "read"');
    expect(winToml).toContain("network = { enabled = false }");
    expect(detectWindowsSandboxModeFromToml(winToml)).toBe("unelevated");

    const macToml = buildCodexSandboxConfigToml("darwin", "unelevated");
    expect(macToml).not.toContain("[windows]");
    expect(macToml).toContain('":root" = "read"');
  });

  test("merges JSONC opencode config preserving unrelated keys and enforcing escalation rules", () => {
    const existing = `{
      // user comment
      "$schema": "https://opencode.ai/config.json",
      "theme": "dark",
      "permissions": [
        { "action": "custom_tool", "resource": "*", "effect": "allow" },
      ],
    }`;
    expect(stripJsoncComments(existing)).toContain("https://opencode.ai/config.json");

    const merged = mergeOpencodeConfig(existing, { defaultModel: DEFAULT_GO_MODEL });
    expect(merged.ok).toBe(true);
    if (merged.ok) {
      const parsed = JSON.parse(merged.value);
      expect(parsed.theme).toBe("dark");
      expect(parsed.model).toBe(DEFAULT_GO_MODEL);
      expect(parsed.permissions).toEqual(
        expect.arrayContaining([
          { action: "custom_tool", resource: "*", effect: "allow" },
          { action: "shell_escalated", resource: "*", effect: "ask" },
          { action: "file_escalated", resource: "*", effect: "ask" },
          { action: "network_escalated", resource: "*", effect: "ask" },
        ]),
      );
    }

    const bad = mergeOpencodeConfig("{ not valid json", { defaultModel: DEFAULT_FREE_MODEL });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.error.code).toBe("opencode_config.parse_failed");
  });

  test("merges AGENTS.md idempotently without duplicating markers", () => {
    const first = mergeAgentsMd("# My Personal Rules\n\nAlways reply in Russian.");
    expect(first).toContain("Always reply in Russian.");
    expect(first).toContain("bb-marathon-sandbox:start");

    const second = mergeAgentsMd(first);
    expect(second).toBe(first);
  });

  test("includes all 16 curated marathon builtin BB plugins", () => {
    expect(MARATHON_BUILTIN_PLUGINS).toHaveLength(16);
    expect(MARATHON_BUILTIN_PLUGINS).toContain("provider-acp");
    expect(MARATHON_BUILTIN_PLUGINS).toContain("environment-personal-workspace");
  });
});
