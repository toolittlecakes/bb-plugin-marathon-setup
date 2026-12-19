import { describe, expect, test } from "bun:test";
import {
  buildCodexSandboxConfigToml,
  buildOpencodeConfigContent,
  DEFAULT_FREE_MODEL,
  DEFAULT_GO_MODEL,
  MARATHON_BUILTIN_PLUGINS,
  mergeOpencodeConfig,
  mergeProviderAcpCustomAgents,
  stripJsoncComments,
} from "../src/core/configs";
import {
  detectWindowsSandboxModeFromToml,
  isExactPinnedOpencodeVersion,
  mergePathEntries,
  parseWindowsAdminEligibility,
  resolveCodexAsset,
  resolveInstallPaths,
  resolveOpencodeAsset,
  resolveOpencodeConfigDir,
  resolvePortableGitAsset,
  resolvePlatformTarget,
} from "../src/core/platform";

describe("platform core", () => {
  test("pins official PortableGit downloads for both Windows architectures", () => {
    const x64 = resolvePortableGitAsset("x64");
    const arm = resolvePortableGitAsset("arm64");
    expect(x64.filename).toEndWith("-64-bit.7z.exe");
    expect(arm.filename).toEndWith("-arm64.7z.exe");
    expect(x64.sha256).not.toBe(arm.sha256);
    for (const asset of [x64, arm]) {
      expect(asset.url).toStartWith("https://github.com/git-for-windows/git/releases/download/");
      expect(asset.url).toEndWith("/" + asset.filename);
      expect(asset.sha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  test("resolves all 6 OS/arch targets with pinned SHA-256 digests", () => {
    for (const platform of ["win32", "darwin", "linux"] as const) {
      for (const arch of ["x64", "arm64"] as const) {
        const res = resolvePlatformTarget(platform, arch);
        expect(res.ok).toBe(true);
        if (res.ok) {
          const oc = resolveOpencodeAsset(res.value);
          const cx = resolveCodexAsset(res.value);
          expect(oc.sha256).toMatch(/^[0-9a-f]{64}$/);
          expect(cx.sha256).toMatch(/^[0-9a-f]{64}$/);
          if (platform === "win32") {
            expect(cx.filename).toContain("codex-package-");
          }
        }
      }
    }
    expect(resolvePlatformTarget("freebsd", "x64").ok).toBe(false);
    expect(resolvePlatformTarget("linux", "ia32").ok).toBe(false);
  });

  test("enforces exact pinned OpenCode version 2.5.1", () => {
    expect(isExactPinnedOpencodeVersion("opencode v2.5.1")).toBe(true);
    expect(isExactPinnedOpencodeVersion("2.5.1")).toBe(true);
    expect(isExactPinnedOpencodeVersion("opencode v2.1.4")).toBe(false);
    expect(isExactPinnedOpencodeVersion("opencode v2.6.0")).toBe(false);
    expect(isExactPinnedOpencodeVersion(null)).toBe(false);
  });

  test("resolves OpenCode config dir matching OPENCODE_CONFIG_DIR -> XDG_CONFIG_HOME -> ~/.config/opencode", () => {
    expect(
      resolveOpencodeConfigDir("/home/u", "linux", { OPENCODE_CONFIG_DIR: "/custom/oc" }),
    ).toBe("/custom/oc");
    expect(
      resolveOpencodeConfigDir("/home/u", "linux", { XDG_CONFIG_HOME: "/home/u/.xdg" }),
    ).toBe("/home/u/.xdg/opencode");
    expect(resolveOpencodeConfigDir("/home/u", "linux", {})).toBe("/home/u/.config/opencode");
  });

  test("parses whoami /groups for elevated admin, split-token admin, and standard user", () => {
    expect(
      parseWindowsAdminEligibility("BUILTIN\\Administrators S-1-5-32-544\nS-1-16-12288"),
    ).toEqual({ inAdministratorsGroup: true, isCurrentlyElevated: true });
    expect(
      parseWindowsAdminEligibility("BUILTIN\\Administrators S-1-5-32-544 Deny only\nS-1-16-8192"),
    ).toEqual({ inAdministratorsGroup: true, isCurrentlyElevated: false });
    expect(parseWindowsAdminEligibility("BUILTIN\\Users S-1-5-32-545\nS-1-16-8192")).toEqual({
      inAdministratorsGroup: false,
      isCurrentlyElevated: false,
    });
  });

  test("merges PATH idempotently on Windows and POSIX", () => {
    expect(
      mergePathEntries("c:\\users\\a\\.local\\bin\\;C:\\Windows", "C:\\Users\\A\\.local\\bin", "win32")
        .changed,
    ).toBe(false);
    expect(mergePathEntries("/usr/bin", "/home/a/.local/bin", "linux").nextPath).toBe(
      "/home/a/.local/bin:/usr/bin",
    );
  });
});

describe("config generators", () => {
  test("builds codex sandbox config.toml with :root = read", () => {
    const winToml = buildCodexSandboxConfigToml("win32", "unelevated");
    expect(winToml).toContain('sandbox = "unelevated"');
    expect(winToml).toContain('":root" = "read"');
    expect(detectWindowsSandboxModeFromToml(winToml)).toBe("unelevated");
  });

  test("strips JSONC comments and trailing commas WITHOUT corrupting string literals", () => {
    const raw = `{
      // comment
      "$schema": "https://opencode.ai/config.json",
      "literalWithTrailingCommaLikeSeq": "keep , } and , ] intact!",
      "arr": [1, 2,],
    }`;
    const stripped = stripJsoncComments(raw);
    const parsed = JSON.parse(stripped);
    expect(parsed["$schema"]).toBe("https://opencode.ai/config.json");
    expect(parsed.literalWithTrailingCommaLikeSeq).toBe("keep , } and , ] intact!");
    expect(parsed.arr).toEqual([1, 2]);
  });

  test("mergeOpencodeConfig never weakens stricter user rules and disables automations/formatter", () => {
    const existing = JSON.stringify({
      permissions: [
        { action: "webfetch", resource: "*", effect: "deny" },
        { action: "custom_x", resource: "*", effect: "allow" },
      ],
    });
    const res = mergeOpencodeConfig(existing, { defaultModel: DEFAULT_GO_MODEL });
    expect(res.ok).toBe(true);
    if (res.ok) {
      const parsed = JSON.parse(res.value);
      expect(parsed.automations).toBe(false);
      expect(parsed.formatter).toBe(false);
      // Existing user `webfetch: deny` must NOT be weakened to `ask`!
      expect(parsed.permissions).toContainEqual({
        action: "webfetch",
        resource: "*",
        effect: "deny",
      });
      expect(parsed.permissions).toContainEqual({
        action: "execute",
        resource: "*",
        effect: "deny",
      });
    }
    expect(mergeOpencodeConfig("{ broken", { defaultModel: DEFAULT_FREE_MODEL }).ok).toBe(false);
  });

  test("buildOpencodeConfigContent disables idle eviction, subagent, and execute on every agent", () => {
    const content = JSON.parse(
      buildOpencodeConfigContent({
        guardPluginDir: "/home/u/.opencode-sandbox/guard-plugin",
        agentIds: ["custom-agent"],
      }),
    );
    expect(content.automations).toBe(false);
    expect(content.formatter).toBe(false);
    expect(content.experimental.location_idle_timeout).toBe(false);
    expect(content.plugins).toEqual(["/home/u/.opencode-sandbox/guard-plugin"]);
    expect(content.agents["build"].permissions).toContainEqual({
      action: "execute",
      resource: "*",
      effect: "deny",
    });
    expect(content.agents["build"].permissions).toContainEqual({
      action: "subagent",
      resource: "*",
      effect: "deny",
    });
    expect(content.agents["custom-agent"].permissions).toContainEqual({
      action: "execute",
      resource: "*",
      effect: "deny",
    });
  });

  test("mergeProviderAcpCustomAgents uses --config=<path>, ends with acp, and preserves other agents", () => {
    const paths = resolveInstallPaths("/home/u", "linux");
    const existing = JSON.stringify([{ id: "other", displayName: "Other", command: "/bin/other" }]);
    const merged = mergeProviderAcpCustomAgents(existing, paths);
    expect(merged.ok).toBe(true);
    if (merged.ok) {
      const arr = JSON.parse(merged.value);
      expect(arr).toHaveLength(2);
      const oc = arr.find((e: { id: string }) => e.id === "opencode");
      expect(oc.command).toBe("/home/u/.local/bin/opencode");
      expect(oc.args).toEqual([
        "--config=/home/u/.opencode-sandbox/bunfig.toml",
        "--no-env-file",
        "/home/u/.opencode-sandbox/launcher.js",
        "acp",
      ]);
      expect(oc.env.BUN_BE_BUN).toBe("1");
      expect(oc.env.OPENCODE_SANDBOX_GUARD_CONFIG).toBe("/home/u/.opencode-sandbox/guard-config.json");
      expect(oc.env.OPENCODE_CONFIG_PROJECT_DISABLE).toBe("1");
      expect(oc.dialect).toBe("opencode");
      expect(oc.providerUsage).toBe(true);
    }
  });

  test("includes all 16 curated marathon builtin plugins", () => {
    expect(MARATHON_BUILTIN_PLUGINS).toHaveLength(16);
  });
});
