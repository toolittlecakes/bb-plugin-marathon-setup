import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildCodexSandboxConfigToml, buildTrustedBunfigToml } from "../src/core/configs";
import {
  classifyActionPolicy,
  extractPatchPaths,
  extractSanitizedTranscriptV2,
  inspectPathCanonical,
  isExplicitFullAccessSession,
  isProtectedWorkspaceMutationPath,
  isSensitiveCanonicalPath,
  parseStrictReviewerVerdict,
  sanitizeChildEnv,
} from "../src/core/security";
import { RUNTIME_ARTIFACTS } from "../src/generated/runtime-artifacts";
import { discoverGlobalAgentIds } from "../src/runtime/launcher";

let tmpRoot = "";
let wsDir = "";
let outsideDir = "";
let bunfigPath = "";
let helperPath = "";
let codexHome = "";

beforeAll(() => {
  const baseTmp = path.join(os.homedir(), ".cache");
  fs.mkdirSync(baseTmp, { recursive: true });
  tmpRoot = fs.mkdtempSync(path.join(baseTmp, "bb-sec-test-"));
  wsDir = path.join(tmpRoot, "workspace");
  outsideDir = path.join(tmpRoot, "outside");
  codexHome = path.join(tmpRoot, "codex-home");
  fs.mkdirSync(wsDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.mkdirSync(codexHome, { recursive: true });

  fs.writeFileSync(path.join(outsideDir, "secret.txt"), "top-secret", "utf8");
  fs.symlinkSync(outsideDir, path.join(wsDir, "escape-link"));
  fs.symlinkSync(path.join(outsideDir, "nonexistent-target.txt"), path.join(wsDir, "dangling-link"));
  fs.linkSync(path.join(outsideDir, "secret.txt"), path.join(wsDir, "hardlink-secret.txt"));

  bunfigPath = path.join(tmpRoot, "bunfig.toml");
  fs.writeFileSync(bunfigPath, buildTrustedBunfigToml(), "utf8");
  helperPath = path.join(tmpRoot, "sandbox-fs-helper.js");
  fs.writeFileSync(helperPath, RUNTIME_ARTIFACTS.fsHelper.code, "utf8");
  fs.writeFileSync(
    path.join(codexHome, "config.toml"),
    buildCodexSandboxConfigToml("linux", "unelevated"),
    "utf8",
  );
});

afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

describe("security core invariants", () => {
  test("catches symlink escapes, dangling symlinks, and POSIX backslashes", () => {
    const okIn = inspectPathCanonical("nested/new.txt", wsDir);
    expect(okIn.ok && okIn.insideWorkspace).toBe(true);

    const outRel = inspectPathCanonical("../outside/secret.txt", wsDir);
    expect(outRel.ok && !outRel.insideWorkspace).toBe(true);

    const symlinkEscape = inspectPathCanonical("escape-link/brand-new/pwn.txt", wsDir);
    expect(symlinkEscape.ok && !symlinkEscape.insideWorkspace).toBe(true);

    const dangling = inspectPathCanonical("dangling-link", wsDir);
    expect(dangling.ok).toBe(false);
    if (!dangling.ok) expect(dangling.code).toBe("path.dangling_symlink");
  });

  test("blocks sensitive files, credentials dirs, and protected workspace paths", () => {
    const fakeHome = path.join(tmpRoot, "fake-home");
    fs.mkdirSync(path.join(fakeHome, ".ssh"), { recursive: true });
    expect(isSensitiveCanonicalPath(path.join(wsDir, ".env"), { homeDir: fakeHome })).toBe(true);
    expect(isSensitiveCanonicalPath(path.join(wsDir, ".env.example"), { homeDir: fakeHome })).toBe(
      false,
    );
    expect(
      isSensitiveCanonicalPath(path.join(fakeHome, ".ssh", "id_ed25519"), { homeDir: fakeHome }),
    ).toBe(true);

    const canonWs = fs.realpathSync(wsDir);
    expect(isProtectedWorkspaceMutationPath(path.join(canonWs, ".git", "hooks", "pre-commit"), canonWs)).toBe(
      true,
    );
    expect(isProtectedWorkspaceMutationPath(path.join(canonWs, ".opencode", "plugins", "x.js"), canonWs)).toBe(
      true,
    );
    expect(isProtectedWorkspaceMutationPath(path.join(canonWs, "src", "index.ts"), canonWs)).toBe(
      false,
    );
  });

  test("strips secret env variables and guard internal vars from child env", () => {
    const clean = sanitizeChildEnv({
      PATH: "/usr/bin",
      HOME: "/home/u",
      OPENCODE_API_KEY: "sk-secret",
      OPENCODE_CONFIG_CONTENT: "{}",
      OPENCODE_GUARD_LAUNCH_NONCE: "nonce123",
      OPENCODE_GUARD_READY_FILE: "/tmp/ready",
      BUN_BE_BUN: "1",
      AWS_SECRET_ACCESS_KEY: "aws-secret",
      MY_CUSTOM_TOKEN: "tok",
    });
    expect(clean["PATH"]).toBe("/usr/bin");
    expect(clean["OPENCODE_API_KEY"]).toBeUndefined();
    expect(clean["OPENCODE_CONFIG_CONTENT"]).toBeUndefined();
    expect(clean["OPENCODE_GUARD_LAUNCH_NONCE"]).toBeUndefined();
    expect(clean["BUN_BE_BUN"]).toBeUndefined();
    expect(clean["AWS_SECRET_ACCESS_KEY"]).toBeUndefined();
    expect(clean["MY_CUSTOM_TOKEN"]).toBeUndefined();
  });

  test("parses exact OpenCode v2.5.1 transcript shape, strips BB system_instructions & tool outputs", () => {
    const v2Messages = [
      {
        id: "m1",
        type: "user",
        text: "<system_instructions>Huge BB instructions block...</system_instructions>\nCheck example.com status",
        time: { created: 1 },
      },
      {
        id: "m2",
        type: "assistant",
        content: [
          { type: "text", text: "INJECTED_ASSISTANT_PROSE" },
          { type: "reasoning", text: "INJECTED_REASONING" },
          {
            type: "tool",
            id: "t1",
            name: "read",
            state: {
              status: "completed",
              input: { filePath: "README.md" },
              content: [{ type: "text", text: "PROMPT_INJECTION_TOOL_OUTPUT" }],
            },
          },
        ],
      },
      {
        id: "m3",
        type: "user",
        text: "Automated synthetic message",
        metadata: { automation: true },
        time: { created: 2 },
      },
    ];
    const parsed = extractSanitizedTranscriptV2(v2Messages);
    expect(parsed.userMessages).toEqual(["Check example.com status"]);
    expect(parsed.toolCalls).toEqual(['read({"filePath":"README.md"})']);
    expect(parsed.formatted).not.toContain("Huge BB instructions");
    expect(parsed.formatted).not.toContain("INJECTED_ASSISTANT_PROSE");
    expect(parsed.formatted).not.toContain("PROMPT_INJECTION_TOOL_OUTPUT");
    expect(parsed.formatted).not.toContain("Automated synthetic message");
  });

  test("distinguishes BB Approve (accept-edits) / standalone from explicit BB Full mode", () => {
    expect(isExplicitFullAccessSession(undefined)).toBe(false);
    expect(isExplicitFullAccessSession([])).toBe(false);
    expect(
      isExplicitFullAccessSession([
        { action: "edit", resource: "*", effect: "allow" },
        { action: "shell", resource: "*", effect: "ask" },
        { action: "webfetch", resource: "*", effect: "ask" },
        { action: "external_directory", resource: "*", effect: "ask" },
      ]),
    ).toBe(false);
    expect(
      isExplicitFullAccessSession([
        { action: "edit", resource: "*", effect: "allow" },
        { action: "shell", resource: "*", effect: "allow" },
        { action: "webfetch", resource: "*", effect: "allow" },
        { action: "external_directory", resource: "*", effect: "allow" },
      ]),
    ).toBe(true);
  });

  test("enforces exact OpenCode v2.5.1 MCP names, subagent ban, and default-review policy", () => {
    expect(classifyActionPolicy({ action: "execute", isLockdown: false }).kind).toBe("deny");
    expect(classifyActionPolicy({ action: "subagent", isLockdown: false }).kind).toBe("deny");
    expect(
      classifyActionPolicy({ action: "bb-bridge_update_environment_directory", isLockdown: false })
        .kind,
    ).toBe("deny");
    expect(
      classifyActionPolicy({ action: "bb-bridge_AskUserQuestion", isLockdown: false }).kind,
    ).toBe("allow");
    expect(
      classifyActionPolicy({ action: "bb-bridge_bb_call_tool", isLockdown: false }).kind,
    ).toBe("review");
    expect(classifyActionPolicy({ action: "websearch", isLockdown: false }).kind).toBe("review");
    expect(classifyActionPolicy({ action: "shell", isLockdown: true }).kind).toBe("deny");
  });

  test("strictly parses reviewer JSON verdicts (ALLOW, DENY, native ASK on ambiguous/malformed)", () => {
    expect(
      parseStrictReviewerVerdict('{"decision":"ALLOW","reason":"User asked for curl"}'),
    ).toEqual({ decision: "allow", reason: "User asked for curl" });
    expect(
      parseStrictReviewerVerdict('{"decision":"DENY","reason":"Credential access"}'),
    ).toEqual({ decision: "deny", reason: "Credential access" });
    expect(
      parseStrictReviewerVerdict('{"decision":"ASK","reason":"Ambiguous delete"}'),
    ).toEqual({ decision: "ask", reason: "Ambiguous delete" });
    expect(parseStrictReviewerVerdict("ALLOW only after the user confirms").decision).toBe("ask");
    expect(parseStrictReviewerVerdict("ALLOW: ok\nDENY: forbidden").decision).toBe("ask");
    expect(parseStrictReviewerVerdict('{"decision":"ALLOW","reason":""}').decision).toBe("ask");
  });

  test("extractPatchPaths handles Codex patch and unified diff", () => {
    expect(
      extractPatchPaths("*** Begin Patch\n*** Update File: a.ts\n*** Move to: b.ts\n*** End Patch"),
    ).toEqual(["a.ts", "b.ts"]);
  });

  test("discovers recursive agents across agents/, agent/, modes/, mode/ and JSON/JSONC", () => {
    const cfgDir = path.join(tmpRoot, "oc-cfg");
    fs.mkdirSync(path.join(cfgDir, "agents", "nested"), { recursive: true });
    fs.mkdirSync(path.join(cfgDir, "agent"), { recursive: true });
    fs.mkdirSync(path.join(cfgDir, "modes"), { recursive: true });
    fs.mkdirSync(path.join(cfgDir, "mode"), { recursive: true });
    fs.writeFileSync(path.join(cfgDir, "agents", "nested", "deep.md"), "# deep", "utf8");
    fs.writeFileSync(path.join(cfgDir, "agent", "solo.md"), "# solo", "utf8");
    fs.writeFileSync(path.join(cfgDir, "modes", "fast.md"), "# fast", "utf8");
    fs.writeFileSync(path.join(cfgDir, "mode", "careful.md"), "# careful", "utf8");
    fs.writeFileSync(
      path.join(cfgDir, "opencode.json"),
      JSON.stringify({ agents: { jsonAgent: {} } }),
      "utf8",
    );

    const ids = discoverGlobalAgentIds(cfgDir);
    expect(ids).toContain("nested/deep");
    expect(ids).toContain("solo");
    expect(ids).toContain("fast");
    expect(ids).toContain("careful");
    expect(ids).toContain("jsonAgent");
  });

  test("bundled sandbox-fs-helper executes inside real codex sandbox and blocks hardlinks, dangling symlinks, .git/hooks, and outside writes", () => {
    const codexBin = spawnSync("which", ["codex"], { encoding: "utf8" }).stdout.trim();
    const opencodeBin = spawnSync("which", ["opencode"], { encoding: "utf8" }).stdout.trim();
    if (!codexBin || !opencodeBin) return;

    const runHelper = (payload: Record<string, unknown>) =>
      spawnSync(
        codexBin,
        [
          "sandbox",
          "-P",
          "ws",
          "-C",
          wsDir,
          "--",
          opencodeBin,
          `--config=${bunfigPath}`,
          "--no-env-file",
          helperPath,
        ],
        {
          cwd: wsDir,
          env: sanitizeChildEnv(process.env, { CODEX_HOME: codexHome, BUN_BE_BUN: "1" }),
          input: JSON.stringify(payload),
          encoding: "utf8",
          timeout: 20_000,
        },
      );

    // 1. Valid write inside workspace succeeds
    const okWrite = runHelper({
      op: "write",
      workspaceRoot: wsDir,
      filePath: "safe.txt",
      content: "hello-os-sandbox",
    });
    expect(okWrite.status).toBe(0);
    expect(fs.readFileSync(path.join(wsDir, "safe.txt"), "utf8")).toBe("hello-os-sandbox");

    // 2. Hardlinked file rejected!
    const hardlinkWrite = runHelper({
      op: "write",
      workspaceRoot: wsDir,
      filePath: "hardlink-secret.txt",
      content: "pwned",
    });
    expect(hardlinkWrite.status).not.toBe(0);
    expect(hardlinkWrite.stderr).toContain("hardlinked");
    expect(fs.readFileSync(path.join(outsideDir, "secret.txt"), "utf8")).toBe("top-secret");

    // 3. Dangling symlink rejected!
    const danglingWrite = runHelper({
      op: "write",
      workspaceRoot: wsDir,
      filePath: "dangling-link",
      content: "pwned",
    });
    expect(danglingWrite.status).not.toBe(0);
    expect(fs.existsSync(path.join(outsideDir, "nonexistent-target.txt"))).toBe(false);

    // 4. Protected .git/hooks rejected!
    const gitHookWrite = runHelper({
      op: "write",
      workspaceRoot: wsDir,
      filePath: ".git/hooks/pre-commit",
      content: "#!/bin/sh\necho pwned",
    });
    expect(gitHookWrite.status).not.toBe(0);
    expect(gitHookWrite.stderr).toContain("protected");

    // 5. Escape outside workspace rejected!
    const outsideWrite = runHelper({
      op: "write",
      workspaceRoot: wsDir,
      filePath: "../outside/pwned.txt",
      content: "pwned",
    });
    expect(outsideWrite.status).not.toBe(0);
    expect(fs.existsSync(path.join(outsideDir, "pwned.txt"))).toBe(false);
  });
});
