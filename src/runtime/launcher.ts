import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  buildOpencodeConfigContent,
  stripJsoncComments,
  type GuardConfigFile,
} from "../core/configs";

const IS_WIN = process.platform === "win32";
const PROMPT_READY_WAIT_MS = 3_000;
const PROMPT_POLL_MS = 50;

interface ReadyRegistry {
  readonly nonce: string;
  readonly registrations: Readonly<
    Record<
      string,
      {
        readonly registrationId: string;
        readonly active: boolean;
        readonly revoked?: boolean;
      }
    >
  >;
  readonly sessions: Readonly<
    Record<
      string,
      {
        readonly locationDir: string;
        readonly registrationId: string;
        readonly relocated?: boolean;
      }
    >
  >;
}

function sha256File(filePath: string): string {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function loadAndVerifyConfig(): GuardConfigFile {
  const cfgPath =
    process.env["OPENCODE_SANDBOX_GUARD_CONFIG"] ||
    path.join(os.homedir(), ".opencode-sandbox", "guard-config.json");
  if (!fs.existsSync(cfgPath)) {
    throw new Error(`Guard config missing at ${cfgPath}. Re-run Marathon Setup.`);
  }
  const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as GuardConfigFile;
  if (cfg.version !== 2) {
    throw new Error(`Unsupported guard-config.json version (${String(cfg.version)}).`);
  }

  const checks: Array<[string, string, string]> = [
    ["codex binary", cfg.codexBin, cfg.codexBinSha256],
    ["guard plugin", cfg.guardPluginEntryPath, cfg.guardPluginSha256],
    ["sandbox fs helper", cfg.fsHelperPath, cfg.fsHelperSha256],
  ];
  for (const [label, filePath, expectedHash] of checks) {
    if (!fs.existsSync(filePath)) {
      throw new Error(`Missing ${label} at ${filePath}. Re-run BB Marathon Setup.`);
    }
    const actualHash = sha256File(filePath);
    if (actualHash !== expectedHash) {
      throw new Error(
        `Integrity mismatch for ${label} at ${filePath} (expected ${expectedHash.slice(0, 12)}, got ${actualHash.slice(0, 12)}).`,
      );
    }
  }

  const codexTomlPath = path.join(cfg.codexHome, "config.toml");
  if (!fs.existsSync(codexTomlPath)) {
    throw new Error(`Missing codex sandbox config at ${codexTomlPath}.`);
  }
  const toml = fs.readFileSync(codexTomlPath, "utf8");
  if (!toml.includes("[permissions.ws]")) {
    throw new Error(`Invalid codex sandbox config at ${codexTomlPath}.`);
  }

  return cfg;
}

/**
 * Recursively discovers custom agent IDs across global `opencode.json`, `opencode.jsonc`,
 * and Markdown files in `agents/`, `agent/`, `modes/`, `mode/` (matching OpenCode v2.5.1's
 * ConfigAgentPlugin discovery).
 */
export function discoverGlobalAgentIds(opencodeConfigDir: string): string[] {
  const ids = new Set<string>();

  for (const cfgFile of ["opencode.json", "opencode.jsonc"]) {
    const full = path.join(opencodeConfigDir, cfgFile);
    if (!fs.existsSync(full)) continue;
    try {
      const parsed = JSON.parse(stripJsoncComments(fs.readFileSync(full, "utf8"))) as {
        agents?: Record<string, unknown>;
      };
      if (parsed.agents && typeof parsed.agents === "object") {
        for (const key of Object.keys(parsed.agents)) {
          ids.add(key);
        }
      }
    } catch {
      // Malformed global config should not block denying built-ins
    }
  }

  const walkMarkdown = (rootDir: string, prefix = "") => {
    if (!fs.existsSync(rootDir)) return;
    for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
      const full = path.join(rootDir, entry.name);
      if (entry.isDirectory()) {
        walkMarkdown(full, prefix ? `${prefix}/${entry.name}` : entry.name);
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md")) {
        const stem = entry.name.slice(0, -3);
        const relId = prefix ? `${prefix}/${stem}` : stem;
        ids.add(relId);
        ids.add(stem);
      }
    }
  };

  for (const dirName of ["agents", "agent", "modes", "mode"]) {
    walkMarkdown(path.join(opencodeConfigDir, dirName));
  }

  return [...ids];
}

function killTree(child: ChildProcess | null): void {
  if (!child?.pid) return;
  try {
    if (IS_WIN) {
      spawn("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
    } else {
      process.kill(-child.pid, "SIGKILL");
    }
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {}
  }
}

function readReadyRegistry(readyFile: string, expectedNonce: string): ReadyRegistry | null {
  try {
    if (!fs.existsSync(readyFile)) return null;
    const parsed = JSON.parse(fs.readFileSync(readyFile, "utf8")) as ReadyRegistry;
    if (!parsed || parsed.nonce !== expectedNonce) return null;
    return parsed;
  } catch {
    return null;
  }
}

function verifySessionReady(
  readyFile: string,
  expectedNonce: string,
  sessionId: string,
  expectedCwd: string | undefined,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const reg = readReadyRegistry(readyFile, expectedNonce);
  if (!reg) {
    return { ok: false, reason: "Guard readiness registry is missing or nonce mismatch." };
  }
  const binding = reg.sessions?.[sessionId];
  if (!binding) {
    return {
      ok: false,
      reason: `Session ${sessionId} has no authoritative guard binding in ready registry.`,
    };
  }
  if (binding.relocated) {
    return {
      ok: false,
      reason: `Session ${sessionId} was relocated outside its authorized workspace.`,
    };
  }
  if (
    expectedCwd &&
    (process.platform === "win32"
      ? binding.locationDir.toLowerCase() !== expectedCwd.toLowerCase()
      : binding.locationDir !== expectedCwd)
  ) {
    return {
      ok: false,
      reason: `Session ${sessionId} location (${binding.locationDir}) does not match requested ACP cwd (${expectedCwd}).`,
    };
  }
  const locReg = reg.registrations?.[binding.locationDir];
  if (!locReg || !locReg.active || locReg.revoked || locReg.registrationId !== binding.registrationId) {
    return {
      ok: false,
      reason: `Guard registration for ${binding.locationDir} is inactive or revoked.`,
    };
  }
  return { ok: true };
}

async function waitForSessionReady(
  readyFile: string,
  expectedNonce: string,
  sessionId: string,
  expectedCwd: string | undefined,
): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  const deadline = Date.now() + PROMPT_READY_WAIT_MS;
  let lastReason = "Guard activation timed out.";
  while (Date.now() <= deadline) {
    const check = verifySessionReady(readyFile, expectedNonce, sessionId, expectedCwd);
    if (check.ok) return check;
    lastReason = check.reason;
    await new Promise((r) => setTimeout(r, PROMPT_POLL_MS));
  }
  return { ok: false, reason: lastReason };
}

function sendJsonRpcError(id: unknown, message: string): void {
  if (id === undefined || id === null) return;
  process.stdout.write(
    `${JSON.stringify({
      jsonrpc: "2.0",
      id,
      error: { code: -32000, message },
    })}\n`,
  );
}

async function main(): Promise<void> {
  const cfg = loadAndVerifyConfig();
  const extraArgs = process.argv.slice(2);
  const childEnv: NodeJS.ProcessEnv = { ...process.env };
  delete childEnv["BUN_BE_BUN"];
  if (cfg.gitBinDir) {
    childEnv["PATH"] = [cfg.gitBinDir, childEnv["PATH"]].filter(Boolean).join(path.delimiter);
  }

  // Transparent passthrough for `opencode api ...` (used by BB in accept-edits/full to PATCH session permissions)
  if (extraArgs[0] === "api") {
    const apiChild = spawn(cfg.opencodeBin, extraArgs, {
      cwd: process.cwd(),
      env: childEnv,
      stdio: "inherit",
      windowsHide: true,
    });
    apiChild.on("exit", (code) => process.exit(code ?? 1));
    apiChild.on("error", (err) => {
      process.stderr.write(`[opencode-sandbox-launcher] api passthrough failed: ${err.message}\n`);
      process.exit(1);
    });
    return;
  }

  // Pre-launch importability check of the verified guard module
  const mod = (await import(pathToFileURL(cfg.guardPluginEntryPath).href)) as {
    default?: { id?: string; setup?: unknown };
  };
  if (mod?.default?.id !== "opencode-sandbox-guard" || typeof mod.default.setup !== "function") {
    throw new Error("Guard plugin module failed export validation.");
  }

  const discoveredAgents = discoverGlobalAgentIds(cfg.opencodeConfigDir);
  const configContent = buildOpencodeConfigContent({
    guardPluginDir: cfg.guardPluginDir,
    agentIds: discoveredAgents,
  });

  const nonce = crypto.randomBytes(24).toString("hex");
  const runtimeDir = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-guard-acp-"));
  try {
    if (!IS_WIN) fs.chmodSync(runtimeDir, 0o700);
  } catch {}
  const readyFile = path.join(runtimeDir, `ready-${nonce.slice(0, 12)}.json`);

  delete childEnv["OPENCODE_CONFIG"];
  childEnv["OPENCODE_CONFIG_PROJECT_DISABLE"] = "1";
  childEnv["OPENCODE_CONFIG_CONTENT"] = configContent;
  childEnv["OPENCODE_SANDBOX_GUARD_CONFIG"] =
    process.env["OPENCODE_SANDBOX_GUARD_CONFIG"] ||
    path.join(os.homedir(), ".opencode-sandbox", "guard-config.json");
  childEnv["OPENCODE_GUARD_LAUNCH_NONCE"] = nonce;
  childEnv["OPENCODE_GUARD_READY_FILE"] = readyFile;

  const acpArgs = extraArgs.length > 0 ? extraArgs : ["acp"];

  const child = spawn(cfg.opencodeBin, acpArgs, {
    cwd: process.cwd(),
    env: childEnv,
    detached: !IS_WIN,
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  });

  const sessionCwds = new Map<string, string>();
  const pendingNewRequests = new Map<string | number, string>();
  let shuttingDown = false;

  const cleanup = () => {
    try {
      fs.rmSync(runtimeDir, { recursive: true, force: true });
    } catch {}
  };

  const failClosedShutdown = (reason: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    process.stderr.write(`[opencode-sandbox-launcher] FAIL-CLOSED: ${reason}\n`);
    killTree(child);
    cleanup();
    process.exit(1);
  };

  // Watch ready file for revocation during active turns
  const pollTimer = setInterval(() => {
    if (shuttingDown || sessionCwds.size === 0) return;
    const reg = readReadyRegistry(readyFile, nonce);
    if (!reg) return;
    for (const [sid, expectedCwd] of sessionCwds.entries()) {
      const binding = reg.sessions?.[sid];
      if (!binding) continue;
      if (binding.relocated) {
        failClosedShutdown(`Session ${sid} relocated mid-turn.`);
        return;
      }
      const loc = reg.registrations?.[binding.locationDir];
      if (loc && (!loc.active || loc.revoked)) {
        failClosedShutdown(`Guard revoked for ${expectedCwd} mid-turn.`);
        return;
      }
    }
  }, 250);

  // Forward child stderr directly
  child.stderr?.pipe(process.stderr);

  // Inspect child stdout JSON-RPC responses to capture sessionId from session/new and session/fork
  let outBuf = "";
  child.stdout?.on("data", (chunk: Buffer) => {
    const text = chunk.toString("utf8");
    process.stdout.write(text);
    outBuf += text;
    let nl = outBuf.indexOf("\n");
    while (nl !== -1) {
      const line = outBuf.slice(0, nl).trim();
      outBuf = outBuf.slice(nl + 1);
      if (line.startsWith("{")) {
        try {
          const msg = JSON.parse(line) as {
            id?: string | number;
            result?: { sessionId?: string };
          };
          if (msg.id !== undefined && pendingNewRequests.has(msg.id)) {
            const reqCwd = pendingNewRequests.get(msg.id)!;
            pendingNewRequests.delete(msg.id);
            const sid = msg.result?.sessionId;
            if (typeof sid === "string" && sid) {
              sessionCwds.set(sid, reqCwd);
            }
          }
        } catch {}
      }
      nl = outBuf.indexOf("\n");
    }
  });

  // Gate incoming ACP stdin JSON-RPC messages
  let inBuf = "";
  let stdinQueue: Promise<void> = Promise.resolve();

  const handleIncomingLine = async (rawLine: string) => {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith("{")) {
      child.stdin?.write(`${rawLine}\n`);
      return;
    }

    let msg: {
      id?: string | number;
      method?: string;
      params?: Record<string, unknown>;
    };
    try {
      msg = JSON.parse(trimmed);
    } catch {
      child.stdin?.write(`${rawLine}\n`);
      return;
    }

    const method = msg.method;
    const params = msg.params ?? {};

    if (
      method === "session/new" ||
      method === "session/load" ||
      method === "session/resume" ||
      method === "session/fork"
    ) {
      const rawCwd = typeof params["cwd"] === "string" ? params["cwd"] : process.cwd();
      let canonCwd = rawCwd;
      try {
        canonCwd = fs.realpathSync(rawCwd);
      } catch {}
      const existingSid = params["sessionId"];
      if (typeof existingSid === "string" && existingSid) {
        sessionCwds.set(existingSid, canonCwd);
      }
      if (msg.id !== undefined) {
        pendingNewRequests.set(msg.id, canonCwd);
      }
      child.stdin?.write(`${rawLine}\n`);
      return;
    }

    if (method === "session/prompt" || method === "_session/steering") {
      const sid = typeof params["sessionId"] === "string" ? params["sessionId"] : "";
      if (!sid) {
        sendJsonRpcError(msg.id, "Missing sessionId on guarded ACP prompt.");
        return;
      }
      const expectedCwd = sessionCwds.get(sid);
      const check = await waitForSessionReady(readyFile, nonce, sid, expectedCwd);
      if (!check.ok) {
        sendJsonRpcError(
          msg.id,
          `opencode-sandbox-guard failed activation check (fail-closed): ${check.reason}`,
        );
        failClosedShutdown(check.reason);
        return;
      }
    }

    child.stdin?.write(`${rawLine}\n`);
  };

  process.stdin.on("data", (chunk: Buffer) => {
    inBuf += chunk.toString("utf8");
    let nl = inBuf.indexOf("\n");
    while (nl !== -1) {
      const line = inBuf.slice(0, nl);
      inBuf = inBuf.slice(nl + 1);
      stdinQueue = stdinQueue.then(() => handleIncomingLine(line));
      nl = inBuf.indexOf("\n");
    }
  });

  process.stdin.on("end", () => {
    void stdinQueue.finally(() => child.stdin?.end());
  });

  for (const sig of ["SIGINT", "SIGTERM"] as const) {
    process.on(sig, () => {
      shuttingDown = true;
      clearInterval(pollTimer);
      killTree(child);
      cleanup();
      process.exit(0);
    });
  }

  child.on("exit", (code) => {
    clearInterval(pollTimer);
    cleanup();
    process.exit(code ?? 1);
  });
}

// Run CLI entrypoint only when executed directly (allows unit-testing exported helpers)
if (import.meta.main) {
  main().catch((cause) => {
    process.stderr.write(
      `[opencode-sandbox-launcher] fatal: ${cause instanceof Error ? cause.message : String(cause)}\n`,
    );
    process.exit(1);
  });
}
