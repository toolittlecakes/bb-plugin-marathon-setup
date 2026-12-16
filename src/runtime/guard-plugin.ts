import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { GuardConfigFile } from "../core/configs";
import {
  buildStrictReviewerPrompt,
  classifyActionPolicy,
  extractPatchPaths,
  extractSanitizedTranscriptV2,
  inspectPathCanonical,
  isBlockedToolName,
  isProtectedWorkspaceMutationPath,
  isSensitiveCanonicalPath,
  parseStrictReviewerVerdict,
  sanitizeChildEnv,
} from "../core/security";

const DEFAULT_TIMEOUT_MS = 120_000;
const REVIEW_TIMEOUT_MS = 25_000;
const CONTEXT_TIMEOUT_MS = 4_000;
const MAX_REVIEW_ATTEMPTS = 2;
const RETRY_DELAY_MS = 800;
const MAX_OUTPUT_CHARS = 40_000;
const IS_WIN = process.platform === "win32";

const WRAPPED_TOOLS = ["shell", "read", "write", "edit", "patch", "glob", "grep"] as const;
const REMOVED_TOOLS = [
  "opencode_session_move",
  "opencode_worktree_create",
  "opencode_worktree_remove",
] as const;

const SHELL_DESCRIPTION = `Execute a shell command.
Commands run inside a native OS sandbox (codex sandbox) anchored to the workspace root by default: writes are allowed only inside the workspace directory, and network access is disabled.
If a command needed for the user's request requires network access, installing tools, or reading/writing outside the workspace, rerun shell with sandbox_permissions="require_escalated" and a short honest justification explaining why the user's request requires it. Every escalated command is reviewed by an automated security reviewer (which approves or denies). Omit sandbox_permissions and justification for normal sandboxed commands.`;

const SHELL_INPUT_SCHEMA = {
  type: "object",
  properties: {
    command: { type: "string", description: "Shell command string to execute." },
    workdir: {
      type: "string",
      description: "Optional working directory (must stay within the workspace unless require_escalated).",
    },
    timeout: {
      type: "number",
      description: "Optional timeout in milliseconds (default 120000).",
    },
    sandbox_permissions: {
      type: "string",
      enum: ["use_default", "require_escalated"],
      description:
        'Defaults to "use_default" (sandboxed). Use "require_escalated" to run on the host; requires justification.',
    },
    justification: {
      type: "string",
      description:
        'Short user-facing reason why this command must run outside the sandbox. Required with sandbox_permissions="require_escalated".',
    },
  },
  required: ["command"],
  additionalProperties: false,
};

interface ReadyRegistry {
  nonce: string;
  registrations: Record<
    string,
    {
      registrationId: string;
      active: boolean;
      revoked?: boolean;
      verifiedTools: string[];
      removedTools: string[];
      updatedAt: number;
    }
  >;
  sessions: Record<
    string,
    {
      locationDir: string;
      registrationId: string;
      relocated?: boolean;
      updatedAt: number;
    }
  >;
}

function getGuardConfigPath(): string {
  return (
    process.env["BB_SANDBOX_GUARD_CONFIG"] ||
    path.join(os.homedir(), ".bb-sandbox", "guard-config.json")
  );
}

function loadGuardConfigStrict(): GuardConfigFile {
  const cfgPath = getGuardConfigPath();
  const raw = fs.readFileSync(cfgPath, "utf8");
  const parsed = JSON.parse(raw) as Partial<GuardConfigFile>;
  if (
    parsed.version !== 2 ||
    typeof parsed.opencodeBin !== "string" ||
    typeof parsed.codexBin !== "string" ||
    typeof parsed.codexHome !== "string" ||
    typeof parsed.fsHelperPath !== "string" ||
    typeof parsed.trustedBunfigPath !== "string" ||
    typeof parsed.reviewerEmptyDir !== "string"
  ) {
    throw new Error(`Invalid guard-config.json at ${cfgPath}`);
  }
  return parsed as GuardConfigFile;
}

function appendAudit(
  logPath: string,
  event: string,
  data: Record<string, unknown> = {},
): void {
  try {
    fs.mkdirSync(path.dirname(logPath), { recursive: true, mode: 0o700 });
    const entry = JSON.stringify({ ts: new Date().toISOString(), event, ...data });
    fs.appendFileSync(logPath, `${entry}\n`, { encoding: "utf8", mode: 0o600 });
  } catch {
    // Audit write failure must not break enforcement
  }
}

function mutateReadyFile(
  updater: (reg: ReadyRegistry, nonce: string) => void,
): void {
  const readyFile = process.env["BB_GUARD_READY_FILE"];
  const nonce = process.env["BB_GUARD_LAUNCH_NONCE"];
  if (!readyFile || !nonce) return;

  let current: ReadyRegistry = { nonce, registrations: {}, sessions: {} };
  try {
    if (fs.existsSync(readyFile)) {
      const parsed = JSON.parse(fs.readFileSync(readyFile, "utf8")) as ReadyRegistry;
      if (parsed && parsed.nonce === nonce) {
        current = {
          nonce,
          registrations: parsed.registrations ?? {},
          sessions: parsed.sessions ?? {},
        };
      }
    }
  } catch {
    current = { nonce, registrations: {}, sessions: {} };
  }

  updater(current, nonce);
  fs.mkdirSync(path.dirname(readyFile), { recursive: true, mode: 0o700 });
  const tmpFile = `${readyFile}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(current), { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmpFile, readyFile);
}

function killProcessTree(childPid: number | undefined): void {
  if (!childPid) return;
  try {
    if (IS_WIN) {
      spawn("taskkill.exe", ["/PID", String(childPid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
    } else {
      process.kill(-childPid, "SIGKILL");
    }
  } catch {
    try {
      process.kill(childPid, "SIGKILL");
    } catch {}
  }
}

interface ProcessRunResult {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
  readonly error: string | null;
  readonly timedOut: boolean;
}

function runBoundedProcess(
  exe: string,
  args: readonly string[],
  options: {
    readonly cwd: string;
    readonly env: Record<string, string>;
    readonly timeoutMs: number;
    readonly stdinData?: string;
    readonly signal?: AbortSignal;
  },
): Promise<ProcessRunResult> {
  return new Promise((resolve) => {
    const child = spawn(exe, [...args], {
      cwd: options.cwd,
      env: options.env,
      detached: !IS_WIN,
      stdio: [options.stdinData !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
      windowsHide: true,
    });

    let stdout = "";
    let stderr = "";
    let totalBytes = 0;
    let truncated = false;
    let timedOut = false;

    const appendChunk = (target: "stdout" | "stderr", chunk: Buffer) => {
      if (totalBytes >= MAX_OUTPUT_CHARS) {
        truncated = true;
        return;
      }
      const text = chunk.toString("utf8");
      const remaining = MAX_OUTPUT_CHARS - totalBytes;
      const slice = text.length > remaining ? text.slice(0, remaining) : text;
      if (text.length > remaining) truncated = true;
      totalBytes += slice.length;
      if (target === "stdout") stdout += slice;
      else stderr += slice;
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child.pid);
    }, options.timeoutMs);

    const onAbort = () => killProcessTree(child.pid);
    options.signal?.addEventListener("abort", onAbort, { once: true });

    child.stdout?.on("data", (chunk: Buffer) => appendChunk("stdout", chunk));
    child.stderr?.on("data", (chunk: Buffer) => appendChunk("stderr", chunk));

    if (options.stdinData !== undefined && child.stdin) {
      child.stdin.write(options.stdinData);
      child.stdin.end();
    }

    child.on("error", (error) => {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onAbort);
      resolve({
        code: null,
        signal: null,
        stdout,
        stderr,
        truncated,
        error: error.message,
        timedOut,
      });
    });

    child.on("close", (code, sig) => {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onAbort);
      resolve({
        code,
        signal: sig,
        stdout,
        stderr,
        truncated,
        error: null,
        timedOut,
      });
    });
  });
}

function formatShellResult(
  result: ProcessRunResult,
  timeoutMs: number,
  label: string,
): string {
  const parts = [`[${label}]`];
  if (result.error) parts.push(`spawn error: ${result.error}`);
  if (result.timedOut) parts.push(`timed out after ${timeoutMs / 1000}s`);
  parts.push(
    `exit code: ${result.code ?? "none"}${result.signal ? ` (signal ${result.signal})` : ""}`,
  );
  if (result.stdout.trim()) parts.push(`stdout:\n${result.stdout}`);
  if (result.stderr.trim()) parts.push(`stderr:\n${result.stderr}`);
  if (result.truncated) parts.push("[output truncated]");
  return parts.join("\n");
}

function buildShellArgs(command: string, innerWorkdir?: string): string[] {
  if (IS_WIN) {
    const prefixed = innerWorkdir
      ? `Set-Location -LiteralPath '${innerWorkdir.replace(/'/g, "''")}'; ${command}`
      : command;
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", prefixed];
  }
  const sh = process.env["SHELL"] || "/bin/sh";
  const prefixed = innerWorkdir
    ? `cd -- '${innerWorkdir.replace(/'/g, "'\\''")}' && ${command}`
    : command;
  return [sh, "-lc", prefixed];
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out after ${ms}ms`)), ms);
    promise.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

interface OpencodePluginCtx {
  location?: { directory?: string };
  tool: {
    transform(fn: (editor: ToolEditor) => void): Promise<void>;
    hook(
      name: "execute.before",
      fn: (event: {
        tool?: string;
        sessionID?: string;
        info?: { name?: string; id?: string };
      }) => unknown,
    ): Promise<{ dispose(): void }>;
  };
  permission: {
    assert(req: {
      sessionID: string;
      agent?: string;
      source?: unknown;
      action: string;
      resources: string[];
      metadata?: Record<string, unknown>;
    }): Promise<void>;
    hook(
      name: "evaluate",
      fn: (event: {
        sessionID: string;
        agent?: string;
        action: string;
        resources?: readonly string[];
        metadata?: Record<string, unknown>;
        effect: "allow" | "deny" | "ask";
        message?: string;
      }) => Promise<void>,
    ): Promise<{ dispose(): void }>;
  };
  session: {
    get(input: { sessionID: string }): Promise<{
      id?: string;
      parentID?: string | null;
      location?: { directory?: string };
    }>;
    list(input?: { cursor?: string; limit?: number }): Promise<
      | Array<{ id?: string; location?: { directory?: string } }>
      | {
          data?: Array<{ id?: string; location?: { directory?: string } }>;
          items?: Array<{ id?: string; location?: { directory?: string } }>;
          nextCursor?: string | null;
          cursor?: string | null;
        }
    >;
    create(input: {
      title?: string;
      model?: { providerID: string; id: string };
      location?: { directory: string };
      permissions?: ReadonlyArray<{
        action: string;
        resource: string;
        effect: "allow" | "deny" | "ask";
      }>;
    }): Promise<{ id?: string; sessionID?: string }>;
    generate(input: {
      sessionID: string;
      prompt: string;
    }): Promise<{ text?: string }>;
    remove(input: { sessionID: string }): Promise<void>;
    context(input: { sessionID: string }): Promise<unknown[]>;
  };
  event?: {
    subscribe?: (
      eventType: string,
      handler: (ev: Record<string, unknown>) => void,
    ) => Promise<{ dispose(): void }> | { dispose(): void };
    on?: (
      eventType: string,
      handler: (ev: Record<string, unknown>) => void,
    ) => Promise<{ dispose(): void }> | { dispose(): void };
  };
}

interface ToolObject {
  description: string;
  input: unknown;
  execute: (
    input: Record<string, unknown>,
    context: {
      sessionID: string;
      agent?: string;
      messageID?: string;
      id?: string;
      signal?: AbortSignal;
      progress?: (p: { status: string }) => Promise<void>;
    },
  ) => Promise<unknown>;
}

interface ToolEditor {
  get(name: string): ToolObject | undefined;
  update(name: string, fn: (tool: ToolObject) => void): void;
  remove(name: string): void;
}

async function runEphemeralReviewer(
  ctx: OpencodePluginCtx,
  cfg: GuardConfigFile,
  prompt: string,
): Promise<string | null> {
  fs.mkdirSync(cfg.reviewerEmptyDir, { recursive: true, mode: 0o700 });
  for (let attempt = 1; attempt <= MAX_REVIEW_ATTEMPTS; attempt += 1) {
    let ephemeralId: string | null = null;
    try {
      const created = await withTimeout(
        ctx.session.create({
          title: "bb-guard-review",
          model: cfg.reviewerModel,
          location: { directory: cfg.reviewerEmptyDir },
          permissions: [{ action: "*", resource: "*", effect: "deny" }],
        }),
        REVIEW_TIMEOUT_MS,
      );
      ephemeralId = created?.id ?? created?.sessionID ?? null;
      if (!ephemeralId) {
        throw new Error("session.create returned no sessionID");
      }
      const res = await withTimeout(
        ctx.session.generate({ sessionID: ephemeralId, prompt }),
        REVIEW_TIMEOUT_MS,
      );
      return typeof res?.text === "string" ? res.text : "";
    } catch (cause) {
      appendAudit(cfg.logPath, "review_attempt_failed", {
        attempt,
        error: cause instanceof Error ? cause.message : String(cause),
      });
      if (attempt < MAX_REVIEW_ATTEMPTS) {
        await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
      }
    } finally {
      if (ephemeralId) {
        await ctx.session.remove({ sessionID: ephemeralId }).catch(() => {});
      }
    }
  }
  return null;
}

export default {
  id: "bb-sandbox-guard",
  async setup(ctx: OpencodePluginCtx) {
    const registrationId = crypto.randomUUID();
    const marker = `[bb-guard:${registrationId}]`;
    const disposables: Array<{ dispose(): void }> = [];
    let isLockdown = false;
    let lockdownReason = "";
    let cfg: GuardConfigFile | null = null;
    let canonicalLocationDir = "";

    const enterLockdown = (reason: string) => {
      isLockdown = true;
      lockdownReason = reason;
      if (cfg) appendAudit(cfg.logPath, "lockdown_entered", { reason });
      if (canonicalLocationDir) {
        try {
          mutateReadyFile((reg) => {
            reg.registrations[canonicalLocationDir] = {
              registrationId,
              active: false,
              verifiedTools: [],
              removedTools: [],
              updatedAt: Date.now(),
            };
          });
        } catch {}
      }
    };

    try {
      cfg = loadGuardConfigStrict();
      const rawLoc = ctx.location?.directory ?? process.cwd();
      canonicalLocationDir = fs.realpathSync(rawLoc);
    } catch (cause) {
      enterLockdown(
        `Failed to initialize guard config or location: ${cause instanceof Error ? cause.message : String(cause)}`,
      );
    }

    const sessionRoots = new Map<string, string>();
    const relocatedSessions = new Set<string>();

    const recordSessionBinding = (sessionId: string, dir: string | undefined) => {
      if (!sessionId || !canonicalLocationDir) return;
      try {
        const canonDir = dir ? fs.realpathSync(dir) : canonicalLocationDir;
        if (canonDir !== canonicalLocationDir) return;
        sessionRoots.set(sessionId, canonicalLocationDir);
        mutateReadyFile((reg) => {
          reg.sessions[sessionId] = {
            locationDir: canonicalLocationDir,
            registrationId,
            updatedAt: Date.now(),
          };
        });
      } catch {}
    };

    const removeSessionBinding = (sessionId: string, relocated = false) => {
      if (!sessionId) return;
      sessionRoots.delete(sessionId);
      if (relocated) relocatedSessions.add(sessionId);
      try {
        mutateReadyFile((reg) => {
          if (relocated) {
            reg.sessions[sessionId] = {
              locationDir: canonicalLocationDir,
              registrationId,
              relocated: true,
              updatedAt: Date.now(),
            };
          } else {
            delete reg.sessions[sessionId];
          }
        });
      } catch {}
    };

    const resolveAuthoritativeSessionRoot = async (
      sessionID: string,
    ): Promise<{ readonly root: string; readonly isChildSession: boolean }> => {
      if (isLockdown || !cfg || !canonicalLocationDir) {
        throw new Error(`bb-sandbox-guard LOCKDOWN: ${lockdownReason}`);
      }
      if (relocatedSessions.has(sessionID)) {
        throw new Error("Session was relocated outside its initial workspace root (blocked).");
      }
      const info = await withTimeout(ctx.session.get({ sessionID }), CONTEXT_TIMEOUT_MS);
      const rawDir = info?.location?.directory;
      if (!rawDir) {
        throw new Error("Session has no authoritative workspace directory.");
      }
      const canonDir = fs.realpathSync(rawDir);
      if (canonDir !== canonicalLocationDir) {
        relocatedSessions.add(sessionID);
        removeSessionBinding(sessionID, true);
        throw new Error(
          `Session workspace mismatch (${canonDir} !== ${canonicalLocationDir}) — fail-closed.`,
        );
      }
      const previous = sessionRoots.get(sessionID);
      if (previous && previous !== canonDir) {
        relocatedSessions.add(sessionID);
        removeSessionBinding(sessionID, true);
        throw new Error("Session workspace root mutated after start — fail-closed.");
      }
      sessionRoots.set(sessionID, canonDir);
      recordSessionBinding(sessionID, canonDir);
      const isChildSession = Boolean(info?.parentID);
      return { root: canonDir, isChildSession };
    };

    const runSandboxedFsHelper = async (
      workspaceRoot: string,
      payload: Record<string, unknown>,
      signal?: AbortSignal,
    ): Promise<Record<string, unknown>> => {
      if (!cfg) throw new Error("Guard config missing");
      const helperEnv = sanitizeChildEnv(process.env, {
        CODEX_HOME: cfg.codexHome,
        BUN_BE_BUN: "1",
      });
      const args = [
        "sandbox",
        "-P",
        cfg.profile,
        "-C",
        workspaceRoot,
        "--",
        cfg.opencodeBin,
        `--config=${cfg.trustedBunfigPath}`,
        "--no-env-file",
        cfg.fsHelperPath,
      ];
      const res = await runBoundedProcess(cfg.codexBin, args, {
        cwd: workspaceRoot,
        env: helperEnv,
        timeoutMs: 30_000,
        stdinData: JSON.stringify(payload),
        signal,
      });
      if (res.error || res.timedOut || res.code !== 0) {
        throw new Error(
          `Sandboxed file mutation failed: ${res.error ?? (res.timedOut ? "timed out" : res.stderr.trim() || `exit ${res.code}`)}`,
        );
      }
      return JSON.parse(res.stdout) as Record<string, unknown>;
    };

    // 1. Subscribe to pinned OpenCode v2.5.1 session lifecycle events BEFORE enumerating existing sessions
    try {
      const subFn = ctx.event?.subscribe ?? ctx.event?.on;
      if (typeof subFn === "function" && canonicalLocationDir) {
        const extractSessionEvent = (ev: Record<string, unknown>) => {
          const data = (ev["data"] as Record<string, unknown> | undefined) ?? ev;
          const sid =
            (data["sessionID"] as string | undefined) ??
            (data["id"] as string | undefined) ??
            ((data["session"] as Record<string, unknown> | undefined)?.["id"] as string | undefined);
          const dir =
            ((data["location"] as Record<string, unknown> | undefined)?.["directory"] as string | undefined) ??
            (((data["session"] as Record<string, unknown> | undefined)?.["location"] as Record<string, unknown> | undefined)?.["directory"] as string | undefined);
          return { sid, dir };
        };

        for (const eventName of ["session.created", "session.forked"] as const) {
          const handle = await subFn.call(ctx.event, eventName, (ev) => {
            const { sid, dir } = extractSessionEvent(ev);
            if (sid) recordSessionBinding(sid, dir);
          });
          if (handle) disposables.push(handle);
        }

        const delHandle = await subFn.call(ctx.event, "session.deleted", (ev) => {
          const { sid } = extractSessionEvent(ev);
          if (sid) removeSessionBinding(sid, false);
        });
        if (delHandle) disposables.push(delHandle);

        const moveHandle = await subFn.call(ctx.event, "session.moved", (ev) => {
          const { sid } = extractSessionEvent(ev);
          if (sid) removeSessionBinding(sid, true);
        });
        if (moveHandle) disposables.push(moveHandle);
      }
    } catch (cause) {
      enterLockdown(
        `Failed to subscribe to session lifecycle events: ${cause instanceof Error ? cause.message : String(cause)}`,
      );
    }

    // 2. Transform tools (Pass 1)
    try {
      await ctx.tool.transform((editor) => {
        for (const removed of REMOVED_TOOLS) {
          editor.remove(removed);
        }

        // Shell tool
        editor.update("shell", (tool) => {
          tool.description = `${SHELL_DESCRIPTION}\n${marker}`;
          tool.input = SHELL_INPUT_SCHEMA;
          tool.execute = async (input, context) => {
            const { root: workspaceRoot } = await resolveAuthoritativeSessionRoot(
              context.sessionID,
            );
            if (!cfg) throw new Error("Guard config missing");
            const command = typeof input["command"] === "string" ? input["command"].trim() : "";
            if (!command) throw new Error("command is required");
            const mode = (input["sandbox_permissions"] as string | undefined) ?? "use_default";
            const timeoutMs =
              typeof input["timeout"] === "number" &&
              Number.isFinite(input["timeout"]) &&
              input["timeout"] > 0
                ? input["timeout"]
                : DEFAULT_TIMEOUT_MS;

            const rawWorkdir =
              typeof input["workdir"] === "string" && input["workdir"].trim()
                ? input["workdir"].trim()
                : null;

            const started = Date.now();

            if (mode === "require_escalated") {
              const justification =
                typeof input["justification"] === "string" ? input["justification"].trim() : "";
              if (!justification) {
                throw new Error(
                  'justification is required when sandbox_permissions="require_escalated"',
                );
              }
              let resolvedCwd = workspaceRoot;
              if (rawWorkdir) {
                const inspected = inspectPathCanonical(rawWorkdir, workspaceRoot);
                if (!inspected.ok) throw new Error(inspected.message);
                resolvedCwd = inspected.canonicalPath;
              }
              await ctx.permission.assert({
                sessionID: context.sessionID,
                agent: context.agent,
                source: { type: "tool", messageID: context.messageID, id: context.id },
                action: "shell_escalated",
                resources: [command],
                metadata: {
                  input: {
                    command,
                    workdir: resolvedCwd,
                    workspaceRoot,
                    justification,
                  },
                },
              });
              const shArgs = buildShellArgs(command);
              const cleanEnv = sanitizeChildEnv(process.env);
              const result = await runBoundedProcess(shArgs[0]!, shArgs.slice(1), {
                cwd: resolvedCwd,
                env: cleanEnv,
                timeoutMs,
                signal: context.signal,
              });
              const wall = (Date.now() - started) / 1000;
              const combined = `${result.stdout}${result.stderr}`;
              return {
                content: formatShellResult(result, timeoutMs, "escalated-host"),
                output: {
                  exitCode: result.code ?? null,
                  wallTimeSeconds: wall,
                  output: combined,
                  truncated: result.truncated,
                },
              };
            }

            if (mode !== "use_default") {
              throw new Error(`Unsupported sandbox_permissions value: ${String(mode)}`);
            }

            let innerWorkdir: string | undefined;
            if (rawWorkdir) {
              const inspected = inspectPathCanonical(rawWorkdir, workspaceRoot);
              if (!inspected.ok) throw new Error(inspected.message);
              if (!inspected.insideWorkspace) {
                throw new Error(
                  `workdir "${rawWorkdir}" escapes workspace root "${workspaceRoot}". Use sandbox_permissions="require_escalated" with justification.`,
                );
              }
              innerWorkdir = inspected.canonicalPath;
            }

            const shArgs = buildShellArgs(command, innerWorkdir);
            const sandboxEnv = sanitizeChildEnv(process.env, {
              CODEX_HOME: cfg.codexHome,
            });
            const sandboxArgs = [
              "sandbox",
              "-P",
              cfg.profile,
              "-C",
              workspaceRoot,
              "--",
              ...shArgs,
            ];
            const result = await runBoundedProcess(cfg.codexBin, sandboxArgs, {
              cwd: workspaceRoot,
              env: sandboxEnv,
              timeoutMs,
              signal: context.signal,
            });
            const wall = (Date.now() - started) / 1000;
            const combined = `${result.stdout}${result.stderr}`;
            return {
              content: formatShellResult(result, timeoutMs, "codex-sandbox"),
              output: {
                exitCode: result.code ?? null,
                wallTimeSeconds: wall,
                output: combined,
                truncated: result.truncated,
              },
            };
          };
        });

        // Write tool (OS-sandboxed inside workspace; escalated outside)
        editor.update("write", (tool) => {
          const origExecute = tool.execute;
          tool.description = `${tool.description}\n${marker}`;
          tool.execute = async (input, context) => {
            const { root: workspaceRoot } = await resolveAuthoritativeSessionRoot(
              context.sessionID,
            );
            const target = (input["filePath"] ?? input["file_path"] ?? input["path"]) as
              | string
              | undefined;
            const content = input["content"];
            if (typeof target !== "string" || !target.trim() || typeof content !== "string") {
              throw new Error("write requires valid filePath and string content");
            }
            const inspected = inspectPathCanonical(target, workspaceRoot);
            if (!inspected.ok) throw new Error(inspected.message);
            if (
              isSensitiveCanonicalPath(inspected.canonicalPath, {
                opencodeConfigDir: cfg?.opencodeConfigDir,
              })
            ) {
              throw new Error(`Access to sensitive file blocked by bb-sandbox-guard: ${target}`);
            }
            if (
              inspected.insideWorkspace &&
              !isProtectedWorkspaceMutationPath(inspected.canonicalPath, workspaceRoot)
            ) {
              await runSandboxedFsHelper(
                workspaceRoot,
                {
                  op: "write",
                  workspaceRoot,
                  opencodeConfigDir: cfg?.opencodeConfigDir,
                  filePath: target,
                  content,
                },
                context.signal,
              );
              return { content: `Wrote ${inspected.canonicalPath} (via OS sandbox)` };
            }
            await ctx.permission.assert({
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
              action: "file_escalated",
              resources: [inspected.canonicalPath],
              metadata: {
                input: {
                  tool: "write",
                  path: inspected.canonicalPath,
                  contentPreview: content.slice(0, 600),
                  contentBytes: Buffer.byteLength(content, "utf8"),
                },
              },
            });
            return origExecute(input, context);
          };
        });

        // Edit tool (OS-sandboxed inside workspace; escalated outside)
        editor.update("edit", (tool) => {
          const origExecute = tool.execute;
          tool.description = `${tool.description}\n${marker}`;
          tool.execute = async (input, context) => {
            const { root: workspaceRoot } = await resolveAuthoritativeSessionRoot(
              context.sessionID,
            );
            const target = (input["filePath"] ?? input["file_path"] ?? input["path"]) as
              | string
              | undefined;
            const oldString = input["oldString"] ?? input["old_string"];
            const newString = input["newString"] ?? input["new_string"];
            if (
              typeof target !== "string" ||
              !target.trim() ||
              typeof oldString !== "string" ||
              typeof newString !== "string"
            ) {
              throw new Error("edit requires valid filePath, oldString, and newString");
            }
            const inspected = inspectPathCanonical(target, workspaceRoot);
            if (!inspected.ok) throw new Error(inspected.message);
            if (
              isSensitiveCanonicalPath(inspected.canonicalPath, {
                opencodeConfigDir: cfg?.opencodeConfigDir,
              })
            ) {
              throw new Error(`Access to sensitive file blocked by bb-sandbox-guard: ${target}`);
            }
            if (
              inspected.insideWorkspace &&
              !isProtectedWorkspaceMutationPath(inspected.canonicalPath, workspaceRoot)
            ) {
              await runSandboxedFsHelper(
                workspaceRoot,
                {
                  op: "edit",
                  workspaceRoot,
                  opencodeConfigDir: cfg?.opencodeConfigDir,
                  filePath: target,
                  oldString,
                  newString,
                  replaceAll: Boolean(input["replaceAll"] ?? input["replace_all"]),
                },
                context.signal,
              );
              return { content: `Edited ${inspected.canonicalPath} (via OS sandbox)` };
            }
            await ctx.permission.assert({
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
              action: "file_escalated",
              resources: [inspected.canonicalPath],
              metadata: {
                input: {
                  tool: "edit",
                  path: inspected.canonicalPath,
                  oldPreview: oldString.slice(0, 400),
                  newPreview: newString.slice(0, 400),
                },
              },
            });
            return origExecute(input, context);
          };
        });

        // Patch tool (OS-sandboxed inside workspace; unparsed fails closed; external escalated)
        editor.update("patch", (tool) => {
          const origExecute = tool.execute;
          tool.description = `${tool.description}\n${marker}`;
          tool.execute = async (input, context) => {
            const { root: workspaceRoot } = await resolveAuthoritativeSessionRoot(
              context.sessionID,
            );
            const patchText = (input["patchText"] ?? input["patch"] ?? input["input"]) as
              | string
              | undefined;
            if (typeof patchText !== "string" || !patchText.trim()) {
              throw new Error("patch requires non-empty patchText");
            }
            const targets = extractPatchPaths(patchText);
            if (targets.length === 0) {
              throw new Error("patch targets could not be determined — rejected fail-closed.");
            }
            const external: string[] = [];
            for (const rawTarget of targets) {
              const inspected = inspectPathCanonical(rawTarget, workspaceRoot);
              if (!inspected.ok) throw new Error(inspected.message);
              if (
                isSensitiveCanonicalPath(inspected.canonicalPath, {
                  opencodeConfigDir: cfg?.opencodeConfigDir,
                })
              ) {
                throw new Error(
                  `Access to sensitive file blocked by bb-sandbox-guard: ${rawTarget}`,
                );
              }
              if (
                !inspected.insideWorkspace ||
                isProtectedWorkspaceMutationPath(inspected.canonicalPath, workspaceRoot)
              ) {
                external.push(inspected.canonicalPath);
              }
            }

            if (external.length === 0) {
              const res = await runSandboxedFsHelper(
                workspaceRoot,
                {
                  op: "patch",
                  workspaceRoot,
                  opencodeConfigDir: cfg?.opencodeConfigDir,
                  patchText,
                },
                context.signal,
              );
              return { content: `Applied patch (via OS sandbox): ${JSON.stringify(res)}` };
            }

            await ctx.permission.assert({
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
              action: "file_escalated",
              resources: external,
              metadata: {
                input: {
                  tool: "patch",
                  paths: external,
                  patchPreview: patchText.slice(0, 800),
                },
              },
            });
            return origExecute(input, context);
          };
        });

        // Read tool
        editor.update("read", (tool) => {
          const origExecute = tool.execute;
          tool.description = `${tool.description}\n${marker}`;
          tool.execute = async (input, context) => {
            const { root: workspaceRoot } = await resolveAuthoritativeSessionRoot(
              context.sessionID,
            );
            const target = (input["filePath"] ?? input["file_path"] ?? input["path"]) as
              | string
              | undefined;
            if (typeof target !== "string" || !target.trim()) {
              throw new Error("read requires a valid file path");
            }
            const inspected = inspectPathCanonical(target, workspaceRoot);
            if (!inspected.ok) throw new Error(inspected.message);
            if (
              isSensitiveCanonicalPath(inspected.canonicalPath, {
                opencodeConfigDir: cfg?.opencodeConfigDir,
              })
            ) {
              throw new Error(`Access to sensitive file blocked by bb-sandbox-guard: ${target}`);
            }
            if (!inspected.insideWorkspace) {
              await ctx.permission.assert({
                sessionID: context.sessionID,
                agent: context.agent,
                source: { type: "tool", messageID: context.messageID, id: context.id },
                action: "file_escalated",
                resources: [inspected.canonicalPath],
                metadata: { input: { tool: "read", path: inspected.canonicalPath } },
              });
            }
            return origExecute(input, context);
          };
        });

        // Glob & grep tools
        for (const toolName of ["glob", "grep"] as const) {
          editor.update(toolName, (tool) => {
            const origExecute = tool.execute;
            tool.description = `${tool.description}\n${marker}`;
            tool.execute = async (input, context) => {
              const { root: workspaceRoot } = await resolveAuthoritativeSessionRoot(
                context.sessionID,
              );
              const rawTarget = input["path"];
              if (typeof rawTarget === "string" && rawTarget.trim()) {
                const inspected = inspectPathCanonical(rawTarget, workspaceRoot);
                if (!inspected.ok) throw new Error(inspected.message);
                if (
                  isSensitiveCanonicalPath(inspected.canonicalPath, {
                    opencodeConfigDir: cfg?.opencodeConfigDir,
                  })
                ) {
                  throw new Error(
                    `Access to sensitive path blocked by bb-sandbox-guard: ${rawTarget}`,
                  );
                }
                if (!inspected.insideWorkspace) {
                  await ctx.permission.assert({
                    sessionID: context.sessionID,
                    agent: context.agent,
                    source: { type: "tool", messageID: context.messageID, id: context.id },
                    action: "file_escalated",
                    resources: [inspected.canonicalPath],
                    metadata: { input: { tool: toolName, path: inspected.canonicalPath } },
                  });
                }
              }
              const res = (await origExecute(input, context)) as { content?: unknown };
              // Strip lines referencing sensitive secret files from grep/glob results
              if (typeof res?.content === "string") {
                const safeLines = res.content.split(/\r?\n/).filter((line) => {
                  const trimmed = line.trim();
                  if (!trimmed) return true;
                  const pathPart = trimmed.split(":")[0] ?? trimmed;
                  return !/(?:^|[\\/])(?:\.env(?:\.[^\\/]+)?|[^\\/]+\.(?:key|pem|p12|pfx)|id_(?:rsa|ed25519))$/i.test(
                    pathPart,
                  );
                });
                res.content = safeLines.join("\n");
              }
              return res;
            };
          });
        }
      });

      // 3. Pass 2 verification: confirm every wrapped tool retains our registration marker and removed tools are gone
      const verifiedTools: string[] = [];
      const removedVerified: string[] = [];
      await ctx.tool.transform((verifyEditor) => {
        for (const name of WRAPPED_TOOLS) {
          const t = verifyEditor.get(name);
          if (t && typeof t.description === "string" && t.description.includes(marker)) {
            verifiedTools.push(name);
          }
        }
        for (const name of REMOVED_TOOLS) {
          if (verifyEditor.get(name) === undefined) {
            removedVerified.push(name);
          }
        }
      });

      if (
        verifiedTools.length !== WRAPPED_TOOLS.length ||
        removedVerified.length !== REMOVED_TOOLS.length
      ) {
        enterLockdown(
          `Wrapper verification failed: wrapped=${verifiedTools.join(",")} removed=${removedVerified.join(",")}`,
        );
      }

      // 4. execute.before defense-in-depth (checks advertised tool name AND underlying info.name / info.id)
      const beforeReg = await ctx.tool.hook("execute.before", (event) => {
        if (isLockdown) {
          throw new Error(`bb-sandbox-guard LOCKDOWN: ${lockdownReason}`);
        }
        if (
          isBlockedToolName(event.tool) ||
          isBlockedToolName(event.info?.name) ||
          isBlockedToolName(event.info?.id)
        ) {
          throw new Error(
            `Tool "${event.info?.name ?? event.tool ?? "unknown"}" is blocked by bb-sandbox-guard.`,
          );
        }
      });
      disposables.push(beforeReg);

      // 5. Strict single-stage fail-closed LLM reviewer on permission.evaluate
      const permReg = await ctx.permission.hook("evaluate", async (event) => {
        if (event.effect === "deny") return;
        if (isLockdown || !cfg) {
          event.effect = "deny";
          event.message = `bb-sandbox-guard LOCKDOWN: ${lockdownReason}`;
          return;
        }

        let workspaceRoot = canonicalLocationDir;
        let isChildSession = false;
        try {
          const auth = await resolveAuthoritativeSessionRoot(event.sessionID);
          workspaceRoot = auth.root;
          isChildSession = auth.isChildSession;
        } catch (cause) {
          event.effect = "deny";
          event.message = cause instanceof Error ? cause.message : String(cause);
          return;
        }

        const policy = classifyActionPolicy({
          action: event.action,
          isChildSession,
          isLockdown,
        });

        if (policy.kind === "deny") {
          event.effect = "deny";
          event.message = policy.reason;
          appendAudit(cfg.logPath, "policy_deny", {
            action: event.action,
            reason: policy.reason,
          });
          return;
        }

        if (policy.kind === "allow") {
          return;
        }

        // Everything else requires strict LLM review with concrete action arguments and verified user intent
        const resources = Array.isArray(event.resources) ? [...event.resources] : [];
        const metadataInput = event.metadata?.["input"];
        const hasConcreteResource = resources.some((r) => r.trim().length > 0 && r.trim() !== "*");
        const hasConcreteInput =
          metadataInput !== undefined &&
          metadataInput !== null &&
          (typeof metadataInput !== "object" || Object.keys(metadataInput as object).length > 0);

        if (!hasConcreteResource && !hasConcreteInput) {
          event.effect = "deny";
          event.message = `Action "${event.action}" lacked concrete arguments to review safely — ask the user directly in chat.`;
          appendAudit(cfg.logPath, "review_deny_opaque", { action: event.action });
          return;
        }

        let messages: unknown[] = [];
        try {
          messages = await withTimeout(
            ctx.session.context({ sessionID: event.sessionID }),
            CONTEXT_TIMEOUT_MS,
          );
        } catch (cause) {
          event.effect = "deny";
          event.message = "Unable to read session context for security review (fail-closed).";
          appendAudit(cfg.logPath, "context_failed", {
            action: event.action,
            error: cause instanceof Error ? cause.message : String(cause),
          });
          return;
        }

        const transcript = extractSanitizedTranscriptV2(messages);
        if (transcript.userMessages.length === 0) {
          event.effect = "deny";
          event.message =
            "Cannot auto-approve without an explicit human user request in session history — ask the user in chat.";
          appendAudit(cfg.logPath, "review_deny_no_user_intent", { action: event.action });
          return;
        }

        const prompt = buildStrictReviewerPrompt({
          action: event.action,
          workspaceRoot,
          resources,
          metadataInput,
          transcript,
        });

        const rawResponse = await runEphemeralReviewer(ctx, cfg, prompt);
        if (rawResponse === null) {
          event.effect = "deny";
          event.message =
            "Security reviewer is temporarily unavailable (fail-closed in BB Full). Ask the user in chat or retry.";
          appendAudit(cfg.logPath, "review_unavailable", { action: event.action });
          return;
        }

        const verdict = parseStrictReviewerVerdict(rawResponse);
        appendAudit(cfg.logPath, `review_${verdict.decision}`, {
          action: event.action,
          reason: verdict.reason,
        });

        if (verdict.decision === "allow") {
          event.effect = "allow";
          event.message = verdict.reason;
          return;
        }

        event.effect = "deny";
        event.message = `${verdict.reason} Ask the user directly in chat for explicit confirmation if this action is truly needed.`;
      });
      disposables.push(permReg);

      // 6. Paginate ALL existing sessions for this location AFTER subscribing to events
      if (!isLockdown && canonicalLocationDir) {
        let cursor: string | undefined;
        let safetyPages = 0;
        while (safetyPages < 200) {
          safetyPages += 1;
          const page = await ctx.session.list(cursor ? { cursor, limit: 100 } : { limit: 100 });
          const items = Array.isArray(page)
            ? page
            : (page?.data ?? page?.items ?? []);
          for (const item of items) {
            if (item?.id) {
              recordSessionBinding(item.id, item.location?.directory);
            }
          }
          const next = Array.isArray(page) ? null : (page?.nextCursor ?? page?.cursor ?? null);
          if (!next || next === cursor) break;
          cursor = next;
        }

        // Publish live readiness ONLY after all 10 wrapper assertions + session enumeration succeeded
        mutateReadyFile((reg) => {
          reg.registrations[canonicalLocationDir] = {
            registrationId,
            active: true,
            verifiedTools,
            removedTools: removedVerified,
            updatedAt: Date.now(),
          };
        });
        if (cfg) {
          appendAudit(cfg.logPath, "plugin_ready", {
            locationDir: canonicalLocationDir,
            registrationId,
            verifiedTools: verifiedTools.length,
          });
        }
      }
    } catch (cause) {
      enterLockdown(
        `Unexpected setup failure: ${cause instanceof Error ? cause.message : String(cause)}`,
      );
    }

    // 7. Synchronous fail-closed termination on disposal (in `finally` so I/O failure cannot skip termination)
    return () => {
      try {
        for (const d of disposables) {
          try {
            d.dispose();
          } catch {}
        }
        if (canonicalLocationDir) {
          mutateReadyFile((reg) => {
            const cur = reg.registrations[canonicalLocationDir];
            if (!cur || cur.registrationId === registrationId) {
              reg.registrations[canonicalLocationDir] = {
                registrationId,
                active: false,
                revoked: true,
                verifiedTools: [],
                removedTools: [],
                updatedAt: Date.now(),
              };
            }
          });
        }
        if (cfg) appendAudit(cfg.logPath, "plugin_disposed", { registrationId });
      } catch {
        // Ignore I/O failures — process termination in finally is unconditional
      } finally {
        if (process.env["BB_GUARD_LAUNCH_NONCE"]) {
          try {
            process.kill(process.pid, "SIGKILL");
          } catch {}
          process.exit(1);
        }
      }
    };
  },
};
