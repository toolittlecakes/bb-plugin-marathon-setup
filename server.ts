import {
  cliCommand,
  defineCli,
  defineRpcContract,
  type BbPluginApi,
} from "@get-bb/plugin-sdk";
import { z } from "zod";
import {
  enableWindowsElevatedSandbox,
  runFullSetup,
  startWelcomeThreadInPersonal,
  type ProgressEvent,
  type RunInstallOutput,
} from "./src/shell/installer";
import { probeSetupStatus, type SetupStatusSnapshot } from "./src/shell/system-probe";

const jobStateSchema = z.object({
  status: z.enum(["idle", "running", "succeeded", "failed"]),
  jobId: z.string().nullable(),
  step: z.string(),
  message: z.string(),
  percent: z.number(),
  errorCode: z.string().nullable(),
  errorMessage: z.string().nullable(),
  result: z
    .object({
      opencodeBin: z.string(),
      codexBin: z.string(),
      defaultModel: z.string(),
      enabledPluginsCount: z.number(),
      skippedPluginsCount: z.number(),
      apiKeySaved: z.boolean(),
      verified: z.boolean(),
    })
    .nullable(),
});

export type SetupJobState = z.infer<typeof jobStateSchema>;

const setupStatusSchema = z.object({
  supported: z.boolean(),
  unsupportedReason: z.string().nullable(),
  platform: z.string(),
  arch: z.string(),
  remoteHostWarning: z.string().nullable(),
  gitVersion: z.string().nullable(),
  opencode: z.object({
    installed: z.boolean(),
    exactVersionMatch: z.boolean(),
    version: z.string().nullable(),
    binaryPath: z.string().nullable(),
  }),
  codexSandbox: z.object({
    installed: z.boolean(),
    version: z.string().nullable(),
    binaryPath: z.string().nullable(),
    configured: z.boolean(),
    windowsMode: z.enum(["unelevated", "elevated"]).nullable(),
    windowsCanElevate: z.boolean(),
    windowsIsElevated: z.boolean(),
  }),
  guardPlugin: z.object({
    installed: z.boolean(),
    integrityOk: z.boolean(),
    launcherConfigured: z.boolean(),
    path: z.string().nullable(),
  }),
  bb: z.object({
    languagePluginRunning: z.boolean(),
    hasOpencodeApiKey: z.boolean(),
    hasProjectConfigDisable: z.boolean(),
    acpOpencodeAvailable: z.boolean(),
    defaultProviderIsOpencode: z.boolean(),
    personalProjectFound: z.boolean(),
    marathonPluginsEnabled: z.number(),
    marathonPluginsTotal: z.number(),
    missingPluginIds: z.array(z.string()),
  }),
  readyForChat: z.boolean(),
  job: jobStateSchema,
});

export type SetupStatusPayload = z.infer<typeof setupStatusSchema>;

export const rpcContract = defineRpcContract({
  setup_status: {
    input: z.null(),
    output: setupStatusSchema,
  },
  setup_run: {
    input: z.object({
      apiKey: z.string().max(512).optional(),
      forceReinstall: z.boolean().optional(),
    }),
    output: z.object({
      started: z.boolean(),
      job: jobStateSchema,
    }),
  },
  setup_enable_elevated: {
    input: z.null(),
    output: z.union([
      z.object({ ok: z.literal(true), mode: z.literal("elevated"), detail: z.string() }),
      z.object({ ok: z.literal(false), code: z.string(), message: z.string() }),
    ]),
  },
  setup_start_welcome_chat: {
    input: z.null(),
    output: z.union([
      z.object({ ok: z.literal(true), threadId: z.string() }),
      z.object({ ok: z.literal(false), code: z.string(), message: z.string() }),
    ]),
  },
});

function idleJob(): SetupJobState {
  return {
    status: "idle",
    jobId: null,
    step: "idle",
    message: "",
    percent: 0,
    errorCode: null,
    errorMessage: null,
    result: null,
  };
}

function toPayload(
  snapshot: SetupStatusSnapshot,
  job: SetupJobState,
): SetupStatusPayload {
  return {
    ...snapshot,
    readyForChat: snapshot.readyForChat && job.status !== "running" && job.status !== "failed",
    bb: {
      ...snapshot.bb,
      missingPluginIds: [...snapshot.bb.missingPluginIds],
    },
    job,
  };
}

function formatResultSummary(out: RunInstallOutput): SetupJobState["result"] {
  return {
    opencodeBin: out.opencodeBin,
    codexBin: out.codexBin,
    defaultModel: out.defaultModel,
    enabledPluginsCount: out.enabledPlugins.length,
    skippedPluginsCount: out.skippedPlugins.length,
    apiKeySaved: out.apiKeySaved,
    verified: out.verified,
  };
}

export default async function plugin(bb: BbPluginApi) {
  let job: SetupJobState = idleJob();
  let disposed = false;

  const publishJob = () => {
    if (disposed) return;
    bb.realtime.publish("setup-progress", { job });
  };

  bb.onDispose(() => {
    disposed = true;
  });

  bb.rpc.register(rpcContract, {
    async setup_status() {
      const snapshot = await probeSetupStatus(bb);
      return toPayload(snapshot, job);
    },

    async setup_run(input) {
      if (job.status === "running") {
        return { started: false, job };
      }

      const jobId = `setup_${Date.now()}`;
      job = {
        status: "running",
        jobId,
        step: "starting",
        message: "Запускаю установку...",
        percent: 5,
        errorCode: null,
        errorMessage: null,
        result: null,
      };
      publishJob();

      const onProgress = (event: ProgressEvent) => {
        if (job.jobId !== jobId) return;
        job = {
          ...job,
          step: event.step,
          message: event.message,
          percent: event.percent,
        };
        publishJob();
      };

      void runFullSetup(
        bb,
        {
          apiKey: input.apiKey,
          forceReinstall: input.forceReinstall,
        },
        onProgress,
      )
        .then((res) => {
          if (job.jobId !== jobId) return;
          if (res.ok) {
            job = {
              status: "succeeded",
              jobId,
              step: "done",
              message: res.value.apiKeySaved
                ? "Готово! Ключ сохранён. В новом чате выберите DeepSeek Flash из OpenCode Go."
                : "Готово! Теперь откройте первый чат.",
              percent: 100,
              errorCode: null,
              errorMessage: null,
              result: formatResultSummary(res.value),
            };
          } else {
            bb.log.warn(`setup_run domain error (${res.error.code}): ${res.error.message}`);
            job = {
              status: "failed",
              jobId,
              step: "failed",
              message: res.error.message,
              percent: job.percent,
              errorCode: res.error.code,
              errorMessage: res.error.message,
              result: null,
            };
          }
          publishJob();
        })
        .catch((cause) => {
          const detail = cause instanceof Error ? cause.message : String(cause);
          const reason = cause instanceof Error && cause.cause instanceof Error ? " (" + cause.cause.message + ")" : "";
          const message = job.message + " " + detail + reason;
          bb.log.error(`setup_run unexpected error: ${message}`);
          if (job.jobId !== jobId) return;
          job = {
            status: "failed",
            jobId,
            step: "failed",
            message,
            percent: job.percent,
            errorCode: "setup.unexpected_error",
            errorMessage: message,
            result: null,
          };
          publishJob();
        });

      return { started: true, job };
    },

    async setup_enable_elevated() {
      const res = await enableWindowsElevatedSandbox(bb);
      if (!res.ok) {
        return {
          ok: false as const,
          code: res.error.code,
          message: res.error.message,
        };
      }
      bb.realtime.publish("setup-progress", { job });
      return { ok: true as const, mode: res.value.mode, detail: res.value.detail };
    },

    async setup_start_welcome_chat() {
      if (job.status === "running" || job.status === "failed") {
        return { ok: false as const, code: "welcome_chat.setup_incomplete", message: "Сначала завершите установку." };
      }
      const res = await startWelcomeThreadInPersonal(bb);
      if (!res.ok) {
        return {
          ok: false as const,
          code: res.error.code,
          message: res.error.message,
        };
      }
      return { ok: true as const, threadId: res.value.threadId };
    },
  });

  bb.cli.register(
    defineCli({
      name: "marathon-setup",
      summary: "Inspect AI Marathon onboarding setup status",
      description: "Inspect AI Marathon onboarding setup status",
      commands: {
        status: cliCommand({
          summary: "Show current OpenCode, OS sandbox, guard launcher and BB status",
          options: {
            json: {
              type: "boolean",
              description: "Emit machine-readable JSON",
            },
          },
          async run(input) {
            const snapshot = toPayload(await probeSetupStatus(bb), job);
            if (input.options.json) {
              return {
                exitCode: 0,
                stdout: `${JSON.stringify(snapshot, null, 2)}\n`,
              };
            }
            const stdout =
              [
                `Platform: ${snapshot.platform} (${snapshot.arch})`,
                `Git: ${snapshot.gitVersion ?? "not installed"}`,
                `Interface Language: ${snapshot.bb.languagePluginRunning ? "running" : "inactive"}`,
                `OpenCode: ${snapshot.opencode.exactVersionMatch ? snapshot.opencode.version ?? "2.5.1" : snapshot.opencode.version ?? "not installed"}`,
                `Codex sandbox: ${snapshot.codexSandbox.installed ? snapshot.codexSandbox.version ?? "installed" : "not installed"}${snapshot.codexSandbox.windowsMode ? ` [windows:${snapshot.codexSandbox.windowsMode}]` : ""}`,
                `Guard & launcher: ${snapshot.guardPlugin.integrityOk && snapshot.guardPlugin.launcherConfigured ? "verified" : "incomplete"}`,
                `OpenCode Go API key: ${snapshot.bb.hasOpencodeApiKey ? "configured" : "not set (free mode)"}`,
                `BB plugins: ${snapshot.bb.marathonPluginsEnabled}/${snapshot.bb.marathonPluginsTotal}`,
                `Ready for chat: ${snapshot.readyForChat ? "yes" : "no"}`,
              ].join("\n") + "\n";
            return { exitCode: 0, stdout };
          },
        }),
      },
    }),
  );
}
