import { describe, expect, test } from "bun:test";
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import plugin from "../server";

describe("bb-plugin-marathon-setup server contract", () => {
  test("reports status, spawns welcome chat in Personal, and refuses elevated on non-Windows", async () => {
    let capturedSpawn: Record<string, unknown> | null = null;
    const { bb, harness } = createFakePluginHost({
      pluginId: "marathon-setup",
      sdk: {
        system: {
          machineEnvironment: async () => ({
            builtInGit: { status: "not logged in", statusMessage: "" },
            variables: [{ name: "OPENCODE_API_KEY", note: "Go", secret: true, value: null }],
          }),
          config: async () =>
            ({
              generalSettings: {
                defaultProviderId: "acp-opencode",
                providerOrder: ["acp-opencode"],
              },
            }) as never,
        },
        providers: {
          list: async () =>
            [{ id: "acp-opencode", displayName: "opencode", available: true }] as never,
        },
        plugins: {
          list: async () =>
            ({
              plugins: [
                { id: "provider-acp", enabled: true },
                { id: "environment-personal-workspace", enabled: true },
              ],
            }) as never,
        },
        projects: {
          list: async () =>
            [
              { id: "proj_work", kind: "standard", name: "Work" },
              { id: "proj_personal", kind: "personal", name: "Personal" },
            ] as never,
        },
        threads: {
          spawn: async (arg: unknown) => {
            capturedSpawn = arg as Record<string, unknown>;
            return { id: "thr_welcome_1" } as never;
          },
        },
      },
    });

    await plugin(bb);

    try {
      const status = (await harness.behavior.callRpc("setup_status", null)) as {
        supported: boolean;
        bb: { hasOpencodeApiKey: boolean; defaultProviderIsOpencode: boolean };
      };
      expect(status.supported).toBe(true);
      expect(status.bb.hasOpencodeApiKey).toBe(true);
      expect(status.bb.defaultProviderIsOpencode).toBe(true);

      const chat = (await harness.behavior.callRpc(
        "setup_start_welcome_chat",
        null,
      )) as { ok: true; threadId: string };
      expect(chat).toEqual({ ok: true, threadId: "thr_welcome_1" });

      const spawnCalls = harness.inspection.sdk.callsTo("threads.spawn");
      expect(spawnCalls).toHaveLength(1);
      expect(capturedSpawn).not.toBeNull();
      expect(capturedSpawn!["projectId"]).toBe("proj_personal");
      expect(capturedSpawn!["providerId"]).toBe("acp-opencode");
      expect(capturedSpawn!["permissionMode"]).toBe("full");
      expect(capturedSpawn!["environment"]).toEqual({ type: "project-default" });

      if (process.platform !== "win32") {
        const elev = (await harness.behavior.callRpc(
          "setup_enable_elevated",
          null,
        )) as { ok: false; code: string };
        expect(elev.ok).toBe(false);
        expect(elev.code).toBe("windows_elevated.not_windows");
      }

      const cli = await harness.behavior.runCli(["status", "--json"]);
      expect(cli.exitCode).toBe(0);
      expect(JSON.parse(cli.stdout ?? "{}").bb.hasOpencodeApiKey).toBe(true);
    } finally {
      await harness.lifecycle.dispose();
    }
  });
});
