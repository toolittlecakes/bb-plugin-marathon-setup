import { describe, expect, test } from "bun:test";
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import plugin from "../server";
import { DEFAULT_FREE_MODEL, DEFAULT_GO_MODEL } from "../src/core/configs";

describe("bb-plugin-marathon-setup server contract", () => {
  test.each([
    { hasKey: false, expected: DEFAULT_FREE_MODEL },
    { hasKey: true, expected: DEFAULT_GO_MODEL },
  ])("opens Personal in Approve mode with $expected", async ({ hasKey, expected }) => {
    let capturedSpawn: Record<string, unknown> | null = null;
    const { bb, harness } = createFakePluginHost({
      pluginId: "marathon-setup",
      sdk: {
        system: {
          machineEnvironment: async () => ({
            builtInGit: { status: "not logged in", statusMessage: "" },
            variables: [
              ...(hasKey ? [{ name: "OPENCODE_API_KEY", note: "Go", secret: true, value: null }] : []),
              { name: "OPENCODE_CONFIG_PROJECT_DISABLE", note: "Guard", secret: true, value: null },
            ],
          }),
          config: async () =>
            ({
              primaryHostId: "host_local",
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
          getSettings: async () => ({ schema: {}, values: { customAgents: "[]" } }) as never,
        },
        projects: {
          list: async () =>
            [
              { id: "proj_work", kind: "standard", name: "Personal" },
              { id: "proj_real_personal", kind: "personal", name: "Personal" },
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
        bb: {
          hasOpencodeApiKey: boolean;
          hasProjectConfigDisable: boolean;
          defaultProviderIsOpencode: boolean;
          personalProjectFound: boolean;
        };
      };
      expect(status.supported).toBe(true);
      expect(status.bb.hasOpencodeApiKey).toBe(hasKey);
      expect(status.bb.hasProjectConfigDisable).toBe(true);
      expect(status.bb.defaultProviderIsOpencode).toBe(true);
      expect(status.bb.personalProjectFound).toBe(true);

      const chat = (await harness.behavior.callRpc("setup_start_welcome_chat", null)) as {
        ok: true;
        threadId: string;
      };
      expect(chat).toEqual({ ok: true, threadId: "thr_welcome_1" });
      expect(capturedSpawn!["projectId"]).toBe("proj_real_personal");
      expect(capturedSpawn!["providerId"]).toBe("acp-opencode");
      expect(capturedSpawn!["model"]).toBe(expected);
      expect(capturedSpawn!["permissionMode"]).toBe("accept-edits");

      if (process.platform !== "win32") {
        const elev = (await harness.behavior.callRpc("setup_enable_elevated", null)) as {
          ok: false;
          code: string;
        };
        expect(elev.ok).toBe(false);
        expect(elev.code).toBe("windows_elevated.not_windows");
      }

      const cli = await harness.behavior.runCli(["status", "--json"]);
      expect(cli.exitCode).toBe(0);
      expect(JSON.parse(cli.stdout ?? "{}").bb.hasProjectConfigDisable).toBe(true);
    } finally {
      await harness.lifecycle.dispose();
    }
  });

  test("refuses to spawn welcome chat when no kind===personal project exists (no projects[0] fallback)", async () => {
    const { bb, harness } = createFakePluginHost({
      pluginId: "marathon-setup",
      sdk: {
        projects: {
          list: async () =>
            [{ id: "proj_work", kind: "standard", name: "Personal" }] as never,
        },
      },
    });

    await plugin(bb);
    try {
      const chat = (await harness.behavior.callRpc("setup_start_welcome_chat", null)) as {
        ok: false;
        code: string;
      };
      expect(chat.ok).toBe(false);
      expect(chat.code).toBe("welcome_chat.no_personal_project");
    } finally {
      await harness.lifecycle.dispose();
    }
  });
});
