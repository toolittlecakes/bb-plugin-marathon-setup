import type { InstallPaths, SupportedPlatform, WindowsSandboxMode } from "./platform";
import { domainError, err, ok, type Result } from "./result";

export interface ModelRef {
  readonly providerID: string;
  readonly id: string;
}

export const GO_MODEL_REF: ModelRef = {
  providerID: "opencode-go",
  id: "deepseek-v4.1-flash",
};

export const FREE_MODEL_REF: ModelRef = {
  providerID: "opencode",
  id: "deepseek-v4.1-flash-free",
};

export function formatModelId(ref: ModelRef): string {
  return `${ref.providerID}/${ref.id}`;
}

export const DEFAULT_GO_MODEL = formatModelId(GO_MODEL_REF);
export const DEFAULT_FREE_MODEL = formatModelId(FREE_MODEL_REF);

export const OPENCODE_BUILTIN_AGENT_IDS = [
  "build",
  "plan",
  "general",
  "explore",
  "compaction",
  "title",
  "summary",
] as const;

export const LANGUAGE_PLUGIN_ID = "i18n";
export const LANGUAGE_VERSION = "0.12.38";
export const LANGUAGE_PREFERENCE = "bb-plugin-i18n:language";

export const MARATHON_BUILTIN_PLUGINS = [
  "provider-acp",
  "environment-personal-workspace",
  "environment-project-checkout",
  "bb--provider-usage",
  "ask-user-question",
  "inline-vis",
  "monaco-editor",
  "pdf-preview",
  "bb--mcp-gateway",
  "secrets",
  "browser-automation",
  "bb--skills",
  "automations",
  "custom-instructions",
  "provider-retry",
  "keep-awake",
] as const;

export interface GuardConfigFile {
  readonly version: 2;
  readonly gitBinDir?: string;
  readonly opencodeBin: string;
  readonly codexBin: string;
  readonly codexBinSha256: string;
  readonly codexHome: string;
  readonly profile: "ws";
  readonly fsHelperPath: string;
  readonly fsHelperSha256: string;
  readonly guardPluginDir: string;
  readonly guardPluginEntryPath: string;
  readonly guardPluginSha256: string;
  readonly trustedBunfigPath: string;
  readonly reviewerEmptyDir: string;
  readonly opencodeConfigDir: string;
  readonly logPath: string;
  readonly reviewerModel: ModelRef;
}

export function buildCodexSandboxConfigToml(
  platform: SupportedPlatform,
  windowsMode: WindowsSandboxMode,
): string {
  const lines: string[] = [
    "# Managed by BB Marathon Setup (safe to keep after uninstalling the setup plugin)",
  ];
  if (platform === "win32") {
    lines.push("[windows]", `sandbox = "${windowsMode}"`, "");
  }
  lines.push(
    "[permissions.ws]",
    'filesystem = { ":root" = "read", ":project_roots" = "write" }',
    "network = { enabled = false }",
    "",
  );
  return lines.join("\n");
}

export function buildTrustedBunfigToml(): string {
  return [
    "# Trusted minimal Bun config for BB Marathon Setup launcher & sandbox helper",
    "preload = []",
    "",
  ].join("\n");
}

export function buildGuardPluginPackageJson(): string {
  return `${JSON.stringify(
    {
      name: "opencode-sandbox-guard",
      version: "2.0.0",
      type: "module",
      main: "./index.js",
      exports: { ".": "./index.js" },
    },
    null,
    2,
  )}\n`;
}

export function buildGuardConfigJson(config: GuardConfigFile): string {
  return `${JSON.stringify(config, null, 2)}\n`;
}

/**
 * Strips single-line (`//`) comments, block (`/* ... *\/`) comments, AND trailing commas
 * inside a single string-aware state machine so string literals (including URLs and
 * comma+brace sequences inside strings) are never corrupted.
 */
export function stripJsoncComments(raw: string): string {
  let noComments = "";
  let inString = false;
  let escape = false;
  let i = 0;

  while (i < raw.length) {
    const ch = raw[i];
    const next = raw[i + 1];

    if (inString) {
      noComments += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      noComments += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < raw.length && raw[i] !== "\n") i += 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < raw.length && !(raw[i] === "*" && raw[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }

    noComments += ch;
    i += 1;
  }

  // Second string-aware pass: drop trailing commas before `}` or `]` outside strings.
  let out = "";
  inString = false;
  escape = false;
  for (let j = 0; j < noComments.length; j += 1) {
    const ch = noComments[j];
    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let look = j + 1;
      while (look < noComments.length && /\s/.test(noComments[look]!)) {
        look += 1;
      }
      if (noComments[look] === "}" || noComments[look] === "]") {
        continue;
      }
    }
    out += ch;
  }

  return out;
}

export interface PermissionRule {
  readonly action: string;
  readonly resource: string;
  readonly effect: "allow" | "deny" | "ask";
}

const RESTRICTIVENESS: Readonly<Record<PermissionRule["effect"], number>> = {
  allow: 0,
  ask: 1,
  deny: 2,
};

export const HARD_DENY_PERMISSIONS: readonly PermissionRule[] = [
  { action: "execute", resource: "*", effect: "deny" },
  { action: "automation", resource: "*", effect: "deny" },
  { action: "subagent", resource: "*", effect: "deny" },
  { action: "task", resource: "*", effect: "deny" },
  { action: "opencode_session_move", resource: "*", effect: "deny" },
  { action: "opencode_worktree_create", resource: "*", effect: "deny" },
  { action: "opencode_worktree_remove", resource: "*", effect: "deny" },
  { action: "bb-bridge_update_environment_directory", resource: "*", effect: "deny" },
];

export const GUARDED_BASE_PERMISSIONS: readonly PermissionRule[] = [
  ...HARD_DENY_PERMISSIONS,
  { action: "read", resource: ".env", effect: "deny" },
  { action: "read", resource: ".env.*", effect: "deny" },
  { action: "read", resource: "*.key", effect: "deny" },
  { action: "read", resource: "*.pem", effect: "deny" },
  { action: "shell_escalated", resource: "*", effect: "ask" },
  { action: "file_escalated", resource: "*", effect: "ask" },
  { action: "webfetch", resource: "*", effect: "ask" },
  { action: "websearch", resource: "*", effect: "ask" },
];

/**
 * Merges required security settings into an existing opencode.jsonc without weakening
 * any more-restrictive user permission rule (e.g. an existing `deny` is never downgraded).
 */
export function mergeOpencodeConfig(
  existingRaw: string | null,
  options: { readonly defaultModel: string },
): Result<string> {
  let parsed: Record<string, unknown> = {};
  if (existingRaw && existingRaw.trim().length > 0) {
    try {
      const value: unknown = JSON.parse(stripJsoncComments(existingRaw));
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        return err(
          domainError(
            "opencode_config.invalid_root",
            "Existing opencode.jsonc root must be a JSON object.",
          ),
        );
      }
      parsed = { ...(value as Record<string, unknown>) };
    } catch (cause) {
      return err(
        domainError(
          "opencode_config.parse_failed",
          `Could not parse existing opencode.jsonc: ${cause instanceof Error ? cause.message : String(cause)}`,
        ),
      );
    }
  }

  if (typeof parsed["$schema"] !== "string") {
    parsed["$schema"] = "https://opencode.ai/config.json";
  }
  parsed["model"] = options.defaultModel;
  parsed["automations"] = false;
  parsed["formatter"] = false;

  const existingPermissions = Array.isArray(parsed["permissions"])
    ? (parsed["permissions"] as unknown[]).filter(
        (item): item is PermissionRule =>
          Boolean(item) &&
          typeof item === "object" &&
          typeof (item as Record<string, unknown>)["action"] === "string" &&
          typeof (item as Record<string, unknown>)["resource"] === "string" &&
          ((item as Record<string, unknown>)["effect"] === "allow" ||
            (item as Record<string, unknown>)["effect"] === "ask" ||
            (item as Record<string, unknown>)["effect"] === "deny"),
      )
    : [];

  const mergedPermissions: PermissionRule[] = [...existingPermissions];
  for (const required of GUARDED_BASE_PERMISSIONS) {
    const idx = mergedPermissions.findIndex(
      (rule) =>
        rule.action === required.action && rule.resource === required.resource,
    );
    if (idx >= 0) {
      const current = mergedPermissions[idx]!;
      // Never weaken an existing stricter user rule
      if (RESTRICTIVENESS[required.effect] >= RESTRICTIVENESS[current.effect]) {
        mergedPermissions[idx] = required;
      }
    } else {
      mergedPermissions.push(required);
    }
  }
  parsed["permissions"] = mergedPermissions;

  return ok(`${JSON.stringify(parsed, null, 2)}\n`);
}

/**
 * Builds the `OPENCODE_CONFIG_CONTENT` JSON payload loaded in OpenCode's `above` layer
 * (after global and project configs). Disables native automations, formatters, idle
 * location eviction, pins the guard plugin directory, and denies `execute` across
 * every built-in and discovered agent ID.
 */
export function buildOpencodeConfigContent(options: {
  readonly guardPluginDir: string;
  readonly agentIds: readonly string[];
}): string {
  const uniqueAgents = Array.from(
    new Set([...OPENCODE_BUILTIN_AGENT_IDS, ...options.agentIds]),
  ).filter((id) => id.trim().length > 0);

  const agents: Record<string, { readonly permissions: readonly PermissionRule[] }> = {};
  for (const agentId of uniqueAgents) {
    agents[agentId] = { permissions: HARD_DENY_PERMISSIONS };
  }

  return JSON.stringify({
    automations: false,
    formatter: false,
    experimental: {
      location_idle_timeout: false,
    },
    plugins: [options.guardPluginDir],
    permissions: GUARDED_BASE_PERMISSIONS,
    agents,
  });
}

export interface CustomAcpAgentEntry {
  readonly id: string;
  readonly displayName: string;
  readonly command: string;
  readonly args?: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly dialect?: string;
  readonly providerUsage?: boolean;
  readonly supportsManualCompaction?: boolean;
  readonly [key: string]: unknown;
}

/**
 * Replaces or inserts the `"opencode"` entry in `provider-acp`'s `customAgents` JSON array
 * while preserving all other user custom ACP agents untouched.
 */
export function mergeProviderAcpCustomAgents(
  existingJson: string | undefined,
  paths: InstallPaths,
): Result<string> {
  let existing: CustomAcpAgentEntry[] = [];
  if (existingJson && existingJson.trim().length > 0) {
    try {
      const parsed: unknown = JSON.parse(existingJson);
      if (!Array.isArray(parsed)) {
        return err(
          domainError(
            "provider_acp.invalid_custom_agents",
            "Existing provider-acp customAgents setting is not a JSON array.",
          ),
        );
      }
      existing = parsed.filter(
        (item): item is CustomAcpAgentEntry =>
          Boolean(item) &&
          typeof item === "object" &&
          typeof (item as Record<string, unknown>)["id"] === "string",
      );
    } catch (cause) {
      return err(
        domainError(
          "provider_acp.parse_failed",
          `Could not parse provider-acp customAgents: ${cause instanceof Error ? cause.message : String(cause)}`,
        ),
      );
    }
  }

  const guardedOpencodeEntry: CustomAcpAgentEntry = {
    id: "opencode",
    displayName: "opencode",
    command: paths.opencodeBin,
    args: [
      `--config=${paths.trustedBunfigPath}`,
      "--no-env-file",
      paths.launcherPath,
      "acp",
    ],
    env: {
      BUN_BE_BUN: "1",
      OPENCODE_SANDBOX_GUARD_CONFIG: paths.guardConfigPath,
      OPENCODE_CONFIG_PROJECT_DISABLE: "1",
    },
    dialect: "opencode",
    providerUsage: true,
    supportsManualCompaction: true,
  };

  const filtered = existing.filter((entry) => entry.id !== "opencode");
  return ok(JSON.stringify([...filtered, guardedOpencodeEntry]));
}

export function buildWelcomePrompt(options: {
  readonly hasApiKey: boolean;
  readonly model: string;
}): string {
  const modeLine = options.hasApiKey
    ? `Пользователь подключил OpenCode Go (модель: ${options.model}).`
    : `Пользователь стартовал на бесплатной модели OpenCode (${options.model}).`;
  return [
    "Привет! Я только что настроил BB + OpenCode через установщик марафона.",
    modeLine,
    "Сделай короткую самопроверку (1–2 быстрые команды в песочнице: покажи текущую ОС и рабочую папку), затем поприветствуй меня дружелюбно по-русски без лишней воды и подскажи 2 простых следующих шага: 1) с чем можно начать прямо здесь в Personal; 2) как в BB создать свою первую папку проекта, когда перейдём к заданиям марафона.",
  ].join("\n\n");
}
