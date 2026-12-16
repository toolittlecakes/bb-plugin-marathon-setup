import type { SupportedPlatform, WindowsSandboxMode } from "./platform";
import { domainError, err, ok, type Result } from "./result";

export const DEFAULT_GO_MODEL = "opencode-go/deepseek-v4.1-flash";
export const DEFAULT_FREE_MODEL = "opencode/deepseek-v4.1-flash-free";
export const DEFAULT_GO_REVIEWER = {
  providerID: "opencode-go",
  id: "deepseek-v4.1-flash",
} as const;
export const DEFAULT_FREE_REVIEWER = {
  providerID: "opencode",
  id: "deepseek-v4.1-flash-free",
} as const;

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

export interface ReviewerModelRef {
  readonly providerID: string;
  readonly id: string;
}

export interface GuardConfigFile {
  readonly version: 1;
  readonly codexBin: string;
  readonly codexHome: string;
  readonly profile: "ws";
  readonly logPath: string;
  readonly reviewerModel: ReviewerModelRef;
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

export function buildGuardConfigJson(config: GuardConfigFile): string {
  return `${JSON.stringify(config, null, 2)}\n`;
}

/**
 * Strips single-line (`//`) and block (`/* ... *\/`) comments as well as trailing commas
 * outside string literals so JSONC configs can be parsed reliably without extra dependencies.
 */
export function stripJsoncComments(raw: string): string {
  let out = "";
  let inString = false;
  let escape = false;
  let i = 0;

  while (i < raw.length) {
    const ch = raw[i];
    const next = raw[i + 1];

    if (inString) {
      out += ch;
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
      out += ch;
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

    out += ch;
    i += 1;
  }

  return out.replace(/,\s*([}\]])/g, "$1");
}

interface PermissionRule {
  readonly action: string;
  readonly resource: string;
  readonly effect: "allow" | "deny" | "ask";
}

const REQUIRED_PERMISSIONS: readonly PermissionRule[] = [
  { action: "read", resource: "*", effect: "allow" },
  { action: "read", resource: ".env", effect: "deny" },
  { action: "read", resource: ".env.*", effect: "deny" },
  { action: "read", resource: "*.key", effect: "deny" },
  { action: "read", resource: "*.pem", effect: "deny" },
  { action: "shell", resource: "*", effect: "allow" },
  { action: "shell_escalated", resource: "*", effect: "ask" },
  { action: "file_escalated", resource: "*", effect: "ask" },
  { action: "network_escalated", resource: "*", effect: "ask" },
];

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

  const existingPermissions = Array.isArray(parsed["permissions"])
    ? (parsed["permissions"] as unknown[]).filter(
        (item): item is PermissionRule =>
          Boolean(item) &&
          typeof item === "object" &&
          typeof (item as Record<string, unknown>)["action"] === "string" &&
          typeof (item as Record<string, unknown>)["resource"] === "string",
      )
    : [];

  const mergedPermissions: PermissionRule[] = [...existingPermissions];
  for (const required of REQUIRED_PERMISSIONS) {
    const idx = mergedPermissions.findIndex(
      (rule) =>
        rule.action === required.action && rule.resource === required.resource,
    );
    if (idx >= 0) {
      mergedPermissions[idx] = required;
    } else {
      mergedPermissions.push(required);
    }
  }
  parsed["permissions"] = mergedPermissions;

  return ok(`${JSON.stringify(parsed, null, 2)}\n`);
}

const AGENTS_MARKER_START = "<!-- bb-marathon-sandbox:start -->";
const AGENTS_MARKER_END = "<!-- bb-marathon-sandbox:end -->";

const AGENTS_SANDBOX_BLOCK = `${AGENTS_MARKER_START}
## Sandbox & Escalation Rules

- Shell commands run inside an OS sandbox by default: writes are allowed only inside the current workspace directory, and network access is disabled.
- File tools (\`write\`, \`edit\`, \`patch\`, \`read\`, \`glob\`, \`grep\`) are also confined to the workspace directory, and secret files (\`.env*\`, \`*.key\`, \`*.pem\`, \`~/.ssh\`, \`~/.aws\`) are blocked.
- When a task genuinely requires network access, installing system tools (\`winget\`, \`brew\`, \`uv\`, \`node\`, \`git\`), or writing/reading outside the workspace, rerun \`shell\` with \`sandbox_permissions="require_escalated"\` and a concise, honest \`justification\` explaining why the user's request needs it.
- Do not try to bypass the sandbox silently; always escalate explicitly so the automated security reviewer (or the user) can approve it.
${AGENTS_MARKER_END}`;

export function mergeAgentsMd(existingRaw: string | null): string {
  if (!existingRaw || existingRaw.trim().length === 0) {
    return `# Agent Guidelines\n\n${AGENTS_SANDBOX_BLOCK}\n`;
  }
  const startIdx = existingRaw.indexOf(AGENTS_MARKER_START);
  const endIdx = existingRaw.indexOf(AGENTS_MARKER_END);
  if (startIdx >= 0 && endIdx > startIdx) {
    const before = existingRaw.slice(0, startIdx).trimEnd();
    const after = existingRaw.slice(endIdx + AGENTS_MARKER_END.length).trimStart();
    return [before, AGENTS_SANDBOX_BLOCK, after]
      .filter((part) => part.length > 0)
      .join("\n\n")
      .concat("\n");
  }
  return `${existingRaw.trimEnd()}\n\n${AGENTS_SANDBOX_BLOCK}\n`;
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
