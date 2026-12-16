import { useCallback, useEffect, useState } from "react";
import {
  definePluginApp,
  experimental_usePluginId,
  useBbNavigate,
  useRealtime,
  useRpc,
} from "@get-bb/plugin-sdk/app";
import type { rpcContract, SetupJobState, SetupStatusPayload } from "./server";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Icon } from "@/components/ui/icon";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

function useSetupState() {
  const rpc = useRpc<typeof rpcContract>();
  const [status, setStatus] = useState<SetupStatusPayload | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const refetch = useCallback(() => {
    rpc.call("setup_status").then(
      (next) => {
        setStatus(next);
        setLoadError(null);
      },
      (cause: unknown) => {
        setLoadError(cause instanceof Error ? cause.message : String(cause));
      },
    );
  }, [rpc]);

  useEffect(() => {
    refetch();
  }, [refetch]);

  useRealtime("setup-progress", (payload) => {
    const data = payload as { job?: SetupJobState } | null;
    if (!data?.job) {
      refetch();
      return;
    }
    setStatus((prev) => (prev ? { ...prev, job: data.job! } : prev));
    if (data.job.status === "succeeded" || data.job.status === "failed") {
      refetch();
    }
  });

  return { rpc, status, loadError, refetch };
}

function StatusRow({
  ok,
  label,
  detail,
}: {
  ok: boolean;
  label: string;
  detail: string;
}) {
  return (
    <div className="flex items-center justify-between gap-3 py-2 text-sm">
      <div className="flex min-w-0 items-center gap-2.5">
        <Icon
          name={ok ? "CircleCheck" : "Circle"}
          className={cn(
            "size-4 shrink-0",
            ok ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground",
          )}
        />
        <span className="truncate font-medium text-foreground">{label}</span>
      </div>
      <span className="shrink-0 text-xs text-muted-foreground">{detail}</span>
    </div>
  );
}

function SetupBadge() {
  const { status } = useSetupState();
  if (!status || status.readyForChat) return null;
  return {
    text: "Setup",
    tone: "warning" as const,
    label: "Finish Marathon Setup",
  };
}

function MarathonSetupPage() {
  const { rpc, status, loadError, refetch } = useSetupState();
  const navigate = useBbNavigate();
  const pluginId = experimental_usePluginId();

  const [apiKey, setApiKey] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [elevating, setElevating] = useState(false);
  const [elevateNote, setElevateNote] = useState<string | null>(null);
  const [startingChat, setStartingChat] = useState(false);

  const isRunning = status?.job.status === "running";
  const isWindows = status?.platform === "win32";

  const handleInstall = async (forceReinstall = false) => {
    setActionError(null);
    setElevateNote(null);
    try {
      const trimmedKey = apiKey.trim();
      await rpc.call("setup_run", {
        ...(trimmedKey.length > 0 ? { apiKey: trimmedKey } : {}),
        forceReinstall,
      });
      setApiKey("");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : String(cause));
    }
  };

  const handleEnableElevated = async () => {
    setActionError(null);
    setElevateNote(null);
    setElevating(true);
    try {
      const res = await rpc.call("setup_enable_elevated");
      if (!res.ok) {
        setActionError(res.message);
      } else {
        setElevateNote(res.detail);
        refetch();
      }
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setElevating(false);
    }
  };

  const handleStartChat = async () => {
    setActionError(null);
    setStartingChat(true);
    try {
      const res = await rpc.call("setup_start_welcome_chat");
      if (!res.ok) {
        setActionError(res.message);
        return;
      }
      navigate.toThread(res.threadId);
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setStartingChat(false);
    }
  };

  const openExternal = (url: string) => {
    navigate.openUrl(url);
  };

  return (
    <div className="h-full overflow-y-auto p-4 md:p-6">
      <div className="mx-auto w-full max-w-2xl space-y-5">
        <div className="space-y-1.5">
          <h1 className="text-lg font-semibold tracking-tight text-foreground">
            Быстрая настройка марафона
          </h1>
          <p className="text-sm text-muted-foreground">
            Установим OpenCode, нативную OS-песочницу с авто-ревьювером и включим
            нужные плагины BB. После настройки этот плагин-установщик можно удалить —
            все инструменты и конфиги останутся на месте.
          </p>
        </div>

        {(loadError || actionError || status?.job.status === "failed") && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/40 bg-destructive/10 px-3.5 py-2.5 text-sm text-destructive"
          >
            {actionError ?? status?.job.errorMessage ?? loadError}
          </div>
        )}

        {elevateNote && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2.5 text-sm text-emerald-700 dark:text-emerald-300">
            {elevateNote}
          </div>
        )}

        {status?.remoteHostWarning && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-sm text-amber-700 dark:text-amber-300">
            {status.remoteHostWarning}
          </div>
        )}

        {status && !status.supported && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/40 bg-destructive/10 px-3.5 py-2.5 text-sm text-destructive"
          >
            {status.unsupportedReason ?? `Неподдерживаемая система: ${status.platform}/${status.arch}`}
          </div>
        )}

        {/* Step 1: OpenCode Go API key */}
        <Card className="space-y-3 p-4">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-0.5">
              <h2 className="text-sm font-semibold text-foreground">
                1. Ключ OpenCode Go
              </h2>
              <p className="text-xs text-muted-foreground">
                Нужен для стабильной работы моделей DeepSeek V4.1 Flash и безлимитного
                прохождения марафона. Можно оставить пустым, чтобы сначала попробовать
                бесплатную модель.
              </p>
            </div>
            {status?.bb.hasOpencodeApiKey && (
              <span className="shrink-0 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
                Ключ сохранён
              </span>
            )}
          </div>

          <div className="space-y-2 rounded-md bg-muted/50 p-3 text-xs text-muted-foreground">
            <p>
              1) Откройте{" "}
              <button
                type="button"
                className="font-medium text-foreground underline underline-offset-2"
                onClick={() => openExternal("https://opencode.ai/auth")}
              >
                opencode.ai/auth
              </button>
              , подключите OpenCode Go и скопируйте API-ключ.
            </p>
            <p>
              2) В настройках аккаунта OpenCode включите{" "}
              <span className="font-medium text-foreground">
                Settings → Privacy → Regions → Global
              </span>{" "}
              (требуется для DeepSeek V4.1 Flash).
            </p>
          </div>

          <Input
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder={
              status?.bb.hasOpencodeApiKey
                ? "Ключ уже сохранён (введите новый, только если хотите заменить)"
                : "Вставьте API-ключ OpenCode Go (необязательно для бесплатного старта)"
            }
            disabled={isRunning}
            autoComplete="off"
          />
        </Card>

        {/* Step 2: Install & configure */}
        <Card className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-0.5">
              <h2 className="text-sm font-semibold text-foreground">
                2. Установка и настройка системы
              </h2>
              <p className="text-xs text-muted-foreground">
                Скачает OpenCode и OS-песочницу Codex (~250 МБ), настроит
                авто-ревьювер и включит {status?.bb.marathonPluginsTotal ?? 16} плагинов BB.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button
                onClick={() => void handleInstall(false)}
                disabled={isRunning || !status?.supported}
              >
                <Icon
                  name={isRunning ? "Loading" : "Download"}
                  className={cn("mr-1.5 size-4", isRunning && "animate-spin")}
                />
                {isRunning
                  ? "Настраиваю..."
                  : status?.readyForChat
                    ? "Обновить настройки"
                    : "Установить и настроить всё"}
              </Button>
              {status?.readyForChat && !isRunning && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void handleInstall(true)}
                >
                  Переустановить
                </Button>
              )}
            </div>
          </div>

          {isRunning && status && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span>{status.job.message}</span>
                <span className="tabular-nums">{status.job.percent}%</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                <div
                  className="h-full bg-primary transition-all duration-300"
                  style={{ width: `${Math.max(5, status.job.percent)}%` }}
                />
              </div>
            </div>
          )}

          {status?.job.status === "succeeded" && (
            <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
              {status.job.message}
              {status.job.result && (
                <span className="ml-1 opacity-80">
                  (модель по умолчанию: {status.job.result.defaultModel})
                </span>
              )}
            </div>
          )}

          {status && (
            <div className="divide-y divide-border/70 border-t border-border/70 pt-1">
              <StatusRow
                ok={status.opencode.exactVersionMatch}
                label="OpenCode CLI (v2.5.1)"
                detail={status.opencode.version ?? "не установлен"}
              />
              <StatusRow
                ok={status.codexSandbox.installed && status.codexSandbox.configured}
                label="OS-песочница (Codex Sandbox)"
                detail={
                  status.codexSandbox.installed
                    ? isWindows
                      ? `активна (${status.codexSandbox.windowsMode ?? "unelevated"})`
                      : status.codexSandbox.version ?? "активна"
                    : "не установлена"
                }
              />
              <StatusRow
                ok={
                  status.guardPlugin.installed &&
                  status.guardPlugin.integrityOk &&
                  status.guardPlugin.launcherConfigured
                }
                label="Guard + fail-closed launcher + авто-ревьювер"
                detail={
                  status.guardPlugin.integrityOk && status.guardPlugin.launcherConfigured
                    ? "проверен (SHA-256)"
                    : "не настроен"
                }
              />
              <StatusRow
                ok={status.bb.marathonPluginsEnabled === status.bb.marathonPluginsTotal}
                label="Плагины BB для марафона"
                detail={`${status.bb.marathonPluginsEnabled} из ${status.bb.marathonPluginsTotal}`}
              />
              <StatusRow
                ok={status.bb.defaultProviderIsOpencode}
                label="Провайдер по умолчанию в BB"
                detail={
                  status.bb.defaultProviderIsOpencode ? "OpenCode (acp-opencode)" : "не выбран"
                }
              />
            </div>
          )}
        </Card>

        {/* Windows-only optional elevated firewall card */}
        {isWindows && status && (
          <Card className="space-y-3 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-foreground">
                    Дополнительно (Windows): усиленный фаервол
                  </h2>
                  {status.codexSandbox.windowsMode === "elevated" && (
                    <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
                      Включён
                    </span>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">
                  Базовый режим (<code className="font-mono">unelevated</code>) уже
                  работает без UAC и блокирует любую запись вне папки проекта + HTTPS.
                  Усиленный режим (<code className="font-mono">elevated</code>) один раз
                  запросит права администратора (UAC, ~35 сек) и добавит жёсткий
                  Windows Firewall даже на незашифрованный HTTP.
                </p>
              </div>
              {status.codexSandbox.windowsMode !== "elevated" && (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={
                    !status.codexSandbox.windowsCanElevate ||
                    !status.codexSandbox.installed ||
                    elevating ||
                    isRunning
                  }
                  onClick={() => void handleEnableElevated()}
                >
                  <Icon
                    name={elevating ? "Loading" : "Check"}
                    className={cn("mr-1.5 size-4", elevating && "animate-spin")}
                  />
                  {elevating
                    ? "Настраиваю UAC..."
                    : "Включить усиленный фаервол (elevated)"}
                </Button>
              )}
            </div>

            {!status.codexSandbox.windowsCanElevate &&
              status.codexSandbox.windowsMode !== "elevated" && (
                <p className="text-xs text-muted-foreground">
                  На этом аккаунте Windows нет прав администратора — кнопка отключена.
                  Базовая OS-защита уже активна и полностью подходит для марафона.
                </p>
              )}
          </Card>
        )}

        {/* Step 3: Start first chat in Personal + uninstall shortcut */}
        <Card className="flex flex-wrap items-center justify-between gap-3 p-4">
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold text-foreground">
              3. Первый чат в Personal
            </h2>
            <p className="text-xs text-muted-foreground">
              Откроет приветственный чат с OpenCode в режиме Approve (OS-песочница +
              авто-ревьювер с нативной кнопкой подтверждения при спорных действиях). Свою
              первую папку проекта вы создадите сами на первом занятии.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              onClick={() => void handleStartChat()}
              disabled={!status?.readyForChat || isRunning || startingChat}
            >
              <Icon
                name={startingChat ? "Loading" : "MessageSquarePlus"}
                className={cn("mr-1.5 size-4", startingChat && "animate-spin")}
              />
              {startingChat ? "Открываю чат..." : "Открыть первый чат"}
            </Button>
            {status?.readyForChat && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => navigate.experimental_toPluginManagement(pluginId)}
              >
                Удалить установщик
              </Button>
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}

function SettingsShortcut() {
  const navigate = useBbNavigate();
  return (
    <div className="flex items-center justify-between gap-3 rounded-lg border border-border p-3 text-sm">
      <span className="text-muted-foreground">
        Откройте мастер настройки, чтобы установить или обновить OpenCode и песочницу.
      </span>
      <Button size="sm" onClick={() => navigate.toPluginPanel("setup")}>
        Открыть мастер
      </Button>
    </div>
  );
}

export default definePluginApp((app) => {
  app.slots.navPanel({
    id: "setup",
    title: "Настройка марафона",
    icon: "Download",
    path: "setup",
    component: MarathonSetupPage,
    experimental_useBadge: SetupBadge,
  });

  app.slots.settingsSection({
    id: "setup-settings",
    title: "Мастер настройки марафона",
    description: "Установка OpenCode, нативной OS-песочницы и плагинов BB.",
    component: SettingsShortcut,
  });
});
