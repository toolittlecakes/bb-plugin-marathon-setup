import { useCallback, useEffect, useState } from "react";
import {
  definePluginApp,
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
import { LANGUAGE_PREFERENCE } from "./src/core/configs";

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

  const [apiKey, setApiKey] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [elevating, setElevating] = useState(false);
  const [elevateNote, setElevateNote] = useState<string | null>(null);
  const [startingChat, setStartingChat] = useState(false);

  const isRunning = status?.job.status === "running";
  const isWindows = status?.platform === "win32";

  const handleInstall = async (options: { forceReinstall?: boolean; apiKey?: string } = {}) => {
    setActionError(null);
    setElevateNote(null);
    try {
      const reload = status?.bb.languagePluginRunning && localStorage.getItem(LANGUAGE_PREFERENCE) !== "ru";
      localStorage.setItem(LANGUAGE_PREFERENCE, "ru");
      const { job, started } = await rpc.call("setup_run", options);
      if (started && options.apiKey) setApiKey("");
      if (reload) window.location.reload();
      if (job.status !== "running") refetch();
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

  return (
    <div className="h-full overflow-y-auto p-4 md:p-6">
      <div className="mx-auto w-full max-w-2xl space-y-5">
        <div className="space-y-1.5">
          <h1 className="text-lg font-semibold tracking-tight text-foreground">
            Быстрая настройка марафона
          </h1>
          <p className="text-sm text-muted-foreground">
            {status?.bb.hasOpencodeApiKey
              ? "Ключ OpenCode Go сохранён в BB. Если нужно, его можно заменить внизу."
              : "Начните бесплатно с DeepSeek. Карта и ключ для этого не нужны."}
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

        <Card className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-0.5">
              <h2 className="text-sm font-semibold text-foreground">
                1. Установка и настройка BB
              </h2>
              <p className="text-xs text-muted-foreground">
                Установим OpenCode, сделаем его основным агентом и настроим защиту файлов.
                Если нет Git, добавим и его. За русский язык отвечает плагин Interface Language
                от arzner. У него будет доступ к интерфейсу и данным BB.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant={status?.readyForChat ? "outline" : "default"}
                onClick={() => void handleInstall()}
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
                  onClick={() => void handleInstall({ forceReinstall: true })}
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

          {status && !isRunning && (
            <details className="divide-y divide-border/70 border-t border-border/70 pt-1">
              <summary className="cursor-pointer py-1 text-xs text-muted-foreground">Что установлено</summary>
              <StatusRow
                ok={!!status.gitVersion}
                label={isWindows ? "Git для Windows" : "Git"}
                detail={status.gitVersion ?? "не установлен"}
              />
              <StatusRow
                ok={status.bb.languagePluginRunning}
                label="Interface Language"
                detail={status.bb.languagePluginRunning ? "включён" : "не подключён"}
              />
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
                label="Проверка команд и защита файлов"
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
            </details>
          )}
        </Card>

        <Card className="flex flex-wrap items-center justify-between gap-3 p-4">
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold text-foreground">
              2. Первый чат в Personal
            </h2>
            <p className="text-xs text-muted-foreground">
              Мы уже придумали первое задание. OpenCode сам проверит, на каком компьютере
              он работает, и ответит по-русски. Чат откроется в режиме «Принятие правок».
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
          </div>
        </Card>

        <Card className="p-4">
          <details className="space-y-3 text-sm">
            <summary className="cursor-pointer font-semibold text-foreground">
              Подключить OpenCode Go
              <span className="ml-2 text-xs font-normal text-muted-foreground">
                {status?.bb.hasOpencodeApiKey ? "Ключ сохранён" : "Необязательно"}
              </span>
            </summary>
            <p>
              Если бесплатной модели станет мало, можно подключить платную подписку.
              Хотите оплатить рублями? Напишите Джину в Telegram «Хочу Go».
            </p>
            <ol className="list-decimal space-y-2 pl-5 text-muted-foreground">
              <li>
                Откройте{" "}
                <button
                  type="button"
                  className="font-medium text-foreground underline underline-offset-2"
                  onClick={() => navigate.openUrl("https://opencode.ai/console/go")}
                >
                  личный кабинет OpenCode
                </button>
                . Для DeepSeek нужен режим Settings → Privacy → Regions → Global.
                Запросы могут обрабатываться в других странах.
              </li>
              <li>
                В рабочем пространстве с активной подпиской Go откройте меню аккаунта →
                API keys → Create API key. Назовите ключ и нажмите Create.
              </li>
              <li>
                Скопируйте ключ и вставьте сюда. Ключ сохранится в переменных окружения BB
                на этом компьютере. Никому его не отправляйте.
              </li>
            </ol>
            <Input
              type="password"
              aria-label="Ключ OpenCode Go"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={status?.bb.hasOpencodeApiKey ? "Новый ключ для замены" : "Ключ OpenCode Go"}
              disabled={isRunning}
              autoComplete="off"
            />
            <Button
              onClick={() => void handleInstall({ apiKey: apiKey.trim() })}
              disabled={!apiKey.trim() || isRunning || !status?.supported}
            >
              {isRunning ? "Настраиваю..." : status?.readyForChat ? "Применить ключ" : "Установить с ключом"}
            </Button>
          </details>
        </Card>

        {/* Windows-only optional elevated firewall card */}
        {isWindows && status?.readyForChat && (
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
                  Для первого чата этот шаг можно пропустить. Усиленный режим ограничит
                  сетевые подключения из песочницы и запросит права администратора Windows.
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
      </div>
    </div>
  );
}

function SettingsShortcut() {
  const navigate = useBbNavigate();
  return (
    <div className="flex items-center justify-between gap-3 rounded-lg border border-border p-3 text-sm">
      <span className="text-muted-foreground">
        Здесь можно настроить OpenCode или подключить платный OpenCode Go.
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
