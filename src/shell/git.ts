import fs from "node:fs";
import path from "node:path";
import type { PosixPlatform } from "../core/platform";
import { domainError, err, ok, type Result } from "../core/result";
import { execCommand } from "./exec";

interface GitInstallation {
  readonly version: string;
  readonly gitBinDir?: string;
}

export async function probePosixGit(
  platform: PosixPlatform,
  localBinDir: string,
  searchPath = process.env["PATH"] ?? "",
): Promise<Result<GitInstallation | null>> {
  let skippedAppleStub = false;
  const dirs = new Set(searchPath.split(":").filter(path.isAbsolute));
  dirs.add(localBinDir);
  for (const dir of dirs) {
    const executable = path.join(dir, "git");
    const file = fs.statSync(executable, { throwIfNoEntry: false });
    if (!file) continue;
    if (!file.isFile() || !(file.mode & 0o111)) {
      return err(domainError("git.invalid", `Проверьте права на запуск ${executable}.`));
    }
    const real = fs.realpathSync(executable);
    // Invoking Apple's stub even with --version can open the developer tools installer.
    if (platform === "darwin" && real === "/usr/bin/git") {
      const tools = await execCommand("/usr/bin/xcode-select", ["-p"], { timeoutMs: 5_000 });
      if (tools.code === 1 || tools.code === 2) {
        skippedAppleStub = true;
        continue;
      }
      if (tools.code !== 0) {
        return err(domainError("git.xcode", "Не удалось проверить инструменты разработчика macOS."));
      }
    }
    const check = await execCommand(executable, ["--version"], { timeoutMs: 10_000 });
    const version = check.stdout.trim();
    if (check.code !== 0 || !version.startsWith("git version ")) {
      return err(domainError("git.invalid", `Не удалось запустить ${executable} --version. ${check.stderr.trim()}`));
    }
    // Keep a managed Git ahead of the macOS stub even after a login shell resets PATH.
    const bin = dir === localBinDir && path.basename(path.dirname(real)) === "shim"
      ? path.dirname(real)
      : dir;
    return ok({ version, gitBinDir: skippedAppleStub || dir === localBinDir ? bin : undefined });
  }
  return ok(null);
}

// Match desktop/dugite's environment, scoped to the Git process and its helpers.
export function buildGitScript(prefix: string, platform: PosixPlatform): string {
  return [
    "#!/bin/sh",
    "export PREFIX='" + prefix.replaceAll("'", "'\\''") + "'",
    'export GIT_EXEC_PATH="$PREFIX/libexec/git-core"',
    'export GIT_TEMPLATE_DIR="$PREFIX/share/git-core/templates"',
    'export GIT_CONFIG_SYSTEM="$PREFIX/etc/gitconfig"',
    ...(platform === "linux" ? ['export GIT_SSL_CAINFO="${GIT_SSL_CAINFO:-$PREFIX/ssl/cacert.pem}"'] : []),
    'exec "$PREFIX/bin/git" "$@"',
    "",
  ].join("\n");
}
