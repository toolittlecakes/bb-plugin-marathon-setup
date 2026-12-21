import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveDugiteAsset, resolveInstallPaths } from "../src/core/platform";
import { buildShellArgs } from "../src/shell/command";
import { buildGitScript, probePosixGit } from "../src/shell/git";
import { ensurePosixGit } from "../src/shell/installer";

test("pins distinct Dugite archives for both POSIX platforms and architectures", () => {
  const digests = new Set<string>();
  for (const platform of ["darwin", "linux"] as const) {
    for (const arch of ["arm64", "x64"] as const) {
      const asset = resolveDugiteAsset(platform, arch);
      expect(asset.url).toStartWith("https://github.com/desktop/dugite-native/releases/download/v2.56.1-1/");
      expect(asset.filename).toEndWith(`-${platform === "linux" ? "ubuntu" : "macOS"}-${arch}.tar.gz`);
      expect(asset.url).toEndWith("/" + asset.filename);
      expect(asset.sha256).toMatch(/^[0-9a-f]{64}$/);
      digests.add(asset.sha256);
    }
  }
  expect(digests.size).toBe(4);
});

describe.skipIf(process.platform === "win32")("POSIX Git", () => {
  let home: string;
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), "git user's "));
  });
  afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

  test("reuses working Git without downloads and fails visibly on broken Git", async () => {
    const paths = resolveInstallPaths(home, "linux");
    const git = path.join(home, "git");
    const noDownload = () => { throw new Error("unexpected download"); };
    fs.writeFileSync(git, "#!/bin/sh\necho 'git version 2.49.0'\n", { mode: 0o755 });
    expect(await ensurePosixGit(paths, "linux", "x64", noDownload, home)).toEqual({ ok: true, value: undefined });
    expect(fs.existsSync(paths.localBinDir)).toBe(false);
    fs.writeFileSync(git, "#!/bin/sh\nexit 1\n");
    const broken = await ensurePosixGit(paths, "linux", "x64", noDownload, home);
    expect(!broken.ok && broken.error.code).toBe("git.invalid");
  });

  test("a dangling user link is never overwritten", async () => {
    const paths = resolveInstallPaths(home, "darwin");
    fs.mkdirSync(paths.localBinDir, { recursive: true });
    const link = path.join(paths.localBinDir, "git");
    fs.symlinkSync("missing-file", link);
    const res = await ensurePosixGit(paths, "darwin", "arm64", () => {}, "");
    expect(!res.ok && res.error.code).toBe("git.conflict");
    expect(fs.readlinkSync(link)).toBe("missing-file");
  });

  test("restores the managed path across login shells and isolates Git's helper variables", async () => {
    const paths = resolveInstallPaths(home, "linux");
    const dir = path.join(home, "shim");
    const actual = path.join(home, "bin");
    fs.mkdirSync(paths.localBinDir, { recursive: true });
    fs.mkdirSync(dir);
    fs.mkdirSync(actual);
    fs.writeFileSync(path.join(actual, "git"), [
      "#!/bin/sh",
      'test "$GIT_EXEC_PATH" = "$PREFIX/libexec/git-core" || exit 2',
      'test "$GIT_SSL_CAINFO" = "$PREFIX/ssl/cacert.pem" || exit 3',
      'echo "git version 2.56.1"',
    ].join("\n"), { mode: 0o755 });
    fs.writeFileSync(path.join(dir, "git"), buildGitScript(home, "linux"), { mode: 0o755 });
    fs.symlinkSync(path.join(dir, "git"), path.join(paths.localBinDir, "git"));
    const result = await probePosixGit("linux", paths.localBinDir, "");
    if (!result.ok || !result.value) throw new Error("missing Git");
    expect(result.value.gitBinDir).toBe(fs.realpathSync(dir));
    const [shell, ...args] = buildShellArgs("git --version && test -z \"$GIT_EXEC_PATH\"", result.value.gitBinDir, home);
    expect(execFileSync(shell, args, { env: { PATH: "/usr/bin:/bin", HOME: home }, encoding: "utf8" }).trim()).toBe("git version 2.56.1");
  });
});
