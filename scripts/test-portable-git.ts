import { strict as assert } from "node:assert";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveInstallPaths, resolvePlatformTarget } from "../src/core/platform";
import { ensurePosixGit } from "../src/shell/installer";
import { buildShellArgs } from "../src/shell/command";

const target = resolvePlatformTarget(process.platform, process.arch);
if (!target.ok || target.value.platform === "win32") throw new Error("Run on macOS or Linux.");
const { platform, arch } = target.value;
const root = fs.mkdtempSync(path.join(os.tmpdir(), "marathon-git-"));
try {
  const home = path.join(root, "User's home");
  const paths = resolveInstallPaths(home, platform);
  const workspace = path.join(home, "work");
  fs.mkdirSync(workspace, { recursive: true });
  const missing = path.join(home, "empty");
  const setup = () => ensurePosixGit(paths, platform, arch, ({ message }) => console.log(message), missing);
  const installed = await setup();
  if (!installed.ok) throw new Error(installed.error.message);
  const bin = installed.value;
  assert(bin && bin.startsWith(fs.realpathSync(home) + "/"));
  const link = path.join(paths.localBinDir, "git");
  assert.equal(fs.realpathSync(link), fs.realpathSync(path.join(bin, "git")));
  const before = fs.lstatSync(link);
  assert.deepEqual(await setup(), installed);
  assert.equal(fs.lstatSync(link).ino, before.ino);
  const env = { HOME: home, PATH: paths.localBinDir, GIT_CONFIG_GLOBAL: "/dev/null" };
  const git = (...args: string[]) => execFileSync("git", args, { cwd: workspace, env, encoding: "utf8" }).trim();
  assert.equal(git("--version"), "git version 2.56.1");
  assert(git("--exec-path").startsWith(home + "/"));
  git("init", "-q", "-b", "main");
  fs.writeFileSync(path.join(workspace, "proof.txt"), "391");
  git("add", "proof.txt");
  git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "test");
  assert.equal(git("show", "HEAD:proof.txt"), "391");
  git("clone", "-q", "--local", ".", path.join(home, "copy"));
  assert.equal(fs.readFileSync(path.join(home, "copy", "proof.txt"), "utf8"), "391");
  const [shell, ...args] = buildShellArgs("command -v git && git show HEAD:proof.txt", bin, workspace);
  const out = execFileSync(shell, args, {
    cwd: home, env: { ...env, PATH: "/usr/bin:/bin", ZDOTDIR: home }, encoding: "utf8",
  });
  assert.equal(out.trim(), path.join(bin, "git") + "\n391");
  console.log(platform, arch, git("--version"), "reuse, init, commit, clone, login shell OK");
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
