import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Only run when updating the vendored translation. No install scripts or upstream build tools.
const revision = "659a302adc933782002ff7d002be35ff7dbf7fcb";
const sha256 = "992e6a834e5936540624f52c4d60ccf42108e859686a86ba8f5c67faa4eebcde";
const source = mkdtempSync(join(tmpdir(), "marathon-i18n-"));
const destination = join(import.meta.dir, "../vendor/interface-language");
try {
  const archive = join(source, "source.tar.gz");
  const response = await fetch(`https://codeload.github.com/arzner/bb-plugin-i18n/tar.gz/${revision}`);
  if (!response.ok) throw new Error(`Interface Language download failed: ${response.status}`);
  const bytes = await response.arrayBuffer();
  if (createHash("sha256").update(new Uint8Array(bytes)).digest("hex") !== sha256) {
    throw new Error("Unexpected Interface Language archive digest");
  }
  await Bun.write(archive, bytes);
  const unpack = Bun.spawnSync(["tar", "-xzf", archive, "--strip-components=1", "-C", source]);
  if (!unpack.success) throw new Error(unpack.stderr.toString());

  const run = (cmd: string[]) => {
    const result = Bun.spawnSync(cmd, { cwd: source, stdout: "inherit", stderr: "inherit" });
    if (!result.success) throw new Error(`${cmd[0]} failed with code ${result.exitCode}`);
  };
  run(["npm", "ci", "--ignore-scripts", "--omit=dev", "--omit=optional", "--no-audit", "--no-fund", "--no-progress"]);
  const { name, version, description, type, license, author, contributors, repository, engines, bb } =
    await Bun.file(join(source, "package.json")).json();
  if (name !== "bb-plugin-i18n" || version !== "0.12.38") throw new Error("Unexpected translator version");

  mkdirSync(destination, { recursive: true });
  // Keep BB's shared UI imports external. The standalone plugin needs no node_modules.
  const shared = ["react", "react/jsx-runtime", "@get-bb/plugin-sdk/*", "sonner", "clsx", "class-variance-authority", "tailwind-merge"];
  run(["bun", "build", "app.tsx", "--target=browser", ...shared.flatMap((pkg) => ["--external", pkg]), "--outfile", join(destination, "app.js")]);
  run(["bun", "build", "server.ts", "--target=node", "--outfile", join(destination, "server.js")]);
  await Bun.write(join(destination, "package.json"), JSON.stringify({
    name, version, description, type, license, author, contributors, repository, engines,
    bb: { ...bb, app: "./app.js", server: "./server.js" },
  }, null, 2) + "\n");
  for (const name of ["LICENSE", "THIRD_PARTY_NOTICES.md"]) {
    copyFileSync(join(source, name), join(destination, name));
  }
  const notices = [];
  for (const pkg of ["@get-bb/plugin-sdk", "@radix-ui/react-compose-refs", "@radix-ui/react-slot", "zod"]) {
    const notice = await Bun.file(join(source, "node_modules", pkg, "LICENSE")).text();
    notices.push(pkg + "\n\n" + notice.trim());
  }
  await Bun.write(join(destination, "DEPENDENCY_LICENSES.txt"), notices.join("\n\n") + "\n");
} finally {
  rmSync(source, { recursive: true, force: true });
}
