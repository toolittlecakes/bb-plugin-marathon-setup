import { expect, test } from "bun:test";
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { LANGUAGE_VERSION } from "../src/core/configs";
import { ensureLanguagePlugin } from "../src/shell/installer";

const running = {
  id: "i18n", enabled: true, status: "running", app: { bundle: { compatible: true } },
};

test("the translator stays registered and usable after uninstalling the wizard", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "marathon-test-"));
  const rootDir = path.join(home, "wizard");
  const bundled = path.join(rootDir, "vendor", "interface-language");
  fs.cpSync(path.resolve(import.meta.dir, "../vendor/interface-language"), bundled, { recursive: true });
  const { bb, harness } = createFakePluginHost({ pluginId: "marathon-setup" });
  const wizard = { id: "marathon-setup", rootDir };
  const directory = path.join(home, ".local", "share", "marathon-setup", "interface-language-" + LANGUAGE_VERSION);
  const translator = { ...running, source: "path:" + directory };
  let installed = false;
  harness.sdk.stub("plugins.list", () => ({ plugins: installed ? [translator] : [wizard] }));
  harness.sdk.stub("plugins.install", ({ source }: { source: string }) => {
    expect(source).toBe(translator.source);
    expect(installed).toBe(false);
    installed = true;
    return translator;
  });
  try {
    expect((await ensureLanguagePlugin(bb, home)).ok).toBe(true);
    fs.rmSync(rootDir, { recursive: true });
    const pkg = await Bun.file(path.join(directory, "package.json")).json();
    expect(pkg.version).toBe(LANGUAGE_VERSION);
    expect(pkg.name).toBe("bb-plugin-i18n");
    for (const file of [pkg.bb.app, pkg.bb.server, "LICENSE", "THIRD_PARTY_NOTICES.md", "DEPENDENCY_LICENSES.txt"]) {
      expect(fs.statSync(path.join(directory, file)).size).toBeGreaterThan(100);
    }
    expect((await ensureLanguagePlugin(bb, home)).ok).toBe(true);
    installed = false;
    fs.mkdirSync(bundled, { recursive: true });
    fs.writeFileSync(path.join(bundled, "package.json"), "{}");
    expect((await ensureLanguagePlugin(bb, home)).ok).toBe(false);
    expect(installed).toBe(false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    await harness.lifecycle.dispose();
  }
});

test("reuses the original plugin but refuses conflicting sources and incompatible bundles", async () => {
  const { bb, harness } = createFakePluginHost({ pluginId: "marathon-setup" });
  const original = { ...running, source: "git:https://github.com/arzner/bb-plugin-i18n.git@v0.12.38" };
  const home = os.tmpdir();
  try {
    harness.sdk.stub("plugins.list", () => ({ plugins: [{ ...original, enabled: false }] }));
    harness.sdk.stub("plugins.enable", ({ pluginId }: { pluginId: string }) => {
      expect(pluginId).toBe("i18n");
      return original;
    });
    expect((await ensureLanguagePlugin(bb, home)).ok).toBe(true);
    for (const entry of [
      { ...original, source: "path:unknown" },
      { ...original, status: "failed" },
      { ...original, app: { bundle: { compatible: false } } },
    ]) {
      harness.sdk.stub("plugins.list", () => ({ plugins: [entry] }));
      expect((await ensureLanguagePlugin(bb, home)).ok).toBe(false);
    }
  } finally {
    await harness.lifecycle.dispose();
  }
});
