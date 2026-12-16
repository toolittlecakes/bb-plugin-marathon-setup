import fs from "node:fs";
import path from "node:path";
import {
  inspectPathCanonical,
  isProtectedWorkspaceMutationPath,
  isSensitiveCanonicalPath,
} from "../core/security";

interface WriteOp {
  readonly op: "write";
  readonly workspaceRoot: string;
  readonly opencodeConfigDir?: string;
  readonly filePath: string;
  readonly content: string;
}

interface EditOp {
  readonly op: "edit";
  readonly workspaceRoot: string;
  readonly opencodeConfigDir?: string;
  readonly filePath: string;
  readonly oldString: string;
  readonly newString: string;
  readonly replaceAll?: boolean;
}

interface PatchOp {
  readonly op: "patch";
  readonly workspaceRoot: string;
  readonly opencodeConfigDir?: string;
  readonly patchText: string;
}

type FsHelperRequest = WriteOp | EditOp | PatchOp;

function assertSafeTarget(
  targetPath: string,
  workspaceRoot: string,
  opencodeConfigDir?: string,
): string {
  const checked = inspectPathCanonical(targetPath, workspaceRoot);
  if (!checked.ok) {
    throw new Error(checked.message);
  }
  if (!checked.insideWorkspace) {
    throw new Error(`Path escapes workspace root: ${targetPath}`);
  }
  if (isSensitiveCanonicalPath(checked.canonicalPath, { opencodeConfigDir })) {
    throw new Error(`Blocked mutation of sensitive path: ${targetPath}`);
  }
  const canonRoot = fs.realpathSync(workspaceRoot);
  if (isProtectedWorkspaceMutationPath(checked.canonicalPath, canonRoot)) {
    throw new Error(`Blocked mutation of protected workspace config/git path: ${targetPath}`);
  }

  // Reject hardlinks (nlink > 1) and symlinks on existing target leaf
  try {
    const st = fs.lstatSync(checked.canonicalPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to mutate symlink target: ${targetPath}`);
    }
    if (st.isFile() && st.nlink > 1) {
      throw new Error(`Refusing to mutate hardlinked file (nlink=${st.nlink}): ${targetPath}`);
    }
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw cause;
    }
  }

  return checked.canonicalPath;
}

function writeFileNoFollow(canonPath: string, content: string): void {
  fs.mkdirSync(path.dirname(canonPath), { recursive: true });
  const noFollowFlag =
    process.platform !== "win32" && typeof fs.constants.O_NOFOLLOW === "number"
      ? fs.constants.O_NOFOLLOW
      : 0;
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollowFlag;
  const fd = fs.openSync(canonPath, flags, 0o644);
  try {
    fs.writeFileSync(fd, content, "utf8");
  } finally {
    fs.closeSync(fd);
  }
}

function readFileNoFollow(canonPath: string): string {
  const noFollowFlag =
    process.platform !== "win32" && typeof fs.constants.O_NOFOLLOW === "number"
      ? fs.constants.O_NOFOLLOW
      : 0;
  const fd = fs.openSync(canonPath, fs.constants.O_RDONLY | noFollowFlag);
  try {
    return fs.readFileSync(fd, "utf8");
  } finally {
    fs.closeSync(fd);
  }
}

function applyCodexPatch(
  patchText: string,
  workspaceRoot: string,
  opencodeConfigDir?: string,
): { readonly filesChanged: string[] } {
  const lines = patchText.split(/\r?\n/);
  const filesChanged: string[] = [];
  let i = 0;

  // Skip leading blank lines or "*** Begin Patch"
  while (i < lines.length && lines[i]!.trim() !== "*** Begin Patch") i += 1;
  if (i >= lines.length) {
    throw new Error("Unsupported patch format (missing '*** Begin Patch').");
  }
  i += 1;

  while (i < lines.length) {
    const line = lines[i]!;
    if (line.trim() === "*** End Patch") break;

    const addMatch = line.match(/^\*\*\*\s+Add File:\s+(.+)$/);
    if (addMatch?.[1]) {
      const target = assertSafeTarget(addMatch[1].trim(), workspaceRoot, opencodeConfigDir);
      i += 1;
      const body: string[] = [];
      while (i < lines.length && !lines[i]!.startsWith("*** ")) {
        const l = lines[i]!;
        if (l.startsWith("+")) body.push(l.slice(1));
        else if (l.length === 0) body.push("");
        else throw new Error(`Invalid line in Add File hunk: ${l.slice(0, 40)}`);
        i += 1;
      }
      writeFileNoFollow(target, `${body.join("\n")}\n`);
      filesChanged.push(target);
      continue;
    }

    const delMatch = line.match(/^\*\*\*\s+Delete File:\s+(.+)$/);
    if (delMatch?.[1]) {
      const target = assertSafeTarget(delMatch[1].trim(), workspaceRoot, opencodeConfigDir);
      fs.unlinkSync(target);
      filesChanged.push(target);
      i += 1;
      continue;
    }

    const updMatch = line.match(/^\*\*\*\s+Update File:\s+(.+)$/);
    if (updMatch?.[1]) {
      const srcPath = assertSafeTarget(updMatch[1].trim(), workspaceRoot, opencodeConfigDir);
      i += 1;
      let destPath = srcPath;
      const moveMatch = lines[i]?.match(/^\*\*\*\s+Move to:\s+(.+)$/);
      if (moveMatch?.[1]) {
        destPath = assertSafeTarget(moveMatch[1].trim(), workspaceRoot, opencodeConfigDir);
        i += 1;
      }
      let current = readFileNoFollow(srcPath);
      const hunks: Array<{ remove: string[]; add: string[] }> = [];
      let active: { remove: string[]; add: string[] } | null = null;

      while (i < lines.length && !lines[i]!.startsWith("*** ")) {
        const l = lines[i]!;
        if (l.startsWith("@@")) {
          if (active) hunks.push(active);
          active = { remove: [], add: [] };
        } else if (active) {
          if (l.startsWith(" ")) {
            active.remove.push(l.slice(1));
            active.add.push(l.slice(1));
          } else if (l.startsWith("-")) {
            active.remove.push(l.slice(1));
          } else if (l.startsWith("+")) {
            active.add.push(l.slice(1));
          }
        }
        i += 1;
      }
      if (active) hunks.push(active);

      for (const hunk of hunks) {
        const needle = hunk.remove.join("\n");
        const replacement = hunk.add.join("\n");
        const idx = current.indexOf(needle);
        if (idx === -1) {
          throw new Error(`Patch hunk did not match target file ${srcPath}`);
        }
        current = `${current.slice(0, idx)}${replacement}${current.slice(idx + needle.length)}`;
      }
      writeFileNoFollow(destPath, current);
      if (destPath !== srcPath) {
        fs.unlinkSync(srcPath);
      }
      filesChanged.push(destPath);
      continue;
    }

    i += 1;
  }

  if (filesChanged.length === 0) {
    throw new Error("Patch contained no recognized file operations.");
  }
  return { filesChanged };
}

function main(): void {
  const raw = fs.readFileSync(0, "utf8");
  const req = JSON.parse(raw) as FsHelperRequest;

  if (req.op === "write") {
    const canon = assertSafeTarget(req.filePath, req.workspaceRoot, req.opencodeConfigDir);
    writeFileNoFollow(canon, req.content);
    fs.writeSync(1, JSON.stringify({ ok: true, path: canon }));
    return;
  }

  if (req.op === "edit") {
    const canon = assertSafeTarget(req.filePath, req.workspaceRoot, req.opencodeConfigDir);
    const current = readFileNoFollow(canon);
    if (!current.includes(req.oldString)) {
      throw new Error(`Target string not found in ${req.filePath}`);
    }
    const next = req.replaceAll
      ? current.split(req.oldString).join(req.newString)
      : current.replace(req.oldString, req.newString);
    writeFileNoFollow(canon, next);
    fs.writeSync(1, JSON.stringify({ ok: true, path: canon }));
    return;
  }

  if (req.op === "patch") {
    const res = applyCodexPatch(req.patchText, req.workspaceRoot, req.opencodeConfigDir);
    fs.writeSync(1, JSON.stringify({ ok: true, filesChanged: res.filesChanged }));
    return;
  }

  throw new Error(`Unsupported op: ${String((req as { op?: unknown }).op)}`);
}

try {
  main();
} catch (cause) {
  fs.writeSync(2, cause instanceof Error ? cause.message : String(cause));
  process.exit(1);
}
