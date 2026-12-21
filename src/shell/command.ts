export function buildShellArgs(command: string, gitBinDir?: string, innerWorkdir?: string): string[] {
  if (process.platform === "win32") {
    const prefixed = innerWorkdir
      ? `Set-Location -LiteralPath '${innerWorkdir.replace(/'/g, "''")}'; ${command}`
      : command;
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", prefixed];
  }
  const sh = process.env["SHELL"] || "/bin/sh";
  const prefixed = innerWorkdir
    ? `cd -- '${innerWorkdir.replace(/'/g, "'\\''")}' && ${command}`
    : command;
  // macOS path_helper and Linux profiles may reset PATH during login.
  const setup = gitBinDir ? `export PATH='${gitBinDir.replace(/'/g, "'\\''")}':"$PATH" && ` : "";
  return [sh, "-lc", setup + prefixed];
}
