import { spawn, execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { constants } from "node:os";

export function createPythonExecutor(workspace, { timeoutMs = 30000 } = {}) {
  if (process.platform !== "darwin" || !existsSync("/usr/bin/sandbox-exec")) {
    throw new Error("This local executor requires macOS sandbox-exec. No unsandboxed fallback is permitted.");
  }
  mkdirSync(workspace, { recursive: true, mode: 0o700 });
  chmodSync(workspace, 0o700);
  const cwd = realpathSync(resolve(workspace));
  const python = realpathSync(execFileSync("/usr/bin/xcrun", ["--find", "python3"], { encoding: "utf8" }).trim());
  const quote = value => JSON.stringify(value);
  const profile = `(version 1)
(deny default)
(allow process*)
(allow sysctl-read)
(allow mach-lookup)
(allow file-read-metadata)
(allow file-map-executable)
; Permit OS runtime reads, excluding user data and shared temporary directories.
(allow file-read* (require-all
  (require-not (subpath "/Users"))
  (require-not (subpath "/Volumes"))
  (require-not (subpath "/private/var/root"))
  (require-not (subpath "/private/var/folders"))
  (require-not (subpath "/private/tmp"))))
(allow file-read* (subpath ${quote(cwd)}))
(allow file-write* (literal "/dev/null") (subpath ${quote(cwd)}))`;
  return async (code, { signal } = {}) => {
    if (signal?.aborted) throw new Error("Execution was cancelled before submission");
    return await new Promise((resolveResult, reject) => {
      const child = spawn("/usr/bin/sandbox-exec", ["-p", profile, python, "-I", "-S", "-B", "-c", code], {
        cwd, detached: true, stdio: ["ignore", "pipe", "pipe"],
        env: { PATH: "/usr/bin:/bin", HOME: cwd, TMPDIR: cwd, LANG: "en_US.UTF-8" },
      });
      let stdout = "", stderr = "", timeout = false, cancelled = false;
      const killGroup = () => {
        if (!child.pid) return;
        try { process.kill(-child.pid, "SIGKILL"); }
        catch (error) { if (error.code !== "ESRCH") throw error; }
      };
      const abort = () => { cancelled = true; killGroup(); };
      signal?.addEventListener("abort", abort, { once: true });
      const timer = setTimeout(() => { timeout = true; killGroup(); }, timeoutMs);
      child.stdout.setEncoding("utf8").on("data", data => { stdout += data; });
      child.stderr.setEncoding("utf8").on("data", data => { stderr += data; });
      child.once("error", error => { clearTimeout(timer); signal?.removeEventListener("abort", abort); reject(error); });
      child.once("close", (exitCode, exitSignal) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        // Retire only descendants of this exact action before resolving it.
        killGroup();
        if (cancelled) { reject(new Error("Execution cancelled after submission; action must not be resubmitted")); return; }
        resolveResult({ stdout, stderr, exit_code: exitCode ?? (timeout ? 124 : 128 + (constants.signals[exitSignal] ?? 0)), timeout,
          pid: child.pid, signal: exitSignal, executor: "macos-seatbelt-python-fresh-process", cwd });
      });
    });
  };
}
