#!/usr/bin/env node
"use strict";

/**
 * MCP-Linux: give an AI full control of THIS computer through MCP.
 *
 * One file, Node.js 18+, no third-party packages (built-in modules only).
 *
 *     node mcp-linux.js --token SECRET
 *
 * Then add  http://127.0.0.1:8000/mcp  to any MCP client that supports Streamable HTTP, sending the token as
 * `Authorization: Bearer SECRET` (or as `?token=SECRET` for clients that cannot set headers). For example:
 *
 *     claude mcp add --transport http my-pc http://127.0.0.1:8000/mcp --header "Authorization: Bearer SECRET"
 *
 * To reach it from the internet, add  --tunnel <Cloudflare Tunnel token>  (needs the `cloudflared` program):
 *
 *     node mcp-linux.js --token SECRET --tunnel eyJhIjoi...
 *
 * --token is the password the AI client must send; --tunnel is the (different) token Cloudflare gave you for the tunnel.
 *
 * !!  Whoever holds the token can run ANY command as your user and read/write ANY file you can.
 * !!  It listens on 127.0.0.1 (this computer only) unless you pass --host. Keep the token secret.
 *
 * Tools: exec, job_start, job_status, job_list, job_kill, read_file, write_file, edit_file, list_dir, system_info.
 * Same tool names and result shapes as the Python / Docker versions of MCP-Linux.
 */

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const { spawn, spawnSync } = require("node:child_process");

const VERSION = "1.0.0";
const IS_WINDOWS = process.platform === "win32";
const MAX_BODY = 64 * 1024 * 1024;       // largest request we accept (write_file of a big file)
const MAX_READ_FILE = 64 * 1024 * 1024;  // largest file read_file looks at
const IDLE_TIMEOUT_MS = 120 * 1000;      // ms an idle connection may sit silent before being dropped

const utf8Strict = new TextDecoder("utf-8", { fatal: true });
const utf8Lossy = new TextDecoder("utf-8", { fatal: false });

class ToolError extends Error {
  constructor(message) {
    super(message);
    this.name = "ToolError";
  }
}

class Utf8DecodeError extends Error {
  constructor(message = "invalid UTF-8") {
    super(message);
    this.name = "Utf8DecodeError";
  }
}

// --------------------------------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------------------------------

function decodeStrict(buf) {
  try {
    return utf8Strict.decode(buf);
  } catch {
    throw new Utf8DecodeError();
  }
}

function decode(buf) {
  try {
    return utf8Strict.decode(buf);
  } catch {
    return utf8Lossy.decode(buf);
  }
}

function clip(buf, limit) {
  const text = decode(buf);
  if (text.length <= limit) {
    return { text, truncated: false };
  }
  const half = Math.floor(limit / 2);
  const tail = half > 0 ? text.slice(text.length - half) : "";
  return {
    text: `${text.slice(0, half)}\n...[${text.length - limit} chars omitted]...\n${tail}`,
    truncated: true,
  };
}

function splitLinesKeepEnds(text) {
  const matches = text.match(/[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+/g);
  return matches || [];
}

function signalNumber(sig) {
  const signals = os.constants && os.constants.signals;
  return signals && typeof signals[sig] === "number" ? signals[sig] : 1;
}

function killTree(proc, force = true) {
  if (!proc || !proc.pid) return;
  try {
    if (IS_WINDOWS) {
      const args = ["/T"];
      if (force) args.push("/F");
      args.push("/PID", String(proc.pid));
      spawnSync("taskkill", args, { stdio: "ignore", timeout: 15000, windowsHide: true });
    } else {
      process.kill(-proc.pid, force ? "SIGKILL" : "SIGTERM");
    }
  } catch {
    try {
      proc.kill(force ? "SIGKILL" : "SIGTERM");
    } catch {
      // ignore
    }
  }
}

function spawnFlags() {
  if (IS_WINDOWS) {
    return { windowsHide: true };
  }
  return { detached: true };
}

function exeName(p) {
  return String(p).split(/[\\/]/).pop().toLowerCase();
}

function isExecutableFile(p) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return false;
    if (IS_WINDOWS) return true;
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function which(cmd) {
  if (!cmd) return null;
  if (cmd.includes("/") || cmd.includes("\\")) {
    return isExecutableFile(cmd) ? cmd : null;
  }
  const pathEnv = process.env.PATH || "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts = IS_WINDOWS
    ? (process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean)
    : [""];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, cmd + ext);
      if (isExecutableFile(candidate)) return candidate;
      if (IS_WINDOWS && ext && cmd.toLowerCase().endsWith(ext.toLowerCase())) {
        const direct = path.join(dir, cmd);
        if (isExecutableFile(direct)) return direct;
      }
    }
  }
  return null;
}

function findShell(preferred) {
  if (preferred) {
    const exe = which(preferred) || preferred;
    const name = exeName(exe);
    if (["powershell", "powershell.exe", "pwsh", "pwsh.exe"].includes(name)) {
      return [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command"];
    }
    if (["cmd", "cmd.exe"].includes(name)) {
      return [exe, "/d", "/s", "/c"];
    }
    return [exe, "-c"];
  }
  if (IS_WINDOWS) {
    for (const candidate of ["pwsh", "powershell"]) {
      const exe = which(candidate);
      if (exe) return [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command"];
    }
    return [process.env.COMSPEC || "cmd.exe", "/d", "/s", "/c"];
  }
  for (const candidate of [process.env.SHELL, "/bin/bash", "/bin/sh"]) {
    if (candidate && fs.existsSync(candidate)) {
      return [candidate, "-c"];
    }
  }
  return ["/bin/sh", "-c"];
}

function shellArgv(prefix, command) {
  let cmd = command;
  if (IS_WINDOWS && (exeName(prefix[0]).startsWith("powershell") || exeName(prefix[0]).startsWith("pwsh"))) {
    cmd = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + cmd;
  }
  return { bin: prefix[0], args: [...prefix.slice(1), cmd] };
}

function expandHome(p) {
  const s = String(p);
  if (s === "~") return os.homedir();
  if (s.startsWith("~/") || s.startsWith("~\\")) {
    return path.join(os.homedir(), s.slice(2));
  }
  return s;
}

function currentUsername() {
  try {
    return os.userInfo().username;
  } catch {
    return process.env.USER || process.env.USERNAME || "unknown";
  }
}

function formatTime(date = new Date()) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// --------------------------------------------------------------------------------------------------
// configuration shared by all tools
// --------------------------------------------------------------------------------------------------

class Config {
  constructor(workdir, shell, maxOutput, quiet, jobsDir) {
    this.workdir = workdir;
    this.shell = shell;
    this.maxOutput = maxOutput;
    this.quiet = quiet;
    this.jobsDir = jobsDir;
  }

  resolve(p) {
    const expanded = expandHome(p);
    return path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(this.workdir, expanded);
  }

  envFor(extra) {
    const env = { ...process.env };
    if (extra) {
      for (const [k, v] of Object.entries(extra)) {
        env[String(k)] = String(v);
      }
    }
    return env;
  }
}

// --------------------------------------------------------------------------------------------------
// tool arguments
// --------------------------------------------------------------------------------------------------

class Args {
  constructor(raw) {
    if (raw === null || raw === undefined) {
      raw = {};
    }
    if (!isPlainObject(raw)) {
      throw new ToolError("arguments must be an object");
    }
    this.raw = raw;
  }

  _get(name, def, required) {
    if (Object.prototype.hasOwnProperty.call(this.raw, name) && this.raw[name] !== null && this.raw[name] !== undefined) {
      return this.raw[name];
    }
    if (required) {
      throw new ToolError(`missing required argument '${name}'`);
    }
    return def;
  }

  str(name, def = null, required = false) {
    const value = this._get(name, def, required);
    if (value !== null && typeof value !== "string") {
      throw new ToolError(`'${name}' must be a string`);
    }
    return value;
  }

  int(name, def = null, required = false) {
    const value = this._get(name, def, required);
    if (typeof value === "boolean") {
      throw new ToolError(`'${name}' must be an integer`);
    }
    if (typeof value === "number" && Number.isFinite(value) && Number.isInteger(value)) {
      return value;
    }
    if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
      const parsed = Number.parseInt(value.trim(), 10);
      if (Number.isSafeInteger(parsed)) return parsed;
    }
    if (value !== null) {
      throw new ToolError(`'${name}' must be an integer`);
    }
    return value;
  }

  bool(name, def = false) {
    const value = this._get(name, def, false);
    if (typeof value !== "boolean") {
      throw new ToolError(`'${name}' must be true or false`);
    }
    return value;
  }

  dict(name) {
    const value = this._get(name, null, false);
    if (value !== null && !isPlainObject(value)) {
      throw new ToolError(`'${name}' must be an object`);
    }
    return value;
  }
}

// --------------------------------------------------------------------------------------------------
// background jobs
// --------------------------------------------------------------------------------------------------

class Jobs {
  constructor(cfg) {
    this.cfg = cfg;
    this.items = new Map();
  }

  start(command, cwd, env) {
    fs.mkdirSync(this.cfg.jobsDir, { recursive: true, mode: 0o700 });
    const workdir = cwd ? this.cfg.resolve(cwd) : this.cfg.workdir;
    fs.mkdirSync(workdir, { recursive: true });

    const jobId = crypto.randomBytes(4).toString("hex");
    const logPath = path.join(this.cfg.jobsDir, `${jobId}.log`);
    const logFd = fs.openSync(logPath, "w");

    const { bin, args } = shellArgv(this.cfg.shell, command);
    let proc;
    try {
      proc = spawn(bin, args, {
        cwd: workdir,
        env: this.cfg.envFor(env),
        stdio: ["ignore", logFd, logFd],
        ...spawnFlags(),
      });
    } finally {
      fs.closeSync(logFd);
    }

    const entry = {
      proc,
      command,
      log: logPath,
      started: Date.now() / 1000,
      exited: false,
      exitCode: null,
    };

    proc.on("exit", (code, sig) => {
      entry.exited = true;
      entry.exitCode = code !== null ? code : sig ? -signalNumber(sig) : -1;
    });
    proc.on("error", () => {
      entry.exited = true;
      if (entry.exitCode === null) entry.exitCode = -1;
    });

    this.items.set(jobId, entry);
    return { job_id: jobId, pid: proc.pid ?? null, log_file: logPath };
  }

  info(jobId, tail = null) {
    const job = this.items.get(jobId);
    if (!job) {
      throw new ToolError(`unknown job ${jobId}`);
    }
    const info = {
      job_id: jobId,
      pid: job.proc.pid ?? null,
      command: job.command,
      running: !job.exited,
      exit_code: job.exitCode,
      age_s: Math.round((Date.now() / 1000 - job.started) * 10) / 10,
      log_file: job.log,
    };
    if (tail !== null) {
      const { text, truncated } = clip(Jobs._tail(job.log, tail), this.cfg.maxOutput);
      info.output = text;
      info.truncated = truncated;
    }
    return info;
  }

  static _tail(filePath, lines) {
    if (lines <= 0) return Buffer.alloc(0);
    let fd;
    try {
      fd = fs.openSync(filePath, "r");
      const size = fs.fstatSync(fd).size;
      const chunkLen = Math.min(size, 4 * 1024 * 1024);
      const start = size - chunkLen;
      const buf = Buffer.allocUnsafe(chunkLen);
      let read = 0;
      while (read < chunkLen) {
        const n = fs.readSync(fd, buf, read, chunkLen - read, start + read);
        if (n <= 0) break;
        read += n;
      }
      const slice = buf.subarray(0, read);
      const text = decode(slice);
      const allLines = splitLinesKeepEnds(text);
      return Buffer.from(allLines.slice(-lines).join(""), "utf8");
    } catch {
      return Buffer.alloc(0);
    } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd); } catch { /* ignore */ }
      }
    }
  }

  list() {
    return Array.from(this.items.keys(), (id) => this.info(id));
  }

  async kill(jobId, force) {
    const job = this.items.get(jobId);
    if (!job) {
      throw new ToolError(`unknown job ${jobId}`);
    }
    if (!job.exited) {
      killTree(job.proc, force);
      await new Promise((resolve) => {
        if (job.exited) return resolve();
        const timer = setTimeout(() => {
          job.proc.removeListener("exit", onExit);
          resolve();
        }, 3000);
        const onExit = () => {
          clearTimeout(timer);
          resolve();
        };
        job.proc.once("exit", onExit);
      });
    }
    return this.info(jobId);
  }

  killAll() {
    for (const job of this.items.values()) {
      if (!job.exited) {
        killTree(job.proc, true);
      }
    }
  }
}

// --------------------------------------------------------------------------------------------------
// tools
// --------------------------------------------------------------------------------------------------

class Tools {
  constructor(cfg) {
    this.cfg = cfg;
    this.jobs = new Jobs(cfg);
  }

  async exec(a) {
    const command = a.str("command", null, true);
    const timeout = Math.max(1, Math.min(a.int("timeout", 120), 86400));
    const stdin = a.str("stdin");
    const cwdArg = a.str("cwd");
    const workdir = cwdArg ? this.cfg.resolve(cwdArg) : this.cfg.workdir;
    fs.mkdirSync(workdir, { recursive: true });

    const { bin, args } = shellArgv(this.cfg.shell, command);
    const started = process.hrtime.bigint();

    return await new Promise((resolve, reject) => {
      const proc = spawn(bin, args, {
        cwd: workdir,
        env: this.cfg.envFor(a.dict("env")),
        stdio: [stdin !== null ? "pipe" : "ignore", "pipe", "pipe"],
        ...spawnFlags(),
      });

      const outChunks = [];
      const errChunks = [];
      let timedOut = false;
      let finished = false;
      let killFallbackTimer = null;

      const finish = (exitCode) => {
        if (finished) return;
        finished = true;
        clearTimeout(timeoutTimer);
        if (killFallbackTimer) clearTimeout(killFallbackTimer);

        const durationS = Math.round((Number(process.hrtime.bigint() - started) / 1e9) * 1000) / 1000;
        const { text: stdout, truncated: outCut } = clip(Buffer.concat(outChunks), this.cfg.maxOutput);
        const { text: stderr, truncated: errCut } = clip(Buffer.concat(errChunks), this.cfg.maxOutput);
        resolve({
          exit_code: exitCode,
          stdout,
          stderr,
          timed_out: timedOut,
          truncated: outCut || errCut,
          duration_s: durationS,
          cwd: workdir,
        });
      };

      proc.stdout.on("data", (chunk) => outChunks.push(chunk));
      proc.stderr.on("data", (chunk) => errChunks.push(chunk));

      if (stdin !== null && proc.stdin) {
        proc.stdin.on("error", () => {});
        proc.stdin.end(Buffer.from(stdin, "utf8"));
      }

      const timeoutTimer = setTimeout(() => {
        timedOut = true;
        killTree(proc, true);
        killFallbackTimer = setTimeout(() => finish(null), 10000);
      }, timeout * 1000);

      proc.on("error", (err) => {
        if (finished) return;
        finished = true;
        clearTimeout(timeoutTimer);
        if (killFallbackTimer) clearTimeout(killFallbackTimer);
        reject(err);
      });

      proc.on("close", (code, sig) => {
        const exitCode = code !== null ? code : sig ? -signalNumber(sig) : null;
        finish(exitCode);
      });
    });
  }

  job_start(a) {
    return this.jobs.start(a.str("command", null, true), a.str("cwd"), a.dict("env"));
  }

  job_status(a) {
    return this.jobs.info(a.str("job_id", null, true), a.int("tail", 100));
  }

  job_list() {
    return this.jobs.list();
  }

  async job_kill(a) {
    return await this.jobs.kill(a.str("job_id", null, true), a.bool("force", false));
  }

  read_file(a) {
    const p = this.cfg.resolve(a.str("path", null, true));
    const offset = a.int("offset", 0);
    const limit = a.int("limit", null);
    const size = fs.statSync(p).size;

    const toRead = Math.min(size, MAX_READ_FILE);
    const raw = Buffer.allocUnsafe(toRead);
    let readTotal = 0;
    const fd = fs.openSync(p, "r");
    try {
      while (readTotal < toRead) {
        const n = fs.readSync(fd, raw, readTotal, toRead - readTotal, readTotal);
        if (n <= 0) break;
        readTotal += n;
      }
    } finally {
      fs.closeSync(fd);
    }
    const data = readTotal === toRead ? raw : raw.subarray(0, readTotal);
    const cap = this.cfg.maxOutput * 20;

    const b64 = (reason = null) => {
      const result = {
        path: p,
        size,
        encoding: "base64",
        content: data.subarray(0, cap).toString("base64"),
        truncated: data.length > cap || size > data.length,
      };
      if (reason) result.note = reason;
      return result;
    };

    if (a.bool("as_base64", false)) {
      return b64();
    }

    let text;
    try {
      text = decodeStrict(data);
    } catch {
      return b64("not valid UTF-8, returned as base64");
    }

    let lines = splitLinesKeepEnds(text);
    const total = lines.length;
    if (offset !== 0 || limit !== null) {
      const start = offset < 0 ? Math.max(0, total + offset) : offset;
      const end = limit !== null ? Math.max(start, start + limit) : undefined;
      lines = lines.slice(start, end);
    }
    text = lines.join("");
    return {
      path: p,
      size,
      encoding: "utf-8",
      total_lines: total,
      content: text.slice(0, cap),
      truncated: text.length > cap || size > data.length,
    };
  }

  write_file(a) {
    const p = this.cfg.resolve(a.str("path", null, true));
    const content = a.str("content", null, true);
    const encoding = a.str("encoding", "utf-8");
    const mode = a.str("mode");
    if (a.bool("make_dirs", true)) {
      fs.mkdirSync(path.dirname(p), { recursive: true });
    }

    let data;
    if (encoding === "base64") {
      if (content.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(content)) {
        throw new ToolError("content is not valid base64");
      }
      data = Buffer.from(content, "base64");
      if (data.toString("base64") !== content) {
        throw new ToolError("content is not valid base64");
      }
    } else {
      data = Buffer.from(content, "utf8");
    }

    if (a.bool("append", false)) {
      fs.appendFileSync(p, data);
    } else {
      fs.writeFileSync(p, data);
    }

    if (mode && !IS_WINDOWS) {
      if (!/^[0-7]+$/.test(mode)) {
        throw new ToolError("mode must be an octal string such as '755'");
      }
      fs.chmodSync(p, Number.parseInt(mode, 8));
    }

    return { path: p, bytes_written: data.length, size: fs.statSync(p).size };
  }

  edit_file(a) {
    const p = this.cfg.resolve(a.str("path", null, true));
    const oldStr = a.str("old", null, true);
    const newStr = a.str("new", null, true);
    const replaceAll = a.bool("replace_all", false);

    const text = decodeStrict(fs.readFileSync(p));
    if (oldStr.length === 0) {
      throw new ToolError("old string must not be empty");
    }

    let count = 0;
    let pos = 0;
    while ((pos = text.indexOf(oldStr, pos)) !== -1) {
      count += 1;
      pos += oldStr.length;
    }

    if (count === 0) {
      throw new ToolError(`old string not found in ${p}`);
    }
    if (count > 1 && !replaceAll) {
      throw new ToolError(`old string matches ${count} times; add context or set replace_all`);
    }

    let updated;
    if (replaceAll) {
      updated = text.split(oldStr).join(newStr);
    } else {
      const idx = text.indexOf(oldStr);
      updated = text.slice(0, idx) + newStr + text.slice(idx + oldStr.length);
    }
    fs.writeFileSync(p, updated, "utf8");
    return { path: p, replacements: replaceAll ? count : 1 };
  }

  list_dir(a) {
    const root = this.cfg.resolve(a.str("path", "."));
    const depth = a.int("depth", 1);
    const showHidden = a.bool("show_hidden", true);
    const out = [];

    const walk = (directory, level) => {
      let names;
      try {
        names = fs.readdirSync(directory).sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
      } catch {
        return;
      }
      for (const name of names) {
        if (out.length >= 5000) return;
        if (!showHidden && name.startsWith(".")) continue;
        const full = path.join(directory, name);
        let st;
        try {
          st = fs.lstatSync(full);
        } catch {
          continue;
        }
        const kind = st.isSymbolicLink() ? "symlink" : st.isDirectory() ? "dir" : "file";
        out.push({
          path: full,
          type: kind,
          size: st.size,
          mode: (st.mode & 0o7777).toString(8),
          mtime: Math.floor(st.mtimeMs / 1000),
        });
        if (kind === "dir" && level < depth) {
          walk(full, level + 1);
        }
      }
    };

    walk(root, 1);
    return out;
  }

  system_info() {
    const home = os.homedir();
    let diskHome = null;
    try {
      if (typeof fs.statfsSync === "function") {
        const st = fs.statfsSync(home);
        diskHome = {
          total: st.bsize * st.blocks,
          used: st.bsize * (st.blocks - st.bfree),
          free: st.bsize * st.bavail,
        };
      }
    } catch {
      diskHome = null;
    }

    const tools = {};
    for (const t of ["git", "curl", "python3", "python", "node", "docker", "cloudflared"]) {
      tools[t] = Boolean(which(t));
    }

    return {
      hostname: os.hostname(),
      system: os.type(),
      release: os.release(),
      version: typeof os.version === "function" ? os.version() : "",
      arch: os.arch(),
      user: currentUsername(),
      home,
      cwd_default: this.cfg.workdir,
      shell: this.cfg.shell[0],
      cpus: os.cpus().length,
      memory: memoryInfo(),
      disk_home: diskHome,
      load_avg: IS_WINDOWS ? null : os.loadavg(),
      node: process.versions.node,
      tools,
    };
  }
}

function memoryInfo() {
  try {
    if (process.platform === "linux") {
      const fields = {};
      for (const line of fs.readFileSync("/proc/meminfo", "utf8").split("\n")) {
        const idx = line.indexOf(":");
        if (idx === -1) continue;
        const key = line.slice(0, idx).trim();
        const val = line.slice(idx + 1).trim().split(/\s+/)[0];
        if (val && /^\d+$/.test(val)) {
          fields[key] = Number.parseInt(val, 10) * 1024;
        }
      }
      return { total: fields.MemTotal ?? os.totalmem(), available: fields.MemAvailable ?? os.freemem() };
    }
    return { total: os.totalmem(), available: os.freemem() };
  } catch {
    return {};
  }
}

// --------------------------------------------------------------------------------------------------
// tool schemas
// --------------------------------------------------------------------------------------------------

function makeSchema(properties, required = []) {
  const schema = { type: "object", properties };
  if (required.length > 0) schema.required = required;
  return schema;
}

const S = { type: "string" };
const I = { type: "integer" };
const B = { type: "boolean" };
const ENV = { type: "object", additionalProperties: { type: "string" } };

const TOOL_SPECS = [
  [
    "exec",
    "Run a shell command and wait for it to finish (bash/sh on Linux and macOS, PowerShell on Windows). " +
      "Pipes, redirects and heredocs work. Returns exit_code, stdout, stderr. The whole process tree is killed on timeout; " +
      "use job_start for anything long-running.",
    makeSchema(
      {
        command: { ...S, description: "The shell command line." },
        cwd: { ...S, description: "Working directory (default: the server's working directory)." },
        timeout: { ...I, description: "Seconds before the command is killed (default 120)." },
        env: { ...ENV, description: "Extra environment variables for this command." },
        stdin: { ...S, description: "Text piped to the command's standard input." },
      },
      ["command"]
    ),
  ],
  [
    "job_start",
    "Start a long-running command in the background (dev servers, builds, watchers). Output goes to a log file; " +
      "poll it with job_status. Returns a job id. Background jobs are stopped when the server exits.",
    makeSchema({ command: S, cwd: S, env: ENV }, ["command"]),
  ],
  [
    "job_status",
    "Get a background job's state and the last `tail` lines of its output.",
    makeSchema({ job_id: S, tail: { ...I, description: "Lines of output to return (default 100)." } }, ["job_id"]),
  ],
  ["job_list", "List all background jobs started since the server booted.", makeSchema({})],
  [
    "job_kill",
    "Stop a background job and its child processes (force=true kills immediately).",
    makeSchema({ job_id: S, force: B }, ["job_id"]),
  ],
  [
    "read_file",
    "Read a file. Text is returned as text with optional line paging (offset = first line, 0-based; limit = number " +
      "of lines). Binary files, or as_base64=true, return base64.",
    makeSchema({ path: S, offset: I, limit: I, as_base64: B }, ["path"]),
  ],
  [
    "write_file",
    'Write (or append to) a file. With encoding="base64" the content is base64 of the raw bytes.',
    makeSchema(
      {
        path: S,
        content: S,
        append: B,
        encoding: { ...S, description: "utf-8 (default) or base64." },
        mode: { ...S, description: 'Octal permissions such as "755" (not on Windows).' },
        make_dirs: { ...B, description: "Create missing parent directories (default true)." },
      },
      ["path", "content"]
    ),
  ],
  [
    "edit_file",
    "Replace `old` with `new` in a text file. `old` must match exactly once unless replace_all=true.",
    makeSchema({ path: S, old: S, new: S, replace_all: B }, ["path", "old", "new"]),
  ],
  [
    "list_dir",
    "List a directory (depth > 1 recurses). Returns type, size, mode and mtime per entry.",
    makeSchema({ path: S, depth: I, show_hidden: B }),
  ],
  [
    "system_info",
    "Describe this computer: OS, user, CPU/memory, disk, shell, which common tools are installed.",
    makeSchema({}),
  ],
];

// --------------------------------------------------------------------------------------------------
// MCP (JSON-RPC 2.0) over Streamable HTTP, stateless, JSON responses
// --------------------------------------------------------------------------------------------------

class McpApp {
  constructor(cfg, token) {
    this.cfg = cfg;
    this.tokenHash = crypto.createHash("sha256").update(token, "utf8").digest();
    this.tools = new Tools(cfg);
    this.instructions =
      `This server controls the user's own computer (${os.type()} ${os.release()}, user ` +
      `${currentUsername()}), not a sandbox: every command runs with that user's full rights and changes are real. ` +
      "Use `exec` to run commands, `job_start` for long-running processes, and `read_file` / `write_file` / `edit_file` " +
      `for files. Default working directory: ${cfg.workdir}. Be careful with destructive commands (deleting, ` +
      "overwriting, formatting, installing system-wide) and tell the user before doing anything hard to undo.";
    this.spec = new Map(TOOL_SPECS.map(([name, description, schema]) => [name, { description, schema }]));
  }

  authorized(headers, searchParams) {
    let supplied = "";
    const auth = typeof headers.authorization === "string" ? headers.authorization : "";
    if (auth.toLowerCase().startsWith("bearer ")) {
      supplied = auth.slice(7).trim();
    }
    if (!supplied) {
      supplied = searchParams.get("token") || "";
    }
    if (!supplied) return false;
    const suppliedHash = crypto.createHash("sha256").update(supplied, "utf8").digest();
    return crypto.timingSafeEqual(suppliedHash, this.tokenHash);
  }

  static error(msgId, code, message) {
    return { jsonrpc: "2.0", id: msgId, error: { code, message } };
  }

  async handle(message) {
    if (!isPlainObject(message) || message.jsonrpc !== "2.0") {
      return McpApp.error(null, -32600, "Invalid Request");
    }
    const method = message.method;
    if (method === undefined || method === null) {
      return null;
    }
    const isRequest = Object.prototype.hasOwnProperty.call(message, "id");
    const msgId = message.id;
    const params = message.params || {};

    let result;
    try {
      if (method === "initialize") {
        const requested = isPlainObject(params) ? params.protocolVersion : null;
        const version =
          typeof requested === "string" && /^\d{4}-\d{2}-\d{2}$/.test(requested) ? requested : "2025-06-18";
        result = {
          protocolVersion: version,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "MCP-Linux", version: VERSION },
          instructions: this.instructions,
        };
      } else if (method === "ping") {
        result = {};
      } else if (method === "tools/list") {
        result = {
          tools: Array.from(this.spec.entries(), ([name, { description, schema }]) => ({
            name,
            description,
            inputSchema: schema,
          })),
        };
      } else if (method === "tools/call") {
        result = await this._callTool(params);
      } else if (isRequest) {
        return McpApp.error(msgId, -32601, `Method not found: ${method}`);
      } else {
        return null;
      }
    } catch (err) {
      this.log(`internal error in ${method}: ${err && err.stack ? err.message : err}`);
      return isRequest ? McpApp.error(msgId, -32603, `Internal error: ${err && err.message ? err.message : err}`) : null;
    }

    return isRequest ? { jsonrpc: "2.0", id: msgId, result } : null;
  }

  async _callTool(params) {
    const name = isPlainObject(params) ? params.name : null;
    if (!this.spec.has(name)) {
      return McpApp._toolResult({ error: `unknown tool '${name}'` }, true);
    }

    const args = params.arguments;
    this.logCall(name, args);
    try {
      const value = await this.tools[name](new Args(args));
      return McpApp._toolResult(value, false);
    } catch (err) {
      if (err instanceof ToolError) {
        return McpApp._toolResult({ error: err.message }, true);
      }
      if (err instanceof Utf8DecodeError) {
        return McpApp._toolResult({ error: "the file is not valid UTF-8 text (use read_file with as_base64)" }, true);
      }
      if (err && err.code === "ENOENT") {
        return McpApp._toolResult({ error: `not found: ${err.path || err.message}` }, true);
      }
      if (err && (err.code === "EACCES" || err.code === "EPERM")) {
        return McpApp._toolResult({ error: `permission denied: ${err.path || err.message}` }, true);
      }
      const errName = (err && err.name) || "Error";
      const errMsg = (err && err.message) || String(err);
      this.log(`${name} failed: ${errName}: ${errMsg}`);
      return McpApp._toolResult({ error: `${errName}: ${errMsg}` }, true);
    }
  }

  static _toolResult(value, isError) {
    const text = JSON.stringify(value);
    const result = { content: [{ type: "text", text }], isError };
    if (!isError) {
      result.structuredContent = isPlainObject(value) ? value : { result: value };
    }
    return result;
  }

  log(text) {
    if (!this.cfg.quiet) {
      process.stdout.write(`[${formatTime()}] ${text}\n`);
    }
  }

  logCall(name, args) {
    if (this.cfg.quiet || !isPlainObject(args)) return;
    let detail = args.command || args.path || args.job_id || "";
    detail = String(detail)
      .replace(/\n/g, " ⏎ ")
      .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "?")
      .replace(/\t/g, " ");
    this.log(`${name}  ${detail.slice(0, 160)}${detail.length > 160 ? "…" : ""}`);
  }
}

// --------------------------------------------------------------------------------------------------
// HTTP server
// --------------------------------------------------------------------------------------------------

function sendJson(res, status, payload = null, extraHeaders = {}) {
  const body = payload === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload), "utf8");
  const headers = {
    "Content-Length": String(body.length),
    "Cache-Control": "no-store",
    Server: "MCP-Linux",
    ...extraHeaders,
  };
  if (body.length > 0) {
    headers["Content-Type"] = "application/json; charset=utf-8";
  }
  res.writeHead(status, headers);
  res.end(body);
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const contentLength = Number.parseInt(req.headers["content-length"] || "0", 10);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      req.resume();
      return resolve(null);
    }
    const chunks = [];
    let total = 0;
    let tooLarge = false;

    req.on("data", (chunk) => {
      if (tooLarge) return;
      total += chunk.length;
      if (total > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      resolve(tooLarge ? null : Buffer.concat(chunks));
    });
    req.on("error", reject);
  });
}

function createServer(app) {
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
      const pathname = url.pathname;
      const isMcpPath = pathname === "/mcp" || pathname === "/mcp/";

      const checkAuth = () => {
        if (app.authorized(req.headers, url.searchParams)) return true;
        sendJson(res, 401, { error: "unauthorized" }, { "WWW-Authenticate": "Bearer" });
        return false;
      };

      if (req.method === "GET") {
        if (pathname === "/health") {
          return sendJson(res, 200, { status: "ok" });
        }
        if (isMcpPath) {
          if (checkAuth()) {
            sendJson(res, 405, { error: "this server does not offer a GET stream" }, { Allow: "POST" });
          }
          return;
        }
        return sendJson(res, 404, { error: "not found" });
      }

      if (req.method === "DELETE") {
        if (isMcpPath) {
          if (checkAuth()) {
            sendJson(res, 405, { error: "stateless server, no sessions to close" }, { Allow: "POST" });
          }
          return;
        }
        return sendJson(res, 404, { error: "not found" });
      }

      if (req.method === "POST") {
        const body = await readBody(req, MAX_BODY);
        if (body === null) {
          return sendJson(res, 413, { error: "request too large" }, { Connection: "close" });
        }
        if (!isMcpPath) {
          return sendJson(res, 404, { error: "not found" });
        }
        if (!checkAuth()) return;

        let payload;
        try {
          payload = JSON.parse(decodeStrict(body));
        } catch {
          return sendJson(res, 400, McpApp.error(null, -32700, "Parse error"));
        }

        if (Array.isArray(payload)) {
          if (payload.length === 0) {
            return sendJson(res, 400, McpApp.error(null, -32600, "Invalid Request"));
          }
          const results = await Promise.all(payload.map((m) => app.handle(m)));
          const responses = results.filter((r) => r !== null);
          return responses.length > 0 ? sendJson(res, 200, responses) : sendJson(res, 202);
        }

        const response = await app.handle(payload);
        return response === null ? sendJson(res, 202) : sendJson(res, 200, response);
      }

      sendJson(res, 405, { error: "method not allowed" }, { Allow: "GET, POST, DELETE" });
    } catch (err) {
      app.log(`http error: ${err && err.message ? err.message : err}`);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "internal server error" });
      }
    }
  });

  server.keepAliveTimeout = IDLE_TIMEOUT_MS;
  server.headersTimeout = IDLE_TIMEOUT_MS + 5000;
  server.requestTimeout = 0;
  return server;
}

// --------------------------------------------------------------------------------------------------
// optional: keep a Cloudflare Tunnel running next to the server
// --------------------------------------------------------------------------------------------------

class Tunnel {
  constructor(token, log) {
    this.token = token;
    this.log = log;
    this.proc = null;
    this.stopped = false;
    this.restartTimer = null;
  }

  start() {
    const exe = which("cloudflared");
    if (!exe) {
      this.log(
        "cloudflared not found in PATH, tunnel NOT started. Install it from " +
          "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"
      );
      return false;
    }
    this._run(exe);
    return true;
  }

  _run(exe) {
    if (this.stopped) return;
    this.log("cloudflared: starting tunnel");
    const env = { ...process.env, TUNNEL_TOKEN: this.token };
    this.proc = spawn(exe, ["tunnel", "--no-autoupdate", "run"], {
      env,
      stdio: "ignore",
      windowsHide: true,
    });
    this.proc.on("exit", () => {
      if (this.stopped) return;
      this.log("cloudflared exited, restarting in 5 s");
      this.restartTimer = setTimeout(() => this._run(exe), 5000);
    });
    this.proc.on("error", (err) => {
      this.log(`cloudflared error: ${err.message}`);
    });
  }

  close() {
    this.stopped = true;
    if (this.restartTimer) {
      clearTimeout(this.restartTimer);
      this.restartTimer = null;
    }
    if (this.proc && this.proc.exitCode === null) {
      try {
        this.proc.kill("SIGTERM");
        const p = this.proc;
        setTimeout(() => {
          if (p.exitCode === null) {
            try { p.kill("SIGKILL"); } catch { /* ignore */ }
          }
        }, 5000).unref();
      } catch {
        // ignore
      }
    }
  }
}

// --------------------------------------------------------------------------------------------------
// command line
// --------------------------------------------------------------------------------------------------

function isLoopback(host) {
  return host === "localhost" || host === "::1" || host.startsWith("127.");
}

function looksLikeTunnelToken(value) {
  try {
    const text = value.trim();
    const padded = text + "=".repeat((4 - (text.length % 4)) % 4);
    const data = JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
    return isPlainObject(data) && "a" in data && "t" in data && "s" in data;
  } catch {
    return false;
  }
}

function printHelp() {
  console.log(`usage: mcp-linux.js [options]

Give an AI full control of this computer through MCP (single file, no dependencies).

options:
  -h, --help                    Show this help message and exit
  --token TOKEN                 Secret the client must send (Authorization: Bearer ...). Also MCP_LINUX_TOKEN.
  --token-file FILE             Read the token from this file.
  --host HOST                   Address to listen on (default: 127.0.0.1; 0.0.0.0 = all interfaces).
  --port PORT                   Port to listen on (default: 8000).
  --workdir DIR                 Default working directory for commands (default: current directory).
  --shell SHELL                 Shell to run commands with (default: $SHELL/bash/sh; PowerShell on Windows).
  --max-output N                Characters of command output returned (default: 100000).
  --tunnel, --cloudflared TOKEN Also run a Cloudflare Tunnel (needs cloudflared). Also MCP_LINUX_TUNNEL.
  --allow-weak-token            Allow a token shorter than 16 characters even when exposed.
  --quiet                       Do not print the commands the AI runs.
  --version                     Show version number and exit.

Whoever has the token can run any command as you. Default: listens on 127.0.0.1 only.`);
}

function parseArgs(argv) {
  const opts = {
    token: null,
    tokenFile: null,
    host: "127.0.0.1",
    port: 8000,
    workdir: null,
    shell: null,
    maxOutput: 100000,
    tunnel: null,
    allowWeakToken: false,
    quiet: false,
  };

  const takeValue = (flag, inlineVal, i) => {
    if (inlineVal !== undefined) return { value: inlineVal, nextIndex: i };
    if (i + 1 >= argv.length) {
      console.error(`error: ${flag} requires a value`);
      process.exit(2);
    }
    return { value: argv[i + 1], nextIndex: i + 1 };
  };

  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i];
    if (raw === "-h" || raw === "--help") {
      printHelp();
      process.exit(0);
    }
    if (raw === "--version") {
      console.log(`MCP-Linux ${VERSION}`);
      process.exit(0);
    }
    if (raw === "--allow-weak-token") {
      opts.allowWeakToken = true;
      continue;
    }
    if (raw === "--quiet") {
      opts.quiet = true;
      continue;
    }

    const eqIdx = raw.indexOf("=");
    const flag = eqIdx === -1 ? raw : raw.slice(0, eqIdx);
    const inlineVal = eqIdx === -1 ? undefined : raw.slice(eqIdx + 1);

    if (flag === "--token") {
      const r = takeValue(flag, inlineVal, i);
      opts.token = r.value;
      i = r.nextIndex;
    } else if (flag === "--token-file") {
      const r = takeValue(flag, inlineVal, i);
      opts.tokenFile = r.value;
      i = r.nextIndex;
    } else if (flag === "--host") {
      const r = takeValue(flag, inlineVal, i);
      opts.host = r.value;
      i = r.nextIndex;
    } else if (flag === "--port") {
      const r = takeValue(flag, inlineVal, i);
      if (!/^\d+$/.test(r.value)) {
        console.error(`error: invalid --port value: ${r.value}`);
        process.exit(2);
      }
      opts.port = Number.parseInt(r.value, 10);
      i = r.nextIndex;
    } else if (flag === "--workdir") {
      const r = takeValue(flag, inlineVal, i);
      opts.workdir = r.value;
      i = r.nextIndex;
    } else if (flag === "--shell") {
      const r = takeValue(flag, inlineVal, i);
      opts.shell = r.value;
      i = r.nextIndex;
    } else if (flag === "--max-output") {
      const r = takeValue(flag, inlineVal, i);
      if (!/^\d+$/.test(r.value)) {
        console.error(`error: invalid --max-output value: ${r.value}`);
        process.exit(2);
      }
      opts.maxOutput = Number.parseInt(r.value, 10);
      i = r.nextIndex;
    } else if (flag === "--tunnel" || flag === "--cloudflared") {
      const r = takeValue(flag, inlineVal, i);
      opts.tunnel = r.value;
      i = r.nextIndex;
    } else {
      console.error(`error: unrecognized argument: ${raw}`);
      process.exit(2);
    }
  }
  return opts;
}

function resolveToken(opts) {
  if (opts.token !== null) {
    return { token: opts.token.trim(), generated: false };
  }
  if (opts.tokenFile) {
    return { token: fs.readFileSync(expandHome(opts.tokenFile), "utf8").trim(), generated: false };
  }
  if ((process.env.MCP_LINUX_TOKEN || "").trim()) {
    return { token: process.env.MCP_LINUX_TOKEN.trim(), generated: false };
  }
  return { token: crypto.randomBytes(24).toString("base64url"), generated: true };
}

function main(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);
  let token, generated;
  try {
    ({ token, generated } = resolveToken(opts));
  } catch (err) {
    console.error(`error: cannot read token: ${err.message}`);
    process.exit(2);
  }

  if (!token) {
    console.error("error: the token is empty");
    process.exit(2);
  }
  if (looksLikeTunnelToken(token)) {
    console.error(
      "error: that --token looks like a Cloudflare TUNNEL token. --token is the password the AI client sends to this\n" +
        "       server (choose any long secret). Give the Cloudflare one to --tunnel instead:\n" +
        "           node mcp-linux.js --token <your own password> --tunnel <the Cloudflare tunnel token>"
    );
    process.exit(2);
  }

  const tunnelToken =
    opts.tunnel ||
    (process.env.MCP_LINUX_TUNNEL || "").trim() ||
    (process.env.MCP_LINUX_CLOUDFLARED || "").trim() ||
    null;

  const exposed = !isLoopback(opts.host) || Boolean(tunnelToken);
  if (exposed && token.length < 16 && !opts.allowWeakToken) {
    console.error(
      `error: the token is only ${token.length} characters long, but this server will be reachable from ` +
        `${tunnelToken ? "the internet" : "the network"}, where short tokens can be guessed.\n` +
        "       Use at least 16 random characters, or leave out --token to get a random one " +
        "(or pass --allow-weak-token if you really mean it)."
    );
    process.exit(2);
  }

  const workdir = opts.workdir ? path.resolve(expandHome(opts.workdir)) : process.cwd();
  let isDir = false;
  try {
    isDir = fs.statSync(workdir).isDirectory();
  } catch {
    isDir = false;
  }
  if (!isDir) {
    console.error(`error: --workdir ${workdir} is not a directory`);
    process.exit(2);
  }

  const cfg = new Config(
    workdir,
    findShell(opts.shell),
    opts.maxOutput,
    opts.quiet,
    path.join(os.homedir(), ".mcp-linux", "jobs")
  );
  const app = new McpApp(cfg, token);
  const server = createServer(app);

  server.on("error", (err) => {
    console.error(`error: cannot listen on ${opts.host}:${opts.port}: ${err.message}`);
    process.exit(1);
  });

  let tunnel = null;

  server.listen(opts.port, opts.host, () => {
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : opts.port;
    const shownHost = opts.host === "0.0.0.0" || opts.host === "::" ? "127.0.0.1" : opts.host;
    let scope;
    if (!isLoopback(opts.host)) {
      scope = "REACHABLE FROM OTHER COMPUTERS on the network";
    } else if (tunnelToken) {
      scope = "this computer, plus the internet through your Cloudflare tunnel";
    } else {
      scope = "this computer only";
    }
    const url = `http://${shownHost}:${port}/mcp`;

    console.log(`MCP-Linux ${VERSION} - ${os.type()} ${os.release()}, user ${currentUsername()}`);
    console.log(`  Listening : ${url}   (${scope})`);
    console.log(`  Workdir   : ${workdir}`);
    console.log(`  Shell     : ${cfg.shell[0]}`);
    if (generated) {
      console.log(
        `  Token     : ${token}   (generated; give this to the client. It changes on every start: use --token to keep one fixed)`
      );
    } else {
      console.log(`  Token     : (as given, ${token.length} characters)`);
    }
    console.log(`  Client    : claude mcp add --transport http my-pc ${url} --header "Authorization: Bearer <token>"`);
    console.log("  WARNING   : anyone with the token can run any command as this user. Press Ctrl+C to stop.");
    if (token.length < 12) {
      console.log("  WARNING   : the token is short and easy to guess; use at least 16 random characters.");
    }
    if (!isLoopback(opts.host)) {
      console.log(
        "  WARNING   : you chose to listen on the network; anyone who can reach this port and has the token has your computer."
      );
    }

    if (tunnelToken) {
      if (!looksLikeTunnelToken(tunnelToken)) {
        console.log(
          "  WARNING   : the --tunnel value does not look like a Cloudflare Tunnel token (those start with eyJ); " +
            "cloudflared will probably refuse it."
        );
      }
      tunnel = new Tunnel(tunnelToken, (msg) => app.log(msg));
      if (tunnel.start()) {
        console.log(
          `  Tunnel    : cloudflared started (point the tunnel's public hostname at http://localhost:${port})`
        );
      }
    }
    console.log();
  });

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log("\nStopping...");
    app.tools.jobs.killAll();
    if (tunnel) tunnel.close();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

if (require.main === module) {
  main();
}

module.exports = { Config, Args, Jobs, Tools, McpApp, createServer, findShell, looksLikeTunnelToken };