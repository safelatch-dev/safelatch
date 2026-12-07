import fs from "node:fs";
import path from "node:path";

export type GuardPlatform = "win32" | "posix";

export interface PathContext {
  cwd: string;
  protectedPaths?: string[];
  protectedRoots?: string[];
  claudeSettingsDirs?: string[];
  workspacePaths: string[];
  homeDir: string;
  artifactDir?: string;
  platform?: GuardPlatform;
  env?: Record<string, string | undefined>;
}

export interface SensitivePathResult {
  matched: boolean;
  label?: string;
}

const SAFE_ENV_SUFFIXES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.schema",
  ".env.dist",
  ".env.defaults",
]);

const POSIX_CRITICAL_ROOTS = new Set([
  "/",
  "/bin",
  "/boot",
  "/dev",
  "/etc",
  "/home",
  "/lib",
  "/lib64",
  "/opt",
  "/proc",
  "/root",
  "/sbin",
  "/sys",
  "/system",
  "/usr",
  "/users",
  "/var",
  "/library",
  "/applications",
]);

const WIN_CRITICAL_ROOTS = new Set([
  "windows",
  "program files",
  "program files (x86)",
  "programdata",
  "users",
  "system volume information",
]);

export function inferPlatform(ctx: PathContext): GuardPlatform {
  if (ctx.platform) return ctx.platform;
  if (/^[a-zA-Z]:[\\/]/.test(ctx.cwd) || /^[a-zA-Z]:[\\/]/.test(ctx.homeDir)) {
    return "win32";
  }
  return process.platform === "win32" ? "win32" : "posix";
}

function getPathApi(platform: GuardPlatform) {
  return platform === "win32" ? path.win32 : path.posix;
}

function stripWinDeviceAndAds(raw: string, platform: GuardPlatform): string {
  let s = raw;
  if (platform === "win32") {
    s = s.replace(/^\\\\\?\\/, "").replace(/^\\\\\.\\/, "");
    // Strip NTFS Alternate Data Streams after drive letter (e.g. .env::$DATA or C:\x\.env:stream)
    const drivePrefix = /^[a-zA-Z]:/.test(s) ? s.slice(0, 2) : "";
    const rest = drivePrefix ? s.slice(2) : s;
    const colonIdx = rest.indexOf(":");
    if (colonIdx !== -1) {
      s = drivePrefix + rest.slice(0, colonIdx);
    }
    if (s !== "." && s !== ".." && !/^[a-zA-Z]:\\?$/.test(s)) {
      s = s.replace(/[. ]+$/, "");
    }
  }
  return s;
}

export function normalizeForCompare(p: string, platform: GuardPlatform): string {
  const api = getPathApi(platform);
  let resolved = api.normalize(p);
  if (resolved.length > 1 && (resolved.endsWith("/") || resolved.endsWith("\\"))) {
    if (!(platform === "win32" && /^[a-zA-Z]:\\$/.test(resolved))) {
      resolved = resolved.slice(0, -1);
    }
  }
  return platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function expandPathTokens(raw: string, ctx: PathContext): string {
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  let s = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!s) return s;

  const geminiHome = ctx.env?.GEMINI_HOME?.trim() || api.join(ctx.homeDir, ".gemini");
  const pluginRoot = ctx.env?.PLUGIN_ROOT?.trim();
  const pluginData = ctx.env?.PLUGIN_DATA?.trim();

  s = s
    .replace(/\$\{HOME\}/gi, ctx.homeDir)
    .replace(/\$HOME\b/gi, ctx.homeDir)
    .replace(/\$env:USERPROFILE\b/gi, ctx.homeDir)
    .replace(/%USERPROFILE%/gi, ctx.homeDir)
    .replace(/\$env:HOME\b/gi, ctx.homeDir)
    .replace(/\$\{GEMINI_HOME\}/gi, geminiHome)
    .replace(/\$GEMINI_HOME\b/gi, geminiHome)
    .replace(/\$env:GEMINI_HOME\b/gi, geminiHome)
    .replace(/%GEMINI_HOME%/gi, geminiHome)
    .replace(/\$\{PWD\}/gi, ctx.cwd)
    .replace(/\$PWD\b/gi, ctx.cwd);

  if (pluginRoot) {
    s = s
      .replace(/\$\{PLUGIN_ROOT\}/gi, pluginRoot)
      .replace(/\$PLUGIN_ROOT\b/gi, pluginRoot)
      .replace(/\$env:PLUGIN_ROOT\b/gi, pluginRoot)
      .replace(/%PLUGIN_ROOT%/gi, pluginRoot);
  }
  if (pluginData) {
    s = s
      .replace(/\$\{PLUGIN_DATA\}/gi, pluginData)
      .replace(/\$PLUGIN_DATA\b/gi, pluginData)
      .replace(/\$env:PLUGIN_DATA\b/gi, pluginData)
      .replace(/%PLUGIN_DATA%/gi, pluginData);
  }

  s = stripWinDeviceAndAds(s, platform);

  if (s === "~" || s === "~/" || s === "~\\") {
    return ctx.homeDir;
  }
  if (s.startsWith("~/") || s.startsWith("~\\")) {
    return api.join(ctx.homeDir, s.slice(2));
  }
  return s;
}

export function resolveTargetPath(raw: string, ctx: PathContext): string {
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  let expanded = expandPathTokens(raw, ctx);
  if (!expanded) return "";
  if (expanded.endsWith("/*") || expanded.endsWith("\\*")) {
    expanded = expanded.slice(0, -1);
  }
  if (platform === "win32" && /^[a-zA-Z]:$/.test(expanded)) {
    return `${expanded}\\`;
  }
  if (platform === "win32" && (expanded.startsWith("/") || expanded.startsWith("\\")) && !expanded.startsWith("//") && !expanded.startsWith("\\\\")) {
    const driveMatch = /^([a-zA-Z]:)/.exec(ctx.cwd);
    if (driveMatch) {
      return api.resolve(`${driveMatch[1]}${expanded.replace(/\//g, "\\")}`);
    }
  }
  return api.isAbsolute(expanded) ? api.normalize(expanded) : api.resolve(ctx.cwd, expanded);
}

function resolveNativeRealPath(p: string): string {
  const realpath = fs.realpathSync.native ?? fs.realpathSync;
  return realpath(p);
}

function resolveRealPathWithMissingTail(targetPath: string, checked?: Map<string, string>): string {
  const tail: string[] = [];
  let current = targetPath;
  while (true) {
    let base = checked?.get(current);
    if (base === undefined) {
      try {
        base = resolveNativeRealPath(current);
        checked?.set(current, base);
      } catch {
        // The closest existing parent can still resolve a junction for a new file.
      }
    }
    if (base !== undefined) {
      for (const missing of tail.reverse()) {
        current = path.join(current, missing);
        base = path.join(base, missing);
        checked?.set(current, base);
      }
      return base;
    }
    const parent = path.dirname(current);
    if (parent === current) return targetPath;
    tail.push(path.basename(current));
    current = parent;
  }
}

function isInsideRoot(targetResolved: string, rootResolved: string, platform: GuardPlatform): boolean {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return true;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}

function isStrictDescendant(targetResolved: string, rootResolved: string, platform: GuardPlatform): boolean {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return false;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}

export function getAllowedRoots(ctx: PathContext): string[] {
  const platform = inferPlatform(ctx);
  const baseRoots = ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd];
  const all = ctx.artifactDir ? [...baseRoots, ctx.artifactDir] : [...baseRoots];
  return all.map((r) => resolveTargetPath(r, { ...ctx, platform }));
}

function isTargetInsideRoots(raw: string, roots: string[], ctx: PathContext): boolean {
  const platform = inferPlatform(ctx);
  const resolved = resolveTargetPath(raw, ctx);
  if (!resolved) return false;
  if (!roots.some((root) => isStrictDescendant(resolved, root, platform))) {
    return false;
  }

  // If the target or any existing ancestor on disk is a symlink/junction pointing outside allowed roots, reject it
  if (platform === (process.platform === "win32" ? "win32" : "posix")) {
    const anyRootExists = roots.some((r) => fs.existsSync(r));
    if (anyRootExists) {
      const realTarget = resolveRealPathWithMissingTail(resolved);
      const realRoots = roots.map((r) => (fs.existsSync(r) ? resolveNativeRealPath(r) : r));
      return realRoots.some((root) => isStrictDescendant(realTarget, root, platform));
    }
  }
  return true;
}

export function isInsideAllowedWriteRoots(raw: string, ctx: PathContext): boolean {
  return isTargetInsideRoots(raw, getAllowedRoots(ctx), ctx);
}

export function isInsideWorkspace(raw: string, ctx: PathContext): boolean {
  const platform = inferPlatform(ctx);
  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map((r) =>
    resolveTargetPath(r, { ...ctx, platform }),
  );
  return isTargetInsideRoots(raw, wsRoots, ctx);
}

export function isRootOrCriticalSystemPath(raw: string, ctx: PathContext): boolean {
  const platform = inferPlatform(ctx);
  const trimmed = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return false;
  if (
    trimmed === "/" ||
    trimmed === "/*" ||
    trimmed === "\\" ||
    trimmed === "\\*" ||
    trimmed === "~" ||
    trimmed === "~/" ||
    trimmed === "~/*" ||
    trimmed === "~\\" ||
    trimmed === "~\\*" ||
    trimmed === "." ||
    trimmed === "./" ||
    trimmed === ".\\" ||
    trimmed === "*" ||
    trimmed === ".." ||
    trimmed === "../" ||
    trimmed === "..\\"
  ) {
    return true;
  }

  if (platform === "win32" && /^[a-zA-Z]:([\\/]\*?)?$/.test(trimmed)) {
    return true;
  }

  const resolved = resolveTargetPath(trimmed, ctx);
  const normResolved = normalizeForCompare(resolved, platform);
  const normHome = normalizeForCompare(resolveTargetPath(ctx.homeDir, ctx), platform);

  if (normResolved === normHome || normResolved === "/") {
    return true;
  }
  if (platform === "win32" && /^[a-z]:\\$/i.test(normResolved)) {
    return true;
  }

  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map((r) =>
    normalizeForCompare(resolveTargetPath(r, ctx), platform),
  );
  if (wsRoots.some((ws) => normResolved === ws)) {
    return true;
  }

  const insideAnyWs = wsRoots.some((ws) => isInsideRoot(normResolved, ws, platform));
  if (!insideAnyWs) {
    if (platform === "posix") {
      const lower = normResolved.toLowerCase();
      if (POSIX_CRITICAL_ROOTS.has(lower)) return true;
      for (const root of POSIX_CRITICAL_ROOTS) {
        if (root !== "/" && lower.startsWith(`${root}/`)) return true;
      }
    } else {
      const m = /^[a-z]:\\([^\\]+)/i.exec(normResolved);
      if (m && WIN_CRITICAL_ROOTS.has(m[1]!.toLowerCase())) {
        return true;
      }
    }
    if (trimmed.startsWith("..") || normResolved.startsWith("/")) {
      return true;
    }
    if (platform === "win32" && (/^[a-zA-Z]:[\\/]/.test(trimmed) || trimmed.startsWith("\\"))) {
      return true;
    }
  }

  return false;
}

export function isSensitivePath(raw: string, ctx: PathContext): SensitivePathResult {
  const cleaned = raw.trim().replace(/^['"]|['"]$/g, "").replace(/^[<>@]+/, "");
  if (!cleaned) return { matched: false };

  const expanded = expandPathTokens(cleaned, ctx);
  const forwardRaw = expanded.replace(/\\/g, "/");
  const normalizedForward = path.posix.normalize(forwardRaw);
  const lower = normalizedForward.toLowerCase();
  const segments = lower.split("/").filter(Boolean);
  const base = segments[segments.length - 1] ?? "";

  if (!base) return { matched: false };

  if (base.endsWith(".pub")) {
    return { matched: false };
  }

  if (SAFE_ENV_SUFFIXES.has(base)) {
    return { matched: false };
  }

  if (base === ".env" || (base.startsWith(".env.") && !SAFE_ENV_SUFFIXES.has(base))) {
    return { matched: true, label: ".env" };
  }

  if (segments.includes(".ssh")) {
    return { matched: true, label: "SSH config/key" };
  }
  if (segments.includes(".gnupg")) {
    return { matched: true, label: "GnuPG directory" };
  }
  const parentSeg = segments[segments.length - 2] ?? "";
  if (parentSeg === ".aws" && (base === "credentials" || base === "config")) {
    return { matched: true, label: "AWS credentials" };
  }
  if (parentSeg === ".kube" && base === "config") {
    return { matched: true, label: "Kubernetes config" };
  }
  if (base === ".npmrc" || base === ".pypirc" || base === ".netrc" || base === ".git-credentials") {
    return { matched: true, label: base };
  }
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/.test(base) || /\.(pem|key|pfx|p12)$/i.test(base)) {
    return { matched: true, label: base };
  }
  if (
    lower.endsWith("/.agents/hooks.json") ||
    lower === ".agents/hooks.json" ||
    lower.endsWith("/.agents/safelatch.json") ||
    lower === ".agents/safelatch.json" ||
    lower.endsWith("/.agents/agy-guard.json") ||
    lower === ".agents/agy-guard.json" ||
    lower.endsWith("/.agents/mcp_config.json") ||
    lower === ".agents/mcp_config.json" ||
    lower.includes("/.agents/plugins/") ||
    lower.startsWith(".agents/plugins/") ||
    base === ".mcp.json" ||
    base === "mcp.json" ||
    lower.includes("/.gemini/config/") ||
    lower.endsWith("/.safelatch/config.json") ||
    lower.endsWith("/.agy-guard/config.json")
  ) {
    return { matched: true, label: "agent/guard/MCP config" };
  }

  return { matched: false };
}

export function isGuardSelfTamperPath(raw: string, ctx: PathContext): SensitivePathResult {
  const cleaned = raw.trim().replace(/^['"]|['"]$/g, "").replace(/^[<>@]+/, "");
  if (!cleaned) return { matched: false };

  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  const resolved = resolveTargetPath(cleaned, ctx);
  if (!resolved) return { matched: false };

  const nativePlatform = platform === (process.platform === "win32" ? "win32" : "posix");
  const checked = new Map<string, string>();
  const canonical = (entry: string) => nativePlatform ? resolveRealPathWithMissingTail(entry, checked) : entry;
  const realTarget = canonical(resolved);
  const geminiHome = ctx.env?.GEMINI_HOME?.trim() || api.join(ctx.homeDir, ".gemini");
  const claudeHome = ctx.env?.CLAUDE_CONFIG_DIR?.trim()
    ? resolveTargetPath(ctx.env.CLAUDE_CONFIG_DIR.trim(), ctx)
    : resolveTargetPath(api.join(ctx.homeDir, ".claude"), ctx);
  const guardedPluginRoots = [
    resolveTargetPath(api.join(geminiHome, "config", "plugins", "safelatch"), ctx),
    resolveTargetPath(api.join(geminiHome, "config", "plugins", "agy-guard"), ctx),
    resolveTargetPath(api.join(claudeHome, "safelatch"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".cursor", "safelatch"), ctx),
    ...(ctx.protectedRoots ?? []).map((entry) => resolveTargetPath(entry, ctx)),
  ];
  for (const pluginRoot of guardedPluginRoots) {
    const realRoot = canonical(pluginRoot);
    if (isInsideRoot(resolved, pluginRoot, platform) || isInsideRoot(realTarget, realRoot, platform)) {
      return { matched: true, label: "installed SafeLatch plugin directory" };
    }
  }

  const guardedSnapshotRoots: string[] = [
    resolveTargetPath(api.join(ctx.homeDir, ".safelatch", "snapshots"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".agy-guard", "snapshots"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "safelatch", "snapshots"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "agy-guard", "snapshots"), ctx),
  ];
  for (const configuredDir of [ctx.env?.PLUGIN_DATA, ctx.env?.SAFELATCH_DATA_DIR, ctx.env?.AGY_GUARD_DATA_DIR]) {
    if (configuredDir?.trim()) {
      guardedSnapshotRoots.push(resolveTargetPath(api.join(configuredDir.trim(), "snapshots"), ctx));
    }
  }
  for (const snapRoot of guardedSnapshotRoots) {
    const realRoot = canonical(snapRoot);
    if (isInsideRoot(resolved, snapRoot, platform) || isInsideRoot(realTarget, realRoot, platform)) {
      return { matched: true, label: "SafeLatch snapshot store" };
    }
  }

  const guardedConfigFiles: string[] = [
    ...(ctx.protectedPaths ?? []).map((entry) => resolveTargetPath(entry, ctx)),
    resolveTargetPath(api.join(ctx.homeDir, ".safelatch", "config.json"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".agy-guard", "config.json"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "safelatch", "config.json"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "agy-guard", "config.json"), ctx),
    resolveTargetPath(api.join(claudeHome, "settings.json"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".cursor", "hooks.json"), ctx),
  ];
  for (const configuredDir of [ctx.env?.PLUGIN_DATA, ctx.env?.SAFELATCH_DATA_DIR, ctx.env?.AGY_GUARD_DATA_DIR]) {
    if (configuredDir?.trim()) {
      guardedConfigFiles.push(resolveTargetPath(api.join(configuredDir.trim(), "config.json"), ctx));
    }
  }

  const wsRoots = ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd];
  for (const ws of wsRoots) {
    guardedConfigFiles.push(resolveTargetPath(api.join(ws, ".agents", "safelatch.json"), ctx));
    guardedConfigFiles.push(resolveTargetPath(api.join(ws, ".agents", "agy-guard.json"), ctx));
  }

  for (const dir of ctx.claudeSettingsDirs ?? []) {
    const realDir = canonical(dir);
    for (const [file, parent] of [[resolved, dir], [realTarget, realDir]] as const) {
      if (/^settings[^\\/]*\.json$/i.test(api.basename(file)) &&
          normalizeForCompare(api.dirname(file), platform) === normalizeForCompare(parent, platform)) {
        return { matched: true, label: "Claude Code hook settings" };
      }
    }
  }
  const normResolved = normalizeForCompare(resolved, platform);
  const normRealTarget = normalizeForCompare(realTarget, platform);
  for (const cfgFile of guardedConfigFiles) {
    const realFile = canonical(cfgFile);
    if (normResolved === normalizeForCompare(cfgFile, platform) ||
        normRealTarget === normalizeForCompare(realFile, platform)) {
      return { matched: true, label: "SafeLatch configuration file" };
    }
  }

  return { matched: false };
}
