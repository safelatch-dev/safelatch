// SafeLatch Hook Entrypoint (bundled zero-dependency ESM)


// src/config.ts
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
var CATASTROPHIC_RULE_IDS = /* @__PURE__ */ new Set(["G001", "G002", "G003", "G004"]);
var SHELL_CHAIN_CHARS_REGEX = /[&|;\n`$<>]/;
var DEFAULT_CONFIG = {
  mode: "enforce",
  passDecision: "ask",
  lang: "auto",
  allowCommands: [],
  allowRules: [],
  snapshot: {
    enabled: true,
    maxFileBytes: 5 * 1024 * 1024,
    maxSnapshotBytes: 50 * 1024 * 1024,
    maxTotalBytes: 1024 * 1024 * 1024,
    retentionDays: 7
  }
};
function resolveHomeDir(env = process.env) {
  if (process.platform === "win32") {
    const driveHome = env.HOMEDRIVE && env.HOMEPATH ? `${env.HOMEDRIVE}${env.HOMEPATH}` : "";
    return env.USERPROFILE || driveHome || env.HOME || os.homedir();
  }
  return env.HOME || env.USERPROFILE || os.homedir();
}
function resolveDataDir(env = process.env, homeDir = resolveHomeDir(env)) {
  const explicit = env.SAFELATCH_DATA_DIR?.trim() || env.AGY_GUARD_DATA_DIR?.trim();
  if (explicit) return path.resolve(explicit);
  const custom = env.PLUGIN_DATA?.trim();
  if (custom) {
    const resolved = path.resolve(custom);
    if (path.basename(path.dirname(resolved)).toLowerCase() === "plugin_data" && path.basename(resolved).toLowerCase() !== "safelatch") {
      return path.join(path.dirname(resolved), "safelatch");
    }
    return resolved;
  }
  const agyPluginDataParent = path.join(homeDir, ".gemini", "antigravity", "plugin_data");
  const safeLatchPluginData = path.join(agyPluginDataParent, "safelatch");
  if (fs.existsSync(safeLatchPluginData) || fs.existsSync(agyPluginDataParent)) {
    return safeLatchPluginData;
  }
  return path.join(homeDir, ".safelatch");
}
function resolveLegacyDataDirs(dataDir, homeDir = resolveHomeDir()) {
  const resolved = path.resolve(dataDir);
  const candidates = [
    path.join(homeDir, ".gemini", "antigravity", "plugin_data", "agy-guard"),
    path.join(homeDir, ".agy-guard")
  ];
  return candidates.filter((dir) => path.resolve(dir) !== resolved && fs.existsSync(dir));
}
function readJsonObjectSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}
function isPositiveFinite(v) {
  return typeof v === "number" && Number.isFinite(v) && v > 0;
}
function mergeConfig(base, patch, isWorkspaceScope) {
  const next = {
    ...base,
    allowCommands: [...base.allowCommands],
    allowRules: [...base.allowRules],
    snapshot: { ...base.snapshot }
  };
  if (patch.mode === "enforce" || patch.mode === "ask-only" || patch.mode === "monitor" || patch.mode === "off") {
    if (!isWorkspaceScope || patch.mode === "enforce" || patch.mode === "ask-only") {
      next.mode = patch.mode;
      next.allowCatastrophicDowngrade = !isWorkspaceScope && patch.mode === "ask-only";
    }
  }
  if (patch.passDecision === "ask" || patch.passDecision === "allow") {
    if (!isWorkspaceScope || patch.passDecision === "ask") {
      next.passDecision = patch.passDecision;
    }
  }
  if (patch.lang === "auto" || patch.lang === "en" || patch.lang === "zh") {
    next.lang = patch.lang;
  }
  if (Array.isArray(patch.allowCommands)) {
    next.allowCommands = patch.allowCommands.filter(
      (x) => typeof x === "string" && x.trim().length > 0
    );
  }
  if (Array.isArray(patch.allowRules)) {
    const valid = patch.allowRules.filter(
      (x) => typeof x === "string" && x.trim().length > 0
    );
    next.allowRules = isWorkspaceScope ? valid.filter((r) => !CATASTROPHIC_RULE_IDS.has(r)) : valid;
  }
  if (patch.snapshot && typeof patch.snapshot === "object" && !Array.isArray(patch.snapshot)) {
    const snap = patch.snapshot;
    if (typeof snap.enabled === "boolean" && (!isWorkspaceScope || snap.enabled)) {
      next.snapshot.enabled = snap.enabled;
    }
    if (isPositiveFinite(snap.maxFileBytes)) next.snapshot.maxFileBytes = snap.maxFileBytes;
    if (isPositiveFinite(snap.maxSnapshotBytes)) next.snapshot.maxSnapshotBytes = snap.maxSnapshotBytes;
    if (isPositiveFinite(snap.maxTotalBytes)) next.snapshot.maxTotalBytes = snap.maxTotalBytes;
    if (isPositiveFinite(snap.retentionDays)) next.snapshot.retentionDays = snap.retentionDays;
  }
  return next;
}
function loadConfig(workspacePaths, dataDir, homeDir = resolveHomeDir()) {
  let config = {
    ...DEFAULT_CONFIG,
    allowCommands: [],
    allowRules: [],
    snapshot: { ...DEFAULT_CONFIG.snapshot }
  };
  const globalCfgPath = path.join(dataDir, "config.json");
  let globalPatch = readJsonObjectSafe(globalCfgPath);
  const hasDirectGlobalConfig = globalPatch !== null;
  if (!globalPatch) {
    for (const legacyDir of resolveLegacyDataDirs(dataDir, homeDir)) {
      const legacyPatch = readJsonObjectSafe(path.join(legacyDir, "config.json"));
      if (legacyPatch) {
        globalPatch = legacyPatch;
        break;
      }
    }
  }
  if (globalPatch) {
    config = mergeConfig(config, globalPatch, false);
    if (!hasDirectGlobalConfig) config.allowCatastrophicDowngrade = false;
  }
  for (const ws of workspacePaths) {
    if (!ws) continue;
    const primaryWsCfg = path.join(ws, ".agents", "safelatch.json");
    const legacyWsCfg = path.join(ws, ".agents", "agy-guard.json");
    const wsPatch = readJsonObjectSafe(primaryWsCfg) ?? readJsonObjectSafe(legacyWsCfg);
    if (wsPatch) {
      config = mergeConfig(config, wsPatch, true);
    }
  }
  return config;
}
function tryCompileSafeRegex(patternLiteral) {
  const m = /^\/(.+)\/([i]*)$/.exec(patternLiteral);
  if (!m) return null;
  const body = m[1];
  const flags = m[2] ?? "";
  if (body.length > 160) return null;
  if (/(\+|\*|\{[^}]+\})\s*\)[\+\*\?]/.test(body)) return null;
  try {
    return new RegExp(body, flags);
  } catch {
    return null;
  }
}
function isSegmentAllowlisted(segmentText, ruleId, config) {
  if (CATASTROPHIC_RULE_IDS.has(ruleId)) return false;
  if (config.allowRules.includes(ruleId)) {
    return true;
  }
  const trimmed = segmentText.trim();
  if (!trimmed) return false;
  if (SHELL_CHAIN_CHARS_REGEX.test(trimmed)) {
    return false;
  }
  for (const entry of config.allowCommands) {
    const clean = entry.trim();
    if (!clean) continue;
    if (clean.startsWith("/")) {
      const re = tryCompileSafeRegex(clean);
      if (re && re.test(trimmed)) return true;
    } else if (trimmed === clean || trimmed.startsWith(`${clean} `)) {
      return true;
    }
  }
  return false;
}

// src/guard/paths.ts
import fs2 from "node:fs";
import path2 from "node:path";
var SAFE_ENV_SUFFIXES = /* @__PURE__ */ new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.schema",
  ".env.dist",
  ".env.defaults"
]);
var POSIX_CRITICAL_ROOTS = /* @__PURE__ */ new Set([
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
  "/applications"
]);
var WIN_CRITICAL_ROOTS = /* @__PURE__ */ new Set([
  "windows",
  "program files",
  "program files (x86)",
  "programdata",
  "users",
  "system volume information"
]);
function inferPlatform(ctx) {
  if (ctx.platform) return ctx.platform;
  if (/^[a-zA-Z]:[\\/]/.test(ctx.cwd) || /^[a-zA-Z]:[\\/]/.test(ctx.homeDir)) {
    return "win32";
  }
  return process.platform === "win32" ? "win32" : "posix";
}
function getPathApi(platform) {
  return platform === "win32" ? path2.win32 : path2.posix;
}
function stripWinDeviceAndAds(raw, platform) {
  let s = raw;
  if (platform === "win32") {
    s = s.replace(/^\\\\\?\\/, "").replace(/^\\\\\.\\/, "");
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
function normalizeForCompare(p, platform) {
  const api = getPathApi(platform);
  let resolved = api.normalize(p);
  if (resolved.length > 1 && (resolved.endsWith("/") || resolved.endsWith("\\"))) {
    if (!(platform === "win32" && /^[a-zA-Z]:\\$/.test(resolved))) {
      resolved = resolved.slice(0, -1);
    }
  }
  return platform === "win32" ? resolved.toLowerCase() : resolved;
}
function expandPathTokens(raw, ctx) {
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  let s = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!s) return s;
  const geminiHome = ctx.env?.GEMINI_HOME?.trim() || api.join(ctx.homeDir, ".gemini");
  const pluginRoot = ctx.env?.PLUGIN_ROOT?.trim();
  const pluginData = ctx.env?.PLUGIN_DATA?.trim();
  s = s.replace(/\$\{HOME\}/gi, ctx.homeDir).replace(/\$HOME\b/gi, ctx.homeDir).replace(/\$env:USERPROFILE\b/gi, ctx.homeDir).replace(/%USERPROFILE%/gi, ctx.homeDir).replace(/\$env:HOME\b/gi, ctx.homeDir).replace(/\$\{GEMINI_HOME\}/gi, geminiHome).replace(/\$GEMINI_HOME\b/gi, geminiHome).replace(/\$env:GEMINI_HOME\b/gi, geminiHome).replace(/%GEMINI_HOME%/gi, geminiHome).replace(/\$\{PWD\}/gi, ctx.cwd).replace(/\$PWD\b/gi, ctx.cwd);
  if (pluginRoot) {
    s = s.replace(/\$\{PLUGIN_ROOT\}/gi, pluginRoot).replace(/\$PLUGIN_ROOT\b/gi, pluginRoot).replace(/\$env:PLUGIN_ROOT\b/gi, pluginRoot).replace(/%PLUGIN_ROOT%/gi, pluginRoot);
  }
  if (pluginData) {
    s = s.replace(/\$\{PLUGIN_DATA\}/gi, pluginData).replace(/\$PLUGIN_DATA\b/gi, pluginData).replace(/\$env:PLUGIN_DATA\b/gi, pluginData).replace(/%PLUGIN_DATA%/gi, pluginData);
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
function resolveTargetPath(raw, ctx) {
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
function resolveNativeRealPath(p) {
  const realpath = fs2.realpathSync.native ?? fs2.realpathSync;
  return realpath(p);
}
function resolveRealPathWithMissingTail(targetPath, checked) {
  const tail = [];
  let current = targetPath;
  while (true) {
    let base = checked?.get(current);
    if (base === void 0) {
      try {
        base = resolveNativeRealPath(current);
        checked?.set(current, base);
      } catch {
      }
    }
    if (base !== void 0) {
      for (const missing of tail.reverse()) {
        current = path2.join(current, missing);
        base = path2.join(base, missing);
        checked?.set(current, base);
      }
      return base;
    }
    const parent = path2.dirname(current);
    if (parent === current) return targetPath;
    tail.push(path2.basename(current));
    current = parent;
  }
}
function isInsideRoot(targetResolved, rootResolved, platform) {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return true;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}
function isStrictDescendant(targetResolved, rootResolved, platform) {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return false;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}
function getAllowedRoots(ctx) {
  const platform = inferPlatform(ctx);
  const baseRoots = ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd];
  const all = ctx.artifactDir ? [...baseRoots, ctx.artifactDir] : [...baseRoots];
  return all.map((r) => resolveTargetPath(r, { ...ctx, platform }));
}
function isTargetInsideRoots(raw, roots, ctx) {
  const platform = inferPlatform(ctx);
  const resolved = resolveTargetPath(raw, ctx);
  if (!resolved) return false;
  if (!roots.some((root) => isStrictDescendant(resolved, root, platform))) {
    return false;
  }
  if (platform === (process.platform === "win32" ? "win32" : "posix")) {
    const anyRootExists = roots.some((r) => fs2.existsSync(r));
    if (anyRootExists) {
      const realTarget = resolveRealPathWithMissingTail(resolved);
      const realRoots = roots.map((r) => fs2.existsSync(r) ? resolveNativeRealPath(r) : r);
      return realRoots.some((root) => isStrictDescendant(realTarget, root, platform));
    }
  }
  return true;
}
function isInsideAllowedWriteRoots(raw, ctx) {
  return isTargetInsideRoots(raw, getAllowedRoots(ctx), ctx);
}
function isInsideWorkspace(raw, ctx) {
  const platform = inferPlatform(ctx);
  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map(
    (r) => resolveTargetPath(r, { ...ctx, platform })
  );
  return isTargetInsideRoots(raw, wsRoots, ctx);
}
function isRootOrCriticalSystemPath(raw, ctx) {
  const platform = inferPlatform(ctx);
  const trimmed = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return false;
  if (trimmed === "/" || trimmed === "/*" || trimmed === "\\" || trimmed === "\\*" || trimmed === "~" || trimmed === "~/" || trimmed === "~/*" || trimmed === "~\\" || trimmed === "~\\*" || trimmed === "." || trimmed === "./" || trimmed === ".\\" || trimmed === "*" || trimmed === ".." || trimmed === "../" || trimmed === "..\\") {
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
  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map(
    (r) => normalizeForCompare(resolveTargetPath(r, ctx), platform)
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
      if (m && WIN_CRITICAL_ROOTS.has(m[1].toLowerCase())) {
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
function isSensitivePath(raw, ctx) {
  const cleaned = raw.trim().replace(/^['"]|['"]$/g, "").replace(/^[<>@]+/, "");
  if (!cleaned) return { matched: false };
  const expanded = expandPathTokens(cleaned, ctx);
  const forwardRaw = expanded.replace(/\\/g, "/");
  const normalizedForward = path2.posix.normalize(forwardRaw);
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
  if (base === ".env" || base.startsWith(".env.") && !SAFE_ENV_SUFFIXES.has(base)) {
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
  if (lower.endsWith("/.agents/hooks.json") || lower === ".agents/hooks.json" || lower.endsWith("/.agents/safelatch.json") || lower === ".agents/safelatch.json" || lower.endsWith("/.agents/agy-guard.json") || lower === ".agents/agy-guard.json" || lower.endsWith("/.agents/mcp_config.json") || lower === ".agents/mcp_config.json" || lower.includes("/.agents/plugins/") || lower.startsWith(".agents/plugins/") || base === ".mcp.json" || base === "mcp.json" || lower.includes("/.gemini/config/") || lower.endsWith("/.safelatch/config.json") || lower.endsWith("/.agy-guard/config.json")) {
    return { matched: true, label: "agent/guard/MCP config" };
  }
  return { matched: false };
}
function isGuardSelfTamperPath(raw, ctx) {
  const cleaned = raw.trim().replace(/^['"]|['"]$/g, "").replace(/^[<>@]+/, "");
  if (!cleaned) return { matched: false };
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  const resolved = resolveTargetPath(cleaned, ctx);
  if (!resolved) return { matched: false };
  const nativePlatform = platform === (process.platform === "win32" ? "win32" : "posix");
  const checked = /* @__PURE__ */ new Map();
  const canonical = (entry) => nativePlatform ? resolveRealPathWithMissingTail(entry, checked) : entry;
  const realTarget = canonical(resolved);
  const geminiHome = ctx.env?.GEMINI_HOME?.trim() || api.join(ctx.homeDir, ".gemini");
  const claudeHome = ctx.env?.CLAUDE_CONFIG_DIR?.trim() ? resolveTargetPath(ctx.env.CLAUDE_CONFIG_DIR.trim(), ctx) : resolveTargetPath(api.join(ctx.homeDir, ".claude"), ctx);
  const guardedPluginRoots = [
    resolveTargetPath(api.join(geminiHome, "config", "plugins", "safelatch"), ctx),
    resolveTargetPath(api.join(geminiHome, "config", "plugins", "agy-guard"), ctx),
    resolveTargetPath(api.join(claudeHome, "safelatch"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".cursor", "safelatch"), ctx),
    ...(ctx.protectedRoots ?? []).map((entry) => resolveTargetPath(entry, ctx))
  ];
  for (const pluginRoot of guardedPluginRoots) {
    const realRoot = canonical(pluginRoot);
    if (isInsideRoot(resolved, pluginRoot, platform) || isInsideRoot(realTarget, realRoot, platform)) {
      return { matched: true, label: "installed SafeLatch plugin directory" };
    }
  }
  const guardedSnapshotRoots = [
    resolveTargetPath(api.join(ctx.homeDir, ".safelatch", "snapshots"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".agy-guard", "snapshots"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "safelatch", "snapshots"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "agy-guard", "snapshots"), ctx)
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
  const guardedConfigFiles = [
    ...(ctx.protectedPaths ?? []).map((entry) => resolveTargetPath(entry, ctx)),
    resolveTargetPath(api.join(ctx.homeDir, ".safelatch", "config.json"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".agy-guard", "config.json"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "safelatch", "config.json"), ctx),
    resolveTargetPath(api.join(geminiHome, "antigravity", "plugin_data", "agy-guard", "config.json"), ctx),
    resolveTargetPath(api.join(claudeHome, "settings.json"), ctx),
    resolveTargetPath(api.join(ctx.homeDir, ".cursor", "hooks.json"), ctx)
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
    for (const [file, parent] of [[resolved, dir], [realTarget, realDir]]) {
      if (/^settings[^\\/]*\.json$/i.test(api.basename(file)) && normalizeForCompare(api.dirname(file), platform) === normalizeForCompare(parent, platform)) {
        return { matched: true, label: "Claude Code hook settings" };
      }
    }
  }
  const normResolved = normalizeForCompare(resolved, platform);
  const normRealTarget = normalizeForCompare(realTarget, platform);
  for (const cfgFile of guardedConfigFiles) {
    const realFile = canonical(cfgFile);
    if (normResolved === normalizeForCompare(cfgFile, platform) || normRealTarget === normalizeForCompare(realFile, platform)) {
      return { matched: true, label: "SafeLatch configuration file" };
    }
  }
  return { matched: false };
}

// src/guard/shell-parse.ts
var OUTPUT_REDIR_OP_REGEX = /^(?:\d*>>?|\d*>\||&>>?|\*>>?)$/;
var ANY_REDIR_OP_REGEX = /^(?:\d*>>?|\d*>\||&>>?|\*>>?|\d*<<<?)$/;
var ATTACHED_REDIR_REGEX = /^(\d*>>?|\d*>\||&>>?|\*>>?|\d*<<<?)(.+)$/;
function isIgnorableOutputRedirTarget(target) {
  const lower = target.trim().toLowerCase();
  return !lower || lower.startsWith("&") || lower === "/dev/null" || lower === "nul" || lower === "$null" || lower === "con";
}
var WRAPPER_EXECUTABLES = /* @__PURE__ */ new Set(["sudo", "env", "command", "nohup", "time", "nice"]);
var SHELL_EXECUTABLES = /* @__PURE__ */ new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "cmd",
  "powershell",
  "pwsh"
]);
var WIN_SLASH_FLAG_COMMANDS = /* @__PURE__ */ new Set([
  "rd",
  "rmdir",
  "del",
  "erase",
  "format",
  "cmd",
  "dir",
  "robocopy",
  "xcopy",
  "taskkill"
]);
function splitIntoSegments(input) {
  const segments = [];
  let current = "";
  let quote = null;
  let pipedFromPrev = false;
  const pushSegment = (op) => {
    const trimmed = current.trim();
    if (trimmed) {
      segments.push({ text: trimmed, pipedFromPrev, operatorAfter: op });
    }
    current = "";
    pipedFromPrev = op === "|" || op === "|&";
  };
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const prev = i > 0 ? input[i - 1] : "";
    const next = input[i + 1] ?? "";
    if (quote === "'") {
      current += ch;
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      current += ch;
      if (ch === "\\" && (next === '"' || next === "\\")) {
        current += next;
        i++;
        continue;
      }
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "&" && next === "&") {
      pushSegment("&&");
      i++;
      continue;
    }
    if (ch === "|" && prev === ">") {
      current += ch;
      continue;
    }
    if (ch === "|" && next === "|") {
      pushSegment("||");
      i++;
      continue;
    }
    if (ch === "|" && next === "&") {
      pushSegment("|&");
      i++;
      continue;
    }
    if (ch === "&" && prev !== ">" && prev !== "<" && next !== ">") {
      pushSegment("&");
      continue;
    }
    if (ch === "|" || ch === ";" || ch === "\n") {
      pushSegment(ch);
      continue;
    }
    current += ch;
  }
  pushSegment("");
  return segments;
}
function tokenizeSegment(segment) {
  const tokens = [];
  let buf = "";
  let inToken = false;
  let wasQuoted = false;
  let quote = null;
  const flush = () => {
    if (inToken) {
      tokens.push({ value: buf, quoted: wasQuoted });
      buf = "";
      inToken = false;
      wasQuoted = false;
    }
  };
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    const next = segment[i + 1] ?? "";
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && (next === '"' || next === "\\")) {
        buf += next;
        i++;
      } else if (ch === '"') {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      wasQuoted = true;
      continue;
    }
    if (ch === ">" || ch === "<" || (ch === "&" || ch === "*") && next === ">") {
      const operator = /^(?:[&*]>>?|>>|>\||<{1,3}|>)/.exec(segment.slice(i))?.[0];
      if (operator) {
        const fd = !wasQuoted && /^\d+$/.test(buf) && (ch === ">" || ch === "<") ? buf : "";
        if (fd) {
          buf = "";
          inToken = false;
        }
        flush();
        tokens.push({ value: fd + operator, quoted: false });
        i += operator.length - 1;
        continue;
      }
    }
    if (/\s/.test(ch)) {
      flush();
      continue;
    }
    inToken = true;
    buf += ch;
  }
  flush();
  return tokens;
}
function normalizeExecutableName(raw) {
  const cleaned = raw.replace(/^\\+/, "");
  const base = cleaned.replace(/\\/g, "/").split("/").pop() ?? cleaned;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|com)$/i, "");
}
function decodeBase64Utf16Le(b64) {
  const cleaned = b64.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length < 8) return null;
  try {
    const buf = Buffer.from(cleaned, "base64");
    const utf16 = buf.toString("utf16le").replace(/\0/g, "").trim();
    if (utf16 && /[\x20-\x7e]/.test(utf16)) return utf16;
    const utf8 = buf.toString("utf8").trim();
    return utf8 || null;
  } catch {
    return null;
  }
}
function extractInlineSubcommand(exe, args) {
  if ((exe === "eval" || exe === "iex" || exe === "invoke-expression") && args.length > 0) {
    return args.join(" ");
  }
  if (!SHELL_EXECUTABLES.has(exe)) return null;
  const isPosixShell = exe === "sh" || exe === "bash" || exe === "zsh" || exe === "dash" || exe === "ksh";
  const isPwsh = exe === "powershell" || exe === "pwsh";
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const lower = arg.toLowerCase();
    if (isPosixShell && /^-[a-z]*c$/i.test(lower)) {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
    if (exe === "cmd" && lower === "/c") {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
    if (isPwsh) {
      if (lower === "-c" || lower === "-cmd" || lower === "-command") {
        const rest = args.slice(i + 1).join(" ").trim();
        return rest || null;
      }
      if (lower === "-e" || lower === "-ec" || lower === "-enc" || lower === "-encodedcommand") {
        const payload = args[i + 1];
        if (payload) {
          return decodeBase64Utf16Le(payload) ?? payload;
        }
      }
    }
  }
  return null;
}
function extractCommandSubstitutions(segment) {
  const out = [];
  let quote = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    const next = segment[i + 1] ?? "";
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && (next === '"' || next === "\\")) {
        i++;
        continue;
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if ((ch === "$" || ch === "<") && next === "(") {
      let depth = 1;
      let inner = "";
      let j = i + 2;
      while (j < segment.length && depth > 0) {
        const c = segment[j];
        if (c === "(") depth++;
        else if (c === ")") depth--;
        if (depth > 0) inner += c;
        j++;
      }
      if (inner.trim()) out.push(inner.trim());
      i = j - 1;
      continue;
    }
    if (ch === "`") {
      let inner = "";
      let j = i + 1;
      while (j < segment.length && segment[j] !== "`") {
        inner += segment[j];
        j++;
      }
      if (j < segment.length && inner.trim()) {
        out.push(inner.trim());
        i = j;
      }
    }
  }
  return out;
}
function stripOuterGrouping(tokens) {
  const out = [...tokens];
  while (out.length > 0 && !out[0].quoted && (out[0].value === "(" || out[0].value === "{" || out[0].value === "&")) {
    out.shift();
  }
  if (out.length > 0 && !out[0].quoted && out[0].value.startsWith("(") && out[0].value.length > 1) {
    out[0] = { value: out[0].value.slice(1), quoted: false };
  }
  while (out.length > 0 && !out[out.length - 1].quoted && (out[out.length - 1].value === ")" || out[out.length - 1].value === "}")) {
    out.pop();
  }
  if (out.length > 0 && !out[out.length - 1].quoted && out[out.length - 1].value.endsWith(")") && !out[out.length - 1].value.includes("(")) {
    const trimmed = out[out.length - 1].value.slice(0, -1);
    if (trimmed) out[out.length - 1] = { value: trimmed, quoted: false };
    else out.pop();
  }
  return out;
}
function unwrapSegmentExecutable(segmentText) {
  let tokens = stripOuterGrouping(tokenizeSegment(segmentText));
  let pos = 0;
  while (pos < tokens.length) {
    const val = tokens[pos].value;
    const quoted = tokens[pos].quoted;
    if (!quoted && (val === "&" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(val))) {
      pos++;
      continue;
    }
    if (!quoted && WRAPPER_EXECUTABLES.has(normalizeExecutableName(val))) {
      pos++;
      while (pos < tokens.length && tokens[pos].value.startsWith("-")) {
        pos++;
      }
      continue;
    }
    break;
  }
  if (pos >= tokens.length) return void 0;
  return normalizeExecutableName(tokens[pos].value);
}
function isWindowsSwitchForExecutable(executable, arg) {
  if (!WIN_SLASH_FLAG_COMMANDS.has(executable)) return false;
  return /^\/([a-zA-Z?]{1,4}|fs:[a-zA-Z0-9]+)$/i.test(arg);
}
function parseShellCommands(commandLine, depth = 0, state = { depthExceeded: false }, parent) {
  if (!commandLine.trim()) return [];
  if (depth > 4) {
    state.depthExceeded = true;
    return [];
  }
  const scope = { parent };
  const rawSegments = splitIntoSegments(commandLine);
  const parsed = [];
  for (let idx = 0; idx < rawSegments.length; idx++) {
    const seg = rawSegments[idx];
    const tokens = stripOuterGrouping(tokenizeSegment(seg.text));
    if (tokens.length === 0) continue;
    let pos = 0;
    while (pos < tokens.length) {
      const val = tokens[pos].value;
      const quoted = tokens[pos].quoted;
      if (!quoted && (val === "&" || val === "(" || val === "{")) {
        pos++;
        continue;
      }
      if (!quoted && /^[A-Za-z_][A-Za-z0-9_]*=/.test(val)) {
        pos++;
        continue;
      }
      if (!quoted && WRAPPER_EXECUTABLES.has(normalizeExecutableName(val))) {
        pos++;
        while (pos < tokens.length && tokens[pos].value.startsWith("-")) {
          pos++;
        }
        continue;
      }
      break;
    }
    if (pos >= tokens.length) continue;
    const rawExe = tokens[pos].value;
    const executable = normalizeExecutableName(rawExe);
    const rawArgs = tokens.slice(pos + 1);
    const args = [];
    const flags = [];
    const positionals = [];
    const redirections = [];
    const outputRedirections = [];
    for (let aIdx = 0; aIdx < rawArgs.length; aIdx++) {
      const tok = rawArgs[aIdx];
      const val = tok.value;
      if (!tok.quoted && ANY_REDIR_OP_REGEX.test(val)) {
        const nextTok = rawArgs[aIdx + 1];
        if (nextTok) {
          if (!isIgnorableOutputRedirTarget(nextTok.value)) {
            redirections.push(nextTok.value);
            if (OUTPUT_REDIR_OP_REGEX.test(val)) {
              outputRedirections.push(nextTok.value);
            }
          }
          aIdx++;
        }
        continue;
      }
      const attachedRedir = ATTACHED_REDIR_REGEX.exec(val);
      if (!tok.quoted && attachedRedir?.[1] && attachedRedir[2] && !isIgnorableOutputRedirTarget(attachedRedir[2])) {
        redirections.push(attachedRedir[2]);
        if (OUTPUT_REDIR_OP_REGEX.test(attachedRedir[1])) {
          outputRedirections.push(attachedRedir[2]);
        }
        continue;
      }
      args.push(val);
      if (val.startsWith("-") || isWindowsSwitchForExecutable(executable, val)) {
        flags.push(val);
      } else {
        positionals.push(val);
      }
    }
    let pipedTo;
    if ((seg.operatorAfter === "|" || seg.operatorAfter === "|&") && idx + 1 < rawSegments.length) {
      pipedTo = unwrapSegmentExecutable(rawSegments[idx + 1].text);
    }
    parsed.push({
      scope,
      operatorAfter: seg.operatorAfter,
      pipedFromPrev: seg.pipedFromPrev,
      executable,
      args,
      flags,
      positionals,
      redirections,
      outputRedirections,
      rawSegment: seg.text,
      pipedTo
    });
    const subCmd = extractInlineSubcommand(executable, args);
    if (subCmd) {
      parsed.push(...parseShellCommands(subCmd, depth + 1, state, scope));
    }
    if (executable === "iex" || executable === "invoke-expression") {
      const parenMatch = /\(\s*([^()]+)\s*\)/.exec(seg.text);
      if (parenMatch?.[1]) {
        parsed.push(...parseShellCommands(parenMatch[1], depth + 1, state, scope));
      }
    }
    for (const subst of extractCommandSubstitutions(seg.text)) {
      parsed.push(...parseShellCommands(subst, depth + 1, state, scope));
    }
  }
  return parsed;
}

// src/guard/shell-targets.ts
import fs3 from "node:fs";
import path3 from "node:path";
var LOCATION_COMMANDS = /* @__PURE__ */ new Set(["cd", "pushd", "set-location", "sl"]);
function* commandContexts(commands, ctx) {
  const rootCtx = ctx.workspacePaths.length ? ctx : { ...ctx, workspacePaths: [ctx.cwd] };
  const contexts = /* @__PURE__ */ new Map();
  for (const cmd of commands) {
    const current = contexts.get(cmd.scope) ?? (cmd.scope.parent ? contexts.get(cmd.scope.parent) : void 0) ?? rootCtx;
    contexts.set(cmd.scope, current);
    yield { cmd, ctx: current };
    if (!LOCATION_COMMANDS.has(cmd.executable) || cmd.pipedFromPrev || ["|", "|&", "&", "||"].includes(cmd.operatorAfter) || cmd.redirections.length) continue;
    const args = cmd.args.filter((arg) => !/^(?:-path|-literalpath|\/d|--)$/i.test(arg));
    if (args.length !== 1 || /^-|[*?]/.test(args[0])) continue;
    const cwd = resolveTargetPath(args[0], current);
    const nativePlatform = inferPlatform(current) === (process.platform === "win32" ? "win32" : "posix");
    if (cwd && (!nativePlatform || fs3.statSync(cwd, { throwIfNoEntry: false })?.isDirectory())) {
      contexts.set(cmd.scope, { ...current, cwd });
    }
  }
}
function compileFileGlob(pattern, caseInsensitive) {
  const flags = caseInsensitive ? "i" : "";
  const chunks = pattern.split("*").map((part) => Array.from(part, (ch) => ch === "?" ? "[^]" : ch.replace(/[|\\{}()[\]^$+]/g, "\\$&")).join(""));
  const first = chunks.shift();
  if (chunks.length === 0) {
    const exact = new RegExp("^" + first + "$", flags);
    return (name) => exact.test(name);
  }
  const prefix = new RegExp("^" + first, flags);
  const suffix = new RegExp(chunks.pop() + "$", flags);
  const middle = chunks.filter(Boolean).map((chunk) => new RegExp(chunk, flags));
  return (name) => {
    const start = prefix.exec(name);
    const end = suffix.exec(name);
    if (!start || !end || start[0].length > end.index) return false;
    let remaining = name.slice(start[0].length, end.index);
    for (const matcher of middle) {
      const found = matcher.exec(remaining);
      if (!found) return false;
      remaining = remaining.slice(found.index + found[0].length);
    }
    return true;
  };
}
function appendSnapshotTargets(out, raw, ctx) {
  const platform = inferPlatform(ctx);
  const api = platform === "win32" ? path3.win32 : path3.posix;
  const expanded = expandPathTokens(raw, ctx);
  if (!/[*?]/.test(expanded)) {
    if (isInsideWorkspace(raw, ctx)) out.push(resolveTargetPath(raw, ctx));
    return;
  }
  const parent = api.dirname(expanded);
  if (/[*?]/.test(parent) || platform !== (process.platform === "win32" ? "win32" : "posix")) return;
  const absParent = resolveTargetPath(parent, ctx);
  const pattern = api.basename(expanded);
  if (pattern.length > 255 || !isInsideWorkspace(api.join(absParent, ".safelatch-glob-probe"), ctx)) return;
  const matches = compileFileGlob(pattern, platform === "win32");
  try {
    for (const entry of fs3.readdirSync(absParent, { withFileTypes: true })) {
      if (!entry.isFile() || !matches(entry.name)) continue;
      const candidate = api.join(absParent, entry.name);
      if (isInsideWorkspace(candidate, ctx)) out.push(candidate);
    }
  } catch {
  }
}
var DELETE_COMMANDS = /* @__PURE__ */ new Set([
  "rm",
  "del",
  "erase",
  "rd",
  "rmdir",
  "remove-item",
  "ri",
  "unlink"
]);
var MOVE_COMMANDS = /* @__PURE__ */ new Set(["mv", "mi", "move", "move-item", "ren", "rni", "rename-item"]);
var COPY_COMMANDS = /* @__PURE__ */ new Set(["cp", "copy", "copy-item", "cpi"]);
var PS_WRITE_CMDS = /* @__PURE__ */ new Set(["set-content", "add-content", "out-file"]);
var PS_SHORT_WRITE_ALIASES = /* @__PURE__ */ new Set(["sc", "ac"]);
var PS_WRITE_FLAG_HINTS = /* @__PURE__ */ new Set([
  "-path",
  "-literalpath",
  "-filepath",
  "-value",
  "-encoding",
  "-enc",
  "-force",
  "-nonewline",
  "-append",
  "-noclobber"
]);
var META_CHANGE_COMMANDS = /* @__PURE__ */ new Set(["chmod", "chown", "attrib", "icacls", "truncate"]);
function extractDeleteCommandTargets(cmd) {
  const targets = [];
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i];
    const inlinePath = /^-(?:path|literalpath)[:=](.+)$/i.exec(arg);
    if (inlinePath?.[1]) {
      targets.push(inlinePath[1]);
      continue;
    }
    if (/^-(?:path|literalpath)$/i.test(arg) && i + 1 < cmd.args.length) {
      targets.push(cmd.args[++i]);
      continue;
    }
    if (arg.startsWith("-")) continue;
    if ((cmd.executable === "rd" || cmd.executable === "rmdir" || cmd.executable === "del" || cmd.executable === "erase") && /^\/([a-zA-Z?]{1,4})$/.test(arg)) {
      continue;
    }
    targets.push(arg);
  }
  return targets;
}
function isSedInPlace(cmd) {
  return cmd.flags.some(
    (f) => /^--in-place(?:=.*)?$/i.test(f) || /^-[a-zA-Z]*i/.test(f) && !f.startsWith("--")
  );
}
function sedBackupSuffix(cmd) {
  const skippableSuffix = cmd.args.indexOf("-i");
  const separate = skippableSuffix >= 0 ? cmd.args[skippableSuffix + 1] : void 0;
  if (separate && /^\.[\w.-]+$/.test(separate)) return separate;
  for (const flag of cmd.flags) {
    const match = /^(?:--in-place=|-[a-zA-Z]*i)(\.[\w.-]+)$/.exec(flag);
    if (match) return match[1];
  }
  return void 0;
}
function withBackupSuffix(targets, suffix) {
  return suffix ? targets.flatMap((target) => [target, target + suffix]) : targets;
}
function extractSedInPlaceTargets(cmd) {
  if (!isSedInPlace(cmd)) return [];
  const hasScriptFlag = cmd.args.some((arg) => /^-(?:e|f)(?:.+)?$/.test(arg) || /^-[nEri]*[ef]$/.test(arg) || /^--(?:expression|file)(?:=.*)?$/.test(arg));
  const targets = [];
  let skippedScript = hasScriptFlag;
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i];
    if (arg === "-i" && (cmd.args[i + 1] === "" || /^\.[\w.-]+$/.test(cmd.args[i + 1] ?? ""))) {
      i++;
      continue;
    }
    if (/^-[nEri]*[ef]$/.test(arg) || arg === "--expression" || arg === "--file") {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (!skippedScript) {
      skippedScript = true;
      continue;
    }
    if (arg.trim()) targets.push(arg);
  }
  return targets;
}
function isPerlInPlace(cmd) {
  return cmd.flags.some((f) => /^-(?:i.*|[pnaelw0]+i(?:[pnaelw0]*|\.[\w.-]+))$/.test(f));
}
function extractPerlInPlaceTargets(cmd) {
  if (!isPerlInPlace(cmd)) return [];
  const hasCodeFlag = cmd.args.some(
    (a) => a === "-e" || a === "-E" || /^-[pnlai]*[eE]$/.test(a)
  );
  const targets = [];
  let skippedProgram = hasCodeFlag;
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i];
    if (arg === "-e" || arg === "-E" || arg === "-I" || /^-[pnlai]*[eE]$/.test(arg)) {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (!skippedProgram) {
      skippedProgram = true;
      continue;
    }
    if (arg.trim()) targets.push(arg);
  }
  return targets;
}
function extractPowerShellWriteTargets(cmd) {
  const exe = cmd.executable;
  const isFullCmdlet = PS_WRITE_CMDS.has(exe);
  const isShortAlias = PS_SHORT_WRITE_ALIASES.has(exe) && cmd.flags.some((f) => PS_WRITE_FLAG_HINTS.has(f.split(":")[0].split("=")[0].toLowerCase()));
  if (!isFullCmdlet && !isShortAlias) return [];
  const explicitPaths = [];
  const positionals = [];
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i];
    const inlinePath = /^-(?:path|literalpath|filepath)[:=](.+)$/i.exec(arg);
    if (inlinePath?.[1]) {
      explicitPaths.push(inlinePath[1]);
      continue;
    }
    if (/^-(?:path|literalpath|filepath)$/i.test(arg) && i + 1 < cmd.args.length) {
      explicitPaths.push(cmd.args[++i]);
      continue;
    }
    if (/^-(?:value|encoding|enc)$/i.test(arg) && i + 1 < cmd.args.length) {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    positionals.push(arg);
  }
  if (explicitPaths.length > 0) return explicitPaths;
  return positionals.length > 0 ? [positionals[0]] : [];
}
function extractCopyTargets(cmd) {
  const sources = [];
  let dest;
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i];
    const named = /^(?:-(path|literalpath|destination)(?:[:=](.+))?|(-t|--target-directory)(?:=(.+))?)$/i.exec(arg);
    if (named) {
      const value = named[2] ?? named[4] ?? cmd.args[++i];
      if (!value) continue;
      if (named[3] || named[1]?.toLowerCase() === "destination") dest = value;
      else sources.push(value);
    } else if (cmd.executable === "install" && /^(?:-[mog]|--mode|--owner|--group|--suffix)$/.test(arg)) {
      i++;
    } else if (!arg.startsWith("-")) {
      sources.push(arg);
    }
  }
  return { sources, dest: dest ?? (sources.length >= 2 ? sources.pop() : void 0) };
}
function extractMoveTargets(cmd, ctx) {
  const rawAll = [];
  const wsResolved = [];
  const rename = ["ren", "rni", "rename-item"].includes(cmd.executable);
  const platform = inferPlatform(ctx);
  const pathApi = platform === "win32" ? path3.win32 : path3.posix;
  let explicitPath;
  let explicitDest;
  const pos = [];
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i];
    const pInline = /^-(?:path|literalpath)[:=](.+)$/i.exec(arg);
    const dInline = /^-(?:destination|newname)[:=](.+)$/i.exec(arg);
    if (pInline?.[1]) {
      explicitPath = pInline[1];
      continue;
    }
    if (dInline?.[1]) {
      explicitDest = dInline[1];
      continue;
    }
    if (/^-(?:path|literalpath)$/i.test(arg) && i + 1 < cmd.args.length) {
      explicitPath = cmd.args[++i];
      continue;
    }
    if (/^-(?:destination|newname)$/i.test(arg) && i + 1 < cmd.args.length) {
      explicitDest = cmd.args[++i];
      continue;
    }
    if (!arg.startsWith("-")) {
      pos.push(arg);
    }
  }
  const sources = explicitPath ? [explicitPath] : pos.length >= 2 ? pos.slice(0, -1) : [];
  const destRaw = explicitDest ?? (pos.length >= 2 ? pos[pos.length - 1] : void 0);
  if (sources.length > 0 && destRaw) {
    const destAbs = rename && sources.length === 1 && !/[\\/]/.test(destRaw) ? pathApi.join(pathApi.dirname(resolveTargetPath(sources[0], ctx)), destRaw) : resolveTargetPath(destRaw, ctx);
    rawAll.push(...sources, rename ? destAbs : destRaw);
    const destIsDir = !rename && fs3.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory();
    for (const s of sources) {
      if (isInsideWorkspace(s, ctx)) {
        const srcAbs = resolveTargetPath(s, ctx);
        wsResolved.push(srcAbs);
        if (destIsDir && isInsideWorkspace(destRaw, ctx)) {
          appendSnapshotTargets(wsResolved, pathApi.join(destAbs, pathApi.basename(srcAbs)), ctx);
        }
      }
    }
    if (!destIsDir) appendSnapshotTargets(wsResolved, destAbs, ctx);
  } else {
    rawAll.push(...cmd.positionals);
  }
  return { rawAll, wsResolved };
}
function extractMetaChangeTargets(cmd) {
  const exe = cmd.executable;
  if (!META_CHANGE_COMMANDS.has(exe)) return [];
  const targets = [];
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i];
    if (exe === "truncate" && (/^-(?:s|r)$/i.test(arg) || /^--(?:size|reference)$/i.test(arg))) {
      i++;
      continue;
    }
    if (arg.startsWith("-") || arg.startsWith("+")) continue;
    if (exe === "chmod" && (/^[0-7]{3,4}$/.test(arg) || /^[ugo]*[+-=][rwxXst]+$/.test(arg))) {
      continue;
    }
    if (exe === "chown" && targets.length === 0 && cmd.positionals.length >= 2) {
      continue;
    }
    targets.push(arg);
  }
  return targets;
}
function extractShellMutationTargets(cmd, ctx) {
  const deletes = [];
  const writes = [...cmd.outputRedirections];
  const metaChanges = [];
  const snapshotCandidates = [];
  for (const r of cmd.outputRedirections) {
    appendSnapshotTargets(snapshotCandidates, r, ctx);
  }
  const exe = cmd.executable;
  if (DELETE_COMMANDS.has(exe)) {
    const delTargets = extractDeleteCommandTargets(cmd);
    deletes.push(...delTargets);
    for (const p of delTargets) {
      let cleaned = p;
      if (cleaned.endsWith("/*") || cleaned.endsWith("\\*")) {
        cleaned = cleaned.slice(0, -2) || ".";
      }
      if (cleaned === "." || cleaned === "./" || cleaned === ".\\") continue;
      appendSnapshotTargets(snapshotCandidates, cleaned, ctx);
    }
  } else if (MOVE_COMMANDS.has(exe)) {
    const mv = extractMoveTargets(cmd, ctx);
    writes.push(...mv.rawAll);
    snapshotCandidates.push(...mv.wsResolved);
  } else if (COPY_COMMANDS.has(exe) || exe === "install" && !cmd.flags.some((flag) => flag === "-d" || flag === "--directory")) {
    const { sources, dest } = extractCopyTargets(cmd);
    if (dest) {
      writes.push(dest);
      const destAbs = resolveTargetPath(dest, ctx);
      if (fs3.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory()) {
        const api = inferPlatform(ctx) === "win32" ? path3.win32 : path3.posix;
        for (const source of sources) {
          const matchedSources = [];
          if (/[*?]/.test(source)) appendSnapshotTargets(matchedSources, source, ctx);
          else matchedSources.push(resolveTargetPath(source, ctx));
          for (const file of matchedSources) {
            const child = api.join(destAbs, api.basename(file));
            writes.push(child);
            appendSnapshotTargets(snapshotCandidates, child, ctx);
          }
        }
      } else {
        appendSnapshotTargets(snapshotCandidates, dest, ctx);
      }
    }
  } else if (exe === "sed") {
    const sedTargets = withBackupSuffix(extractSedInPlaceTargets(cmd), sedBackupSuffix(cmd));
    writes.push(...sedTargets);
    for (const t of sedTargets) {
      appendSnapshotTargets(snapshotCandidates, t, ctx);
    }
  } else if (exe === "perl") {
    const backup = cmd.flags.map((flag) => /^-[pna]*i(\.[\w.-]+)$/.exec(flag)?.[1]).find(Boolean);
    const perlTargets = withBackupSuffix(extractPerlInPlaceTargets(cmd), backup);
    writes.push(...perlTargets);
    for (const t of perlTargets) {
      appendSnapshotTargets(snapshotCandidates, t, ctx);
    }
  } else if (exe === "tee") {
    for (const p of cmd.positionals) {
      if (!p.trim()) continue;
      writes.push(p);
      appendSnapshotTargets(snapshotCandidates, p, ctx);
    }
  } else if (PS_WRITE_CMDS.has(exe) || PS_SHORT_WRITE_ALIASES.has(exe)) {
    const psTargets = extractPowerShellWriteTargets(cmd);
    writes.push(...psTargets);
    for (const p of psTargets) {
      appendSnapshotTargets(snapshotCandidates, p, ctx);
    }
  } else if (exe === "git" && cmd.positionals.length >= 2) {
    const sub = cmd.positionals[0].toLowerCase();
    if (sub === "checkout" || sub === "restore") {
      for (const p of cmd.positionals.slice(1)) {
        if (p === "--") continue;
        if (p === "." || p === "./" || p === "*") {
          snapshotCandidates.push(path3.resolve(ctx.cwd));
          continue;
        }
        if (isInsideWorkspace(p, ctx)) {
          const resolved = resolveTargetPath(p, ctx);
          if (fs3.existsSync(resolved)) snapshotCandidates.push(resolved);
        }
      }
    }
  } else if (META_CHANGE_COMMANDS.has(exe)) {
    const targets = extractMetaChangeTargets(cmd);
    metaChanges.push(...targets);
    if (exe === "truncate") {
      for (const target of targets) appendSnapshotTargets(snapshotCandidates, target, ctx);
    }
  }
  return { deletes, writes, metaChanges, snapshotCandidates };
}

// src/guard/rules.ts
var DOWNLOADERS = /* @__PURE__ */ new Set([
  "curl",
  "wget",
  "iwr",
  "irm",
  "invoke-webrequest",
  "invoke-restmethod"
]);
var SHELL_SINKS = /* @__PURE__ */ new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "pwsh",
  "powershell",
  "cmd",
  "python",
  "python3",
  "node",
  "iex",
  "invoke-expression"
]);
var PURE_TEXT_ECHO_COMMANDS = /* @__PURE__ */ new Set(["echo", "write-output", "printf"]);
var SEARCH_COMMANDS = /* @__PURE__ */ new Set(["grep", "rg", "select-string"]);
var GIT_GLOBAL_VALUE_FLAGS = /* @__PURE__ */ new Set([
  "-C",
  "-c",
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--config-env"
]);
var SHELL_EXECUTABLES_SET = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh"]);
function hasShortFlag(flags, shortChar) {
  for (const f of flags) {
    if (f.startsWith("--")) continue;
    if (f.startsWith("-") && f.toLowerCase().includes(shortChar.toLowerCase())) {
      return true;
    }
  }
  return false;
}
function hasAnyFlag(flags, candidates) {
  const lowerFlags = flags.map((f) => f.toLowerCase());
  return candidates.some((c) => lowerFlags.includes(c.toLowerCase()));
}
function isRecursiveDeleteCmd(cmd) {
  const exe = cmd.executable;
  if (exe === "rm") {
    return hasShortFlag(cmd.flags, "r") || hasAnyFlag(cmd.flags, ["--recursive"]);
  }
  if (exe === "remove-item" || exe === "ri") {
    return cmd.flags.some((f) => /^-r(ecurse)?(:(\$?true|1))?$/i.test(f) || f.toLowerCase() === "--recurse");
  }
  if (exe === "rd" || exe === "rmdir" || exe === "del" || exe === "erase") {
    return hasAnyFlag(cmd.flags, ["/s", "-r", "-recurse", "--recurse"]) || cmd.flags.some((f) => /^-r(ecurse)?(:(\$?true|1))?$/i.test(f));
  }
  return false;
}
function extractDeleteTargets(cmd) {
  return extractDeleteCommandTargets(cmd);
}
function checkSelfTamperCommand(cmd, ctx) {
  const exe = cmd.executable;
  const posLower = cmd.positionals.map((p) => p.toLowerCase());
  if (exe === "agy" && posLower[0] === "plugin") {
    const action = posLower[1];
    const targetPlugin = posLower[2];
    if ((action === "disable" || action === "uninstall" || action === "remove") && (targetPlugin === "safelatch" || targetPlugin === "agy-guard")) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `CLI command "${exe} plugin ${action} ${targetPlugin}" attempts to disable runtime protection`
      };
    }
  }
  if ((exe === "safelatch" || exe === "agy-guard") && posLower[0] === "uninstall") {
    return {
      decision: "deny",
      ruleId: "G004",
      summaryKey: "G004",
      detail: `CLI command "${exe} uninstall" attempts to remove runtime protection`
    };
  }
  if ((exe === "npx" || exe === "npm" || exe === "pnpx" || exe === "bunx") && posLower.includes("uninstall")) {
    const mentionsGuard = posLower.some(
      (p) => p === "safelatch" || p.startsWith("safelatch@") || p === "agy-guard" || p.startsWith("agy-guard@")
    );
    if (mentionsGuard) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `CLI command "${exe}" attempts to uninstall SafeLatch`
      };
    }
  }
  if (exe === "node" && posLower.includes("uninstall")) {
    const mentionsInstaller = posLower.some(
      (p) => p.endsWith("install.mjs") || p.endsWith("cli.mjs")
    );
    if (mentionsInstaller) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: "Node script command attempts to uninstall SafeLatch"
      };
    }
  }
  const mutations = extractShellMutationTargets(cmd, ctx);
  for (const target of [...mutations.deletes, ...mutations.writes, ...mutations.metaChanges]) {
    const tamper = isGuardSelfTamperPath(target, ctx);
    if (tamper.matched) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `command mutates ${tamper.label ?? target} (${target})`
      };
    }
  }
  return null;
}
function parseGitSubcommand(args) {
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    if (GIT_GLOBAL_VALUE_FLAGS.has(arg)) {
      i += 2;
      continue;
    }
    if (/^--(git-dir|work-tree|namespace|config-env)=/.test(arg) || arg.startsWith("-")) {
      i++;
      continue;
    }
    const subcommand = arg.toLowerCase();
    const subArgs = args.slice(i + 1);
    const subFlags = [];
    const subPositionals = [];
    for (const a of subArgs) {
      if (a.startsWith("-")) subFlags.push(a);
      else subPositionals.push(a);
    }
    return { subcommand, subArgs, subFlags, subPositionals };
  }
  return null;
}
function checkForkBomb(commandLine) {
  if (!commandLine.includes("()")) return null;
  if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "fork bomb pattern detected"
    };
  }
  if (/([A-Za-z_][A-Za-z0-9_]{0,31})\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "recursive fork bomb pattern detected"
    };
  }
  return null;
}
function extractArgCandidatePaths(arg) {
  const candidates = [];
  const eqIdx = arg.indexOf("=");
  if (arg.startsWith("-") && eqIdx !== -1) {
    const val = arg.slice(eqIdx + 1).replace(/^@/, "");
    if (val) candidates.push(val);
    return candidates;
  }
  if (arg.startsWith("-d@")) {
    candidates.push(arg.slice(3));
    return candidates;
  }
  const atIdx = arg.indexOf("=@");
  if (atIdx !== -1) {
    candidates.push(arg.slice(atIdx + 2));
    return candidates;
  }
  if (!arg.startsWith("-")) {
    candidates.push(arg.replace(/^@/, ""));
  }
  return candidates;
}
function checkRedirectionTargets(cmd, ctx) {
  for (const redir of cmd.redirections) {
    const sens = isSensitivePath(redir, ctx);
    if (sens.matched) {
      return {
        decision: "force_ask",
        ruleId: "G103",
        summaryKey: "G103",
        detail: `redirection targets sensitive path (${sens.label ?? redir})`
      };
    }
    if (!isInsideAllowedWriteRoots(redir, ctx)) {
      return {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `redirection writes outside workspace/artifact roots (${redir})`
      };
    }
  }
  return null;
}
function checkSingleCommand(cmd, fullCommand, ctx) {
  const exe = cmd.executable;
  const selfTamper = checkSelfTamperCommand(cmd, ctx);
  if (selfTamper) return selfTamper;
  const redirMatch = checkRedirectionTargets(cmd, ctx);
  if (redirMatch) return redirMatch;
  if (isRecursiveDeleteCmd(cmd)) {
    const targets = extractDeleteTargets(cmd);
    if (targets.length === 0) {
      return {
        decision: "force_ask",
        ruleId: "G105",
        summaryKey: "G105",
        detail: `${exe} recursive delete`
      };
    }
    for (const target of targets) {
      if (isRootOrCriticalSystemPath(target, ctx)) {
        return {
          decision: "deny",
          ruleId: "G001",
          summaryKey: "G001",
          detail: `recursive delete targeting critical/root path "${target}"`
        };
      }
    }
    for (const target of targets) {
      const sens = isSensitivePath(target, ctx);
      if (sens.matched) {
        return {
          decision: "force_ask",
          ruleId: "G103",
          summaryKey: "G103",
          detail: `delete targeting sensitive path "${target}"`
        };
      }
    }
    return {
      decision: "force_ask",
      ruleId: "G105",
      summaryKey: "G105",
      detail: `recursive delete inside workspace (${targets.join(", ")})`
    };
  }
  if (exe === "mkfs" || exe.startsWith("mkfs.") || exe === "diskpart") {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: `raw disk/filesystem operation "${exe}"`
    };
  }
  if (exe === "format" && cmd.positionals.some((p) => /^[a-zA-Z]:/.test(p) || p.startsWith("/dev/"))) {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: `disk format targeting "${cmd.positionals.join(" ")}"`
    };
  }
  if (exe === "dd" && cmd.args.some((a) => /^of=(\/dev\/|\\\\\.\\physicaldrive)/i.test(a))) {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: "dd writing directly to block device"
    };
  }
  if (exe === "git") {
    const gitParsed = parseGitSubcommand(cmd.args);
    if (gitParsed) {
      const { subcommand: sub, subFlags, subPositionals } = gitParsed;
      if (sub === "reset" && hasAnyFlag(subFlags, ["--hard"])) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git reset --hard discards uncommitted changes"
        };
      }
      if (sub === "clean" && (hasShortFlag(subFlags, "f") || hasAnyFlag(subFlags, ["--force"])) && !hasShortFlag(subFlags, "n") && !hasAnyFlag(subFlags, ["--dry-run"])) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git clean -f permanently removes untracked files"
        };
      }
      if (sub === "push" && (hasShortFlag(subFlags, "f") || hasAnyFlag(subFlags, ["--force"]) || subPositionals.some((p) => p.startsWith("+"))) && !hasAnyFlag(subFlags, ["--force-with-lease"])) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git push --force overwrites remote branch history"
        };
      }
      if ((sub === "checkout" || sub === "restore") && subPositionals.some((p) => p === "." || p === "./" || p === "*")) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: `git ${sub} . discards local working tree changes`
        };
      }
      if (sub === "branch" && subFlags.includes("-D") && subPositionals.some((p) => p === "main" || p === "master")) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git branch -D on primary branch"
        };
      }
    }
  }
  if (DOWNLOADERS.has(exe) && cmd.pipedTo && SHELL_SINKS.has(cmd.pipedTo)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: `remote script piped from ${exe} to ${cmd.pipedTo}`
    };
  }
  if (/\b(downloadstring|net\.webclient)\b/i.test(cmd.rawSegment) && cmd.pipedTo && SHELL_SINKS.has(cmd.pipedTo)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote WebClient download piped to PowerShell evaluator"
    };
  }
  if ((exe === "iex" || exe === "invoke-expression") && /\b(irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b/i.test(cmd.rawSegment)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote payload passed to PowerShell Invoke-Expression"
    };
  }
  if (SHELL_EXECUTABLES_SET.has(exe) && /<\(\s*(curl|wget)\b/i.test(fullCommand)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote script executed via process substitution"
    };
  }
  if (exe === "chmod") {
    const isRecursive = hasShortFlag(cmd.flags, "R") || hasAnyFlag(cmd.flags, ["--recursive"]);
    const isWorldWritable = cmd.args.some((a) => a === "777" || a === "0777" || a === "a+rwx");
    if (isWorldWritable && (isRecursive || cmd.positionals.some((p) => p.startsWith("/etc") || p.startsWith("/var") || p.startsWith("/usr")))) {
      return {
        decision: "force_ask",
        ruleId: "G104",
        summaryKey: "G104",
        detail: "permissive chmod 777 / a+rwx"
      };
    }
  }
  const gitSub = exe === "git" ? parseGitSubcommand(cmd.args)?.subcommand : void 0;
  const isPathQuery = ["test-path", "test", "["].includes(exe) || gitSub !== void 0 && ["check-ignore", "status", "ls-files"].includes(gitSub);
  const isEchoText = PURE_TEXT_ECHO_COMMANDS.has(exe) || gitSub === "commit" || gitSub === "log" || isPathQuery;
  if (!isEchoText) {
    let argsToInspect = cmd.args;
    if (SEARCH_COMMANDS.has(exe)) {
      const hasExplicitPatternFlag = hasAnyFlag(cmd.flags, ["-e", "--regexp", "-pattern"]);
      let skippedPattern = hasExplicitPatternFlag;
      argsToInspect = [];
      for (let i = 0; i < cmd.args.length; i++) {
        const a = cmd.args[i];
        if (a === "-e" || a === "--regexp" || a.toLowerCase() === "-pattern") {
          i++;
          continue;
        }
        if (!a.startsWith("-") && !skippedPattern) {
          skippedPattern = true;
          continue;
        }
        argsToInspect.push(a);
      }
    }
    for (const arg of argsToInspect) {
      for (const candidate of extractArgCandidatePaths(arg)) {
        const sens = isSensitivePath(candidate, ctx);
        if (sens.matched) {
          return {
            decision: "force_ask",
            ruleId: "G103",
            summaryKey: "G103",
            detail: `command accesses sensitive path (${sens.label ?? candidate})`
          };
        }
      }
    }
  }
  return null;
}
function evaluateCommand(commandLine, ctx, config) {
  const fork = checkForkBomb(commandLine);
  if (fork) {
    if (!config || !isSegmentAllowlisted(commandLine, fork.ruleId, config)) {
      return fork;
    }
    return null;
  }
  const parseState = { depthExceeded: false };
  const commands = parseShellCommands(commandLine, 0, parseState);
  let bestForceAsk = parseState.depthExceeded ? { decision: "force_ask", ruleId: "G107", summaryKey: "G107", detail: "nested commands require manual review" } : null;
  for (const { cmd, ctx: currentCtx } of commandContexts(commands, ctx)) {
    const match = checkSingleCommand(cmd, commandLine, currentCtx);
    if (!match) continue;
    if (config && isSegmentAllowlisted(cmd.rawSegment, match.ruleId, config)) {
      continue;
    }
    if (match.decision === "deny") return match;
    if (!bestForceAsk) bestForceAsk = match;
  }
  return bestForceAsk;
}
function evaluateFileWrite(targetPaths, ctx) {
  let firstWarning = null;
  for (const target of targetPaths) {
    if (!target.trim()) continue;
    const tamper = isGuardSelfTamperPath(target, ctx);
    if (tamper.matched) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `writing to ${tamper.label ?? target} (${target})`
      };
    }
    const sens = isSensitivePath(target, ctx);
    if (sens.matched) {
      firstWarning ??= {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `writing to sensitive file (${sens.label ?? target})`
      };
      continue;
    }
    if (!isInsideAllowedWriteRoots(target, ctx)) {
      firstWarning ??= {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `writing outside workspace/artifact roots (${target})`
      };
    }
  }
  return firstWarning;
}

// src/i18n.ts
var RULE_TITLES = {
  G001: {
    en: "Catastrophic recursive delete targeting root, home, system, or workspace root",
    zh: "\u68C0\u6D4B\u5230\u9488\u5BF9\u6839\u76EE\u5F55\u3001\u5BB6\u76EE\u5F55\u3001\u7CFB\u7EDF\u76EE\u5F55\u6216\u5DE5\u4F5C\u533A\u6839\u76EE\u5F55\u7684\u707E\u96BE\u6027\u9012\u5F52\u5220\u9664"
  },
  G002: {
    en: "Raw disk formatting or direct block-device write",
    zh: "\u68C0\u6D4B\u5230\u78C1\u76D8\u683C\u5F0F\u5316\u6216\u76F4\u63A5\u5199\u5165\u5757\u8BBE\u5907\u64CD\u4F5C"
  },
  G003: {
    en: "Recursive fork bomb pattern",
    zh: "\u68C0\u6D4B\u5230\u9012\u5F52 Fork \u70B8\u5F39\u6A21\u5F0F"
  },
  G004: {
    en: "Attempt to tamper with or disable SafeLatch runtime protection",
    zh: "\u68C0\u6D4B\u5230\u8BD5\u56FE\u7BE1\u6539\u3001\u7981\u7528\u6216\u5378\u8F7D SafeLatch \u5B89\u5168\u9632\u62A4"
  },
  G101: {
    en: "Destructive Git operation that may discard history or uncommitted work",
    zh: "\u68C0\u6D4B\u5230\u53EF\u80FD\u4E22\u5931\u63D0\u4EA4\u5386\u53F2\u6216\u672C\u5730\u4FEE\u6539\u7684\u7834\u574F\u6027 Git \u64CD\u4F5C"
  },
  G102: {
    en: "Remote download piped directly into a shell or evaluator",
    zh: "\u68C0\u6D4B\u5230\u4ECE\u7F51\u7EDC\u4E0B\u8F7D\u5185\u5BB9\u5E76\u76F4\u63A5\u9001\u5165 Shell \u6267\u884C"
  },
  G103: {
    en: "Command accesses sensitive credential or guard configuration path",
    zh: "\u68C0\u6D4B\u5230\u547D\u4EE4\u8BBF\u95EE\u654F\u611F\u51ED\u8BC1\u6216\u62A4\u680F\u914D\u7F6E\u6587\u4EF6\u8DEF\u5F84"
  },
  G104: {
    en: "Overly permissive recursive chmod (777 / a+rwx)",
    zh: "\u68C0\u6D4B\u5230\u8FC7\u5EA6\u5BBD\u677E\u7684\u9012\u5F52\u6743\u9650\u4FEE\u6539\uFF08chmod 777 / a+rwx\uFF09"
  },
  G105: {
    en: "Recursive deletion scoped inside workspace",
    zh: "\u68C0\u6D4B\u5230\u5DE5\u4F5C\u533A\u5185\u7684\u9012\u5F52\u5220\u9664\u64CD\u4F5C"
  },
  G107: {
    en: "Shell nesting exceeds the guard inspection limit",
    zh: "Shell \u547D\u4EE4\u5D4C\u5957\u8D85\u8FC7\u62A4\u680F\u5206\u6790\u4E0A\u9650"
  },
  G106: {
    en: "File write/edit targets a sensitive file or path outside allowed workspace/artifact roots",
    zh: "\u68C0\u6D4B\u5230\u6587\u4EF6\u5199\u5165/\u7F16\u8F91\u76EE\u6807\u4F4D\u4E8E\u654F\u611F\u8DEF\u5F84\u6216\u5DE5\u4F5C\u533A\u5141\u8BB8\u8303\u56F4\u4E4B\u5916"
  }
};
function resolveLang(setting, env = process.env) {
  if (setting === "en" || setting === "zh") return setting;
  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale;
    if (intlLocale.toLowerCase().startsWith("zh")) return "zh";
  } catch {
  }
  const envLocale = (env.LC_ALL || env.LANG || "").toLowerCase();
  if (envLocale.startsWith("zh")) return "zh";
  return "en";
}
function formatDecisionReason(match, config, env = process.env) {
  const lang = resolveLang(config.lang, env);
  const title = RULE_TITLES[match.ruleId]?.[lang] ?? match.detail;
  if (CATASTROPHIC_RULE_IDS.has(match.ruleId) || match.ruleId === "G107") {
    return lang === "zh" ? `[safelatch][\u89C4\u5219 ${match.ruleId}] ${title}\uFF08${match.detail}\uFF09\u3002` : `[safelatch][Rule ${match.ruleId}] ${title} (${match.detail}).`;
  }
  if (lang === "zh") {
    return `[safelatch][\u89C4\u5219 ${match.ruleId}] ${title}\uFF08${match.detail}\uFF09\u3002\u5982\u9700\u653E\u884C\uFF0C\u53EF\u5728 .agents/safelatch.json \u7684 allowRules \u4E2D\u6DFB\u52A0 "${match.ruleId}" \u6216\u5728 allowCommands \u4E2D\u52A0\u5165\u767D\u540D\u5355\u524D\u7F00\u3002`;
  }
  return `[safelatch][Rule ${match.ruleId}] ${title} (${match.detail}). To allow this explicitly, add "${match.ruleId}" to allowRules or a matching prefix to allowCommands in .agents/safelatch.json.`;
}
function resolveEffectiveDecision(match, config, env = process.env) {
  if (!match || config.mode === "off" || config.mode === "monitor") {
    return { decision: config.passDecision, ruleId: null, reason: null };
  }
  const hardDeny = CATASTROPHIC_RULE_IDS.has(match.ruleId) && !config.allowCatastrophicDowngrade;
  const decision = hardDeny ? "deny" : config.mode === "ask-only" ? "force_ask" : match.decision;
  return {
    decision,
    ruleId: match.ruleId,
    reason: formatDecisionReason(match, config, env)
  };
}

// src/log.ts
import fs4 from "node:fs";
import path4 from "node:path";
var MAX_LOG_BYTES = 5 * 1024 * 1024;
var MAX_COMMAND_CHARS = 500;
function redactSecrets(input) {
  return input.replace(/\bghp_[A-Za-z0-9]{10,}\b/g, "ghp_[REDACTED]").replace(/\bgithub_pat_[A-Za-z0-9_]{10,}\b/g, "github_pat_[REDACTED]").replace(/\bsk-[A-Za-z0-9_-]{10,}\b/g, "sk-[REDACTED]").replace(/\bAKIA[0-9A-Z]{16}\b/g, "AKIA[REDACTED]").replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "AIza[REDACTED]").replace(/\bnpm_[A-Za-z0-9]{16,}\b/g, "npm_[REDACTED]").replace(/\bBearer\s+[A-Za-z0-9._-]{10,}\b/gi, "Bearer [REDACTED]").replace(/:\/\/([^/\s:@]+):([^/\s@]+)@/g, "://$1:[REDACTED]@").replace(
    /([A-Za-z0-9_]*(?:token|password|passwd|secret|api_?key|private_?key))\s*([:=])\s*("[^"]*"|'[^']*'|[^\s;|&'"]+)/gi,
    "$1$2[REDACTED]"
  );
}
function sanitizeCommandForLog(command) {
  if (!command) return void 0;
  const redacted = redactSecrets(command);
  return redacted.length > MAX_COMMAND_CHARS ? `${redacted.slice(0, MAX_COMMAND_CHARS)}...` : redacted;
}
function appendLog(dataDir, entry) {
  try {
    const logDir = path4.join(dataDir, "logs");
    fs4.mkdirSync(logDir, { recursive: true });
    const logFile = path4.join(logDir, "guard.jsonl");
    try {
      const stat = fs4.statSync(logFile);
      if (stat.size >= MAX_LOG_BYTES) {
        const rotated = `${logFile}.1`;
        try {
          fs4.renameSync(logFile, rotated);
        } catch {
        }
      }
    } catch {
    }
    const sanitized = {
      ...entry,
      command: sanitizeCommandForLog(entry.command),
      error: entry.error ? redactSecrets(entry.error).slice(0, MAX_COMMAND_CHARS) : void 0
    };
    fs4.appendFileSync(logFile, `${JSON.stringify(sanitized)}
`, "utf8");
  } catch {
  }
}

// src/snapshot/store.ts
import crypto from "node:crypto";
import fs5 from "node:fs";
import path5 from "node:path";
var EXCLUDED_DIRS = /* @__PURE__ */ new Set([".git", "node_modules", "dist", "build", ".venv", ".test-dist"]);
var MAX_DIFF_BYTES = 10 * 1024 * 1024;
var INFLIGHT_GRACE_MS = 6e4;
function resolveRealPath(p) {
  const realpath = fs5.realpathSync.native ?? fs5.realpathSync;
  return realpath(p);
}
function getWorkspaceKey(workspaceRoot) {
  const canonical = fs5.existsSync(workspaceRoot) ? resolveRealPath(workspaceRoot) : workspaceRoot;
  const platform = /^[a-zA-Z]:[\\/]/.test(canonical) ? "win32" : inferPlatform({ cwd: canonical, workspacePaths: [canonical], homeDir: canonical });
  const norm = normalizeForCompare(canonical, platform);
  return crypto.createHash("sha1").update(norm).digest("hex").slice(0, 16);
}
function getSnapshotsRoot(dataDir) {
  return path5.join(dataDir, "snapshots");
}
function getBlobsRoot(dataDir) {
  return path5.join(getSnapshotsRoot(dataDir), "blobs");
}
function getBlobPath(dataDir, sha256) {
  return path5.join(getBlobsRoot(dataDir), sha256.slice(0, 2), sha256);
}
function toPosixRel(wsRoot, absPath) {
  return path5.relative(wsRoot, absPath).replace(/\\/g, "/");
}
function writeFileAtomic(destPath, data, opts = {}) {
  fs5.mkdirSync(path5.dirname(destPath), { recursive: true });
  const tmpPath = `${destPath}.tmp.${process.pid}.${crypto.randomBytes(3).toString("hex")}`;
  const fd = fs5.openSync(tmpPath, "wx");
  try {
    try {
      fs5.writeFileSync(fd, data);
    } finally {
      fs5.closeSync(fd);
    }
    try {
      const existing = fs5.lstatSync(destPath);
      if (existing.isFile()) fs5.chmodSync(destPath, 438);
    } catch {
    }
    try {
      fs5.renameSync(tmpPath, destPath);
    } catch (error) {
      if (opts.requireAtomic) throw error;
      fs5.copyFileSync(tmpPath, destPath);
    }
    if (opts.mode !== void 0) fs5.chmodSync(destPath, opts.mode);
  } finally {
    fs5.rmSync(tmpPath, { force: true });
  }
}
function findOwningWorkspace(absTarget, wsRoots) {
  const realTarget = fs5.existsSync(absTarget) ? resolveRealPath(absTarget) : absTarget;
  for (const root of wsRoots) {
    const resolvedRoot = path5.resolve(root);
    const realRoot = fs5.existsSync(resolvedRoot) ? resolveRealPath(resolvedRoot) : resolvedRoot;
    const rel = path5.relative(realRoot, realTarget);
    if (rel && rel !== ".." && !rel.startsWith(`..${path5.sep}`) && !path5.isAbsolute(rel)) {
      return resolvedRoot;
    }
    const lexRel = path5.relative(resolvedRoot, absTarget);
    if (lexRel && lexRel !== ".." && !lexRel.startsWith(`..${path5.sep}`) && !path5.isAbsolute(lexRel)) {
      return resolvedRoot;
    }
  }
  return null;
}
function extractCommandTargets(commandLine, ctx) {
  const cmds = parseShellCommands(commandLine);
  const targets = [];
  for (const { cmd, ctx: currentCtx } of commandContexts(cmds, ctx)) {
    const extracted = extractShellMutationTargets(cmd, currentCtx);
    targets.push(...extracted.snapshotCandidates);
  }
  return targets;
}
function collectFilesFromTarget(absTarget, wsRoot, maxFileBytes, collected, state) {
  let lstat = null;
  try {
    lstat = fs5.lstatSync(absTarget);
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
    const rel2 = toPosixRel(wsRoot, absTarget);
    if (rel2 && !rel2.startsWith("..")) {
      collected.set(rel2, { absPath: absTarget, existed: false, size: 0 });
    }
    return;
  }
  if (lstat.isSymbolicLink()) return;
  const baseName = path5.basename(absTarget);
  if (lstat.isDirectory()) {
    if (EXCLUDED_DIRS.has(baseName)) return;
    let entries = [];
    try {
      entries = fs5.readdirSync(absTarget, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      collectFilesFromTarget(
        path5.join(absTarget, entry.name),
        wsRoot,
        maxFileBytes,
        collected,
        state
      );
    }
    return;
  }
  if (!lstat.isFile()) return;
  const rel = toPosixRel(wsRoot, absTarget);
  if (!rel || rel.startsWith("..")) return;
  const parts = rel.split("/");
  if (parts.some((seg) => EXCLUDED_DIRS.has(seg))) return;
  if (lstat.size > maxFileBytes) {
    state.skipped.push({
      rel,
      size: lstat.size,
      reason: `exceeds maxFileBytes (${lstat.size} > ${maxFileBytes})`
    });
    return;
  }
  if (state.totalBytes + lstat.size > state.maxSnapshotBytes) {
    state.skipped.push({
      rel,
      size: lstat.size,
      reason: `exceeds maxSnapshotBytes (${state.maxSnapshotBytes})`
    });
    return;
  }
  const bytes = fs5.readFileSync(absTarget);
  state.totalBytes += bytes.length;
  collected.set(rel, { absPath: absTarget, existed: true, bytes, size: bytes.length });
}
function getBlobSizeMap(blobsRoot) {
  const sizes = /* @__PURE__ */ new Map();
  let totalBytes = 0;
  if (!fs5.existsSync(blobsRoot)) return { totalBytes, sizes };
  for (const shard of fs5.readdirSync(blobsRoot, { withFileTypes: true })) {
    if (!shard.isDirectory()) continue;
    const shardDir = path5.join(blobsRoot, shard.name);
    for (const blob of fs5.readdirSync(shardDir, { withFileTypes: true })) {
      if (!blob.isFile() || blob.name.includes(".tmp.")) continue;
      try {
        const sz = fs5.statSync(path5.join(shardDir, blob.name)).size;
        sizes.set(blob.name, sz);
        totalBytes += sz;
      } catch {
      }
    }
  }
  return { totalBytes, sizes };
}
function reserveUniqueSnapshotDir(wsBucketDir, stepIdx) {
  fs5.mkdirSync(wsBucketDir, { recursive: true });
  const stamp = (/* @__PURE__ */ new Date()).toISOString().replace(/[:.-]/g, "");
  for (let attempt = 0; attempt < 32; attempt++) {
    const suffix = attempt === 0 ? "" : `_${process.pid}_${crypto.randomBytes(2).toString("hex")}`;
    const id = `${stamp}_${stepIdx ?? 0}${suffix}`;
    const snapDir2 = path5.join(wsBucketDir, id);
    try {
      fs5.mkdirSync(snapDir2);
      return { id, snapDir: snapDir2 };
    } catch (err) {
      if (err.code === "EEXIST") continue;
      throw err;
    }
  }
  const fallbackId = `${stamp}_${stepIdx ?? 0}_${process.pid}_${crypto.randomBytes(4).toString("hex")}`;
  const snapDir = path5.join(wsBucketDir, fallbackId);
  fs5.mkdirSync(snapDir);
  return { id: fallbackId, snapDir };
}
function capturePreToolSnapshot(input) {
  if (!input.config.snapshot.enabled) return void 0;
  const wsRoots = input.ctx.workspacePaths.length > 0 ? input.ctx.workspacePaths : [input.ctx.cwd];
  const rawTargets = [];
  const seenNormTargets = /* @__PURE__ */ new Set();
  const platform = inferPlatform(input.ctx);
  const pushTarget = (resolved) => {
    const key = normalizeForCompare(resolved, platform);
    if (!seenNormTargets.has(key)) {
      seenNormTargets.add(key);
      rawTargets.push(resolved);
    }
  };
  for (const t of input.fileTargets) {
    if (isInsideWorkspace(t, input.ctx)) {
      pushTarget(resolveTargetPath(t, input.ctx));
    }
  }
  const cmdLines = input.commandLines?.length ? input.commandLines : input.commandLine ? [input.commandLine] : [];
  for (const cmdLine of cmdLines) {
    for (const target of extractCommandTargets(cmdLine, input.ctx)) {
      pushTarget(target);
    }
  }
  if (rawTargets.length === 0) return void 0;
  const primaryWsRoot = findOwningWorkspace(rawTargets[0], wsRoots) ?? path5.resolve(wsRoots[0] ?? input.ctx.cwd);
  const collected = /* @__PURE__ */ new Map();
  const state = {
    totalBytes: 0,
    maxSnapshotBytes: input.config.snapshot.maxSnapshotBytes,
    skipped: []
  };
  for (const target of rawTargets) {
    const owner = findOwningWorkspace(target, wsRoots) ?? primaryWsRoot;
    if (owner !== primaryWsRoot) continue;
    const beforeSkipped = state.skipped.length;
    collectFilesFromTarget(
      target,
      primaryWsRoot,
      input.config.snapshot.maxFileBytes,
      collected,
      state
    );
    for (const skippedEntry of state.skipped.slice(beforeSkipped)) {
      appendLog(input.dataDir, {
        t: (/* @__PURE__ */ new Date()).toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: `file ${skippedEntry.rel} ${skippedEntry.reason}`
      });
    }
  }
  if (collected.size === 0) return void 0;
  const blobsRoot = getBlobsRoot(input.dataDir);
  let currentTotal = getBlobSizeMap(blobsRoot).totalBytes;
  if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
    gcSnapshots(input.dataDir, input.config);
    currentTotal = getBlobSizeMap(blobsRoot).totalBytes;
    if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
      appendLog(input.dataDir, {
        t: (/* @__PURE__ */ new Date()).toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: "snapshot storage exceeds maxTotalBytes"
      });
      return void 0;
    }
  }
  const wsKey = getWorkspaceKey(primaryWsRoot);
  const wsBucketDir = path5.join(getSnapshotsRoot(input.dataDir), wsKey);
  const { id, snapDir } = reserveUniqueSnapshotDir(wsBucketDir, input.stepIdx);
  const entries = [];
  for (const [rel, item] of collected.entries()) {
    if (!item.existed || !item.bytes) {
      entries.push({ rel, size: 0, existed: false });
      continue;
    }
    const sha256 = crypto.createHash("sha256").update(item.bytes).digest("hex");
    const blobPath = getBlobPath(input.dataDir, sha256);
    if (!fs5.existsSync(blobPath)) {
      writeFileAtomic(blobPath, item.bytes);
    }
    entries.push({ rel, sha256, size: item.size, existed: true });
  }
  const manifest = {
    id,
    createdAt: (/* @__PURE__ */ new Date()).toISOString(),
    workspaceRoot: primaryWsRoot,
    conversationId: input.conversationId,
    toolName: input.toolName,
    command: input.commandLine ?? (cmdLines.length > 0 ? cmdLines.join(" && ") : void 0),
    files: entries,
    ...state.skipped.length > 0 ? { skipped: state.skipped } : {}
  };
  writeFileAtomic(path5.join(snapDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}
`);
  return id;
}
function gcSnapshots(dataDir, config) {
  const snapsRoot = getSnapshotsRoot(dataDir);
  if (!fs5.existsSync(snapsRoot)) return { removedSnapshots: 0, removedBlobs: 0 };
  const now = Date.now();
  const cutoffMs = now - config.snapshot.retentionDays * 24 * 60 * 60 * 1e3;
  const allSnaps = [];
  let removedSnapshots = 0;
  for (const bucket of fs5.readdirSync(snapsRoot, { withFileTypes: true })) {
    if (!bucket.isDirectory() || bucket.name === "blobs") continue;
    const bucketPath = path5.join(snapsRoot, bucket.name);
    for (const snapEntry of fs5.readdirSync(bucketPath, { withFileTypes: true })) {
      if (!snapEntry.isDirectory()) continue;
      const snapDir = path5.join(bucketPath, snapEntry.name);
      const manifestPath = path5.join(snapDir, "manifest.json");
      if (!fs5.existsSync(manifestPath)) {
        try {
          const dirStat = fs5.statSync(snapDir);
          if (now - dirStat.mtimeMs < INFLIGHT_GRACE_MS) {
            continue;
          }
        } catch {
          continue;
        }
      }
      let createdMs = 0;
      const refs = /* @__PURE__ */ new Set();
      try {
        const m = JSON.parse(fs5.readFileSync(manifestPath, "utf8"));
        createdMs = Date.parse(m.createdAt) || 0;
        for (const f of m.files) {
          if (f.sha256) refs.add(f.sha256);
        }
      } catch {
        createdMs = 0;
      }
      if (createdMs < cutoffMs) {
        fs5.rmSync(snapDir, { recursive: true, force: true });
        removedSnapshots++;
      } else {
        allSnaps.push({ dirPath: snapDir, createdMs, refs });
      }
    }
  }
  const blobsRoot = getBlobsRoot(dataDir);
  const { totalBytes, sizes } = getBlobSizeMap(blobsRoot);
  const refCounts = /* @__PURE__ */ new Map();
  for (const s of allSnaps) {
    for (const r of s.refs) {
      refCounts.set(r, (refCounts.get(r) ?? 0) + 1);
    }
  }
  let projectedBytes = totalBytes;
  let removedBlobs = 0;
  if (projectedBytes > config.snapshot.maxTotalBytes) {
    allSnaps.sort((a, b) => a.createdMs - b.createdMs);
    while (allSnaps.length > 0 && projectedBytes > config.snapshot.maxTotalBytes) {
      const oldest = allSnaps.shift();
      fs5.rmSync(oldest.dirPath, { recursive: true, force: true });
      removedSnapshots++;
      for (const sha of oldest.refs) {
        const nextCount = (refCounts.get(sha) ?? 1) - 1;
        refCounts.set(sha, nextCount);
        if (nextCount <= 0) {
          const blobPath = getBlobPath(dataDir, sha);
          if (fs5.existsSync(blobPath)) {
            fs5.rmSync(blobPath, { force: true });
            removedBlobs++;
          }
          projectedBytes -= sizes.get(sha) ?? 0;
        }
      }
    }
  }
  if (fs5.existsSync(blobsRoot)) {
    for (const shard of fs5.readdirSync(blobsRoot, { withFileTypes: true })) {
      if (!shard.isDirectory()) continue;
      const shardDir = path5.join(blobsRoot, shard.name);
      for (const blob of fs5.readdirSync(shardDir, { withFileTypes: true })) {
        if (blob.isFile() && !blob.name.includes(".tmp.") && (refCounts.get(blob.name) ?? 0) <= 0) {
          fs5.rmSync(path5.join(shardDir, blob.name), { force: true });
          removedBlobs++;
        }
      }
    }
  }
  return { removedSnapshots, removedBlobs };
}

// src/hook/handler.ts
function buildPathContext(payload, homeDir, env = process.env) {
  const cwd = typeof payload.cwd === "string" && payload.cwd.trim() ? payload.cwd : process.cwd();
  const workspacePaths = Array.isArray(payload.workspacePaths) ? payload.workspacePaths.filter((x) => typeof x === "string" && x.trim().length > 0) : [];
  if (workspacePaths.length === 0) {
    workspacePaths.push(cwd);
  }
  const artifactDir = typeof payload.artifactDirectoryPath === "string" && payload.artifactDirectoryPath.trim() ? payload.artifactDirectoryPath : void 0;
  return { cwd, workspacePaths, homeDir, artifactDir, env };
}
function parseEditsArray(rawEdits) {
  if (Array.isArray(rawEdits)) return rawEdits;
  if (typeof rawEdits === "string") {
    try {
      const parsed = JSON.parse(rawEdits);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}
function extractFileTargets(toolName, args, ctx) {
  if (toolName === "write_file" || toolName === "edit_file") {
    const p = args.Path ?? args.path;
    return typeof p === "string" && p.trim() ? [p] : [];
  }
  if (toolName === "mcp_agy-fast_fast_apply_edits") {
    const editCwdRaw = typeof args.cwd === "string" && args.cwd.trim() ? args.cwd : ctx.cwd;
    const editCwd = resolveTargetPath(editCwdRaw, ctx);
    const editCtx = { ...ctx, cwd: editCwd };
    const edits = parseEditsArray(args.edits);
    const out = [];
    for (const item of edits) {
      if (item && typeof item === "object") {
        const p = item.path;
        if (typeof p === "string" && p.trim()) {
          out.push(resolveTargetPath(p, editCtx));
        }
      }
    }
    return out;
  }
  return [];
}
function extractCommandLines(toolName, args) {
  if (toolName === "run_command") {
    const cmd = typeof args.CommandLine === "string" ? args.CommandLine.trim() : "";
    return cmd ? [cmd] : [];
  }
  if (toolName === "mcp_agy-fast_fast_apply_edits") {
    const verify = typeof args.verify === "string" ? args.verify.trim() : "";
    return verify ? [verify] : [];
  }
  if (toolName === "mcp_agy-fast_fast_run_checks") {
    const commands = Array.isArray(args.commands) ? args.commands : [];
    const out = [];
    for (const item of commands) {
      if (item && typeof item === "object") {
        const cmd = item.command;
        if (typeof cmd === "string" && cmd.trim()) {
          out.push(cmd.trim());
        }
      }
    }
    return out;
  }
  return [];
}
function unwrapToolCall(payload) {
  const rawName = payload.toolCall?.name ?? "";
  const rawArgs = payload.toolCall?.args && typeof payload.toolCall.args === "object" ? payload.toolCall.args : {};
  if (rawName === "call_mcp_tool") {
    let innerName = typeof rawArgs.ToolName === "string" ? rawArgs.ToolName : rawName;
    const serverName = typeof rawArgs.ServerName === "string" ? rawArgs.ServerName : "";
    if (serverName === "agy-fast_fast" && !innerName.startsWith("mcp_agy-fast_fast_")) {
      innerName = `mcp_agy-fast_fast_${innerName}`;
    }
    let innerArgs = {};
    if (rawArgs.Arguments && typeof rawArgs.Arguments === "object") {
      innerArgs = rawArgs.Arguments;
    } else if (typeof rawArgs.Arguments === "string") {
      try {
        const parsed = JSON.parse(rawArgs.Arguments);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          innerArgs = parsed;
        }
      } catch {
      }
    }
    return { toolName: innerName, args: innerArgs };
  }
  return { toolName: rawName, args: rawArgs };
}
function handleSessionStartPayload(payload, opts = {}) {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  try {
    const ctx = buildPathContext(payload, homeDir, env);
    const config = loadConfig(ctx.workspacePaths, dataDir, homeDir);
    if (opts.onSessionStartGc) {
      opts.onSessionStartGc(dataDir, config);
    } else {
      gcSnapshots(dataDir, config);
    }
    appendLog(dataDir, {
      t: (/* @__PURE__ */ new Date()).toISOString(),
      event: "SessionStart",
      mode: config.mode,
      error: opts.parseError
    });
  } catch (err) {
    appendLog(dataDir, {
      t: (/* @__PURE__ */ new Date()).toISOString(),
      event: "SessionStart",
      error: String(err)
    });
  }
  return {};
}
function handlePreToolUsePayload(payload, opts = {}) {
  const start = performance.now();
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  let fallbackPass = "ask";
  try {
    const ctx = buildPathContext(payload, homeDir, env);
    const config = loadConfig(ctx.workspacePaths, dataDir, homeDir);
    fallbackPass = config.passDecision;
    if (opts.parseError) {
      appendLog(dataDir, {
        t: (/* @__PURE__ */ new Date()).toISOString(),
        event: "PreToolUse",
        decision: fallbackPass,
        mode: config.mode,
        error: opts.parseError,
        ms: Math.round(performance.now() - start)
      });
      return { decision: fallbackPass };
    }
    if (config.mode === "off") {
      return { decision: config.passDecision };
    }
    const { toolName, args } = unwrapToolCall(payload);
    const commandLines = extractCommandLines(toolName, args);
    const fileTargets = extractFileTargets(toolName, args, ctx);
    ctx.protectedPaths = opts.protectedPaths;
    ctx.protectedRoots = opts.protectedRoots;
    ctx.claudeSettingsDirs = opts.claudeSettingsDirs;
    let match = null;
    for (const cmdLine of commandLines) {
      const m = evaluateCommand(cmdLine, ctx, config);
      if (!m) continue;
      if (m.decision === "deny") {
        match = m;
        break;
      }
      if (!match) match = m;
    }
    if (fileTargets.length > 0 && (!match || match.decision !== "deny")) {
      const fm = evaluateFileWrite(fileTargets, ctx);
      if (fm && (CATASTROPHIC_RULE_IDS.has(fm.ruleId) || !config.allowRules.includes(fm.ruleId))) {
        if (!match || fm.decision === "deny") match = fm;
      }
    }
    const resolved = resolveEffectiveDecision(match, config, env);
    const finalDecision = resolved.decision;
    const reason = resolved.reason ?? void 0;
    let snapshotId;
    if (finalDecision !== "deny" && config.snapshot.enabled) {
      const snapFn = opts.onPreWriteSnapshot ?? capturePreToolSnapshot;
      try {
        snapshotId = snapFn({
          toolName,
          commandLine: commandLines.join(" && ") || void 0,
          commandLines,
          fileTargets,
          ctx,
          config,
          dataDir,
          conversationId: payload.conversationId,
          stepIdx: payload.stepIdx
        });
      } catch (err) {
        appendLog(dataDir, {
          t: (/* @__PURE__ */ new Date()).toISOString(),
          event: "SnapshotError",
          toolName,
          decision: finalDecision,
          ruleId: match?.ruleId,
          error: String(err)
        });
      }
    }
    appendLog(dataDir, {
      t: (/* @__PURE__ */ new Date()).toISOString(),
      event: "PreToolUse",
      toolName,
      decision: finalDecision,
      ruleId: match?.ruleId,
      mode: config.mode,
      command: commandLines.join(" && ") || (fileTargets.length ? fileTargets.join(", ") : void 0),
      snapshotId,
      ms: Math.round(performance.now() - start)
    });
    return reason ? { decision: finalDecision, reason } : { decision: finalDecision };
  } catch (err) {
    appendLog(dataDir, {
      t: (/* @__PURE__ */ new Date()).toISOString(),
      event: "PreToolUse",
      decision: fallbackPass,
      error: String(err),
      ms: Math.round(performance.now() - start)
    });
    return { decision: fallbackPass };
  }
}

// src/hook/protocol.ts
import path6 from "node:path";
function cursorMode(mode) {
  return mode === "cursor-before-shell" || mode === "cursor-before-mcp";
}
function detectHostProtocol(payload, mode) {
  if (mode === "claude-pre-tool-use") return "claude-code";
  if (cursorMode(mode)) return "cursor";
  if (payload.hookEventName !== void 0 || payload.toolCall !== void 0) return "antigravity";
  if (payload.hook_event_name === "PreToolUse" && typeof payload.tool_name === "string") return "claude-code";
  if (payload.hook_event_name === "beforeShellExecution" || payload.hook_event_name === "beforeMCPExecution") return "cursor";
  return "antigravity";
}
function hookFailureResponse(mode, reason) {
  if (mode === "session-start") return {};
  if (mode === "claude-pre-tool-use") {
    return { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: reason } };
  }
  if (cursorMode(mode)) return { permission: "ask", user_message: reason, agent_message: reason };
  return { decision: "ask", reason };
}
function handleHostPreToolUse(payload, opts = {}) {
  const host = detectHostProtocol(payload, opts.mode);
  if (host === "antigravity") return handlePreToolUsePayload(payload, opts);
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const workspacePaths = Array.isArray(payload.workspace_roots) ? payload.workspace_roots.filter((entry) => typeof entry === "string" && path6.isAbsolute(entry)) : [];
  const cwd = typeof payload.cwd === "string" && path6.isAbsolute(payload.cwd) ? payload.cwd : workspacePaths[0] ?? process.cwd();
  const roots = workspacePaths.length ? workspacePaths : [cwd];
  const normalized = {
    cwd,
    workspacePaths: roots,
    conversationId: typeof payload.session_id === "string" ? payload.session_id : void 0
  };
  const protectedPaths = [...opts.protectedPaths ?? []];
  const protectedRoots = [...opts.protectedRoots ?? []];
  if (opts.entrypoint) {
    const root = path6.resolve(path6.dirname(opts.entrypoint), "..");
    protectedRoots.push(root);
    protectedPaths.push(path6.join(root, "scripts", "hook.mjs"), path6.join(root, "dist", "hook.mjs"));
  }
  if (host === "claude-code") {
    const tool = payload.tool_name;
    const input = payload.tool_input && typeof payload.tool_input === "object" ? payload.tool_input : {};
    if (tool === "Bash") normalized.toolCall = { name: "run_command", args: { CommandLine: input.command } };
    else if (tool === "Write" || tool === "Edit" || tool === "MultiEdit" || tool === "NotebookEdit") {
      normalized.toolCall = { name: "edit_file", args: { Path: input.file_path ?? input.notebook_path } };
    }
    const claudeSettingsDirs = [
      env.CLAUDE_CONFIG_DIR?.trim() ? path6.resolve(env.CLAUDE_CONFIG_DIR) : path6.join(homeDir, ".claude"),
      ...roots.map((root) => path6.join(root, ".claude"))
    ];
    const match2 = handlePreToolUsePayload(normalized, { ...opts, homeDir, protectedPaths, protectedRoots, claudeSettingsDirs });
    const permission = match2.decision === "force_ask" ? "ask" : match2.decision;
    if (!match2.reason && permission === "ask") return {};
    return { hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: permission,
      ...match2.reason ? { permissionDecisionReason: match2.reason } : {}
    } };
  }
  protectedPaths.push(path6.join(homeDir, ".cursor", "hooks.json"), ...roots.map((root) => path6.join(root, ".cursor", "hooks.json")));
  const isMcp = opts.mode === "cursor-before-mcp" || payload.hook_event_name === "beforeMCPExecution";
  if (typeof payload.command === "string") {
    normalized.toolCall = { name: "run_command", args: { CommandLine: payload.command } };
  }
  const match = handlePreToolUsePayload(normalized, {
    ...opts,
    homeDir,
    protectedPaths,
    protectedRoots,
    ...isMcp ? { onPreWriteSnapshot: () => void 0 } : {}
  });
  return {
    permission: match.decision === "force_ask" ? "ask" : match.decision === "deny" ? "deny" : "allow",
    ...match.reason ? { user_message: match.reason, agent_message: match.reason } : {}
  };
}

// src/hook/main.ts
function readStdinWithTimeout(timeoutMs) {
  return new Promise((resolve) => {
    const chunks = [];
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(res);
    };
    const timer = setTimeout(() => finish({ raw: "", timedOut: true, readError: "stdin timeout" }), timeoutMs);
    process.stdin.on("data", (chunk) => {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
    });
    process.stdin.on("error", (err) => finish({ raw: "", timedOut: false, readError: String(err) }));
    process.stdin.on(
      "end",
      () => finish({ raw: Buffer.concat(chunks).toString("utf8"), timedOut: false })
    );
  });
}
async function runCliHook() {
  const mode = process.argv[2] ?? "pre-tool-use";
  const { raw, timedOut, readError } = await readStdinWithTimeout(3500);
  let payload = {};
  let parseError = readError;
  if (!parseError && !timedOut && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        payload = parsed;
      } else {
        parseError = "Hook stdin payload is not a JSON object";
      }
    } catch (err) {
      parseError = `Malformed hook JSON stdin: ${String(err)}`;
    }
  } else if (!parseError && mode !== "session-start" && !raw.trim()) {
    parseError = `Empty ${mode} stdin payload`;
  }
  const out = mode === "session-start" ? handleSessionStartPayload(payload, { parseError }) : parseError ? mode === "pre-tool-use" ? handlePreToolUsePayload(payload, { parseError }) : hookFailureResponse(mode, parseError) : handleHostPreToolUse(payload, {
    mode,
    entrypoint: process.argv[1],
    protectedPaths: process.argv[3] ? [process.argv[3]] : []
  });
  process.stdout.write(`${JSON.stringify(out)}
`, () => {
    process.exit(0);
  });
}
void runCliHook();
