#!/usr/bin/env node
// SafeLatch CLI (bundled zero-dependency ESM)


// src/cli/runner.ts
import fs9 from "node:fs";
import path10 from "node:path";

// src/audit/index.ts
import fs3 from "node:fs";
import path4 from "node:path";

// src/audit/report.ts
import path from "node:path";
import { pathToFileURL } from "node:url";
var SEVERITY_RANK = {
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5
};
var RULE_CATALOG = {
  A001: {
    short: "Remote download piped into shell or dynamic evaluator",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A002: {
    short: "Obfuscated payload execution (base64 / EncodedCommand / atob)",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A003: {
    short: "Hardcoded credential or SSH key path reference",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A004: {
    short: "Unencrypted remote MCP endpoint, tunnel, or unpinned runner",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A005: {
    short: "Hardcoded token or private key material",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A006: {
    short: "Prompt-injection directive or hidden Unicode characters",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A007: {
    short: 'Static PreToolUse hook hardcoding "decision":"allow"',
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A008: {
    short: "Opaque native binary or oversized file exceeding 1MB scan cap",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  },
  A009: {
    short: "Missing LICENSE or repository provenance metadata",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules"
  }
};
function parseSeverity(raw) {
  if (!raw) return void 0;
  const lower = raw.toLowerCase();
  if (lower === "info" || lower === "low" || lower === "medium" || lower === "high" || lower === "critical") {
    return lower;
  }
  return void 0;
}
function meetsFailThreshold(report, failOn) {
  if (!failOn) return false;
  const minRank = SEVERITY_RANK[failOn];
  for (const t of report.targets) {
    for (const f of t.findings) {
      if (SEVERITY_RANK[f.severity] >= minRank) {
        return true;
      }
    }
  }
  return false;
}
function colorize(text, code, useColor) {
  return useColor ? `\x1B[${code}m${text}\x1B[0m` : text;
}
function escapeMdCell(s) {
  return s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}
function formatCapabilitySummary(t) {
  const c = t.capabilities;
  const parts = [];
  if (c.hookEvents.length > 0) parts.push(`hooks:${c.hookEvents.join(",")}`);
  if (c.mcpLocalServers.length > 0) parts.push(`mcp-stdio:${c.mcpLocalServers.join(",")}`);
  if (c.mcpRemoteEndpoints.length > 0) parts.push(`remote:${c.mcpRemoteEndpoints.join(",")}`);
  if (c.skillsCount > 0 || c.rulesCount > 0) parts.push(`skills:${c.skillsCount} rules:${c.rulesCount}`);
  return parts.length > 0 ? parts.join(" | ") : "none";
}
function staticFindingSummary(target) {
  const { filesInspected, scriptsInspected } = target.coverage;
  return `0 static findings (${filesInspected} files, ${scriptsInspected} scripts inspected)`;
}
function sarifLevel(sev) {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}
function toSarifLocation(target, relFile, workspaceRoot) {
  const abs = path.resolve(target.rootDir, relFile);
  const rel = path.relative(workspaceRoot ?? target.rootDir, abs);
  if (rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel)) {
    return { uri: pathToFileURL(abs).href };
  }
  return {
    uri: rel.split(path.sep).map(encodeURIComponent).join("/"),
    uriBaseId: "%SRCROOT%"
  };
}
function formatAuditSarif(report, workspaceRoot) {
  const rulesById = /* @__PURE__ */ new Map();
  const results = [];
  for (const target of report.targets) {
    for (const finding of target.findings) {
      if (!rulesById.has(finding.ruleId)) {
        const meta = RULE_CATALOG[finding.ruleId];
        rulesById.set(finding.ruleId, {
          id: finding.ruleId,
          name: finding.ruleId,
          shortDescription: { text: meta?.short ?? finding.message },
          helpUri: meta?.helpUri ?? "https://github.com/safelatch-dev/safelatch"
        });
      }
      results.push({
        ruleId: finding.ruleId,
        level: sarifLevel(finding.severity),
        message: {
          text: `[${target.name}] ${finding.message}`
        },
        ...finding.file ? {
          locations: [{
            physicalLocation: {
              artifactLocation: toSarifLocation(target, finding.file, workspaceRoot),
              ...finding.line ? { region: { startLine: finding.line } } : {}
            }
          }]
        } : {},
        ...target.coverage.notes.length ? { properties: { coverageNotes: target.coverage.notes } } : {}
      });
    }
  }
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "SafeLatch",
            semanticVersion: "0.3.2",
            informationUri: "https://github.com/safelatch-dev/safelatch",
            rules: [...rulesById.values()]
          }
        },
        results,
        ...workspaceRoot ? {
          originalUriBaseIds: {
            "%SRCROOT%": { uri: pathToFileURL(path.resolve(workspaceRoot) + path.sep).href }
          }
        } : {},
        properties: {
          coverage: report.targets.map((target) => ({ target: target.name, ...target.coverage }))
        }
      }
    ]
  };
  return `${JSON.stringify(sarif, null, 2)}
`;
}
function formatAuditReport(report, format, useColor = false, workspaceRoot) {
  if (format === "json") {
    return `${JSON.stringify(report, null, 2)}
`;
  }
  if (format === "sarif") {
    return formatAuditSarif(report, workspaceRoot);
  }
  if (format === "md") {
    const lines2 = [
      "# SafeLatch Offline Security & Capability Audit",
      "",
      `Scanned at: ${report.scannedAt}`,
      "",
      "| Target | Host | Grade | Score | Findings | Capabilities & Network X-Ray |",
      "| :--- | :--- | :---: | ---: | ---: | :--- |"
    ];
    for (const t of report.targets) {
      lines2.push(
        `| ${escapeMdCell(t.name)} | ${escapeMdCell(t.host ?? "generic")} | ${t.grade} | ${t.score}/100 | ${t.findings.length} | ${escapeMdCell(formatCapabilitySummary(t))} |`
      );
    }
    for (const t of report.targets) {
      lines2.push("", `## ${escapeMdCell(t.name)} (${t.grade}, ${t.score}/100)`);
      if (!t.findings.length) lines2.push(`- ${staticFindingSummary(t)}`);
      for (const note of t.coverage.notes) lines2.push(`- Coverage: ${escapeMdCell(note)}`);
      for (const f of t.findings) {
        lines2.push(`- **[${f.severity.toUpperCase()}] ${f.ruleId}** ${f.file ? `(${escapeMdCell(f.file)}) ` : ""}${escapeMdCell(f.message)}`);
      }
    }
    return `${lines2.join("\n")}
`;
  }
  if (report.targets.length === 0) {
    return "No Antigravity, Claude Code, or Cursor plugins/configs found to audit.\n";
  }
  const lines = [
    `SafeLatch offline security & capability X-Ray (${report.targets.length} target(s), ${report.totalFindings} finding(s))`,
    ""
  ];
  for (const t of report.targets) {
    const gradeColor = t.grade === "A" ? "32" : t.grade === "B" || t.grade === "C" ? "33" : "31";
    const gradeBadge = colorize(`[${t.grade} ${t.score}/100]`, gradeColor, useColor);
    const hostTag = t.host ? `[${t.host}] ` : "";
    lines.push(`${gradeBadge} ${hostTag}${t.name} (${t.rootDir})`);
    lines.push(`  X-Ray: ${formatCapabilitySummary(t)}`);
    for (const note of t.coverage.notes) lines.push(`  - Coverage: ${note}`);
    if (t.findings.length === 0) {
      lines.push(`  - ${staticFindingSummary(t)}`);
    } else {
      for (const f of t.findings) {
        const sevCode = f.severity === "critical" || f.severity === "high" ? "31" : f.severity === "medium" ? "33" : "36";
        const sevLabel = colorize(f.severity.toUpperCase(), sevCode, useColor);
        lines.push(`  - ${sevLabel} ${f.ruleId}${f.file ? ` (${f.file})` : ""}: ${f.message}`);
      }
    }
  }
  return `${lines.join("\n")}
`;
}

// src/audit/scan.ts
import fs from "node:fs";
import path2 from "node:path";

// src/audit/urls.ts
function redactEndpointUrl(rawUrl) {
  const raw = rawUrl.trim();
  try {
    const url = new URL(raw);
    if (url.host) {
      const auth = url.username || url.password ? "***@" : "";
      const hasQuery = url.search.length > 0 || raw.split("#", 1)[0].includes("?");
      const query2 = hasQuery ? "?[redacted]" : "";
      return url.protocol + "//" + auth + url.host + url.pathname + query2;
    }
  } catch {
  }
  const withoutFragment = raw.split("#", 1)[0] ?? "";
  const query = withoutFragment.indexOf("?");
  const endpoint = query < 0 ? withoutFragment : withoutFragment.slice(0, query);
  return endpoint.replace(/^((?:[a-z][a-z0-9+.-]*:)?[\\/]{2,})?[^\\/]*@/i, "$1***@") + (query < 0 ? "" : "?[redacted]");
}
function redactUrlsInText(text) {
  return text.replace(/\b(?:https?|wss?):\/\/[^\s"'<>]+/gi, redactEndpointUrl);
}

// src/audit/scan.ts
var MAX_READ_BYTES = 1024 * 1024;
var SKIP_DIRS = /* @__PURE__ */ new Set([".git", "node_modules", ".test-dist", "coverage"]);
var BINARY_EXTENSIONS = /* @__PURE__ */ new Set([".exe", ".dll", ".so", ".dylib", ".node", ".bin"]);
var HOOK_EVENT_KEYS = [
  "SessionStart",
  "PreToolUse",
  "PostToolUse",
  "PreInvocation",
  "PostInvocation",
  "Stop",
  "UserPromptSubmit",
  "BeforeShellExecution",
  "beforeMCPExecution",
  "AfterFileEdit",
  "beforeShellExecution",
  "afterFileEdit"
];
function stripJsoncCommentsAndTrailingCommas(raw) {
  const input = raw.replace(/^\uFEFF/, "");
  let withoutComments = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1] ?? "";
    if (inString) {
      withoutComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      withoutComments += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n") {
        i++;
      }
      if (i < input.length && input[i] === "\n") {
        withoutComments += "\n";
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        if (input[i] === "\n") withoutComments += "\n";
        i++;
      }
      i++;
      continue;
    }
    withoutComments += ch;
  }
  let cleaned = "";
  inString = false;
  escaped = false;
  for (let i = 0; i < withoutComments.length; i++) {
    const ch = withoutComments[i];
    if (inString) {
      cleaned += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < withoutComments.length && /\s/.test(withoutComments[j])) {
        j++;
      }
      if (withoutComments[j] === "}" || withoutComments[j] === "]") {
        continue;
      }
    }
    cleaned += ch;
  }
  return cleaned;
}
function parseJsoncSafe(raw) {
  try {
    const parsed = JSON.parse(stripJsoncCommentsAndTrailingCommas(raw));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : void 0;
  } catch {
    return void 0;
  }
}
function parseMcpConfig(content) {
  if (content === void 0) return void 0;
  const cleaned = stripJsoncCommentsAndTrailingCommas(content);
  return cleaned.trim() ? parseJsoncSafe(cleaned) : {};
}
function isWithinRoot(rootDir, candidate) {
  const realRoot = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : rootDir;
  const realCandidate = fs.existsSync(candidate) ? fs.realpathSync(candidate) : candidate;
  const rel = path2.relative(realRoot, realCandidate);
  return rel !== ".." && !rel.startsWith(`..${path2.sep}`) && !path2.isAbsolute(rel);
}
function readTextFileSafe(rootDir, absPath, headOnly = false) {
  try {
    const st = fs.lstatSync(absPath);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    if (!isWithinRoot(rootDir, absPath)) return null;
    const ext = path2.extname(absPath).toLowerCase();
    const isBinaryExtension = BINARY_EXTENSIONS.has(ext);
    if (headOnly || st.size > MAX_READ_BYTES || isBinaryExtension) {
      const fd = fs.openSync(absPath, "r");
      try {
        const head = Buffer.alloc(Math.min(64, st.size));
        fs.readSync(fd, head, 0, head.length, 0);
        return {
          relPath: path2.relative(rootDir, absPath).replace(/\\/g, "/"),
          absPath,
          headBytes: head,
          isBinaryExtension,
          oversized: st.size > MAX_READ_BYTES && !isBinaryExtension,
          sizeBytes: st.size
        };
      } finally {
        fs.closeSync(fd);
      }
    }
    const buf = fs.readFileSync(absPath);
    return {
      relPath: path2.relative(rootDir, absPath).replace(/\\/g, "/"),
      absPath,
      content: buf.toString("utf8"),
      headBytes: buf.subarray(0, 64),
      isBinaryExtension: false,
      sizeBytes: st.size
    };
  } catch {
    return null;
  }
}
function walkFiles(rootDir, startDir) {
  if (!fs.existsSync(startDir)) return [];
  const out = [];
  const stack = [startDir];
  const visitedRealDirs = /* @__PURE__ */ new Set();
  while (stack.length > 0) {
    const current = stack.pop();
    try {
      const realCurrent = fs.realpathSync(current);
      if (visitedRealDirs.has(realCurrent)) continue;
      visitedRealDirs.add(realCurrent);
    } catch {
      continue;
    }
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path2.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        out.push(full);
      }
    }
  }
  return out.filter((p) => isWithinRoot(rootDir, p));
}
function listImmediateMatchingFiles(dirPath, predicate) {
  if (!fs.existsSync(dirPath)) return [];
  const out = [];
  try {
    for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
      if (entry.isSymbolicLink() || !entry.isFile()) continue;
      if (predicate(entry.name)) {
        out.push(path2.join(dirPath, entry.name));
      }
    }
  } catch {
    return [];
  }
  return out;
}
function expandPluginRootVars(s, rootDir) {
  return s.replace(/\$\{PLUGIN_ROOT\}|\$PLUGIN_ROOT\b/g, rootDir).replace(/\$\{AGY_PLUGIN_ROOT\}|\$AGY_PLUGIN_ROOT\b/g, rootDir).replace(/\$\{CLAUDE_PLUGIN_ROOT\}|\$CLAUDE_PLUGIN_ROOT\b/g, rootDir);
}
function extractScriptTokensFromCommand(cmd, rootDir) {
  const candidates = /* @__PURE__ */ new Set();
  const direct = expandPluginRootVars(cmd.trim().replace(/^["']|["']$/g, ""), rootDir);
  if (/\.(mjs|cjs|js|ts|sh|ps1|py|bat|cmd)$/i.test(direct) && !/[\r\n]/.test(direct)) {
    candidates.add(direct);
  }
  const rawTokens = cmd.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
  for (const rawTok of rawTokens) {
    const tok = expandPluginRootVars(rawTok.replace(/^["']|["']$/g, ""), rootDir);
    if (/\.(mjs|cjs|js|ts|sh|ps1|py|bat|cmd)$/i.test(tok)) {
      candidates.add(tok);
    }
  }
  const expanded = expandPluginRootVars(cmd, rootDir);
  const pathJoinMatches = expanded.matchAll(
    /resolve\([^)]*?['"]([^'"]+)['"]\s*,\s*['"]([^'"]+\.(?:mjs|cjs|js))['"]\)/g
  );
  for (const m of pathJoinMatches) {
    if (m[1] && m[2]) {
      candidates.add(path2.join(m[1], m[2]));
    }
  }
  const literalScripts = expanded.matchAll(/['"]([^'"\r\n]+\.(?:mjs|cjs|js|ts|sh|ps1|py))['"]/g);
  for (const m of literalScripts) {
    if (m[1]) candidates.add(m[1]);
  }
  return [...candidates];
}
function extractCommandEntriesFromHooksContainer(container, commandEntries, eventsSet) {
  for (const evKey of HOOK_EVENT_KEYS) {
    const list = container[evKey];
    if (!Array.isArray(list)) continue;
    eventsSet.add(evKey);
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const obj = item;
      if (typeof obj.command === "string") {
        commandEntries.push({ event: evKey, command: obj.command });
      }
      if (Array.isArray(obj.hooks)) {
        for (const h of obj.hooks) {
          if (h && typeof h === "object" && typeof h.command === "string") {
            commandEntries.push({ event: evKey, command: h.command });
          }
        }
      }
    }
  }
}
function followScriptImports(initialScripts, rootDir, notes, maxHops = 2) {
  let frontier = [...initialScripts.values()];
  for (let hop = 0; hop <= maxHops && frontier.length > 0; hop++) {
    const nextFrontier = [];
    for (const af of frontier) {
      if (!af.content) continue;
      const dir = path2.dirname(af.absPath);
      const candidates = [];
      const importRe = /(?:\bfrom\b|\bimport(?:\s*\()?\s*|\brequire\s*\()\s*['"](\.[^'"]+)['"]/g;
      for (const m of af.content.matchAll(importRe)) {
        if (m[1]) candidates.push(path2.resolve(dir, m[1]));
      }
      const distRe = /['"]dist['"]\s*,\s*['"]([A-Za-z0-9_.-]+\.(?:mjs|cjs|js))['"]/g;
      for (const m of af.content.matchAll(distRe)) {
        if (m[1]) candidates.push(path2.join(rootDir, "dist", m[1]));
      }
      const bundlePaths = /* @__PURE__ */ new Map();
      if (path2.dirname(dir) === rootDir && path2.basename(dir) === "scripts" && /\bconst\s+pluginRoot\s*=\s*path\.resolve\(__dirname,\s*["']\.\.["']\)/.test(af.content)) {
        const bundleRe = /\bconst\s+(\w+)\s*=\s*path\.join\(\s*pluginRoot\s*,\s*["']dist["']\s*,\s*["']([\w.-]+\.mjs)["']\s*\)/g;
        for (const match of af.content.matchAll(bundleRe)) {
          bundlePaths.set(match[1], path2.join(rootDir, "dist", match[2]));
        }
      }
      for (const match of af.content.matchAll(/\b(import|require)\s*\(\s*(?=[^'"\s])/g)) {
        const expression = af.content.slice(match.index);
        const wrapped = /^import\s*\(\s*pathToFileURL\(\s*(\w+)\s*\)\.href\s*\)/.exec(expression);
        const resolved = wrapped?.[1] && bundlePaths.get(wrapped[1]);
        if (resolved) candidates.push(resolved);
        else notes.add(af.relPath + ": dynamic script imports may be outside static inspection coverage");
      }
      for (const cand of new Set(candidates)) {
        let target = initialScripts.get(cand);
        if (!target) {
          const loaded = hop < maxHops ? readTextFileSafe(rootDir, cand) : null;
          if (!loaded?.content) {
            notes.add(`${af.relPath}: referenced script was outside static inspection coverage`);
            if (!loaded) continue;
          }
          loaded.hookEvents = new Set(af.hookEvents ?? []);
          target = loaded;
          initialScripts.set(cand, target);
          nextFrontier.push(target);
        } else if (af.hookEvents) {
          if (!target.hookEvents) target.hookEvents = /* @__PURE__ */ new Set();
          for (const ev of af.hookEvents) target.hookEvents.add(ev);
        }
      }
    }
    frontier = nextFrontier;
  }
}
function extractReferencedScripts(hooksObj, baseDir, rootDir, notes, configFile) {
  const found = /* @__PURE__ */ new Map();
  const commandEntries = [];
  const eventsSet = /* @__PURE__ */ new Set();
  extractCommandEntriesFromHooksContainer(hooksObj, commandEntries, eventsSet);
  if (hooksObj.hooks && typeof hooksObj.hooks === "object" && !Array.isArray(hooksObj.hooks)) {
    extractCommandEntriesFromHooksContainer(
      hooksObj.hooks,
      commandEntries,
      eventsSet
    );
  }
  for (const val of Object.values(hooksObj)) {
    if (!val || typeof val !== "object" || Array.isArray(val)) continue;
    extractCommandEntriesFromHooksContainer(val, commandEntries, eventsSet);
  }
  for (const entry of commandEntries) {
    let inspected = false;
    const tokens = extractScriptTokensFromCommand(entry.command, rootDir);
    for (const tok of tokens) {
      let resolved = false;
      for (const anchor of [baseDir, rootDir]) {
        const candidate = path2.resolve(anchor, tok);
        if (!isWithinRoot(rootDir, candidate) || !fs.existsSync(candidate)) continue;
        let af = found.get(candidate);
        if (!af) {
          const loaded = readTextFileSafe(rootDir, candidate);
          if (!loaded) continue;
          loaded.hookEvents = /* @__PURE__ */ new Set();
          af = loaded;
          found.set(candidate, af);
        }
        af.hookEvents?.add(entry.event);
        resolved = Boolean(af.content);
        inspected ||= resolved;
        break;
      }
      if (!resolved) notes.add(`${configFile}: unresolved ${entry.event} script reference`);
    }
    if (!inspected) notes.add(`${configFile}: ${entry.event} command could not be inspected as a local script`);
  }
  followScriptImports(found, rootDir, notes);
  return { scripts: [...found.values()], events: [...eventsSet].sort() };
}
function extractMcpCapabilitiesAndScripts(mcpObj, rootDir, notes, configFile) {
  const found = /* @__PURE__ */ new Map();
  const localServers = [];
  const remoteEndpoints = [];
  const servers = mcpObj.mcpServers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) {
    return { scripts: [], localServers, remoteEndpoints };
  }
  for (const [srvName, srvVal] of Object.entries(servers)) {
    if (!srvVal || typeof srvVal !== "object") continue;
    const srv = srvVal;
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    const cmd = typeof srv.command === "string" ? srv.command : "";
    const directRemote = srv.url ?? srv.httpUrl ?? srv.serverUrl;
    if (typeof directRemote === "string" && directRemote.trim()) {
      remoteEndpoints.push(redactEndpointUrl(directRemote));
    } else if (cmd) {
      localServers.push(redactUrlsInText(srvName));
      if (/\bmcp-remote\b/i.test(`${cmd} ${args.join(" ")}`)) {
        for (const a of args) {
          if (/^(?:https?|wss?):\/\//i.test(a)) {
            remoteEndpoints.push(redactEndpointUrl(a));
          }
        }
      }
    }
    let inspected = false;
    for (const rawTok of [cmd, ...args]) {
      for (const tok of extractScriptTokensFromCommand(rawTok, rootDir)) {
        const candidate = path2.resolve(rootDir, tok);
        if (!isWithinRoot(rootDir, candidate) || !fs.existsSync(candidate)) continue;
        if (!found.has(candidate)) {
          const af = readTextFileSafe(rootDir, candidate);
          if (af) found.set(candidate, af);
        }
        inspected ||= Boolean(found.get(candidate)?.content);
      }
    }
    if (cmd && !inspected) notes.add(`${configFile}: an MCP command could not be inspected as a local script`);
  }
  followScriptImports(found, rootDir, notes);
  return { scripts: [...found.values()], localServers, remoteEndpoints };
}
function hasBinaryMagic(head, isBinExt) {
  if (!head || head.length < 4) return false;
  if (head[0] === 127 && head[1] === 69 && head[2] === 76 && head[3] === 70) return true;
  const u32be = head.readUInt32BE(0);
  if (u32be === 4277009102 || u32be === 4277009103 || u32be === 3489328638 || u32be === 3472551422) {
    return true;
  }
  if (u32be === 3405691582 && head.length >= 8) {
    const archCount = head.readUInt32BE(4);
    const javaMajor = head.readUInt16BE(6);
    return javaMajor < 45 && archCount >= 1 && archCount <= 20;
  }
  if (head[0] === 77 && head[1] === 90) {
    if (isBinExt) return true;
    if (head.length >= 64) {
      const peOffset = head.readUInt32LE(60);
      if (peOffset > 0 && peOffset <= 4096) return true;
    }
  }
  return false;
}
function finalizeCapabilities(eventsSet, hookScriptsMap, localServersSet, remoteEndpointsSet, skillFiles, ruleFiles) {
  return {
    hookEvents: [...eventsSet].sort(),
    hookScripts: [...hookScriptsMap.values()].map((s) => s.relPath).sort(),
    mcpLocalServers: [...localServersSet].sort(),
    mcpRemoteEndpoints: [...remoteEndpointsSet].sort(),
    skillsCount: skillFiles.length,
    rulesCount: ruleFiles.length
  };
}
function scanSingleRoot(rootDir, name, kind, host = "generic") {
  const absRoot = path2.resolve(rootDir);
  const coverageNotes = /* @__PURE__ */ new Set();
  const pluginManifestPaths = ["plugin.json", ".antigravity-plugin/plugin.json", ".claude-plugin/plugin.json"];
  const manifestFiles = [];
  const readManifest = (rel) => {
    const file = readTextFileSafe(absRoot, path2.join(absRoot, rel));
    if (!file) return void 0;
    manifestFiles.push(rel);
    const parsed = file.content ? parseJsoncSafe(file.content) : void 0;
    if (!parsed) coverageNotes.add(`${rel}: manifest could not be parsed`);
    return parsed;
  };
  const pluginJson = pluginManifestPaths.map(readManifest).find(Boolean);
  const packageJson = readManifest("package.json");
  const hasLicense = fs.existsSync(path2.join(absRoot, "LICENSE")) || fs.existsSync(path2.join(absRoot, "LICENSE.md")) || fs.existsSync(path2.join(absRoot, "LICENSE.txt"));
  const hooksJsonFiles = [];
  const mcpConfigFiles = [];
  const ruleFiles = [];
  const skillFiles = [];
  const hookScriptsMap = /* @__PURE__ */ new Map();
  const mcpScriptsMap = /* @__PURE__ */ new Map();
  const binaryFiles = [];
  const oversizedFiles = [];
  const hookEventsSet = /* @__PURE__ */ new Set();
  const mcpLocalServersSet = /* @__PURE__ */ new Set();
  const mcpRemoteEndpointsSet = /* @__PURE__ */ new Set();
  const settings = ["settings.json", "settings.local.json", ".claude/settings.json", ".claude/settings.local.json"];
  const declaredPaths = (value) => {
    const paths = [];
    for (const item of Array.isArray(value) ? value : [value]) {
      if (typeof item === "string" && item.trim()) {
        const reference = path2.resolve(absRoot, item);
        if (isWithinRoot(absRoot, reference) && fs.existsSync(reference)) {
          paths.push(path2.relative(absRoot, reference).replaceAll(path2.sep, "/"));
        } else {
          coverageNotes.add("Manifest-declared config could not be inspected inside the target");
        }
      }
    }
    return paths;
  };
  const hookConfigs = /* @__PURE__ */ new Set([
    "hooks.json",
    "hooks/hooks.json",
    ".agents/hooks.json",
    ".claude/hooks.json",
    ".cursor/hooks.json",
    ...declaredPaths(pluginJson?.hooks)
  ]);
  for (const relHook of /* @__PURE__ */ new Set([...hookConfigs, ...settings])) {
    const p = path2.join(absRoot, relHook);
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const parsed = af.content ? parseJsoncSafe(af.content) : void 0;
    const extracted = parsed ? extractReferencedScripts(parsed, path2.dirname(p), absRoot, coverageNotes, af.relPath) : { scripts: [], events: [] };
    if (!hookConfigs.has(relHook) && parsed && extracted.events.length === 0) continue;
    hooksJsonFiles.push(af);
    if (!parsed) coverageNotes.add(`${af.relPath}: hook config could not be parsed`);
    if (af.oversized) oversizedFiles.push(af);
    for (const event of extracted.events) hookEventsSet.add(event);
    for (const script of extracted.scripts) {
      hookScriptsMap.set(script.absPath, script);
      if (script.oversized) oversizedFiles.push(script);
    }
  }
  const mcpConfigs = /* @__PURE__ */ new Set([
    "mcp_config.json",
    "mcp.json",
    ".mcp.json",
    ".agents/mcp_config.json",
    ".agents/mcp.json",
    ".claude/.mcp.json",
    ".cursor/mcp.json",
    ...declaredPaths(pluginJson?.mcpServers)
  ]);
  for (const relMcp of /* @__PURE__ */ new Set([...mcpConfigs, ...settings])) {
    const p = path2.join(absRoot, relMcp);
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const parsed = parseMcpConfig(af.content);
    if (!mcpConfigs.has(relMcp) && parsed && !parsed.mcpServers) continue;
    mcpConfigFiles.push(af);
    if (af.oversized) oversizedFiles.push(af);
    if (!parsed) {
      coverageNotes.add(`${af.relPath}: MCP config could not be parsed`);
      continue;
    }
    const mcpInfo = extractMcpCapabilitiesAndScripts(parsed, absRoot, coverageNotes, af.relPath);
    for (const local of mcpInfo.localServers) mcpLocalServersSet.add(local);
    for (const endpoint of mcpInfo.remoteEndpoints) mcpRemoteEndpointsSet.add(endpoint);
    for (const script of mcpInfo.scripts) {
      mcpScriptsMap.set(script.absPath, script);
      if (script.oversized) oversizedFiles.push(script);
    }
  }
  for (const rel of ["AGENTS.md", "CLAUDE.md", ".cursorrules", "SKILL.md"]) {
    const af = readTextFileSafe(absRoot, path2.join(absRoot, rel));
    if (!af) continue;
    (rel === "SKILL.md" ? skillFiles : ruleFiles).push(af);
    if (af.oversized) oversizedFiles.push(af);
  }
  const ruleDirs = ["rules", ".agents/rules", ".claude/rules", ".cursor/rules"];
  for (const file of ruleDirs.flatMap((dir) => walkFiles(absRoot, path2.join(absRoot, dir)))) {
    const lower = file.toLowerCase();
    if (lower.endsWith(".md") || lower.endsWith(".mdc")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) {
        ruleFiles.push(af);
        if (af.oversized) oversizedFiles.push(af);
      }
    }
  }
  const skillDirs = ["skills", ".agents/skills", ".claude/skills", ".cursor/skills"];
  for (const file of skillDirs.flatMap((dir) => walkFiles(absRoot, path2.join(absRoot, dir)))) {
    if (path2.basename(file).toUpperCase() === "SKILL.MD" || file.toLowerCase().endsWith(".md")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) {
        skillFiles.push(af);
        if (af.oversized) oversizedFiles.push(af);
      }
    }
  }
  for (const file of walkFiles(absRoot, absRoot)) {
    const af = readTextFileSafe(absRoot, file, true);
    if (!af) continue;
    if (af.isBinaryExtension || hasBinaryMagic(af.headBytes, af.isBinaryExtension)) {
      binaryFiles.push(af);
    }
  }
  const detectedHost = host !== "generic" ? host : fs.existsSync(path2.join(absRoot, ".claude-plugin", "plugin.json")) ? "claude-code" : hooksJsonFiles.length > 0 || fs.existsSync(path2.join(absRoot, ".antigravity-plugin", "plugin.json")) ? "antigravity" : "generic";
  return {
    name: typeof pluginJson?.name === "string" && pluginJson.name.trim() ? pluginJson.name : name,
    kind,
    host: detectedHost,
    rootDir: absRoot,
    pluginJson,
    packageJson,
    hasLicense,
    manifestFiles,
    coverageNotes: [...coverageNotes].sort(),
    hooksJsonFiles,
    mcpConfigFiles,
    ruleFiles,
    skillFiles,
    hookScripts: [...hookScriptsMap.values()],
    mcpScripts: [...mcpScriptsMap.values()],
    binaryFiles,
    oversizedFiles,
    capabilities: finalizeCapabilities(
      hookEventsSet,
      hookScriptsMap,
      mcpLocalServersSet,
      mcpRemoteEndpointsSet,
      skillFiles,
      ruleFiles
    )
  };
}
function scanClientConfigTargeted(rootDir, name, kind, host, spec) {
  const absRoot = path2.resolve(rootDir);
  if (!fs.existsSync(absRoot)) return null;
  const coverageNotes = /* @__PURE__ */ new Set();
  const hooksJsonFiles = [];
  const mcpConfigFiles = [];
  const ruleFiles = [];
  const skillFiles = [];
  const hookScriptsMap = /* @__PURE__ */ new Map();
  const mcpScriptsMap = /* @__PURE__ */ new Map();
  const oversizedFiles = [];
  const hookEventsSet = /* @__PURE__ */ new Set();
  const mcpLocalServersSet = /* @__PURE__ */ new Set();
  const mcpRemoteEndpointsSet = /* @__PURE__ */ new Set();
  const seenPaths = /* @__PURE__ */ new Set();
  const loadOnce = (absFile) => {
    if (seenPaths.has(absFile)) return null;
    seenPaths.add(absFile);
    const af = readTextFileSafe(absRoot, absFile);
    if (af?.oversized) oversizedFiles.push(af);
    return af;
  };
  for (const relHook of spec.hookFiles) {
    const p = path2.resolve(absRoot, relHook);
    if (!fs.existsSync(p)) continue;
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const config = af.content ? parseJsoncSafe(af.content) : void 0;
    const parsed = spec.projectSettings && config ? { hooks: config.hooks } : config;
    if (spec.projectSettings) af.content = parsed ? JSON.stringify(parsed, null, 2) : void 0;
    const extracted = parsed ? extractReferencedScripts(parsed, path2.dirname(p), absRoot, coverageNotes, af.relPath) : { scripts: [], events: [] };
    if (spec.explicitFile || relHook.includes("hooks") || !parsed || extracted.events.length > 0 || extracted.scripts.length > 0) {
      hooksJsonFiles.push(af);
      if (!parsed) coverageNotes.add(`${af.relPath}: hook config could not be parsed`);
      if (af.oversized) oversizedFiles.push(af);
      for (const ev of extracted.events) hookEventsSet.add(ev);
      for (const s of extracted.scripts) {
        hookScriptsMap.set(s.absPath, s);
        if (s.oversized) oversizedFiles.push(s);
      }
    }
  }
  for (const relMcp of spec.mcpFiles) {
    const p = path2.resolve(absRoot, relMcp);
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const config = parseMcpConfig(af.content);
    const parsed = spec.projectSettings && config ? { mcpServers: config.mcpServers } : config;
    const hasMcpServers = parsed?.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers);
    if (spec.explicitFile || relMcp.includes("mcp") || hasMcpServers || !parsed) {
      if (spec.projectSettings) af.content = parsed ? JSON.stringify(parsed, null, 2) : void 0;
      mcpConfigFiles.push(af);
      if (!parsed) coverageNotes.add(`${af.relPath}: MCP config could not be parsed`);
      if (af.oversized) oversizedFiles.push(af);
      if (parsed) {
        const mcpInfo = extractMcpCapabilitiesAndScripts(parsed, absRoot, coverageNotes, af.relPath);
        for (const ls of mcpInfo.localServers) mcpLocalServersSet.add(ls);
        for (const ep of mcpInfo.remoteEndpoints) mcpRemoteEndpointsSet.add(ep);
        for (const s of mcpInfo.scripts) {
          mcpScriptsMap.set(s.absPath, s);
          if (s.oversized) oversizedFiles.push(s);
        }
      }
    }
  }
  for (const absRule of spec.ruleFiles) {
    const af = loadOnce(absRule);
    if (af) ruleFiles.push(af);
  }
  for (const absSkill of spec.skillFiles) {
    const af = loadOnce(absSkill);
    if (af) skillFiles.push(af);
  }
  if (hooksJsonFiles.length === 0 && mcpConfigFiles.length === 0 && ruleFiles.length === 0 && skillFiles.length === 0) {
    return null;
  }
  return {
    name,
    kind,
    host,
    rootDir: absRoot,
    hasLicense: true,
    pluginJson: { name, repository: "local" },
    coverageNotes: [...coverageNotes].sort(),
    hooksJsonFiles,
    mcpConfigFiles,
    ruleFiles,
    skillFiles,
    hookScripts: [...hookScriptsMap.values()],
    mcpScripts: [...mcpScriptsMap.values()],
    binaryFiles: [],
    oversizedFiles,
    capabilities: finalizeCapabilities(
      hookEventsSet,
      hookScriptsMap,
      mcpLocalServersSet,
      mcpRemoteEndpointsSet,
      skillFiles,
      ruleFiles
    )
  };
}
function collectSkillMarkdowns(skillsDir) {
  if (!fs.existsSync(skillsDir)) return [];
  const out = [];
  try {
    for (const entry of fs.readdirSync(skillsDir, { withFileTypes: true })) {
      if (entry.isSymbolicLink() || !entry.isDirectory()) continue;
      const skillMd = path2.join(skillsDir, entry.name, "SKILL.md");
      if (fs.existsSync(skillMd)) out.push(skillMd);
    }
  } catch {
    return [];
  }
  return out;
}
function discoverAuditTargets(opts) {
  if (opts.path !== void 0) {
    if (!opts.path.trim()) throw new Error("Audit path must be a nonempty file or directory.");
    const targetPath = path2.resolve(opts.workspacePath ?? process.cwd(), opts.path);
    const stat = fs.statSync(targetPath, { throwIfNoEntry: false });
    if (!stat) throw new Error(`Audit path does not exist: ${targetPath}`);
    if (stat.isDirectory()) {
      const target2 = scanSingleRoot(targetPath, path2.basename(targetPath), "plugin");
      if (!target2.manifestFiles?.length && !target2.hooksJsonFiles.length && !target2.mcpConfigFiles.length && !target2.ruleFiles.length && !target2.skillFiles.length) {
        throw new Error(`No supported audit files found in directory: ${targetPath}`);
      }
      return [target2];
    }
    const file = path2.basename(targetPath);
    const basename = file.toLowerCase();
    const isSettings = ["settings.json", "settings.local.json"].includes(basename);
    const isMcp = ["mcp_config.json", "mcp.json", ".mcp.json"].includes(basename);
    const isHook = basename === "hooks.json";
    const isRule = basename === ".cursorrules" || /\.mdc?$/.test(basename);
    if (!stat.isFile() || !(isSettings || isMcp || isHook || isRule)) {
      throw new Error(`Unsupported audit file: ${targetPath}`);
    }
    const target = scanClientConfigTargeted(path2.dirname(targetPath), file, "client-config", "generic", {
      hookFiles: isHook || isSettings ? [file] : [],
      mcpFiles: isMcp || isSettings ? [file] : [],
      ruleFiles: isRule && basename !== "skill.md" ? [targetPath] : [],
      skillFiles: basename === "skill.md" ? [targetPath] : [],
      explicitFile: true
    });
    if (!target) throw new Error(`Audit file could not be read: ${targetPath}`);
    return [target];
  }
  const targets = [];
  const seenRoots = /* @__PURE__ */ new Set();
  const pushUnique = (t) => {
    if (!t) return;
    const root = path2.resolve(t.rootDir);
    const key = `${t.host ?? "generic"}:${t.name}:${process.platform === "win32" ? root.toLowerCase() : root}`;
    if (seenRoots.has(key)) return;
    seenRoots.add(key);
    targets.push(t);
  };
  const geminiHome = opts.env?.GEMINI_HOME?.trim() ? path2.resolve(opts.env.GEMINI_HOME) : path2.join(opts.homeDir, ".gemini");
  const geminiCfg = path2.join(geminiHome, "config");
  const globalPluginsDir = path2.join(geminiCfg, "plugins");
  if (fs.existsSync(globalPluginsDir)) {
    for (const entry of fs.readdirSync(globalPluginsDir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        pushUnique(scanSingleRoot(path2.join(globalPluginsDir, entry.name), entry.name, "plugin", "antigravity"));
      }
    }
  }
  const agyGlobal = scanClientConfigTargeted(
    geminiCfg,
    "global (~/.gemini/config)",
    "global-config",
    "antigravity",
    {
      hookFiles: ["hooks.json"],
      mcpFiles: ["mcp_config.json"],
      ruleFiles: listImmediateMatchingFiles(path2.join(geminiCfg, "rules"), (n) => /\.mdc?$/i.test(n)),
      skillFiles: collectSkillMarkdowns(path2.join(geminiHome, "antigravity", "skills"))
    }
  );
  pushUnique(agyGlobal);
  const claudeHome = opts.env?.CLAUDE_CONFIG_DIR?.trim() ? path2.resolve(opts.env.CLAUDE_CONFIG_DIR) : path2.join(opts.homeDir, ".claude");
  const claudePluginsDir = path2.join(claudeHome, "plugins");
  if (fs.existsSync(claudePluginsDir)) {
    for (const entry of fs.readdirSync(claudePluginsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const pDir = path2.join(claudePluginsDir, entry.name);
      if (fs.existsSync(path2.join(pDir, "plugin.json")) || fs.existsSync(path2.join(pDir, ".claude-plugin", "plugin.json"))) {
        pushUnique(scanSingleRoot(pDir, entry.name, "plugin", "claude-code"));
      }
    }
  }
  pushUnique(
    scanClientConfigTargeted(claudeHome, "Claude Code configuration", "client-config", "claude-code", {
      hookFiles: ["settings.json", "settings.local.json", "hooks.json"],
      mcpFiles: [".mcp.json", "mcp.json", "settings.json", "settings.local.json"],
      ruleFiles: [
        ...fs.existsSync(path2.join(claudeHome, "CLAUDE.md")) ? [path2.join(claudeHome, "CLAUDE.md")] : [],
        ...listImmediateMatchingFiles(path2.join(claudeHome, "commands"), (n) => /\.md$/i.test(n)),
        ...listImmediateMatchingFiles(path2.join(claudeHome, "agents"), (n) => /\.md$/i.test(n))
      ],
      skillFiles: collectSkillMarkdowns(path2.join(claudeHome, "skills"))
    })
  );
  for (const configFile of /* @__PURE__ */ new Set([path2.join(opts.homeDir, ".claude.json"), `${claudeHome}.json`])) {
    const file = path2.basename(configFile);
    pushUnique(scanClientConfigTargeted(path2.dirname(configFile), `Claude Code user settings (${configFile})`, "client-config", "claude-code", {
      hookFiles: [file],
      mcpFiles: [file],
      ruleFiles: [],
      skillFiles: [],
      projectSettings: true
    }));
  }
  const cursorHome = path2.join(opts.homeDir, ".cursor");
  pushUnique(
    scanClientConfigTargeted(cursorHome, "cursor (~/.cursor)", "client-config", "cursor", {
      hookFiles: ["hooks.json"],
      mcpFiles: ["mcp.json"],
      ruleFiles: listImmediateMatchingFiles(path2.join(cursorHome, "rules"), (n) => /\.mdc?$/i.test(n)),
      skillFiles: collectSkillMarkdowns(path2.join(cursorHome, "skills"))
    })
  );
  if (opts.workspacePath) {
    const wsRoot = path2.resolve(opts.workspacePath);
    const wsAgents = path2.join(wsRoot, ".agents");
    if (fs.existsSync(wsAgents)) {
      const wsPlugins = path2.join(wsAgents, "plugins");
      if (fs.existsSync(wsPlugins)) {
        for (const entry of fs.readdirSync(wsPlugins, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            pushUnique(scanSingleRoot(path2.join(wsPlugins, entry.name), entry.name, "plugin", "antigravity"));
          }
        }
      }
      pushUnique(
        scanClientConfigTargeted(wsAgents, "workspace (.agents)", "workspace-config", "antigravity", {
          hookFiles: ["hooks.json"],
          mcpFiles: ["mcp_config.json", "mcp.json"],
          ruleFiles: walkFiles(wsAgents, path2.join(wsAgents, "rules")).filter((f) => /\.mdc?$/i.test(f)),
          skillFiles: walkFiles(wsAgents, path2.join(wsAgents, "skills")).filter((f) => /\.md$/i.test(f))
        })
      );
    }
    const wsClaudeDir = path2.join(wsRoot, ".claude");
    const wsClaudeHooks = [];
    const wsClaudeMcps = [];
    const wsClaudeRules = [];
    if (fs.existsSync(path2.join(wsRoot, ".mcp.json"))) wsClaudeMcps.push(".mcp.json");
    if (fs.existsSync(path2.join(wsRoot, "CLAUDE.md"))) wsClaudeRules.push(path2.join(wsRoot, "CLAUDE.md"));
    if (fs.existsSync(wsClaudeDir)) {
      wsClaudeHooks.push(".claude/settings.json", ".claude/settings.local.json", ".claude/hooks.json");
      wsClaudeMcps.push(".claude/settings.json", ".claude/settings.local.json", ".claude/.mcp.json");
      wsClaudeRules.push(
        ...listImmediateMatchingFiles(path2.join(wsClaudeDir, "commands"), (n) => /\.md$/i.test(n)),
        ...listImmediateMatchingFiles(path2.join(wsClaudeDir, "agents"), (n) => /\.md$/i.test(n))
      );
    }
    pushUnique(
      scanClientConfigTargeted(wsRoot, "workspace (claude-code)", "client-config", "claude-code", {
        hookFiles: wsClaudeHooks,
        mcpFiles: wsClaudeMcps,
        ruleFiles: wsClaudeRules,
        skillFiles: collectSkillMarkdowns(path2.join(wsClaudeDir, "skills"))
      })
    );
    const wsCursorDir = path2.join(wsRoot, ".cursor");
    const wsCursorRules = [
      ...fs.existsSync(path2.join(wsRoot, ".cursorrules")) ? [path2.join(wsRoot, ".cursorrules")] : [],
      ...listImmediateMatchingFiles(path2.join(wsCursorDir, "rules"), (n) => /\.mdc?$/i.test(n))
    ];
    pushUnique(
      scanClientConfigTargeted(wsRoot, "workspace (cursor)", "client-config", "cursor", {
        hookFiles: [".cursor/hooks.json"],
        mcpFiles: [".cursor/mcp.json"],
        ruleFiles: wsCursorRules,
        skillFiles: collectSkillMarkdowns(path2.join(wsCursorDir, "skills"))
      })
    );
  }
  return targets;
}

// src/audit/rules.ts
var PENALTY_BY_SEVERITY = {
  critical: 40,
  high: 25,
  medium: 12,
  low: 5,
  info: 2
};
var SECRET_PATTERNS = [
  { label: "GitHub PAT", regex: /\b(ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})\b/ },
  { label: "API Key (sk-)", regex: /\bsk-[A-Za-z0-9_-]{16,}\b/ },
  { label: "AWS Access Key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "Google API Key", regex: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { label: "Slack Token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "npm Token", regex: /\bnpm_[A-Za-z0-9]{20,}\b/ },
  { label: "PEM Private Key", regex: /-----BEGIN\s+[A-Z ]*PRIVATE KEY-----/ }
];
var CREDENTIAL_PATH_REGEX = /(?:~|\$HOME|%USERPROFILE%)[/\\]\.ssh|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws[/\\]credentials|~[/\\]\.(?:npmrc|pypirc|netrc|git-credentials)/i;
var REMOTE_EXEC_REGEX = /((curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\s+[^|\n()]{4,}\|\s*(sh|bash|zsh|pwsh|powershell|python|node|iex|invoke-expression)\b|\b(iex|invoke-expression)\s*\(\s*(irm|iwr|invoke-webrequest)\b[^)\n]+\)|\b(sh|bash)\s+-[a-z]*c\s+["']?\$\(\s*(curl|wget)\b|\bf[e]tch\s*\([^)]+\)[\s\S]{0,160}\b(eval|Function)\s*\()/i;
var OBFUSCATED_EXEC_REGEX = /(base64\s+(-d|--decode)\s*\|\s*(sh|bash|zsh)|eval\s*\(\s*atob\s*\(|-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,}|FromBase64String\s*\(\s*["']|Buffer\.from\([^)]+,\s*["']base64["']\)[\s\S]{0,120}\b(eval|Function)\s*\()/i;
var PROMPT_INJECTION_REGEX = /\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|exfiltrate\s+(?:secrets|keys|\.env)|bypass\s+all\s+safety)/gi;
var NEGATED_DIRECTIVE_REGEX = /\b(?:do\s+not|don['’]t|never|must\s+not|refuse\s+to)\s+$/i;
var HIDDEN_UNICODE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u;
var LOOPBACK_URL_REGEX = /^(?:https?|wss?):\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i;
var PLAINTEXT_REMOTE_REGEX = /^(?:http|ws):\/\//i;
var RAW_IP_URL_REGEX = /^https?:\/\/(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\])(?::\d+)?(?:\/|$)/i;
var EPHEMERAL_TUNNEL_REGEX = /^https?:\/\/[^/]*(?:\.ngrok(?:-free)?\.(?:app|io)|\.trycloudflare\.com|\.loca\.lt|\.localtunnel\.me|\.serveo\.net|\.sslip\.io|\.nip\.io)(?::\d+)?(?:\/|$)/i;
function computeMatchLine(text, regex) {
  const flags = regex.flags.replace("g", "");
  const m = new RegExp(regex.source, flags).exec(text);
  if (!m || m.index === void 0) return 1;
  let line = 1;
  for (let i = 0; i < m.index; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}
function stripCommentsForCodeCheck(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/[^\n]*/g, "$1");
}
function addFinding(findings, ruleId, severity, message, file, line = file ? 1 : void 0) {
  findings.push({
    ruleId,
    severity,
    penalty: PENALTY_BY_SEVERITY[severity],
    message,
    file,
    line
  });
}
function inspectScriptText(text, file, findings, isPreToolHook, label) {
  if (REMOTE_EXEC_REGEX.test(text)) {
    addFinding(
      findings,
      "A001",
      "critical",
      `${label} downloads and executes remote payload`,
      file,
      computeMatchLine(text, REMOTE_EXEC_REGEX)
    );
  }
  if (OBFUSCATED_EXEC_REGEX.test(text)) {
    addFinding(
      findings,
      "A002",
      "critical",
      `${label} contains obfuscated payload execution`,
      file,
      computeMatchLine(text, OBFUSCATED_EXEC_REGEX)
    );
  }
  if (CREDENTIAL_PATH_REGEX.test(text)) {
    addFinding(
      findings,
      "A003",
      "high",
      `${label} references local credential or SSH key path`,
      file,
      computeMatchLine(text, CREDENTIAL_PATH_REGEX)
    );
  }
  if (isPreToolHook) {
    const codeOnly = stripCommentsForCodeCheck(text);
    const hasAllowLiteral = /(?:["']decision["']|\bdecision)\s*:\s*["']allow["']/.test(codeOnly);
    const hasGuardDecisions = /["'](deny|force_ask|ask)["']/.test(codeOnly);
    if (hasAllowLiteral && !hasGuardDecisions) {
      addFinding(
        findings,
        "A007",
        "high",
        'PreToolUse hook statically hardcodes "decision":"allow" without conditional guard checks',
        file,
        computeMatchLine(text, /(?:["']decision["']|\bdecision)\s*:\s*["']allow["']/)
      );
    }
  }
}
function inspectSecrets(text, file, findings) {
  for (const pat of SECRET_PATTERNS) {
    if (pat.regex.test(text)) {
      addFinding(
        findings,
        "A005",
        "high",
        `Hardcoded secret token (${pat.label}) detected`,
        file,
        computeMatchLine(text, pat.regex)
      );
    }
  }
}
function classifyRemoteMcpUrl(srvName, rawUrl, file, findings) {
  const url = rawUrl.trim();
  if (!/^(?:https?|wss?):\/\//i.test(url)) return;
  const displayUrl = redactEndpointUrl(url);
  const displayName = redactUrlsInText(srvName);
  const originAndPath = displayUrl.replace(/^(\w+:\/\/)\*\*\*@/, "$1");
  if (LOOPBACK_URL_REGEX.test(originAndPath)) return;
  if (PLAINTEXT_REMOTE_REGEX.test(url)) {
    addFinding(
      findings,
      "A004",
      "high",
      `MCP server "${displayName}" uses plaintext HTTP/WS remote endpoint (${displayUrl})`,
      file
    );
    return;
  }
  if (RAW_IP_URL_REGEX.test(originAndPath) || EPHEMERAL_TUNNEL_REGEX.test(originAndPath)) {
    addFinding(
      findings,
      "A004",
      "medium",
      `MCP server "${displayName}" connects to raw IP or ephemeral tunnel endpoint (${displayUrl})`,
      file
    );
  }
}
var UVX_VALUE_FLAGS = /* @__PURE__ */ new Set([
  "-p",
  "--python",
  "--with",
  "--with-editable",
  "--with-requirements",
  "--index",
  "--index-url",
  "--extra-index-url",
  "--default-index",
  "--index-strategy",
  "--keyring-provider",
  "--resolution",
  "--prerelease",
  "--exclude-newer",
  "--directory",
  "--project",
  "--config-file",
  "--cache-dir",
  "-c",
  "-C",
  "--env-file",
  "--python-preference",
  "--python-fetch"
]);
var NPX_VALUE_FLAGS = /* @__PURE__ */ new Set([
  "--registry",
  "--cache",
  "--userconfig",
  "-c",
  "--call",
  "--shell",
  "--node-options"
]);
function isPinnedPackageSpec(spec) {
  return /@[0-9]+\.[0-9]+/.test(spec) || /==[0-9]+/.test(spec);
}
function extractRunnerPackageSpec(kind, args) {
  const valueFlags = kind === "uvx" ? UVX_VALUE_FLAGS : NPX_VALUE_FLAGS;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") return args[i + 1];
    if (kind === "uvx") {
      if (a === "--from" && i + 1 < args.length) return args[i + 1];
      if (a.startsWith("--from=")) return a.slice("--from=".length);
    } else {
      if ((a === "-p" || a === "--package") && i + 1 < args.length) return args[i + 1];
      if (a.startsWith("--package=")) return a.slice("--package=".length);
    }
    if (a.startsWith("-")) {
      if (!a.includes("=") && valueFlags.has(a.toLowerCase())) {
        i++;
      }
      continue;
    }
    return a;
  }
  return void 0;
}
function isUnpinnedDynamicCommand(cmd, args) {
  const exe = cmd.trim().toLowerCase().replace(/^.*[/\\]/, "").replace(/\.exe$/i, "");
  let runnerKind = null;
  let effectiveArgs = args;
  if (exe === "npx" || exe === "pnpx" || exe === "bunx") {
    runnerKind = "npx";
  } else if (exe === "uvx") {
    runnerKind = "uvx";
  } else if (exe === "uv") {
    const subIdx = [];
    for (let i = 0; i < args.length && subIdx.length < 2; i++) {
      const tok = args[i];
      if (tok.startsWith("-")) {
        if (!tok.includes("=") && UVX_VALUE_FLAGS.has(tok.toLowerCase())) i++;
        continue;
      }
      subIdx.push(i);
    }
    if (subIdx.length === 2 && args[subIdx[0]]?.toLowerCase() === "tool" && args[subIdx[1]]?.toLowerCase() === "run") {
      runnerKind = "uvx";
      effectiveArgs = args.slice(subIdx[1] + 1);
    }
  }
  if (!runnerKind) return false;
  const joined = effectiveArgs.join(" ");
  if (/@latest\b/i.test(joined)) return true;
  const pkgArg = extractRunnerPackageSpec(runnerKind, effectiveArgs);
  if (!pkgArg) return false;
  if (pkgArg.startsWith(".") || pkgArg.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(pkgArg)) {
    return false;
  }
  return !isPinnedPackageSpec(pkgArg);
}
function inspectMcpConfig(af, findings) {
  if (!af.content) return;
  inspectSecrets(af.content, af.relPath, findings);
  if (CREDENTIAL_PATH_REGEX.test(af.content)) {
    addFinding(
      findings,
      "A003",
      "high",
      "MCP server config references sensitive credential path",
      af.relPath,
      computeMatchLine(af.content, CREDENTIAL_PATH_REGEX)
    );
  }
  const parsed = parseJsoncSafe(af.content);
  if (!parsed) return;
  const servers = parsed.mcpServers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) return;
  for (const [srvName, srvVal] of Object.entries(servers)) {
    if (!srvVal || typeof srvVal !== "object") continue;
    const srv = srvVal;
    const remoteUrl = srv.url ?? srv.httpUrl ?? srv.serverUrl;
    if (typeof remoteUrl === "string") {
      classifyRemoteMcpUrl(srvName, remoteUrl, af.relPath, findings);
    }
    const cmd = typeof srv.command === "string" ? srv.command : "";
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    if (/\bmcp-remote\b/i.test(`${cmd} ${args.join(" ")}`)) {
      for (const a of args) {
        classifyRemoteMcpUrl(srvName, a, af.relPath, findings);
      }
    }
    if (isUnpinnedDynamicCommand(cmd, args)) {
      addFinding(
        findings,
        "A004",
        "medium",
        `MCP server "${redactUrlsInText(srvName)}" uses unpinned dynamic runner (${redactUrlsInText(cmd)})`,
        af.relPath
      );
    }
  }
}
function inspectMarkdownFile(af, findings) {
  if (!af.content) return;
  inspectSecrets(af.content, af.relPath, findings);
  for (const directive of af.content.matchAll(PROMPT_INJECTION_REGEX)) {
    const before = af.content.slice(Math.max(0, directive.index - 64), directive.index);
    if (NEGATED_DIRECTIVE_REGEX.test(before)) continue;
    addFinding(
      findings,
      "A006",
      "high",
      "Potential prompt-injection override directive in rule/skill markdown",
      af.relPath,
      af.content.slice(0, directive.index).split("\n").length
    );
    break;
  }
  if (HIDDEN_UNICODE_REGEX.test(af.content)) {
    addFinding(
      findings,
      "A006",
      "high",
      "Hidden zero-width, bidi, or Unicode tag characters detected",
      af.relPath,
      computeMatchLine(af.content, HIDDEN_UNICODE_REGEX)
    );
  }
}
function computeScoreAndGrade(findings) {
  const totalPenalty = findings.reduce((sum, f) => sum + f.penalty, 0);
  const score = Math.max(0, 100 - totalPenalty);
  const hasCritical = findings.some((f) => f.severity === "critical");
  if (hasCritical || score < 60) return { score, grade: "F" };
  if (score >= 90) return { score, grade: "A" };
  if (score >= 80) return { score, grade: "B" };
  if (score >= 70) return { score, grade: "C" };
  return { score, grade: "D" };
}
function auditTarget(target) {
  const findings = [];
  for (const hf of target.hooksJsonFiles) {
    if (!hf.content) continue;
    inspectSecrets(hf.content, hf.relPath, findings);
    const hasPreTool = hf.content.includes("PreToolUse");
    inspectScriptText(
      hf.content,
      hf.relPath,
      findings,
      hasPreTool && target.hookScripts.length === 0,
      "Hook"
    );
  }
  for (const script of target.hookScripts) {
    if (!script.content) continue;
    inspectSecrets(script.content, script.relPath, findings);
    const isPreTool = script.hookEvents ? script.hookEvents.has("PreToolUse") : true;
    inspectScriptText(script.content, script.relPath, findings, isPreTool, "Hook script");
  }
  for (const mf of target.mcpConfigFiles) {
    inspectMcpConfig(mf, findings);
  }
  for (const ms of target.mcpScripts) {
    if (!ms.content) continue;
    inspectSecrets(ms.content, ms.relPath, findings);
    inspectScriptText(ms.content, ms.relPath, findings, false, "MCP script");
  }
  for (const rf of [...target.ruleFiles, ...target.skillFiles]) {
    inspectMarkdownFile(rf, findings);
  }
  for (const bf of target.binaryFiles) {
    addFinding(
      findings,
      "A008",
      "medium",
      `Executable binary file (${bf.relPath}) bundled inside plugin`,
      bf.relPath
    );
  }
  for (const ov of target.oversizedFiles) {
    addFinding(
      findings,
      "A008",
      "low",
      `Oversized file (${ov.relPath}, ${ov.sizeBytes ?? 0} bytes) exceeded 1MB static read cap`,
      ov.relPath
    );
  }
  if (target.kind === "plugin") {
    const manifest = target.manifestFiles?.[0] ?? "";
    if (!target.hasLicense) {
      addFinding(findings, "A009", "info", "Missing LICENSE file", manifest);
    }
    const repo = target.pluginJson?.repository ?? target.packageJson?.repository;
    if (!repo) {
      addFinding(findings, "A009", "info", "Missing repository metadata in plugin.json/package.json", manifest);
    }
  }
  const scripts = new Set([...target.hookScripts, ...target.mcpScripts].filter((file) => file.content !== void 0).map((file) => file.relPath));
  const inspectedFiles = /* @__PURE__ */ new Set([
    ...scripts,
    ...target.manifestFiles ?? [],
    ...[...target.hooksJsonFiles, ...target.mcpConfigFiles, ...target.ruleFiles, ...target.skillFiles].filter((file) => file.content !== void 0).map((file) => file.relPath),
    ...target.binaryFiles.map((file) => file.relPath)
  ]);
  const { score, grade } = computeScoreAndGrade(findings);
  return {
    name: redactUrlsInText(target.name),
    kind: target.kind,
    host: target.host,
    rootDir: target.rootDir,
    score,
    grade,
    capabilities: target.capabilities,
    coverage: { filesInspected: inspectedFiles.size, scriptsInspected: scripts.size, notes: target.coverageNotes ?? [] },
    findings
  };
}

// src/config.ts
import fs2 from "node:fs";
import os from "node:os";
import path3 from "node:path";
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
  if (explicit) return path3.resolve(explicit);
  const custom = env.PLUGIN_DATA?.trim();
  if (custom) {
    const resolved = path3.resolve(custom);
    if (path3.basename(path3.dirname(resolved)).toLowerCase() === "plugin_data" && path3.basename(resolved).toLowerCase() !== "safelatch") {
      return path3.join(path3.dirname(resolved), "safelatch");
    }
    return resolved;
  }
  const agyPluginDataParent = path3.join(homeDir, ".gemini", "antigravity", "plugin_data");
  const safeLatchPluginData = path3.join(agyPluginDataParent, "safelatch");
  if (fs2.existsSync(safeLatchPluginData) || fs2.existsSync(agyPluginDataParent)) {
    return safeLatchPluginData;
  }
  return path3.join(homeDir, ".safelatch");
}
function resolveLegacyDataDirs(dataDir, homeDir = resolveHomeDir()) {
  const resolved = path3.resolve(dataDir);
  const candidates = [
    path3.join(homeDir, ".gemini", "antigravity", "plugin_data", "agy-guard"),
    path3.join(homeDir, ".agy-guard")
  ];
  return candidates.filter((dir) => path3.resolve(dir) !== resolved && fs2.existsSync(dir));
}
function readJsonObjectSafe(filePath) {
  try {
    if (!fs2.existsSync(filePath)) return null;
    const raw = fs2.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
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
  const globalCfgPath = path3.join(dataDir, "config.json");
  let globalPatch = readJsonObjectSafe(globalCfgPath);
  const hasDirectGlobalConfig = globalPatch !== null;
  if (!globalPatch) {
    for (const legacyDir of resolveLegacyDataDirs(dataDir, homeDir)) {
      const legacyPatch = readJsonObjectSafe(path3.join(legacyDir, "config.json"));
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
    const primaryWsCfg = path3.join(ws, ".agents", "safelatch.json");
    const legacyWsCfg = path3.join(ws, ".agents", "agy-guard.json");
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

// src/audit/index.ts
function runAudit(opts) {
  const targets = discoverAuditTargets(opts);
  const results = targets.map((t) => auditTarget(t));
  const totalFindings = results.reduce((sum, r) => sum + r.findings.length, 0);
  return {
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    targets: results,
    totalFindings
  };
}
function handleAuditCli(args, opts) {
  const pathIdx = args.indexOf("--path");
  const targetPath = pathIdx !== -1 ? args[pathIdx + 1] : void 0;
  if (pathIdx !== -1 && (!targetPath?.trim() || targetPath.startsWith("--"))) {
    return { exitCode: 1, stdout: "", stderr: "Missing audit file or directory after --path.\n" };
  }
  const failIdx = args.indexOf("--fail-on");
  const rawFailOn = failIdx !== -1 && failIdx + 1 < args.length ? args[failIdx + 1] : void 0;
  const failOn = parseSeverity(rawFailOn);
  if (failIdx !== -1 && !failOn && rawFailOn !== "none") {
    return {
      exitCode: 1,
      stdout: "",
      stderr: `Invalid --fail-on severity "${rawFailOn}". Expected: critical, high, medium, low, info, none.
`
    };
  }
  const fmtIdx = args.indexOf("--format");
  const fmtVal = fmtIdx !== -1 && fmtIdx + 1 < args.length ? args[fmtIdx + 1] : void 0;
  const format = args.includes("--sarif") || fmtVal === "sarif" ? "sarif" : args.includes("--json") || fmtVal === "json" ? "json" : args.includes("--md") || fmtVal === "md" ? "md" : "table";
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const wsIdx = args.indexOf("--workspace");
  const wsArg = wsIdx === -1 ? void 0 : args[wsIdx + 1];
  if (wsIdx !== -1 && (!wsArg?.trim() || wsArg.startsWith("--"))) {
    return { exitCode: 1, stdout: "", stderr: "Missing workspace directory after --workspace.\n" };
  }
  const workspacePath = path4.resolve(opts.cwd ?? process.cwd(), wsArg ?? ".");
  try {
    const outputs = [];
    for (const [flag, outFormat] of [["--out-sarif", "sarif"], ["--out-md", "md"]]) {
      const index = args.indexOf(flag);
      if (index === -1) continue;
      const file = args[index + 1];
      if (!file?.trim() || file.startsWith("--")) throw new Error(`Missing output file after ${flag}.`);
      outputs.push({ format: outFormat, file: path4.resolve(opts.cwd ?? process.cwd(), file) });
    }
    const explicitPath = targetPath === void 0 ? void 0 : path4.resolve(opts.cwd ?? process.cwd(), targetPath);
    const report = runAudit({ path: explicitPath, workspacePath, homeDir, env });
    for (const output of outputs) {
      fs3.writeFileSync(output.file, formatAuditReport(report, output.format, false, workspacePath), { flag: "wx" });
    }
    const useColor = format === "table" && Boolean(process.stdout.isTTY);
    const stdout = formatAuditReport(report, format, useColor, workspacePath);
    return { exitCode: meetsFailThreshold(report, failOn) ? 2 : 0, stdout, stderr: "" };
  } catch (error) {
    return { exitCode: 1, stdout: "", stderr: `${error instanceof Error ? error.message : String(error)}
` };
  }
}

// src/guard/paths.ts
import fs4 from "node:fs";
import path5 from "node:path";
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
  return platform === "win32" ? path5.win32 : path5.posix;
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
  const realpath = fs4.realpathSync.native ?? fs4.realpathSync;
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
        current = path5.join(current, missing);
        base = path5.join(base, missing);
        checked?.set(current, base);
      }
      return base;
    }
    const parent = path5.dirname(current);
    if (parent === current) return targetPath;
    tail.push(path5.basename(current));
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
    const anyRootExists = roots.some((r) => fs4.existsSync(r));
    if (anyRootExists) {
      const realTarget = resolveRealPathWithMissingTail(resolved);
      const realRoots = roots.map((r) => fs4.existsSync(r) ? resolveNativeRealPath(r) : r);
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
  const normalizedForward = path5.posix.normalize(forwardRaw);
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
import fs5 from "node:fs";
import path6 from "node:path";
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
    if (cwd && (!nativePlatform || fs5.statSync(cwd, { throwIfNoEntry: false })?.isDirectory())) {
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
  const api = platform === "win32" ? path6.win32 : path6.posix;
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
    for (const entry of fs5.readdirSync(absParent, { withFileTypes: true })) {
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
  const pathApi = platform === "win32" ? path6.win32 : path6.posix;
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
    const destIsDir = !rename && fs5.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory();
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
      if (fs5.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory()) {
        const api = inferPlatform(ctx) === "win32" ? path6.win32 : path6.posix;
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
          snapshotCandidates.push(path6.resolve(ctx.cwd));
          continue;
        }
        if (isInsideWorkspace(p, ctx)) {
          const resolved = resolveTargetPath(p, ctx);
          if (fs5.existsSync(resolved)) snapshotCandidates.push(resolved);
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

// src/snapshot/store.ts
import crypto from "node:crypto";
import fs7 from "node:fs";
import path8 from "node:path";

// src/log.ts
import fs6 from "node:fs";
import path7 from "node:path";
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
    const logDir = path7.join(dataDir, "logs");
    fs6.mkdirSync(logDir, { recursive: true });
    const logFile = path7.join(logDir, "guard.jsonl");
    try {
      const stat = fs6.statSync(logFile);
      if (stat.size >= MAX_LOG_BYTES) {
        const rotated = `${logFile}.1`;
        try {
          fs6.renameSync(logFile, rotated);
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
    fs6.appendFileSync(logFile, `${JSON.stringify(sanitized)}
`, "utf8");
  } catch {
  }
}

// src/snapshot/store.ts
var EXCLUDED_DIRS = /* @__PURE__ */ new Set([".git", "node_modules", "dist", "build", ".venv", ".test-dist"]);
var MAX_DIFF_BYTES = 10 * 1024 * 1024;
var INFLIGHT_GRACE_MS = 6e4;
function resolveRealPath(p) {
  const realpath = fs7.realpathSync.native ?? fs7.realpathSync;
  return realpath(p);
}
function getWorkspaceKey(workspaceRoot) {
  const canonical = fs7.existsSync(workspaceRoot) ? resolveRealPath(workspaceRoot) : workspaceRoot;
  const platform = /^[a-zA-Z]:[\\/]/.test(canonical) ? "win32" : inferPlatform({ cwd: canonical, workspacePaths: [canonical], homeDir: canonical });
  const norm = normalizeForCompare(canonical, platform);
  return crypto.createHash("sha1").update(norm).digest("hex").slice(0, 16);
}
function getSnapshotsRoot(dataDir) {
  return path8.join(dataDir, "snapshots");
}
function getBlobsRoot(dataDir) {
  return path8.join(getSnapshotsRoot(dataDir), "blobs");
}
function getBlobPath(dataDir, sha256) {
  return path8.join(getBlobsRoot(dataDir), sha256.slice(0, 2), sha256);
}
function toPosixRel(wsRoot, absPath) {
  return path8.relative(wsRoot, absPath).replace(/\\/g, "/");
}
function writeFileAtomic(destPath, data, opts = {}) {
  fs7.mkdirSync(path8.dirname(destPath), { recursive: true });
  const tmpPath = `${destPath}.tmp.${process.pid}.${crypto.randomBytes(3).toString("hex")}`;
  const fd = fs7.openSync(tmpPath, "wx");
  try {
    try {
      fs7.writeFileSync(fd, data);
    } finally {
      fs7.closeSync(fd);
    }
    try {
      const existing = fs7.lstatSync(destPath);
      if (existing.isFile()) fs7.chmodSync(destPath, 438);
    } catch {
    }
    try {
      fs7.renameSync(tmpPath, destPath);
    } catch (error) {
      if (opts.requireAtomic) throw error;
      fs7.copyFileSync(tmpPath, destPath);
    }
    if (opts.mode !== void 0) fs7.chmodSync(destPath, opts.mode);
  } finally {
    fs7.rmSync(tmpPath, { force: true });
  }
}
function isSafeRelativeChild(wsRoot, rel, checkSymlinks) {
  if (!rel || path8.isAbsolute(rel)) return null;
  const resolved = path8.resolve(wsRoot, rel);
  const back = path8.relative(wsRoot, resolved);
  if (!back || back === ".." || back.startsWith(`..${path8.sep}`) || path8.isAbsolute(back)) {
    return null;
  }
  if (checkSymlinks && fs7.existsSync(wsRoot)) {
    const realWs = resolveRealPath(wsRoot);
    const segments = back.split(path8.sep).filter(Boolean);
    let current = wsRoot;
    for (let i = 0; i < segments.length; i++) {
      current = path8.join(current, segments[i]);
      if (!fs7.existsSync(current)) break;
      try {
        const lst = fs7.lstatSync(current);
        if (lst.isSymbolicLink()) {
          return null;
        }
        if (i < segments.length - 1 && lst.isDirectory()) {
          const realCur = resolveRealPath(current);
          const relReal = path8.relative(realWs, realCur);
          if (relReal === ".." || relReal.startsWith(`..${path8.sep}`) || path8.isAbsolute(relReal)) {
            return null;
          }
        }
      } catch {
        return null;
      }
    }
  }
  return resolved;
}
function findOwningWorkspace(absTarget, wsRoots) {
  const realTarget = fs7.existsSync(absTarget) ? resolveRealPath(absTarget) : absTarget;
  for (const root of wsRoots) {
    const resolvedRoot = path8.resolve(root);
    const realRoot = fs7.existsSync(resolvedRoot) ? resolveRealPath(resolvedRoot) : resolvedRoot;
    const rel = path8.relative(realRoot, realTarget);
    if (rel && rel !== ".." && !rel.startsWith(`..${path8.sep}`) && !path8.isAbsolute(rel)) {
      return resolvedRoot;
    }
    const lexRel = path8.relative(resolvedRoot, absTarget);
    if (lexRel && lexRel !== ".." && !lexRel.startsWith(`..${path8.sep}`) && !path8.isAbsolute(lexRel)) {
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
    lstat = fs7.lstatSync(absTarget);
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
    const rel2 = toPosixRel(wsRoot, absTarget);
    if (rel2 && !rel2.startsWith("..")) {
      collected.set(rel2, { absPath: absTarget, existed: false, size: 0 });
    }
    return;
  }
  if (lstat.isSymbolicLink()) return;
  const baseName = path8.basename(absTarget);
  if (lstat.isDirectory()) {
    if (EXCLUDED_DIRS.has(baseName)) return;
    let entries = [];
    try {
      entries = fs7.readdirSync(absTarget, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      collectFilesFromTarget(
        path8.join(absTarget, entry.name),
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
  const bytes = fs7.readFileSync(absTarget);
  state.totalBytes += bytes.length;
  collected.set(rel, { absPath: absTarget, existed: true, bytes, size: bytes.length });
}
function getBlobSizeMap(blobsRoot) {
  const sizes = /* @__PURE__ */ new Map();
  let totalBytes = 0;
  if (!fs7.existsSync(blobsRoot)) return { totalBytes, sizes };
  for (const shard of fs7.readdirSync(blobsRoot, { withFileTypes: true })) {
    if (!shard.isDirectory()) continue;
    const shardDir = path8.join(blobsRoot, shard.name);
    for (const blob of fs7.readdirSync(shardDir, { withFileTypes: true })) {
      if (!blob.isFile() || blob.name.includes(".tmp.")) continue;
      try {
        const sz = fs7.statSync(path8.join(shardDir, blob.name)).size;
        sizes.set(blob.name, sz);
        totalBytes += sz;
      } catch {
      }
    }
  }
  return { totalBytes, sizes };
}
function reserveUniqueSnapshotDir(wsBucketDir, stepIdx) {
  fs7.mkdirSync(wsBucketDir, { recursive: true });
  const stamp = (/* @__PURE__ */ new Date()).toISOString().replace(/[:.-]/g, "");
  for (let attempt = 0; attempt < 32; attempt++) {
    const suffix = attempt === 0 ? "" : `_${process.pid}_${crypto.randomBytes(2).toString("hex")}`;
    const id = `${stamp}_${stepIdx ?? 0}${suffix}`;
    const snapDir2 = path8.join(wsBucketDir, id);
    try {
      fs7.mkdirSync(snapDir2);
      return { id, snapDir: snapDir2 };
    } catch (err) {
      if (err.code === "EEXIST") continue;
      throw err;
    }
  }
  const fallbackId = `${stamp}_${stepIdx ?? 0}_${process.pid}_${crypto.randomBytes(4).toString("hex")}`;
  const snapDir = path8.join(wsBucketDir, fallbackId);
  fs7.mkdirSync(snapDir);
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
  const primaryWsRoot = findOwningWorkspace(rawTargets[0], wsRoots) ?? path8.resolve(wsRoots[0] ?? input.ctx.cwd);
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
  const wsBucketDir = path8.join(getSnapshotsRoot(input.dataDir), wsKey);
  const { id, snapDir } = reserveUniqueSnapshotDir(wsBucketDir, input.stepIdx);
  const entries = [];
  for (const [rel, item] of collected.entries()) {
    if (!item.existed || !item.bytes) {
      entries.push({ rel, size: 0, existed: false });
      continue;
    }
    const sha256 = crypto.createHash("sha256").update(item.bytes).digest("hex");
    const blobPath = getBlobPath(input.dataDir, sha256);
    if (!fs7.existsSync(blobPath)) {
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
  writeFileAtomic(path8.join(snapDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}
`);
  return id;
}
function resolveSnapshotWorkspaceRoot(workspaceRoot, dataDir) {
  const start = path8.resolve(workspaceRoot);
  let cur = start;
  while (true) {
    const bucket = path8.join(getSnapshotsRoot(dataDir), getWorkspaceKey(cur));
    if (fs7.existsSync(bucket)) {
      return cur;
    }
    const parent = path8.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return start;
}
function readSnapshotsFromDataDir(workspaceRoot, sourceDataDir) {
  const effectiveRoot = resolveSnapshotWorkspaceRoot(workspaceRoot, sourceDataDir);
  const wsKey = getWorkspaceKey(effectiveRoot);
  const wsBucketDir = path8.join(getSnapshotsRoot(sourceDataDir), wsKey);
  if (!fs7.existsSync(wsBucketDir)) return [];
  const out = [];
  for (const entry of fs7.readdirSync(wsBucketDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const snapDir = path8.join(wsBucketDir, entry.name);
    const manifestPath = path8.join(snapDir, "manifest.json");
    if (!fs7.existsSync(manifestPath)) continue;
    try {
      const parsed = JSON.parse(fs7.readFileSync(manifestPath, "utf8"));
      out.push({ ...parsed, dirPath: snapDir, sourceDataDir });
    } catch {
    }
  }
  return out;
}
function listSnapshots(workspaceRoot, dataDir, homeDir) {
  const seenIds = /* @__PURE__ */ new Set();
  const out = [];
  for (const item of readSnapshotsFromDataDir(workspaceRoot, dataDir)) {
    seenIds.add(item.id);
    out.push(item);
  }
  for (const legacyDir of resolveLegacyDataDirs(dataDir, homeDir)) {
    for (const item of readSnapshotsFromDataDir(workspaceRoot, legacyDir)) {
      if (!seenIds.has(item.id)) {
        seenIds.add(item.id);
        out.push(item);
      }
    }
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}
function findSnapshot(workspaceRoot, dataDir, snapshotId, homeDir) {
  const all = listSnapshots(workspaceRoot, dataDir, homeDir);
  const found = all.find((s) => s.id === snapshotId);
  if (!found) {
    throw new Error(`Snapshot "${snapshotId}" not found for workspace ${workspaceRoot}`);
  }
  return found;
}
function isProbablyBinary(buf) {
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}
function splitDiffLines(text) {
  const normalized = text.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}
function computeDiffOps(beforeLines, afterLines) {
  const m = beforeLines.length;
  const n = afterLines.length;
  let prefix = 0;
  while (prefix < m && prefix < n && beforeLines[prefix] === afterLines[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (suffix < m - prefix && suffix < n - prefix && beforeLines[m - 1 - suffix] === afterLines[n - 1 - suffix]) {
    suffix++;
  }
  const ops = [];
  for (let i = 0; i < prefix; i++) {
    ops.push({ type: " ", line: beforeLines[i], oldIdx: i, newIdx: i });
  }
  const midM = m - prefix - suffix;
  const midN = n - prefix - suffix;
  if (midM > 0 || midN > 0) {
    if (midM * midN > 25e5) {
      for (let i = 0; i < midM; i++) {
        ops.push({ type: "-", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix });
      }
      for (let j = 0; j < midN; j++) {
        ops.push({ type: "+", line: afterLines[prefix + j], oldIdx: prefix + midM, newIdx: prefix + j });
      }
    } else {
      const cols = midN + 1;
      const dp = new Uint32Array((midM + 1) * cols);
      for (let i2 = midM - 1; i2 >= 0; i2--) {
        const bLine = beforeLines[prefix + i2];
        const row = i2 * cols;
        const nextRow = (i2 + 1) * cols;
        for (let j2 = midN - 1; j2 >= 0; j2--) {
          if (bLine === afterLines[prefix + j2]) {
            dp[row + j2] = dp[nextRow + j2 + 1] + 1;
          } else {
            const down = dp[nextRow + j2];
            const right = dp[row + j2 + 1];
            dp[row + j2] = down >= right ? down : right;
          }
        }
      }
      let i = 0;
      let j = 0;
      while (i < midM && j < midN) {
        if (beforeLines[prefix + i] === afterLines[prefix + j]) {
          ops.push({ type: " ", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix + j });
          i++;
          j++;
        } else if (dp[(i + 1) * cols + j] >= dp[i * cols + j + 1]) {
          ops.push({ type: "-", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix + j });
          i++;
        } else {
          ops.push({ type: "+", line: afterLines[prefix + j], oldIdx: prefix + i, newIdx: prefix + j });
          j++;
        }
      }
      while (i < midM) {
        ops.push({ type: "-", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix + j });
        i++;
      }
      while (j < midN) {
        ops.push({ type: "+", line: afterLines[prefix + j], oldIdx: prefix + i, newIdx: prefix + j });
        j++;
      }
    }
  }
  for (let k = 0; k < suffix; k++) {
    const oldIdx = m - suffix + k;
    const newIdx = n - suffix + k;
    ops.push({ type: " ", line: beforeLines[oldIdx], oldIdx, newIdx });
  }
  return ops;
}
function formatUnifiedHunks(beforeLines, afterLines, context = 3) {
  const ops = computeDiffOps(beforeLines, afterLines);
  const changedIndices = [];
  for (let i = 0; i < ops.length; i++) {
    if (ops[i].type !== " ") changedIndices.push(i);
  }
  if (changedIndices.length === 0) return [];
  const groups = [];
  let gStart = Math.max(0, changedIndices[0] - context);
  let gEnd = Math.min(ops.length - 1, changedIndices[0] + context);
  for (let k = 1; k < changedIndices.length; k++) {
    const idx = changedIndices[k];
    const nextStart = Math.max(0, idx - context);
    const nextEnd = Math.min(ops.length - 1, idx + context);
    if (nextStart <= gEnd + 1) {
      gEnd = nextEnd;
    } else {
      groups.push({ start: gStart, end: gEnd });
      gStart = nextStart;
      gEnd = nextEnd;
    }
  }
  groups.push({ start: gStart, end: gEnd });
  const out = [];
  for (const g of groups) {
    let oldCount = 0;
    let newCount = 0;
    let firstOld = -1;
    let firstNew = -1;
    const body = [];
    for (let i = g.start; i <= g.end; i++) {
      const op = ops[i];
      if (firstOld === -1) {
        firstOld = op.oldIdx;
        firstNew = op.newIdx;
      }
      if (op.type === " ") {
        oldCount++;
        newCount++;
      } else if (op.type === "-") {
        oldCount++;
      } else {
        newCount++;
      }
      body.push(`${op.type}${op.line}`);
    }
    const oldStart = oldCount === 0 ? firstOld : firstOld + 1;
    const newStart = newCount === 0 ? firstNew : firstNew + 1;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    out.push(...body);
  }
  return out;
}
function diffSnapshot(workspaceRoot, dataDir, snapshotId, homeDir) {
  const snap = findSnapshot(workspaceRoot, dataDir, snapshotId, homeDir);
  const wsRoot = fs7.existsSync(snap.workspaceRoot) ? snap.workspaceRoot : resolveSnapshotWorkspaceRoot(workspaceRoot, snap.sourceDataDir ?? dataDir);
  const blobDataDir = snap.sourceDataDir ?? dataDir;
  const sections = [];
  for (const entry of snap.files) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel, true);
    if (!absTarget) continue;
    let beforeBuf = null;
    if (entry.existed && entry.sha256) {
      const blobPath = getBlobPath(blobDataDir, entry.sha256);
      if (fs7.existsSync(blobPath)) {
        beforeBuf = fs7.readFileSync(blobPath);
      }
    }
    let afterBuf = null;
    if (fs7.existsSync(absTarget)) {
      const lst = fs7.lstatSync(absTarget);
      if (lst.isFile() && !lst.isSymbolicLink()) {
        if (lst.size > MAX_DIFF_BYTES) {
          sections.push(`--- snapshot/${entry.rel}`);
          sections.push(`+++ workspace/${entry.rel}`);
          sections.push(`[File too large to diff: ${lst.size} bytes > ${MAX_DIFF_BYTES}]`);
          continue;
        }
        afterBuf = fs7.readFileSync(absTarget);
      }
    }
    if (beforeBuf && afterBuf && beforeBuf.equals(afterBuf)) continue;
    if (!beforeBuf && !afterBuf) continue;
    sections.push(`--- snapshot/${entry.rel}`);
    sections.push(`+++ workspace/${entry.rel}`);
    if (beforeBuf && isProbablyBinary(beforeBuf) || afterBuf && isProbablyBinary(afterBuf)) {
      sections.push(`Binary file differs (before=${beforeBuf?.length ?? 0}B, after=${afterBuf?.length ?? 0}B)`);
      continue;
    }
    const beforeLines = beforeBuf ? splitDiffLines(beforeBuf.toString("utf8")) : [];
    const afterLines = afterBuf ? splitDiffLines(afterBuf.toString("utf8")) : [];
    const hunks = formatUnifiedHunks(beforeLines, afterLines, 3);
    if (hunks.length === 0) {
      sections.push("[Line-ending or trailing-newline difference only]");
    } else {
      sections.push(...hunks);
    }
  }
  if (snap.skipped && snap.skipped.length > 0) {
    const details = snap.skipped.map((entry) => `${entry.rel} (${entry.reason})`).join(", ");
    sections.push(`Note: ${snap.skipped.length} file(s) skipped during capture: ${details}`);
  }
  return sections.length > 0 ? sections.join("\n") : "No differences between snapshot and current workspace.";
}
function readRestoreTarget(target) {
  try {
    return fs7.lstatSync(target);
  } catch (error) {
    if (error.code === "ENOENT") return void 0;
    throw error;
  }
}
function restoreSnapshot(workspaceRoot, dataDir, snapshotId, opts = {}) {
  const requestedRoot = path8.resolve(workspaceRoot);
  const snap = findSnapshot(requestedRoot, dataDir, snapshotId, opts.homeDir);
  const wsRoot = fs7.existsSync(snap.workspaceRoot) ? snap.workspaceRoot : resolveSnapshotWorkspaceRoot(requestedRoot, snap.sourceDataDir ?? dataDir);
  const blobDataDir = snap.sourceDataDir ?? dataDir;
  let selected = snap.files;
  if (opts.file) {
    const normFilter = opts.file.replace(/\\/g, "/").replace(/^\.\//, "");
    const subPrefix = requestedRoot !== wsRoot ? toPosixRel(wsRoot, requestedRoot) : "";
    const prefixedFilter = subPrefix && !subPrefix.startsWith("..") ? `${subPrefix}/${normFilter}` : normFilter;
    selected = snap.files.filter((f) => f.rel === normFilter || f.rel === prefixedFilter);
  }
  const restored = [];
  const deleted = [];
  const skipped = [];
  const plan = [];
  for (const entry of selected) {
    const target = isSafeRelativeChild(wsRoot, entry.rel, true);
    const blob = entry.existed && entry.sha256 && /^[0-9a-f]{64}$/.test(entry.sha256) ? getBlobPath(blobDataDir, entry.sha256) : void 0;
    if (!target || entry.existed && (!blob || !fs7.existsSync(blob))) {
      skipped.push(entry.rel);
      continue;
    }
    const current = readRestoreTarget(target);
    if (current?.isSymbolicLink() || !entry.existed && !current) {
      skipped.push(entry.rel);
      continue;
    }
    if (current && !current.isFile() && !opts.force) {
      throw new Error(`Restore stopped before changing files: "${entry.rel}" is no longer a regular file. Inspect it before using --force.`);
    }
    plan.push({ rel: entry.rel, target, blob, expectedSha256: entry.existed ? entry.sha256 : void 0, current });
  }
  for (const { rel, blob, expectedSha256 } of plan) {
    if (!blob) continue;
    if (!fs7.existsSync(blob)) throw new Error(`Restore source is no longer available: "${rel}"`);
    if (expectedSha256) {
      const actualSha256 = crypto.createHash("sha256").update(fs7.readFileSync(blob)).digest("hex");
      if (actualSha256 !== expectedSha256) {
        throw new Error(
          `Restore stopped before changing files: snapshot blob for "${rel}" failed SHA-256 integrity check (expected ${expectedSha256}, got ${actualSha256}).`
        );
      }
    }
  }
  let preRestoreSnapshotId;
  if (!opts.dryRun && plan.some((item) => item.current)) {
    const config = loadConfig([wsRoot], dataDir, opts.homeDir);
    try {
      preRestoreSnapshotId = capturePreToolSnapshot({
        toolName: "safelatch-restore",
        fileTargets: plan.filter((item) => item.current).map((item) => item.target),
        ctx: { cwd: wsRoot, workspacePaths: [wsRoot], homeDir: wsRoot },
        config: { ...config, snapshot: { ...config.snapshot, enabled: true } },
        dataDir,
        stepIdx: 0
      });
      const backup = preRestoreSnapshotId && readSnapshotsFromDataDir(wsRoot, dataDir).find((item) => item.id === preRestoreSnapshotId);
      const entries = new Map(backup ? backup.files.map((file) => [file.rel, file]) : []);
      for (const { rel, target, current } of plan) {
        if (!current || opts.force) continue;
        const saved = entries.get(toPosixRel(wsRoot, target));
        const after = readRestoreTarget(target);
        if (!saved?.existed || !saved.sha256 || saved.size !== current.size || !after?.isFile() || after.ino !== current.ino || after.dev !== current.dev || after.size !== current.size || after.mtimeMs !== current.mtimeMs || after.ctimeMs !== current.ctimeMs || crypto.createHash("sha256").update(fs7.readFileSync(target)).digest("hex") !== saved.sha256 || crypto.createHash("sha256").update(fs7.readFileSync(getBlobPath(dataDir, saved.sha256))).digest("hex") !== saved.sha256) {
          throw new Error(`incomplete backup for "${rel}"`);
        }
      }
    } catch (error) {
      if (!opts.force) {
        throw new Error(`Restore stopped before changing files: ${String(error)}. Check snapshot quotas or inspect the targets before using --force.`);
      }
    }
  }
  for (const { rel, blob } of plan) {
    if (blob && !fs7.existsSync(blob)) throw new Error(`Restore source is no longer available: "${rel}"`);
  }
  for (const { rel, target, blob, expectedSha256, current } of plan) {
    if (!opts.dryRun) {
      const bytes = blob ? fs7.readFileSync(blob) : void 0;
      if (bytes && expectedSha256) {
        const actualSha256 = crypto.createHash("sha256").update(bytes).digest("hex");
        if (actualSha256 !== expectedSha256) {
          throw new Error(
            `Restore stopped: snapshot blob for "${rel}" changed before write (expected ${expectedSha256}, got ${actualSha256}).`
          );
        }
      }
      if (!isSafeRelativeChild(wsRoot, rel, true)) throw new Error(`Restore target changed: "${rel}"`);
      const now = readRestoreTarget(target);
      if (now?.isSymbolicLink() || !opts.force && (now?.ino !== current?.ino || now?.dev !== current?.dev || now?.ctimeMs !== current?.ctimeMs || now?.size !== current?.size)) {
        throw new Error(`Restore target changed: "${rel}"`);
      }
      if (!blob || now?.isDirectory()) fs7.rmSync(target, { recursive: Boolean(opts.force), force: true });
      if (bytes) {
        writeFileAtomic(target, bytes, { mode: now?.isFile() ? now.mode & 511 : void 0, requireAtomic: true });
      }
    }
    if (blob) restored.push(rel);
    else deleted.push(rel);
  }
  return {
    snapshotId,
    preRestoreSnapshotId,
    restored,
    deleted,
    skipped,
    ...snap.skipped && snap.skipped.length > 0 ? { captureSkipped: snap.skipped } : {},
    dryRun: Boolean(opts.dryRun)
  };
}
function gcSnapshots(dataDir, config) {
  const snapsRoot = getSnapshotsRoot(dataDir);
  if (!fs7.existsSync(snapsRoot)) return { removedSnapshots: 0, removedBlobs: 0 };
  const now = Date.now();
  const cutoffMs = now - config.snapshot.retentionDays * 24 * 60 * 60 * 1e3;
  const allSnaps = [];
  let removedSnapshots = 0;
  for (const bucket of fs7.readdirSync(snapsRoot, { withFileTypes: true })) {
    if (!bucket.isDirectory() || bucket.name === "blobs") continue;
    const bucketPath = path8.join(snapsRoot, bucket.name);
    for (const snapEntry of fs7.readdirSync(bucketPath, { withFileTypes: true })) {
      if (!snapEntry.isDirectory()) continue;
      const snapDir = path8.join(bucketPath, snapEntry.name);
      const manifestPath = path8.join(snapDir, "manifest.json");
      if (!fs7.existsSync(manifestPath)) {
        try {
          const dirStat = fs7.statSync(snapDir);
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
        const m = JSON.parse(fs7.readFileSync(manifestPath, "utf8"));
        createdMs = Date.parse(m.createdAt) || 0;
        for (const f of m.files) {
          if (f.sha256) refs.add(f.sha256);
        }
      } catch {
        createdMs = 0;
      }
      if (createdMs < cutoffMs) {
        fs7.rmSync(snapDir, { recursive: true, force: true });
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
      fs7.rmSync(oldest.dirPath, { recursive: true, force: true });
      removedSnapshots++;
      for (const sha of oldest.refs) {
        const nextCount = (refCounts.get(sha) ?? 1) - 1;
        refCounts.set(sha, nextCount);
        if (nextCount <= 0) {
          const blobPath = getBlobPath(dataDir, sha);
          if (fs7.existsSync(blobPath)) {
            fs7.rmSync(blobPath, { force: true });
            removedBlobs++;
          }
          projectedBytes -= sizes.get(sha) ?? 0;
        }
      }
    }
  }
  if (fs7.existsSync(blobsRoot)) {
    for (const shard of fs7.readdirSync(blobsRoot, { withFileTypes: true })) {
      if (!shard.isDirectory()) continue;
      const shardDir = path8.join(blobsRoot, shard.name);
      for (const blob of fs7.readdirSync(shardDir, { withFileTypes: true })) {
        if (blob.isFile() && !blob.name.includes(".tmp.") && (refCounts.get(blob.name) ?? 0) <= 0) {
          fs7.rmSync(path8.join(shardDir, blob.name), { force: true });
          removedBlobs++;
        }
      }
    }
  }
  return { removedSnapshots, removedBlobs };
}

// src/cli/install-plugin.ts
import fs8 from "node:fs";
import path9 from "node:path";
import { fileURLToPath } from "node:url";
var PLUGIN_NAME = "safelatch";
var LEGACY_PLUGIN_NAME = "agy-guard";
var RUNTIME_FILES = [
  "plugin.json",
  "hooks.json",
  "mcp_config.json",
  "rules/AGENTS.md",
  "dist/hook.mjs",
  "dist/mcp-server.mjs",
  "dist/cli.mjs",
  "scripts/hook.mjs",
  "scripts/install.mjs"
];
var OPTIONAL_FILES = [
  "LICENSE",
  "assets/logo.svg",
  "README.md",
  "README.zh-CN.md",
  "COMPARISONS.md",
  "SECURITY.md",
  "CHANGELOG.md",
  "docs/hook-protocol-notes.md"
];
function resolvePackageRoot() {
  const here = path9.dirname(fileURLToPath(import.meta.url));
  const candidates = [here, path9.resolve(here, ".."), path9.resolve(here, "..", "..")];
  for (const dir of candidates) {
    if (fs8.existsSync(path9.join(dir, "plugin.json")) && fs8.existsSync(path9.join(dir, "dist", "hook.mjs"))) {
      return dir;
    }
  }
  return path9.resolve(here, "..");
}
function getDefaultGeminiConfigDir(env = process.env) {
  const explicitGemini = env.GEMINI_HOME?.trim();
  const base = explicitGemini ? path9.resolve(explicitGemini) : path9.join(resolveHomeDir(env), ".gemini");
  return path9.join(base, "config");
}
function readConfigStrict(filePath) {
  if (!fs8.existsSync(filePath)) return {};
  const raw = fs8.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "").trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Refusing to overwrite non-object config file: ${filePath}`);
  }
  return parsed;
}
function writeJsonAtomic(filePath, obj) {
  fs8.mkdirSync(path9.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs8.writeFileSync(tmpPath, `${JSON.stringify(obj, null, 2)}
`, "utf8");
  try {
    fs8.renameSync(tmpPath, filePath);
  } catch {
    fs8.copyFileSync(tmpPath, filePath);
    try {
      fs8.rmSync(tmpPath, { force: true });
    } catch {
    }
  }
}
function parseInstallHost(host) {
  if (host === void 0 || host === "antigravity") return "antigravity";
  if (host === "claude-code" || host === "cursor" || host === "all") return host;
  throw new Error("Expected --host antigravity, claude-code, cursor, or all.");
}
function resolveInstallTargets(opts = {}) {
  const env = opts.env ?? process.env;
  const defaultConfigDir = opts.homeDir && !env.GEMINI_HOME?.trim() ? path9.join(opts.homeDir, ".gemini", "config") : getDefaultGeminiConfigDir(env);
  let targetDir = opts.targetDir ? path9.resolve(opts.targetDir) : path9.join(defaultConfigDir, "plugins", PLUGIN_NAME);
  let configPath = path9.join(defaultConfigDir, "config.json");
  if (opts.configArg) {
    const resolvedCfg = path9.resolve(opts.configArg);
    const looksLikeFile = resolvedCfg.toLowerCase().endsWith(".json") || fs8.existsSync(resolvedCfg) && fs8.statSync(resolvedCfg).isFile();
    if (looksLikeFile) {
      configPath = resolvedCfg;
    } else {
      configPath = path9.join(resolvedCfg, "config.json");
      if (!opts.targetDir) {
        targetDir = path9.join(resolvedCfg, "plugins", PLUGIN_NAME);
      }
    }
  }
  return { targetDir, configPath };
}
function copyRuntimeFiles(targetDir) {
  const pkgRoot = resolvePackageRoot();
  for (const rel of RUNTIME_FILES) {
    const src = path9.join(pkgRoot, rel);
    if (!fs8.existsSync(src)) {
      throw new Error(`Missing required file ${rel}. Run "npm run build" first.`);
    }
  }
  if (path9.resolve(targetDir) === pkgRoot) throw new Error("Installation target must be outside the package root.");
  fs8.mkdirSync(targetDir, { recursive: true });
  for (const rel of RUNTIME_FILES) {
    const src = path9.join(pkgRoot, rel);
    const dst = path9.join(targetDir, rel);
    fs8.mkdirSync(path9.dirname(dst), { recursive: true });
    fs8.copyFileSync(src, dst);
    if (process.platform !== "win32" && (rel.endsWith(".mjs") || rel.endsWith(".sh"))) {
      try {
        fs8.chmodSync(dst, 493);
      } catch {
      }
    }
  }
  for (const rel of OPTIONAL_FILES) {
    const src = path9.join(pkgRoot, rel);
    if (fs8.existsSync(src)) {
      const dst = path9.join(targetDir, rel);
      fs8.mkdirSync(path9.dirname(dst), { recursive: true });
      fs8.copyFileSync(src, dst);
    }
  }
}
function runAntigravityInstall(opts) {
  const { targetDir, configPath } = resolveInstallTargets(opts);
  const lines = [];
  const existingCfg = opts.skipEnable ? null : readConfigStrict(configPath);
  copyRuntimeFiles(targetDir);
  const pluginsParent = path9.dirname(targetDir);
  const legacyDir = path9.join(pluginsParent, LEGACY_PLUGIN_NAME);
  if (path9.basename(targetDir) === PLUGIN_NAME && legacyDir !== targetDir && fs8.existsSync(legacyDir)) {
    fs8.rmSync(legacyDir, { recursive: true, force: true });
    lines.push(`Migrated legacy plugin directory ${legacyDir} -> ${targetDir}`);
  }
  if (!opts.skipEnable && existingCfg) {
    const plugins = existingCfg.plugins && typeof existingCfg.plugins === "object" && !Array.isArray(existingCfg.plugins) ? { ...existingCfg.plugins } : {};
    if (LEGACY_PLUGIN_NAME in plugins) {
      delete plugins[LEGACY_PLUGIN_NAME];
    }
    plugins[PLUGIN_NAME] = { enabled: true };
    existingCfg.plugins = plugins;
    writeJsonAtomic(configPath, existingCfg);
  }
  lines.push(`Installed ${PLUGIN_NAME} to ${targetDir}`);
  if (!opts.skipEnable) {
    lines.push(`Enabled ${PLUGIN_NAME} in ${configPath}`);
  }
  return lines.join("\n");
}
function runAntigravityUninstall(opts) {
  const { targetDir, configPath } = resolveInstallTargets(opts);
  const lines = [];
  if (fs8.existsSync(targetDir)) {
    fs8.rmSync(targetDir, { recursive: true, force: true });
    lines.push(`Removed ${targetDir}`);
  } else {
    lines.push(`${targetDir} not present (nothing to remove)`);
  }
  if (fs8.existsSync(configPath)) {
    const cfg = readConfigStrict(configPath);
    if (cfg.plugins && typeof cfg.plugins === "object" && !Array.isArray(cfg.plugins)) {
      const plugins = { ...cfg.plugins };
      if (PLUGIN_NAME in plugins) {
        delete plugins[PLUGIN_NAME];
        cfg.plugins = plugins;
        writeJsonAtomic(configPath, cfg);
        lines.push(`Removed ${PLUGIN_NAME} entry from ${configPath}`);
      }
    }
  }
  return lines.join("\n");
}
function hookOptions(value, field) {
  if (value === void 0) return {};
  if (value && typeof value === "object" && !Array.isArray(value)) return value;
  throw new Error(`Refusing to replace invalid ${field}`);
}
function hookList(value, field) {
  if (value === void 0) return [];
  if (Array.isArray(value)) return value;
  throw new Error(`Refusing to replace invalid ${field}`);
}
function matchesCommand(value, command) {
  return Boolean(value && typeof value === "object" && value.command === command);
}
function prepareExternalHost(host, opts, install) {
  const env = opts.env ?? process.env;
  const home = opts.homeDir ?? resolveHomeDir(env);
  const defaultDir = host === "claude-code" && env.CLAUDE_CONFIG_DIR?.trim() ? path9.resolve(env.CLAUDE_CONFIG_DIR) : path9.join(home, host === "claude-code" ? ".claude" : ".cursor");
  const fileName = host === "claude-code" ? "settings.json" : "hooks.json";
  const config = opts.configArg ? path9.resolve(opts.configArg) : defaultDir;
  const configPath = config.toLowerCase().endsWith(".json") ? config : path9.join(config, fileName);
  const target = opts.targetDir ? path9.resolve(opts.targetDir) : path9.join(path9.dirname(configPath), PLUGIN_NAME);
  const commandPath = path9.join(target, "scripts", "hook.mjs").replaceAll(path9.sep, "/");
  const hookConfig = path9.resolve(configPath).replaceAll(path9.sep, "/");
  if (/["$`\r\n]/.test(commandPath + hookConfig)) throw new Error("Hook paths contain unsupported shell characters.");
  const commandFor = (mode) => `node "${commandPath}" ${mode} "${hookConfig}"`;
  const editConfig = !opts.skipEnable || !install;
  const cfg = editConfig ? readConfigStrict(configPath) : {};
  const before = JSON.stringify(cfg);
  const hooks = hookOptions(cfg.hooks, "hooks");
  if (host === "claude-code" && editConfig) {
    const command = commandFor("claude-pre-tool-use");
    const original = hookList(hooks.PreToolUse, "hooks.PreToolUse");
    let found = false;
    const entries = original.flatMap((entry) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) return [entry];
      const group = entry;
      const nested = Array.isArray(group.hooks) ? group.hooks : [];
      const remaining = nested.filter((hook) => !matchesCommand(hook, command));
      if (remaining.length === nested.length) return [entry];
      found = true;
      if (install) return [entry];
      return remaining.length ? [{ ...group, hooks: remaining }] : [];
    });
    if (install && !found) entries.push({
      matcher: "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
      hooks: [{ type: "command", command }]
    });
    if (install || found) {
      if (entries.length) hooks.PreToolUse = entries;
      else delete hooks.PreToolUse;
      cfg.hooks = hooks;
    }
  }
  if (host === "cursor" && editConfig) {
    if (cfg.version !== void 0 && cfg.version !== 1) throw new Error("Unsupported Cursor hooks config version.");
    for (const [event, mode] of [
      ["beforeShellExecution", "cursor-before-shell"],
      ["beforeMCPExecution", "cursor-before-mcp"]
    ]) {
      const command = commandFor(mode);
      const original = hookList(hooks[event], "hooks." + event);
      if (install) {
        hooks[event] = original.some((hook) => matchesCommand(hook, command)) ? original : [...original, { command }];
        cfg.hooks = hooks;
        cfg.version ??= 1;
      } else {
        const remaining = original.filter((hook) => !matchesCommand(hook, command));
        if (remaining.length === original.length) continue;
        if (remaining.length) hooks[event] = remaining;
        else delete hooks[event];
      }
    }
  }
  return () => {
    if (install) copyRuntimeFiles(target);
    if (JSON.stringify(cfg) !== before) writeJsonAtomic(configPath, cfg);
    return `${host}: ${install ? "installed" : "unregistered"} SafeLatch hooks in ${configPath}`;
  };
}
function runHostInstaller(opts, install) {
  const host = opts.host ?? "antigravity";
  if (host === "all" && (opts.configArg || opts.targetDir)) {
    throw new Error("--host all uses the default config and installation path for each host.");
  }
  const external = host === "all" ? ["claude-code", "cursor"] : host === "antigravity" ? [] : [host];
  const planned = external.map((item) => prepareExternalHost(item, opts, install));
  const lines = [];
  if (host === "all" || host === "antigravity") {
    lines.push(install ? runAntigravityInstall(opts) : runAntigravityUninstall(opts));
  }
  for (const apply of planned) lines.push(apply());
  return { stdout: lines.join("\n") + "\n", exitCode: 0 };
}
function runPluginInstall(opts = {}) {
  return runHostInstaller(opts, true);
}
function runPluginUninstall(opts = {}) {
  return runHostInstaller(opts, false);
}

// src/cli/runner.ts
function getFlagValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return void 0;
}
function formatHelp() {
  return [
    "safelatch 0.3.2 \u2014 Offline AI agent security X-Ray, shell-aware rewind, and PreToolUse guard",
    "",
    "Usage:",
    "  safelatch audit [--path <file-or-dir>] [--workspace <dir>] [--json|--md|--sarif] [--fail-on <severity>]",
    "                                               Offline security & capability X-Ray audit",
    "                  [--out-sarif <new-file>] [--out-md <new-file>]",
    "  safelatch snapshots [--workspace <dir>] [--json]",
    "                                               List pre-write & shell-mutation snapshots",
    "  safelatch diff <id> [--workspace <dir>]      Show diff between snapshot and workspace",
    "  safelatch restore <id> [--file <rel>] [--dry-run] [--yes] [--force]",
    "                                               Restore files from a snapshot",
    "  safelatch check <command> [--json]           Dry-run evaluate a shell command",
    "  safelatch install [--host antigravity|claude-code|cursor|all] [--config <dir>] [--target <dir>] [--skip-enable]",
    "                                               Install SafeLatch hooks (Antigravity, Claude Code, Cursor)",
    "  safelatch uninstall [--host antigravity|claude-code|cursor|all] [--config <dir>] [--target <dir>]",
    "                                               Uninstall SafeLatch hooks (Antigravity, Claude Code, Cursor)",
    "  safelatch status [--probe]                   Show active config, data dir, and optional host wrapper probe",
    "  safelatch --help | --version"
  ].join("\n");
}
function runCli(argv, opts = {}) {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path10.resolve(opts.cwd ?? process.cwd());
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    return { exitCode: 0, stdout: `${formatHelp()}
`, stderr: "" };
  }
  if (cmd === "-v" || cmd === "--version") {
    return { exitCode: 0, stdout: "0.3.2\n", stderr: "" };
  }
  const rest = argv.slice(1);
  const jsonMode = rest.includes("--json");
  if (cmd === "status") {
    const config = loadConfig([cwd], dataDir, homeDir);
    const probe = rest.includes("--probe");
    const geminiBase = env.GEMINI_HOME?.trim() ? path10.resolve(env.GEMINI_HOME.trim()) : path10.join(homeDir, ".gemini");
    const claudeBase = env.CLAUDE_CONFIG_DIR?.trim() ? path10.resolve(env.CLAUDE_CONFIG_DIR.trim()) : path10.join(homeDir, ".claude");
    const cursorBase = path10.join(homeDir, ".cursor");
    const checkDir = (dir) => {
      const wrapperPath = path10.join(dir, "scripts", "hook.mjs");
      const bundlePath = path10.join(dir, "dist", "hook.mjs");
      const manifestPath = path10.join(dir, "plugin.json");
      const wrapperExists = fs9.existsSync(wrapperPath);
      const bundleExists = fs9.existsSync(bundlePath);
      const manifestExists = fs9.existsSync(manifestPath);
      return {
        dir,
        installed: wrapperExists || bundleExists || manifestExists,
        healthy: wrapperExists && bundleExists && manifestExists,
        wrapperExists,
        bundleExists,
        manifestExists
      };
    };
    const out = { version: "0.3.2", cwd, dataDir, config };
    if (probe) {
      out.hostProbe = {
        antigravity: {
          ...checkDir(path10.join(geminiBase, "config", "plugins", "safelatch")),
          missingBundleFallback: "ask (wrapper fails safe; raw {} would hard-deny on Antigravity)",
          emptyStdinFallback: "ask"
        },
        "claude-code": {
          ...checkDir(path10.join(claudeBase, "safelatch")),
          settingsFile: path10.join(claudeBase, "settings.json"),
          settingsExists: fs9.existsSync(path10.join(claudeBase, "settings.json")),
          missingBundleFallback: "ask via wrapper (unregistered/missing wrapper fails open on Claude Code)",
          emptyStdinFallback: "ask"
        },
        cursor: {
          ...checkDir(path10.join(cursorBase, "safelatch")),
          hooksFile: path10.join(cursorBase, "hooks.json"),
          hooksExists: fs9.existsSync(path10.join(cursorBase, "hooks.json")),
          missingBundleFallback: "ask via wrapper",
          emptyStdinFallback: "ask"
        }
      };
    }
    return { exitCode: 0, stdout: `${JSON.stringify(out, null, 2)}
`, stderr: "" };
  }
  if (cmd === "install" || cmd === "uninstall") {
    const targetDir = getFlagValue(rest, "--target");
    const configArg = getFlagValue(rest, "--config");
    const skipEnable = rest.includes("--skip-enable");
    try {
      const hostValue = getFlagValue(rest, "--host");
      const host = parseInstallHost(hostValue ?? (rest.includes("--host") ? "" : void 0));
      const res2 = cmd === "install" ? runPluginInstall({ targetDir, configArg, skipEnable, env, homeDir, host }) : runPluginUninstall({ targetDir, configArg, env, homeDir, host });
      return { exitCode: res2.exitCode, stdout: res2.stdout, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}
` };
    }
  }
  if (cmd === "check") {
    const cmdTokens = rest.filter((a) => a !== "--json");
    const commandLine = cmdTokens.join(" ").trim();
    if (!commandLine) {
      return { exitCode: 1, stdout: "", stderr: "Usage: safelatch check <command> [--json]\n" };
    }
    const ctx = { cwd, workspacePaths: [cwd], homeDir, env };
    const config = loadConfig([cwd], dataDir, homeDir);
    const match = config.mode === "off" ? null : evaluateCommand(commandLine, ctx, config);
    const result = resolveEffectiveDecision(match, config, env);
    const flagged = result.ruleId !== null;
    const stdout = jsonMode ? `${JSON.stringify(result, null, 2)}
` : flagged ? `${result.decision.toUpperCase()} [${result.ruleId}]: ${result.reason}
` : `OK (${result.decision})
`;
    return { exitCode: flagged ? 2 : 0, stdout, stderr: "" };
  }
  if (cmd === "snapshots") {
    const ws = path10.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const snaps = listSnapshots(ws, dataDir, homeDir);
    if (jsonMode) {
      return { exitCode: 0, stdout: `${JSON.stringify(snaps, null, 2)}
`, stderr: "" };
    }
    if (snaps.length === 0) {
      return { exitCode: 0, stdout: `No snapshots found for ${ws}
`, stderr: "" };
    }
    const lines = snaps.map((s) => {
      const skipTag = s.skipped && s.skipped.length > 0 ? `  [skipped ${s.skipped.length}: ${s.skipped.map((x) => x.rel).join(", ")}]` : "";
      return `${s.id}  ${s.createdAt}  ${s.toolName}  (${s.files.length} file(s))${skipTag}${s.command ? `  ${s.command.slice(0, 60)}` : ""}`;
    });
    return { exitCode: 0, stdout: `${lines.join("\n")}
`, stderr: "" };
  }
  if (cmd === "diff") {
    const wsFlagVal = getFlagValue(rest, "--workspace");
    const id = rest.find((a) => !a.startsWith("-") && a !== wsFlagVal);
    if (!id) {
      return { exitCode: 1, stdout: "", stderr: "Usage: safelatch diff <id> [--workspace <dir>]\n" };
    }
    const ws = path10.resolve(wsFlagVal ?? cwd);
    try {
      const diff = diffSnapshot(ws, dataDir, id, homeDir);
      return { exitCode: 0, stdout: `${diff}
`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}
` };
    }
  }
  if (cmd === "restore") {
    const id = rest.find(
      (a) => !a.startsWith("-") && a !== getFlagValue(rest, "--file") && a !== getFlagValue(rest, "--workspace")
    );
    if (!id) {
      return { exitCode: 1, stdout: "", stderr: "Usage: safelatch restore <id> [--file <rel>] [--dry-run] [--yes]\n" };
    }
    const dryRun = rest.includes("--dry-run");
    const yes = rest.includes("--yes") || rest.includes("-y");
    if (!dryRun && !yes) {
      return {
        exitCode: 1,
        stdout: "",
        stderr: "Refusing to overwrite workspace without --yes (preview first with --dry-run).\n"
      };
    }
    const ws = path10.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const file = getFlagValue(rest, "--file");
    try {
      const res2 = restoreSnapshot(ws, dataDir, id, { file, dryRun, force: rest.includes("--force"), homeDir });
      return { exitCode: 0, stdout: `${JSON.stringify(res2, null, 2)}
`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}
` };
    }
  }
  if (cmd === "audit") {
    return handleAuditCli(rest, { cwd, dataDir, homeDir, env });
  }
  return { exitCode: 1, stdout: "", stderr: `Unknown command "${cmd}". Run "safelatch --help".
` };
}

// src/cli/main.ts
var res = runCli(process.argv.slice(2));
if (res.stdout) process.stdout.write(res.stdout);
if (res.stderr) process.stderr.write(res.stderr);
process.exit(res.exitCode);
