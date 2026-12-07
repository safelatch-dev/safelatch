#!/usr/bin/env node
// SafeLatch MCP Stdio Server (bundled zero-dependency ESM)


// src/mcp/core.ts
import path7 from "node:path";

// src/audit/report.ts
import path from "node:path";
import { pathToFileURL } from "node:url";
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

// src/guard/paths.ts
import fs3 from "node:fs";
import path4 from "node:path";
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
  return platform === "win32" ? path4.win32 : path4.posix;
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
  const realpath = fs3.realpathSync.native ?? fs3.realpathSync;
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
        current = path4.join(current, missing);
        base = path4.join(base, missing);
        checked?.set(current, base);
      }
      return base;
    }
    const parent = path4.dirname(current);
    if (parent === current) return targetPath;
    tail.push(path4.basename(current));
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
    const anyRootExists = roots.some((r) => fs3.existsSync(r));
    if (anyRootExists) {
      const realTarget = resolveRealPathWithMissingTail(resolved);
      const realRoots = roots.map((r) => fs3.existsSync(r) ? resolveNativeRealPath(r) : r);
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
  const normalizedForward = path4.posix.normalize(forwardRaw);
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
import fs4 from "node:fs";
import path5 from "node:path";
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
    if (cwd && (!nativePlatform || fs4.statSync(cwd, { throwIfNoEntry: false })?.isDirectory())) {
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
  const api = platform === "win32" ? path5.win32 : path5.posix;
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
    for (const entry of fs4.readdirSync(absParent, { withFileTypes: true })) {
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
  const pathApi = platform === "win32" ? path5.win32 : path5.posix;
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
    const destIsDir = !rename && fs4.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory();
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
      if (fs4.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory()) {
        const api = inferPlatform(ctx) === "win32" ? path5.win32 : path5.posix;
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
          snapshotCandidates.push(path5.resolve(ctx.cwd));
          continue;
        }
        if (isInsideWorkspace(p, ctx)) {
          const resolved = resolveTargetPath(p, ctx);
          if (fs4.existsSync(resolved)) snapshotCandidates.push(resolved);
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
import fs5 from "node:fs";
import path6 from "node:path";

// src/log.ts
var MAX_LOG_BYTES = 5 * 1024 * 1024;

// src/snapshot/store.ts
var MAX_DIFF_BYTES = 10 * 1024 * 1024;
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
  return path6.join(dataDir, "snapshots");
}
function getBlobsRoot(dataDir) {
  return path6.join(getSnapshotsRoot(dataDir), "blobs");
}
function getBlobPath(dataDir, sha256) {
  return path6.join(getBlobsRoot(dataDir), sha256.slice(0, 2), sha256);
}
function isSafeRelativeChild(wsRoot, rel, checkSymlinks) {
  if (!rel || path6.isAbsolute(rel)) return null;
  const resolved = path6.resolve(wsRoot, rel);
  const back = path6.relative(wsRoot, resolved);
  if (!back || back === ".." || back.startsWith(`..${path6.sep}`) || path6.isAbsolute(back)) {
    return null;
  }
  if (checkSymlinks && fs5.existsSync(wsRoot)) {
    const realWs = resolveRealPath(wsRoot);
    const segments = back.split(path6.sep).filter(Boolean);
    let current = wsRoot;
    for (let i = 0; i < segments.length; i++) {
      current = path6.join(current, segments[i]);
      if (!fs5.existsSync(current)) break;
      try {
        const lst = fs5.lstatSync(current);
        if (lst.isSymbolicLink()) {
          return null;
        }
        if (i < segments.length - 1 && lst.isDirectory()) {
          const realCur = resolveRealPath(current);
          const relReal = path6.relative(realWs, realCur);
          if (relReal === ".." || relReal.startsWith(`..${path6.sep}`) || path6.isAbsolute(relReal)) {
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
function resolveSnapshotWorkspaceRoot(workspaceRoot, dataDir) {
  const start = path6.resolve(workspaceRoot);
  let cur = start;
  while (true) {
    const bucket = path6.join(getSnapshotsRoot(dataDir), getWorkspaceKey(cur));
    if (fs5.existsSync(bucket)) {
      return cur;
    }
    const parent = path6.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return start;
}
function readSnapshotsFromDataDir(workspaceRoot, sourceDataDir) {
  const effectiveRoot = resolveSnapshotWorkspaceRoot(workspaceRoot, sourceDataDir);
  const wsKey = getWorkspaceKey(effectiveRoot);
  const wsBucketDir = path6.join(getSnapshotsRoot(sourceDataDir), wsKey);
  if (!fs5.existsSync(wsBucketDir)) return [];
  const out = [];
  for (const entry of fs5.readdirSync(wsBucketDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const snapDir = path6.join(wsBucketDir, entry.name);
    const manifestPath = path6.join(snapDir, "manifest.json");
    if (!fs5.existsSync(manifestPath)) continue;
    try {
      const parsed = JSON.parse(fs5.readFileSync(manifestPath, "utf8"));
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
  const wsRoot = fs5.existsSync(snap.workspaceRoot) ? snap.workspaceRoot : resolveSnapshotWorkspaceRoot(workspaceRoot, snap.sourceDataDir ?? dataDir);
  const blobDataDir = snap.sourceDataDir ?? dataDir;
  const sections = [];
  for (const entry of snap.files) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel, true);
    if (!absTarget) continue;
    let beforeBuf = null;
    if (entry.existed && entry.sha256) {
      const blobPath = getBlobPath(blobDataDir, entry.sha256);
      if (fs5.existsSync(blobPath)) {
        beforeBuf = fs5.readFileSync(blobPath);
      }
    }
    let afterBuf = null;
    if (fs5.existsSync(absTarget)) {
      const lst = fs5.lstatSync(absTarget);
      if (lst.isFile() && !lst.isSymbolicLink()) {
        if (lst.size > MAX_DIFF_BYTES) {
          sections.push(`--- snapshot/${entry.rel}`);
          sections.push(`+++ workspace/${entry.rel}`);
          sections.push(`[File too large to diff: ${lst.size} bytes > ${MAX_DIFF_BYTES}]`);
          continue;
        }
        afterBuf = fs5.readFileSync(absTarget);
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

// src/mcp/core.ts
var SUPPORTED_PROTOCOL_VERSIONS = /* @__PURE__ */ new Set([
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05"
]);
var DEFAULT_PROTOCOL_VERSION = "2025-03-26";
var MAX_MCP_BODY_BYTES = 16 * 1024 * 1024;
var MCP_TOOLS = [
  {
    name: "safelatch_audit",
    description: "Run a read-only offline security & capability X-Ray audit across Antigravity, Claude Code, and Cursor plugins, hooks, MCP configs, rules, and skills.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Optional specific plugin/repo path to audit." },
        cwd: { type: "string", description: "Optional workspace root to include project configs." },
        format: {
          type: "string",
          enum: ["table", "json", "md", "sarif"],
          description: "Output format (default: json)."
        }
      }
    }
  },
  {
    name: "safelatch_snapshots",
    description: "List pre-write and shell-mutation local file snapshots for a workspace.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Workspace root path." }
      }
    }
  },
  {
    name: "safelatch_diff",
    description: "Show line diff between a recorded snapshot and current workspace files.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Snapshot ID from safelatch_snapshots." },
        cwd: { type: "string", description: "Workspace root path." }
      },
      required: ["id"]
    }
  },
  {
    name: "safelatch_check",
    description: "Dry-run evaluate a shell command against SafeLatch runtime protection rules without executing it.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command line to evaluate." },
        cwd: { type: "string", description: "Optional workspace directory." }
      },
      required: ["command"]
    }
  }
];
function handleToolCall(name, args, runtime = {}) {
  const env = runtime.env ?? process.env;
  const homeDir = runtime.homeDir ?? resolveHomeDir(env);
  const dataDir = runtime.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path7.resolve(
    typeof args.cwd === "string" && args.cwd.trim() ? args.cwd : runtime.cwd ?? process.cwd()
  );
  const normalizedName = name.replace(/^agy_guard_/, "safelatch_");
  if (normalizedName === "safelatch_check") {
    const command = typeof args.command === "string" ? args.command.trim() : "";
    if (!command) {
      return { text: "Missing required argument: command", isError: true };
    }
    const ctx = { cwd, workspacePaths: [cwd], homeDir, env };
    const config = loadConfig([cwd], dataDir, homeDir);
    const match = config.mode === "off" ? null : evaluateCommand(command, ctx, config);
    const result = resolveEffectiveDecision(match, config, env);
    return { text: JSON.stringify(result, null, 2) };
  }
  if (normalizedName === "safelatch_audit") {
    if (args.path !== void 0 && (typeof args.path !== "string" || !args.path.trim())) {
      return { text: "Audit path must be a nonempty file or directory.", isError: true };
    }
    const targetPath = typeof args.path === "string" ? args.path : void 0;
    const fmt = args.format === "table" || args.format === "md" || args.format === "sarif" ? args.format : "json";
    try {
      const report = runAudit({ path: targetPath, workspacePath: cwd, homeDir, env });
      return { text: formatAuditReport(report, fmt, false, cwd) };
    } catch (error) {
      return { text: error instanceof Error ? error.message : String(error), isError: true };
    }
  }
  if (normalizedName === "safelatch_snapshots") {
    const snaps = listSnapshots(cwd, dataDir, homeDir).map((s) => ({
      id: s.id,
      createdAt: s.createdAt,
      toolName: s.toolName,
      command: s.command,
      files: s.files.length
    }));
    return { text: JSON.stringify(snaps, null, 2) };
  }
  if (normalizedName === "safelatch_diff") {
    const id = typeof args.id === "string" ? args.id.trim() : "";
    if (!id) {
      return { text: "Missing required argument: id", isError: true };
    }
    try {
      return { text: diffSnapshot(cwd, dataDir, id, homeDir) };
    } catch (err) {
      return { text: String(err), isError: true };
    }
  }
  return { text: `Unknown tool "${name}".`, isError: true };
}
function processJsonRpcRequest(req, runtime = {}) {
  const method = req.method ?? "";
  const id = req.id ?? null;
  if (req.id === void 0 && method.startsWith("notifications/")) {
    return null;
  }
  if (method === "initialize") {
    const clientVersion = typeof req.params?.protocolVersion === "string" ? req.params.protocolVersion : "";
    const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(clientVersion) ? clientVersion : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "safelatch", version: "0.3.2" }
      }
    };
  }
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS }
    };
  }
  if (method === "tools/call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs = params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments) ? params.arguments : {};
    const out = handleToolCall(toolName, toolArgs, runtime);
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: out.text }],
        isError: Boolean(out.isError)
      }
    };
  }
  if (req.id === void 0) return null;
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` }
  };
}
function findHeaderSeparator(buf) {
  const crlf = buf.indexOf("\r\n\r\n");
  const lf = buf.indexOf("\n\n");
  if (crlf !== -1 && (lf === -1 || crlf < lf)) {
    return { idx: crlf, len: 4 };
  }
  if (lf !== -1) {
    return { idx: lf, len: 2 };
  }
  return { idx: -1, len: 0 };
}
function startMcpStdioLoop(stdin = process.stdin, stdout = process.stdout, runtime = {}, exitOnClose = true) {
  let buffer = Buffer.alloc(0);
  const sendMessage = (msg, useContentLength) => {
    const json = JSON.stringify(msg);
    try {
      if (useContentLength) {
        const len = Buffer.byteLength(json, "utf8");
        stdout.write(`Content-Length: ${len}\r
\r
${json}`);
      } else {
        stdout.write(`${json}
`);
      }
    } catch {
    }
  };
  const handlePayload = (rawJson, useContentLength) => {
    const trimmed = rawJson.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        const responses = [];
        for (const item of parsed) {
          if (item && typeof item === "object") {
            const resp = processJsonRpcRequest(item, runtime);
            if (resp) responses.push(resp);
          }
        }
        if (responses.length > 0) sendMessage(responses, useContentLength);
      } else if (parsed && typeof parsed === "object") {
        const resp = processJsonRpcRequest(parsed, runtime);
        if (resp) sendMessage(resp, useContentLength);
      } else {
        sendMessage(
          { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } },
          useContentLength
        );
      }
    } catch {
      sendMessage(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        useContentLength
      );
    }
  };
  if (exitOnClose) {
    stdout.on("error", () => process.exit(0));
    stdin.on("end", () => process.exit(0));
  }
  stdin.on("data", (chunk) => {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    buffer = Buffer.concat([buffer, buf]);
    while (buffer.length > 0) {
      let offset = 0;
      while (offset < buffer.length && (buffer[offset] === 13 || buffer[offset] === 10)) {
        offset++;
      }
      if (offset > 0) {
        buffer = buffer.subarray(offset);
      }
      if (buffer.length === 0) break;
      const headPreview = buffer.subarray(0, Math.min(buffer.length, 512)).toString("latin1");
      const looksLikeHeaders = /^(?:content-length|content-type|[a-z][a-z0-9-]+)\s*:/i.test(headPreview);
      if (looksLikeHeaders) {
        const sep = findHeaderSeparator(buffer);
        if (sep.idx === -1) {
          if (buffer.length > 8192) {
            sendMessage(
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Header too large" } },
              true
            );
            buffer = Buffer.alloc(0);
          }
          break;
        }
        const headerText = buffer.subarray(0, sep.idx).toString("latin1");
        const m = /(?:^|\r?\n)content-length:\s*(\d+)/i.exec(headerText);
        if (!m) {
          buffer = buffer.subarray(sep.idx + sep.len);
          sendMessage(
            { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Missing Content-Length" } },
            true
          );
          continue;
        }
        const contentLen = Number.parseInt(m[1], 10);
        if (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_MCP_BODY_BYTES) {
          buffer = Buffer.alloc(0);
          sendMessage(
            { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Content-Length" } },
            true
          );
          break;
        }
        const bodyStart = sep.idx + sep.len;
        if (buffer.length < bodyStart + contentLen) break;
        const body = buffer.subarray(bodyStart, bodyStart + contentLen).toString("utf8");
        buffer = buffer.subarray(bodyStart + contentLen);
        handlePayload(body, true);
      } else {
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) {
          if (buffer.length > MAX_MCP_BODY_BYTES) {
            buffer = Buffer.alloc(0);
            sendMessage(
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Frame too large" } },
              false
            );
          }
          break;
        }
        const line = buffer.subarray(0, nlIdx).toString("utf8");
        buffer = buffer.subarray(nlIdx + 1);
        handlePayload(line, false);
      }
    }
  });
}

// src/mcp/server.ts
startMcpStdioLoop();
