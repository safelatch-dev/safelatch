import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { runAudit } from "../audit/index.js";
import { formatAuditReport } from "../audit/report.js";
import { loadConfig, resolveDataDir, resolveHomeDir } from "../config.js";
import type { PathContext } from "../guard/paths.js";
import { evaluateCommand } from "../guard/rules.js";
import { resolveEffectiveDecision } from "../i18n.js";
import { diffSnapshot, listSnapshots } from "../snapshot/store.js";

export interface McpToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface McpRuntimeContext {
  cwd?: string;
  homeDir?: string;
  dataDir?: string;
  env?: NodeJS.ProcessEnv;
}

const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);
const DEFAULT_PROTOCOL_VERSION = "2025-03-26";
const MAX_MCP_BODY_BYTES = 16 * 1024 * 1024;

export const MCP_TOOLS: McpToolDef[] = [
  {
    name: "safelatch_audit",
    description:
      "Run a read-only offline security & capability X-Ray audit across Antigravity, Claude Code, and Cursor plugins, hooks, MCP configs, rules, and skills.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Optional specific plugin/repo path to audit." },
        cwd: { type: "string", description: "Optional workspace root to include project configs." },
        format: {
          type: "string",
          enum: ["table", "json", "md", "sarif"],
          description: "Output format (default: json).",
        },
      },
    },
  },
  {
    name: "safelatch_snapshots",
    description: "List pre-write and shell-mutation local file snapshots for a workspace.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Workspace root path." },
      },
    },
  },
  {
    name: "safelatch_diff",
    description: "Show line diff between a recorded snapshot and current workspace files.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Snapshot ID from safelatch_snapshots." },
        cwd: { type: "string", description: "Workspace root path." },
      },
      required: ["id"],
    },
  },
  {
    name: "safelatch_check",
    description:
      "Dry-run evaluate a shell command against SafeLatch runtime protection rules without executing it.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command line to evaluate." },
        cwd: { type: "string", description: "Optional workspace directory." },
      },
      required: ["command"],
    },
  },
];

export function handleToolCall(
  name: string,
  args: Record<string, unknown>,
  runtime: McpRuntimeContext = {},
): { text: string; isError?: boolean } {
  const env = runtime.env ?? process.env;
  const homeDir = runtime.homeDir ?? resolveHomeDir(env);
  const dataDir = runtime.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path.resolve(
    typeof args.cwd === "string" && args.cwd.trim() ? args.cwd : runtime.cwd ?? process.cwd(),
  );
  const normalizedName = name.replace(/^agy_guard_/, "safelatch_");

  if (normalizedName === "safelatch_check") {
    const command = typeof args.command === "string" ? args.command.trim() : "";
    if (!command) {
      return { text: "Missing required argument: command", isError: true };
    }
    const ctx: PathContext = { cwd, workspacePaths: [cwd], homeDir, env };
    const config = loadConfig([cwd], dataDir, homeDir);
    const match = config.mode === "off" ? null : evaluateCommand(command, ctx, config);
    const result = resolveEffectiveDecision(match, config, env);
    return { text: JSON.stringify(result, null, 2) };
  }

  if (normalizedName === "safelatch_audit") {
    if (args.path !== undefined && (typeof args.path !== "string" || !args.path.trim())) {
      return { text: "Audit path must be a nonempty file or directory.", isError: true };
    }
    const targetPath = typeof args.path === "string" ? args.path : undefined;
    const fmt =
      args.format === "table" || args.format === "md" || args.format === "sarif"
        ? args.format
        : "json";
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
      files: s.files.length,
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

export function processJsonRpcRequest(
  req: JsonRpcRequest,
  runtime: McpRuntimeContext = {},
): Record<string, unknown> | null {
  const method = req.method ?? "";
  const id = req.id ?? null;

  if (req.id === undefined && method.startsWith("notifications/")) {
    return null;
  }

  if (method === "initialize") {
    const clientVersion =
      typeof req.params?.protocolVersion === "string" ? req.params.protocolVersion : "";
    const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(clientVersion)
      ? clientVersion
      : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "safelatch", version: "0.3.2" },
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};
    const out = handleToolCall(toolName, toolArgs, runtime);
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: out.text }],
        isError: Boolean(out.isError),
      },
    };
  }

  if (req.id === undefined) return null;
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

function findHeaderSeparator(buf: Buffer): { idx: number; len: number } {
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

export function startMcpStdioLoop(
  stdin: Readable = process.stdin,
  stdout: Writable = process.stdout,
  runtime: McpRuntimeContext = {},
  exitOnClose = true,
): void {
  let buffer = Buffer.alloc(0);

  const sendMessage = (msg: unknown, useContentLength: boolean) => {
    const json = JSON.stringify(msg);
    try {
      if (useContentLength) {
        const len = Buffer.byteLength(json, "utf8");
        stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
      } else {
        stdout.write(`${json}\n`);
      }
    } catch {
      // Ignore closed pipe write
    }
  };

  const handlePayload = (rawJson: string, useContentLength: boolean) => {
    const trimmed = rawJson.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) {
        const responses: Record<string, unknown>[] = [];
        for (const item of parsed) {
          if (item && typeof item === "object") {
            const resp = processJsonRpcRequest(item as JsonRpcRequest, runtime);
            if (resp) responses.push(resp);
          }
        }
        if (responses.length > 0) sendMessage(responses, useContentLength);
      } else if (parsed && typeof parsed === "object") {
        const resp = processJsonRpcRequest(parsed as JsonRpcRequest, runtime);
        if (resp) sendMessage(resp, useContentLength);
      } else {
        sendMessage(
          { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } },
          useContentLength,
        );
      }
    } catch {
      sendMessage(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        useContentLength,
      );
    }
  };

  if (exitOnClose) {
    stdout.on("error", () => process.exit(0));
    stdin.on("end", () => process.exit(0));
  }

  stdin.on("data", (chunk: Buffer | string) => {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    buffer = Buffer.concat([buffer, buf]);

    while (buffer.length > 0) {
      // Skip leading blank CR/LF bytes
      let offset = 0;
      while (offset < buffer.length && (buffer[offset] === 0x0d || buffer[offset] === 0x0a)) {
        offset++;
      }
      if (offset > 0) {
        buffer = buffer.subarray(offset);
      }
      if (buffer.length === 0) break;

      // Inspect only leading bytes in latin1 (O(1)) to distinguish header framing vs NDJSON
      const headPreview = buffer.subarray(0, Math.min(buffer.length, 512)).toString("latin1");
      const looksLikeHeaders = /^(?:content-length|content-type|[a-z][a-z0-9-]+)\s*:/i.test(headPreview);

      if (looksLikeHeaders) {
        const sep = findHeaderSeparator(buffer);
        if (sep.idx === -1) {
          if (buffer.length > 8192) {
            sendMessage(
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Header too large" } },
              true,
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
            true,
          );
          continue;
        }
        const contentLen = Number.parseInt(m[1]!, 10);
        if (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_MCP_BODY_BYTES) {
          buffer = Buffer.alloc(0);
          sendMessage(
            { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Content-Length" } },
            true,
          );
          break;
        }

        const bodyStart = sep.idx + sep.len;
        if (buffer.length < bodyStart + contentLen) break;

        // Slice exact UTF-8 byte range before decoding so multi-byte characters are never split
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
              false,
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
