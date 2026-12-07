import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { runCli } from "../src/cli/runner.js";
import { processJsonRpcRequest } from "../src/mcp/core.js";

test("MCP exposes exact 4 read-only safelatch tools (no restore) + legacy aliases and SARIF audit", () => {
  const initResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-03-26" },
  }) as { result: { protocolVersion: string; serverInfo: { name: string; version: string } } };
  assert.equal(initResp.result.protocolVersion, "2025-03-26");
  assert.equal(initResp.result.serverInfo.name, "safelatch");
  assert.equal(initResp.result.serverInfo.version, "0.3.2");

  const listResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/list",
  }) as { result: { tools: Array<{ name: string }> } };

  const names = listResp.result.tools.map((t) => t.name);
  assert.deepEqual(names, [
    "safelatch_audit",
    "safelatch_snapshots",
    "safelatch_diff",
    "safelatch_check",
  ]);
  assert.equal(names.some((n) => n.endsWith("_restore")), false);

  const checkResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "safelatch_check", arguments: { command: "rm -rf /" } },
  }) as { result: { content: Array<{ text: string }>; isError: boolean } };
  assert.equal(checkResp.result.isError, false);
  assert.ok(checkResp.result.content[0]?.text.includes("G001"));

  // Legacy agy_guard_check alias continues to work
  const legacyResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "agy_guard_check", arguments: { command: "agy plugin disable safelatch" } },
  }) as { result: { content: Array<{ text: string }>; isError: boolean } };
  assert.equal(legacyResp.result.isError, false);
  assert.ok(legacyResp.result.content[0]?.text.includes("G004"));

  const sarifResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: { name: "safelatch_audit", arguments: { path: process.cwd(), format: "sarif" } },
  }) as { result: { content: Array<{ text: string }>; isError: boolean } };
  assert.equal(sarifResp.result.isError, false);
  const sarif = JSON.parse(sarifResp.result.content[0]!.text) as { version: string };
  assert.equal(sarif.version, "2.1.0");
});

test("bundled dist/mcp-server.mjs handles both newline-JSON and Content-Length framing over stdio", () => {
  const mcpBundle = path.join(process.cwd(), "dist", "mcp-server.mjs");
  assert.equal(fs.existsSync(mcpBundle), true);

  // 1. Newline-delimited JSON
  const req1 = JSON.stringify({ jsonrpc: "2.0", id: 10, method: "ping" });
  const res1 = spawnSync(process.execPath, [mcpBundle], {
    input: `${req1}\n`,
    encoding: "utf8",
  });
  assert.equal(res1.status, 0);
  const parsed1 = JSON.parse(res1.stdout.trim()) as { id: number; result: unknown };
  assert.equal(parsed1.id, 10);

  // 2. Content-Length framing with Content-Type header first & multi-byte CJK
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: 20,
    method: "tools/call",
    params: { name: "safelatch_check", arguments: { command: "echo 你好世界" } },
  });
  const framed =
    `Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n` +
    `Content-Length: ${Buffer.byteLength(body, "utf8")}\r\n\r\n${body}`;
  const res2 = spawnSync(process.execPath, [mcpBundle], {
    input: framed,
    encoding: "utf8",
  });
  assert.equal(res2.status, 0);
  assert.ok(res2.stdout.includes("Content-Length:"));
  const bodyPart = res2.stdout.split("\r\n\r\n")[1] ?? "";
  const parsed2 = JSON.parse(bodyPart) as { result: { content: Array<{ text: string }> } };
  assert.ok(parsed2.result.content[0]?.text.includes('"decision"'));

  // 3. JSON-RPC batch array
  const batchReq = JSON.stringify([
    { jsonrpc: "2.0", id: 30, method: "ping" },
    { jsonrpc: "2.0", id: 31, method: "tools/list" },
  ]);
  const res3 = spawnSync(process.execPath, [mcpBundle], {
    input: `${batchReq}\n`,
    encoding: "utf8",
  });
  assert.equal(res3.status, 0);
  const parsedBatch = JSON.parse(res3.stdout.trim()) as Array<{ id: number }>;
  assert.equal(parsedBatch.length, 2);
});

test("plugin manifests comply with Antigravity strict validation requirements", () => {
  const root = process.cwd();
  const plugin = JSON.parse(fs.readFileSync(path.join(root, "plugin.json"), "utf8")) as {
    $schema?: string;
    name: string;
    displayName: string;
    logo?: string;
    suggestedPrompts?: string[];
  };
  assert.equal(plugin.$schema, "https://antigravity.google/schemas/v1/plugin.json");
  assert.equal(plugin.displayName, "SafeLatch");
  assert.match(plugin.name, /^[a-z0-9]+(-[a-z0-9]+)*$/);
  assert.equal(/^(Antigravity|Gemini|Claude|Cursor)/i.test(plugin.displayName), false);
  assert.equal(/(Plugin|MCP)$/i.test(plugin.displayName), false);
  assert.equal(fs.existsSync(path.join(root, plugin.logo ?? "")), true);
  assert.equal(plugin.suggestedPrompts?.length, 3);

  const mcpCfg = JSON.parse(fs.readFileSync(path.join(root, "mcp_config.json"), "utf8")) as {
    mcpServers: { guard: { env?: Record<string, string>; tools: Record<string, { eager: boolean }> } };
  };
  assert.equal(mcpCfg.mcpServers.guard.env?.PLUGIN_ROOT, undefined);
  assert.equal(mcpCfg.mcpServers.guard.env?.PLUGIN_DATA, undefined);
  const tools = mcpCfg.mcpServers.guard.tools;
  assert.deepEqual(Object.keys(tools).sort(), ["safelatch_audit", "safelatch_check", "safelatch_diff", "safelatch_snapshots"]);
  assert.ok(Object.values(tools).every((tool) => tool.eager === false));

  const hooksCfg = JSON.parse(fs.readFileSync(path.join(root, "hooks.json"), "utf8")) as {
    safelatch: { SessionStart: Array<{ command: string }>; PreToolUse: Array<{ hooks: Array<{ command: string }> }> };
  };
  assert.ok(hooksCfg.safelatch.SessionStart[0]!.command.includes("./scripts/hook.mjs"));
  assert.ok(hooksCfg.safelatch.PreToolUse[0]!.hooks[0]!.command.includes("./scripts/hook.mjs"));
});

test("scripts/install.mjs preserves UTF-8 BOM config.json and refuses to clobber malformed config.json", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-bom-"));
  try {
    const targetDir = path.join(tmp, "plugins", "safelatch");
    const configPath = path.join(tmp, "config.json");
    const installer = path.join(process.cwd(), "scripts", "install.mjs");

    // UTF-8 BOM + existing user settings preserved
    fs.writeFileSync(configPath, `\uFEFF${JSON.stringify({ theme: "dark", plugins: { other: { enabled: true } } })}`, "utf8");
    const okInstall = spawnSync(process.execPath, [installer, "install", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
      env: { ...process.env, HOME: tmp, USERPROFILE: tmp },
    });
    assert.equal(okInstall.status, 0, okInstall.stderr);
    const merged = JSON.parse(fs.readFileSync(configPath, "utf8")) as {
      theme: string;
      plugins: Record<string, { enabled: boolean }>;
    };
    assert.equal(merged.theme, "dark");
    assert.equal(merged.plugins.other?.enabled, true);
    assert.equal(merged.plugins.safelatch?.enabled, true);

    // Malformed config.json must fail instead of wiping user's file
    fs.writeFileSync(configPath, "{ broken json", "utf8");
    const failInstall = spawnSync(process.execPath, [installer, "install", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
      env: { ...process.env, HOME: tmp, USERPROFILE: tmp },
    });
    assert.notEqual(failInstall.status, 0);
    assert.equal(fs.readFileSync(configPath, "utf8"), "{ broken json");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("installer cleanly installs, migrates legacy agy-guard, reports status, and uninstalls in isolated temp dir", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-inst-"));
  try {
    const legacyDir = path.join(tmp, "plugins", "agy-guard");
    const targetDir = path.join(tmp, "plugins", "safelatch");
    const configPath = path.join(tmp, "config.json");
    const installer = path.join(process.cwd(), "scripts", "install.mjs");

    fs.mkdirSync(legacyDir, { recursive: true });
    fs.writeFileSync(path.join(legacyDir, "plugin.json"), '{"name":"agy-guard"}', "utf8");
    fs.writeFileSync(configPath, JSON.stringify({ plugins: { "agy-guard": { enabled: true } } }), "utf8");

    const inst = spawnSync(process.execPath, [installer, "install", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
      env: { ...process.env, HOME: tmp, USERPROFILE: tmp },
    });
    assert.equal(inst.status, 0, inst.stderr);
    assert.equal(fs.existsSync(path.join(targetDir, "plugin.json")), true);
    assert.equal(fs.existsSync(path.join(targetDir, "hooks.json")), true);
    assert.equal(fs.existsSync(path.join(targetDir, "scripts", "hook.mjs")), true);
    assert.equal(fs.existsSync(path.join(targetDir, "dist", "hook.mjs")), true);
    assert.equal(fs.existsSync(legacyDir), false, "Legacy agy-guard plugin dir must be cleaned up");

    const cfgAfterInstall = JSON.parse(fs.readFileSync(configPath, "utf8")) as {
      plugins: Record<string, { enabled: boolean }>;
    };
    assert.equal(cfgAfterInstall.plugins.safelatch?.enabled, true);
    assert.equal("agy-guard" in cfgAfterInstall.plugins, false, "Legacy agy-guard config entry must be migrated");

    const st = spawnSync(process.execPath, [installer, "status", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
      env: { ...process.env, HOME: tmp, USERPROFILE: tmp },
    });
    assert.equal(st.status, 0);
    assert.ok(st.stdout.includes('"installed": true'));

    const uninst = spawnSync(process.execPath, [installer, "uninstall", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
      env: { ...process.env, HOME: tmp, USERPROFILE: tmp },
    });
    assert.equal(uninst.status, 0, uninst.stderr);
    assert.equal(fs.existsSync(targetDir), false);

    const cfgAfterUninstall = JSON.parse(fs.readFileSync(configPath, "utf8")) as {
      plugins: Record<string, unknown>;
    };
    assert.equal("safelatch" in cfgAfterUninstall.plugins, false);

    // Also verify CLI `safelatch install --config <dir>` works end-to-end
    const cliConfigDir = path.join(tmp, "gemini-config");
    const cliInst = runCli(["install", "--config", cliConfigDir], { homeDir: tmp });
    assert.equal(cliInst.exitCode, 0);
    assert.equal(fs.existsSync(path.join(cliConfigDir, "plugins", "safelatch", "plugin.json")), true);
    const cliUninst = runCli(["uninstall", "--config", cliConfigDir], { homeDir: tmp });
    assert.equal(cliUninst.exitCode, 0);
    assert.equal(fs.existsSync(path.join(cliConfigDir, "plugins", "safelatch")), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("audit tool returns an MCP error for missing or invalid paths", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-mcp-invalid-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const runtime = { cwd: tmp, homeDir: tmp, dataDir: tmp, env: {} };
  for (const invalid of ["missing", "", 123]) {
    const response = processJsonRpcRequest({
      jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: "safelatch_audit", arguments: { path: invalid } },
    }, runtime) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(response.result.isError, true);
    assert.match(response.result.content[0]!.text, /Audit path/);
  }
});
