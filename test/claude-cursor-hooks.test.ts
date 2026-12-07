import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { runCli } from "../src/cli/runner.js";
import { handleHostPreToolUse } from "../src/hook/protocol.js";
import { listSnapshots, restoreSnapshot } from "../src/snapshot/store.js";

function workspace(t: { after(callback: () => void): void }) {
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-host-"));
  t.after(() => fs.rmSync(homeDir, { recursive: true, force: true }));
  const cwd = path.join(homeDir, "workspace");
  fs.mkdirSync(cwd);
  return { cwd, homeDir, dataDir: path.join(homeDir, "data"), env: {} };
}

test("Claude Code Bash and structured edits reuse guard, snapshot, and restore", (t) => {
  const opts = workspace(t);
  const file = path.join(opts.cwd, "note.txt");
  fs.writeFileSync(file, "original");
  const hook = (tool_name: string, tool_input: Record<string, unknown>) => handleHostPreToolUse({
    hook_event_name: "PreToolUse", tool_name, tool_input, cwd: opts.cwd,
  }, opts);
  assert.deepEqual(hook("Bash", { command: "sed -i 's/original/edited/' note.txt" }), {});
  for (const name of ["Write", "Edit", "MultiEdit"]) {
    assert.deepEqual(hook(name, { file_path: file, edits: [{ old_string: "original", new_string: "edited" }] }), {});
  }
  const nb = path.join(opts.cwd, "demo.ipynb");
  fs.writeFileSync(nb, "{}");
  assert.deepEqual(hook("NotebookEdit", { notebook_path: nb }), {});
  const snaps = listSnapshots(opts.cwd, opts.dataDir, opts.homeDir);
  assert.equal(snaps.length, 5);
  fs.writeFileSync(file, "edited");
  fs.writeFileSync(nb, '{"edited":true}');
  restoreSnapshot(opts.cwd, opts.dataDir, snaps[0]!.id, { homeDir: opts.homeDir });
  assert.equal(fs.readFileSync(nb, "utf8"), "{}");
  restoreSnapshot(opts.cwd, opts.dataDir, snaps[1]!.id, { homeDir: opts.homeDir });
  assert.equal(fs.readFileSync(file, "utf8"), "original");

  assert.match(JSON.stringify(hook("Bash", { command: "rm -rf /" })), /"permissionDecision":"deny".*G001/);
  assert.match(JSON.stringify(hook("Bash", { command: "cat .env" })), /"permissionDecision":"ask".*G103/);
  assert.match(JSON.stringify(hook("Edit", { file_path: path.join(opts.cwd, ".claude", "settings.local.json") })),
    /"permissionDecision":"deny".*G004/);
  assert.match(JSON.stringify(hook("Write", { file_path: path.join(opts.homeDir, ".claude", "settings.json") })),
    /"permissionDecision":"deny".*G004/);
  assert.deepEqual(hook("mcp__example__read", { file_path: file }), {});
});

test("Cursor shell uses host permissions and snapshots, while MCP launcher metadata stays read-only", (t) => {
  const opts = workspace(t);
  const payload = { workspace_roots: [opts.cwd], cwd: opts.cwd };
  const run = (command: string) => handleHostPreToolUse({
    ...payload, hook_event_name: "beforeShellExecution", command,
  }, opts);
  assert.deepEqual(run("echo hello > demo.txt"), { permission: "allow" });
  assert.match(JSON.stringify(run("cat .env")), /"permission":"ask".*G103/);
  assert.equal(listSnapshots(opts.cwd, opts.dataDir, opts.homeDir)[0]?.files[0]?.rel, "demo.txt");
  assert.deepEqual(handleHostPreToolUse({
    ...payload, hook_event_name: "beforeMCPExecution", tool_name: "inspect", command: "example --output result.txt",
  }, opts), { permission: "allow" });
  assert.match(JSON.stringify(handleHostPreToolUse({
    ...payload, hook_event_name: "beforeMCPExecution", tool_name: "inspect", command: "example --config .env",
  }, opts)), /"permission":"ask".*G103/);
  assert.equal(listSnapshots(opts.cwd, opts.dataDir, opts.homeDir).length, 1);
});

test("host installation and uninstallation preserve unrelated Claude and Cursor hooks", (t) => {
  const opts = workspace(t);
  const existing = {
    "claude-code": { hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "cc-safety-net" }] }] } },
    cursor: { version: 1, hooks: { beforeShellExecution: [{ command: "existing-check" }] } },
  };
  for (const [host, cfg] of Object.entries(existing)) {
    const configPath = path.join(opts.homeDir, host, host === "cursor" ? "hooks.json" : "settings.json");
    fs.mkdirSync(path.dirname(configPath));
    fs.writeFileSync(configPath, JSON.stringify(cfg));
    const install = ["install", "--host", host, "--config", configPath];
    assert.equal(runCli(install, opts).exitCode, 0);
    const first = fs.readFileSync(configPath, "utf8");
    assert.match(first, /safelatch/);
    assert.equal(runCli(install, opts).exitCode, 0);
    assert.equal(fs.readFileSync(configPath, "utf8"), first);
    assert.equal(runCli(["uninstall", "--host", host, "--config", configPath], opts).exitCode, 0);
    assert.deepEqual(JSON.parse(fs.readFileSync(configPath, "utf8")), cfg);
  }
  const customClaude = path.join(opts.homeDir, "custom-claude");
  const env = {
    ...process.env, HOME: opts.homeDir, USERPROFILE: opts.homeDir, CLAUDE_CONFIG_DIR: customClaude,
    GEMINI_HOME: path.join(opts.homeDir, ".gemini"), SAFELATCH_DATA_DIR: opts.dataDir,
  };
  const installed = spawnSync(process.execPath, ["scripts/install.mjs", "install", "--host", "all"], { env, encoding: "utf8" });
  assert.equal(installed.status, 0, installed.stderr);
  const wrapper = path.join(customClaude, "safelatch", "scripts", "hook.mjs");
  const configPath = path.join(customClaude, "settings.json");
  const guard = spawnSync(process.execPath, [wrapper, "claude-pre-tool-use", configPath], {
    input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Edit", tool_input: { file_path: configPath }, cwd: opts.cwd }),
    env, encoding: "utf8",
  });
  assert.equal(guard.status, 0, guard.stderr);
  assert.match(guard.stdout, /"permissionDecision":"deny".*G004/);
  const tamperClaudeDir = handleHostPreToolUse({
    hook_event_name: "PreToolUse", tool_name: "Bash",
    tool_input: { command: `rm -rf "${path.join(opts.homeDir, ".claude", "safelatch")}"` }, cwd: opts.cwd,
  }, opts);
  assert.match(JSON.stringify(tamperClaudeDir), /"permissionDecision":"deny".*G004/);
  const tamperCursorDir = handleHostPreToolUse({
    hook_event_name: "beforeShellExecution",
    command: `rm -rf "${path.join(opts.homeDir, ".cursor", "safelatch")}"`, cwd: opts.cwd,
  }, opts);
  assert.match(JSON.stringify(tamperCursorDir), /"permission":"deny".*G004/);

  // Empty stdin fails safe to explicit ask across Claude Code and Cursor hook wrappers
  const emptyClaude = spawnSync(process.execPath, [wrapper, "claude-pre-tool-use", configPath], {
    input: "", env, encoding: "utf8",
  });
  assert.equal(emptyClaude.status, 0, emptyClaude.stderr);
  assert.match(emptyClaude.stdout, /"permissionDecision":"ask".*Empty claude-pre-tool-use stdin payload/);

  const cursorWrapper = path.join(opts.homeDir, ".cursor", "safelatch", "scripts", "hook.mjs");
  const emptyCursor = spawnSync(process.execPath, [cursorWrapper, "cursor-before-shell"], {
    input: "", env, encoding: "utf8",
  });
  assert.equal(emptyCursor.status, 0, emptyCursor.stderr);
  assert.match(emptyCursor.stdout, /"permission":"ask".*Empty cursor-before-shell stdin payload/);

  // status --probe inspects installed wrappers and reports per-host fallback semantics
  const probeRes = runCli(["status", "--probe"], { cwd: opts.cwd, homeDir: opts.homeDir, dataDir: opts.dataDir, env });
  assert.equal(probeRes.exitCode, 0);
  const probeJson = JSON.parse(probeRes.stdout) as {
    hostProbe: Record<string, { installed: boolean; healthy: boolean; emptyStdinFallback: string }>;
  };
  assert.equal(probeJson.hostProbe.antigravity.healthy, true);
  assert.equal(probeJson.hostProbe["claude-code"].healthy, true);
  assert.equal(probeJson.hostProbe.cursor.healthy, true);
  assert.equal(probeJson.hostProbe["claude-code"].emptyStdinFallback, "ask");
});
