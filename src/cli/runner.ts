import fs from "node:fs";
import path from "node:path";
import { handleAuditCli } from "../audit/index.js";
import { loadConfig, resolveDataDir, resolveHomeDir } from "../config.js";
import type { PathContext } from "../guard/paths.js";
import { evaluateCommand } from "../guard/rules.js";
import { resolveEffectiveDecision } from "../i18n.js";
import { diffSnapshot, listSnapshots, restoreSnapshot } from "../snapshot/store.js";
import { parseInstallHost, runPluginInstall, runPluginUninstall } from "./install-plugin.js";

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface CliOptions {
  cwd?: string;
  dataDir?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function formatHelp(): string {
  return [
    "safelatch 0.3.2 — Offline AI agent security X-Ray, shell-aware rewind, and PreToolUse guard",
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
    "  safelatch --help | --version",
  ].join("\n");
}

export function runCli(argv: string[], opts: CliOptions = {}): CliResult {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path.resolve(opts.cwd ?? process.cwd());

  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    return { exitCode: 0, stdout: `${formatHelp()}\n`, stderr: "" };
  }
  if (cmd === "-v" || cmd === "--version") {
    return { exitCode: 0, stdout: "0.3.2\n", stderr: "" };
  }

  const rest = argv.slice(1);
  const jsonMode = rest.includes("--json");

  if (cmd === "status") {
    const config = loadConfig([cwd], dataDir, homeDir);
    const probe = rest.includes("--probe");
    const geminiBase = env.GEMINI_HOME?.trim() ? path.resolve(env.GEMINI_HOME.trim()) : path.join(homeDir, ".gemini");
    const claudeBase = env.CLAUDE_CONFIG_DIR?.trim()
      ? path.resolve(env.CLAUDE_CONFIG_DIR.trim())
      : path.join(homeDir, ".claude");
    const cursorBase = path.join(homeDir, ".cursor");
    const checkDir = (dir: string) => {
      const wrapperPath = path.join(dir, "scripts", "hook.mjs");
      const bundlePath = path.join(dir, "dist", "hook.mjs");
      const manifestPath = path.join(dir, "plugin.json");
      const wrapperExists = fs.existsSync(wrapperPath);
      const bundleExists = fs.existsSync(bundlePath);
      const manifestExists = fs.existsSync(manifestPath);
      return {
        dir,
        installed: wrapperExists || bundleExists || manifestExists,
        healthy: wrapperExists && bundleExists && manifestExists,
        wrapperExists,
        bundleExists,
        manifestExists,
      };
    };
    const out: Record<string, unknown> = { version: "0.3.2", cwd, dataDir, config };
    if (probe) {
      out.hostProbe = {
        antigravity: {
          ...checkDir(path.join(geminiBase, "config", "plugins", "safelatch")),
          missingBundleFallback: "ask (wrapper fails safe; raw {} would hard-deny on Antigravity)",
          emptyStdinFallback: "ask",
        },
        "claude-code": {
          ...checkDir(path.join(claudeBase, "safelatch")),
          settingsFile: path.join(claudeBase, "settings.json"),
          settingsExists: fs.existsSync(path.join(claudeBase, "settings.json")),
          missingBundleFallback: "ask via wrapper (unregistered/missing wrapper fails open on Claude Code)",
          emptyStdinFallback: "ask",
        },
        cursor: {
          ...checkDir(path.join(cursorBase, "safelatch")),
          hooksFile: path.join(cursorBase, "hooks.json"),
          hooksExists: fs.existsSync(path.join(cursorBase, "hooks.json")),
          missingBundleFallback: "ask via wrapper",
          emptyStdinFallback: "ask",
        },
      };
    }
    return { exitCode: 0, stdout: `${JSON.stringify(out, null, 2)}\n`, stderr: "" };
  }

  if (cmd === "install" || cmd === "uninstall") {
    const targetDir = getFlagValue(rest, "--target");
    const configArg = getFlagValue(rest, "--config");
    const skipEnable = rest.includes("--skip-enable");
    try {
      const hostValue = getFlagValue(rest, "--host");
      const host = parseInstallHost(hostValue ?? (rest.includes("--host") ? "" : undefined));
      const res =
        cmd === "install"
          ? runPluginInstall({ targetDir, configArg, skipEnable, env, homeDir, host })
          : runPluginUninstall({ targetDir, configArg, env, homeDir, host });
      return { exitCode: res.exitCode, stdout: res.stdout, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}\n` };
    }
  }

  if (cmd === "check") {
    const cmdTokens = rest.filter((a) => a !== "--json");
    const commandLine = cmdTokens.join(" ").trim();
    if (!commandLine) {
      return { exitCode: 1, stdout: "", stderr: "Usage: safelatch check <command> [--json]\n" };
    }
    const ctx: PathContext = { cwd, workspacePaths: [cwd], homeDir, env };
    const config = loadConfig([cwd], dataDir, homeDir);
    const match = config.mode === "off" ? null : evaluateCommand(commandLine, ctx, config);
    const result = resolveEffectiveDecision(match, config, env);
    const flagged = result.ruleId !== null;

    const stdout = jsonMode
      ? `${JSON.stringify(result, null, 2)}\n`
      : flagged
        ? `${result.decision.toUpperCase()} [${result.ruleId}]: ${result.reason}\n`
        : `OK (${result.decision})\n`;
    return { exitCode: flagged ? 2 : 0, stdout, stderr: "" };
  }

  if (cmd === "snapshots") {
    const ws = path.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const snaps = listSnapshots(ws, dataDir, homeDir);
    if (jsonMode) {
      return { exitCode: 0, stdout: `${JSON.stringify(snaps, null, 2)}\n`, stderr: "" };
    }
    if (snaps.length === 0) {
      return { exitCode: 0, stdout: `No snapshots found for ${ws}\n`, stderr: "" };
    }
    const lines = snaps.map((s) => {
      const skipTag =
        s.skipped && s.skipped.length > 0
          ? `  [skipped ${s.skipped.length}: ${s.skipped.map((x) => x.rel).join(", ")}]`
          : "";
      return `${s.id}  ${s.createdAt}  ${s.toolName}  (${s.files.length} file(s))${skipTag}${s.command ? `  ${s.command.slice(0, 60)}` : ""}`;
    });
    return { exitCode: 0, stdout: `${lines.join("\n")}\n`, stderr: "" };
  }

  if (cmd === "diff") {
    const wsFlagVal = getFlagValue(rest, "--workspace");
    const id = rest.find((a) => !a.startsWith("-") && a !== wsFlagVal);
    if (!id) {
      return { exitCode: 1, stdout: "", stderr: "Usage: safelatch diff <id> [--workspace <dir>]\n" };
    }
    const ws = path.resolve(wsFlagVal ?? cwd);
    try {
      const diff = diffSnapshot(ws, dataDir, id, homeDir);
      return { exitCode: 0, stdout: `${diff}\n`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}\n` };
    }
  }

  if (cmd === "restore") {
    const id = rest.find(
      (a) => !a.startsWith("-") && a !== getFlagValue(rest, "--file") && a !== getFlagValue(rest, "--workspace"),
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
        stderr: "Refusing to overwrite workspace without --yes (preview first with --dry-run).\n",
      };
    }
    const ws = path.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const file = getFlagValue(rest, "--file");
    try {
      const res = restoreSnapshot(ws, dataDir, id, { file, dryRun, force: rest.includes("--force"), homeDir });
      return { exitCode: 0, stdout: `${JSON.stringify(res, null, 2)}\n`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}\n` };
    }
  }

  if (cmd === "audit") {
    return handleAuditCli(rest, { cwd, dataDir, homeDir, env });
  }

  return { exitCode: 1, stdout: "", stderr: `Unknown command "${cmd}". Run "safelatch --help".\n` };
}
