# SafeLatch vs. Alternatives

SafeLatch v0.3.2 snapshots supported shell file changes in Antigravity so they can be undone. Antigravity supports rewind, runtime guarding, and offline audit. Claude Code also supports Bash and structured edit snapshots with the runtime guard. Cursor supports shell snapshots and permission decisions. All three support offline audit. See [running alongside cc-safety-net](#2-safelatch-vs-kenryu42cc-safety-net).

## Quick Matrix

| Dimension | Antigravity Strict Mode + `/rewind` | `kenryu42/cc-safety-net` | Static Skill/MCP Scanners | **SafeLatch (`safelatch`)** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Strength** | OS terminal sandboxing + structured file-tool `/rewind` | Mature pre-execution shell command rules across 16 agents | Pre-install Markdown & manifest inspection | **Audit X-Ray (`audit`) + Antigravity Shell Rewind (`#851`) and `PreToolUse` Guard** |
| **Time to First Value (TTFV)** | Immediate inside Antigravity | Passive until blocked | < 30 seconds CLI scan | **Read-only multi-host CLI after package acquisition (`npx -y safelatch@0.3.2 audit`)** |
| **Capabilities & Network X-Ray** | — | — | Varies | **Yes (`hookEvents`, local/remote MCP endpoints, skills, rules)** |
| **Multi-Host Discovery** | Antigravity only | 16 agents | Often single format | **Antigravity + Claude Code + Cursor (targeted config files)** |
| **Shell-Mutation Rollback (`sed -i`, `>`, `Set-Content`)** | Misses direct shell writes (`google-antigravity#851`) | Explicitly out of scope (blocks only) | — | **Yes (`sha256` blobs + `existed: false` shell artifact cleanup)** |
| **Native `Always Allow` Preservation** | Built-in | Native decision semantics | N/A | **Yes (`passDecision: "ask"` avoids Antigravity `{}` = `deny` pitfall)** |
| **Guard Self-Tamper Blocking (`G004`)** | Depends on sandbox | Yes (protects hook config) | N/A | **Yes (`agy plugin disable`, uninstall CLIs, `$GEMINI_HOME` config paths)** |
| **CI / GitHub Code Scanning** | — | — | Sometimes SARIF | **Yes (`--sarif` 2.1.0 + Composite Action `safelatch-dev/safelatch`)** |
| **Dependencies / Network** | Editor binary | Lightweight runtime | Often Python/API dependencies | **0 runtime deps · 0 network calls · 0 `child_process` imports** |

---

## Detailed Comparisons

### 1. SafeLatch vs. Native Antigravity Sandbox & `/rewind`

- **Where Antigravity excels**: OS-level terminal isolation and reverting edits made through structured file-editing tools (`write_file`, `edit_file`).
- **The gap (`google-antigravity#851`)**: When an agent invokes shell utilities (`sed -i`, `perl -i`, `echo ... > file`, `tee`, PowerShell `Set-Content`, `mv`, `rm`), native `/rewind` does not track the mutated shell targets.
- **How SafeLatch complements it**: SafeLatch hooks `PreToolUse`, parses POSIX, `cmd`, and PowerShell AST segments—including chained `verify` commands and `mcp_agy-fast_fast_run_checks` batches—and snapshots affected workspace files *before* the command executes.

### 2. SafeLatch vs. `kenryu42/cc-safety-net`

- **`cc-safety-net`** is an excellent multi-agent command blocker with rich cloud/provider presets and a local GUI.
- **What SafeLatch adds**:
  1. **Reversibility**: Blocking bad commands is only half the story—after a supported mutation, `safelatch diff` previews the change and `safelatch restore` can recover the captured bytes.
  2. **Supply-Chain Audit & X-Ray**: Before trusting a third-party plugin or MCP config, `safelatch audit` inspects scripts, bundles (`scripts/hook.mjs` -> `dist/hook.mjs`), JSONC MCP configs, rules, and skills locally and emits **SARIF 2.1.0** for CI.
- **Can you run both?** Yes. Both tools can remain installed. Set SafeLatch’s global `mode: "ask-only"` if you want it to ask for confirmation on hard-rule matches while the other command blocker stays active. Running two `PreToolUse` hooks adds a second hook invocation per tool call.

### 3. SafeLatch vs. Standalone MCP / Skill Scanners

- Many static scanners focus solely on `SKILL.md` prompt-injection heuristics or require uploading manifests/APIs.
- **SafeLatch** checks the *executable glue* around skills as well (`hooks.json`, wrapper scripts, bundled ESM targets, `mcp_config.json`, `settings.json`), stays **100% offline**, and refuses to penalize normal `https://` SaaS MCP servers while listing configured MCP endpoints with URL credentials redacted. Dynamic external entry points appear as gaps in static coverage. Private repositories need GitHub Code Security for SARIF upload.

## Upgrading from `agy-guard` (`0.1.0`)

`agy-guard` has been renamed to **`SafeLatch` (`safelatch`)** to avoid ecosystem collisions with Antigravity helper scripts (`modue-harness`, `claude-foreman`, etc.) and follow Antigravity's strict plugin naming rules. Running `npx -y safelatch@0.3.2 install` automatically removes old `~/.gemini/config/plugins/agy-guard` hook entries so hooks never double-fire, while preserving access to `.agents/agy-guard.json` and legacy `~/.agy-guard/snapshots` history.
