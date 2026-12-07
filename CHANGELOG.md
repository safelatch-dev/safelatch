# Changelog

All notable changes to `SafeLatch` (`safelatch`, formerly `agy-guard`) will be documented in this file.

## [0.3.2] - 2026-12-07

### Security & Integrity Hardening (Community Feedback Release)
- **Snapshot Store `G004` Self-Defense & Blob SHA-256 Restore Verification**: Added SafeLatch snapshot store roots (`~/.safelatch/snapshots`, `~/.gemini/antigravity/plugin_data/safelatch/snapshots`, and `SAFELATCH_DATA_DIR` / `PLUGIN_DATA` snapshot dirs) to non-overridable `G004` (`deny`) protection, and added pre-write SHA-256 integrity verification of historical snapshot blobs in `safelatch restore` (including `--dry-run`) so tampered or corrupted blobs abort cleanly before touching any workspace file.
- **Explicit Quota-Skip Visibility in Snapshot Manifests**: Recorded oversized files skipped by `maxFileBytes` / `maxSnapshotBytes` inside `manifest.json` (`skipped[]`) without aborting sibling files in the same command, and surfaced skipped entries directly in `safelatch snapshots`, `safelatch diff`, and `safelatch restore` (`captureSkipped`).
- **Cross-Host Empty-Stdin Fail-Safe & `safelatch status --probe`**: Extended empty-stdin fail-ask handling in `src/hook/main.ts` to Claude Code (`claude-pre-tool-use`) and Cursor (`cursor-before-*`) hooks, and added `safelatch status --probe` to inspect installed wrapper/bundle/manifest health and per-host missing-verdict fallback behavior.
- **Expanded `A004` Unpinned Runner Detection**: Caught unpinned `uvx` invocations with value flags (e.g. `uvx --python 3.12 <pkg>`, `uvx --from <pkg>`), `uv tool run <pkg>`, and bare unpinned `npx`/`pnpx`/`bunx` commands while preserving 0 false positives on version-pinned specs and local scripts.
- **Docs & Glama Packaging**: Removed the dead `404` upstream issue link from `README.md` / `README.zh-CN.md`, clarified that `A004` uses structural red-flag rules rather than an HTTPS allowlist, and added a minimal zero-dependency `Dockerfile` for Glama MCP tool inspection.

## [0.3.1] - 2026-12-03

### Fixed
- **Windows 8.3 Short-Path Workspace Containment**: Unified `isInsideWorkspace`, `isInsideAllowedWriteRoots`, and snapshot workspace resolution onto `fs.realpathSync.native ?? fs.realpathSync` so Windows short-name aliases (such as `C:\Users\RUNNER~1\...` vs `C:\Users\runneradmin\...`) match consistently without triggering false `G106` prompts or skipped snapshots.

## [0.3.0] - 2026-12-03

### Added
- **Multi-Host Runtime Hooks (`--host claude-code`, `--host cursor`, `--host all`)**: Extended SafeLatch's `PreToolUse` runtime guard and shared SHA-256 pre-write snapshot rewind to Claude Code (`Bash`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`) and Cursor (`beforeShellExecution`, `beforeMCPExecution`), with idempotent install/uninstall that preserves existing hooks (including `cc-safety-net`) and cross-host `G004` self-defense protecting installed `~/.claude/safelatch`, `~/.cursor/safelatch`, and hook configs.
- **Reproducible Offline Ecosystem Benchmark (`npm run bench:audit`)**: Added 36 labeled synthetic multi-host audit fixtures across `A001`–`A009` and `docs/benchmarks.md` (`24/24` expected findings matched, `0/12` benign false positives, `0/4` standard HTTPS `A004` false positives).
- **CI Recipes & Visual Diagrams**: Added `docs/ci-recipes.md` (GitHub Actions single/monorepo SARIF, PR gates, GitLab CI, and staged Git `pre-commit` hook), `assets/rewind-flow.svg`, and `assets/social-preview.svg` (`scripts/gen-assets.mjs`).

### Changed & Fixed
- **Marketplace & MCP Registry Manifest Alignment**: Aligned `plugin.json` strictly with `https://antigravity.google/schemas/v1/plugin.json` (`logo: "assets/logo.svg"`, removed unsupported top-level keys), shortened `server.json` `description` to `<= 100` chars, normalized `package.json` `bin` paths (`dist/cli.mjs`, `dist/mcp-server.mjs`), scoped npm `files` to exclude the GitHub-only `social-preview.png`, and added independent OIDC publishing (`publish-npm` / `publish-mcp-registry`) to `.github/workflows/release.yml`.
- **Static Audit & Shell Mutation Hardening**: Resolved `scripts/hook.mjs` → `dist/hook.mjs` `pathToFileURL` wrapper imports without false coverage gaps, treated comment-only JSONC `mcp_config.json` cleanly, and expanded shell target tracking (`sed -i.bak` / `-i ''`, `perl -pi.old`, `truncate`, `install`, `cp -t`, PowerShell `sc`/`ac`/`ri`/`mi`/`rni` aliases, `-Enc`, and Windows case folding).

## [0.2.1] - 2026-12-01

- Keep hard guard decisions across workspace modes and snapshot failures. Confirm commands that exceed the parser's depth limit, resolve protected symlink targets, and reduce prompts for path metadata queries.
- Verify the safety backup before restoring existing files. Refuse file-to-directory conflicts by default and add an explicit `--force` option.
- Track precise copy, rename, directory-change, and single-level wildcard snapshot targets.
- Reject unsupported or missing audit targets, report static coverage, redact MCP URL credentials, and discover Claude Code user configuration.
- Refine defensive-language and binary findings. Emit multiple report formats from one CI scan, preserve repository-relative SARIF paths, and allow distinct upload categories.
- Load MCP tools on demand and lead the demo with shell rewind.

## [0.2.0] - 2026-11-30

### Changed & Rebranded
- **Rebranded `agy-guard` -> `SafeLatch` (`safelatch`)** under `https://github.com/safelatch-dev/safelatch`, eliminating ecosystem namespace collisions and aligning with Google Antigravity's `displayName` and `agy plugin validate --strict` rules (`$schema`, 1:1 `icon`, 3 `suggestedPrompts`, clean `mcp_config.json` without duplicate `PLUGIN_ROOT`/`PLUGIN_DATA` env vars).
- **Refocused 3-Layer Defense UX**: Front door now leads with **(1) 10s Zero-Install Security & Capability X-Ray (`audit`)**, **(2) Shell-Aware Pre-Write Snapshot Rewind (`snapshots/diff/restore`)**, and **(3) Cross-Shell & Self-Defending Runtime Guard (`PreToolUse`)**.
- **Antigravity Installer & Legacy Coexistence**: Added native `npx -y safelatch@0.2.0 install` support alongside `agy plugin install`; installer automatically migrates/removes legacy `plugins/agy-guard` hook registration so hooks never double-fire, while `safelatch` continues reading legacy `.agents/agy-guard.json` configs and `~/.agy-guard/snapshots` history.
- **Cleaner `hooks.json` Entrypoint**: Replaced inline `node -e` one-liner with `node ./scripts/hook.mjs` wrapper (verified `0755`, fail-safe `ask`/`{}` fallback, and followed by the static auditor so `dist/hook.mjs` is always inspected).

### Added
- **Multi-Host Discovery & Capability X-Ray**: `safelatch audit` now targets explicit Antigravity (`~/.gemini/config`, `.agents`), Claude Code (`~/.claude`, `.mcp.json`, `.claude/`), and Cursor (`~/.cursor`, `.cursor/`, `.cursorrules`) config files cleanly (without walking caches) and outputs a **Capabilities & Network X-Ray** (`hookEvents`, `mcpLocalServers`, `mcpRemoteEndpoints`, `skillsCount`, `rulesCount`).
- **JSONC Parsing & Refined `A004`**: Added zero-dependency string-aware JSONC comment/trailing-comma parsing; stopped penalizing standard `https://` MCP endpoints while flagging plaintext remote `http://`/`ws://` (`high`), raw IPs/ephemeral tunnels (`medium`), and unpinned `npx -y` / `@latest` / `uvx` runners (`medium`).
- **SARIF 2.1.0 Export & Composite GitHub Action**: Added `--sarif` (`format: "sarif"`) and root `action.yml` (`uses: safelatch-dev/safelatch@v0.2.0`) for GitHub Code Scanning integration.
- **MCP Registry Packaging**: Added `server.json` and `package.json` `"mcpName": "io.github.safelatch-dev/safelatch"`.
- **Shell-Aware Pre-Write Snapshots (Fixing `google-antigravity#851`)**: Expanded pre-tool snapshots to capture shell output redirections (`>`/`>>`/`&>`/`*>`), GNU/BSD `sed -i`, case-sensitive `perl -i`, `tee`, `cp`/`Copy-Item`, PowerShell `Set-Content`/`Add-Content`/`Out-File`, `mcp_agy-fast_fast_run_checks`, and `apply_edits` `verify` shell targets (including `existed: false` cleanup for shell-created files).
- **Targeted Self-Defense Rule `G004` (`deny`)**: Non-downgradable protection blocking `agy plugin disable safelatch`, `safelatch uninstall`, and mutating writes/deletes targeting installed guard plugins or guard config files, with `$GEMINI_HOME` / `$PLUGIN_ROOT` / `$PLUGIN_DATA` expansion.
- **Supply-Chain Hardening**: Pinned every workflow `uses:` reference to immutable 40-character Commit SHAs and added `.github/workflows/scorecard.yml`, tightened `.github/dependabot.yml`, `.gitattributes` `linguist-documentation` markers, and `COMPARISONS.md`.

### Fixed
- Merged `fileTargets` and `commandLines` in `capturePreToolSnapshot` so combined `apply_edits` + `verify` calls snapshot both code edits and verify shell mutations.
- Preserved sibling snapshot targets when a single sibling exceeds `maxFileBytes`.
- Replaced `"plugin root"` fallback file label on `A009` with valid `"plugin.json"`.

---

## [0.1.0] - 2026-11-29 (as `agy-guard`)

### Added
- **Runtime Guard (`PreToolUse` Hook)**: Deterministic rules `G001`–`G003` (`deny`) and `G101`–`G106` (`force_ask`) covering `sh`/`bash`/`cmd`/PowerShell destructive commands, download-to-shell pipes, credential paths, and out-of-workspace file writes.
- **Pre-Write Snapshot & Restore**: Content-addressed `sha256` blob store with Windows-safe IDs, strict quotas (5 MB/file, 50 MB/snapshot, 1 GB total, 7-day TTL), and CLI `snapshots`, `diff`, `restore` (with pre-restore safety backup).
- **Offline Plugin & Config Security Auditor**: Read-only rules `A001`–`A009` with A–F grading and `--json` / `--md` / `--fail-on`.
- **Zero-Dep MCP Server & Installers**: Hand-written stdio JSON-RPC server plus cross-platform installers.
- **Bilingual Support**: English and Simplified Chinese (`lang: "auto" | "en" | "zh"`).
