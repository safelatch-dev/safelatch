import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { loadConfig, resolveLegacyDataDirs, type GuardConfig } from "../config.js";
import {
  inferPlatform,
  isInsideWorkspace,
  normalizeForCompare,
  resolveTargetPath,
  type PathContext,
} from "../guard/paths.js";
import { parseShellCommands } from "../guard/shell-parse.js";
import { commandContexts, extractShellMutationTargets } from "../guard/shell-targets.js";
import { appendLog } from "../log.js";

const EXCLUDED_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", ".test-dist"]);
const MAX_DIFF_BYTES = 10 * 1024 * 1024;
const INFLIGHT_GRACE_MS = 60_000;

export interface SnapshotFileEntry {
  rel: string;
  sha256?: string;
  size: number;
  existed: boolean;
}

export interface SnapshotSkippedEntry {
  rel: string;
  reason: string;
  size?: number;
}

export interface SnapshotManifest {
  id: string;
  createdAt: string;
  workspaceRoot: string;
  conversationId?: string;
  toolName: string;
  command?: string;
  files: SnapshotFileEntry[];
  skipped?: SnapshotSkippedEntry[];
}

export interface SnapshotSummary extends SnapshotManifest {
  dirPath: string;
  sourceDataDir?: string;
}

export interface CaptureSnapshotInput {
  toolName: string;
  commandLine?: string;
  commandLines?: string[];
  fileTargets: string[];
  ctx: PathContext;
  config: GuardConfig;
  dataDir: string;
  conversationId?: string;
  stepIdx?: number;
}

export interface RestoreResult {
  snapshotId: string;
  preRestoreSnapshotId?: string;
  restored: string[];
  deleted: string[];
  skipped: string[];
  captureSkipped?: SnapshotSkippedEntry[];
  dryRun: boolean;
}

function resolveRealPath(p: string): string {
  const realpath = fs.realpathSync.native ?? fs.realpathSync;
  return realpath(p);
}

function getWorkspaceKey(workspaceRoot: string): string {
  const canonical = fs.existsSync(workspaceRoot) ? resolveRealPath(workspaceRoot) : workspaceRoot;
  const platform = /^[a-zA-Z]:[\\/]/.test(canonical)
    ? "win32"
    : inferPlatform({ cwd: canonical, workspacePaths: [canonical], homeDir: canonical });
  const norm = normalizeForCompare(canonical, platform);
  return crypto.createHash("sha1").update(norm).digest("hex").slice(0, 16);
}

function getSnapshotsRoot(dataDir: string): string {
  return path.join(dataDir, "snapshots");
}

function getBlobsRoot(dataDir: string): string {
  return path.join(getSnapshotsRoot(dataDir), "blobs");
}

function getBlobPath(dataDir: string, sha256: string): string {
  return path.join(getBlobsRoot(dataDir), sha256.slice(0, 2), sha256);
}

function toPosixRel(wsRoot: string, absPath: string): string {
  return path.relative(wsRoot, absPath).replace(/\\/g, "/");
}

function writeFileAtomic(
  destPath: string,
  data: Buffer | string,
  opts: { mode?: number; requireAtomic?: boolean } = {},
): void {
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  const tmpPath = `${destPath}.tmp.${process.pid}.${crypto.randomBytes(3).toString("hex")}`;
  const fd = fs.openSync(tmpPath, "wx");
  try {
    try {
      fs.writeFileSync(fd, data);
    } finally {
      fs.closeSync(fd);
    }
    try {
      const existing = fs.lstatSync(destPath);
      if (existing.isFile()) fs.chmodSync(destPath, 0o666);
    } catch {
      // Target does not exist or cannot be stat'd
    }
    try {
      fs.renameSync(tmpPath, destPath);
    } catch (error) {
      if (opts.requireAtomic) throw error;
      fs.copyFileSync(tmpPath, destPath);
    }
    if (opts.mode !== undefined) fs.chmodSync(destPath, opts.mode);
  } finally {
    fs.rmSync(tmpPath, { force: true });
  }
}

function isSafeRelativeChild(wsRoot: string, rel: string, checkSymlinks: boolean): string | null {
  if (!rel || path.isAbsolute(rel)) return null;
  const resolved = path.resolve(wsRoot, rel);
  const back = path.relative(wsRoot, resolved);
  if (!back || back === ".." || back.startsWith(`..${path.sep}`) || path.isAbsolute(back)) {
    return null;
  }

  if (checkSymlinks && fs.existsSync(wsRoot)) {
    const realWs = resolveRealPath(wsRoot);
    const segments = back.split(path.sep).filter(Boolean);
    let current = wsRoot;
    for (let i = 0; i < segments.length; i++) {
      current = path.join(current, segments[i]!);
      if (!fs.existsSync(current)) break;
      try {
        const lst = fs.lstatSync(current);
        if (lst.isSymbolicLink()) {
          return null;
        }
        // Check intermediate directory realpath containment
        if (i < segments.length - 1 && lst.isDirectory()) {
          const realCur = resolveRealPath(current);
          const relReal = path.relative(realWs, realCur);
          if (relReal === ".." || relReal.startsWith(`..${path.sep}`) || path.isAbsolute(relReal)) {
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

function findOwningWorkspace(absTarget: string, wsRoots: string[]): string | null {
  const realTarget = fs.existsSync(absTarget) ? resolveRealPath(absTarget) : absTarget;
  for (const root of wsRoots) {
    const resolvedRoot = path.resolve(root);
    const realRoot = fs.existsSync(resolvedRoot) ? resolveRealPath(resolvedRoot) : resolvedRoot;
    const rel = path.relative(realRoot, realTarget);
    if (rel && rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel)) {
      return resolvedRoot;
    }
    const lexRel = path.relative(resolvedRoot, absTarget);
    if (lexRel && lexRel !== ".." && !lexRel.startsWith(`..${path.sep}`) && !path.isAbsolute(lexRel)) {
      return resolvedRoot;
    }
  }
  return null;
}

function extractCommandTargets(commandLine: string, ctx: PathContext): string[] {
  const cmds = parseShellCommands(commandLine);
  const targets: string[] = [];

  for (const { cmd, ctx: currentCtx } of commandContexts(cmds, ctx)) {
    const extracted = extractShellMutationTargets(cmd, currentCtx);
    targets.push(...extracted.snapshotCandidates);
  }
  return targets;
}

function collectFilesFromTarget(
  absTarget: string,
  wsRoot: string,
  maxFileBytes: number,
  collected: Map<string, { absPath: string; existed: boolean; bytes?: Buffer; size: number }>,
  state: { totalBytes: number; maxSnapshotBytes: number; skipped: SnapshotSkippedEntry[] },
): void {
  let lstat: fs.Stats | null = null;
  try {
    lstat = fs.lstatSync(absTarget);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    const rel = toPosixRel(wsRoot, absTarget);
    if (rel && !rel.startsWith("..")) {
      collected.set(rel, { absPath: absTarget, existed: false, size: 0 });
    }
    return;
  }

  if (lstat.isSymbolicLink()) return;

  const baseName = path.basename(absTarget);
  if (lstat.isDirectory()) {
    if (EXCLUDED_DIRS.has(baseName)) return;
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(absTarget, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      collectFilesFromTarget(
        path.join(absTarget, entry.name),
        wsRoot,
        maxFileBytes,
        collected,
        state,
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
      reason: `exceeds maxFileBytes (${lstat.size} > ${maxFileBytes})`,
    });
    return;
  }
  if (state.totalBytes + lstat.size > state.maxSnapshotBytes) {
    state.skipped.push({
      rel,
      size: lstat.size,
      reason: `exceeds maxSnapshotBytes (${state.maxSnapshotBytes})`,
    });
    return;
  }

  const bytes = fs.readFileSync(absTarget);
  state.totalBytes += bytes.length;
  collected.set(rel, { absPath: absTarget, existed: true, bytes, size: bytes.length });
}

function getBlobSizeMap(blobsRoot: string): { totalBytes: number; sizes: Map<string, number> } {
  const sizes = new Map<string, number>();
  let totalBytes = 0;
  if (!fs.existsSync(blobsRoot)) return { totalBytes, sizes };

  for (const shard of fs.readdirSync(blobsRoot, { withFileTypes: true })) {
    if (!shard.isDirectory()) continue;
    const shardDir = path.join(blobsRoot, shard.name);
    for (const blob of fs.readdirSync(shardDir, { withFileTypes: true })) {
      if (!blob.isFile() || blob.name.includes(".tmp.")) continue;
      try {
        const sz = fs.statSync(path.join(shardDir, blob.name)).size;
        sizes.set(blob.name, sz);
        totalBytes += sz;
      } catch {
        // Ignore concurrent deletion
      }
    }
  }
  return { totalBytes, sizes };
}

function reserveUniqueSnapshotDir(wsBucketDir: string, stepIdx?: number): { id: string; snapDir: string } {
  fs.mkdirSync(wsBucketDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.-]/g, "");
  for (let attempt = 0; attempt < 32; attempt++) {
    const suffix = attempt === 0 ? "" : `_${process.pid}_${crypto.randomBytes(2).toString("hex")}`;
    const id = `${stamp}_${stepIdx ?? 0}${suffix}`;
    const snapDir = path.join(wsBucketDir, id);
    try {
      fs.mkdirSync(snapDir);
      return { id, snapDir };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") continue;
      throw err;
    }
  }
  const fallbackId = `${stamp}_${stepIdx ?? 0}_${process.pid}_${crypto.randomBytes(4).toString("hex")}`;
  const snapDir = path.join(wsBucketDir, fallbackId);
  fs.mkdirSync(snapDir);
  return { id: fallbackId, snapDir };
}

export function capturePreToolSnapshot(input: CaptureSnapshotInput): string | undefined {
  if (!input.config.snapshot.enabled) return undefined;
  const wsRoots = input.ctx.workspacePaths.length > 0 ? input.ctx.workspacePaths : [input.ctx.cwd];
  const rawTargets: string[] = [];
  const seenNormTargets = new Set<string>();
  const platform = inferPlatform(input.ctx);

  const pushTarget = (resolved: string) => {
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

  const cmdLines = input.commandLines?.length
    ? input.commandLines
    : input.commandLine
      ? [input.commandLine]
      : [];
  for (const cmdLine of cmdLines) {
    for (const target of extractCommandTargets(cmdLine, input.ctx)) {
      pushTarget(target);
    }
  }

  if (rawTargets.length === 0) return undefined;

  const primaryWsRoot =
    findOwningWorkspace(rawTargets[0]!, wsRoots) ?? path.resolve(wsRoots[0] ?? input.ctx.cwd);

  const collected = new Map<string, { absPath: string; existed: boolean; bytes?: Buffer; size: number }>();
  const state: { totalBytes: number; maxSnapshotBytes: number; skipped: SnapshotSkippedEntry[] } = {
    totalBytes: 0,
    maxSnapshotBytes: input.config.snapshot.maxSnapshotBytes,
    skipped: [],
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
      state,
    );
    for (const skippedEntry of state.skipped.slice(beforeSkipped)) {
      appendLog(input.dataDir, {
        t: new Date().toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: `file ${skippedEntry.rel} ${skippedEntry.reason}`,
      });
    }
  }

  if (collected.size === 0) return undefined;

  const blobsRoot = getBlobsRoot(input.dataDir);
  let currentTotal = getBlobSizeMap(blobsRoot).totalBytes;
  if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
    gcSnapshots(input.dataDir, input.config);
    currentTotal = getBlobSizeMap(blobsRoot).totalBytes;
    if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
      appendLog(input.dataDir, {
        t: new Date().toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: "snapshot storage exceeds maxTotalBytes",
      });
      return undefined;
    }
  }

  const wsKey = getWorkspaceKey(primaryWsRoot);
  const wsBucketDir = path.join(getSnapshotsRoot(input.dataDir), wsKey);
  const { id, snapDir } = reserveUniqueSnapshotDir(wsBucketDir, input.stepIdx);

  const entries: SnapshotFileEntry[] = [];
  for (const [rel, item] of collected.entries()) {
    if (!item.existed || !item.bytes) {
      entries.push({ rel, size: 0, existed: false });
      continue;
    }
    const sha256 = crypto.createHash("sha256").update(item.bytes).digest("hex");
    const blobPath = getBlobPath(input.dataDir, sha256);
    if (!fs.existsSync(blobPath)) {
      writeFileAtomic(blobPath, item.bytes);
    }
    entries.push({ rel, sha256, size: item.size, existed: true });
  }

  const manifest: SnapshotManifest = {
    id,
    createdAt: new Date().toISOString(),
    workspaceRoot: primaryWsRoot,
    conversationId: input.conversationId,
    toolName: input.toolName,
    command: input.commandLine ?? (cmdLines.length > 0 ? cmdLines.join(" && ") : undefined),
    files: entries,
    ...(state.skipped.length > 0 ? { skipped: state.skipped } : {}),
  };
  writeFileAtomic(path.join(snapDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  return id;
}

function resolveSnapshotWorkspaceRoot(workspaceRoot: string, dataDir: string): string {
  const start = path.resolve(workspaceRoot);
  let cur = start;
  while (true) {
    const bucket = path.join(getSnapshotsRoot(dataDir), getWorkspaceKey(cur));
    if (fs.existsSync(bucket)) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return start;
}

function readSnapshotsFromDataDir(workspaceRoot: string, sourceDataDir: string): SnapshotSummary[] {
  const effectiveRoot = resolveSnapshotWorkspaceRoot(workspaceRoot, sourceDataDir);
  const wsKey = getWorkspaceKey(effectiveRoot);
  const wsBucketDir = path.join(getSnapshotsRoot(sourceDataDir), wsKey);
  if (!fs.existsSync(wsBucketDir)) return [];

  const out: SnapshotSummary[] = [];
  for (const entry of fs.readdirSync(wsBucketDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const snapDir = path.join(wsBucketDir, entry.name);
    const manifestPath = path.join(snapDir, "manifest.json");
    if (!fs.existsSync(manifestPath)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as SnapshotManifest;
      out.push({ ...parsed, dirPath: snapDir, sourceDataDir });
    } catch {
      // Skip corrupted manifest
    }
  }
  return out;
}

export function listSnapshots(workspaceRoot: string, dataDir: string, homeDir?: string): SnapshotSummary[] {
  const seenIds = new Set<string>();
  const out: SnapshotSummary[] = [];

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

function findSnapshot(workspaceRoot: string, dataDir: string, snapshotId: string, homeDir?: string): SnapshotSummary {
  const all = listSnapshots(workspaceRoot, dataDir, homeDir);
  const found = all.find((s) => s.id === snapshotId);
  if (!found) {
    throw new Error(`Snapshot "${snapshotId}" not found for workspace ${workspaceRoot}`);
  }
  return found;
}

function isProbablyBinary(buf: Buffer): boolean {
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

interface DiffOp {
  type: " " | "-" | "+";
  line: string;
  oldIdx: number;
  newIdx: number;
}

function splitDiffLines(text: string): string[] {
  const normalized = text.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

function computeDiffOps(beforeLines: string[], afterLines: string[]): DiffOp[] {
  const m = beforeLines.length;
  const n = afterLines.length;
  let prefix = 0;
  while (prefix < m && prefix < n && beforeLines[prefix] === afterLines[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (
    suffix < m - prefix &&
    suffix < n - prefix &&
    beforeLines[m - 1 - suffix] === afterLines[n - 1 - suffix]
  ) {
    suffix++;
  }

  const ops: DiffOp[] = [];
  for (let i = 0; i < prefix; i++) {
    ops.push({ type: " ", line: beforeLines[i]!, oldIdx: i, newIdx: i });
  }

  const midM = m - prefix - suffix;
  const midN = n - prefix - suffix;

  if (midM > 0 || midN > 0) {
    if (midM * midN > 2_500_000) {
      for (let i = 0; i < midM; i++) {
        ops.push({ type: "-", line: beforeLines[prefix + i]!, oldIdx: prefix + i, newIdx: prefix });
      }
      for (let j = 0; j < midN; j++) {
        ops.push({ type: "+", line: afterLines[prefix + j]!, oldIdx: prefix + midM, newIdx: prefix + j });
      }
    } else {
      const cols = midN + 1;
      const dp = new Uint32Array((midM + 1) * cols);
      for (let i = midM - 1; i >= 0; i--) {
        const bLine = beforeLines[prefix + i]!;
        const row = i * cols;
        const nextRow = (i + 1) * cols;
        for (let j = midN - 1; j >= 0; j--) {
          if (bLine === afterLines[prefix + j]!) {
            dp[row + j] = dp[nextRow + j + 1]! + 1;
          } else {
            const down = dp[nextRow + j]!;
            const right = dp[row + j + 1]!;
            dp[row + j] = down >= right ? down : right;
          }
        }
      }
      let i = 0;
      let j = 0;
      while (i < midM && j < midN) {
        if (beforeLines[prefix + i] === afterLines[prefix + j]) {
          ops.push({ type: " ", line: beforeLines[prefix + i]!, oldIdx: prefix + i, newIdx: prefix + j });
          i++;
          j++;
        } else if (dp[(i + 1) * cols + j]! >= dp[i * cols + j + 1]!) {
          ops.push({ type: "-", line: beforeLines[prefix + i]!, oldIdx: prefix + i, newIdx: prefix + j });
          i++;
        } else {
          ops.push({ type: "+", line: afterLines[prefix + j]!, oldIdx: prefix + i, newIdx: prefix + j });
          j++;
        }
      }
      while (i < midM) {
        ops.push({ type: "-", line: beforeLines[prefix + i]!, oldIdx: prefix + i, newIdx: prefix + j });
        i++;
      }
      while (j < midN) {
        ops.push({ type: "+", line: afterLines[prefix + j]!, oldIdx: prefix + i, newIdx: prefix + j });
        j++;
      }
    }
  }

  for (let k = 0; k < suffix; k++) {
    const oldIdx = m - suffix + k;
    const newIdx = n - suffix + k;
    ops.push({ type: " ", line: beforeLines[oldIdx]!, oldIdx, newIdx });
  }
  return ops;
}

function formatUnifiedHunks(beforeLines: string[], afterLines: string[], context = 3): string[] {
  const ops = computeDiffOps(beforeLines, afterLines);
  const changedIndices: number[] = [];
  for (let i = 0; i < ops.length; i++) {
    if (ops[i]!.type !== " ") changedIndices.push(i);
  }
  if (changedIndices.length === 0) return [];

  const groups: Array<{ start: number; end: number }> = [];
  let gStart = Math.max(0, changedIndices[0]! - context);
  let gEnd = Math.min(ops.length - 1, changedIndices[0]! + context);
  for (let k = 1; k < changedIndices.length; k++) {
    const idx = changedIndices[k]!;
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

  const out: string[] = [];
  for (const g of groups) {
    let oldCount = 0;
    let newCount = 0;
    let firstOld = -1;
    let firstNew = -1;
    const body: string[] = [];
    for (let i = g.start; i <= g.end; i++) {
      const op = ops[i]!;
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

export function diffSnapshot(workspaceRoot: string, dataDir: string, snapshotId: string, homeDir?: string): string {
  const snap = findSnapshot(workspaceRoot, dataDir, snapshotId, homeDir);
  const wsRoot = fs.existsSync(snap.workspaceRoot)
    ? snap.workspaceRoot
    : resolveSnapshotWorkspaceRoot(workspaceRoot, snap.sourceDataDir ?? dataDir);
  const blobDataDir = snap.sourceDataDir ?? dataDir;
  const sections: string[] = [];

  for (const entry of snap.files) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel, true);
    if (!absTarget) continue;

    let beforeBuf: Buffer | null = null;
    if (entry.existed && entry.sha256) {
      const blobPath = getBlobPath(blobDataDir, entry.sha256);
      if (fs.existsSync(blobPath)) {
        beforeBuf = fs.readFileSync(blobPath);
      }
    }

    let afterBuf: Buffer | null = null;
    if (fs.existsSync(absTarget)) {
      const lst = fs.lstatSync(absTarget);
      if (lst.isFile() && !lst.isSymbolicLink()) {
        if (lst.size > MAX_DIFF_BYTES) {
          sections.push(`--- snapshot/${entry.rel}`);
          sections.push(`+++ workspace/${entry.rel}`);
          sections.push(`[File too large to diff: ${lst.size} bytes > ${MAX_DIFF_BYTES}]`);
          continue;
        }
        afterBuf = fs.readFileSync(absTarget);
      }
    }

    if (beforeBuf && afterBuf && beforeBuf.equals(afterBuf)) continue;
    if (!beforeBuf && !afterBuf) continue;

    sections.push(`--- snapshot/${entry.rel}`);
    sections.push(`+++ workspace/${entry.rel}`);

    if ((beforeBuf && isProbablyBinary(beforeBuf)) || (afterBuf && isProbablyBinary(afterBuf))) {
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

function readRestoreTarget(target: string): fs.Stats | undefined {
  try {
    return fs.lstatSync(target);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

export function restoreSnapshot(
  workspaceRoot: string,
  dataDir: string,
  snapshotId: string,
  opts: { file?: string; dryRun?: boolean; force?: boolean; homeDir?: string } = {},
): RestoreResult {
  const requestedRoot = path.resolve(workspaceRoot);
  const snap = findSnapshot(requestedRoot, dataDir, snapshotId, opts.homeDir);
  const wsRoot = fs.existsSync(snap.workspaceRoot)
    ? snap.workspaceRoot
    : resolveSnapshotWorkspaceRoot(requestedRoot, snap.sourceDataDir ?? dataDir);
  const blobDataDir = snap.sourceDataDir ?? dataDir;
  let selected = snap.files;
  if (opts.file) {
    const normFilter = opts.file.replace(/\\/g, "/").replace(/^\.\//, "");
    const subPrefix = requestedRoot !== wsRoot ? toPosixRel(wsRoot, requestedRoot) : "";
    const prefixedFilter = subPrefix && !subPrefix.startsWith("..") ? `${subPrefix}/${normFilter}` : normFilter;
    selected = snap.files.filter((f) => f.rel === normFilter || f.rel === prefixedFilter);
  }

  const restored: string[] = [];
  const deleted: string[] = [];
  const skipped: string[] = [];

  const plan: Array<{ rel: string; target: string; blob?: string; expectedSha256?: string; current?: fs.Stats }> = [];
  for (const entry of selected) {
    const target = isSafeRelativeChild(wsRoot, entry.rel, true);
    const blob = entry.existed && entry.sha256 && /^[0-9a-f]{64}$/.test(entry.sha256)
      ? getBlobPath(blobDataDir, entry.sha256)
      : undefined;
    if (!target || (entry.existed && (!blob || !fs.existsSync(blob)))) {
      skipped.push(entry.rel);
      continue;
    }
    const current = readRestoreTarget(target);
    if (current?.isSymbolicLink() || (!entry.existed && !current)) {
      skipped.push(entry.rel);
      continue;
    }
    if (current && !current.isFile() && !opts.force) {
      throw new Error(`Restore stopped before changing files: "${entry.rel}" is no longer a regular file. Inspect it before using --force.`);
    }
    plan.push({ rel: entry.rel, target, blob, expectedSha256: entry.existed ? entry.sha256 : undefined, current });
  }

  for (const { rel, blob, expectedSha256 } of plan) {
    if (!blob) continue;
    if (!fs.existsSync(blob)) throw new Error(`Restore source is no longer available: "${rel}"`);
    if (expectedSha256) {
      const actualSha256 = crypto.createHash("sha256").update(fs.readFileSync(blob)).digest("hex");
      if (actualSha256 !== expectedSha256) {
        throw new Error(
          `Restore stopped before changing files: snapshot blob for "${rel}" failed SHA-256 integrity check (expected ${expectedSha256}, got ${actualSha256}).`,
        );
      }
    }
  }

  let preRestoreSnapshotId: string | undefined;
  if (!opts.dryRun && plan.some((item) => item.current)) {
    const config = loadConfig([wsRoot], dataDir, opts.homeDir);
    try {
      preRestoreSnapshotId = capturePreToolSnapshot({
        toolName: "safelatch-restore",
        fileTargets: plan.filter((item) => item.current).map((item) => item.target),
        ctx: { cwd: wsRoot, workspacePaths: [wsRoot], homeDir: wsRoot },
        config: { ...config, snapshot: { ...config.snapshot, enabled: true } },
        dataDir,
        stepIdx: 0,
      });
      const backup = preRestoreSnapshotId && readSnapshotsFromDataDir(wsRoot, dataDir)
        .find((item) => item.id === preRestoreSnapshotId);
      const entries = new Map(backup ? backup.files.map((file) => [file.rel, file]) : []);
      for (const { rel, target, current } of plan) {
        if (!current || opts.force) continue;
        const saved = entries.get(toPosixRel(wsRoot, target));
        const after = readRestoreTarget(target);
        if (!saved?.existed || !saved.sha256 || saved.size !== current.size ||
            !after?.isFile() || after.ino !== current.ino || after.dev !== current.dev ||
            after.size !== current.size || after.mtimeMs !== current.mtimeMs ||
            after.ctimeMs !== current.ctimeMs ||
            crypto.createHash("sha256").update(fs.readFileSync(target)).digest("hex") !== saved.sha256 ||
            crypto.createHash("sha256").update(fs.readFileSync(getBlobPath(dataDir, saved.sha256))).digest("hex") !== saved.sha256) {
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
    if (blob && !fs.existsSync(blob)) throw new Error(`Restore source is no longer available: "${rel}"`);
  }

  for (const { rel, target, blob, expectedSha256, current } of plan) {
    if (!opts.dryRun) {
      const bytes = blob ? fs.readFileSync(blob) : undefined;
      if (bytes && expectedSha256) {
        const actualSha256 = crypto.createHash("sha256").update(bytes).digest("hex");
        if (actualSha256 !== expectedSha256) {
          throw new Error(
            `Restore stopped: snapshot blob for "${rel}" changed before write (expected ${expectedSha256}, got ${actualSha256}).`,
          );
        }
      }
      if (!isSafeRelativeChild(wsRoot, rel, true)) throw new Error(`Restore target changed: "${rel}"`);
      const now = readRestoreTarget(target);
      if (now?.isSymbolicLink() || (!opts.force &&
          (now?.ino !== current?.ino || now?.dev !== current?.dev ||
           now?.ctimeMs !== current?.ctimeMs || now?.size !== current?.size))) {
        throw new Error(`Restore target changed: "${rel}"`);
      }
      if (!blob || now?.isDirectory()) fs.rmSync(target, { recursive: Boolean(opts.force), force: true });
      if (bytes) {
        writeFileAtomic(target, bytes, { mode: now?.isFile() ? now.mode & 0o777 : undefined, requireAtomic: true });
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
    ...(snap.skipped && snap.skipped.length > 0 ? { captureSkipped: snap.skipped } : {}),
    dryRun: Boolean(opts.dryRun),
  };
}

export function gcSnapshots(
  dataDir: string,
  config: GuardConfig,
): { removedSnapshots: number; removedBlobs: number } {
  const snapsRoot = getSnapshotsRoot(dataDir);
  if (!fs.existsSync(snapsRoot)) return { removedSnapshots: 0, removedBlobs: 0 };

  const now = Date.now();
  const cutoffMs = now - config.snapshot.retentionDays * 24 * 60 * 60 * 1000;
  const allSnaps: Array<{ dirPath: string; createdMs: number; refs: Set<string> }> = [];
  let removedSnapshots = 0;

  for (const bucket of fs.readdirSync(snapsRoot, { withFileTypes: true })) {
    if (!bucket.isDirectory() || bucket.name === "blobs") continue;
    const bucketPath = path.join(snapsRoot, bucket.name);
    for (const snapEntry of fs.readdirSync(bucketPath, { withFileTypes: true })) {
      if (!snapEntry.isDirectory()) continue;
      const snapDir = path.join(bucketPath, snapEntry.name);
      const manifestPath = path.join(snapDir, "manifest.json");

      if (!fs.existsSync(manifestPath)) {
        // Protect concurrent in-flight snapshot writers from premature GC deletion
        try {
          const dirStat = fs.statSync(snapDir);
          if (now - dirStat.mtimeMs < INFLIGHT_GRACE_MS) {
            continue;
          }
        } catch {
          continue;
        }
      }

      let createdMs = 0;
      const refs = new Set<string>();
      try {
        const m = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as SnapshotManifest;
        createdMs = Date.parse(m.createdAt) || 0;
        for (const f of m.files) {
          if (f.sha256) refs.add(f.sha256);
        }
      } catch {
        createdMs = 0;
      }

      if (createdMs < cutoffMs) {
        fs.rmSync(snapDir, { recursive: true, force: true });
        removedSnapshots++;
      } else {
        allSnaps.push({ dirPath: snapDir, createdMs, refs });
      }
    }
  }

  const blobsRoot = getBlobsRoot(dataDir);
  const { totalBytes, sizes } = getBlobSizeMap(blobsRoot);
  const refCounts = new Map<string, number>();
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
      const oldest = allSnaps.shift()!;
      fs.rmSync(oldest.dirPath, { recursive: true, force: true });
      removedSnapshots++;
      for (const sha of oldest.refs) {
        const nextCount = (refCounts.get(sha) ?? 1) - 1;
        refCounts.set(sha, nextCount);
        if (nextCount <= 0) {
          const blobPath = getBlobPath(dataDir, sha);
          if (fs.existsSync(blobPath)) {
            fs.rmSync(blobPath, { force: true });
            removedBlobs++;
          }
          projectedBytes -= sizes.get(sha) ?? 0;
        }
      }
    }
  }

  // Sweep any remaining unreferenced blobs
  if (fs.existsSync(blobsRoot)) {
    for (const shard of fs.readdirSync(blobsRoot, { withFileTypes: true })) {
      if (!shard.isDirectory()) continue;
      const shardDir = path.join(blobsRoot, shard.name);
      for (const blob of fs.readdirSync(shardDir, { withFileTypes: true })) {
        if (blob.isFile() && !blob.name.includes(".tmp.") && (refCounts.get(blob.name) ?? 0) <= 0) {
          fs.rmSync(path.join(shardDir, blob.name), { force: true });
          removedBlobs++;
        }
      }
    }
  }

  return { removedSnapshots, removedBlobs };
}
