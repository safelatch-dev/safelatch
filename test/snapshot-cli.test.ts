import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { runCli } from "../src/cli/runner.js";
import { DEFAULT_CONFIG } from "../src/config.js";
import type { PathContext } from "../src/guard/paths.js";
import {
  capturePreToolSnapshot,
  diffSnapshot,
  gcSnapshots,
  listSnapshots,
  restoreSnapshot,
} from "../src/snapshot/store.js";

function makeTempWorkspace(): { tmp: string; ws: string; dataDir: string; ctx: PathContext } {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-snap-"));
  const ws = path.join(tmp, "workspace");
  const dataDir = path.join(tmp, "data");
  fs.mkdirSync(ws, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  return {
    tmp,
    ws,
    dataDir,
    ctx: { cwd: ws, workspacePaths: [ws], homeDir: tmp },
  };
}

test("snapshot store captures deduplicated blobs, handles existed:false, and excludes build dirs", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.mkdirSync(path.join(ws, "src"), { recursive: true });
    fs.mkdirSync(path.join(ws, "node_modules", "pkg"), { recursive: true });
    fs.writeFileSync(path.join(ws, "src", "a.ts"), "export const v = 1;\n", "utf8");
    fs.writeFileSync(path.join(ws, "src", "b.ts"), "export const v = 1;\n", "utf8");
    fs.writeFileSync(path.join(ws, "node_modules", "pkg", "index.js"), "ignored", "utf8");

    const snapId = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["src/a.ts", "src/b.ts", "src/brand-new.ts", "node_modules/pkg/index.js"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      conversationId: "conv-1",
      stepIdx: 3,
    });
    assert.ok(snapId, "Expected snapshot ID");
    assert.equal(snapId.includes(":"), false, "Snapshot ID must be Windows-safe (no colons)");

    const snaps = listSnapshots(ws, dataDir, tmp);
    assert.equal(snaps.length, 1);
    const manifest = snaps[0]!;
    assert.equal(manifest.files.length, 3);

    const newFileEntry = manifest.files.find((f) => f.rel === "src/brand-new.ts");
    assert.equal(newFileEntry?.existed, false);

    // Content deduplication: a.ts and b.ts have identical content -> 1 blob file
    const blobsDir = path.join(dataDir, "snapshots", "blobs");
    let blobCount = 0;
    for (const sub of fs.readdirSync(blobsDir)) {
      blobCount += fs.readdirSync(path.join(blobsDir, sub)).length;
    }
    assert.equal(blobCount, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("snapshot captures targets of rm / Remove-Item, diffs changes, and restores with pre-restore backup", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.mkdirSync(path.join(ws, "docs"), { recursive: true });
    fs.writeFileSync(path.join(ws, "docs", "note.md"), "original line 1\n", "utf8");

    const snapId = capturePreToolSnapshot({
      toolName: "run_command",
      commandLine: "rm -rf docs",
      fileTargets: [],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 7,
    });
    assert.ok(snapId);

    // Simulate agent modifying and creating a file
    fs.writeFileSync(path.join(ws, "docs", "note.md"), "modified line 2\n", "utf8");

    const diffText = diffSnapshot(ws, dataDir, snapId, tmp);
    assert.ok(diffText.includes("-original line 1"));
    assert.ok(diffText.includes("+modified line 2"));

    // Dry run does not mutate workspace
    const dry = restoreSnapshot(ws, dataDir, snapId, { dryRun: true, homeDir: tmp });
    assert.equal(dry.restored.length, 1);
    assert.equal(fs.readFileSync(path.join(ws, "docs", "note.md"), "utf8"), "modified line 2\n");

    // Actual restore creates pre-restore snapshot and restores original content
    const res = restoreSnapshot(ws, dataDir, snapId, { dryRun: false, homeDir: tmp });
    assert.ok(res.preRestoreSnapshotId);
    assert.equal(fs.readFileSync(path.join(ws, "docs", "note.md"), "utf8"), "original line 1\n");
    assert.equal(listSnapshots(ws, dataDir, tmp).length, 2);

    // Also verify restoring existed:false deletes newly created file
    const snapNew = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["docs/temp-created.txt"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 9,
    });
    assert.ok(snapNew);
    fs.writeFileSync(path.join(ws, "docs", "temp-created.txt"), "hello", "utf8");
    restoreSnapshot(ws, dataDir, snapNew, { dryRun: false, homeDir: tmp });
    assert.equal(fs.existsSync(path.join(ws, "docs", "temp-created.txt")), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("snapshot store enforces quotas and GC removes expired snapshots and orphan blobs", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.writeFileSync(path.join(ws, "big.bin"), Buffer.alloc(1024, 65));
    const smallLimitConfig = {
      ...DEFAULT_CONFIG,
      snapshot: { ...DEFAULT_CONFIG.snapshot, maxFileBytes: 100 },
    };
    const skipped = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["big.bin"],
      ctx,
      config: smallLimitConfig,
      dataDir,
      stepIdx: 1,
    });
    assert.equal(skipped, undefined);

    // Capture a valid snapshot then expire it via timestamp backdate
    const validId = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["big.bin"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 2,
    });
    assert.ok(validId);

    const snaps = listSnapshots(ws, dataDir, tmp);
    const snapDir = snaps[0]!.dirPath;
    const manifestPath = path.join(snapDir, "manifest.json");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
    manifest.createdAt = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
    fs.writeFileSync(manifestPath, JSON.stringify(manifest), "utf8");

    const gc = gcSnapshots(dataDir, DEFAULT_CONFIG);
    assert.equal(gc.removedSnapshots, 1);
    assert.equal(listSnapshots(ws, dataDir, tmp).length, 0);

    // Partial quota eviction: keep newer snapshot, drop ONLY oldest snapshot
    fs.writeFileSync(path.join(ws, "f1.txt"), "A".repeat(600), "utf8");
    const id1 = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["f1.txt"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 10,
    });
    fs.writeFileSync(path.join(ws, "f2.txt"), "B".repeat(600), "utf8");
    const id2 = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["f2.txt"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 11,
    });
    assert.ok(id1 && id2);
    // Backdate id1 slightly so ordering is deterministic
    const snapsTwo = listSnapshots(ws, dataDir, tmp);
    const s1 = snapsTwo.find((s) => s.id === id1)!;
    const m1 = JSON.parse(fs.readFileSync(path.join(s1.dirPath, "manifest.json"), "utf8")) as Record<string, unknown>;
    m1.createdAt = new Date(Date.now() - 60_000).toISOString();
    fs.writeFileSync(path.join(s1.dirPath, "manifest.json"), JSON.stringify(m1), "utf8");

    const quotaCfg = {
      ...DEFAULT_CONFIG,
      snapshot: { ...DEFAULT_CONFIG.snapshot, maxTotalBytes: 700 },
    };
    const gcPartial = gcSnapshots(dataDir, quotaCfg);
    assert.equal(gcPartial.removedSnapshots, 1);
    const remaining = listSnapshots(ws, dataDir, tmp);
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0]?.id, id2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI executes check, snapshots, diff, and restore cleanly", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.writeFileSync(path.join(ws, "a.txt"), "before\n", "utf8");
    const snapId = capturePreToolSnapshot({
      toolName: "edit_file",
      fileTargets: ["a.txt"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 4,
    });
    assert.ok(snapId);
    fs.writeFileSync(path.join(ws, "a.txt"), "after\n", "utf8");

    const checkRes = runCli(["check", "rm -rf /", "--json"], { cwd: ws, dataDir, homeDir: tmp });
    assert.equal(checkRes.exitCode, 2);
    assert.ok(checkRes.stdout.includes("G001"));

    const listRes = runCli(["snapshots", "--json"], { cwd: ws, dataDir, homeDir: tmp });
    assert.equal(listRes.exitCode, 0);
    assert.ok(listRes.stdout.includes(snapId));

    const diffRes = runCli(["diff", "--workspace", ws, snapId], { cwd: tmp, dataDir, homeDir: tmp });
    assert.equal(diffRes.exitCode, 0);
    assert.ok(diffRes.stdout.includes("-before"));

    const restoreRes = runCli(["restore", snapId, "--yes"], { cwd: ws, dataDir, homeDir: tmp });
    assert.equal(restoreRes.exitCode, 0);
    assert.equal(fs.readFileSync(path.join(ws, "a.txt"), "utf8"), "before\n");

    // Ancestor workspace lookup: running CLI from a subdirectory resolves parent workspace snapshots
    const subDir = path.join(ws, "subpkg");
    fs.mkdirSync(subDir, { recursive: true });
    fs.writeFileSync(path.join(subDir, "b.txt"), "v1\n", "utf8");
    const subSnapId = capturePreToolSnapshot({
      toolName: "edit_file",
      fileTargets: [path.join(subDir, "b.txt")],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 5,
    });
    assert.ok(subSnapId);
    fs.writeFileSync(path.join(subDir, "b.txt"), "v2\n", "utf8");

    const subListRes = runCli(["snapshots", "--json"], { cwd: subDir, dataDir, homeDir: tmp });
    assert.equal(subListRes.exitCode, 0);
    assert.ok(subListRes.stdout.includes(subSnapId));

    const subDiffRes = runCli(["diff", subSnapId], { cwd: subDir, dataDir, homeDir: tmp });
    assert.equal(subDiffRes.exitCode, 0);
    assert.ok(subDiffRes.stdout.includes("-v1"));
    assert.ok(subDiffRes.stdout.includes("+v2"));

    const subRestoreRes = runCli(["restore", subSnapId, "--file", "b.txt", "--yes"], {
      cwd: subDir,
      dataDir,
      homeDir: tmp,
    });
    assert.equal(subRestoreRes.exitCode, 0);
    assert.equal(fs.readFileSync(path.join(subDir, "b.txt"), "utf8"), "v1\n");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("diffSnapshot produces compact LCS unified diff without shifting tail lines", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    const lines = Array.from({ length: 20 }, (_, i) => `line ${i + 1}`);
    const filePath = path.join(ws, "long.txt");
    fs.writeFileSync(filePath, `${lines.join("\n")}\n`, "utf8");

    const snapId = capturePreToolSnapshot({
      toolName: "edit_file",
      fileTargets: ["long.txt"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 12,
    });
    assert.ok(snapId);

    fs.writeFileSync(filePath, `${["inserted header", ...lines].join("\n")}\n`, "utf8");

    const diffText = diffSnapshot(ws, dataDir, snapId, tmp);
    assert.ok(diffText.includes("@@ -1,3 +1,4 @@"), diffText);
    assert.ok(diffText.includes("+inserted header"), diffText);
    assert.equal(diffText.includes("-line 20"), false);
    assert.equal(diffText.includes("+line 20"), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("snapshot captures shell redirections, sed -i, perl -i (not -I), tee, cp, Set-Content, and apply_edits+verify", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.mkdirSync(path.join(ws, "src"), { recursive: true });
    fs.writeFileSync(path.join(ws, "src", "app.ts"), "const mode = 'prod';\n", "utf8");
    fs.writeFileSync(path.join(ws, "src", "bsd.ts"), "const bsd = 1;\n", "utf8");
    fs.writeFileSync(path.join(ws, "src", "pl.ts"), "const pl = 1;\n", "utf8");
    fs.writeFileSync(path.join(ws, "src", "verify.ts"), "const v = 1;\n", "utf8");
    fs.writeFileSync(path.join(ws, "src", "hunk.ts"), "const h = 1;\n", "utf8");
    fs.writeFileSync(path.join(ws, "small.txt"), "keep\n", "utf8");
    fs.writeFileSync(path.join(ws, "big.bin"), Buffer.alloc(1024, 65));

    // Redirection overwrite + brand-new shell file creation (existed: false)
    const redirId = capturePreToolSnapshot({
      toolName: "run_command",
      commandLine: "echo hacked > src/app.ts && echo artifact > new-shell.txt",
      fileTargets: [],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 20,
    });
    assert.ok(redirId);
    fs.writeFileSync(path.join(ws, "src", "app.ts"), "hacked\n", "utf8");
    fs.writeFileSync(path.join(ws, "new-shell.txt"), "artifact\n", "utf8");
    restoreSnapshot(ws, dataDir, redirId, { dryRun: false, homeDir: tmp });
    assert.equal(fs.readFileSync(path.join(ws, "src", "app.ts"), "utf8"), "const mode = 'prod';\n");
    assert.equal(fs.existsSync(path.join(ws, "new-shell.txt")), false);

    // GNU sed -i, BSD sed -i '', Perl -pi (vs -Ilib), tee, cp, PowerShell Set-Content
    const shellId = capturePreToolSnapshot({
      toolName: "run_command",
      commandLine:
        "sed -i 's/prod/dev/' src/app.ts && sed -i '' 's/1/2/' src/bsd.ts && " +
        "perl -pi -e 's/1/2/' src/pl.ts && tee log.txt && cp src/app.ts copy.ts && Set-Content -Path ps.txt -Value hi",
      fileTargets: [],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 21,
    });
    assert.ok(shellId);
    const snapFiles = listSnapshots(ws, dataDir, tmp)[0]!.files.map((f) => f.rel);
    for (const rel of ["src/app.ts", "src/bsd.ts", "src/pl.ts", "log.txt", "copy.ts", "ps.txt"]) {
      assert.ok(snapFiles.includes(rel), `Expected ${rel} in ${snapFiles.join(", ")}`);
    }

    // perl -Ilib must NOT be mistaken for -i
    const perlInclude = capturePreToolSnapshot({
      toolName: "run_command",
      commandLine: "perl -Ilib script.pl src/pl.ts",
      fileTargets: [],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 22,
    });
    assert.equal(perlInclude, undefined);

    // apply_edits captures BOTH hunks fileTargets and verify shell targets
    const comboId = capturePreToolSnapshot({
      toolName: "mcp_agy-fast_fast_apply_edits",
      fileTargets: [path.join(ws, "src", "hunk.ts")],
      commandLine: "sed -i 's/1/9/' src/verify.ts",
      commandLines: ["sed -i 's/1/9/' src/verify.ts"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 23,
    });
    assert.ok(comboId);
    const comboFiles = listSnapshots(ws, dataDir, tmp).find((s) => s.id === comboId)!.files.map((f) => f.rel);
    assert.ok(comboFiles.includes("src/hunk.ts"));
    assert.ok(comboFiles.includes("src/verify.ts"));

    // Per-target skip isolation: oversized big.bin skipped while small.txt is still captured
    const smallLimitCfg = {
      ...DEFAULT_CONFIG,
      snapshot: { ...DEFAULT_CONFIG.snapshot, maxFileBytes: 100 },
    };
    const isoId = capturePreToolSnapshot({
      toolName: "run_command",
      commandLine: "rm big.bin small.txt",
      fileTargets: [],
      ctx,
      config: smallLimitCfg,
      dataDir,
      stepIdx: 24,
    });
    assert.ok(isoId);
    const isoFiles = listSnapshots(ws, dataDir, tmp).find((s) => s.id === isoId)!.files.map((f) => f.rel);
    assert.deepEqual(isoFiles, ["small.txt"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("restore aborts before altering any target if a sibling exceeds the backup quota", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.writeFileSync(path.join(ws, "small.txt"), "before");
    const snapId = capturePreToolSnapshot({
      toolName: "write_file", fileTargets: ["small.txt", "new.txt"], ctx, config: DEFAULT_CONFIG, dataDir,
    });
    assert.ok(snapId);
    fs.writeFileSync(path.join(ws, "small.txt"), "after");
    fs.writeFileSync(path.join(ws, "new.txt"), "longer than limit");
    fs.writeFileSync(path.join(dataDir, "config.json"), JSON.stringify({ snapshot: { maxFileBytes: 8 } }));

    const options = { cwd: ws, homeDir: tmp, dataDir };
    const aborted = runCli(["restore", snapId, "--yes"], options);
    assert.equal(aborted.exitCode, 1);
    assert.match(aborted.stderr, /incomplete backup.*--force/);
    assert.equal(fs.readFileSync(path.join(ws, "small.txt"), "utf8"), "after");
    assert.equal(fs.readFileSync(path.join(ws, "new.txt"), "utf8"), "longer than limit");

    assert.equal(runCli(["restore", snapId, "--yes", "--force"], options).exitCode, 0);
    assert.equal(fs.readFileSync(path.join(ws, "small.txt"), "utf8"), "before");
    assert.equal(fs.existsSync(path.join(ws, "new.txt")), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("restore refuses to delete or replace directories that appeared after capture", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.writeFileSync(path.join(ws, "edited.txt"), "before");
    const snapId = capturePreToolSnapshot({
      toolName: "write_file", fileTargets: ["edited.txt", "new.txt"], ctx, config: DEFAULT_CONFIG, dataDir,
    });
    assert.ok(snapId);
    fs.unlinkSync(path.join(ws, "edited.txt"));
    for (const name of ["new.txt", "edited.txt"]) {
      fs.mkdirSync(path.join(ws, name));
      fs.writeFileSync(path.join(ws, name, "important.txt"), "later work");
      assert.throws(() => restoreSnapshot(ws, dataDir, snapId, { file: name, homeDir: tmp }), /no longer a regular file/);
      assert.equal(fs.readFileSync(path.join(ws, name, "important.txt"), "utf8"), "later work");
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("shell snapshots resolve copy children, same-directory rename, cwd changes, and matching files", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.mkdirSync(path.join(ws, "assets"));
    fs.writeFileSync(path.join(ws, "readme.txt"), "source");
    fs.writeFileSync(path.join(ws, "details.txt"), "source 2");
    for (const name of ["keep.txt", "logo.svg", "demo.svg", "art.webp"]) {
      fs.writeFileSync(path.join(ws, "assets", name), name);
    }
    const capture = (commandLine: string) => {
      const id = capturePreToolSnapshot({
        toolName: "run_command", commandLine, fileTargets: [], ctx, config: DEFAULT_CONFIG, dataDir,
      });
      assert.ok(id, commandLine);
      return listSnapshots(ws, dataDir, tmp).find((snapshot) => snapshot.id === id)!.files
        .map(({ rel, existed }) => [rel, existed]).sort();
    };
    assert.deepEqual(capture("Copy-Item -LiteralPath readme.txt -Destination assets"), [["assets/readme.txt", false]]);
    assert.deepEqual(capture("cp readme.txt details.txt assets"), [["assets/details.txt", false], ["assets/readme.txt", false]]);
    assert.deepEqual(capture("Rename-Item -Path assets/logo.svg -NewName renamed.svg"), [
      ["assets/logo.svg", true], ["assets/renamed.svg", false],
    ]);
    for (const cd of ["cd assets", "pushd assets", "Set-Location -Path assets", "sl assets"]) {
      assert.deepEqual(capture(cd + "; Set-Content -Path notes.txt -Value hello"), [["assets/notes.txt", false]]);
    }
    assert.deepEqual(capture("Set-Content -Path assets/????.svg -Value hello"), [
      ["assets/demo.svg", true], ["assets/logo.svg", true],
    ]);
    assert.deepEqual(capture("Set-Content -Path assets/*.svg -Value hello"), [
      ["assets/demo.svg", true], ["assets/logo.svg", true],
    ]);
    assert.deepEqual(capture("sh -c 'cd assets; echo hello > inner.txt'; echo hi > outer.txt"), [
      ["assets/inner.txt", false], ["outer.txt", false],
    ]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("restoreSnapshot cleanly overwrites read-only files on Windows and POSIX", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  const target = path.join(ws, "locked.txt");
  try {
    fs.writeFileSync(target, "original\n", "utf8");
    const snapId = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["locked.txt"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 30,
    });
    assert.ok(snapId);
    fs.writeFileSync(target, "mutated\n", "utf8");
    fs.chmodSync(target, 0o444);

    const res = restoreSnapshot(ws, dataDir, snapId, { dryRun: false, homeDir: tmp });
    assert.deepEqual(res.restored, ["locked.txt"]);
    fs.chmodSync(target, 0o666);
    assert.equal(fs.readFileSync(target, "utf8"), "original\n");
  } finally {
    try {
      fs.chmodSync(target, 0o666);
    } catch {
      // Ignore cleanup chmod error
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("restoreSnapshot aborts before writing if a historical blob fails SHA-256 verification", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.writeFileSync(path.join(ws, "a.txt"), "clean-a\n", "utf8");
    fs.writeFileSync(path.join(ws, "b.txt"), "clean-b\n", "utf8");
    const snapId = capturePreToolSnapshot({
      toolName: "write_file",
      fileTargets: ["a.txt", "b.txt"],
      ctx,
      config: DEFAULT_CONFIG,
      dataDir,
      stepIdx: 31,
    });
    assert.ok(snapId);

    const snap = listSnapshots(ws, dataDir, tmp).find((s) => s.id === snapId)!;
    const bSha = snap.files.find((f) => f.rel === "b.txt")!.sha256!;
    const blobPath = path.join(dataDir, "snapshots", "blobs", bSha.slice(0, 2), bSha);
    fs.writeFileSync(blobPath, "POISONED-CONTENT\n", "utf8");

    fs.writeFileSync(path.join(ws, "a.txt"), "edited-a\n", "utf8");
    fs.writeFileSync(path.join(ws, "b.txt"), "edited-b\n", "utf8");

    assert.throws(
      () => restoreSnapshot(ws, dataDir, snapId, { dryRun: true, homeDir: tmp }),
      /failed SHA-256 integrity check/,
    );
    assert.throws(
      () => restoreSnapshot(ws, dataDir, snapId, { dryRun: false, homeDir: tmp }),
      /failed SHA-256 integrity check/,
    );
    // Neither file should have been touched when blob b.txt failed pre-write integrity validation
    assert.equal(fs.readFileSync(path.join(ws, "a.txt"), "utf8"), "edited-a\n");
    assert.equal(fs.readFileSync(path.join(ws, "b.txt"), "utf8"), "edited-b\n");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("oversized skipped files are recorded in manifest and surfaced in snapshots, diff, and restore", () => {
  const { tmp, ws, dataDir, ctx } = makeTempWorkspace();
  try {
    fs.writeFileSync(path.join(ws, "small.txt"), "before\n", "utf8");
    fs.writeFileSync(path.join(ws, "big.bin"), Buffer.alloc(1024, 65));
    const smallLimitCfg = {
      ...DEFAULT_CONFIG,
      snapshot: { ...DEFAULT_CONFIG.snapshot, maxFileBytes: 100 },
    };
    const snapId = capturePreToolSnapshot({
      toolName: "run_command",
      commandLine: "rm big.bin small.txt",
      fileTargets: [],
      ctx,
      config: smallLimitCfg,
      dataDir,
      stepIdx: 32,
    });
    assert.ok(snapId);

    const cliOpts = { cwd: ws, homeDir: tmp, dataDir };
    const listRes = runCli(["snapshots"], cliOpts);
    assert.equal(listRes.exitCode, 0);
    assert.match(listRes.stdout, /\[skipped 1: big\.bin\]/);

    const diffRes = runCli(["diff", snapId], cliOpts);
    assert.equal(diffRes.exitCode, 0);
    assert.match(diffRes.stdout, /Note: 1 file\(s\) skipped during capture: big\.bin/);

    const restoreRes = runCli(["restore", snapId, "--dry-run"], cliOpts);
    assert.equal(restoreRes.exitCode, 0);
    const parsed = JSON.parse(restoreRes.stdout) as { captureSkipped?: Array<{ rel: string }> };
    assert.equal(parsed.captureSkipped?.[0]?.rel, "big.bin");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
