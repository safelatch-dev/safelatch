import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import path from "node:path";
import test from "node:test";

const ROOT_DIR = process.cwd();
const FORBIDDEN_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "child_process", regex: /\bchild_process\b/ },
  { label: "node:net", regex: /\bnode:net\b/ },
  { label: "node:http", regex: /\bnode:http\b/ },
  { label: "node:https", regex: /\bnode:https\b/ },
  { label: "node:tls", regex: /\bnode:tls\b/ },
  { label: "node:dns", regex: /\bnode:dns\b/ },
  { label: "dgram", regex: /\bdgram\b/ },
  { label: "fetch(", regex: /\bfetch\s*\(/ },
  { label: 'import "net"', regex: /from\s+["']net["']/ },
  { label: 'import "http"', regex: /from\s+["']http["']/ },
  { label: 'import "https"', regex: /from\s+["']https["']/ },
  { label: 'import "tls"', regex: /from\s+["']tls["']/ },
  { label: 'import "dns"', regex: /from\s+["']dns["']/ },
];

async function collectFiles(dir: string, ext: string): Promise<string[]> {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(full, ext)));
    } else if (entry.isFile() && entry.name.endsWith(ext)) {
      files.push(full);
    }
  }
  return files;
}

test("src/, dist/, and runtime scripts contain zero network or subprocess APIs", async () => {
  const srcFiles = await collectFiles(path.join(ROOT_DIR, "src"), ".ts");
  const distFiles = await collectFiles(path.join(ROOT_DIR, "dist"), ".mjs");
  const runtimeScripts = [
    path.join(ROOT_DIR, "scripts", "hook.mjs"),
    path.join(ROOT_DIR, "scripts", "install.mjs"),
  ];
  assert.ok(srcFiles.length > 0, "Expected TypeScript files in src/");
  assert.ok(distFiles.length > 0, "Expected ESM bundles in dist/");

  for (const file of [...srcFiles, ...distFiles, ...runtimeScripts]) {
    const content = await fs.readFile(file, "utf8");
    const rel = path.relative(ROOT_DIR, file);
    for (const { label, regex } of FORBIDDEN_PATTERNS) {
      assert.equal(
        regex.test(content),
        false,
        `Forbidden reference '${label}' found in ${rel}`,
      );
    }
  }
});

test("package.json has zero runtime dependencies and declares mcpName", async () => {
  const raw = await fs.readFile(path.join(ROOT_DIR, "package.json"), "utf8");
  const pkg = JSON.parse(raw) as Record<string, unknown>;
  assert.equal(pkg.dependencies, undefined, "package.json must not declare runtime dependencies");
  assert.equal(pkg.mcpName, "io.github.safelatch-dev/safelatch");
});

test("all GitHub Actions workflows and composite action.yml pin uses: to 40-char commit SHAs", async () => {
  const workflowDir = path.join(ROOT_DIR, ".github", "workflows");
  const workflowFiles = (await fs.readdir(workflowDir))
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .map((f) => path.join(workflowDir, f));
  const filesToCheck = [path.join(ROOT_DIR, "action.yml"), ...workflowFiles];

  for (const file of filesToCheck) {
    const text = await fs.readFile(file, "utf8");
    const rel = path.relative(ROOT_DIR, file);
    const usesMatches = text.matchAll(/^\s*(?:-\s*)?uses:\s*([^\s#]+)/gm);
    let count = 0;
    for (const m of usesMatches) {
      count++;
      const ref = m[1]!;
      assert.match(
        ref,
        /@[0-9a-f]{40}$/,
        `Unpinned GitHub Action in ${rel}: ${ref} (must pin to 40-char commit SHA)`,
      );
    }
    assert.ok(count > 0, `Expected at least one uses: reference in ${rel}`);
  }
});

test("composite action scans once in a unique report directory and forwards the category", async () => {
  const action = await fs.readFile(path.join(ROOT_DIR, "action.yml"), "utf8");
  assert.equal([...action.matchAll(/node "\$CLI" audit/g)].length, 1);
  assert.match(action, /mktemp -d/);
  assert.match(action, /--out-sarif "\$SARIF_OUT" --out-md "\$MD_OUT" --fail-on/);
  assert.match(action, /category: \$\{\{ inputs\.sarif-category \}\}/);
});

test("Marketplace and Registry manifest fields match their publication contract", async () => {
  const read = async (file: string) => JSON.parse(await fs.readFile(path.join(ROOT_DIR, file), "utf8"));
  const plugin = await read("plugin.json");
  assert.deepEqual(Object.keys(plugin).sort(), [
    "$schema", "name", "displayName", "description", "version", "logo", "author", "homepage",
    "repository", "license", "keywords", "suggestedPrompts",
  ].sort());
  assert.match(plugin.logo, /^(?![A-Za-z][A-Za-z0-9+.-]*:)(?!\/)\S.*\.(svg|png|jpe?g|webp)$/);
  await fs.access(path.join(ROOT_DIR, plugin.logo));
  const pkg = await read("package.json");
  const server = await read("server.json");
  assert.ok(server.description.length <= 100);
  assert.equal(server.name, pkg.mcpName);
});

test("release versions, readme scope, and initial demo frame stay in sync", async () => {
  const read = (file: string) => fs.readFile(path.join(ROOT_DIR, file), "utf8");
  for (const file of ["package.json", "plugin.json", "server.json", "package-lock.json"]) {
    assert.equal(JSON.parse(await read(file)).version, "0.3.2", file);
  }
  for (const file of ["README.md", "README.zh-CN.md"]) {
    const readme = await read(file);
    const opening = readme.slice(0, readme.indexOf("## "));
    assert.match(opening, /\| Claude Code \|/);
    assert.match(opening, /\| Cursor \|/);
    assert.match(opening, /COMPARISONS\.md#2-safelatch-vs-kenryu42cc-safety-net/);
    assert.match(readme, /GitHub Code Security/);
    assert.doesNotMatch(readme, /0\.2\.0|0\.2\.1|0\.3\.0|0\.3\.1|Human-Only|antigravity\/issues\/851/);
  }
  const demo = await read("assets/demo.svg");
  assert.match(demo, /class="s1" opacity="1"[\s\S]*?1\/3 · SHELL REWIND/);
  assert.match(demo, /class="s2" opacity="0"[\s\S]*?\[F 10\/100\]/);
  assert.match(demo, /prefers-reduced-motion: reduce[\s\S]*?\.s1 \{ animation: none; opacity: 1/);
});
