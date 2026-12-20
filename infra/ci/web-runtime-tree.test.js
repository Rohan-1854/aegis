// Fixture tests for web-runtime-tree.js (walk and allowed modes). No docker needed.
// Usage: node infra/ci/web-runtime-tree.test.js   (exit 0 = all passed)
"use strict";
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const SCRIPT = path.join(__dirname, "web-runtime-tree.js");
let fails = 0, skipped = 0, ran = 0;

const BASE_LOCK = {
  "": { name: "web" },
  "node_modules/next": { version: "1.0.0" },
  "node_modules/scheduler": { version: "0.1.0" },
  "node_modules/@scope/lib": { version: "2.0.0" },
  "node_modules/next/node_modules/inner": { version: "3.0.0" },
  "node_modules/alias-x": { name: "real-x", version: "4.0.0" },
  "node_modules/devtool": { version: "5.0.0", dev: true },
  "node_modules/@babel/core": { version: "7.0.0", dev: true },
  "node_modules/devopt": { version: "6.0.0", devOptional: true },
  "node_modules/other-platform": { version: "7.0.0", optional: true },
};
const BASE_TREE = {
  "node_modules/next": ["next", "1.0.0"],
  "node_modules/scheduler": ["scheduler", "0.1.0"],
  "node_modules/@scope/lib": ["@scope/lib", "2.0.0"],
  "node_modules/next/node_modules/inner": ["inner", "3.0.0"],
  "node_modules/alias-x": ["real-x", "4.0.0"],
};

function build(dir, { lock = BASE_LOCK, tree = BASE_TREE, lockVersion = 3, extra } = {}) {
  fs.mkdirSync(path.join(dir, "node_modules"), { recursive: true });
  for (const [k, [name, version]] of Object.entries(tree)) {
    fs.mkdirSync(path.join(dir, k, "dist"), { recursive: true });
    fs.writeFileSync(path.join(dir, k, "package.json"), JSON.stringify({ name, version }));
    fs.writeFileSync(path.join(dir, k, "dist", "index.js"), "");
  }
  fs.writeFileSync(path.join(dir, "node_modules", ".package-lock.json"), "{}");
  if (extra) extra(dir);
  const lf = path.join(dir, "lock.json");
  fs.writeFileSync(lf, JSON.stringify({ lockfileVersion: lockVersion, packages: lock }));
  return lf;
}

function pkg(dir, key, name, version) {
  fs.mkdirSync(path.join(dir, key), { recursive: true });
  fs.writeFileSync(path.join(dir, key, "package.json"), JSON.stringify({ name, version }));
}

function tcase(label, wantRc, wantText, opts = {}, mode = "walk") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wrt-"));
  try {
    let lf;
    try { lf = build(dir, opts); }
    catch (e) {
      if (e.code === "EPERM" && opts.needsSymlink) { skipped++; console.log(`SKIP (no symlink permission): ${label}`); return; }
      throw e;
    }
    const args = mode === "walk" ? ["walk", dir, lf] : ["allowed", lf];
    const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8" });
    ran++;
    const out = (r.stdout || "") + (r.stderr || "");
    const texts = Array.isArray(wantText) ? wantText : [wantText];
    if (r.status !== wantRc || !texts.every((t) => out.includes(t))) {
      fails++;
      console.log(`FAIL: ${label}: rc=${r.status} (want ${wantRc})\n${out}`);
    }
  } finally {
    try { fs.chmodSync(path.join(dir, "node_modules/scheduler/node_modules"), 0o755); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const sym = (target, at) => (d) => fs.symlinkSync(target, path.join(d, at));

tcase("clean tree", 0, ["walked 5 installed package roots", "no extra package roots or metadata drift"]);
tcase("extra top-level root", 1, "extra installed package root: node_modules/stray",
  { extra: (d) => pkg(d, "node_modules/stray", "stray", "1.0.0") });
tcase("extra nested root", 1, "extra installed package root: node_modules/next/node_modules/stray",
  { extra: (d) => pkg(d, "node_modules/next/node_modules/stray", "stray", "1.0.0") });
tcase("same name allowed elsewhere does not excuse nested copy", 1,
  "extra installed package root: node_modules/next/node_modules/scheduler",
  { extra: (d) => pkg(d, "node_modules/next/node_modules/scheduler", "scheduler", "0.1.0") });
tcase("extra scoped root", 1, "extra installed package root: node_modules/@babel/core",
  { extra: (d) => pkg(d, "node_modules/@babel/core", "@babel/core", "7.0.0") });
tcase("dev-flagged key present", 1, "extra installed package root: node_modules/devtool",
  { extra: (d) => pkg(d, "node_modules/devtool", "devtool", "5.0.0") });
tcase("devOptional present is allowed", 0, "no extra package roots",
  { extra: (d) => pkg(d, "node_modules/devopt", "devopt", "6.0.0") });
tcase("optional for other platform absent is fine", 0, "no extra package roots");
tcase("unknown dot entry", 1, "unexpected entry: node_modules/.cache",
  { extra: (d) => fs.mkdirSync(path.join(d, "node_modules/.cache")) });
tcase("dot entry in nested node_modules", 1, "unexpected entry: node_modules/next/node_modules/.vite",
  { extra: (d) => fs.mkdirSync(path.join(d, "node_modules/next/node_modules/.vite")) });
tcase("plain file at root position", 1, "non-directory at package root position: node_modules/README",
  { extra: (d) => fs.writeFileSync(path.join(d, "node_modules/README"), "") });
tcase("missing package.json", 1, "no regular package.json: node_modules/scheduler",
  { extra: (d) => fs.rmSync(path.join(d, "node_modules/scheduler/package.json")) });
tcase("version drift", 1, "version drift: node_modules/scheduler has 0.2.0, lockfile expects 0.1.0",
  { extra: (d) => pkg(d, "node_modules/scheduler", "scheduler", "0.2.0") });
tcase("name drift", 1, "name drift: node_modules/scheduler has evil, lockfile expects scheduler",
  { extra: (d) => pkg(d, "node_modules/scheduler", "evil", "0.1.0") });
tcase("alias uses lockfile name", 1, "name drift: node_modules/alias-x has alias-x, lockfile expects real-x",
  { extra: (d) => pkg(d, "node_modules/alias-x", "alias-x", "4.0.0") });
tcase("empty scope folder", 1, "empty scope folder: node_modules/@empty",
  { extra: (d) => fs.mkdirSync(path.join(d, "node_modules/@empty")) });
tcase("lockfile not v3", 2, "incomplete enumeration: lockfile is not v3", { lockVersion: 2 });
tcase("zero roots", 2, "incomplete enumeration: no package roots found", { tree: {} });
tcase("next missing", 2, "node_modules/next not found",
  { tree: { "node_modules/scheduler": ["scheduler", "0.1.0"] } });
tcase("unparseable package.json", 2, "incomplete enumeration: cannot parse",
  { extra: (d) => fs.writeFileSync(path.join(d, "node_modules/scheduler/package.json"), "{") });
tcase("allowed mode lists non-dev keys only", 0,
  ["node_modules/next\n", "node_modules/devopt\n", "node_modules/other-platform\n"], {}, "allowed");

// Symlink cases (skipped where the OS refuses symlinks, e.g. Windows without privilege; CI is Linux).
tcase("symlinked package root", 1, "symlinked package root: node_modules/linked",
  { needsSymlink: true, extra: sym(path.join(os.tmpdir()), "node_modules/linked") });
tcase("symlinked scoped root", 1, "symlinked package root: node_modules/@scope/linked",
  { needsSymlink: true, extra: sym(os.tmpdir(), "node_modules/@scope/linked") });
tcase("symlinked nested node_modules", 1, "nested node_modules is not a plain directory: node_modules/scheduler/node_modules",
  { needsSymlink: true, extra: sym(os.tmpdir(), "node_modules/scheduler/node_modules") });
tcase(".bin into allowed root", 0, "no extra package roots",
  { needsSymlink: true, extra: (d) => { fs.mkdirSync(path.join(d, "node_modules/.bin")); sym("../next/dist/index.js", "node_modules/.bin/next")(d); } });
tcase(".bin outside allowed roots", 1, ".bin entry points outside allowed roots: node_modules/.bin/evil",
  { needsSymlink: true, extra: (d) => { fs.mkdirSync(path.join(d, "node_modules/.bin")); fs.writeFileSync(path.join(d, "x.js"), ""); sym("../../x.js", "node_modules/.bin/evil")(d); } });
tcase(".bin plain file", 1, ".bin entry is not a symlink: node_modules/.bin/tool",
  { extra: (d) => { fs.mkdirSync(path.join(d, "node_modules/.bin")); fs.writeFileSync(path.join(d, "node_modules/.bin/tool"), ""); } });
tcase("symlinked package.json", 1, "no regular package.json: node_modules/scheduler",
  { needsSymlink: true, extra: (d) => { fs.rmSync(path.join(d, "node_modules/scheduler/package.json")); sym("../next/package.json", "node_modules/scheduler/package.json")(d); } });

// Unreadable directory: only meaningful where permissions are enforced (not as root, not on Windows).
if (process.platform !== "win32" && process.getuid && process.getuid() !== 0) {
  tcase("unreadable nested node_modules", 2, "incomplete enumeration: cannot read directory",
    { extra: (d) => { fs.mkdirSync(path.join(d, "node_modules/scheduler/node_modules")); fs.chmodSync(path.join(d, "node_modules/scheduler/node_modules"), 0o000); } });
} else { skipped++; console.log("SKIP (permissions not enforced here): unreadable nested node_modules"); }

console.log(`web-runtime-tree: ${ran} run, ${fails} failed, ${skipped} skipped`);
process.exitCode = fails ? 1 : 0;
