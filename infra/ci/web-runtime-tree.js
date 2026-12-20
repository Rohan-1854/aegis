// Check for extra installed package roots and metadata drift in the web image (chat.md #207-#209).
//
//   node web-runtime-tree.js walk APP_DIR LOCKFILE   -> exit 0 clean, 1 findings, 2 cannot enumerate
//   node web-runtime-tree.js allowed LOCKFILE        -> prints allowed install keys, one per line
//
// Allowed = every key in the lockfile's "packages" map whose entry is not "dev": true. The lockfile
// comes from the checkout, not the image. Matching is by full install path, never by name.
// Limits: this is a subset check. It can't prove every required dependency is present, and it
// doesn't compare file contents.
"use strict";
const fs = require("fs");
const path = require("path");

class Enum extends Error {}

function loadAllowed(lockfile) {
  let lock;
  try {
    lock = JSON.parse(fs.readFileSync(lockfile, "utf8"));
  } catch (e) {
    throw new Enum(`cannot read lockfile ${lockfile}: ${e.message}`);
  }
  if (lock.lockfileVersion !== 3 || typeof lock.packages !== "object" || lock.packages === null) {
    throw new Enum(`lockfile is not v3 with a packages map (lockfileVersion=${lock.lockfileVersion})`);
  }
  const allowed = new Map();
  for (const [key, entry] of Object.entries(lock.packages)) {
    if (key === "" || !key.startsWith("node_modules/")) continue;
    if (entry.dev === true) continue;
    allowed.set(key, entry);
  }
  return allowed;
}

// Package name implied by an install key: the part after the last "node_modules/".
function nameFromKey(key) {
  return key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
}

function lst(p) {
  try {
    return fs.lstatSync(p);
  } catch (e) {
    if (e.code === "ENOENT") return null;
    throw new Enum(`cannot lstat ${p}: ${e.message}`);
  }
}

function ls(p) {
  try {
    return fs.readdirSync(p).sort();
  } catch (e) {
    throw new Enum(`cannot read directory ${p}: ${e.message}`);
  }
}

function walk(appDir, lockfile) {
  const allowed = loadAllowed(lockfile);
  const findings = [];
  const roots = [];
  const bins = [];
  const emptyScopes = [];

  function level(nmAbs, nmKey) {
    for (const name of ls(nmAbs)) {
      const abs = `${nmAbs}/${name}`;
      const key = `${nmKey}/${name}`;
      const st = lst(abs);
      if (st === null) throw new Enum(`entry vanished during walk: ${abs}`);
      if (name.startsWith(".")) {
        if (name === ".package-lock.json" && st.isFile()) continue;
        if (name === ".bin" && st.isDirectory() && !st.isSymbolicLink()) { bins.push(abs); continue; }
        findings.push(`unexpected entry: ${key}`);
        continue;
      }
      if (st.isSymbolicLink()) { findings.push(`symlinked package root: ${key}`); continue; }
      if (!st.isDirectory()) { findings.push(`non-directory at package root position: ${key}`); continue; }
      if (name.startsWith("@")) {
        const kids = ls(abs);
        if (kids.length === 0) { emptyScopes.push(key); continue; }  // left by npm prune; holds no package
        for (const kid of kids) {
          const kAbs = `${abs}/${kid}`;
          const kSt = lst(kAbs);
          if (kSt === null) throw new Enum(`entry vanished during walk: ${kAbs}`);
          if (kSt.isSymbolicLink()) { findings.push(`symlinked package root: ${key}/${kid}`); continue; }
          if (!kSt.isDirectory()) { findings.push(`non-directory at package root position: ${key}/${kid}`); continue; }
          root(kAbs, `${key}/${kid}`);
        }
        continue;
      }
      root(abs, key);
    }
  }

  function root(abs, key) {
    roots.push(key);
    const entry = allowed.get(key);
    if (!entry) findings.push(`extra installed package root: ${key}`);
    const pj = `${abs}/package.json`;
    const pjSt = lst(pj);
    if (pjSt === null || pjSt.isSymbolicLink() || !pjSt.isFile()) {
      findings.push(`no regular package.json: ${key}`);
    } else if (entry) {
      let meta;
      try { meta = JSON.parse(fs.readFileSync(pj, "utf8")); }
      catch (e) { throw new Enum(`cannot parse ${pj}: ${e.message}`); }
      const wantName = entry.name || nameFromKey(key);
      if (meta.name !== wantName) findings.push(`name drift: ${key} has ${meta.name}, lockfile expects ${wantName}`);
      if (meta.version !== entry.version) findings.push(`version drift: ${key} has ${meta.version}, lockfile expects ${entry.version}`);
    }
    const nm = `${abs}/node_modules`;
    const nmSt = lst(nm);
    if (nmSt === null) return;
    if (nmSt.isSymbolicLink() || !nmSt.isDirectory()) { findings.push(`nested node_modules is not a plain directory: ${key}/node_modules`); return; }
    level(nm, `${key}/node_modules`);
  }

  const top = `${appDir}/node_modules`;
  const topSt = lst(top);
  if (topSt === null || topSt.isSymbolicLink() || !topSt.isDirectory()) throw new Enum(`${top} is not a plain directory`);
  level(top, "node_modules");

  if (roots.length === 0) throw new Enum("no package roots found");
  if (!roots.includes("node_modules/next")) throw new Enum("node_modules/next not found among package roots");

  // .bin entries: each must be a symlink whose real path lies inside an allowed package root found on disk.
  const okRoots = roots.filter((k) => allowed.has(k)).map((k) => `${appDir}/${k}/`);
  for (const b of bins) {
    for (const name of ls(b)) {
      const abs = `${b}/${name}`;
      const st = lst(abs);
      const rel = path.relative(appDir, abs).split(path.sep).join("/");
      if (st === null || !st.isSymbolicLink()) { findings.push(`.bin entry is not a symlink: ${rel}`); continue; }
      let real;
      try { real = fs.realpathSync(abs).split(path.sep).join("/"); }
      catch (e) { findings.push(`.bin entry does not resolve: ${rel}`); continue; }
      if (!okRoots.some((r) => real.startsWith(r))) findings.push(`.bin entry points outside allowed roots: ${rel} -> ${real}`);
    }
  }

  return { roots, findings, emptyScopes };
}

function main(argv) {
  const [mode, ...rest] = argv;
  try {
    if (mode === "allowed" && rest.length === 1) {
      for (const k of loadAllowed(rest[0]).keys()) console.log(k);
      return 0;
    }
    if (mode === "walk" && rest.length === 2) {
      const appDir = fs.realpathSync(rest[0]).split(path.sep).join("/");
      const { roots, findings, emptyScopes } = walk(appDir, rest[1]);
      console.log(`walked ${roots.length} installed package roots`);
      if (emptyScopes.length) console.log(`note: ${emptyScopes.length} empty scope folder(s), no package inside: ${emptyScopes.join(" ")}`);
      for (const f of findings) console.log(f);
      if (findings.length) return 1;
      console.log("no extra package roots or metadata drift");
      return 0;
    }
    console.error("usage: web-runtime-tree.js walk APP_DIR LOCKFILE | allowed LOCKFILE");
    return 2;
  } catch (e) {
    console.log(`incomplete enumeration: ${e instanceof Enum ? e.message : e.stack || e}`);
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
