// Production smoke test, Node only (no browser: chat.md #157-#158). Run after `npm run build`:
//   node scripts/prod-smoke.mjs
// Starts the built app with `next start` on 127.0.0.1 and checks, over plain HTTP:
//   1. status codes for key routes;
//   2. the exact production Content-Security-Policy from src/proxy.ts, with a fresh nonce per
//      response that every <script> in the HTML carries;
//   3. the static headers from next.config.ts, and no X-Powered-By;
//   4. the set of absolute http(s) origins written into shipped client JS, against a reviewed
//      baseline (scripts/prod-smoke-origins.json), so a new outbound origin shows up as a diff.
// What it cannot show: what a real browser does at runtime (requests, storage). That stays
// UNVERIFIED in docs/design/AIGUARD.md. Set AEGIS_SMOKE_UPDATE=1 to rewrite the origin baseline
// after reviewing the printed diff.
import { spawn } from "node:child_process";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const WEB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = Number(process.env.AEGIS_SMOKE_PORT ?? 3917);
const BASE = `http://127.0.0.1:${PORT}`;
const BASELINE = path.join(WEB, "scripts/prod-smoke-origins.json");

const failures = [];
const check = (ok, message) => { if (!ok) failures.push(message); };

// --- expected values, mirroring src/proxy.ts and next.config.ts in production mode -------------
const expectedCsp = (nonce) => [
  "default-src 'self'",
  `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
  `style-src 'self' 'nonce-${nonce}'`,
  "img-src 'self' blob: data:",
  "font-src 'self'",
  "connect-src 'self'",
  "worker-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "upgrade-insecure-requests",
].join("; ");

const STATIC_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "cross-origin-opener-policy": "same-origin",
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
};

// Guard against this file drifting from the sources it mirrors: every directive and header value
// above must appear literally in those files.
{
  const proxy = readFileSync(path.join(WEB, "src/proxy.ts"), "utf8");
  const config = readFileSync(path.join(WEB, "next.config.ts"), "utf8");
  for (const d of expectedCsp("N").split("; ").filter(d => !d.includes("nonce")))
    check(proxy.includes(`"${d}"`) || proxy.includes(`"${d}"]`), `smoke expects CSP directive not in proxy.ts: ${d}`);
  for (const v of Object.values(STATIC_HEADERS))
    check(config.includes(`"${v}"`), `smoke expects header value not in next.config.ts: ${v}`);
}

// --- start the built app ----------------------------------------------------------------------
const next = spawn(process.execPath, [path.join(WEB, "node_modules/next/dist/bin/next"), "start", "-H", "127.0.0.1", "-p", String(PORT)],
  { cwd: WEB, env: { ...process.env, NODE_ENV: "production" }, stdio: ["ignore", "pipe", "pipe"] });
let serverLog = "";
next.stdout.on("data", d => (serverLog += d));
next.stderr.on("data", d => (serverLog += d));

async function waitReady() {
  const until = Date.now() + 30_000;
  while (Date.now() < until) {
    try { await fetch(BASE + "/login", { signal: AbortSignal.timeout(2000) }); return; } catch { /* not yet */ }
    await new Promise(r => setTimeout(r, 300));
  }
  throw new Error("next start did not answer within 30 s\n" + serverLog);
}

async function page(route, wantStatus) {
  const res = await fetch(BASE + route, { redirect: "manual", signal: AbortSignal.timeout(10_000) });
  const html = await res.text();
  check(res.status === wantStatus, `${route}: status ${res.status}, want ${wantStatus}`);
  check(!res.headers.has("x-powered-by"), `${route}: X-Powered-By present`);
  for (const [k, v] of Object.entries(STATIC_HEADERS))
    check(res.headers.get(k) === v, `${route}: ${k} = ${JSON.stringify(res.headers.get(k))}, want ${JSON.stringify(v)}`);
  const csp = res.headers.get("content-security-policy") ?? "";
  const nonce = /'nonce-([A-Za-z0-9+/=]+)'/.exec(csp)?.[1];
  check(!!nonce, `${route}: no nonce in CSP ${JSON.stringify(csp)}`);
  if (nonce) {
    check(csp === expectedCsp(nonce), `${route}: CSP differs\n  got  ${csp}\n  want ${expectedCsp(nonce)}`);
    check(Buffer.from(nonce, "base64").length === 16, `${route}: nonce is not 16 bytes`);
    const scripts = html.match(/<script\b[^>]*>/g) ?? [];
    check(scripts.length > 0, `${route}: no <script> tags found, so the nonce check proved nothing`);
    const unnonced = scripts.filter(tag => !tag.includes(`nonce="${nonce}"`));
    check(unnonced.length === 0, `${route}: ${unnonced.length} of ${scripts.length} <script> tags lack this response's nonce: ${unnonced.slice(0, 2).join(" ")}`);
  }
  return nonce;
}

function clientOrigins() {
  const root = path.join(WEB, ".next/static");
  const origins = new Set();
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const p = path.join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (name.endsWith(".js"))
        for (const m of readFileSync(p, "utf8").matchAll(/\bhttps?:\/\/[A-Za-z0-9.-]+(?::\d+)?/g)) origins.add(m[0]);
    }
  };
  walk(root);
  return [...origins].sort();
}

try {
  await waitReady();
  const n1 = await page("/ai-guard", 200);
  const n2 = await page("/ai-guard", 200);
  check(!n1 || !n2 || n1 !== n2, "/ai-guard: nonce repeated across two responses");
  for (const route of ["/", "/login", "/dashboard"]) await page(route, 200);
  await page("/aegis-smoke-no-such-page", 404);

  // Static assets are outside the proxy matcher: no CSP, but the static headers still apply.
  const asset = (await (await fetch(BASE + "/ai-guard")).text()).match(/\/_next\/static\/[^"']+\.js/)?.[0];
  check(!!asset, "no /_next/static script referenced from /ai-guard");
  if (asset) {
    const res = await fetch(BASE + asset);
    check(res.status === 200, `${asset}: status ${res.status}`);
    check(res.headers.get("x-content-type-options") === "nosniff", `${asset}: nosniff missing`);
    await res.arrayBuffer();
  }

  const found = clientOrigins();
  if (process.env.AEGIS_SMOKE_UPDATE) {
    writeFileSync(BASELINE, JSON.stringify(found, null, 2) + "\n");
    console.log(`wrote ${found.length} origins to ${path.relative(WEB, BASELINE)}`);
  } else {
    const known = new Set(JSON.parse(readFileSync(BASELINE, "utf8")));
    const added = found.filter(o => !known.has(o));
    check(added.length === 0, `new absolute origins in client JS (review, then AEGIS_SMOKE_UPDATE=1): ${added.join(", ")}`);
  }
} catch (e) {
  failures.push(String(e?.stack ?? e));
} finally {
  next.kill();
}

if (failures.length) {
  console.error(`prod-smoke: ${failures.length} failure(s)\n- ` + failures.join("\n- "));
  process.exit(1);
}
console.log("prod-smoke: all checks passed");
