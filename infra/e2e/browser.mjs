// The passkey and account-recovery journey in a real browser (run by infra/e2e/ci.sh).
//
// Chrome's virtual authenticators (DevTools "WebAuthn" domain) make real keys, signatures and PRF
// secrets, so nothing in Aegis is stubbed: the browser, web app, API and Vault encryption are the
// ones people use. What it cannot show: real phones, fingerprint sensors and passkey sync, and other
// browsers. Those stay open in docs/RELEASE-READINESS.md gate 3.
//
// Node only, no browser-automation package. Usage: node infra/e2e/browser.mjs [http://localhost:3000]
// Set CHROME to the browser binary if it isn't in the usual place, SHOTS to a folder for pictures.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const BASE = process.argv[2] ?? "http://localhost:3000";
const CHROME = process.env.CHROME ?? [
  "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
].find(existsSync);
if (!CHROME) throw new Error("Chrome not found: set CHROME");

const profile = mkdtempSync(path.join(tmpdir(), "aegis-e2e-"));
const chrome = spawn(CHROME, ["--headless=new", "--no-first-run", "--disable-extensions", "--remote-debugging-pipe",
  `--user-data-dir=${profile}`, "about:blank"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"], windowsHide: true });

const problems = [];  // anything the page itself reports as wrong
const bodies = [];    // everything the page sends
const expected = [];  // HTTP errors this test causes on purpose
let nextId = 0, buffer = "";
const waiting = new Map();
chrome.stdio[4].setEncoding("utf8").on("data", (chunk) => {
  const parts = (buffer + chunk).split("\0");
  buffer = parts.pop();
  for (const part of parts) {
    const m = JSON.parse(part);
    if (m.id) {
      const { resolve, reject, method } = waiting.get(m.id);
      waiting.delete(m.id);
      if (m.error) reject(new Error(`${method}: ${m.error.message}`)); else resolve(m.result);
    } else if (m.method === "Runtime.exceptionThrown") {
      problems.push(`exception: ${m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text}`);
    } else if (m.method === "Log.entryAdded" && m.params.entry.level === "error") {
      const { text, url = "" } = m.params.entry;
      if (url.endsWith("/api/auth/me") && text.includes("401")) continue; // how a page learns nobody is signed in
      const i = expected.findIndex((e) => url.endsWith(e.path) && text.includes(String(e.status)));
      if (i >= 0) expected.splice(i, 1); else problems.push(`${text} ${url.replace(BASE, "")}`);
    } else if (m.method === "Runtime.consoleAPICalled" && ["error", "warning"].includes(m.params.type)) {
      const text = m.params.args.map((a) => a.value ?? a.description).join(" ");
      // CI machines have no graphics chip. The home page then shows its still version, by design.
      if (/^THREE\.WebGLRenderer: .*(context could not be created|Error creating WebGL context)/.test(text)) continue;
      problems.push(`console: ${text.slice(0, 300)}`);
    } else if (m.method === "Network.requestWillBeSent") {
      const { url, method, postData = "" } = m.params.request;
      if (!url.startsWith(BASE) && !/^(data|blob|about):/.test(url)) problems.push(`outside request: ${url}`);
      bodies.push({ method, url, text: postData });
    }
  }
});
const raw = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  waiting.set(++nextId, { resolve, reject, method });
  chrome.stdio[3].write(JSON.stringify({ id: nextId, method, params, sessionId }) + "\0");
});

const { targetId } = await raw("Target.createTarget", { url: "about:blank" });
const { sessionId } = await raw("Target.attachToTarget", { targetId, flatten: true });
const send = (method, params) => raw(method, params, sessionId);
for (const domain of ["Runtime", "Log", "Page", "WebAuthn"]) await send(`${domain}.enable`);
await send("Network.enable", { maxPostDataSize: 1 << 20 });
await send("Emulation.setFocusEmulationEnabled", { enabled: true });
await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });

async function ev(expression) {
  const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
}
const bodyText = () => ev("document.body.innerText");
async function until(what, expression, ms = 10_000) {
  for (const end = Date.now() + ms; Date.now() < end;) {
    if (await ev(expression).catch(() => false)) return; // the page may be navigating
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${what}; the page at ${await ev("location.pathname")} says:\n${(await bodyText()).slice(0, 1200)}`);
}
const sees = (text) => until(`"${text}"`, `document.body.innerText.includes(${JSON.stringify(text)})`);
const at = (route) => until(route, `location.pathname === ${JSON.stringify(route)}`);
const button = (label) => `[...document.querySelectorAll('button, summary, header a')].find(e =>
  !e.disabled && e.checkVisibility() && (e.ariaLabel || e.textContent).trim().startsWith(${JSON.stringify(label)}))`;
async function click(label) {
  await until(`button "${label}"`, `!!${button(label)}`);
  await ev(`${button(label)}.click()`);
}
async function type(selector, text) {
  await until(selector, `!!document.querySelector(${JSON.stringify(selector)})?.checkVisibility()`);
  await ev(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); e.focus(); e.select(); })()`);
  await send("Input.insertText", { text });
}
async function open(route) {
  await send("Page.navigate", { url: BASE + route });
  await until(`${route} to load`, `location.pathname === ${JSON.stringify(route)} && document.readyState === "complete"`);
}
async function shot(name) {
  if (!process.env.SHOTS) return;
  const { data } = await send("Page.captureScreenshot", { format: "jpeg", quality: 80, captureBeyondViewport: true });
  writeFileSync(path.join(process.env.SHOTS, `${name}.jpg`), Buffer.from(data, "base64"));
}
function check(ok, what) { if (!ok) throw new Error(`check failed: ${what}`); }

// --- virtual devices. Only the one "in hand" answers a prompt. ---------------------------------
const devices = {};
async function device(name, transport) {
  const { authenticatorId } = await send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport, hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, hasPrf: true, automaticPresenceSimulation: false } });
  devices[name] = authenticatorId;
}
async function hold(name) {
  for (const [n, authenticatorId] of Object.entries(devices))
    await send("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: n === name });
}
async function lose(name) {
  await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: devices[name] });
  delete devices[name];
}

const passkeys = (n, when) => until(`${n} passkey(s) ${when}`, `document.querySelectorAll('#passkeys li').length === ${n}`);
// The dashboard asks for the emergency alerts last, so this means it has finished loading.
const dashboard = () => until("the loaded dashboard",
  `location.pathname === "/dashboard" && !!document.querySelector("#passkeys")
   && performance.getEntriesByType("resource").some(e => e.name.endsWith("/api/vault/emergency/alerts") && e.responseEnd)`);
async function signOut() { await open("/dashboard"); await dashboard(); await click("Sign out"); await at("/"); }
async function signIn() { await open("/login"); await click("Sign in with a passkey"); }
async function vaultByRecoveryKey(key) {
  await type("#rk", key);
  await click("Unlock");
  await sees("Unlocked");
}

const SECRET = "zq-e2e-secret-4471";
const started = Date.now();
const step = (text) => console.log(`✓ ${text} (${((Date.now() - started) / 1000).toFixed(1)} s)`);

async function journey() {
  await device("laptop", "internal");
  await device("phone", "usb");
  await hold("laptop");

  await open("/login");
  await click("Create an account");
  await type("#dn", "Asha");
  await type("#un", `e2e-${Date.now().toString(36)}`);
  await click("Create account with a passkey");
  await at("/dashboard");
  await sees("Hi, Asha");
  await passkeys(1, "after sign-up");
  check(!await ev(`!!${button("Remove")}`), "the only passkey can't be removed");
  step("signed up with a passkey");

  await open("/vault");
  await click("Create my Vault");
  await sees("Save your Emergency Kit");
  const vaultKey = await ev(`document.querySelector('#emergency-kit .select-all').textContent.trim()`);
  await ev(`document.querySelector('input[type=checkbox]').click()`);
  await click("Continue");
  await type("input[maxlength='4']", vaultKey.slice(-4));
  await click("Create Vault");
  await sees("Unlocked");
  await sees("Fingerprint / face unlock is on");
  await click("Add a login");
  await type("#title", "E2E bank");
  await type("#password", SECRET);
  await click("Save");
  await until("the saved item", `!!${button("🔑E2E bank")} || [...document.querySelectorAll('aside li button')].some(b => b.textContent.includes("E2E bank"))`);
  await click("Lock now");
  await click("Unlock with fingerprint / face");
  await sees("E2E bank");
  step("created the Vault, saved a login, locked it and unlocked it with the passkey");

  await open("/dashboard");
  await click("Add a passkey");
  await type("#passkey-name", "My phone");
  await shot("add-1");
  await click("Confirm it's me");
  await sees("Step 2 of 2");
  await shot("add-2");
  await hold("phone");
  await click("Create the new passkey");
  await sees("My phone was added");
  await passkeys(2, "after adding one");
  await shot("added");
  step("added a second passkey, confirmed with the first");

  await hold("laptop");
  await click("Account recovery code");
  await click("Create replacement code");
  await sees("Save your account recovery code");
  const accountCode = await ev(`document.querySelector('code.select-all').textContent.trim()`);
  await click("I saved the code");
  step("created an account recovery code");

  await signOut();
  await hold("phone");
  await signIn();
  await at("/dashboard");
  await open("/vault");
  await click("Use my recovery key instead");
  await vaultByRecoveryKey(vaultKey);
  await sees("Fingerprint / face unlock is on");
  await signOut();
  await signIn();
  await at("/dashboard");
  await click("Vault"); // in-app link: the sign-in gesture also opens the Vault
  await sees("E2E bank");
  step("signed in with the second passkey, which now opens the Vault by itself");

  await open("/dashboard");
  await click("Remove Passkey");
  await sees("Remove Passkey?");
  await shot("remove");
  await click("Confirm and remove");
  await sees("Passkey was removed");
  await passkeys(1, "after removal");
  await signOut();
  await hold("laptop");
  expected.push({ path: "/api/auth/login/verify", status: 401 });
  await signIn();
  await sees("Sign-in failed.");
  check(await ev("location.pathname") === "/login", "the removed passkey does not sign in");
  step("removed the lost passkey, which can no longer sign in");

  await lose("laptop");
  await lose("phone");
  await device("new phone", "internal");
  await hold("new phone");
  await open("/login");
  await click("Lost every passkey?");
  await type("details input[type=password]", accountCode);
  await click("Create a new passkey");
  await sees("Account recovered");
  const nextCode = await ev(`document.querySelector('code.select-all').textContent.trim()`);
  check(nextCode !== accountCode, "recovery replaces the code");
  await click("I saved the code");
  await dashboard();
  await passkeys(1, "after recovery");
  await click("Vault");
  await until("the recovery-key form, not a retired passkey", `!!document.querySelector('#rk')`);
  await vaultByRecoveryKey(vaultKey);
  await sees("E2E bank");
  await sees("Fingerprint / face unlock is on");
  step("lost every passkey, recovered the account, and opened the Vault with its own recovery key");

  expected.push({ path: "/no-such-page", status: 404 });
  await open("/no-such-page");
  await sees("This page doesn't exist"); // blocked styles would show up in `problems`
  step("a wrong link gets a proper page");

  const sent = bodies.map((b) => b.url + b.text).join("\n");
  for (const [what, value] of [["the saved password", SECRET], ["the Vault recovery key", vaultKey], ["the Vault recovery key", vaultKey.replaceAll("-", "")]])
    check(!sent.includes(value), `${what} was sent to the server`);
  check(bodies.some((b) => b.text.includes(accountCode)), "the request check sees request bodies"); // control
  check(!/"prf":\{"results"/.test(sent), "a PRF secret was sent to the server");
  step(`no Vault secret in ${bodies.length} requests`);
  check(expected.length === 0, `expected errors that never came: ${JSON.stringify(expected)}`);
  check(problems.length === 0, `the browser reported problems:\n${[...new Set(problems)].join("\n")}`);
  step("no page errors, blocked resources or outside requests");
}

let failed = false;
const watchdog = setTimeout(() => { console.error("browser journey took over 3 minutes"); chrome.kill(); process.exit(1); }, 180_000);
try {
  await journey();
  console.log("browser journey passed");
} catch (e) {
  failed = true;
  console.error(e.message);
  if (problems.length) console.error("browser reported:\n" + [...new Set(problems)].join("\n"));
  await shot("failed").catch(() => {});
}
clearTimeout(watchdog);
const closed = new Promise((r) => chrome.once("exit", r));
await raw("Browser.close").catch(() => {});
await Promise.race([closed, new Promise((r) => setTimeout(r, 5000))]);
chrome.kill();
try { rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* best effort */ }
process.exit(failed ? 1 : 0);
