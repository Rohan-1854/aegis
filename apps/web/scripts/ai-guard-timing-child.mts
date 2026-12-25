// Child process for src/lib/ai-guard.timing.test.ts: runs AI Guard's review() on worst-case inputs
// and reports each case's time as a JSON line. The parent enforces the time limit and kills this
// process if a case stalls (same design as backend/tests/test_redos.py). Run by Node directly
// (type stripping), so the detector is timed exactly as written, without a bundler in between.
// argv: [--module <path>] [case names...]. --module exists only for the harness self-test, which
// points it at a deliberately slow detector to prove a stall is caught.
const args = process.argv.slice(2);
const at = args.indexOf("--module");
const modulePath = at >= 0 ? args.splice(at, 2)[1] : "../src/lib/ai-guard.ts";
const { INPUT_LIMIT, review } = await import(modulePath);

const N: number = INPUT_LIMIT;
// Exactly N UTF-16 units (or as close as whole units allow): head + repeated unit + tail.
const fill = (unit: string, tail = "", head = "") =>
  head + unit.repeat(Math.floor((N - head.length - tail.length) / unit.length)) + tail;

// Shapes chosen to defeat each scanner's assumptions (chat.md #150): floods of the characters each
// scanner starts or stops on, near-misses that almost complete a match, and every line-break style.
// PEM boundary lines are assembled at runtime so this source never contains a literal
// PEM header and footer sequence, which the gitleaks private-key rule (rightly) flags.
const DASH = "-".repeat(5);
const begin = (label: string) => `${DASH}BEGIN ${label}${DASH}`;
const endLine = (label: string, dashes = 5) => `${DASH}END ${label}${"-".repeat(dashes)}`;

export const CASES: Record<string, string> = {
  "pem:begin-flood-no-end": fill(begin("RSA PRIVATE KEY") + "\n"),
  "pem:begin-flood-crlf": fill(begin("PRIVATE KEY") + "\r\n"),
  "pem:begin-then-near-end": fill(endLine("EC PRIVATE KEY", 4) + "\n", "", begin("EC PRIVATE KEY") + "\n"),
  "pem:almost-begin": fill(DASH + "BEGIN PRIVATE KE\n"),
  "email:at-flood": fill("@"),
  "email:word-then-ats": "a".repeat(N / 2) + "@".repeat(N / 2),
  "email:long-local": fill("a", "@example.com"),
  "email:long-domain": fill("a.", "com", "a@"),
  "email:dot-flood": fill(".", "", "a@"),
  "email:alternating": fill("a@"),
  "email:dash-labels": fill("-.", "", "a@"),
  "label:keyword-flood": fill("password "),
  "label:keyword-sep-flood": fill("password="),
  "label:hyphen-keywords": fill("api-key-api-key-"),
  "label:spaces-before-sep": fill(" \t", "x", "password"),
  "label:near-miss": fill("passwor "),
  "token:ghp-flood": fill("ghp_"),
  "token:prefix-no-body": fill("ghp_ "),
  "token:ghs-dots": fill(".-", "", "ghs_a"),
  "token:github-pat-flood": fill("github_pat_"),
  "token:akia-flood": fill("AKIA"),
  "token:akia-short": fill("AKIA12345678 "),
  "token:asia-long": fill("A", "", "ASIA"),
  "label:is-flood": fill("password is "),
  "label:underscores": fill("_password"),
  "label:api-key-flood": fill("api key "),
  "key:sk-flood": fill("sk-"),
  "key:sk-short": fill("sk-abc "),
  "key:jwt-flood": fill("eyJ."),
  "key:jwt-short": fill("eyJ.a "),
  "link:flood": fill("://"),
  "link:no-at": fill("a:", "", "x://"),
  "number:one-run": fill("9"),
  "number:groups": fill("4 "),
  "number:groups-of-four": fill("4111-"),
  "number:plus": fill("+1 "),
  "pan:near": fill("ABCPE1234"),
  "upi:flood": fill("a@upi"),
  "lines:lf": fill("\n", "x"),
  "lines:cr": fill("\r", "x"),
  "lines:crlf": fill("\r\n", "x"),
  "lines:mixed": fill("a\r\n\n\r"),
  "text:emoji": fill("\u{1F600}"),
  "text:max-plain": fill("lorem ipsum dolor sit amet "),
  "mixed:everything": fill("x password= a@b ghp AKIA123 \r\n"),
  "mixed:cap-edge": fill("lorem ipsum ", "", "x a@b.c ghp_x AKIA1234567890123\n".repeat(33)),
  "limit:one-over": "a".repeat(N + 1),
};

const names = args.length ? args : Object.keys(CASES);
for (const name of names) {
  const text = CASES[name];
  if (text === undefined) throw new Error(`unknown case ${name}`);
  process.stdout.write(JSON.stringify({ kind: "start", name, length: text.length }) + "\n");
  const t0 = performance.now();
  const result = review(text);
  const ms = performance.now() - t0;
  const summary = "error" in result ? `error: ${result.error}` : `${result.findings.length} findings`;
  process.stdout.write(JSON.stringify({ kind: "done", name, ms, summary }) + "\n");
}
process.stdout.write(JSON.stringify({ kind: "end" }) + "\n");
