/**
 * AI Guard timing gate (docs/design/AIGUARD.md; chat.md #150-#153): every worst-case input at the
 * 16,384-unit limit must finish within a measured budget. As in backend/tests/test_redos.py, the
 * cases run in a separate Node process and this parent enforces the limit, killing a stalled child
 * instead of hanging the test run. Set AEGIS_REDOS_REPORT=1 to print every timing.
 */
import { spawn } from "node:child_process";
import path from "node:path";
import { describe, expect, it } from "vitest";

// Measured 2026-12-20 (Windows dev machine, Node 24.13): slowest case 16 ms at the limit
// (text:emoji). 500 ms leaves ~30x headroom for slower CI runners; recalibrate from CI timings.
const PER_CASE_BUDGET_MS = 500;
const STALL_MS = PER_CASE_BUDGET_MS * 10;   // no "done" this long after "start": the case is stuck
const TOTAL_DEADLINE_MS = 60_000;

const WEB = path.resolve(__dirname, "../..");
const CHILD = path.join(WEB, "scripts/ai-guard-timing-child.mts");

type Run = { timings: Record<string, number>; summaries: Record<string, string>; stalled?: string; cases: string[] };

function runCases(extraArgs: string[] = [], stallMs = STALL_MS): Promise<Run> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--no-warnings", CHILD, ...extraArgs], { cwd: WEB });
    const run: Run = { timings: {}, summaries: {}, cases: [] };
    let buffer = "", current: string | undefined, stallTimer: NodeJS.Timeout | undefined, stderr = "";
    const finish = (stalled?: string) => {
      clearTimeout(stallTimer); clearTimeout(total);
      if (stalled) { run.stalled = stalled; child.kill("SIGKILL"); }
      resolve(run);
    };
    const total = setTimeout(() => finish(current ?? "(before first case)"), TOTAL_DEADLINE_MS);
    child.stderr.on("data", (d) => (stderr += d));
    child.stdout.on("data", (d) => {
      buffer += d;
      let nl;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const msg = JSON.parse(buffer.slice(0, nl));
        buffer = buffer.slice(nl + 1);
        if (msg.kind === "start") {
          current = msg.name;
          run.cases.push(msg.name);
          clearTimeout(stallTimer);
          stallTimer = setTimeout(() => finish(current), stallMs);
        } else if (msg.kind === "done") {
          clearTimeout(stallTimer);
          run.timings[msg.name] = msg.ms;
          run.summaries[msg.name] = msg.summary;
        } else if (msg.kind === "end") finish();
      }
    });
    child.on("exit", (code) => {
      if (code !== 0 && code !== null && !run.stalled) reject(new Error(`timing child exited ${code}: ${stderr}`));
    });
  });
}

describe("AI Guard detector timing", () => {
  it("finishes every worst-case input within budget", async () => {
    const run = await runCases();
    if (process.env.AEGIS_REDOS_REPORT)
      for (const [name, ms] of Object.entries(run.timings).sort((a, b) => b[1] - a[1]))
        console.log(`${ms.toFixed(2).padStart(9)} ms  ${name}  (${run.summaries[name]})`);
    expect(run.stalled, `case ${run.stalled} stalled past ${STALL_MS} ms`).toBeUndefined();
    expect(run.cases.length).toBeGreaterThanOrEqual(30);
    expect(Object.keys(run.timings).sort()).toEqual([...run.cases].sort());
    const slow = Object.fromEntries(Object.entries(run.timings).filter(([, ms]) => ms > PER_CASE_BUDGET_MS));
    expect(slow, `cases over ${PER_CASE_BUDGET_MS} ms`).toEqual({});
  }, TOTAL_DEADLINE_MS + 5_000);

  it("reaches the scanners: worst cases sit at the limit rather than being rejected for size", async () => {
    const run = await runCases();
    const rejected = Object.entries(run.summaries)
      .filter(([name, s]) => s.startsWith("error: Review at most") && name !== "limit:one-over");
    expect(rejected).toEqual([]);
    expect(run.summaries["limit:one-over"]).toMatch(/^error: Review at most/);
  }, TOTAL_DEADLINE_MS + 5_000);

  it("harness self-test: a quadratic detector is caught and killed", async () => {
    const run = await runCases(["--module", "./fixtures/slow-review.mts", "email:at-flood"], 300);
    expect(run.stalled).toBe("email:at-flood");
  }, 10_000);
});
