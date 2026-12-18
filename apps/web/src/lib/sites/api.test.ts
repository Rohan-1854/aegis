import { describe, expect, it } from "vitest";
import { sortChecks, summarize, type SiteCheck } from "./api";

const c = (id: string, status: SiteCheck["status"], severity: SiteCheck["severity"]): SiteCheck =>
  ({ id, status, severity, category: "headers", title: id, detail: "", fix: null });

describe("site report helpers", () => {
  it("sorts worst first", () => {
    const out = sortChecks([c("a", "pass", "high"), c("b", "warn", "low"), c("c", "fail", "low"), c("d", "warn", "high"), c("e", "info", "high")]);
    expect(out.map((x) => x.id)).toEqual(["c", "d", "b", "e", "a"]);
  });
  it("counts", () => {
    expect(summarize([c("a", "pass", "high"), c("b", "fail", "low"), c("c", "fail", "low")])).toEqual({ fail: 2, warn: 0, pass: 1 });
  });
});
