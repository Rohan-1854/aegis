import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import type { ScanResult } from "@/lib/api";
import { ScamResult } from "./ScamResult";

const base = {
  verdict: "no_red_flags", score: 0, headline: "No obvious scam signs found", summary: "", signals: [], urls: [],
  advice: ["This check looks for known tricks. It can miss new ones."], input_kind: "message", online: null,
} as unknown as ScanResult;
const sign = { id: "txt_urgency", severity: "medium", title: "Pressures you to act fast", explanation: "x", evidence: "urgent" };

it("says no signs were found only when there are none", () => {
  const out = renderToStaticMarkup(<ScamResult result={base} />);
  expect(out).toContain("No warning signs found");
  expect(out).toContain("can miss new ones");
});

it("does not say that when it lists a minor sign", () => {
  const out = renderToStaticMarkup(<ScamResult result={{ ...base, score: 15, signals: [sign] } as ScanResult} />);
  expect(out).toContain("Something to check");
  expect(out).toContain("What we noticed");
  expect(out).not.toContain("No warning signs found");
});

it("shows the text of a link too damaged to have a site name", () => {
  const urls = [1, 2].map(() => ({ url: "http://[broken", host: "", registered_domain: "", flags: ["damaged link"] }));
  expect(renderToStaticMarkup(<ScamResult result={{ ...base, urls }} />)).toContain("http://[broken");
});
