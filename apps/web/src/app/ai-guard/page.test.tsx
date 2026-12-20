// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import AiGuard from "./page";
import { INPUT_LIMIT } from "../../lib/ai-guard";

let root: Root;
let draft: HTMLTextAreaElement;
const copy = vi.fn();
const request = vi.fn();
const unexpected = vi.fn();

beforeEach(async () => {
  vi.clearAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("fetch", request.mockResolvedValue(Response.json({})));
  for (const key of ["XMLHttpRequest", "WebSocket", "EventSource"]) vi.stubGlobal(key, unexpected);
  for (const key of ["localStorage", "sessionStorage", "indexedDB"]) {
    vi.stubGlobal(key, new Proxy({}, { get: () => unexpected, set: () => { unexpected(); return true; } }));
  }
  Object.defineProperty(navigator, "sendBeacon", { configurable: true, value: unexpected });
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: copy } });
  document.body.replaceChildren(document.createElement("div"));
  root = createRoot(document.body.firstElementChild!);
  await act(async () => root.render(<AiGuard />));
  draft = document.querySelector("textarea")!;
  expect(draft.disabled).toBe(false);
});

afterEach(() => {
  act(() => root.unmount());
  Reflect.deleteProperty(navigator, "sendBeacon");
  Reflect.deleteProperty(navigator, "clipboard");
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function enter(text: string) {
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(draft, text);
    draft.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
function button(label: string) {
  return Array.from(document.querySelectorAll("button")).find(b => b.textContent === label)!;
}
async function click(label: string) {
  await act(async () => button(label).click());
}

it("keeps a synthetic marker local through selection, redaction, review and explicit copy", async () => {
  const logs = (["log", "error", "warn", "info", "debug", "trace", "table", "dir"] as const)
    .map(k => vi.spyOn(console, k).mockImplementation(() => {}));
  const marker = crypto.randomUUID();
  enter(marker + " <b> a@b.c other@test.example");
  await click("Review");
  expect(document.querySelector("b")).toBeNull();
  await click("1. Email-like text · line 1");
  expect(document.activeElement).toBe(draft);
  expect(draft.value.slice(draft.selectionStart, draft.selectionEnd)).toBe("a@b.c");
  await click("Redact");
  expect(button("Copy reviewed text")).toBeUndefined();
  await click("Review");
  expect(button("Copy reviewed text").disabled).toBe(true);
  act(() => document.querySelector("input")!.click());
  await click("Copy reviewed text");
  expect(copy.mock.calls).toEqual([[marker + " <b> [REDACTED] other@test.example"]]);
  enter(marker);
  expect(button("Copy reviewed text")).toBeUndefined();
  act(() => { window.dispatchEvent(new Event("pagehide")); });
  expect(draft.value).toBe("");
  expect(request.mock.calls).toEqual([["/api/auth/me", {
    credentials: "same-origin", headers: { "Content-Type": "application/json" },
  }]]);
  expect(unexpected).not.toHaveBeenCalled();
  for (const log of logs) expect(log).not.toHaveBeenCalled();
});

it("uses the full replacement when the result exactly fits", async () => {
  const prefix = " ".repeat(INPUT_LIMIT - "[REDACTED]".length);
  enter(prefix + "a@b.c");
  await click("Review");
  await click("Redact");
  expect(draft.value).toBe(prefix + "[REDACTED]");
  expect(draft.value).toHaveLength(INPUT_LIMIT);
});

it("redacts at the limit and rejects an oversized edit as a whole", async () => {
  const prefix = " ".repeat(INPUT_LIMIT - 5);
  enter(prefix + "a@b.c");
  await click("Review");
  await click("Redact");
  expect(draft.value).toBe(prefix + "█");
  enter("a".repeat(INPUT_LIMIT+1));
  expect(draft.value).toBe(prefix + "█");
  expect(document.querySelector("[role=status]")?.textContent).toContain("limit");
  await click("Clear");
  expect(draft.value).toBe("");
});

it("preserves the draft on copy failure and clears on an auth change", async () => {
  copy.mockRejectedValueOnce(new Error("denied"));
  enter("fixture");
  await click("Review");
  await click("Copy reviewed text");
  expect(draft.value).toBe("fixture");
  expect(document.body.textContent).toContain("Could not copy");
  await act(async () => { window.dispatchEvent(new Event("aegis:auth-changed")); });
  expect(draft.value).toBe("");
});
