import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { beforeEach, expect, it, vi } from "vitest";
import { config } from "../proxy";

type Handler = (e: object) => void;
const handlers: Record<string, Handler> = {};
const shown = vi.fn();
const openWindow = vi.fn(async () => null);
let tabs: object[];

beforeEach(() => {
  vi.clearAllMocks();
  tabs = [];
  runInNewContext(readFileSync(new URL("../../public/sw.js", import.meta.url), "utf8"), {
    URL,
    self: {
      addEventListener: (name: string, fn: Handler) => { handlers[name] = fn; },
      location: { origin: "https://aegis.test" },
      registration: { showNotification: shown },
      clients: { matchAll: async () => tabs, openWindow },
    },
  });
});

async function click(url?: string) {
  let work: Promise<unknown> = Promise.resolve();
  handlers.notificationclick({ notification: { close() {}, data: { url } }, waitUntil: (p: Promise<unknown>) => { work = p; } });
  await work;
}
const push = (json: () => unknown) => { handlers.push({ data: { json }, waitUntil() {} }); return shown.mock.lastCall!; };

it("opens the alert when no tab is open", async () => {
  await click("/vault");
  expect(openWindow).toHaveBeenCalledWith("https://aegis.test/vault");
});

it("still opens the alert when the open tab can't be steered", async () => {
  tabs = [{ url: "https://aegis.test/", navigate: async () => { throw new TypeError("not controlled"); }, focus: vi.fn() }];
  await click("/alerts");
  expect(openWindow).toHaveBeenCalledWith("https://aegis.test/alerts");
});

it("reuses a tab that can be", async () => {
  const focus = vi.fn();
  tabs = [{ url: "https://aegis.test/", navigate: async () => ({ focus }), focus }];
  await click("/alerts");
  expect(focus).toHaveBeenCalledOnce();
  expect(openWindow).not.toHaveBeenCalled();
});

it.each(["https://evil.example/", "//evil.example", "javascript:alert(1)", "/a?b=c", 5, null])("never links a notification to %j", (url) => {
  expect(push(() => ({ url }))[1].data.url).toBe("/alerts");
});

it("shows a plain alert when the message is unreadable", () => {
  expect(push(() => { throw new SyntaxError("x"); })[0]).toBe("Aegis security alert");
});

it("gives every page the content policy, with no exception a request can ask for", () => {
  expect(config.matcher).toEqual([expect.any(String)]);
  const matcher = new RegExp(`^${config.matcher[0]}$`);
  for (const path of ["/", "/vault", "/login", "/apiary", "/nothing/here"]) expect(matcher.test(path)).toBe(true);
  for (const path of ["/api/health", "/_next/static/x.js"]) expect(matcher.test(path)).toBe(false);
});
