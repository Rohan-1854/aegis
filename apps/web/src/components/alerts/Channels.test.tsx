// @vitest-environment jsdom
import { act } from "react";
import { hydrateRoot, type Root } from "react-dom/client";
import { renderToString } from "react-dom/server";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Channels } from "./Channels";

const UNSUPPORTED = "Not supported here";
let root: Root;
let html: string;
const mismatch = vi.fn();

// The server has no browser APIs, so its HTML is made before any are stubbed in.
const load = async () => {
  html = renderToString(<Channels />);
  if (supported) {
    vi.stubGlobal("PushManager", class {});
    vi.stubGlobal("Notification", class {});
    Object.defineProperty(navigator, "serviceWorker", { configurable: true, value: { getRegistration: async () => undefined } });
  }
  const box = document.body.appendChild(document.createElement("div"));
  box.innerHTML = html;
  await act(async () => { root = hydrateRoot(box, <Channels />, { onRecoverableError: mismatch }); });
  return box;
};
const turnOn = (box: HTMLElement) => [...box.querySelectorAll("button")].find((b) => b.textContent === "Turn on");
let supported: boolean;

beforeEach(() => {
  mismatch.mockClear();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("fetch", vi.fn(async (url: string) =>
    Response.json(url.endsWith("/config") ? { email: true, telegram: true, telegram_bot: null, push_key: "" } : [])));
});
afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
  Reflect.deleteProperty(navigator, "serviceWorker");
  vi.unstubAllGlobals();
});

it("offers notifications in a browser that has them, without a hydration mismatch", async () => {
  supported = true;
  const box = await load();
  expect(mismatch).not.toHaveBeenCalled();
  expect(html).not.toContain(UNSUPPORTED);
  expect(turnOn(box)?.disabled).toBe(false);
});

it("says so in a browser without notifications, without a hydration mismatch", async () => {
  supported = false;
  const box = await load();
  expect(mismatch).not.toHaveBeenCalled();
  expect(html).not.toContain(UNSUPPORTED); // the server can't know yet
  expect(box.textContent).toContain(UNSUPPORTED);
  expect(turnOn(box)).toBeUndefined();
});
