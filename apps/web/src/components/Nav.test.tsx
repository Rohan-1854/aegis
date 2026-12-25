// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Nav, notifyAuthChanged, notifySignedOut } from "./Nav";

// Minimal in-process BroadcastChannel: delivers to every other open channel with the same name.
class Channel {
  static open: Channel[] = [];
  static sent: unknown[] = [];
  onmessage: ((e: { data: unknown }) => void) | null = null;
  constructor(public name: string) { Channel.open.push(this); }
  postMessage(data: unknown) {
    Channel.sent.push(data);
    for (const c of Channel.open) if (c !== this && c.name === this.name) c.onmessage?.({ data });
  }
  close() { Channel.open = Channel.open.filter((c) => c !== this); }
}

let root: Root;
let me: () => Response;
const cleared = vi.fn();
const user = (id: string) => () => Response.json({ id, username: id, display_name: id, passkeys: [] });
const status = (code: number) => () => Response.json({ detail: "x" }, { status: code });
const show = () => act(async () => { document.dispatchEvent(new Event("visibilitychange")); });

beforeEach(async () => {
  Channel.open = [];
  Channel.sent = [];
  cleared.mockReset();
  me = user("a");
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("BroadcastChannel", Channel);
  vi.stubGlobal("fetch", vi.fn(async (url: string) => url === "/api/auth/me" ? me() : Response.json({ count: 0, high: 0 })));
  document.body.replaceChildren(document.createElement("div"));
  root = createRoot(document.body.firstElementChild!);
  await act(async () => root.render(<Nav />));
  window.addEventListener("aegis:auth-changed", cleared);
});
afterEach(() => {
  act(() => root.unmount());
  window.removeEventListener("aegis:auth-changed", cleared);
  expect(Channel.open).toEqual([]);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("clears this tab when another tab signs out, and ignores other messages", async () => {
  const other = new Channel("aegis:session");
  await act(async () => other.postMessage("something else"));
  expect(cleared).not.toHaveBeenCalled();
  await act(async () => other.postMessage("signed-out"));
  expect(cleared).toHaveBeenCalledTimes(1);
  other.close();
});

it("sends only the fixed signal, and only on sign-out", async () => {
  await act(async () => notifyAuthChanged());
  expect(Channel.sent).toEqual([]);
  await act(async () => notifySignedOut());
  expect(Channel.sent).toEqual(["signed-out"]);
});

it("clears a tab shown again after the session ended or changed user", async () => {
  await show();
  expect(cleared).not.toHaveBeenCalled();
  me = status(401);
  await show();
  expect(cleared).toHaveBeenCalledTimes(1);
  me = user("a");
  await act(async () => notifyAuthChanged());
  cleared.mockReset();
  me = user("b");
  await show();
  expect(cleared).toHaveBeenCalledTimes(1);
});

it("keeps the draft when the check fails or the tab is hidden", async () => {
  me = status(503);
  await show();
  me = () => { throw new TypeError("offline"); };
  await show();
  me = status(401);
  vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
  await show();
  expect(cleared).not.toHaveBeenCalled();
});

it("works without BroadcastChannel", async () => {
  vi.stubGlobal("BroadcastChannel", undefined);
  await act(async () => notifySignedOut());
  expect(cleared).toHaveBeenCalledTimes(1);
});
