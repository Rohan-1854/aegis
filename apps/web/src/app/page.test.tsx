// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SAMPLES } from "@/components/film/samples";

const film = { play: vi.fn(), live: vi.fn(), dispose: vi.fn() };
const createFilm = vi.fn<(family: string, signal: AbortSignal) => Promise<typeof film | null>>();
vi.mock("@/components/film/engine", () => ({ createFilm }));
import Home from "./page";

const SECRET = "MARKER-4417 my private message";
const reply = (verdict: string) => ({
  verdict, score: 0, headline: "Headline", summary: "Summary", signals: [], urls: [], advice: [], input_kind: "message", online: null,
});
let root: Root;
let verdict: string;
let sent: string[];

const type = (id: string, value: string) => act(async () => {
  const el = document.getElementById(id) as HTMLTextAreaElement;
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(el, value);
  el.dispatchEvent(new Event("input", { bubbles: true }));
});
const submit = (id: string) => act(async () => { (document.getElementById(id) as HTMLTextAreaElement).form!.requestSubmit(); });
const render = async () => {
  document.body.replaceChildren(document.createElement("div"));
  root = createRoot(document.body.firstElementChild!);
  await act(async () => root.render(<Home />));
  await act(async () => { await new Promise((r) => setTimeout(r, 0)); });
};

beforeEach(() => {
  verdict = "likely_scam";
  sent = [];
  vi.clearAllMocks();
  createFilm.mockResolvedValue(film);
  Element.prototype.scrollIntoView = vi.fn();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("fetch", vi.fn(async (_: string, init: RequestInit) => { sent.push(String(init.body)); return Response.json(reply(verdict)); }));
});
afterEach(() => { act(() => root.unmount()); vi.unstubAllGlobals(); });

it("never gives the film a visitor's own message", async () => {
  await render();
  await type("quick", SECRET);
  await submit("quick");
  expect(sent[0]).toContain(SECRET);
  expect(film.live).toHaveBeenLastCalledWith("done", "bad", -1);
  expect(JSON.stringify([film.live.mock.calls, film.play.mock.calls, createFilm.mock.calls])).not.toContain("MARKER");
});

it("tells the film which built-in example was checked", async () => {
  await render();
  await type("content", SAMPLES[1].text);
  await submit("content");
  expect(film.live).toHaveBeenLastCalledWith("done", "bad", 1);
});

it("works without WebGL, and a clean result never looks like approval", async () => {
  createFilm.mockResolvedValue(null);
  verdict = "no_red_flags";
  await render();
  await type("content", SECRET);
  await submit("content");
  const out = document.getElementById("out")!.textContent!;
  expect(out).toContain("No warning signs found");
  expect(out).not.toMatch(/✓|Looks OK|safe/i);
});

it("sends the visitor's online-checks choice from the first screen", async () => {
  await render();
  await act(async () => { document.querySelector<HTMLInputElement>("#qf input[type=checkbox]")!.click(); });
  await type("quick", SECRET);
  await submit("quick");
  expect(JSON.parse(sent[0]).online).toBe(false);
});

it("moves to the message field when the film is skipped", async () => {
  await render();
  await act(async () => { document.querySelector<HTMLAnchorElement>("#ctl a")!.click(); });
  expect(document.activeElement?.id).toBe("content");
});

it("stops the film when leaving the page", async () => {
  await render();
  const signal = createFilm.mock.calls[0][1];
  expect(signal.aborted).toBe(false);
  await act(async () => root.render(<p />));
  expect(signal.aborted).toBe(true);
});
