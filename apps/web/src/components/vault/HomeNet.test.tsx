// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { HomeNet, type Target } from "./HomeNet";
import { empty, homeItem, parseHome } from "../../lib/vault/home";

let root: Root;
const save = vi.fn();
const readers = vi.fn();
const target: Target = { name: "House", id: "1", family: true, readers, save };

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("fetch", vi.fn());
  document.body.replaceChildren(document.createElement("div"));
  root = createRoot(document.body.firstElementChild!);
});
afterEach(() => {
  act(() => root.unmount());
  expect(fetch).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});
function button(name: string) {
  return [...document.querySelectorAll("button")].find(b => b.textContent === name)!;
}
async function choose() {
  const select = [...document.querySelectorAll("select")].at(-1)!;
  await act(async () => {
    select.value = "1";
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}
async function confirmSave() {
  act(() => document.querySelector<HTMLInputElement>("input[type=checkbox]")!.click());
  await act(async () => button("Save inventory").click());
}

it("requires re-confirmation on membership change and clears the local draft after saving", async () => {
  readers.mockResolvedValueOnce([{ id: "A", name: "One" }]).mockResolvedValue([{ id: "B", name: "Two" }]);
  act(() => root.render(<HomeNet targets={[target]} />));
  act(() => button("Add device").click());
  const marker = crypto.randomUUID();
  const input = document.querySelector("input")!;
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, marker);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  expect(button("Save inventory").disabled).toBe(true);
  await choose();
  expect(document.body.textContent).toContain("Family members · One");
  await confirmSave();
  expect(save).not.toHaveBeenCalled();
  expect(button("Save inventory").disabled).toBe(true);
  expect(document.body.textContent).toContain("Family members · Two");
  await confirmSave();
  expect(save).toHaveBeenCalledTimes(1);
  expect(parseHome(save.mock.calls[0][0])).toMatchObject({ devices: [{ name: marker }] });
  expect(document.body.innerHTML).not.toContain(marker);
  expect(localStorage.length + sessionStorage.length).toBe(0);
});

it("discloses emergency access even without contacts and fails closed on refresh failure", async () => {
  readers.mockResolvedValueOnce([]).mockRejectedValueOnce(Error());
  act(() => root.render(<HomeNet targets={[{ ...target, family: false }]} />));
  await choose();
  expect(document.body.textContent).toContain("emergency contacts once access takes effect · no contacts");
  await confirmSave();
  expect(save).not.toHaveBeenCalled();
  expect(button("Save inventory").disabled).toBe(true);
  readers.mockResolvedValueOnce([{ id: "C", name: "Contact" }]);
  await choose();
  expect(document.body.textContent).toContain("· Contact");
  act(() => button("Add device").click());
  act(() => { window.dispatchEvent(new Event("pagehide")); });
  expect(document.querySelector("input")).toBeNull();
});

it("renders device markup literally and blocks edits for unknown versions", () => {
  const markup = "<img src=x>";
  const item = homeItem({ ...empty(), devices: [{ name: markup, location: markup, kind: "TV", updates: "no" }] });
  act(() => root.render(<HomeNet item={item} targets={[]} readOnly />));
  expect(document.querySelector("img")).toBeNull();
  expect(document.querySelector("input")?.value).toBe(markup);
  expect(document.querySelector("button")).toBeNull();
  act(() => root.render(<HomeNet item={{ ...item, fields: { homenet: '{"v":9}' } }} targets={[target]} />));
  expect(document.body.textContent).toContain("newer version");
  expect(document.querySelector("input")).toBeNull();
});
