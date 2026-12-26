// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { VaultView } from "./VaultView";

let root: Root;
const create = vi.fn();
const scroll = vi.fn();
const text = () => document.body.textContent!;
const button = (name: string) => [...document.querySelectorAll("button")].find((b) => b.textContent === name)!;
const click = (name: string) => act(async () => button(name).click());
const show = (readOnly = false) => act(async () => root.render(
  <VaultView title="Personal" readOnly={readOnly} items={[]} files={[]} usage={null} lockInSeconds={300} onLock={vi.fn()} onCreate={create}
    onUpdate={vi.fn()} onDelete={vi.fn()} onAttach={vi.fn()} onOpenFile={vi.fn()} onDeleteFile={vi.fn()} />));
const name = (value: string) => act(async () => {
  const input = document.querySelector<HTMLInputElement>("#title")!;
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
});

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  create.mockReset().mockResolvedValue(undefined);
  scroll.mockReset();
  Element.prototype.scrollIntoView = scroll;
  root = createRoot(document.body.appendChild(document.createElement("div")));
});
afterEach(() => { act(() => root.unmount()); document.body.replaceChildren(); vi.unstubAllGlobals(); });

it("brings the form into view and says when a login is saved", async () => {
  await show();
  expect(scroll).not.toHaveBeenCalled();
  await click("Add a login");
  expect(scroll).toHaveBeenCalled();
  await name("Test bank");
  await click("Save");
  expect(create.mock.lastCall![0]).toMatchObject({ type: "login", title: "Test bank" });
  expect(document.querySelector('[role="status"]')!.textContent).toContain("Saved in Personal");
  expect(document.querySelector("form")).toBeNull();
});

it("keeps the form open and never says saved when saving fails", async () => {
  create.mockRejectedValue(new Error("Can't reach Aegis."));
  await show();
  await click("Add a login");
  await name("Test bank");
  await click("Save");
  expect(document.querySelector('[role="alert"]')!.textContent).toBe("Can't reach Aegis.");
  expect(document.querySelector<HTMLInputElement>("#title")!.value).toBe("Test bank");
  expect(text()).not.toContain("Saved in");
});

it("offers no way to add when the vault is read-only", async () => {
  await show(true);
  expect(button("Add a login")).toBeUndefined();
  expect(text()).not.toContain("Add your first item");
});
