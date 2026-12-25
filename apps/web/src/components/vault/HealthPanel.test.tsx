// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { OpenItem } from "@/lib/vault/items";

const mocks = vi.hoisted(() => ({ count: vi.fn(), save: vi.fn() }));
vi.mock("@/lib/vault/breach", () => ({ breachCount: mocks.count }));
vi.mock("@/lib/vault/api", () => ({ healthApi: { save: mocks.save } }));
import { HealthPanel } from "./HealthPanel";

const login = (id: string, password: string) =>
  ({ id, version: 1, updatedAt: "", itemKey: {}, value: { type: "login", title: id, fields: { password } } }) as unknown as OpenItem;
const LEAKED = "kV9#mTq2!xLw7&Rz", GOOD = "pB4$nYc8*dHs3^Ju", NEW = "tF6@gWe1%aKo5-Zi";
const SAFE = "none of your passwords appear in known breaches";
let root: Root;
const text = () => document.body.textContent!;
const show = (...items: OpenItem[]) => act(async () => root.render(<HealthPanel items={items} report />));
const check = () => act(async () => document.querySelector("button")!.click());

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  mocks.save.mockResolvedValue({});
  mocks.count.mockImplementation(async (p: string) => (p === LEAKED ? 12 : 0));
  root = createRoot(document.body.appendChild(document.createElement("div")));
});
afterEach(() => { act(() => root.unmount()); document.body.replaceChildren(); vi.unstubAllGlobals(); });

it("does not vouch for a password added after the check", async () => {
  await show(login("a", GOOD));
  await check();
  expect(text()).toContain(SAFE);
  await show(login("a", GOOD), login("b", NEW));
  expect(text()).not.toContain(SAFE);
  expect(mocks.save.mock.lastCall![0].breach_checked).toBe(false);
  await check();
  expect(text()).toContain(SAFE);
});

it("stops calling an item breached once its password was changed", async () => {
  await show(login("a", LEAKED));
  await check();
  expect(text()).toContain("12 known data breaches");
  await show(login("a", NEW));
  expect(text()).not.toContain("known data breach");
  expect(text()).not.toContain(SAFE); // the new one has not been checked
});
