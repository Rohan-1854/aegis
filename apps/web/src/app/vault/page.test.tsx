// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ keys: vi.fn(), items: vi.fn(), unlock: vi.fn(), released: vi.fn() }));

vi.mock("next/navigation", () => { const router = { replace: vi.fn() }; return { useRouter: () => router }; });
vi.mock("@/lib/api", async (original) => ({ ...await original<object>(), api: async () => ({ id: "u", username: "u", display_name: "U", passkeys: [] }) }));
vi.mock("@/lib/vault/api", () => ({
  vaultApi: {
    keys: mocks.keys, items: mocks.items, files: async () => [], usage: async () => null,
    vaults: async () => [{ id: "v", kind: "personal", role: "owner", key_epoch: 1, wrapped_vk: "w" }],
  },
  emergencyApi: { alerts: async () => [] },
}));
vi.mock("@/lib/crypto/keyring", () => ({
  unlockWithRecoveryKey: mocks.unlock, openVaultKey: async () => ({}),
  openItem: async (_k: unknown, _v: string, it: { value: unknown }) => ({ value: it.value, itemKey: {} }),
}));
vi.mock("@/lib/vault/emergency", () => ({ confirmAcceptedContacts: async () => ({ added: [], blocked: [] }), openReleased: mocks.released }));
vi.mock("@/lib/vault/family", () => ({ captureJoinFromUrl: vi.fn(), pendingJoin: () => null }));
vi.mock("@/lib/vault/epochs", () => ({ checkEpoch: vi.fn(), recordEpoch: vi.fn(), EpochRollbackError: class extends Error {} }));
vi.mock("@/lib/vault/handoff", () => ({ takePendingPrf: () => null }));
vi.mock("@/components/vault/HealthPanel", () => ({ HealthPanel: () => null }));
vi.mock("@/components/vault/EmergencyPanel", () => ({ EmergencyPanel: () => null }));
vi.mock("@/components/vault/TrustedPanel", () => ({
  TrustedPanel: ({ onOpen }: { onOpen: (g: object) => Promise<void> }) => <button onClick={() => void onOpen({ id: "g", owner: "Owner" })}>Open emergency</button>,
}));
vi.mock("@/components/vault/VaultView", () => ({
  VaultView: ({ items, onLock }: { items: { id: string; value: { title: string } }[]; onLock: () => void }) =>
    <div>{items.map((i) => <p key={i.id}>{i.value.title}</p>)}<button onClick={onLock}>Lock now</button></div>,
}));

import VaultPage from "./page";

const item = (title: string) => ({ id: title, version: 1, updated_at: "", value: { type: "note", title, fields: {} } });
const emergency = { vaultId: "e", items: [item("EMERGENCY ITEM")], files: [], unreadable: 0 };
let root: Root;
const text = () => document.body.textContent!;
const button = (name: string) => [...document.querySelectorAll("button")].find((b) => b.textContent === name)!;
const click = (name: string) => act(async () => button(name).click());
const signOut = () => act(async () => { window.dispatchEvent(new Event("aegis:auth-changed")); });
function later<T>() {
  let resolve!: (v: T) => void;
  return { promise: new Promise<T>((r) => { resolve = r; }), resolve: (v: T) => act(async () => resolve(v)) };
}
async function unlock() {
  const input = document.querySelector<HTMLInputElement>("#rk")!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, "X".repeat(39));
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  if (document.querySelector<HTMLInputElement>("input[type=checkbox]")!.checked)
    await act(async () => document.querySelector<HTMLInputElement>("input[type=checkbox]")!.click());
  await click("Unlock");
}

beforeEach(async () => {
  vi.resetAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("scrollTo", vi.fn());
  mocks.keys.mockResolvedValue({ set_up: true, unlock_methods: [] });
  mocks.items.mockResolvedValue([item("SECRET ITEM")]);
  mocks.unlock.mockResolvedValue({});
  mocks.released.mockResolvedValue(emergency);
  document.body.replaceChildren(document.createElement("div"));
  root = createRoot(document.body.firstElementChild!);
  await act(async () => root.render(<VaultPage />));
});
afterEach(() => { act(() => root.unmount()); vi.unstubAllGlobals(); });

const locked = () => { expect(text()).toContain("Your Vault is locked"); expect(text()).not.toContain("ITEM"); };

it("locks an ordinary vault with no Home Net item on sign-out", async () => {
  await unlock();
  expect(text()).toContain("SECRET ITEM");
  await signOut();
  locked();
});

it("clears an open emergency view on sign-out, and unlocking again does not bring it back", async () => {
  await unlock();
  await click("Open emergency");
  expect(text()).toContain("EMERGENCY ITEM");
  await signOut();
  locked();
  await unlock();
  expect(text()).toContain("SECRET ITEM");
  expect(text()).not.toContain("EMERGENCY ITEM");
});

it.each(["keys", "unlock", "items"] as const)("stays locked when an unlock waiting on %s finishes after sign-out", async (step) => {
  const wait = later<unknown>();
  mocks[step].mockReturnValueOnce(wait.promise);
  await unlock();
  await signOut();
  await wait.resolve(step === "keys" ? { set_up: true, unlock_methods: [] } : step === "items" ? [item("SECRET ITEM")] : {});
  locked();
});

it("drops an emergency load that finishes after sign-out, even after unlocking again", async () => {
  const wait = later<typeof emergency>();
  mocks.released.mockReturnValueOnce(wait.promise);
  await unlock();
  await click("Open emergency");
  await signOut();
  await unlock();
  await wait.resolve(emergency);
  expect(text()).toContain("SECRET ITEM");
  expect(text()).not.toContain("EMERGENCY ITEM");
});

it("keeps the ordinary vault open on pagehide", async () => {
  await unlock();
  await act(async () => { window.dispatchEvent(new Event("pagehide")); });
  expect(text()).toContain("SECRET ITEM");
});
