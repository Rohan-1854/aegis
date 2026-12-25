// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ keys: vi.fn(), items: vi.fn(), unlock: vi.fn(), released: vi.fn(), me: vi.fn(), create: vi.fn(), setup: vi.fn(), prf: vi.fn(), addPrf: vi.fn(), replace: vi.fn() }));

vi.mock("next/navigation", () => { const router = { replace: mocks.replace }; return { useRouter: () => router }; });
vi.mock("@/lib/api", async (original) => ({ ...await original<object>(), api: mocks.me }));
vi.mock("@/lib/passkey", () => ({ getPrfAssertion: mocks.prf, friendlyPasskeyError: () => "failed" }));
vi.mock("@/lib/vault/api", () => ({
  vaultApi: {
    keys: mocks.keys, items: mocks.items, setup: mocks.setup, addPrfMethod: mocks.addPrf, files: async () => [], usage: async () => null,
    vaults: async () => [{ id: "v", kind: "personal", role: "owner", key_epoch: 1, wrapped_vk: "w" }],
  },
  emergencyApi: { alerts: async () => [] },
}));
vi.mock("@/lib/crypto/keyring", () => ({
  unlockWithRecoveryKey: mocks.unlock, createKeys: mocks.create, makePrfMethod: async () => ({}), openVaultKey: async () => ({}),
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

import { ApiError } from "@/lib/api";
import VaultPage from "./page";

const item = (title: string) => ({ id: title, version: 1, updated_at: "", value: { type: "note", title, fields: {} } });
const emergency = { vaultId: "e", items: [item("EMERGENCY ITEM")], files: [], unreadable: 0 };
const KIT = "SYNTHETIC-KIT-KEY-ABCD";
const user = (id: string) => ({ id, username: id, display_name: id, passkeys: [] });
const signedOut = () => mocks.me.mockRejectedValue(new ApiError(401, "Signed out"));
let root: Root;
const text = () => document.body.textContent!;
const button = (name: string) => [...document.querySelectorAll("button")].find((b) => b.textContent === name)!;
const click = (name: string) => act(async () => button(name).click());
const signOut = () => act(async () => { window.dispatchEvent(new Event("aegis:auth-changed")); });
function later<T>() {
  let resolve!: (v: T) => void;
  return { promise: new Promise<T>((r) => { resolve = r; }), resolve: (v: T) => act(async () => resolve(v)) };
}
const type = (input: HTMLInputElement, value: string) => act(async () => {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
});
const keyBox = () => document.querySelector<HTMLInputElement>("#rk")!;
async function unlock() {
  await type(keyBox(), "X".repeat(39));
  if (document.querySelector<HTMLInputElement>("input[type=checkbox]")!.checked)
    await act(async () => document.querySelector<HTMLInputElement>("input[type=checkbox]")!.click());
  await click("Unlock");
}

beforeEach(async () => {
  vi.resetAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("scrollTo", vi.fn());
  mocks.me.mockResolvedValue(user("u"));
  mocks.create.mockResolvedValue({ payload: {}, recoveryKey: KIT });
  mocks.setup.mockResolvedValue({});
  mocks.keys.mockResolvedValue({ set_up: true, unlock_methods: [] });
  mocks.items.mockResolvedValue([item("SECRET ITEM")]);
  mocks.unlock.mockResolvedValue({});
  mocks.released.mockResolvedValue(emergency);
  document.body.replaceChildren(document.createElement("div"));
  root = createRoot(document.body.firstElementChild!);
  await act(async () => root.render(<VaultPage />));
});
/** Start again as an account that has no vault yet. */
async function openSetup() {
  act(() => root.unmount());
  mocks.keys.mockResolvedValue({ set_up: false, unlock_methods: [] });
  root = createRoot(document.body.firstElementChild!);
  await act(async () => root.render(<VaultPage />));
  await click("Create my Vault");
}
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

it("removes a displayed setup kit on sign-out and sends the tab to sign-in", async () => {
  await openSetup();
  expect(text()).toContain(KIT);
  signedOut();
  await signOut();
  expect(text()).not.toContain(KIT);
  expect(text()).not.toContain("Emergency Kit");
  expect(mocks.replace).toHaveBeenCalledWith("/login");
});

it("shows nothing about an account until the server says who is signed in", async () => {
  await openSetup();
  const wait = later<unknown>();
  mocks.me.mockReturnValueOnce(wait.promise);
  await signOut();
  expect(text()).toContain("Loading…");
  expect(text()).not.toContain(KIT);
  await wait.resolve(user("second"));
  await click("Create my Vault");
  expect(text()).toContain("Aegis Emergency Kit · second");
});

it("removes a half-typed recovery key on sign-out, also when the same account comes back", async () => {
  await type(keyBox(), "HALF-TYPED");
  const old = keyBox();
  await signOut();
  locked();
  expect(old.isConnected).toBe(false);
  expect(keyBox().value).toBe("");
});

it("does not open a vault whose setup finished saving after sign-out", async () => {
  await openSetup();
  await act(async () => document.querySelector<HTMLInputElement>("input[type=checkbox]")!.click());
  await click("Continue");
  await type(document.querySelector<HTMLInputElement>("input")!, "ABCD");
  const wait = later<unknown>();
  mocks.setup.mockReturnValueOnce(wait.promise);
  await click("Create Vault");
  expect(mocks.setup).toHaveBeenCalledTimes(1);
  mocks.me.mockResolvedValue(user("second"));
  mocks.keys.mockResolvedValue({ set_up: true, unlock_methods: [] });
  await signOut();
  await wait.resolve({});
  expect(mocks.unlock).not.toHaveBeenCalled();
  locked();
});

it("does not put the old account's screen back when its unlock finishes in the next session", async () => {
  const wait = later<unknown>();
  mocks.items.mockReturnValueOnce(wait.promise);
  await unlock();
  mocks.me.mockResolvedValue(user("second"));
  mocks.keys.mockResolvedValue({ set_up: false, unlock_methods: [] });
  await signOut();
  expect(text()).toContain("Create your Vault");
  await wait.resolve([item("SECRET ITEM")]);
  expect(text()).toContain("Create your Vault");
  expect(text()).not.toContain("Your Vault is locked");
});

it("does not add a passkey when its prompt is answered after sign-out", async () => {
  const wait = later<unknown>();
  mocks.prf.mockReturnValueOnce(wait.promise);
  mocks.unlock.mockResolvedValue({ userKey: {} });
  await type(keyBox(), "X".repeat(39));
  await click("Unlock");
  expect(text()).toContain("SECRET ITEM");
  await signOut();
  await wait.resolve({ credentialId: "c", prf: new Uint8Array(32) });
  expect(mocks.addPrf).not.toHaveBeenCalled();
  locked();
});

it("says so and offers another try when the server can't be reached, instead of loading forever", async () => {
  act(() => root.unmount());
  mocks.keys.mockRejectedValueOnce(new ApiError(503, "down"));
  root = createRoot(document.body.firstElementChild!);
  await act(async () => root.render(<VaultPage />));
  expect(text()).toContain("Couldn't reach your Vault");
  expect(text()).not.toContain("Loading…");
  await click("Try again");
  locked();
});
