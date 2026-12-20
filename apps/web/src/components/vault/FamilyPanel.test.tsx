// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { FamilyPanel } from "./FamilyPanel";
import { RecoveryRequired } from "../../lib/crypto/family";
import type { VaultInfo } from "../../lib/vault/api";
import type { UnlockedIdentity } from "../../lib/crypto/keyring";

const { revokeMember, rekey } = vi.hoisted(() => ({ revokeMember: vi.fn(), rekey: vi.fn() }));
vi.mock("../../lib/vault/api", () => ({ vaultApi: {
  members: async () => [{ user_id: "b", role: "member", display_name: "Bob", username: "b" }],
  invites: async () => [], revokeMember,
} }));
vi.mock("../../lib/vault/family", () => ({ rekey }));

const onChanged = vi.fn(), onUncertain = vi.fn();
let root: Root;

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.spyOn(window, "confirm").mockReturnValue(true);
  document.body.replaceChildren(document.createElement("div"));
  root = createRoot(document.body.firstElementChild!);
});
afterEach(() => {
  act(() => root.unmount());
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function show(frozen: boolean) {
  const vault = { id: "vault", role: "owner", needs_rotation: frozen, unfinished_uploads: ["pending"] } as VaultInfo;
  await act(async () => root.render(<FamilyPanel vault={vault} identity={{ userId: "a" } as UnlockedIdentity}
    vaultKey={{} as CryptoKey} name="House" onChanged={onChanged} onUncertain={onUncertain} onGone={vi.fn()} />));
}
async function click(text: string) {
  const button = [...document.querySelectorAll("button")].find(b => b.textContent?.includes(text))!;
  await act(async () => button.click());
}

it("locks locally after an ambiguous revocation result", async () => {
  revokeMember.mockRejectedValueOnce(new Error("offline"));
  await show(false);
  await click("Remove");
  expect(revokeMember).toHaveBeenCalledWith("vault", "b");
  expect(onUncertain).toHaveBeenCalledOnce();
  expect(rekey).not.toHaveBeenCalled();
});

it("preserves the frozen state on decline and submits only the reviewed list on confirmation", async () => {
  const review = new RecoveryRequired("local", [{ id: "item", version: 4 }], [{ id: "file", item_id: "item" }]);
  rekey.mockRejectedValueOnce(review);
  await show(true);
  expect(document.body.textContent).not.toContain("Invite someone");
  expect(document.body.textContent).toContain("pending");
  await click("Retry key rotation");
  expect(document.body.textContent).toContain("Item item · version 4");
  expect(document.body.textContent).toContain("File file · parent item");
  vi.mocked(window.confirm).mockReturnValueOnce(false);
  await click("Delete listed data");
  expect(rekey).toHaveBeenCalledOnce();
  expect(onChanged).not.toHaveBeenCalled();
  await click("Delete listed data");
  expect(rekey.mock.calls[1][3]).toBe(review);
  expect(onChanged).toHaveBeenCalledOnce();
});
