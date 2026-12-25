// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { addPasskey, confirmForNewPasskey, removePasskey } from "@/lib/passkey";
import { Passkeys } from "./Passkeys";

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn() }) }));
vi.mock("@/lib/passkey", async (original) => ({
  ...(await original<typeof import("@/lib/passkey")>()),
  addPasskey: vi.fn(), confirmForNewPasskey: vi.fn(), removePasskey: vi.fn(),
}));

const key = (id: string, nickname: string) => ({ id, nickname, created_at: "2026-12-01T00:00:00Z", last_used_at: null });
const ticket = { challenge_id: "c", options: {} };
const cancelled = Object.assign(new Error("x"), { name: "NotAllowedError" });
let root: Root;
let changed: ReturnType<typeof vi.fn<() => Promise<void>>>;

const button = (label: string) => [...document.querySelectorAll("button")]
  .find((b) => (b.ariaLabel || b.textContent || "").startsWith(label));
const click = (label: string) => act(async () => { button(label)!.click(); });
const show = (keys = [key("a", "Laptop"), key("b", "Phone")]) =>
  act(async () => root.render(<Passkeys passkeys={keys} onChanged={changed} />));

async function toStepTwo() {
  vi.mocked(confirmForNewPasskey).mockResolvedValueOnce(ticket);
  await click("Add a passkey");
  const input = document.querySelector<HTMLInputElement>("#passkey-name")!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, "Tablet");
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await click("Confirm it's me");
}

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  document.body.innerHTML = "<div></div>";
  root = createRoot(document.body.firstElementChild!);
  changed = vi.fn<() => Promise<void>>().mockResolvedValue();
});
afterEach(async () => { await act(async () => root.unmount()); vi.resetAllMocks(); vi.unstubAllGlobals(); });

it("offers no way to remove the only passkey", async () => {
  await show([key("a", "Laptop")]);
  expect(button("Remove")).toBeUndefined();
  expect(button("Add a passkey")).toBeDefined();
});

it("asks before removing, and removes the one that was chosen", async () => {
  await show();
  await click("Remove Phone");
  expect(removePasskey).not.toHaveBeenCalled();
  expect(document.body.textContent).toContain("Remove Phone?");
  await click("Cancel");
  await click("Remove Phone");
  await click("Confirm and remove");
  expect(vi.mocked(removePasskey).mock.calls).toEqual([["b"]]);
  expect(changed).toHaveBeenCalledOnce();
  expect(document.querySelector("[role=status]")!.textContent).toContain("Phone was removed");
});

it("adds in two clicks, and a cancelled prompt can be tried again without confirming twice", async () => {
  await show();
  await toStepTwo();
  expect(addPasskey).not.toHaveBeenCalled(); // the second prompt waits for its own click
  vi.mocked(addPasskey).mockRejectedValueOnce(cancelled).mockResolvedValueOnce({ id: "c" });
  await click("Create the new passkey");
  expect(document.querySelector("[role=alert]")!.textContent).toContain("cancelled");
  await click("Create the new passkey");
  expect(vi.mocked(addPasskey).mock.calls).toEqual([[ticket, "Tablet"], [ticket, "Tablet"]]);
  expect(confirmForNewPasskey).toHaveBeenCalledOnce();
  expect(document.querySelector("[role=status]")!.textContent).toContain("Tablet was added");
});

it("starts again after a refusal, because the confirmation was used up", async () => {
  await show();
  await toStepTwo();
  vi.mocked(addPasskey).mockRejectedValueOnce(new Error("Please try again."));
  await click("Create the new passkey");
  expect(button("Create the new passkey")).toBeUndefined();
  expect(button("Confirm it's me")).toBeDefined();
  expect(changed).not.toHaveBeenCalled();
});

it("still reports success when only the refresh fails", async () => {
  changed.mockRejectedValueOnce(new Error("offline"));
  await show();
  await click("Remove Laptop");
  await click("Confirm and remove");
  expect(document.querySelector("[role=alert]")).toBeNull();
  expect(document.querySelector("[role=status]")!.textContent).toContain("Laptop was removed");
});
