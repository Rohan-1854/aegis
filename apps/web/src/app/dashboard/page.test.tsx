// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ api: vi.fn(), deny: vi.fn(), push: vi.fn(), replace: vi.fn() }));
vi.mock("next/navigation", () => { const router = { push: mocks.push, replace: mocks.replace }; return { useRouter: () => router }; });
vi.mock("@/lib/api", async (original) => ({ ...await original<object>(), api: mocks.api }));
vi.mock("@/lib/vault/api", () => ({
  healthApi: { score: async () => null },
  emergencyApi: { alerts: async () => [{ id: "g", contact: "Asha", released: false, release_at: "2027-01-01T00:00:00Z" }], deny: mocks.deny },
}));
vi.mock("@/components/Passkeys", () => ({ Passkeys: () => null }));
import { ApiError } from "@/lib/api";
import Dashboard from "./page";

let root: Root;
let down: string[];
const text = () => document.body.textContent!;
const click = (name: string) => act(async () => [...document.querySelectorAll("button")].find((b) => b.textContent === name)!.click());
const open = async () => {
  root = createRoot(document.body.appendChild(document.createElement("div")));
  await act(async () => root.render(<Dashboard />));
};

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  down = [];
  mocks.api.mockImplementation(async (path: string) => {
    if (down.some((d) => path.includes(d))) throw new ApiError(503, "down");
    return path.endsWith("/me") && path.includes("auth") ? { id: "u", display_name: "Asha", passkeys: [] } : [];
  });
});
afterEach(() => { act(() => root.unmount()); document.body.replaceChildren(); vi.unstubAllGlobals(); });

it("says loudly when denying emergency access did not work", async () => {
  await open();
  mocks.deny.mockRejectedValueOnce(new Error("offline"));
  await click("Deny");
  expect(document.querySelector("p[role=alert]")!.textContent).toContain("NOT confirmed as denied");
  await click("Deny");
  expect(text()).toContain("Request denied");
  expect(text()).not.toContain("NOT confirmed");
});

it("does not pretend to sign out", async () => {
  await open();
  down = ["logout"];
  await click("Sign out");
  expect(text()).toContain("You are still signed in");
  expect(mocks.push).not.toHaveBeenCalled();
  down = [];
  await click("Sign out");
  expect(mocks.push).toHaveBeenCalledWith("/");
});

it("says when it can't load, instead of loading forever", async () => {
  down = ["auth/me"];
  await open();
  expect(text()).toContain("Couldn't load your dashboard");
  expect(mocks.replace).not.toHaveBeenCalled();
});
