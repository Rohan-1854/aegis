/**
 * Emergency access + breach check end-to-end against the running stack (two real users).
 * Skipped unless E2E_BASE_URL, E2E_SESSION (owner), E2E_SESSION2 (contact) are set.
 * Backdates the request in the dev DB via backend/scripts/e2e_backdate.py.
 */
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { breachCount } from "../vault/breach";
import { emergencyMac, newEmergencyInvite, openReleasedKey, verifyEmergency, wrapForContact } from "./emergency";
import { createKeys, openItem, openVaultKey, sealNewItem, unlockWithRecoveryKey, type KeysResponse } from "./keyring";

const BASE = process.env.E2E_BASE_URL;
const S1 = process.env.E2E_SESSION;
const S2 = process.env.E2E_SESSION2;
const sent: string[] = [];

function as(session: string) {
  return async <T,>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> => {
    if (typeof init.body === "string") sent.push(path + " " + init.body);
    else sent.push(path);
    const res = await fetch(BASE + path, { ...init, headers: { "Content-Type": "application/json", Origin: BASE!, Cookie: `aegis_session=${session}` } });
    const text = await res.text();
    return { status: res.status, body: (text ? JSON.parse(text) : null) as T };
  };
}

describe.skipIf(!BASE || !S1 || !S2)("emergency access + breach check end-to-end", () => {
  it("invite, verify, request, wait, release read-only", async () => {
    const owner = as(S1!), contact = as(S2!);
    const setUp = async (call: ReturnType<typeof as>) => {
      const me = (await call<{ id: string }>("/api/auth/me")).body;
      const { payload, recoveryKey } = await createKeys(me.id);
      await call("/api/vault/setup", { method: "POST", body: JSON.stringify(payload) });
      return { id: await unlockWithRecoveryKey(me.id, (await call<KeysResponse>("/api/vault/keys")).body, recoveryKey), vault: payload.personal_vault };
    };
    const alice = await setUp(owner), bob = await setUp(contact);
    const vk = await openVaultKey(alice.id, alice.vault.id, alice.vault.wrapped_vk, 1, { extractable: true });
    const SECRET = "policy-number-LIC-77f1";
    const item = await sealNewItem(vk, alice.vault.id, { type: "note", title: "Insurance", fields: { notes: SECRET } });
    await owner(`/api/vault/vaults/${alice.vault.id}/items`, { method: "POST", body: JSON.stringify({ id: item.id, enc_key: item.enc_key, data: item.data }) });

    const inv = await newEmergencyInvite(vk);
    expect((await owner("/api/vault/emergency", { method: "POST", body: JSON.stringify({ id: inv.id, enc_secret: inv.enc_secret, wait_hours: 24 }) })).status).toBe(201);
    const secret = inv.fragment.split(".")[1];
    expect((await contact(`/api/vault/emergency/invite/${inv.id}/accept`, { method: "POST", body: JSON.stringify({ mac: await emergencyMac(secret, inv.id, bob.id) }) })).status).toBe(200);

    const [g] = (await owner<{ id: string; enc_secret: never; mac: string; contact: { user_id: string; public_key: string } }[]>("/api/vault/emergency/mine")).body;
    expect(await verifyEmergency(vk, g.id, g.enc_secret, g.contact.user_id, g.contact.public_key, g.mac)).toBe(true);
    const wrapped = await wrapForContact(vk, alice.vault.id, g.id, g.contact.user_id, g.contact.public_key);
    expect((await owner(`/api/vault/emergency/${g.id}/confirm`, { method: "POST", body: JSON.stringify({ wrapped_vk: wrapped }) })).status).toBe(200);

    type T = { status: string; wrapped_vk: never; vault_id: string };
    expect((await contact<T[]>("/api/vault/emergency/trusted")).body[0].wrapped_vk).toBeNull(); // withheld
    expect((await contact(`/api/vault/emergency/${g.id}/request`, { method: "POST" })).status).toBe(200);
    expect((await owner<unknown[]>("/api/vault/emergency/alerts")).body).toHaveLength(1);
    expect((await contact(`/api/vault/emergency/${g.id}/items`)).status).toBe(403);

    const backend = resolve(__dirname, "../../../../../backend");
    execFileSync(process.env.E2E_PYTHON ?? resolve(backend, ".venv/Scripts/python"), ["scripts/e2e_backdate.py", g.id, "25"], { cwd: backend });

    const [t] = (await contact<T[]>("/api/vault/emergency/trusted")).body;
    expect(t.status).toBe("released");
    const released = await openReleasedKey(bob.id, t.vault_id, g.id, t.wrapped_vk);
    const items = (await contact<Parameters<typeof openItem>[2][]>(`/api/vault/emergency/${g.id}/items`)).body;
    expect((await openItem<{ fields: { notes: string } }>(released, t.vault_id, items[0])).value.fields.notes).toBe(SECRET);

    expect(sent.join("\n")).not.toContain(SECRET);
  }, 60_000);

  // Needs the scanner service and a live call to the Have I Been Pwned range API, a third party, so
  // it runs only when E2E_LIVE_BREACH=1. Without the network, the relay is covered by
  // backend/tests/test_scanner.py (prefix only, padding) and test_vault_emergency.py (validation).
  it.skipIf(process.env.E2E_LIVE_BREACH !== "1")("breach check via k-anonymity through the live relay", async () => {
    const owner = as(S1!);
    const start = sent.length;
    const viaStack = (p: string) => owner<{ range: string }>(`/api/vault/breach/${p}`).then((r) => {
      if (r.status !== 200) throw new Error(`breach ${r.status}`);
      return r.body;
    });
    expect(await breachCount("password", viaStack)).toBeGreaterThan(1000);
    expect(await breachCount("Xq9#v2!LmP7$kR4@zW8&nB3^", viaStack)).toBe(0);
    const calls = sent.slice(start);
    expect(calls.length).toBeGreaterThan(0);
    expect(calls.every((s) => /^\/api\/vault\/breach\/[0-9A-F]{5}$/.test(s))).toBe(true);
    expect(calls.join("\n")).not.toContain("password");
  }, 60_000);
});
