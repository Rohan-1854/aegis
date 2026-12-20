/**
 * Family vault end-to-end against the running stack: two real users, real crypto.
 * Skipped unless E2E_BASE_URL, E2E_SESSION (owner) and E2E_SESSION2 (member) are set.
 */
import { describe, expect, it } from "vitest";
import { createFamilyVault, decryptVaultName, inviteMac, newInvite, parseInviteFragment, RecoveryRequired, rotateVault, shareVaultKey, verifyInvite } from "./family";
import { createKeys, openItem, openVaultKey, sealNewItem, unlockWithRecoveryKey, type KeysResponse } from "./keyring";

const BASE = process.env.E2E_BASE_URL;
const S1 = process.env.E2E_SESSION;
const S2 = process.env.E2E_SESSION2;
const sent: string[] = [];

function as(session: string) {
  return async <T,>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> => {
    if (typeof init.body === "string") sent.push(init.body);
    const res = await fetch(BASE + path, {
      ...init,
      headers: { "Content-Type": "application/json", Origin: BASE!, Cookie: `aegis_session=${session}`, ...(init.headers ?? {}) },
    });
    const text = await res.text();
    return { status: res.status, body: (text ? JSON.parse(text) : null) as T };
  };
}

async function setUp(call: ReturnType<typeof as>) {
  const me = (await call<{ id: string }>("/api/auth/me")).body;
  const { payload, recoveryKey } = await createKeys(me.id);
  expect((await call("/api/vault/setup", { method: "POST", body: JSON.stringify(payload) })).status).toBe(201);
  return async () => unlockWithRecoveryKey(me.id, (await call<KeysResponse>("/api/vault/keys")).body, recoveryKey);
}

type V = { needs_rotation: boolean; id: string; kind: string; wrapped_vk: never; key_epoch: number; enc_name: never; member_count: number };

describe.skipIf(!BASE || !S1 || !S2)("family vault end-to-end", () => {
  it("create, invite, verify, share, edit together, remove with re-key", async () => {
    const owner = as(S1!), member = as(S2!);
    const unlockOwner = await setUp(owner), unlockMember = await setUp(member);
    const alice = await unlockOwner(), bob = await unlockMember();

    const NAME = "E2E Family Name 9d1";
    const fv = await createFamilyVault(alice, NAME);
    expect((await owner("/api/vault/family", { method: "POST", body: JSON.stringify(fv) })).status).toBe(201);
    const vkA = await openVaultKey(alice, fv.id, fv.wrapped_vk, 1, { extractable: true });

    // Invite: only the fragment carries the secret.
    const inv = await newInvite(vkA, fv.id);
    await owner(`/api/vault/vaults/${fv.id}/invites`, { method: "POST", body: JSON.stringify({ id: inv.id, enc_secret: inv.enc_secret, epoch: 1 }) });
    const { inviteId, secret } = parseInviteFragment(inv.fragment)!;
    const info = (await member<{ vault_id: string }>(`/api/vault/invites/${inviteId}`)).body;
    const mac = await inviteMac(secret, info.vault_id, inviteId, bob);
    expect((await member(`/api/vault/invites/${inviteId}/accept`, { method: "POST", body: JSON.stringify({ mac }) })).status).toBe(200);

    // Owner verifies the proof against the public key the server reports, then shares.
    const [pending] = (await owner<{ id: string; enc_secret: never; mac: string; invitee: { user_id: string; public_key: string } }[]>(`/api/vault/vaults/${fv.id}/invites`)).body;
    expect(await verifyInvite(vkA, fv.id, pending.id, pending.enc_secret, pending.invitee.user_id, pending.invitee.public_key, pending.mac)).toBe(true);
    const share = await shareVaultKey(vkA, fv.id, 1, pending.invitee.user_id, pending.invitee.public_key);
    expect((await owner(`/api/vault/vaults/${fv.id}/invites/${pending.id}/confirm`, { method: "POST", body: JSON.stringify(share) })).status).toBe(201);

    // Bob opens the family vault and adds an item; Alice reads it.
    const bv = (await member<V[]>("/api/vault/vaults")).body.find((v) => v.id === fv.id)!;
    const vkB = await openVaultKey(bob, fv.id, bv.wrapped_vk, bv.key_epoch);
    expect(await decryptVaultName(vkB, fv.id, bv.enc_name)).toBe(NAME);
    const SECRET = "family-wifi-pass-5be";
    const item = await sealNewItem(vkB, fv.id, { type: "login", title: "Home Wi-Fi", fields: { password: SECRET } });
    expect((await member(`/api/vault/vaults/${fv.id}/items`, { method: "POST", body: JSON.stringify({ id: item.id, enc_key: item.enc_key, data: item.data, epoch: 1 }) })).status).toBe(201);
    const items = (await owner<Parameters<typeof openItem>[2][]>(`/api/vault/vaults/${fv.id}/items`)).body;
    expect((await openItem<{ fields: { password: string } }>(vkA, fv.id, items[0])).value.fields.password).toBe(SECRET);

    // A damaged entry cannot delay loss of access. Use synthetic ciphertext only.
    const root = `/api/vault/vaults/${fv.id}`;
    const damaged = await sealNewItem(vkB, fv.id, { title: "damaged fixture" });
    const entry = { id: damaged.id, enc_key: damaged.enc_key, data: item.data, epoch: 1 };
    expect((await member(root + "/items", { method: "POST", body: JSON.stringify(entry) })).status).toBe(201);
    expect((await owner(root + "/members/" + bob.userId, { method: "DELETE" })).status).toBe(204);
    expect((await member(root + "/items")).status).toBe(404);

    async function retry(identity: typeof alice, confirmed?: RecoveryRequired) {
      const vault = (await owner<V[]>("/api/vault/vaults")).body.find(v => v.id === fv.id)!;
      expect(vault.needs_rotation).toBe(true);
      const key = await openVaultKey(identity, fv.id, vault.wrapped_vk, vault.key_epoch);
      const members = (await owner<never[]>(root + "/members")).body;
      const files = (await owner<never[]>(root + "/files")).body;
      const snapshot = (await owner<typeof items>(root + "/items")).body;
      const body = await rotateVault({ identity, vaultId: fv.id, epoch: vault.key_epoch,
        oldKey: key, name: vault.enc_name, members, confirmed, items: snapshot, files });
      return owner(root + "/rotate", { method: "POST", body: JSON.stringify(body) });
    }
    await expect(retry(alice)).rejects.toBeInstanceOf(RecoveryRequired);
    expect((await member(root + "/items")).status).toBe(404);
    expect((await owner(root + "/items", { method: "POST", body: JSON.stringify(entry) })).status).toBe(409);
    const reopened = await unlockOwner();
    const review = await retry(reopened).catch((error: unknown) => error);
    if (!(review instanceof RecoveryRequired)) throw Error("Missing local recovery review");
    expect(review.items).toEqual([{ id: damaged.id, version: 1 }]);
    expect((await retry(reopened, review)).status).toBe(200);
    expect((await member(root + "/items")).status).toBe(404);
    expect((await member<V[]>("/api/vault/vaults")).body.some((v) => v.id === fv.id)).toBe(false);
    const av = (await owner<V[]>("/api/vault/vaults")).body.find((v) => v.id === fv.id)!;
    expect(av.key_epoch).toBe(2);
    expect(av.needs_rotation).toBe(false);
    const vk2 = await openVaultKey(alice, fv.id, av.wrapped_vk, 2);
    const after = (await owner<Parameters<typeof openItem>[2][]>(`/api/vault/vaults/${fv.id}/items`)).body;
    expect(after).toHaveLength(1);
    expect((await openItem<{ fields: { password: string } }>(vk2, fv.id, after[0])).value.fields.password).toBe(SECRET);
    // Bob's old vault key is useless on the re-keyed item.
    await expect(openItem(vkB, fv.id, after[0])).rejects.toThrow();

    const wire = sent.join("\n");
    for (const s of [SECRET, NAME, secret]) expect(wire).not.toContain(s);
    console.log(`E2E_FAMILY=${fv.id}`);
  });
});
