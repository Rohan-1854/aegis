/**
 * End-to-end: real crypto code against the running stack, through the Next.js proxy.
 * Skipped unless E2E_BASE_URL and E2E_SESSION are set (see backend/scripts/e2e_session.py).
 * Records every request body and asserts no secret ever appears in one.
 */
import { describe, expect, it } from "vitest";
import { homeItem, parseHome } from "../vault/home";
import { openFileContent, openFileMeta, sealFile } from "./files";
import { createKeys, openItem, openVaultKey, sealItemUpdate, sealNewItem, unlockWithRecoveryKey, type KeysResponse } from "./keyring";

const BASE = process.env.E2E_BASE_URL;
const SESSION = process.env.E2E_SESSION;
const SECRETS = ["Sup3r-Secret-Passw0rd!", "4111 1111 1111 1111", "O+ve blood, penicillin allergy"];
const sent: string[] = [];

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (typeof init.body === "string") sent.push(init.body);
  const res = await fetch(BASE + path, {
    ...init,
    headers: { "Content-Type": "application/json", Origin: BASE!, Cookie: `aegis_session=${SESSION}`, ...(init.headers ?? {}) },
  });
  if (!res.ok) throw new Error(`${init.method ?? "GET"} ${path} -> ${res.status} ${await res.text()}`);
  return (res.status === 204 ? null : res.json()) as T;
}

describe.skipIf(!BASE || !SESSION)("vault end-to-end", () => {
  it("setup, unlock, create, update, read back; server never sees plaintext", async () => {
    const me = await call<{ id: string }>("/api/auth/me");
    const { payload, recoveryKey } = await createKeys(me.id);
    await call("/api/vault/setup", { method: "POST", body: JSON.stringify(payload) });

    // Fresh unlock, exactly as a new device would.
    const keys = await call<KeysResponse>("/api/vault/keys");
    const id = await unlockWithRecoveryKey(me.id, keys, recoveryKey);
    const [vault] = await call<{ id: string; wrapped_vk: never }[]>("/api/vault/vaults");
    const vk = await openVaultKey(id, vault.id, vault.wrapped_vk);

    const marker = crypto.randomUUID();
    const inventory = homeItem({ v: 1, devices: [{ name: marker, location: marker, kind: "phone", updates: "no" }],
      checklist: { admin: "not sure" } });
    const values = [
      { type: "login", title: "Bank", fields: { username: "e2e", password: SECRETS[0] } },
      { type: "card", title: "Visa", fields: { number: SECRETS[1] } },
      { type: "emergency", title: "Medical", fields: { notes: SECRETS[2] } },
      inventory,
    ];
    const ids: string[] = [];
    for (const v of values) {
      const sealed = await sealNewItem(vk, vault.id, v);
      await call(`/api/vault/vaults/${vault.id}/items`, {
        method: "POST",
        body: JSON.stringify({ id: sealed.id, enc_key: sealed.enc_key, data: sealed.data }),
      });
      ids.push(sealed.id);
    }

    // Update the first item to version 2.
    const list1 = await call<Parameters<typeof openItem>[2][]>(`/api/vault/vaults/${vault.id}/items`);
    const first = list1.find((i) => i.id === ids[0])!;
    const { itemKey } = await openItem(vk, vault.id, first);
    const upd = await sealItemUpdate(itemKey, vault.id, first.id, first.version, { ...values[0], fields: { ...values[0].fields, username: "e2e-2" } });
    await call(`/api/vault/vaults/${vault.id}/items/${first.id}`, { method: "PUT", body: JSON.stringify(upd) });

    // Read everything back on a "new device".
    const id2 = await unlockWithRecoveryKey(me.id, await call<KeysResponse>("/api/vault/keys"), recoveryKey.toLowerCase());
    const vk2 = await openVaultKey(id2, vault.id, vault.wrapped_vk);
    const list2 = await call<Parameters<typeof openItem>[2][]>(`/api/vault/vaults/${vault.id}/items`);
    const opened = await Promise.all(list2.map((i) => openItem<{ title: string; fields: Record<string, string> }>(vk2, vault.id, i)));
    const byTitle = Object.fromEntries(opened.map((o) => [o.value.title, o.value.fields]));
    expect(byTitle.Bank.username).toBe("e2e-2");
    expect(byTitle.Bank.password).toBe(SECRETS[0]);
    expect(byTitle.Visa.number).toBe(SECRETS[1]);
    expect(parseHome({ ...inventory, fields: byTitle["Home Net"] })).toEqual(parseHome(inventory));
    expect(sent.join("\n")).not.toContain(marker);
    const homeId = ids[3];
    await call(`/api/vault/vaults/${vault.id}/items/${homeId}`, { method: "DELETE" });
    const remaining = await call<{ id: string }[]>(`/api/vault/vaults/${vault.id}/items`);
    expect(remaining.map(i => i.id)).not.toContain(homeId);
    expect(list2.find((i) => i.id === ids[0])!.version).toBe(2);

    // Encrypted file attachment: 1.5 MiB (2 chunks) with a known marker inside.
    const MARKER = "AEGIS-PLAINTEXT-MARKER-7f3c";
    const content = new Uint8Array(1536 * 1024);
    for (let i = 0; i < content.length; i += 65536) crypto.getRandomValues(content.subarray(i, i + 65536));
    content.set(new TextEncoder().encode(MARKER), 1000);
    const name = "passport-scan-e2e.png";
    const sealed = await sealFile(vk2, vault.id, ids[1], content.slice(), { name, type: "image/png", size: content.length });
    await call(`/api/vault/vaults/${vault.id}/items/${ids[1]}/files`, {
      method: "POST",
      body: JSON.stringify({ id: sealed.id, enc_key: sealed.enc_key, enc_meta: sealed.enc_meta, chunk_count: sealed.chunks.length,
        total_bytes: sealed.chunks.reduce((n, c) => n + c.length, 0) }),
    });
    for (const [i, c] of sealed.chunks.entries()) {
      await call(`/api/vault/vaults/${vault.id}/files/${sealed.id}/chunks/${i}`, { method: "PUT", body: c, headers: { "Content-Type": "application/octet-stream" } });
    }
    await call(`/api/vault/vaults/${vault.id}/files/${sealed.id}/complete`, { method: "POST" });
    const [listed] = await call<Parameters<typeof openFileMeta>[2][]>(`/api/vault/vaults/${vault.id}/files`);
    const { fileKey, meta } = await openFileMeta(vk2, vault.id, listed);
    expect(meta).toEqual({ name, type: "image/png", size: content.length });
    const back = await openFileContent(fileKey, vault.id, listed.id, listed.chunk_count, meta, async (i) => {
      const r = await fetch(`${BASE}/api/vault/vaults/${vault.id}/files/${listed.id}/chunks/${i}`, { headers: { Cookie: `aegis_session=${SESSION}` } });
      return new Uint8Array(await r.arrayBuffer());
    });
    expect(back).toEqual(content);
    expect(sent.join("\n")).not.toContain(name);
    console.log(`E2E_FILE=${vault.id}/${listed.id}`);

    // The core promise: no secret, and not the recovery key, was ever sent to the server.
    const everything = sent.join("\n");
    for (const s of [...SECRETS, recoveryKey, recoveryKey.replace(/-/g, "")]) expect(everything).not.toContain(s);
    console.log(`E2E_SECRETS=${JSON.stringify(SECRETS)}`);
  });
});
