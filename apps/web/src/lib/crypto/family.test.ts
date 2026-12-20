import { describe, expect, it } from "vitest";
import { AAD, DecryptionError, encryptJson, fromB64u } from "./core";
import { sealItemUpdate } from "./keyring";
import { homeItem, empty, type Device } from "../vault/home";
import {
  createFamilyVault, decryptVaultName, inviteMac, KeyChangedError, newInvite, openPin, parseInviteFragment, RecoveryRequired,
  rotateVault, shareVaultKey, verifyInvite, type MemberForRotation,
} from "./family";
import { openFileContent, openFileMeta, sealFile } from "./files";
import { createKeys, openItem, openVaultKey, sealNewItem, unlockWithRecoveryKey, type UnlockedIdentity } from "./keyring";

async function person(userId: string): Promise<UnlockedIdentity> {
  const { payload, recoveryKey } = await createKeys(userId);
  const keys = {
    set_up: true, public_key: payload.public_key, enc_private_key: payload.enc_private_key,
    unlock_methods: [{ id: "r", type: "recovery" as const, salt: payload.recovery.salt, wrapped_uk: payload.recovery.wrapped_uk }],
  };
  return unlockWithRecoveryKey(userId, keys, recoveryKey);
}

const ALICE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const BOB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const CAROL = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

async function familyWithBob() {
  const [alice, bob, carol] = await Promise.all([person(ALICE), person(BOB), person(CAROL)]);
  const fv = await createFamilyVault(alice, "Sharma family");
  const vkA = await openVaultKey(alice, fv.id, fv.wrapped_vk, 1, { extractable: true });
  const inv = await newInvite(vkA, fv.id);
  const { inviteId, secret } = parseInviteFragment("#" + inv.fragment)!;
  const mac = await inviteMac(secret, fv.id, inviteId, bob);
  expect(await verifyInvite(vkA, fv.id, inv.id, inv.enc_secret, BOB, bob.publicKey, mac)).toBe(true);
  const share = await shareVaultKey(vkA, fv.id, 1, BOB, bob.publicKey);
  const members: MemberForRotation[] = [
    { user_id: ALICE, display_name: "Alice", public_key: alice.publicKey, enc_pin: fv.enc_pin },
    { user_id: BOB, display_name: "Bob", public_key: bob.publicKey, enc_pin: share.enc_pin },
  ];
  return { alice, bob, carol, fv, vkA, inv, mac, share, members };
}

describe("family vaults", () => {
  it.each([40000, 70000])("rotates an existing %i-byte Home Net item without resizing or dropping it", async size => {
    const { alice, fv, vkA, members } = await familyWithBob();
    const first = await sealNewItem(vkA, fv.id, homeItem(empty()));
    const { itemKey } = await openItem(vkA, fv.id, first);
    const legacy = homeItem(empty());
    legacy.title += "x".repeat(size - JSON.stringify(legacy).length);
    await expect(sealItemUpdate(itemKey, fv.id, first.id, 1, legacy)).rejects.toThrow("32,767");
    const data = await encryptJson(itemKey, legacy, AAD.itemData(fv.id, first.id, 1));
    const r = await rotateVault({ identity: alice, vaultId: fv.id, epoch: 1, oldKey: vkA,
      name: fv.enc_name, members: members.filter(m => m.user_id !== BOB), items: [{ ...first, data }], files: [] });
    expect(r.items[0].data.ct.length).toBe(data.ct.length);
    const next = await openVaultKey(alice, fv.id, r.members[0].wrapped_vk, r.epoch);
    expect((await openItem(next, fv.id, r.items[0])).value).toEqual(legacy);
  });

  it("keeps Home Net the same size on create, update and rotation", async () => {
    const { alice, fv, vkA, members } = await familyWithBob();
    const device: Device = { kind: "TV", name: "fixture", location: "अ", updates: "no" };
    const small = homeItem({ ...empty(), devices: [device] });
    const large = homeItem({ ...empty(), devices: Array(100).fill(device) });
    const first = await sealNewItem(vkA, fv.id, small);
    const { itemKey, value } = await openItem(vkA, fv.id, first);
    expect(value).toEqual(small);
    const edited = { ...first, ...await sealItemUpdate(itemKey, fv.id, first.id, 1, large) };
    const r = await rotateVault({ identity: alice, vaultId: fv.id, epoch: 1, oldKey: vkA,
      name: fv.enc_name, members: members.filter(m => m.user_id !== BOB), items: [edited], files: [] });
    for (const item of [first, edited, r.items[0]]) {
      expect(fromB64u(item.data.ct)).toHaveLength(32768 + 16);
    }
    const next = await openVaultKey(alice, fv.id, r.members[0].wrapped_vk, r.epoch);
    expect((await openItem(next, fv.id, r.items[0])).value).toEqual(large);
    for (const prefix of ["", "☀".repeat(100)]) {
      const edge = { ...small, title: prefix };
      edge.title += "x".repeat(32767 - new TextEncoder().encode(JSON.stringify(edge)).length);
      expect(fromB64u((await sealNewItem(vkA, fv.id, edge)).data.ct)).toHaveLength(32784);
      edge.title += "x";
      await expect(sealNewItem(vkA, fv.id, edge)).rejects.toThrow("32,767");
    }
  });
  it("creates a vault with an encrypted name and a pinned owner key", async () => {
    const { alice, fv, vkA } = await familyWithBob();
    expect(JSON.stringify(fv)).not.toContain("Sharma");
    expect(await decryptVaultName(vkA, fv.id, fv.enc_name)).toBe("Sharma family");
    expect(await openPin(vkA, fv.id, ALICE, fv.enc_pin)).toBe(alice.publicKey);
  });

  it("invite: the member can open the shared key; the MAC catches a swapped key or wrong secret", async () => {
    const { bob, carol, fv, vkA, inv, mac, share } = await familyWithBob();
    const vkB = await openVaultKey(bob, fv.id, share.wrapped_vk, 1);
    expect(await decryptVaultName(vkB, fv.id, fv.enc_name)).toBe("Sharma family");

    // Server substitutes Carol's (or its own) public key for Bob's: MAC no longer matches.
    expect(await verifyInvite(vkA, fv.id, inv.id, inv.enc_secret, BOB, carol.publicKey, mac)).toBe(false);
    expect(await verifyInvite(vkA, fv.id, inv.id, inv.enc_secret, CAROL, carol.publicKey, mac)).toBe(false);
    // Someone without the link's secret can't produce a valid MAC.
    const forged = await inviteMac(parseInviteFragment((await newInvite(vkA, fv.id)).fragment)!.secret, fv.id, inv.id, carol);
    expect(await verifyInvite(vkA, fv.id, inv.id, inv.enc_secret, CAROL, carol.publicKey, forged)).toBe(false);
    expect(parseInviteFragment("#join=not-valid")).toBeNull();
  });

  it("removing a member re-keys everything; the removed member's keys stop working", async () => {
    const { alice, bob, fv, vkA, share, members } = await familyWithBob();
    const vkB = await openVaultKey(bob, fv.id, share.wrapped_vk, 1);
    const item = { ...(await sealNewItem(vkA, fv.id, { title: "Wi-Fi", secret: "home-pass" })), version: 1 };
    const sealed = await sealFile(vkA, fv.id, item.id, new Uint8Array([1, 2, 3]), { name: "deed.pdf", type: "application/pdf", size: 3 });
    const file = { id: sealed.id, item_id: item.id, enc_key: sealed.enc_key, enc_meta: sealed.enc_meta, chunk_count: sealed.chunks.length };
    // Bob had the old item key in memory.
    const { itemKey: bobsOldIk } = await openItem(vkB, fv.id, item);

    const r = await rotateVault({ identity: alice, vaultId: fv.id, epoch: 1, oldKey: vkA, name: fv.enc_name,
      members: members.filter(m => m.user_id !== BOB), items: [item], files: [file] });
    expect(r.epoch).toBe(2);
    expect(r.members.map((m) => m.user_id)).toEqual([ALICE]);
    expect(Object.keys(r.members[0]).sort()).toEqual(["enc_pin", "user_id", "wrapped_vk"]); // server schema forbids extras

    const vk2 = await openVaultKey(alice, fv.id, r.members[0].wrapped_vk, 2);
    const newItem = { id: item.id, version: r.items[0].version, enc_key: r.items[0].enc_key, data: r.items[0].data };
    expect((await openItem<{ secret: string }>(vk2, fv.id, newItem)).value.secret).toBe("home-pass");
    const { fileKey, meta } = await openFileMeta(vk2, fv.id, { ...file, enc_key: r.files[0].enc_key });
    expect(await openFileContent(fileKey, fv.id, file.id, file.chunk_count, meta, async (i) => sealed.chunks[i])).toEqual(new Uint8Array([1, 2, 3]));
    expect(await decryptVaultName(vk2, fv.id, r.enc_name!)).toBe("Sharma family");

    // Bob: old vault key can't open the new item key, and his cached item key can't read the new data.
    await expect(openItem(vkB, fv.id, newItem)).rejects.toBeInstanceOf(DecryptionError);
    const { decryptJson, AAD } = await import("./core");
    await expect(decryptJson(bobsOldIk, newItem.data, AAD.itemData(fv.id, item.id, 2))).rejects.toBeInstanceOf(DecryptionError);
    // Server replays Bob's old wrapped key as if it were epoch 2: AAD mismatch.
    await expect(openVaultKey(bob, fv.id, share.wrapped_vk, 2)).rejects.toBeInstanceOf(DecryptionError);
    // Alice's old (epoch 1) wrapped key replayed as epoch 2 also fails.
    await expect(openVaultKey(alice, fv.id, fv.wrapped_vk, 2)).rejects.toBeInstanceOf(DecryptionError);
  });

  it("requires the identical reviewed snapshot before dropping any data", async () => {
    const { alice, fv, vkA, members } = await familyWithBob();
    const first = await sealNewItem(vkA, fv.id, { title: "fixture" });
    const other = await sealNewItem(vkA, fv.id, { title: "another" });
    const sealed = await sealFile(vkA, fv.id, first.id, new Uint8Array([1]), { name: "file", type: "text/plain", size: 1 });
    const file = { id: sealed.id, item_id: first.id, enc_key: sealed.enc_key, enc_meta: sealed.enc_meta, chunk_count: 1 };
    const args = { identity: alice, vaultId: fv.id, epoch: 1, oldKey: vkA, name: fv.enc_name,
      members, items: [{ ...first, data: other.data }, other], files: [file] };
    await expect(rotateVault({ ...args, name: null })).rejects.toThrow("Cannot verify");
    await expect(rotateVault({ ...args, name: other.data })).rejects.toBeInstanceOf(DecryptionError);
    await expect(rotateVault({ ...args, items: [args.items[0]] })).rejects.toThrow("No entries could be authenticated");
    const confirmed = await rotateVault(args).catch((error: unknown) => error);
    if (!(confirmed instanceof RecoveryRequired)) throw Error("Missing review");
    expect(confirmed.items).toEqual([{ id: first.id, version: 1 }]);
    expect(confirmed.files).toEqual([{ id: file.id, item_id: first.id }]);
    await expect(rotateVault({ ...args, confirmed, files: [] })).rejects.toThrow("snapshot changed");
    await expect(rotateVault({ ...args, confirmed, items: [{ ...first, version: 2 }, other] })).rejects.toThrow("snapshot changed");
    const body = await rotateVault({ ...args, confirmed });
    expect(body.drop_items).toEqual(confirmed.items);
    expect(body.drop_files).toEqual(confirmed.files);
    expect(body.items.map(i => i.id)).toEqual([other.id]);
    const badFile = { ...file, enc_key: other.enc_key };
    await expect(rotateVault({ ...args, items: [first, other], files: [badFile] }))
      .rejects.toMatchObject({ items: [], files: [{ id: file.id, item_id: first.id }] });
    await expect(rotateVault({ ...args, items: [{ ...first, data: { ...first.data, iv: "" } }] }))
      .rejects.toBeInstanceOf(DecryptionError);
  });

  it("refuses to re-key to a public key that doesn't match the pin", async () => {
    const { alice, carol, fv, vkA, members } = await familyWithBob();
    const swapped = members.map((m) => (m.user_id === BOB ? { ...m, public_key: carol.publicKey } : m));
    await expect(rotateVault({ identity: alice, vaultId: fv.id, epoch: 1, oldKey: vkA, name: fv.enc_name,
      members: swapped, items: [], files: [] })).rejects.toBeInstanceOf(KeyChangedError);
    const unpinned = members.map((m) => (m.user_id === BOB ? { ...m, enc_pin: null } : m));
    await expect(rotateVault({ identity: alice, vaultId: fv.id, epoch: 1, oldKey: vkA, name: fv.enc_name,
      members: unpinned, items: [], files: [] })).rejects.toBeInstanceOf(KeyChangedError);
  });
});
