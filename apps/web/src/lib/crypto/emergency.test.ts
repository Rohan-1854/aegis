import { describe, expect, it } from "vitest";
import { DecryptionError } from "./core";
import { emergencyMac, newEmergencyInvite, openReleasedKey, parseEmergencyFragment, verifyEmergency, wrapForContact } from "./emergency";
import { createKeys, openItem, openVaultKey, sealNewItem, unlockWithRecoveryKey } from "./keyring";

async function person(userId: string) {
  const { payload, recoveryKey } = await createKeys(userId);
  const keys = { set_up: true, public_key: payload.public_key, enc_private_key: payload.enc_private_key,
    unlock_methods: [{ id: "r", type: "recovery" as const, salt: payload.recovery.salt, wrapped_uk: payload.recovery.wrapped_uk }] };
  return { id: await unlockWithRecoveryKey(userId, keys, recoveryKey), vault: payload.personal_vault };
}

describe("emergency access", () => {
  it("verified contact can open the released key and read; nobody else can", async () => {
    const alice = await person("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    const bob = await person("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
    const carol = await person("cccccccc-cccc-4ccc-8ccc-cccccccccccc");
    const vk = await openVaultKey(alice.id, alice.vault.id, alice.vault.wrapped_vk, 1, { extractable: true });
    const item = { ...(await sealNewItem(vk, alice.vault.id, { title: "Insurance", policy: "LIC-123" })), version: 1 };

    const inv = await newEmergencyInvite(vk);
    const { grantId, secret } = parseEmergencyFragment(inv.fragment)!;
    expect(parseEmergencyFragment(`join=${grantId}.${secret}`)).toBeNull(); // a family link isn't an emergency link
    const mac = await emergencyMac(secret, grantId, bob.id);
    expect(await verifyEmergency(vk, inv.id, inv.enc_secret, bob.id.userId, bob.id.publicKey, mac)).toBe(true);
    expect(await verifyEmergency(vk, inv.id, inv.enc_secret, bob.id.userId, carol.id.publicKey, mac)).toBe(false); // swapped key
    expect(await verifyEmergency(vk, inv.id, inv.enc_secret, carol.id.userId, carol.id.publicKey, await emergencyMac(
      parseEmergencyFragment((await newEmergencyInvite(vk)).fragment)!.secret, grantId, carol.id))).toBe(false); // forged

    const wrapped = await wrapForContact(vk, alice.vault.id, inv.id, bob.id.userId, bob.id.publicKey);
    const released = await openReleasedKey(bob.id, alice.vault.id, inv.id, wrapped);
    expect((await openItem<{ policy: string }>(released, alice.vault.id, item)).value.policy).toBe("LIC-123");

    await expect(openReleasedKey(carol.id, alice.vault.id, inv.id, wrapped)).rejects.toBeInstanceOf(DecryptionError);
    await expect(openReleasedKey(bob.id, alice.vault.id, crypto.randomUUID(), wrapped)).rejects.toBeInstanceOf(DecryptionError); // bound to this grant
  });
});
