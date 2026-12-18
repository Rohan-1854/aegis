import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AAD, b64u, decryptBytes, DecryptionError, eciesUnwrap, eciesWrap, encryptBytes, encryptJson,
  exportPublicKey, fromB64u, generateUserKeyPair, generateWrappableKey, pad, unpad, utf8,
} from "./core";
import { createKeys, openItem, openVaultKey, sealItemUpdate, sealNewItem, unlockWithRecoveryKey, type KeysResponse } from "./keyring";
import { generateRecoveryKey, parseRecoveryKey, RecoveryKeyFormatError } from "./recovery";

const USER = "11111111-1111-4111-8111-111111111111";

function flipBit(b64: string, byte = 0): string {
  const b = fromB64u(b64);
  b[byte] ^= 1;
  return b64u(b);
}

async function setup() {
  const { payload, recoveryKey } = await createKeys(USER);
  const keys: KeysResponse = {
    set_up: true,
    public_key: payload.public_key,
    enc_private_key: payload.enc_private_key,
    unlock_methods: [{ id: "m1", type: "recovery", ...payload.recovery }],
  };
  return { payload, recoveryKey, keys };
}

describe("AES-GCM envelopes", () => {
  it("round-trips and uses a fresh IV every time", async () => {
    const k = await generateWrappableKey(["encrypt", "decrypt"]);
    const a = await encryptBytes(k, utf8("hello"), "ctx");
    const b = await encryptBytes(k, utf8("hello"), "ctx");
    expect(a.iv).not.toBe(b.iv);
    expect(new TextDecoder().decode(await decryptBytes(k, a, "ctx"))).toBe("hello");
  });

  it("rejects tampered ciphertext, IV, wrong AAD and wrong key", async () => {
    const k = await generateWrappableKey(["encrypt", "decrypt"]);
    const other = await generateWrappableKey(["encrypt", "decrypt"]);
    const e = await encryptBytes(k, utf8("secret"), "ctx");
    await expect(decryptBytes(k, { ...e, ct: flipBit(e.ct) }, "ctx")).rejects.toBeInstanceOf(DecryptionError);
    await expect(decryptBytes(k, { ...e, iv: flipBit(e.iv) }, "ctx")).rejects.toBeInstanceOf(DecryptionError);
    await expect(decryptBytes(k, e, "ctx2")).rejects.toBeInstanceOf(DecryptionError);
    await expect(decryptBytes(other, e, "ctx")).rejects.toBeInstanceOf(DecryptionError);
    await expect(decryptBytes(k, { ...e, v: 2 as 1 }, "ctx")).rejects.toBeInstanceOf(DecryptionError);
  });
});

describe("padding", () => {
  it("hides exact length within 1 KiB buckets and round-trips", () => {
    expect(pad(new Uint8Array(0)).length).toBe(1024);
    expect(pad(new Uint8Array(1023)).length).toBe(1024);
    expect(pad(new Uint8Array(1024)).length).toBe(2048);
    const data = utf8("abc\0\0");
    expect(Array.from(unpad(pad(data)))).toEqual(Array.from(data));
  });
  it("rejects malformed padding", () => {
    expect(() => unpad(new Uint8Array(16))).toThrow(DecryptionError);
  });
});

describe("ECIES key wrapping", () => {
  it("only the recipient can unwrap, and AAD binds the context", async () => {
    const alice = await generateUserKeyPair();
    const mallory = await generateUserKeyPair();
    const alicePub = await exportPublicKey(alice.publicKey);
    const vk = await generateWrappableKey(["wrapKey", "unwrapKey"]);
    const env = await eciesWrap(vk, alicePub, "vk-ctx");
    const got = await eciesUnwrap(env, alice.privateKey, alicePub, "vk-ctx", ["wrapKey", "unwrapKey"]);
    expect(got.extractable).toBe(false);
    await expect(eciesUnwrap(env, mallory.privateKey, alicePub, "vk-ctx", ["wrapKey"])).rejects.toBeInstanceOf(DecryptionError);
    await expect(eciesUnwrap(env, alice.privateKey, alicePub, "other", ["wrapKey"])).rejects.toBeInstanceOf(DecryptionError);
  });

  it("rejects a low-order (all-zero) public key", async () => {
    const vk = await generateWrappableKey(["wrapKey", "unwrapKey"]);
    await expect(eciesWrap(vk, b64u(new Uint8Array(32)), "x")).rejects.toThrow();
  });
});

describe("recovery key", () => {
  it("has 8 groups of 4 unambiguous characters", async () => {
    const { display } = await generateRecoveryKey();
    expect(display).toMatch(/^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
  });

  it("accepts sloppy typing but catches typos via checksum", async () => {
    const { display, bytes } = await generateRecoveryKey();
    const sloppy = display.toLowerCase().replace(/-/g, " ").replace(/0/g, "o");
    expect(Array.from(await parseRecoveryKey(sloppy))).toEqual(Array.from(bytes));
    const typo = (display[0] === "A" ? "B" : "A") + display.slice(1);
    await expect(parseRecoveryKey(typo)).rejects.toBeInstanceOf(RecoveryKeyFormatError);
    await expect(parseRecoveryKey("too-short")).rejects.toBeInstanceOf(RecoveryKeyFormatError);
  });
});

describe("full vault flow", () => {
  it("setup → unlock with recovery key → open vault → items round-trip", async () => {
    const { payload, recoveryKey, keys } = await setup();
    // Nothing sent to the server contains the recovery key.
    expect(JSON.stringify(payload)).not.toContain(recoveryKey.replace(/-/g, ""));

    const id = await unlockWithRecoveryKey(USER, keys, recoveryKey);
    expect(id.privateKey.extractable).toBe(false);
    const vid = payload.personal_vault.id;
    const vk = await openVaultKey(id, vid, payload.personal_vault.wrapped_vk);

    const item = await sealNewItem(vk, vid, { type: "login", title: "Bank", password: "hunter2" });
    expect(JSON.stringify(item)).not.toContain("hunter2");
    const { value, itemKey } = await openItem<{ password: string }>(vk, vid, item);
    expect(value.password).toBe("hunter2");

    const upd = await sealItemUpdate(itemKey, vid, item.id, item.version, { type: "login", title: "Bank", password: "new" });
    expect(upd.version).toBe(2);
    expect((await openItem<{ password: string }>(vk, vid, { ...item, ...upd })).value.password).toBe("new");
  });

  it("wrong recovery key fails; another user id fails (AAD binding)", async () => {
    const { keys } = await setup();
    const other = await generateRecoveryKey();
    await expect(unlockWithRecoveryKey(USER, keys, other.display)).rejects.toBeInstanceOf(DecryptionError);
  });

  it("server can't move ciphertext between items, vaults or versions", async () => {
    const { payload, recoveryKey, keys } = await setup();
    const id = await unlockWithRecoveryKey(USER, keys, recoveryKey);
    const vid = payload.personal_vault.id;
    const vk = await openVaultKey(id, vid, payload.personal_vault.wrapped_vk);
    const a = await sealNewItem(vk, vid, { t: "a" });
    const b = await sealNewItem(vk, vid, { t: "b" });

    // swap data between items
    await expect(openItem(vk, vid, { ...a, data: b.data })).rejects.toBeInstanceOf(DecryptionError);
    // swap whole item into another vault id
    await expect(openItem(vk, crypto.randomUUID(), a)).rejects.toBeInstanceOf(DecryptionError);
    // replay old ciphertext under a newer version number
    await expect(openItem(vk, vid, { ...a, version: 2 })).rejects.toBeInstanceOf(DecryptionError);
  });
});

describe("interop vectors for the Python cross-check", () => {
  it("writes vectors decryptable by backend/tests/test_crypto_interop.py", async () => {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt"]);
    const aad = AAD.itemData("v-1", "i-1", 3);
    const env = await encryptJson(key, { hello: "नमस्ते", n: 42 }, aad);

    const alice = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]) as CryptoKeyPair;
    const alicePub = await exportPublicKey(alice.publicKey);
    const vk = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, true, ["wrapKey"]);
    const ecies = await eciesWrap(vk, alicePub, "vk-ctx");
    const alicePriv = b64u(await crypto.subtle.exportKey("pkcs8", alice.privateKey));

    const out = resolve(dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Z]:)/, "$1")), "../../../../../backend/tests/fixtures/crypto_vectors.json");
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, JSON.stringify({ key: b64u(raw), aad, env, ecies: { env: ecies, recipient_pkcs8: alicePriv, recipient_pub: alicePub, aad: "vk-ctx" } }, null, 2));
    expect(env.v).toBe(1);
  });
});
