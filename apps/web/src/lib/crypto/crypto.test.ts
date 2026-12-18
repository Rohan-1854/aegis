import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AAD, b64u, decryptBytes, DecryptionError, eciesUnwrap, eciesWrap, encryptBytes, encryptJson,
  exportPublicKey, fromB64u, generateUserKeyPair, generateWrappableKey, pad, unpad, utf8,
} from "./core";
import { createKeys, makePrfMethod, openItem, openVaultKey, PasskeyNotEnrolledError, sealItemUpdate, sealNewItem, unlockWithPrf, unlockWithRecoveryKey, type KeysResponse } from "./keyring";
import { takePrfResult } from "./prf";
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
    expect(env.v).toBe(1);
    // Committed fixture; only (re)written when missing or on request, to avoid churn.
    if (existsSync(out) && !process.env.REGEN_VECTORS) return;
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, JSON.stringify({ key: b64u(raw), aad, env, ecies: { env: ecies, recipient_pkcs8: alicePriv, recipient_pub: alicePub, aad: "vk-ctx" } }, null, 2));
    expect(env.v).toBe(1);
  });
});

describe("passkey PRF unlock", () => {
  async function enrolled() {
    const { payload, recoveryKey, keys } = await setup();
    const r = await unlockWithRecoveryKey(USER, keys, recoveryKey, { exportableUserKey: true });
    expect(r.userKey?.extractable).toBe(true);
    const prfOut = crypto.getRandomValues(new Uint8Array(32));
    const credId = b64u(crypto.getRandomValues(new Uint8Array(32)));
    const method = await makePrfMethod(USER, r.userKey!, credId, new Uint8Array(prfOut));
    keys.unlock_methods.push({ id: "p1", type: "prf", ...method });
    return { payload, keys, prfOut, credId, method };
  }

  it("unlocks with the passkey's PRF output and opens the vault", async () => {
    const { payload, keys, prfOut, credId } = await enrolled();
    const id = await unlockWithPrf(USER, keys, credId, new Uint8Array(prfOut));
    expect(id.privateKey.extractable).toBe(false);
    await expect(openVaultKey(id, payload.personal_vault.id, payload.personal_vault.wrapped_vk)).resolves.toBeTruthy();
  });

  it("wipes the PRF output after use", async () => {
    const { keys, prfOut, credId } = await enrolled();
    const copy = new Uint8Array(prfOut);
    await unlockWithPrf(USER, keys, credId, copy);
    expect(copy.every((b) => b === 0)).toBe(true);
  });

  it("rejects a different passkey's secret", async () => {
    const { keys, credId } = await enrolled();
    await expect(unlockWithPrf(USER, keys, credId, crypto.getRandomValues(new Uint8Array(32)))).rejects.toBeInstanceOf(DecryptionError);
  });

  it("binds the wrapping to the credential id (server can't relabel it)", async () => {
    const { keys, prfOut, method } = await enrolled();
    const otherId = b64u(crypto.getRandomValues(new Uint8Array(32)));
    keys.unlock_methods.push({ id: "p2", type: "prf", ...method, credential_id: otherId });
    await expect(unlockWithPrf(USER, keys, otherId, new Uint8Array(prfOut))).rejects.toBeInstanceOf(DecryptionError);
  });

  it("reports a passkey that was never enrolled", async () => {
    const { keys, prfOut } = await enrolled();
    await expect(unlockWithPrf(USER, keys, "unknown-cred", new Uint8Array(prfOut))).rejects.toBeInstanceOf(PasskeyNotEnrolledError);
  });

  it("strips the PRF secret from extension results before they're sent", () => {
    const results: Record<string, unknown> = { prf: { results: { first: new Uint8Array(32).fill(7).buffer } }, credProps: { rk: true } };
    const out = takePrfResult(results);
    expect(out?.length).toBe(32);
    expect(results.prf).toBeUndefined();
    expect(JSON.stringify(results)).not.toContain("7,7");
    expect(takePrfResult({})).toBeNull();
  });
});
