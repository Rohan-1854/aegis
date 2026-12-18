/**
 * Emergency access crypto. Same proof pattern as family invites (secret in the link's
 * #fragment, contact MACs their own public key, owner verifies), but the wrapped vault key
 * is bound to this one grant via AAD and the server withholds it until the wait is over.
 */
import { AAD, b64u, decryptBytes, eciesUnwrap, eciesWrap, encryptBytes, fromB64u, randomBytes, utf8, type EciesEnvelope, type Envelope } from "./core";
import { macKey } from "./family";
import type { UnlockedIdentity } from "./keyring";

const subtle = globalThis.crypto.subtle;

export async function newEmergencyInvite(vk: CryptoKey) {
  const id = crypto.randomUUID();
  const secret = randomBytes(32);
  return { id, enc_secret: await encryptBytes(vk, secret, AAD.emergencySecret(id)), fragment: `emergency=${id}.${b64u(secret)}` };
}

export function parseEmergencyFragment(hash: string): { grantId: string; secret: string } | null {
  const m = /^#?emergency=([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$/i.exec(hash);
  return m ? { grantId: m[1].toLowerCase(), secret: m[2] } : null;
}

export async function emergencyMac(secretB64: string, grantId: string, id: UnlockedIdentity): Promise<string> {
  const secret = fromB64u(secretB64);
  if (secret.length !== 32) throw new Error("This invite link is incomplete. Ask for a new one.");
  return b64u(await subtle.sign("HMAC", await macKey(secret, "sign"), utf8(AAD.emergencyMac(grantId, id.userId, id.publicKey))));
}

export async function verifyEmergency(
  vk: CryptoKey, grantId: string, encSecret: Envelope, userId: string, publicKey: string, mac: string,
): Promise<boolean> {
  const secret = await decryptBytes(vk, encSecret, AAD.emergencySecret(grantId));
  const key = await macKey(secret, "verify");
  secret.fill(0);
  const sig = fromB64u(mac);
  return sig.length === 32 && subtle.verify("HMAC", key, sig, utf8(AAD.emergencyMac(grantId, userId, publicKey)));
}

/** Owner: wrap the personal vault key (extractable copy) for one verified contact and grant. */
export function wrapForContact(vk: CryptoKey, vaultId: string, grantId: string, contactId: string, contactPub: string) {
  return eciesWrap(vk, contactPub, AAD.emergencyVaultKey(vaultId, contactId, grantId));
}

/** Contact: open the released key. Non-extractable; read-only use. */
export function openReleasedKey(id: UnlockedIdentity, vaultId: string, grantId: string, wrapped: EciesEnvelope): Promise<CryptoKey> {
  return eciesUnwrap(wrapped, id.privateKey, id.publicKey, AAD.emergencyVaultKey(vaultId, id.userId, grantId), ["unwrapKey", "decrypt"]);
}
