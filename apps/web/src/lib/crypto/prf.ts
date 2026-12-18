/**
 * Passkey PRF unlock (WebAuthn "prf" extension, backed by CTAP hmac-secret).
 *
 * The authenticator computes HMAC(credential-secret, PRF_INPUT) after the user's
 * fingerprint/face/PIN. That 32-byte output never leaves this browser: it's combined
 * with a random per-method salt (HKDF) into a key that wraps the User Key.
 * A fixed input is fine because the secret is unique per credential, and it lets the
 * normal sign-in ceremony unlock the vault too (we don't know the credential in advance).
 */
import { hkdfKey } from "./core";

let input: Uint8Array<ArrayBuffer> | null = null;

export async function prfInput(): Promise<Uint8Array<ArrayBuffer>> {
  if (!input) input = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("aegis/v1/prf-unlock")));
  return input;
}

export function prfKek(prfOutput: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (prfOutput.length !== 32) throw new Error("Unexpected PRF output length");
  return hkdfKey(prfOutput, salt, "aegis/v1/unlock/prf", ["wrapKey", "unwrapKey"]);
}

/** Pull the PRF result out of the extension results and REMOVE it, so it can't be sent anywhere. */
export function takePrfResult(clientExtensionResults: Record<string, unknown>): Uint8Array<ArrayBuffer> | null {
  const prf = clientExtensionResults?.prf as { results?: { first?: ArrayBuffer | ArrayBufferView } } | undefined;
  delete clientExtensionResults.prf;
  const first = prf?.results?.first;
  if (!first) return null;
  const bytes = first instanceof ArrayBuffer ? new Uint8Array(first) : new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  return new Uint8Array(bytes); // copy
}
