import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { b64u, randomBytes } from "./crypto/core";
import { prfInput, takePrfResult } from "./crypto/prf";
import { api, type Me } from "./api";
import { setPendingPrf } from "./vault/handoff";

type Options = { challenge_id: string; options: any }; // eslint-disable-line @typescript-eslint/no-explicit-any
type GetOverride = NonNullable<Parameters<typeof startAuthentication>[0]["overrideGetOptions"]>;
type CreateOverride = NonNullable<Parameters<typeof startRegistration>[0]["overrideCreateOptions"]>;

/** Add the PRF extension to a WebAuthn get() call. */
async function withPrf(): Promise<GetOverride> {
  const first = await prfInput();
  return (o) => ({
    ...o,
    publicKey: { ...o.publicKey!, extensions: { ...(o.publicKey!.extensions ?? {}), prf: { eval: { first } } } },
  });
}

export async function registerWithPasskey(username: string, displayName: string) {
  const { challenge_id, options } = await api<Options>("/api/auth/register/options", {
    method: "POST",
    body: JSON.stringify({ username, display_name: displayName }),
  });
  const credential = await createPasskey(options);
  return api<Pick<Me, "id" | "username" | "display_name">>("/api/auth/register/verify", {
    method: "POST",
    body: JSON.stringify({ challenge_id, credential }),
  });
}

async function createPasskey(options: Options["options"]) {
  const credential = await startRegistration({
    optionsJSON: options,
    // Asking for PRF at creation enables it on security keys (hmac-secret).
    overrideCreateOptions: ((o) => ({
      ...o,
      publicKey: { ...o.publicKey!, extensions: { ...(o.publicKey!.extensions ?? {}), prf: {} } },
    })) as CreateOverride,
  });
  delete (credential.clientExtensionResults as Record<string, unknown>).prf;
  return credential;
}

export async function issueRecoveryCode() {
  const { challenge_id, options } = await api<Options>("/api/auth/recovery/issue/options", { method: "POST" });
  const credential = await startAuthentication({ optionsJSON: options });
  delete (credential.clientExtensionResults as Record<string, unknown>).prf;
  return api<{ code: string }>("/api/auth/recovery/issue", {
    method: "POST", body: JSON.stringify({ challenge_id, credential }),
  });
}

async function confirmWithPasskey(path: string) {
  const { challenge_id, options } = await api<Options>(path, { method: "POST" });
  const credential = await startAuthentication({ optionsJSON: options });
  delete (credential.clientExtensionResults as Record<string, unknown>).prf;
  return JSON.stringify({ challenge_id, credential });
}

/** Step 1 of adding a passkey: confirm with one you already have. The result is only good for step 2. */
export async function confirmForNewPasskey(): Promise<Options> {
  const body = await confirmWithPasskey("/api/auth/passkeys/add/options");
  return api<Options>("/api/auth/passkeys/add/confirm", { method: "POST", body });
}

/** Step 2: create the new passkey. A separate click, because browsers may refuse a second prompt without one. */
export async function addPasskey({ challenge_id, options }: Options, nickname: string) {
  const credential = await createPasskey(options);
  return api<{ id: string }>("/api/auth/passkeys/add/finish", {
    method: "POST", body: JSON.stringify({ challenge_id, credential, nickname }),
  });
}

/** Remove a passkey, confirmed with a different one. */
export async function removePasskey(id: string) {
  const path = `/api/auth/passkeys/${encodeURIComponent(id)}/remove`;
  const body = await confirmWithPasskey(`${path}/options`);
  return api<{ ok: true }>(path, { method: "POST", body });
}

export async function recoverAccount(code: string) {
  const { challenge_id, options } = await api<Options>("/api/auth/recovery/options", {
    method: "POST", body: JSON.stringify({ code }),
  });
  const credential = await createPasskey(options);
  return api<{ code: string }>("/api/auth/recovery/verify", {
    method: "POST",
    body: JSON.stringify({ code, challenge_id, credential }),
  });
}

/**
 * Sign in. The same fingerprint/face gesture also yields the PRF secret, which is
 * kept in memory (never sent) so the Vault can open without a second prompt.
 */
export async function signInWithPasskey() {
  const { challenge_id, options } = await api<Options>("/api/auth/login/options", { method: "POST" });
  const credential = await startAuthentication({ optionsJSON: options, overrideGetOptions: await withPrf() });
  const prf = takePrfResult(credential.clientExtensionResults as Record<string, unknown>);
  const user = await api<Pick<Me, "id" | "username" | "display_name">>("/api/auth/login/verify", {
    method: "POST",
    body: JSON.stringify({ challenge_id, credential }),
  });
  if (prf) setPendingPrf({ userId: user.id, credentialId: credential.rawId, output: prf });
  return user;
}

/**
 * A local passkey gesture just to obtain the PRF secret for unlocking the vault.
 * Nothing is verified by the server here, so a locally generated challenge is fine;
 * the user must already be signed in to fetch their (encrypted) keys.
 */
export async function getPrfAssertion(allowCredentialIds?: string[]): Promise<{ credentialId: string; prf: Uint8Array<ArrayBuffer> | null }> {
  const credential = await startAuthentication({
    optionsJSON: {
      challenge: b64u(randomBytes(32)),
      rpId: window.location.hostname,
      userVerification: "required",
      timeout: 60_000,
      allowCredentials: allowCredentialIds?.map((id) => ({ id, type: "public-key" as const })),
    },
    overrideGetOptions: await withPrf(),
  });
  return { credentialId: credential.rawId, prf: takePrfResult(credential.clientExtensionResults as Record<string, unknown>) };
}

export function friendlyPasskeyError(e: unknown): string {
  if (e instanceof Error) {
    if (e.name === "NotAllowedError") return "Passkey request was cancelled or timed out.";
    if (e.name === "InvalidStateError") return "This device already has a passkey for this account.";
    return e.message;
  }
  return "Something went wrong.";
}
