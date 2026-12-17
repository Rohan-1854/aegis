import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { api, type Me } from "./api";

type Options = { challenge_id: string; options: any }; // eslint-disable-line @typescript-eslint/no-explicit-any

export async function registerWithPasskey(username: string, displayName: string) {
  const { challenge_id, options } = await api<Options>("/api/auth/register/options", {
    method: "POST",
    body: JSON.stringify({ username, display_name: displayName }),
  });
  const credential = await startRegistration({ optionsJSON: options });
  return api<Pick<Me, "id" | "username" | "display_name">>("/api/auth/register/verify", {
    method: "POST",
    body: JSON.stringify({ challenge_id, credential }),
  });
}

export async function signInWithPasskey() {
  const { challenge_id, options } = await api<Options>("/api/auth/login/options", { method: "POST" });
  const credential = await startAuthentication({ optionsJSON: options });
  return api<Pick<Me, "id" | "username" | "display_name">>("/api/auth/login/verify", {
    method: "POST",
    body: JSON.stringify({ challenge_id, credential }),
  });
}

export function friendlyPasskeyError(e: unknown): string {
  if (e instanceof Error) {
    if (e.name === "NotAllowedError") return "Passkey request was cancelled or timed out.";
    if (e.name === "InvalidStateError") return "This device already has a passkey for this account.";
    return e.message;
  }
  return "Something went wrong.";
}
