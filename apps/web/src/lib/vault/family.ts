/** Family-vault actions: the API calls around the crypto in lib/crypto/family.ts. */
import { type RecoveryRequired, createFamilyVault, inviteMac, newInvite, rotateVault, shareVaultKey, verifyInvite } from "@/lib/crypto/family";
import { openVaultKey, type UnlockedIdentity } from "@/lib/crypto/keyring";
import { vaultApi, type VaultInfo } from "./api";

export async function createFamily(identity: UnlockedIdentity, name: string): Promise<string> {
  const body = await createFamilyVault(identity, name);
  await vaultApi.createFamily(body);
  return body.id;
}

/** Make an invite link. The secret is only in the #fragment, which browsers never send to a server. */
export async function makeInviteLink(vault: VaultInfo, vaultKey: CryptoKey): Promise<{ link: string; expiresAt: string }> {
  const inv = await newInvite(vaultKey, vault.id);
  const r = await vaultApi.createInvite(vault.id, { id: inv.id, enc_secret: inv.enc_secret, epoch: vault.key_epoch });
  return { link: `${window.location.origin}/vault#${inv.fragment}`, expiresAt: r.expires_at };
}

/**
 * Owner: for each accepted invite, check the invitee's proof and share the vault key with
 * the public key it covers. A failed check means the key was swapped: the invite is cancelled.
 */
export async function confirmAcceptedInvites(identity: UnlockedIdentity, vault: VaultInfo) {
  const added: string[] = [];
  const blocked: string[] = [];
  const accepted = (await vaultApi.invites(vault.id)).filter((i) => i.status === "accepted" && i.invitee?.public_key && i.mac);
  if (!accepted.length) return { added, blocked };
  const vk = await openVaultKey(identity, vault.id, vault.wrapped_vk, vault.key_epoch, { extractable: true });
  for (const inv of accepted) {
    const who = inv.invitee!;
    let ok = false;
    try {
      ok = await verifyInvite(vk, vault.id, inv.id, inv.enc_secret, who.user_id, who.public_key!, inv.mac!);
    } catch {
      ok = false;
    }
    if (ok) {
      await vaultApi.confirmInvite(vault.id, inv.id, await shareVaultKey(vk, vault.id, vault.key_epoch, who.user_id, who.public_key!));
      added.push(who.display_name);
    } else {
      await vaultApi.cancelInvite(vault.id, inv.id, "bad_mac");
      blocked.push(who.display_name);
    }
  }
  return { added, blocked };
}

/** Only the post-revocation roster receives the replacement key. */
export async function rekey(identity: UnlockedIdentity, vault: VaultInfo, vaultKey: CryptoKey, confirmed?: RecoveryRequired) {
  const [members, items, files] = await Promise.all([vaultApi.members(vault.id), vaultApi.items(vault.id), vaultApi.files(vault.id)]);
  const body = await rotateVault({
    identity, vaultId: vault.id, epoch: vault.key_epoch, oldKey: vaultKey, name: vault.enc_name,
    members, confirmed, items, files,
  });
  await vaultApi.rotate(vault.id, body);
}

/** Invitee: prove we hold the link's secret, bound to our own public key. */
export async function acceptInvite(identity: UnlockedIdentity, inviteId: string, secret: string, vaultId: string) {
  await vaultApi.acceptInvite(inviteId, await inviteMac(secret, vaultId, inviteId, identity));
}

// ------------------------------------------------------------------ pending links (opened before unlocking)
const JOIN_KEY = "aegis:pending-join";

export type PendingLink = { kind: "family"; inviteId: string; secret: string } | { kind: "emergency"; grantId: string; secret: string };

/** Move an invite secret from the URL fragment into this tab's session storage and clean the URL. */
export function captureJoinFromUrl(
  parseFamily: (h: string) => { inviteId: string; secret: string } | null,
  parseEmergency: (h: string) => { grantId: string; secret: string } | null,
): void {
  const f = parseFamily(window.location.hash);
  const e = f ? null : parseEmergency(window.location.hash);
  const link: PendingLink | null = f ? { kind: "family", ...f } : e ? { kind: "emergency", ...e } : null;
  if (!link) return;
  sessionStorage.setItem(JOIN_KEY, JSON.stringify(link));
  history.replaceState(null, "", window.location.pathname + window.location.search);
}

export function pendingJoin(): PendingLink | null {
  try {
    const v = JSON.parse(sessionStorage.getItem(JOIN_KEY) ?? "null");
    if (v?.kind === "family" && typeof v.inviteId === "string" && typeof v.secret === "string") return v;
    if (v?.kind === "emergency" && typeof v.grantId === "string" && typeof v.secret === "string") return v;
    return null;
  } catch {
    return null;
  }
}

export function clearJoin(): void {
  sessionStorage.removeItem(JOIN_KEY);
}
