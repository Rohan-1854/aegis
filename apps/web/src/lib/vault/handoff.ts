/**
 * Hands the PRF secret from sign-in to the Vault page, in memory only.
 * It is never written to storage, is single-use, and is wiped after 2 minutes.
 */
interface PendingPrf {
  userId: string;
  credentialId: string;
  output: Uint8Array<ArrayBuffer>;
}

let pending: PendingPrf | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;

function wipe() {
  pending?.output.fill(0);
  pending = null;
}

export function setPendingPrf(p: PendingPrf) {
  wipe();
  pending = p;
  clearTimeout(timer);
  timer = setTimeout(wipe, 2 * 60 * 1000);
}

export function takePendingPrf(userId: string): PendingPrf | null {
  const p = pending && pending.userId === userId ? pending : null;
  if (!p) wipe();
  pending = null; // single use; caller wipes p.output after use
  clearTimeout(timer);
  return p;
}
