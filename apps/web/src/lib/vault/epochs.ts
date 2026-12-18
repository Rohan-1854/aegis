/**
 * Remember the highest vault-key epoch this device has seen for each vault, so a server
 * can't quietly hand back an older key (e.g. one a removed member still knows).
 * Not secret: just a high-water mark per user and vault.
 */
const KEY = "aegis:vault-epochs";

function load(): Record<string, number> {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    return v && typeof v === "object" ? v : {};
  } catch {
    return {};
  }
}

export class EpochRollbackError extends Error {
  constructor() {
    super("The server offered an older key for this vault than this device has already seen. It wasn't opened. This can mean someone is tampering with the server.");
    this.name = "EpochRollbackError";
  }
}

/** Throw if the server offers an older epoch than this device has already opened. */
export function checkEpoch(userId: string, vaultId: string, epoch: number): void {
  if (typeof localStorage === "undefined") return;
  if ((load()[`${userId}:${vaultId}`] ?? 0) > epoch) throw new EpochRollbackError();
}

/** Call only after the key at this epoch actually decrypted. */
export function recordEpoch(userId: string, vaultId: string, epoch: number): void {
  if (typeof localStorage === "undefined") return;
  const all = load();
  const k = `${userId}:${vaultId}`;
  if ((all[k] ?? 0) < epoch) {
    all[k] = epoch;
    localStorage.setItem(KEY, JSON.stringify(all));
  }
}
