import { describe, expect, it } from "vitest";
import { DecryptionError, generateWrappableKey } from "./core";
import { CHUNK_PLAIN, FileTooLargeError, MAX_FILE_BYTES, openFileContent, openFileMeta, sealFile, type SealedFile } from "./files";

const VAULT = "22222222-2222-4222-8222-222222222222";
const ITEM = "33333333-3333-4333-8333-333333333333";

async function vaultKey() {
  return generateWrappableKey(["wrapKey", "unwrapKey"]);
}

function bytes(n: number) {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
  return b;
}

async function open(vk: CryptoKey, f: SealedFile, chunks = f.chunks, opts: { vault?: string; item?: string; count?: number } = {}) {
  const enc = { id: f.id, item_id: opts.item ?? ITEM, enc_key: f.enc_key, enc_meta: f.enc_meta, chunk_count: opts.count ?? chunks.length };
  const vid = opts.vault ?? VAULT;
  const { fileKey, meta } = await openFileMeta(vk, vid, enc);
  return { meta, content: await openFileContent(fileKey, vid, f.id, enc.chunk_count, meta, async (i) => chunks[i]) };
}

describe("encrypted files", () => {
  it("round-trips small, exact-boundary and multi-chunk files", async () => {
    const vk = await vaultKey();
    for (const size of [0, 1, 65535, CHUNK_PLAIN - 1, CHUNK_PLAIN, 2 * CHUNK_PLAIN + 12345]) {
      const data = bytes(size);
      const f = await sealFile(vk, VAULT, ITEM, data, { name: "aadhaar.jpg", type: "image/jpeg", size });
      const padded = Math.ceil((size + 1) / 65536) * 65536;
      expect(f.chunks.length).toBe(Math.ceil(padded / CHUNK_PLAIN));
      for (const [i, c] of f.chunks.entries()) {
        const body = c.length - 28;
        if (i < f.chunks.length - 1) expect(body).toBe(CHUNK_PLAIN);
        else expect(body % 65536).toBe(0); // matches the server's layout check
      }
      const { meta, content } = await open(vk, f);
      expect(meta).toEqual({ name: "aadhaar.jpg", type: "image/jpeg", size });
      expect(content).toEqual(data);
    }
  });

  it("hides the file name and exact size from the server", async () => {
    const vk = await vaultKey();
    const f = await sealFile(vk, VAULT, ITEM, bytes(1000), { name: "passport-scan-rohan.pdf", type: "application/pdf", size: 1000 });
    const wire = JSON.stringify({ enc_key: f.enc_key, enc_meta: f.enc_meta });
    expect(wire).not.toContain("passport");
    expect(f.chunks[0].length).toBe(65536 + 28); // 1000 bytes look like any file up to 64 KiB
  });

  it("detects reordered, dropped, truncated or swapped chunks", async () => {
    const vk = await vaultKey();
    const f = await sealFile(vk, VAULT, ITEM, bytes(3 * CHUNK_PLAIN), { name: "a.bin", type: "", size: 0 });
    const [a, b, c, d] = f.chunks;
    await expect(open(vk, f, [b, a, c, d])).rejects.toBeInstanceOf(DecryptionError); // reordered
    await expect(open(vk, f, [a, b, c])).rejects.toBeInstanceOf(DecryptionError);    // last chunk dropped
    await expect(open(vk, f, [a, b, d], { count: 3 })).rejects.toBeInstanceOf(DecryptionError); // middle dropped
    const flipped = c.slice(); flipped[100] ^= 1;
    await expect(open(vk, f, [a, b, flipped, d])).rejects.toBeInstanceOf(DecryptionError); // bit flip

    const other = await sealFile(vk, VAULT, ITEM, bytes(3 * CHUNK_PLAIN), { name: "b.bin", type: "", size: 0 });
    await expect(open(vk, f, [a, other.chunks[1], c, d])).rejects.toBeInstanceOf(DecryptionError); // chunk from another file
  });

  it("is bound to its vault and item", async () => {
    const vk = await vaultKey();
    const f = await sealFile(vk, VAULT, ITEM, bytes(10), { name: "x", type: "text/plain", size: 10 });
    await expect(open(vk, f, f.chunks, { item: "44444444-4444-4444-8444-444444444444" })).rejects.toBeInstanceOf(DecryptionError);
    await expect(open(vk, f, f.chunks, { vault: "55555555-5555-4555-8555-555555555555" })).rejects.toBeInstanceOf(DecryptionError);
    await expect(open(await vaultKey(), f)).rejects.toBeInstanceOf(DecryptionError);
  });

  it("strips paths and odd characters from names and rejects oversize files", async () => {
    const vk = await vaultKey();
    const f = await sealFile(vk, VAULT, ITEM, bytes(5), { name: "C:\\Users\\me\\..\\pan\u0000card.png", type: "text/html; x=<script>", size: 5 });
    const { meta } = await open(vk, f);
    expect(meta.name).toBe("pancard.png");
    expect(meta.type).toBe("application/octet-stream");
    await expect(sealFile(vk, VAULT, ITEM, new Uint8Array(MAX_FILE_BYTES + 1), { name: "big", type: "", size: 0 })).rejects.toBeInstanceOf(FileTooLargeError);
  });
});
