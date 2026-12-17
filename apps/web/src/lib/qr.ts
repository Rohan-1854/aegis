import jsQR from "jsqr";

const MAX_BYTES = 10 * 1024 * 1024;
const MAX_SIDE = 1600;

/**
 * Decode a QR code from an image file entirely in the browser.
 * The image never leaves the device; only the decoded text is sent for checking.
 */
export async function decodeQrFromFile(file: File): Promise<string> {
  if (!file.type.startsWith("image/")) throw new Error("Please choose an image (photo or screenshot).");
  if (file.size > MAX_BYTES) throw new Error("That image is too large (max 10 MB).");

  const bitmap = await createImageBitmap(file).catch(() => {
    throw new Error("Couldn't open that image.");
  });
  const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
  const w = Math.round(bitmap.width * scale);
  const h = Math.round(bitmap.height * scale);
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("Your browser can't read images here.");
  ctx.drawImage(bitmap, 0, 0, w, h);
  bitmap.close();

  const { data } = ctx.getImageData(0, 0, w, h);
  const code = jsQR(data, w, h, { inversionAttempts: "attemptBoth" });
  if (!code?.data) throw new Error("No QR code found. Try a sharper, closer photo or a screenshot.");
  return code.data;
}
