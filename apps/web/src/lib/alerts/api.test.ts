import { describe, expect, it } from "vitest";
import { b64uToBytes, deviceLabel } from "./api";

describe("alerts helpers", () => {
  it("decodes base64url (VAPID key)", () => {
    expect(Array.from(b64uToBytes("AQID_-8"))).toEqual([1, 2, 3, 255, 239]);
    expect(b64uToBytes("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4").length).toBe(65);
  });
  it("labels devices", () => {
    expect(deviceLabel("Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36")).toBe("Chrome on Windows");
    expect(deviceLabel("Mozilla/5.0 (Linux; Android 15) Chrome/140.0 Mobile Safari/537.36")).toBe("Chrome on Android");
  });
});
