import { describe, expect, it } from "vitest";
import { breachCount, parseRange } from "./breach";
import { computeHealth, parseExpiry } from "./health";
import type { ItemValue, OpenItem } from "./items";

const item = (id: string, value: ItemValue): OpenItem => ({ id, version: 1, updatedAt: "", itemKey: {} as CryptoKey, value });
const login = (id: string, title: string, password: string) => item(id, { type: "login", title, fields: { password } });

describe("breach check (k-anonymity)", () => {
  it("sends only a 5-char prefix and matches the suffix locally", async () => {
    const asked: string[] = [];
    // SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
    const n = await breachCount("password", async (p) => {
      asked.push(p);
      return { range: "1E4C9B93F3F0682250B6CF8331B7EE68FD8:52373976\r\n0000000000000000000000000000000000A:0" };
    });
    expect(asked).toEqual(["5BAA6"]);
    expect(n).toBe(52373976);
    expect(await breachCount("password", async () => { throw new Error("cached, must not refetch"); })).toBe(52373976);
  });

  it("treats padding (count 0) and missing suffixes as not breached", () => {
    const m = parseRange("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\nBAD-LINE\n");
    expect(m.get("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).toBe(0);
    expect(m.size).toBe(1);
  });
});

describe("vault health", () => {
  it("scores weak, reused and breached logins", () => {
    const strong = "Vq7#pL2!xR9@mK4$wZ";
    const items = [login("1", "Bank", strong), login("2", "Mail", strong), login("3", "Shop", "abc123"), login("4", "News", "Tz8!qW3#eR6$yU1&")];
    const h = computeHealth(items, new Map([["4", 12]]));
    expect(h).toMatchObject({ reused: 2, weak: 1, breached: 1, breach_checked: true, score: 0 });
    expect(h.issues[0].kind).toBe("breached");
    expect(computeHealth([login("9", "Solo", strong)], null)).toMatchObject({ score: 100, breach_checked: false });
  });

  it("flags expired and soon-expiring cards and IDs", () => {
    const now = new Date(2026, 11, 18);
    const items = [
      item("c1", { type: "card", title: "Old card", fields: { expiry: "10/26" } }),
      item("c2", { type: "card", title: "New card", fields: { expiry: "01/2027" } }),
      item("p1", { type: "id", title: "Passport", fields: { expiry: "2031-05-01" } }),
    ];
    const h = computeHealth(items, null, now);
    expect(h.expiring).toBe(2);
    expect(h.issues.map((i) => i.kind)).toEqual(["expired", "expiring"]);
    expect(h.score).toBe(90);
  });

  it("parses common expiry formats", () => {
    expect(parseExpiry("02/27")?.getDate()).toBe(28);
    expect(parseExpiry("15/08/2030")?.getMonth()).toBe(7);
    expect(parseExpiry("13/27")).toBeNull();
    expect(parseExpiry("soon")).toBeNull();
  });
});

describe("expiry dates", () => {
  it.each(["31/02/2027", "2027-02-29", "99/99/2027", "2027-13-01", "00/01/2027", "32/01/2027", "13/27", "0/27", "soon", ""])(
    "ignores %j, which is not a day", (s) => expect(parseExpiry(s)).toBeNull());
  it.each([["29/02/2028", 2028, 1, 29], ["2027-12-31", 2027, 11, 31], ["1.6.2027", 2027, 5, 1], ["12/27", 2027, 11, 31], ["02/2028", 2028, 1, 29]] as const)(
    "reads %j", (s, y, m, d) => {
      const got = parseExpiry(s)!;
      expect([got.getFullYear(), got.getMonth(), got.getDate()]).toEqual([y, m, d]);
    });
});
