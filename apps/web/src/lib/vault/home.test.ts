import { expect, it } from "vitest";
import { displayItem, empty, familyReaders, homeItem, parseHome, personalReaders } from "./home";
import type { Member, MyGrant } from "./api";

const device = { name: "x".repeat(80), location: "desk", kind: "phone", updates: "yes" } as const;
const valid = { ...empty(), devices: [device], checklist: { admin: "done" as const } };
const wrap = (x: unknown) => ({ ...homeItem(empty()), fields: { homenet: JSON.stringify(x) } });

it("accepts 100 devices, rejects malformed data without exposing a partial item", () => {
  const hundred = { ...valid, devices: Array(100).fill(device) };
  expect(parseHome(homeItem(hundred))).toEqual(hundred);
  for (const data of [null, { ...valid, extra: 1 }, { ...valid, v: "1" },
    { ...valid, checklist: { unknown: "done" } }, { ...valid, checklist: { admin: "yes" } },
    { ...valid, devices: Array(101).fill(device) },
    ...[{ name: "x".repeat(81) }, { location: 42 }, { kind: "new" }, { updates: true }, { extra: 0 }]
      .map(field => ({ ...valid, devices: [{ ...device, ...field }] }))]) {
    expect(parseHome(wrap(data))).toBe("invalid");
    expect(parseHome(displayItem(wrap(data)))).toBe("invalid");
  }
  expect(parseHome({ ...wrap(valid), fields: { homenet: "{" } })).toBe("invalid");
  expect(parseHome(displayItem(wrap({ ...valid, v: 2 })))).toBe("newer");
  expect(parseHome(displayItem(wrap(valid)))).toEqual(valid);
});

it("names the audience, excludes unclaimed invites and refuses missing member information", () => {
  const person = { user_id: "A", username: "a", display_name: "A" };
  const grant = { vault_id: "v", contact: person, status: "active" } as MyGrant;
  expect(personalReaders([{ ...grant, status: "invited" }], "v")).toEqual([]);
  expect(personalReaders([grant], "v")[0].name).toBe("A (@a)");
  expect(() => personalReaders([{ ...grant, contact: null }], "v")).toThrow();
  expect(familyReaders([person as Member])[0].name).toBe("A (@a)");
  expect(() => familyReaders([])).toThrow();
});
