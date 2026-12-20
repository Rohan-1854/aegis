import type { ItemValue } from "./items";
import type { Member, MyGrant } from "./api";

export const kinds = ["router", "phone", "computer", "TV", "camera", "speaker", "other"] as const;
export const updates = ["yes", "no", "don't know"] as const;
export const answers = ["done", "not yet", "not sure", "doesn't apply"] as const;
const cisa = "https://www.cisa.gov/news-events/news/home-network-security";
const ncsc = "https://www.ncsc.gov.uk/";
export const checks = [
  ["admin", "Change the default router administrator password.", cisa],
  ["firmware", "Check for router firmware updates and enable automatic updates if offered.", cisa],
  ["support", "Replace unsupported devices as soon as you can.", ncsc + "collection/device-security-guidance/managing-deployed-devices/keeping-devices-and-software-up-to-date"],
  ["wifi", "Choose the strongest Wi-Fi encryption your router supports, such as WPA3 Personal.", cisa],
  ["wps", "Turn off Wi-Fi Protected Setup (WPS).", cisa],
  ["upnp", "Disable UPnP unless you need it.", cisa],
  ["remote", "Turn off remote router management.", cisa],
  ["defaults", "Change default passwords on smart devices.", ncsc + "guidance/smart-devices-in-the-home"],
] as const;

export type Device = { name: string; location: string; kind: typeof kinds[number]; updates: typeof updates[number] };
export type Inventory = { v: 1; devices: Device[]; checklist: Partial<Record<typeof checks[number][0], typeof answers[number]>> };
export const empty = (): Inventory => ({ v: 1, devices: [], checklist: {} });

function object(x: unknown): x is Record<string, unknown> {
  return !!x && typeof x === "object" && !Array.isArray(x);
}
function exact(x: Record<string, unknown>, keys: string[]) {
  return Object.keys(x).length === keys.length && keys.every(k => Object.hasOwn(x, k));
}
function validDevice(x: unknown): x is Device {
  return object(x) && exact(x, ["name","kind","location","updates"]) &&
    typeof x.name === "string" && x.name.length <= 80 &&
    typeof x.location === "string" && x.location.length <= 80 &&
    kinds.some(k => k === x.kind) && updates.some(u => u === x.updates);
}
export function parseHome(item: unknown): Inventory | "invalid" | "newer" {
  if (!object(item) || item.type !== "homenet" || !object(item.fields) ||
      typeof item.fields.homenet !== "string") return "invalid";
  try {
    const x: unknown = JSON.parse(item.fields.homenet);
    if (!object(x)) return "invalid";
    if (typeof x.v === "number" && Number.isInteger(x.v) && x.v > 1) return "newer";
    if (!exact(item, ["title","type","fields"]) || typeof item.title !== "string" ||
        !exact(item.fields, ["homenet"]) || !exact(x, ["v","devices","checklist"]) ||
        x.v !== 1 || !Array.isArray(x.devices) || x.devices.length > 100 ||
        !x.devices.every(validDevice) || !object(x.checklist) ||
        !Object.entries(x.checklist).every(([id, answer]) =>
          checks.some(([key]) => key === id) && answers.some(a => a === answer)) ||
        new TextEncoder().encode(JSON.stringify(item)).length >= 32768) return "invalid";
    return { v: 1, devices: x.devices, checklist: x.checklist };
  } catch { return "invalid"; }
}

export function homeItem(data: Inventory): ItemValue {
  return { type: "homenet", title: "Home Net", fields: { homenet: JSON.stringify(data) } };
}

// Replace untrusted fields before generic search, titles or other Vault views see them.
export function displayItem(value: unknown) {
  if (!object(value) || value.type !== "homenet") return value;
  const parsed = parseHome(value);
  if (typeof parsed !== "string") return homeItem(parsed);
  return { type: "homenet", title: "Home Net", fields: { homenet: parsed === "newer" ? '{"v":2}' : "" } };
}

export function familyReaders(members: Member[]) {
  if (!members.length) throw Error("Unavailable");
  return members.map(m => ({ id: m.user_id, name: m.display_name + " (@" + m.username + ")" }))
    .sort((a,b) => a.id.localeCompare(b.id));
}
export function personalReaders(grants: MyGrant[], id: string) {
  return grants.filter(g => g.vault_id === id && g.status !== "invited").map(g => {
    if (!g.contact) throw Error("Unavailable");
    return { id: g.contact.user_id, name: g.contact.display_name + " (@" + g.contact.username + ")", status: g.status };
  }).sort((a,b) => a.id.localeCompare(b.id));
}
