/** Item types stored (encrypted) in the vault. The server never sees these shapes. */

export type ItemType = "login" | "note" | "card" | "emergency";

export interface FieldDef {
  key: string;
  label: string;
  secret?: boolean; // masked by default, copy button
  multiline?: boolean;
  password?: boolean; // offer the generator
  placeholder?: string;
}

export const ITEM_TYPES: Record<ItemType, { label: string; icon: string; fields: FieldDef[] }> = {
  login: {
    label: "Login",
    icon: "🔑",
    fields: [
      { key: "url", label: "Website", placeholder: "https://…" },
      { key: "username", label: "Username or email" },
      { key: "password", label: "Password", secret: true, password: true },
      { key: "notes", label: "Notes", multiline: true },
    ],
  },
  note: {
    label: "Secure note",
    icon: "📝",
    fields: [{ key: "notes", label: "Note", multiline: true, secret: true }],
  },
  card: {
    label: "Payment card",
    icon: "💳",
    fields: [
      { key: "cardholder", label: "Name on card" },
      { key: "number", label: "Card number", secret: true },
      { key: "expiry", label: "Expiry (MM/YY)" },
      { key: "cvv", label: "CVV", secret: true },
      { key: "notes", label: "Notes", multiline: true },
    ],
  },
  emergency: {
    label: "Emergency info",
    icon: "🩺",
    fields: [
      { key: "blood_group", label: "Blood group" },
      { key: "allergies", label: "Allergies", multiline: true },
      { key: "medications", label: "Medicines", multiline: true },
      { key: "doctor", label: "Doctor (name, phone)" },
      { key: "contacts", label: "Emergency contacts", multiline: true },
      { key: "notes", label: "Other notes", multiline: true },
    ],
  },
};

export interface ItemValue {
  type: ItemType;
  title: string;
  fields: Record<string, string>;
}

/** A decrypted item as held in memory while the vault is unlocked. */
export interface OpenItem {
  id: string;
  version: number;
  updatedAt: string;
  itemKey: CryptoKey;
  value: ItemValue;
}
