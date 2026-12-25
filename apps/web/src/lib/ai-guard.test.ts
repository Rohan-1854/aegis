import { expect, it } from "vitest";
import { review, INPUT_LIMIT } from "./ai-guard";

function matches(text: string) {
  const result = review(text);
  if ("error" in result) throw Error(result.error);
  return result.findings.map(f => [f.line, text.slice(f.start, f.end)]);
}

it("uses UTF-16 offsets and counts CRLF once", () => {
  expect(matches("🌱 a.b+c@test.example.\r\nx\ry\npwd:  fixture"))
    .toEqual([[1, "a.b+c@test.example"], [4, "fixture"]]);
});
it("merges overlapping ranges without losing the rest of the line", () => {
  expect(matches("API-Key = a@test.example more")).toEqual([[1, "a@test.example more"]]);
});
it.each(["password","api_key","token","secret","client_secret","passwd","pwd",
  "apikey","api-key","access_token","private_key"])("recognizes %s", key => {
  expect(matches(key+"x=skip\n"+key.toUpperCase()+"\t:\tvalue\nMY_"+key+"=v2")).toEqual([[2,"value"], [3,"v2"]]);
});
it.each(["ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"])("recognizes %s", p => {
  const token = p + (p === "ghs_" ? "a.b-c" : "fake");
  expect(matches("("+token+")")).toEqual([[1,token]]);
});
it("checks AWS boundaries and threshold", () => {
  for (const prefix of ["AKIA","ASIA"]) {
    const id = prefix + "X".repeat(12);
    expect(matches("x"+id+" "+id.slice(1)+" "+id.slice(0,-1)+" "+id)).toEqual([[1,id]]);
  }
});
it("tracks only the matching key terminator", () => {
  const label = "X PRIVATE KEY";
  const open = "-----BEGIN "+label+"-----\n-----END PRIVATE KEY-----\n";
  const block = open+"-----END "+label+"-----";
  expect(matches(block+"\nextra")).toEqual([[1,block]]);
  expect(matches(open+"rest")).toEqual([[1,open+"rest"]]);
});
it("rejects excess input and findings without returning partial results", () => {
  const block = ["-----BEGIN ", "PRIVATE KEY-----\n-----END ", "PRIVATE KEY-----\n"].join("");
  expect(review(block.repeat(101))).toHaveProperty("error");
  expect(matches("xghp_fixture")).toEqual([[1,"ghp_fixture"]]);
  expect(matches("@".repeat(INPUT_LIMIT))).toEqual([]);
  expect(review("x".repeat(INPUT_LIMIT+1))).toHaveProperty("error");
  expect(review("  ")).toHaveProperty("error");
  expect(matches("a@b.c ".repeat(100))).toHaveLength(100);
  expect(review("a@b.c ".repeat(101))).toHaveProperty("error");
});

const long = "a1B2".repeat(10);
it.each([
  ['{"password": "hunter2"}', '"hunter2"}'], ["dbPassword = x1", "x1"], ["api key: abcd", "abcd"], ["Seed phrase: one two", "one two"],
  ["my password is hunter2 ok?", "hunter2"], ["the PIN is: 4821", "4821"],
  ["pay with 4111 1111 1111 1111 please", "4111 1111 1111 1111"], ["5500-0000-0000-0004", "5500-0000-0000-0004"],
  ["id 2341 2341 2346.", "2341 2341 2346"], ["PAN ABCPE1234F,", "ABCPE1234F"],
  ["call 98765 43210 at 5", "98765 43210"], ["+91-9876543210", "+91-9876543210"], ["ring +44 20 7946 0958", "+44 20 7946 0958"],
  ["pay rahul.k@okaxis now", "rahul.k@okaxis"], ["postgres://app:s3cr3t@db/x", "app:s3cr3t"],
  ["use sk-proj-" + long, "sk-proj-" + long], ["AIza" + long, "AIza" + long], ["(eyJhbGci.eyJzdWIiOjF9.abc-DEF)", "eyJhbGci.eyJzdWIiOjF9.abc-DEF"],
])("finds the private part of %s", (text, found) => {
  expect(matches(text)).toEqual([[1, found]]);
});
it.each([
  "Order 1234567890 shipped on 2026-12-25 at 10-30", "pi is 3.14159265358979323", "4111 1111 1111 1112", "2341 2341 2347",
  "a password is required", "the password is not stored", "max_tokens = 200", "secretary: Asha", "task-" + long, "https://example.org:8080/a@b",
  "ABCXE1234F", "version 1.2.3-4", "commit 9876543210ab", "Room 101, 5 people, 20000 rupees", "1735113600000",
])("leaves ordinary text alone: %s", text => {
  expect(matches(text)).toEqual([]);
});
