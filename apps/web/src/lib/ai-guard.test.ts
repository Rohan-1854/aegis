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
  expect(matches("_"+key+"=skip\n"+key.toUpperCase()+"\t:\tvalue")).toEqual([[2,"value"]]);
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
