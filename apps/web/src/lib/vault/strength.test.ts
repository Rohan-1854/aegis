import { expect, it } from "vitest";
import { generatePassword } from "./generator";
import { strength } from "./strength";

it.each(["", "Password@123", "P@ssw0rd2025!", "Rohan@1998", "India@2026", "Welcome@12345", "qwerty12345!", "Admin@123456", "iloveyou2020",
  "9876543210", "abcdefghijklmnop", "123456789012", "aaaaaaaaaaaaaaaa", "abababababab", "Sachin@10dulkar", "Meenakshi@1985", "Tiger#Lamp#22",
  "Jaimatadi@786", "Asdfgh@12345", "KUMAR_2001!!", "MeenaKapoor1"])("calls %s weak", pw => {
  expect(strength(pw).label).toBe("Weak");
});
it("credits random passwords and long passphrases", () => {
  expect(strength("xK9#mQ2$vL7p").label).toBe("Strong");
  expect(strength("tiger-lamp-orbit-seven-quiet").label).toBe("Strong");
  expect(strength("correct horse battery staple").label).toBe("Okay");
});
it("does not mark down passwords from our own generator", () => {
  const bad: string[] = [];
  for (let i = 0; i < 3000; i++) {
    const pw = generatePassword({ length: 20, symbols: i % 2 === 0 });
    // About 1 in 1,000 happens to look like a word and shows "Okay" (200,000 tried, none "Weak").
    if (strength(pw).label === "Weak") bad.push(pw);
  }
  expect(bad).toEqual([]);
});
it("handles long and unusual input quickly", () => {
  const t = performance.now();
  for (const unit of ["a", "ab", "1", "pass", "🌱", "qwerty", "Zz9!"]) strength(unit.repeat(5000));
  expect(performance.now() - t).toBeLessThan(2000);
});
