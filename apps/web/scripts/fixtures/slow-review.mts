// Deliberately quadratic detector, used only by the timing harness self-test to prove that a
// stalled case is detected and killed. Never imported by the app.
export const INPUT_LIMIT = 16384;
export function review(text: string) {
  let n = 0;
  // ~6.7e9 steps on the 16k-unit case: far past any watchdog on any machine.
  for (let r = 0; r < 50; r++)
    for (let i = 0; i < text.length; i++) for (let j = i; j < text.length; j++) if (text[j] === "@") n++;
  return { findings: new Array(Math.min(n, 0)) };
}
