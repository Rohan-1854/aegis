let clearTimer: ReturnType<typeof setTimeout> | undefined;

/** Copy a secret and clear the clipboard after `seconds`, if it still holds our value. */
export async function copySecret(value: string, seconds = 30): Promise<void> {
  await navigator.clipboard.writeText(value);
  clearTimeout(clearTimer);
  clearTimer = setTimeout(async () => {
    try {
      // Only clear if the user hasn't copied something else since.
      if ((await navigator.clipboard.readText()) === value) await navigator.clipboard.writeText("");
    } catch {
      // Reading the clipboard needs focus/permission; if denied, we can't safely check.
    }
  }, seconds * 1000);
}
