export type CopyState = "idle" | "copied" | "failed";

// The `$` in front of a shell example marks a prompt, it isn't part of the
// command, so it never reaches the clipboard.
export function stripPrompt(text: string): string {
  return text.replace(/^\$ /gmu, "");
}

// Resolves to "copied" only after the clipboard write itself succeeds. A missing
// clipboard (plain HTTP, old browsers) and a refused write both report "failed".
export async function copyText(
  text: string,
  clipboard: Pick<Clipboard, "writeText"> | undefined = globalThis.navigator?.clipboard,
): Promise<Exclude<CopyState, "idle">> {
  try {
    if (!clipboard) return "failed";
    await clipboard.writeText(stripPrompt(text));
    return "copied";
  } catch {
    return "failed";
  }
}
