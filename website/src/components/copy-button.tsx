"use client";

import { type MouseEvent, useEffect, useRef, useState } from "react";
import { type CopyState, copyText } from "@/lib/copy-text";

const TEXT: Record<CopyState, string> = { idle: "Copy", copied: "Copied", failed: "Failed" };

const ANNOUNCEMENT: Record<CopyState, string> = {
  idle: "",
  copied: "Copied to clipboard.",
  failed: "Copy failed. Select the text and copy it by hand.",
};

// Copies the text of the <pre> in the same .code block.
export function CopyButton({ label, onCopied }: { label: string; onCopied?: () => void }) {
  const [state, setState] = useState<CopyState>("idle");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => () => clearTimeout(timer.current), []);

  const onClick = async (e: MouseEvent<HTMLButtonElement>) => {
    const text = e.currentTarget.closest(".code")?.querySelector("pre")?.textContent;
    if (!text) return;
    clearTimeout(timer.current);
    setState("idle");
    const result = await copyText(text);
    setState(result);
    if (result === "copied") onCopied?.();
    timer.current = setTimeout(() => setState("idle"), 3000);
  };

  return (
    <>
      <button type="button" className="copy" aria-label={`Copy ${label}`} onClick={onClick}>
        {TEXT[state]}
      </button>
      <span className="sr" role="status">
        {ANNOUNCEMENT[state]}
      </span>
    </>
  );
}
