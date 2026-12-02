import { useEffect, type RefObject } from "react";
const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
/**
 * While `active`: moves focus into `ref`, traps Tab / Shift+Tab inside it, closes on Escape, marks the rest of the
 * page `inert` (keyboard and AT cannot reach it) and restores focus to the previously focused element on close.
 */
export function useFocusTrap(ref: RefObject<HTMLElement>, active: boolean, onClose: () => void) {
  useEffect(() => {
    const root = ref.current; if (!active || !root) return;
    const prev = document.activeElement as HTMLElement | null;
    const first = root.querySelector<HTMLElement>(FOCUSABLE); (first ?? root).focus();
    // Make everything outside the overlay inert (siblings along the path to <body>).
    const inerted: HTMLElement[] = []; let node: HTMLElement | null = root;
    while (node && node !== document.body) { const parent: HTMLElement | null = node.parentElement; parent?.childNodes.forEach((c) => { if (c !== node && c instanceof HTMLElement && !c.hasAttribute("inert")) { c.setAttribute("inert", ""); inerted.push(c); } }); node = parent; }
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.stopPropagation(); onClose(); return; }
      if (e.key !== "Tab") return;
      const items = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE)).filter((el) => !el.closest("[hidden],[inert]") && getComputedStyle(el).visibility !== "hidden" && getComputedStyle(el).display !== "none");
      if (!items.length) { e.preventDefault(); root.focus(); return; }
      const a = items[0], z = items[items.length - 1], cur = document.activeElement;
      if (e.shiftKey && (cur === a || cur === root)) { e.preventDefault(); z.focus(); } else if (!e.shiftKey && cur === z) { e.preventDefault(); a.focus(); }
    };
    document.addEventListener("keydown", key);
    return () => { document.removeEventListener("keydown", key); inerted.forEach((c) => c.removeAttribute("inert")); prev?.focus?.(); };
  }, [active, ref, onClose]);
}
