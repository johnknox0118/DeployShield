import { useId, useRef, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";
import { drawer } from "@/design/motion";
import { useFocusTrap } from "@/hooks/useFocusTrap";

function DrawerPanel({ onClose, title, children }: { onClose: () => void; title: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null); const titleId = useId();
  useFocusTrap(ref, true, onClose);
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <motion.div className="absolute inset-0 bg-black/55" onClick={onClose} aria-hidden initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} />
      <motion.div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={titleId} {...drawer} className="glass-strong relative h-full w-full max-w-[540px] overflow-y-auto border-l border-line p-5">
        <div className="mb-4 flex items-start justify-between gap-3"><h2 id={titleId} className="text-[18px] font-semibold">{title}</h2><button className="btn h-8 px-2" aria-label="Close panel" onClick={onClose}><X size={16} /></button></div>
        {children}
      </motion.div>
    </div>
  );
}
/** Slide-in drawer: focus trap, Escape, inert background, focus restore, labelled by its heading. */
export function Drawer({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: ReactNode }) {
  return <AnimatePresence>{open && <DrawerPanel onClose={onClose} title={title}>{children}</DrawerPanel>}</AnimatePresence>;
}
