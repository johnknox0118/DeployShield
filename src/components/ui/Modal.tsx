import { useId, useRef, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";
import { modal } from "@/design/motion";
import { useFocusTrap } from "@/hooks/useFocusTrap";

function ModalPanel({ onClose, title, children }: { onClose: () => void; title: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null); const titleId = useId();
  useFocusTrap(ref, true, onClose);
  return (
    <div className="fixed inset-0 z-50 grid place-items-center p-4">
      <motion.div className="absolute inset-0 bg-black/55" onClick={onClose} aria-hidden initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} />
      <motion.div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={titleId} {...modal} className="glass-strong relative w-full max-w-lg rounded-ds p-5">
        <div className="mb-3 flex justify-between"><h2 id={titleId} className="text-[18px] font-semibold">{title}</h2><button className="btn h-8 px-2" aria-label="Close dialog" onClick={onClose}><X size={16} /></button></div>
        {children}
      </motion.div>
    </div>
  );
}
export function Modal({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: ReactNode }) {
  return <AnimatePresence>{open && <ModalPanel onClose={onClose} title={title}>{children}</ModalPanel>}</AnimatePresence>;
}
