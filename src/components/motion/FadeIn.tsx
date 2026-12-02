import type { ReactNode } from "react";
import { motion } from "motion/react";
import { fadeUp } from "@/design/motion";
export function FadeIn({ children, className, delay = 0 }: { children: ReactNode; className?: string; delay?: number }) {
  return <motion.div className={className} variants={fadeUp} initial="hidden" animate="show" transition={{ delay }}>{children}</motion.div>;
}
