import type { ReactNode } from "react";
import { motion } from "motion/react";
import { useLocation } from "react-router-dom";
import { dur, ease } from "@/design/motion";
export const PageTransition = ({ children }: { children: ReactNode }) => {
  const { pathname } = useLocation();
  return <motion.div key={pathname} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: dur.page, ease }}>{children}</motion.div>;
};
