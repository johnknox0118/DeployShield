import type { ReactNode } from "react";
import { motion } from "motion/react";
import { fadeUp, stagger } from "@/design/motion";
export const Stagger = ({ children, className }: { children: ReactNode; className?: string }) => <motion.div className={className} variants={stagger} initial="hidden" animate="show">{children}</motion.div>;
export const StaggerItem = ({ children, className }: { children: ReactNode; className?: string }) => <motion.div className={className} variants={fadeUp}>{children}</motion.div>;
