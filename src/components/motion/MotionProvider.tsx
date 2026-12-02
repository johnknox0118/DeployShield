import type { ReactNode } from "react";
import { MotionConfig } from "motion/react";
/** Honors the OS reduced-motion preference for every animated component. */
export const MotionProvider = ({ children }: { children: ReactNode }) => <MotionConfig reducedMotion="user">{children}</MotionConfig>;
