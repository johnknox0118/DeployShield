import { type ReactNode } from "react";
import { cx } from "./cx";

export const Card = ({ children, className }: { children: ReactNode; className?: string }) => <section className={cx("card p-4", className)}>{children}</section>;
