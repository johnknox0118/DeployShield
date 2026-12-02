import type { ReactNode, HTMLAttributes } from "react";
import { cx } from "@/components/ui/cx";
type P = HTMLAttributes<HTMLElement> & { children: ReactNode; hover?: boolean };
/** Standard glass card — summaries and widgets, not long evidence text. */
export const GlassCard = ({ children, className, hover, ...r }: P) => <section {...r} className={cx("glass rounded-ds p-4", hover && "glass-hover", className)}>{children}</section>;
/** Stronger-opacity panel for dense/readable content (tables, code, evidence). */
export const GlassPanel = ({ children, className, ...r }: P) => <section {...r} className={cx("glass-strong rounded-ds p-4", className)}>{children}</section>;
export const GlassToolbar = ({ children, className, ...r }: P) => <div {...r} className={cx("glass flex flex-wrap items-center gap-2 rounded-xl px-3 py-2", className)}>{children}</div>;
export const GlassHeader = ({ children, className, ...r }: P) => <header {...r} className={cx("glass-strong border-b border-line", className)}>{children}</header>;
export const GlassSidebar = ({ children, className, ...r }: P) => <aside {...r} className={cx("glass-strong border-r border-line", className)}>{children}</aside>;
export const GlassPopover = ({ children, className, ...r }: P) => <div {...r} className={cx("glass-strong rounded-xl p-2 shadow-xl", className)}>{children}</div>;
