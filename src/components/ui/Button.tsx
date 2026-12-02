import type { ButtonHTMLAttributes } from "react";
import { cx } from "./cx";
export function Button({ variant = "default", className, ...r }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "default" | "primary" | "danger" }) {
  return <button {...r} className={cx("btn", variant === "primary" && "btn-primary", variant === "danger" && "btn-danger", className)} />;
}
