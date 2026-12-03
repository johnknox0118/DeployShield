import type { Role } from "@/types";
export type Permission = "project:create" | "scan:start" | "finding:manage" | "remediation:create" | "remediation:approve" | "policy:manage" | "report:create" | "admin:view";
const dev: Permission[] = ["project:create", "scan:start", "remediation:create"];
const analyst: Permission[] = [...dev, "finding:manage", "policy:manage", "report:create"];
export const ROLE_PERMISSIONS: Record<Role, Permission[]> = {
  Developer: dev,
  "Security Analyst": analyst,
  Reviewer: ["finding:manage", "remediation:approve"],
  Administrator: [...analyst, "remediation:approve", "admin:view"],
};
export const can = (role: Role | undefined, p: Permission) => !!role && ROLE_PERMISSIONS[role].includes(p);
// NOTE: UX only. The backend must enforce authorization.
