import { api } from "@/services/adapters";
/** Read at call time so UI follows the active adapter (and tests can switch it). */
export const isDemoMode = () => api.mode === "demo";
/** Pick wording by mode: `modeText("Start demo scan", "Start security scan")`. */
export const modeText = (demo: string, real: string) => (isDemoMode() ? demo : real);
