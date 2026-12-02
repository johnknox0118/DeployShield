import type { DeployShieldApi } from "./api";
import { MockDeployShieldApi } from "@/mocks/mockApi";
import { SpringDeployShieldApi } from "./springApi";

/** The ONLY place that chooses an implementation. Set VITE_USE_BACKEND=true to use Spring. */
export const api: DeployShieldApi = import.meta.env.VITE_USE_BACKEND === "true" ? SpringDeployShieldApi : MockDeployShieldApi;
export type { DeployShieldApi };
