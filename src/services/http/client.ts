/**
 * HTTP helper for the Spring Boot backend.
 *
 * Authentication model (preferred): HttpOnly + Secure + SameSite cookie (session or cookie-held token).
 * Requests use `credentials: "include"`; tokens are NEVER stored in localStorage/sessionStorage.
 *
 * CSRF: cookie-authenticated, state-changing requests (POST/PUT/PATCH/DELETE) require CSRF protection on the
 * backend. If Spring issues the default readable `XSRF-TOKEN` cookie (CookieCsrfTokenRepository.withHttpOnlyFalse),
 * this helper echoes it in the `X-XSRF-TOKEN` header. The backend must configure CSRF/CORS accordingly.
 */
const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "/api/v1";

/** Shape of the Spring Boot error DTO: { code, message, fieldErrors } */
export interface ApiErrorBody { code?: string; message?: string; fieldErrors?: Record<string, string> }

export class ApiError extends Error {
  constructor(public status: number, message: string, public code?: string, public fieldErrors?: Record<string, string>, public details?: unknown) { super(message); this.name = "ApiError"; }
}

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  const m = document.cookie.split("; ").find((c) => c.startsWith(`${name}=`));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : undefined;
}

/** Never surfaces stack traces or raw bodies: only string `message`/`code` and string-valued fieldErrors are kept. */
async function toApiError(res: Response): Promise<ApiError> {
  const fallback = `${res.status} ${res.statusText}`.trim();
  try {
    const body = (await res.json()) as unknown;
    if (body && typeof body === "object") {
      const b = body as Record<string, unknown>;
      const message = typeof b.message === "string" && b.message.trim() ? b.message.slice(0, 300) : fallback;
      const code = typeof b.code === "string" ? b.code.slice(0, 80) : undefined;
      let fieldErrors: Record<string, string> | undefined;
      if (b.fieldErrors && typeof b.fieldErrors === "object") {
        fieldErrors = Object.fromEntries(Object.entries(b.fieldErrors as Record<string, unknown>).filter(([, v]) => typeof v === "string").map(([k, v]) => [k, (v as string).slice(0, 200)]));
      }
      return new ApiError(res.status, message, code, fieldErrors, fieldErrors);
    }
  } catch { /* body is not JSON: fall back to status line */ }
  return new ApiError(res.status, fallback);
}

export async function http<R>(path: string, init: RequestInit = {}): Promise<R> {
  const headers = new Headers(init.headers);
  const isForm = typeof FormData !== "undefined" && init.body instanceof FormData;
  headers.set("Accept", "application/json");
  // JSON bodies get a JSON content type. FormData must NOT: the browser sets multipart/form-data with its boundary.
  if (isForm) headers.delete("Content-Type");
  else if (init.body !== undefined && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const method = (init.method ?? "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) { const t = readCookie("XSRF-TOKEN"); if (t) headers.set("X-XSRF-TOKEN", t); }
  const res = await fetch(`${BASE}${path}`, { ...init, headers, credentials: "include" });
  if (!res.ok) throw await toApiError(res);
  if (res.status === 204) return undefined as R;
  const text = await res.text();
  try { return (text ? JSON.parse(text) : undefined) as R; } catch { throw new ApiError(res.status, "The server returned an unreadable response."); }
}

export async function httpPaged<R>(path: string, init: RequestInit = {}): Promise<{ items: R[]; totalCount: number }> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  const res = await fetch(`${BASE}${path}`, { ...init, headers, credentials: "include" });
  if (!res.ok) throw await toApiError(res);
  const totalHeader = res.headers.get("X-Total-Count");
  const text = await res.text();
  let items: R[] = [];
  try { items = text ? (JSON.parse(text) as R[]) : []; } catch { throw new ApiError(res.status, "The server returned an unreadable response."); }
  const parsedTotal = totalHeader ? Number.parseInt(totalHeader, 10) : items.length;
  return { items, totalCount: Number.isFinite(parsedTotal) ? parsedTotal : items.length };
}

export async function httpDownload(path: string, fallbackFilename: string): Promise<{ blob: Blob; filename: string }> {
  const res = await fetch(`${BASE}${path}`, { method: "GET", credentials: "include" });
  if (!res.ok) throw await toApiError(res);
  const disp = res.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^"]+)"?/i.exec(disp);
  const filename = match?.[1] ?? fallbackFilename;
  return { blob: await res.blob(), filename };
}
