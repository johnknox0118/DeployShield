import type { ScanEvent } from "@/types";
const TERMINAL = new Set(["SCAN_COMPLETED", "SCAN_FAILED", "SCAN_CANCELLED"]);
const TYPES = new Set(["SCAN_STARTED", "STAGE_STARTED", "STAGE_PROGRESS", "FINDING_DISCOVERED", "STAGE_COMPLETED", ...TERMINAL]);
/**
 * Real SSE client for GET /api/v1/scans/:id/events (used by SpringDeployShieldApi).
 * - Cookie auth (withCredentials). The backend sends each ScanEvent as JSON in the default `message` event.
 * - Closes itself on a terminal event so the browser's automatic reconnect does not replay a finished scan.
 * - Malformed or unknown events are ignored; they are never rendered as HTML.
 */
export function openScanEvents(scanId: string, onEvent: (e: ScanEvent) => void, onError?: () => void, base = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "/api/v1") {
  const es = new EventSource(`${base}/scans/${encodeURIComponent(scanId)}/events`, { withCredentials: true });
  es.onmessage = (m) => {
    let e: unknown; try { e = JSON.parse(m.data); } catch { return; }
    if (!e || typeof e !== "object" || typeof (e as ScanEvent).type !== "string" || !TYPES.has((e as ScanEvent).type)) return;
    onEvent(e as ScanEvent); if (TERMINAL.has((e as ScanEvent).type)) es.close();
  };
  es.onerror = () => { if (es.readyState === EventSource.CLOSED) onError?.(); };
  return { close: () => es.close(), label: "Live SSE" };
}
