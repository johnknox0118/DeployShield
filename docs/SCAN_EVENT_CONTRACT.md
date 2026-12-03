# Scan Event Streaming Contract (SSE)

Endpoint: `GET /api/v1/scans/{scanId}/events` (`text/event-stream`, HttpOnly session cookie auth).

## Event Envelope

Default `message` event carrying JSON `ScanEventDto`:

```json
{
  "scanId": "uuid",
  "timestamp": "2026-12-03T04:30:00Z",
  "type": "STAGE_STARTED",
  "stage": "Trivy filesystem scan",
  "progress": 55,
  "message": "Running offline Trivy scan (misconfig, secret, vuln)."
}
```

## Event Types & Replay

- `type`: `SCAN_STARTED | STAGE_STARTED | STAGE_PROGRESS | FINDING_DISCOVERED | STAGE_COMPLETED | SCAN_COMPLETED | SCAN_FAILED | SCAN_CANCELLED`.
- Every persisted event in PostgreSQL `scan_events` carries a monotonic `sequence_num` sent as the SSE `id:` frame header.
- Supporting `Last-Event-ID` header (or `?lastEventId=`) replays missed events in strict sequence order after reconnect.
- Periodic `: keepalive` comment heartbeats every `15s` keep active proxies open.
- Streams close cleanly after delivering any terminal event (`SCAN_COMPLETED`, `SCAN_FAILED`, `SCAN_CANCELLED`).
- Cross-organization `scanId` queries return `404` and record `SCAN_ACCESS_DENIED` in `audit_events`.
