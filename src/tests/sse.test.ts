import { openScanEvents } from "@/services/sse/sseClient";
import { http, ApiError } from "@/services/http/client";
import type { ScanEvent } from "@/types";

class FakeES { static CLOSED = 2; static last: FakeES; readyState = 1; closed = false; onmessage: ((m: { data: string }) => void) | null = null; onerror: (() => void) | null = null; constructor(public url: string, public opts: unknown) { FakeES.last = this; } close() { this.closed = true; this.readyState = 2; } }
beforeEach(() => vi.stubGlobal("EventSource", FakeES));
afterEach(() => vi.unstubAllGlobals());

describe("SSE client", () => {
  it("uses cookie credentials and encodes the scan id", () => { openScanEvents("a/b", () => {}); expect(FakeES.last.url).toMatch(/\/scans\/a%2Fb\/events$/); expect(FakeES.last.opts).toEqual({ withCredentials: true }); });
  it("delivers valid events, ignores malformed/unknown ones", () => {
    const got: ScanEvent[] = []; openScanEvents("s1", (e) => got.push(e)); const es = FakeES.last;
    es.onmessage!({ data: "not json" }); es.onmessage!({ data: JSON.stringify({ type: "EVIL", message: "<img onerror=x>" }) }); es.onmessage!({ data: "null" });
    es.onmessage!({ data: JSON.stringify({ scanId: "s1", timestamp: "t", type: "STAGE_STARTED", stage: "Scan" }) });
    expect(got.map((e) => e.type)).toEqual(["STAGE_STARTED"]); expect(es.closed).toBe(false);
  });
  it("closes itself on a terminal event so the browser does not reconnect", () => {
    const got: ScanEvent[] = []; openScanEvents("s1", (e) => got.push(e)); FakeES.last.onmessage!({ data: JSON.stringify({ scanId: "s1", timestamp: "t", type: "SCAN_COMPLETED" }) });
    expect(got).toHaveLength(1); expect(FakeES.last.closed).toBe(true);
  });
  it("reports a closed stream through onError", () => { const onErr = vi.fn(); openScanEvents("s1", () => {}, onErr); FakeES.last.readyState = FakeES.CLOSED; FakeES.last.onerror!(); expect(onErr).toHaveBeenCalled(); });
});

describe("http: malformed success body", () => {
  it("raises a clean ApiError instead of leaking a SyntaxError", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("<html>oops", { status: 200 })));
    const e = await http("/x").catch((x) => x); expect(e).toBeInstanceOf(ApiError); expect((e as ApiError).message).toMatch(/unreadable/);
  });
  it("sends the CSRF header on state-changing requests when the cookie exists", async () => {
    document.cookie = "XSRF-TOKEN=abc123"; const f = vi.fn(async () => new Response(null, { status: 204 })); vi.stubGlobal("fetch", f);
    await http("/x", { method: "POST", body: "{}" }); await http("/y");
    const [, post] = f.mock.calls[0] as unknown as [string, RequestInit]; const [, get] = f.mock.calls[1] as unknown as [string, RequestInit];
    expect(new Headers(post.headers).get("X-XSRF-TOKEN")).toBe("abc123"); expect(new Headers(get.headers).has("X-XSRF-TOKEN")).toBe(false);
    document.cookie = "XSRF-TOKEN=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
  });
});
