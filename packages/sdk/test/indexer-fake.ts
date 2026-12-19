import { servedLog, type ServedEvent, type VaultLog } from "../src/events.js";
import { encodeEnvelope, encodeRecords } from "../src/records.js";

/**
 * An indexer's answers to one request, from the events it serves (as /events gives them) and its head and tip: the
 * binary records (/v2/epochs, /v2/tail, records.ts) and /events alike. `manifest` replaces the one with no sealed epoch;
 * `files` serves its epoch files by name.
 */
export function indexerAnswer(
  url: string,
  served: { events: ServedEvent[]; head: string; tip?: Record<string, unknown> },
  opts: { manifest?: Record<string, unknown>; files?: Map<string, Uint8Array> } = {},
): Response {
  const u = new URL(url);
  if (u.pathname === "/v2/epochs") {
    const none = { epochNotes: 65_536, epochs: [], openFrom: "0", openFirstNote: 0, confirmed: String(BigInt(served.head) - 1n) };
    return Response.json(opts.manifest ?? none);
  }
  if (u.pathname.startsWith("/v2/epoch/")) {
    const file = opts.files?.get(u.pathname.slice("/v2/epoch/".length));
    return file ? new Response(file as Uint8Array<ArrayBuffer>, { headers: { "content-type": "application/octet-stream" } }) : new Response("{}", { status: 404 });
  }
  if (u.pathname === "/v2/tail") {
    const from = BigInt(u.searchParams.get("from") ?? "0");
    const through = served.tip ? BigInt(String(served.tip.block)) : BigInt(served.head) - 1n;
    const logs: VaultLog[] = served.events.map(servedLog).filter((l) => l.blockNumber >= from && l.blockNumber <= through);
    const body = encodeEnvelope({ head: served.head, ...(served.tip && { tip: served.tip }) }, encodeRecords(logs, from, through < from ? from - 1n : through));
    return new Response(body as Uint8Array<ArrayBuffer>, { headers: { "content-type": "application/octet-stream" } });
  }
  if (u.pathname === "/events") {
    const from = BigInt(u.searchParams.get("from") ?? "0");
    return Response.json({ events: served.events.filter((e) => BigInt(e.block) >= from), next: null, head: served.head, ...(served.tip && { tip: served.tip }) });
  }
  return new Response("{}", { status: 404 });
}

