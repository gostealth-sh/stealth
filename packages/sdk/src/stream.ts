import { parseTip, servedLog, type IndexerTip, type ServedEvent, type VaultLog } from "./events.js";

/**
 * The indexer's stream (GET /v2/stream, Server-Sent Events): new blocks as soon as the indexer reads them, reorganised
 * blocks, config changes and stats. The same for every listener: connecting names nothing, and what a client does with
 * a block never goes back to the indexer. Read over fetch, so it runs in a page, a worker and Node alike.
 */

/** A `block` message: the vault's events of blocks `from` to `to`, and the indexer's tip after them. */
export interface StreamBlock {
  from: bigint;
  to: bigint;
  logs: VaultLog[];
  tip: IndexerTip;
}

export interface StreamHandlers {
  block?(b: StreamBlock): void;
  /** Blocks from `fromBlock` on changed since they were sent: what a client holds from there is dropped. */
  reorg?(fromBlock: bigint, tip?: IndexerTip): void;
  /** The text of GET /v2/config, when a setting changed. */
  config?(json: string): void;
  /** The text of GET /stats, at each read. */
  stats?(json: string): void;
  ping?(tip?: IndexerTip): void;
  /** The stream is open. */
  open?(): void;
}

/** One message's event and data, from an SSE text stream. */
export function parseSse(onMessage: (event: string, data: string) => void): (chunk: string) => void {
  let buffer = "";
  return (chunk) => {
    buffer += chunk.replace(/\r\n?/g, "\n");
    for (let end = buffer.indexOf("\n\n"); end >= 0; end = buffer.indexOf("\n\n")) {
      const block = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      let event = "message";
      const data: string[] = [];
      for (const line of block.split("\n")) {
        if (line.startsWith(":")) continue;
        const i = line.indexOf(":");
        const field = i < 0 ? line : line.slice(0, i);
        const value = i < 0 ? "" : line.slice(i + 1).replace(/^ /, "");
        if (field === "event") event = value;
        else if (field === "data") data.push(value);
      }
      if (data.length) onMessage(event, data.join("\n"));
    }
  };
}

/** Calls the handler a message names; a message that does not parse is skipped. */
function dispatch(h: StreamHandlers, event: string, data: string) {
  try {
    if (event === "stats") return h.stats?.(data);
    if (event === "config") return h.config?.(data);
    const d = JSON.parse(data) as { from?: string; to?: string; events?: ServedEvent[]; tip?: unknown; fromBlock?: string };
    if (event === "block") {
      const tip = parseTip(d.tip);
      if (!tip || d.from === undefined || d.to === undefined || !Array.isArray(d.events)) return;
      return h.block?.({ from: BigInt(d.from), to: BigInt(d.to), logs: d.events.map(servedLog), tip });
    }
    if (event === "reorg" && d.fromBlock !== undefined) return h.reorg?.(BigInt(d.fromBlock), parseTip(d.tip));
    if (event === "ping") return h.ping?.(parseTip(d.tip));
  } catch {
    // A message this client cannot read: the next refresh reads /events instead.
  }
}

/**
 * Reads `${url}/v2/stream` until `signal` aborts it, the server ends it, or it fails; resolves then (rejects on a
 * failure). The caller reconnects, or polls, as it sees fit.
 */
export async function readStream(url: string, h: StreamHandlers, signal: AbortSignal): Promise<void> {
  const res = await fetch(`${url.replace(/\/$/, "")}/v2/stream`, { headers: { accept: "text/event-stream" }, signal });
  if (!res.ok || !res.body) throw new Error(`indexer stream: HTTP ${res.status}`);
  h.open?.();
  const feed = parseSse((event, data) => dispatch(h, event, data));
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      feed(value);
    }
  } finally {
    reader.releaseLock();
  }
}

/**
 * One stream per indexer for everything on a page that listens to it (a wallet following its notes, the stats on
 * screen), reconnecting with growing waits while anyone listens. `connected` says whether it is open now: a listener
 * polls instead while it is not.
 */
export class IndexerStream {
  private static readonly hubs = new Map<string, IndexerStream>();
  private readonly listeners = new Set<StreamHandlers>();
  private abort?: AbortController;
  private delay = 1000;
  connected = false;
  /** When a message last came in, Unix milliseconds. */
  lastMessageAt = 0;

  private constructor(readonly url: string) {}

  /** The page's stream of `url`, shared. */
  static of(url: string): IndexerStream {
    const key = url.replace(/\/$/, "");
    let s = IndexerStream.hubs.get(key);
    if (!s) {
      s = new IndexerStream(key);
      IndexerStream.hubs.set(key, s);
    }
    return s;
  }

  /** Listens until the returned function is called; the stream opens with the first listener and closes after the last. */
  listen(h: StreamHandlers): () => void {
    this.listeners.add(h);
    if (this.listeners.size === 1) this.run();
    else if (this.connected) h.open?.();
    return () => {
      this.listeners.delete(h);
      if (this.listeners.size === 0) {
        this.abort?.abort();
        this.abort = undefined;
        this.connected = false;
      }
    };
  }

  private each<K extends keyof StreamHandlers>(k: K, ...args: Parameters<NonNullable<StreamHandlers[K]>>) {
    for (const h of [...this.listeners]) {
      try {
        (h[k] as ((...a: unknown[]) => void) | undefined)?.(...args);
      } catch {
        // One listener's failure is its own.
      }
    }
  }

  private run() {
    const abort = new AbortController();
    this.abort = abort;
    const seen = () => {
      this.lastMessageAt = Date.now();
    };
    const fan: StreamHandlers = {
      open: () => {
        this.connected = true;
        this.delay = 1000;
        seen();
        this.each("open");
      },
      block: (b) => (seen(), this.each("block", b)),
      reorg: (f, t) => (seen(), this.each("reorg", f, t)),
      config: (j) => (seen(), this.each("config", j)),
      stats: (j) => (seen(), this.each("stats", j)),
      ping: (t) => (seen(), this.each("ping", t)),
    };
    readStream(this.url, fan, abort.signal)
      .catch(() => undefined)
      .finally(() => {
        this.connected = false;
        if (abort.signal.aborted || this.abort !== abort) return;
        // Dropped or refused: again later, waiting longer each time, while anyone listens.
        const wait = this.delay;
        this.delay = Math.min(this.delay * 2, 60_000);
        setTimeout(() => {
          if (this.abort === abort && this.listeners.size > 0) this.run();
        }, wait);
      });
  }
}
