// How long the SDK waits for the services it asks (the indexer, the deposit service, Relay, the perps service,
// Hyperliquid) before it gives up on one that took the request and never answers.

/**
 * In milliseconds: `request` for an API call, `file` for a sealed epoch or a key snapshot, which can be large. An app
 * may change them.
 */
export const FETCH_TIMEOUTS = { request: 30_000, file: 120_000 };

/** A signal that aborts after `FETCH_TIMEOUTS[kind]`, or when `signal` does. */
export function fetchSignal(kind: keyof typeof FETCH_TIMEOUTS = "request", signal?: AbortSignal | null): AbortSignal {
  const timeout = AbortSignal.timeout(FETCH_TIMEOUTS[kind]);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}
