export type HttpsCheck = { reachable: boolean; http_status?: number; expires?: string; reason?: "dns" | "tls" | "connection" };
export type Readiness = { phase: "checking" | "ready" | "timeout"; elapsed: number; result?: HttpsCheck };

export const HTTPS_WAIT_MS = 180_000;
export const HTTPS_RETRY_MS = 5_000;

// A successful TLS connection with a server error is still worth retrying.
export function isHttpsReady(check: HttpsCheck): boolean {
  return check.reachable && typeof check.http_status === "number" && check.http_status < 500;
}

export async function waitForHttps(
  check: (signal: AbortSignal) => Promise<HttpsCheck>,
  update: (state: Readiness) => void,
  signal: AbortSignal,
  options: { now?: () => number; sleep?: (ms: number, signal: AbortSignal) => Promise<void>; limit?: number } = {},
): Promise<void> {
  const now = options.now ?? Date.now;
  const sleep = options.sleep ?? ((ms, s) => new Promise<void>((resolve, reject) => {
    if (s.aborted) { reject(new Error("Abgebrochen")); return; }
    const timer = setTimeout(() => { s.removeEventListener("abort", abort); resolve(); }, ms);
    function abort() { clearTimeout(timer); reject(new Error("Abgebrochen")); }
    s.addEventListener("abort", abort, { once: true });
  }));
  const start = now();
  const limit = options.limit ?? HTTPS_WAIT_MS;
  let last: HttpsCheck | undefined;
  while (!signal.aborted && now() - start < limit) {
    update({ phase: "checking", elapsed: now() - start, result: last });
    let result: HttpsCheck = { reachable: false };
    try { result = await check(signal); } catch { /* Retry temporary connection failures. */ }
    if (signal.aborted) return;
    last = result;
    if (isHttpsReady(result)) {
      update({ phase: "ready", elapsed: now() - start, result });
      return;
    }
    const remaining = limit - (now() - start);
    if (remaining <= 0) break;
    try { await sleep(Math.min(HTTPS_RETRY_MS, remaining), signal); } catch { return; }
  }
  if (!signal.aborted) update({ phase: "timeout", elapsed: now() - start, result: last });
}
