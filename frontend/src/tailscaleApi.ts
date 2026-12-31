import { apiFetch } from "./api";

async function readResponse<T>(response: Response): Promise<T> {
  const result = await response.json() as { error?: string; detail?: string };
  if (!response.ok || result.error) {
    throw new Error(result.error || result.detail || "Anfrage fehlgeschlagen.");
  }
  return result as T;
}

export async function tailscaleStatus<T>(): Promise<T> {
  return readResponse<T>(await apiFetch("/api/tailscale/status", { cache: "no-store" }));
}

export async function tailscaleAction<T = Record<string, unknown>>(
  action: string, fields: Record<string, unknown> = {}, signal?: AbortSignal,
): Promise<T> {
  return readResponse<T>(await apiFetch("/api/tailscale/action", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...fields, action }), signal,
  }));
}
