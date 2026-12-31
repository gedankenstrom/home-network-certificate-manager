export type ExternalSummary = {
  enabled: boolean; total: number; active: number; inactive: number;
  serve: number; funnel: number; issues: number;
};

export function isExternalSummary(value: unknown): value is ExternalSummary {
  if (!value || typeof value !== "object") return false;
  const data = value as Record<string, unknown>;
  const counts = ["total", "active", "inactive", "serve", "funnel", "issues"] as const;
  if (typeof data.enabled !== "boolean" ||
      !counts.every(key => typeof data[key] === "number" && Number.isSafeInteger(data[key]) && (data[key] as number) >= 0)) return false;
  const summary = data as ExternalSummary;
  return summary.active + summary.inactive === summary.total &&
    summary.serve + summary.funnel <= summary.total &&
    summary.active <= summary.serve + summary.funnel && summary.issues <= summary.total;
}
