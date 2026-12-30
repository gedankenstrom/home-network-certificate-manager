// Browser storage contains public inputs and navigation only. It never grants approval.
import type { WizardMode } from "./CaRenewalWizard";
import type { Purpose, OfflineOS } from "./OfflineCaGuide";

export type WizardProgress = {
  version: 1; mode: WizardMode; purpose?: Purpose; step: number; offlineStep: number;
  operation: string; source: "csr" | "manual"; manualPart: "root" | "intermediate";
  root: string; intermediate: string; csr: string; issuanceId: string; planHash?: string; baselineOpen?: boolean;
  preparing?: boolean; fixedRenewal?: boolean;
  previous?: { root: string; intermediate: string };
  proposed?: { root: string; intermediate: string };
  platform?: OfflineOS;
};
const key = "hnc-ca-renewal-v1";
export const digest = (s: unknown): s is string => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
export type HostExecution = { phase: string; plan_sha256?: string };
export const isRunningPhase = (phase?: string) =>
  ["preparing", "ready", "switching", "renewing", "verifying", "recovering"].includes(phase ?? "");
export function wizardRecovery(saved: WizardProgress | null, host: HostExecution | null):
  "none" | "draft" | "unknown" | "unconfirmed" | "running" | "finished" {
  if (!saved || saved.mode === "check") return "none";
  if (saved.step < 5 || saved.mode === "import") return "draft";
  if (!host || host.phase === "unavailable") return "unknown";
  if (!digest(saved.planHash) || host.plan_sha256 !== saved.planHash) return "unconfirmed";
  if (isRunningPhase(host.phase)) return "running";
  if (["completed", "recovered", "failed"].includes(host.phase)) return "finished";
  return "unconfirmed";
}
export function operationId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
}
export function readWizard(): WizardProgress | null {
  try {
    const p = JSON.parse(localStorage.getItem(key) ?? "null") as WizardProgress | null;
    if (!p || p.version !== 1 || !["check", "intermediate", "full", "import", "resume"].includes(p.mode) ||
      !Number.isInteger(p.step) || p.step < 0 || p.step > 7 || !Number.isInteger(p.offlineStep) || p.offlineStep < 0 || p.offlineStep > 5 ||
      !/^[0-9a-f]{32}$/.test(p.operation) || !["csr", "manual"].includes(p.source) ||
      !["root", "intermediate"].includes(p.manualPart) ||
      (p.purpose !== undefined && !["intermediate", "renew", "rotate", "setup"].includes(p.purpose)) ||
      (p.platform !== undefined && !["macOS", "Windows", "Linux"].includes(p.platform)) ||
      ![p.root, p.intermediate, p.csr].every(v => typeof v === "string" && v.length <= 16384) ||
      typeof p.issuanceId !== "string" || (p.issuanceId !== "" && !/^[0-9a-f]{32}$/.test(p.issuanceId)) ||
      (p.fixedRenewal !== undefined && typeof p.fixedRenewal !== "boolean") ||
      (p.baselineOpen !== undefined && typeof p.baselineOpen !== "boolean") ||
      (p.preparing !== undefined && typeof p.preparing !== "boolean") ||
      (p.planHash !== undefined && !digest(p.planHash)) ||
      [p.previous, p.proposed].some(pair => pair !== undefined &&
        (!pair || typeof pair.root !== "string" || typeof pair.intermediate !== "string" ||
         ![pair.root, pair.intermediate].every(v => /^[0-9a-fA-F:]{0,95}$/.test(v))))) return null;
    // Do not accept private material even if browser storage was edited.
    if ([p.root, p.intermediate, p.csr].some(v => /PRIVATE KEY|AGE-SECRET-KEY/i.test(v))) return null;
    return p;
  } catch { return null; }
}
export function saveWizard(p: WizardProgress) {
  try { localStorage.setItem(key, JSON.stringify(p)); } catch { /* browser storage unavailable */ }
}
export function clearWizard() {
  try { localStorage.removeItem(key); } catch { /* browser storage unavailable */ }
}
