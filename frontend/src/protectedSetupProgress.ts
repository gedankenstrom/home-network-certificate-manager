import { apiFetch } from "./api";
import { isBackupRunning, type BackupJob } from "./backupJob";

// Only navigation hints are stored. No keys, uploads, confirmations or approvals.
const storageKey = "hnc-protected-setup-v1";
export type SetupProgress = { step: number; downloadedFor?: string };
export type SetupStatus = {
  service: string; socket?: string; recovery?: string; configuration?: string;
  stage?: string; plan_sha256?: string;
};
export type BackupStatus = BackupJob;
export const backupRunning = isBackupRunning;

export function readSetupProgress(): SetupProgress | null {
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return null;
    const p = JSON.parse(raw) as SetupProgress;
    if (!Number.isInteger(p.step) || p.step < 1 || p.step > 5) return null;
    return { step: p.step, downloadedFor: /^[0-9a-f]{64}$/.test(p.downloadedFor ?? "") ? p.downloadedFor : undefined };
  } catch { return null; }
}
export function saveSetupProgress(progress: SetupProgress | null) {
  try {
    if (progress) localStorage.setItem(storageKey, JSON.stringify(progress));
    else localStorage.removeItem(storageKey);
    window.dispatchEvent(new Event("hnc-setup-progress"));
  } catch { /* Host status remains available when storage is disabled. */ }
}
export async function readSetupState(): Promise<{ setup: SetupStatus; backup: BackupStatus }> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 45000);
  try {
    const b = await apiFetch("/api/pki/wizard-backup-status", { cache: "no-store", signal: controller.signal });
    if (!b.ok) throw Error();
    const backup = await b.json() as BackupStatus;
    if (!backup.phase) throw Error();
    // The host agent is intentionally stopped while the snapshot is copied.
    if (backupRunning(backup.phase) || (backup.phase === "failed" && backup.services_restored === false))
      return { setup: { service: "backup-running" }, backup };
    const a = await apiFetch("/api/pki/setup-status", { cache: "no-store", signal: controller.signal });
    if (!a.ok) throw Error();
    const setup = await a.json() as SetupStatus;
    if (setup.service === "unreachable" || !setup.service) throw Error();
    if (setup.service !== "active") return { setup, backup: { phase: "idle" } };
    return { setup, backup };
  } finally { window.clearTimeout(timeout); }
}
export function setupComplete(s: SetupStatus) {
  return s.service === "active" && s.configuration === "present" &&
    s.socket === "active" && s.recovery === "enabled";
}
export function resumeSetupStep(s: SetupStatus, b: BackupStatus, p: SetupProgress | null) {
  if (setupComplete(s)) return 6;
  if (s.stage === "present" && s.plan_sha256) return 4;
  if (s.configuration === "present") return 5;
  if (backupRunning(b.phase)) return 2;
  if (b.phase === "ready" && b.archive_sha256 && p?.downloadedFor === b.archive_sha256) return 3;
  return 2;
}
