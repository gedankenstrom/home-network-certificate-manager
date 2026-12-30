
// Only public request metadata is persisted. Reusing an uncertain request ID
// makes a retry safe even when the response was lost.
export type BackupJob = { phase: string; recipient?: string; archive_sha256?: string;
  request_id?: string; services_restored?: boolean; detail?: string };
type Pending = { id: string; recipient: string; accepted?: boolean; downloadedFor?: string };
type Flow = "setup" | "baseline";
const key = (flow: Flow) => "hnc-backup-request-" + flow;
export const isBackupRunning = (phase?: string) =>
  ["queued", "checking", "stopping", "copying", "restarting", "encrypting", "verifying"].includes(phase ?? "");
export function pendingBackup(flow: Flow): Pending | null {
  try {
    const p = JSON.parse(localStorage.getItem(key(flow)) ?? "null") as Pending | null;
    return p && /^[0-9a-f]{32}$/.test(p.id) && /^age1[a-z0-9]{58}$/.test(p.recipient) ? p : null;
  } catch { return null; }
}
export function flowBackup(flow: Flow, job: BackupJob): BackupJob {
  if (job.services_restored === false) return job;
  const pending = pendingBackup(flow);
  if (pending && job.request_id !== pending.id && !isBackupRunning(job.phase)) return { phase: "idle" };
  return job;
}
export function backupRequest(flow: Flow, recipient: string, current?: BackupJob): Pending {
  const old = pendingBackup(flow);
  if (old?.recipient === recipient && !old.accepted && current?.request_id !== old.id) return old;
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const p = { id: Array.from(bytes, b => b.toString(16).padStart(2, "0")).join(""), recipient };
  try { localStorage.setItem(key(flow), JSON.stringify(p)); } catch { /* current tab retains the ID */ }
  return p;
}
export function acceptBackup(flow: Flow, id: string) {
  const p = pendingBackup(flow);
  if (p?.id === id) {
    try { localStorage.setItem(key(flow), JSON.stringify({ ...p, accepted: true })); } catch { /* optional storage */ }
  }
}
export async function recoverBackup(flow: Flow, job: BackupJob): Promise<{ job: BackupJob; rejected?: boolean }> {
  const p = pendingBackup(flow);
  if (!p || job.services_restored === false) return { job };
  if (job.request_id === p.id) { acceptBackup(flow, p.id); return { job }; }
  if (p.accepted || isBackupRunning(job.phase)) return { job: flowBackup(flow, job) };
  // A new VM may use the same origin. Never replay a stored request on page load.
  // An explicit retry with the same recipient still reuses the uncertain ID.
  return { job: { phase: "idle" }, rejected: true };
}
export function rememberDownload(id: string, digest?: string) {
  const p = pendingBackup("baseline");
  if (p?.id !== id) return;
  try { localStorage.setItem(key("baseline"), JSON.stringify({ ...p, downloadedFor: digest })); }
  catch { /* Continue in this tab without storage. */ }
}
export function finishBackup(flow: Flow, id: string) {
  try {
    if (pendingBackup(flow)?.id === id) localStorage.removeItem(key(flow));
  } catch { /* storage is optional */ }
}
export function backupMessage(job: BackupJob) {
  if (job.phase === "failed") return job.detail === "recovery"
    ? "Die Sicherung ist fehlgeschlagen und Dienste konnten nicht vollständig gestartet werden. Bitte die Administration verständigen."
    : "Die Sicherung wurde nicht abgeschlossen. Die laufende CA wurde nicht geändert. Prüfe den Dienststatus, bevor du erneut startest.";
  if (job.phase === "ready") return "Sicherung erfolgreich. Die Dienste laufen wieder.";
  if (job.phase === "restarting") return "Die angehaltenen Dienste werden wieder gestartet und geprüft.";
  if (job.phase === "stopping") return "Die CA und ihre Schreibdienste werden kurz angehalten. Das Dashboard bleibt erreichbar.";
  if (job.phase === "copying") return "CA-Daten werden kopiert. Proxy und DNS bleiben erreichbar.";
  if (job.phase === "encrypting") return "Die Dienste laufen wieder. Die Sicherung wird verschlüsselt.";
  if (job.phase === "verifying") return "Das verschlüsselte Archiv wird geprüft.";
  return "Die Sicherung wird vorbereitet.";
}
