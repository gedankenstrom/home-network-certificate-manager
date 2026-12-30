import { useEffect, useState } from "react";
import { ArrowRight, ShieldCheck } from "lucide-react";
import { apiFetch } from "./api";
import { backupRunning, readSetupProgress, setupComplete, type SetupStatus } from "./protectedSetupProgress";

export function ProtectedSetupNotice() {
  const [notice, setNotice] = useState<"start" | "resume" | null>(null);
  useEffect(() => {
    let active = true;
    let timer: number;
    async function check() {
      try {
        const response = await apiFetch("/api/pki/setup-status", { cache: "no-store" });
        if (!response.ok) throw Error();
        const status = await response.json() as SetupStatus;
        if (!active) return;
        if (setupComplete(status)) { setNotice(null); return; }
        if (status.service === "active" || status.service === "missing" || status.service === "inactive") {
          let started = !!readSetupProgress() || status.stage === "present" || status.configuration === "present";
          if (status.service === "active") {
            try {
              const b = await apiFetch("/api/pki/wizard-backup-status", { cache: "no-store" });
              if (b.ok) {
                const backup = await b.json() as { phase: string };
                started ||= backupRunning(backup.phase) || ["ready", "failed"].includes(backup.phase);
              }
            } catch { /* Keep the last known progress. */ }
          }
          if (active) setNotice(started ? "resume" : "start");
        }
      } catch { /* A temporary outage must not claim setup is missing. */ }
      finally { if (active) timer = window.setTimeout(() => void check(), 30000); }
    }
    const changed = () => { window.clearTimeout(timer); void check(); };
    void check();
    window.addEventListener("hnc-setup-progress", changed);
    window.addEventListener("storage", changed);
    return () => { active = false; window.clearTimeout(timer);
      window.removeEventListener("hnc-setup-progress", changed); window.removeEventListener("storage", changed); };
  }, []);
  if (!notice) return null;
  return <section className="activity-notice" role="status">
    <ShieldCheck size={20}/><div><strong>{notice === "resume" ? "Einrichtung noch nicht abgeschlossen" :
      "Geschützte CA-Verwaltung noch nicht eingerichtet"}</strong>
      <small>Die geschützte Wartung kann hier eingerichtet werden.</small></div>
    <a className="secondary-button" href="#ca/setup">{notice === "resume" ? "Einrichtung fortsetzen" :
      "Einrichtung starten"} <ArrowRight size={15}/></a>
  </section>;
}
