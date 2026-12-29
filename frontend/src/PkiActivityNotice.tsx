import { useEffect, useState } from "react";
import { Activity, ArrowRight } from "lucide-react";
import { apiFetch } from "./api";

type Status = { phase: string; verified?: number; total?: number };
const phases: Record<string, string> = {
  preparing: "Sicherung wird vorbereitet", ready: "Sicherung ist bereit",
  switching: "Vertrauensstelle wird umgestellt", renewing: "Dienstzertifikate werden erneuert",
  verifying: "Abschlussprüfung läuft", recovering: "Der Rückweg läuft"
};

export function PkiActivityNotice({ open }: { open: () => void }) {
  const [status, setStatus] = useState<Status | null>(null);
  useEffect(() => {
    let active = true;
    let timer: number;
    const poll = async () => {
      let next: Status | null = null;
      try {
        const response = await apiFetch("/api/pki/execution-status", { cache: "no-store" });
        if (response.ok) next = await response.json() as Status;
      } catch { /* The full status remains available in the CA view. */ }
      if (!active) return;
      if (next && phases[next.phase]) setStatus(next);
      else if (next?.phase !== "unavailable") setStatus(null);
      timer = window.setTimeout(() => void poll(), next && phases[next.phase] ? 3000 : 30000);
    };
    void poll();
    return () => { active = false; window.clearTimeout(timer); };
  }, []);
  if (!status || !phases[status.phase]) return null;
  return <section className="activity-notice" role="status">
    <Activity size={20} /><div><strong>{phases[status.phase]}</strong>
      {status.total !== undefined && <small>{status.verified ?? 0} von {status.total} Zertifikaten geprüft</small>}
    </div><button className="secondary-button" onClick={open}>Verlauf öffnen <ArrowRight size={15} /></button>
  </section>;
}
