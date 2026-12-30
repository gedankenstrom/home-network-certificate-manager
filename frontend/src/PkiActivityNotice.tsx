import { useEffect, useState } from "react";
import { LoaderCircle, ArrowRight } from "lucide-react";
import { apiFetch } from "./api";

type Status = { phase: string; verified?: number; total?: number; current_domain?: string };
const phases: Record<string, string> = {
  preparing: "Sicherung wird vorbereitet", ready: "Sicherung ist bereit",
  switching: "Vertrauensstelle wird umgestellt", renewing: "Dienstzertifikate werden erneuert",
  verifying: "Abschlussprüfung läuft", recovering: "Der Rückweg läuft"
};

export function PkiActivityNotice({ open }: { open: () => void }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [disconnected, setDisconnected] = useState(false);
  useEffect(() => {
    let active = true;
    let timer: number;
    const poll = async () => {
      let next: Status | null = null;
      try {
        const response = await apiFetch("/api/pki/progress", { cache: "no-store", signal: AbortSignal.timeout(12000) });
        if (response.ok) next = await response.json() as Status;
      } catch { /* The full status remains available in the CA view. */ }
      if (!active) return;
      const unavailable = !next || next.phase === "unavailable";
      setDisconnected(unavailable);
      if (next && !unavailable) setStatus(phases[next.phase] ? next : null);
      timer = window.setTimeout(() => void poll(), unavailable || (next && phases[next.phase]) ? 3000 : 30000);
    };
    void poll();
    return () => { active = false; window.clearTimeout(timer); };
  }, []);
  if (!status || !phases[status.phase]) return null;
  return <section className="activity-notice" role="status">
    <LoaderCircle className="renewal-spin" size={20} aria-hidden="true" /><div>
      <strong>{disconnected ? "Verbindung zur Erneuerung wird geprüft" : phases[status.phase]}</strong>
      {disconnected && <small>Letzter Stand · {phases[status.phase]}</small>}
      {status.total !== undefined && status.total > 0 && status.verified !== undefined && <small>{status.verified ?? 0} von {status.total} Zertifikaten geprüft</small>}
      {!disconnected && status.current_domain && <small>Aktuell · {status.current_domain}</small>}
    </div><button className="secondary-button" onClick={open}>Verlauf öffnen <ArrowRight size={15} /></button>
  </section>;
}
