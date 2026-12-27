import { useEffect, useState } from "react";

export type ProgressJob = {
  action: "issue" | "delete" | "renew";
  domain: string;
  status: "queued" | "running" | "completed" | "failed";
  logs: string;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
};

const steps = {
  issue: [
    { label: "Proxy-Host prüfen", markers: ["Suche Proxy-Host", "Proxy-Host-ID:"] },
    { label: "Zertifikat über ACME ausstellen", markers: ["Stelle Zertifikat", "Vorhandenes ACME-Zertifikat"] },
    { label: "NPM-Zertifikat und Erneuerung einrichten", markers: ["Prüfe NPM-Zertifikatseintrag", "Erstelle neuen NPM", "Richte automatische Erneuerung"] },
    { label: "HTTPS am Proxy-Host aktivieren", markers: ["Aktiviere Force SSL", "Force SSL erfolgreich"] },
  ],
  delete: [
    { label: "Zertifikat und Proxy-Zuordnungen prüfen", markers: ["Prüfe Zertifikat", "Prüfe, ob ein Proxy-Host"] },
    { label: "Zertifikatszuordnungen und Erneuerung entfernen", markers: ["Entferne die Zertifikatszuordnung", "Trage Zertifikat aus"] },
    { label: "NPM-Zertifikat und Dateien entfernen", markers: ["Lösche NPM-Zertifikat", "Erfolgreich entfernt:"] },
  ],
  renew: [
    { label: "Zertifikat prüfen", markers: ["Erneuere:", "Erneuert:"] },
    { label: "ACME-Erneuerung und Deployment", markers: ["Erneuere:", "Erneuert:"] },
  ],
};

export function JobProgress({ job }: { job: ProgressJob }) {
  const [now, setNow] = useState(Date.now);
  const active = job.status === "queued" || job.status === "running";
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  const elapsed = Math.max(0, Math.floor(((job.finished_at ? Date.parse(job.finished_at) : now) - Date.parse(job.started_at || job.created_at)) / 1000)) || 0;
  const complete = job.status === "completed";
  const failed = job.status === "failed";
  const list = steps[job.action];
  let reached = -1;
  list.forEach((step, index) => {
    if (step.markers.some(marker => job.logs.includes(marker))) reached = index;
  });
  return <section className="renew-progress" aria-label="Auftragsfortschritt">
    <div className="renew-progress-heading"><strong>{job.domain}</strong>
      <span className={failed ? "error" : complete ? "ok" : "progress-active"}>
        {failed ? "Fehlgeschlagen" : complete ? "Abgeschlossen" : job.status === "running" ? "In Bearbeitung" : "Warteschlange"}
      </span>
    </div>
    <ol className="progress-steps">
      <li className="done">Auftrag angenommen</li>
      {list.map((step, index) => <li key={step.label}
        className={complete || index < reached ? "done" : index === reached && !failed ? "current" : ""}>{step.label}</li>)}
      <li className={complete ? "done" : ""}>Abschluss</li>
    </ol>
    {active && <small>Laufzeit {Math.floor(elapsed / 60)}:{String(elapsed % 60).padStart(2, "0")} min</small>}
    <details><summary>Auftragsprotokoll anzeigen</summary><pre>{job.logs || "Warte auf erste Ausgabe …"}</pre></details>
  </section>;
}
