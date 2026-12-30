import { AlertTriangle, CheckCircle2, Circle, LoaderCircle, RotateCcw, WifiOff } from "lucide-react";
import { renewalTimeline } from "./executionProgress";

const phases: Record<string, [string, string]> = {
  approving: ["Freigabe wird geprüft", "Der Server prüft deine Bestätigung und den vorbereiteten Plan."],
  starting: ["Erneuerung wird gestartet", "Der Auftrag ist freigegeben. Wir warten auf die Startbestätigung."],
  preparing: ["Sicherung wird vorbereitet", "Der Server prüft die Sicherung und bereitet den Rückweg vor."],
  ready: ["Sicherung ist bereit", "Der Server bereitet die Umstellung vor."],
  switching: ["Vertrauensstelle wird umgestellt", "Während des Wechsels können Verbindungen kurz aussetzen."],
  renewing: ["Dienstzertifikate werden erneuert", "Die Dienste erhalten ihre Zertifikate nacheinander. Jedes Zertifikat wird geprüft."],
  verifying: ["Zertifikate werden geprüft", "Der Server prüft die neue CA-Kette und die bereitgestellten Zertifikate."],
  recovering: ["Vorheriger Stand wird wiederhergestellt", "Der Server prüft nach dem Rückweg die Verfügbarkeit der Dienste."],
};

type Props = {
  phase?: string; disconnected: boolean; verified?: number; total?: number; domain?: string;
  lastUpdate: Date | null; attempt: number; checking: boolean; stopped: boolean;
  outcome?: "success" | "recovered" | "failed" | "unknown"; result: string;
};

export function RenewalTimeline({ phase, disconnected, verified, total, domain, lastUpdate,
  attempt, checking, stopped, outcome, result }: Props) {
  const success = outcome === "success";
  const waiting = !outcome && !stopped;
  const [title, detail] = outcome ? [success ? "Erfolgreich abgeschlossen" : outcome === "recovered" ?
    "Rückweg abgeschlossen" : outcome === "failed" ? "Erneuerung fehlgeschlagen" : "Abschluss ungeklärt", result]
    : stopped ? ["Abschlussprüfung unterbrochen", "Prüfe die Verbindung und wiederhole die Abschlussprüfung."]
    : checking ? [phase === "recovered" ? "Rückweg wird überprüft" : phase === "failed" ? "Systemzustand wird geprüft" : "Abschlussprüfung läuft",
      attempt > 1 ? `Die Dienste sind noch nicht erreichbar. Automatischer Prüfversuch ${attempt} von 10.`
        : "Das Dashboard prüft die aktuelle CA-Kette und die Erreichbarkeit der Dienste."]
    : disconnected ? ["Verbindung wird wiederhergestellt", "Verbindung zur Fortschrittsanzeige unterbrochen. Der Status wird automatisch erneut abgefragt. Bitte keinen zweiten Auftrag starten."]
    : phases[phase ?? ""] ?? ["Status wird abgerufen", "Wir warten auf den aktuellen Stand der Erneuerung."];
  const Icon = success ? CheckCircle2 : outcome === "recovered" ? RotateCcw :
    !waiting ? AlertTriangle : disconnected ? WifiOff : LoaderCircle;
  const steps = renewalTimeline(phase, disconnected, checking || stopped || outcome === "unknown", stopped || outcome === "unknown");
  const showSteps = !["recovering", "recovered", "failed"].includes(phase ?? "");
  return <>
    <div className={`renewal-status ${success ? "success" : !waiting || disconnected ? "attention" : ""}`}>
      <Icon className={waiting && !disconnected ? "renewal-spin" : ""} size={26} aria-hidden="true"/>
      <div role="status" aria-atomic="true"><h3>{title}</h3><p>{detail}</p></div>
    </div>
    {showSteps && <section className="renewal-timeline" aria-label="Fortschritt der Erneuerung">
      <header><h4>Fortschritt der Erneuerung</h4>
        {waiting && !checking && <small>{lastUpdate ? `Stand ${lastUpdate.toLocaleTimeString("de-DE")}` : "Bitte warten …"}</small>}
      </header>
      <ol>{steps.map((step, i) => {
        const Mark = step.state === "done" ? CheckCircle2 : step.state === "current" ? LoaderCircle : Circle;
        return <li key={step.title} className={`renewal-step ${step.state}`} aria-current={step.state === "current" ? "step" : undefined}>
          <Mark className={step.state === "current" ? "renewal-spin" : ""} size={19} aria-hidden="true"/>
          <div><strong>{step.title}</strong>
            {i === 2 && total !== undefined && total > 0 && verified !== undefined &&
              (step.state === "current" || step.state === "done" || phase === "renewing") && <>
              <small>{verified} von {total} Zertifikaten geprüft{domain && step.state === "current" ? ` · ${domain}` : ""}</small>
              {step.state === "current" && <progress aria-label="Geprüfte Dienstzertifikate" value={verified} max={total}/>}
            </>}
          </div>
          <small>{step.state === "done" ? "Abgeschlossen" : step.state === "current" ? "In Arbeit" :
            step.state === "unknown" ? "Unbestätigt" : "Ausstehend"}</small>
        </li>;
      })}</ol>
    </section>}
    {disconnected && <p>Falls die Verbindung nach einem Root-Wechsel ausbleibt, prüfe, ob dein Browser der neuen Root-CA vertraut.</p>}
    {waiting && <div className="renewal-auto">{disconnected && <LoaderCircle size={16} className="renewal-spin" aria-hidden="true"/>}
      {disconnected ? "Die Verbindung wird automatisch geprüft." :
        "Die Anzeige aktualisiert sich automatisch. Du musst nichts anklicken."}</div>}
  </>;
}
