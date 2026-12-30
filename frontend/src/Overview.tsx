import { Activity, AlertTriangle, ArrowRight, Award, CheckCircle2, RefreshCw, ShieldCheck } from "lucide-react";
import type { CaResponse } from "./App";
import { overviewHealth } from "./healthPresentation";
import { ProtectedSetupNotice } from "./ProtectedSetupNotice";

type Page = "dashboard" | "certificates" | "ca" | "acme" | "system" | "settings";
type Counts = { total: number; valid: number; warning: number; critical: number; expired: number; errors: number };
type Infrastructure = { status: string };
export function Overview({ certificates, ca, caError, infrastructure, error, loading, updated, navigate, refresh }: {
  certificates: Counts | null; ca: CaResponse | null; caError: string | null;
  infrastructure: Infrastructure | null; error: string | null; loading: boolean; updated: Date | null;
  navigate: (page: Page) => void; refresh: () => void;
}) {
  const { attention, caIssue, unknown, problem } = overviewHealth(certificates, ca, infrastructure, !!error || !!caError);
  return <div className="overview-view">
    <ProtectedSetupNotice />
    <section className={"health-banner " + (!unknown && !problem ? "healthy" : "attention")}>
      <span className="health-icon">{!unknown && !problem ? <CheckCircle2 /> : <AlertTriangle />}</span>
      <div><h2>{loading ? "System wird geprüft" : unknown ? "Status nicht vollständig verfügbar" :
        problem ? "Es gibt Handlungsbedarf" : "Alles im grünen Bereich"}</h2>
        <p>{unknown ? "Einige Daten konnten noch nicht geladen werden. Prüfe den Systemstatus oder aktualisiere die Ansicht." :
          problem ? "Prüfe die markierten Zertifikate und Dienste. Die passenden Schritte findest du unten." :
          "Deine Zertifikate und Dienste sind erreichbar. Aktuell ist keine manuelle Aktion nötig."}</p>
      </div>
      <button className="secondary-button" onClick={refresh}><RefreshCw size={15} /> Aktualisieren</button>
    </section>
    {(attention > 0 || caIssue || infrastructure?.status === "warning" || infrastructure?.status === "error" || unknown) &&
      <section className="panel compact-panel attention-list"><h2>Als Nächstes prüfen</h2>
        {attention > 0 && <button className="next-action" onClick={() => navigate("certificates")}>
          <Award /><span><strong>{attention} Zertifikat(e) benötigen Prüfung</strong><small>Ablauf oder Lesefehler in der Zertifikatsliste prüfen.</small></span><ArrowRight /></button>}
        {(caIssue || caError) && <button className="next-action" onClick={() => navigate("ca")}>
          <ShieldCheck /><span><strong>Vertrauensstelle prüfen</strong><small>Erreichbarkeit und Laufzeit der CA prüfen.</small></span><ArrowRight /></button>}
        {(unknown || infrastructure?.status !== "ok") && <button className="next-action" onClick={() => navigate("system")}>
          <Activity /><span><strong>Systemstatus ansehen</strong><small>Verbindungen zu den Diensten kontrollieren.</small></span><ArrowRight /></button>}
      </section>}
    <section><div className="trust-section-heading"><div><span className="eyebrow">Übersicht</span><h2>Dein Zertifikatssystem</h2></div>
      <small>{updated ? "Stand " + updated.toLocaleTimeString("de-DE") : "Noch keine Daten"}</small></div>
      <div className="overview-cards">
        <button className="overview-card" onClick={() => navigate("certificates")}><span className="trust-icon"><Award /></span>
          <strong>Dienstzertifikate</strong><b>{certificates?.total ?? "—"}</b><small>{certificates ? `${certificates.valid} gültig · ${attention} zu prüfen` : "Daten nicht verfügbar"}</small>
          <span className="card-link">Zertifikate verwalten <ArrowRight size={15} /></span></button>
        <button className="overview-card" onClick={() => navigate("ca")}><span className="trust-icon"><ShieldCheck /></span>
          <strong>Vertrauensstelle</strong><b>{ca ? caIssue ? "Prüfen" : "Online" : "—"}</b>
          <small>Root und Zwischenstelle sichern die Vertrauenskette.</small>
          <span className="card-link">CA &amp; Vertrauen öffnen <ArrowRight size={15} /></span></button>
        <button className="overview-card" onClick={() => navigate("acme")}><span className="trust-icon"><RefreshCw /></span>
          <strong>Automatische Erneuerung</strong><b>{ca ? ca.acme.reachable ? "Erreichbar" : "Prüfen" : "—"}</b>
          <small>Erneuert fällige Dienstzertifikate und stellt sie bereit.</small>
          <span className="card-link">Erneuerung ansehen <ArrowRight size={15} /></span></button>
      </div>
    </section>
  </div>;
}
