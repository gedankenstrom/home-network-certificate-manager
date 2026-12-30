import { useCallback, useEffect, useRef, useState } from "react";
import { Activity, AlertTriangle, ArrowRight, CheckCircle2, ChevronRight, RefreshCw, ShieldCheck, Upload, CircleHelp, Settings2, KeyRound, Shield } from "lucide-react";
import { apiFetch } from "./api";
import type { CaResponse } from "./App";
import { trustHealthy } from "./healthPresentation";
import { CaRenewalWizard, type WizardMode } from "./CaRenewalWizard";
import { PkiLab } from "./PkiLab";
import { renewalFailureHint } from "./pkiFailure";
import { CaCertificateCard } from "./CaCertificateCard";
import { displayDate } from "./caCertificatePresentation";
import { MaintenanceGuide, type CaPurpose } from "./MaintenanceGuide";
import { FirstSetupHelp } from "./FirstSetupHelp";
import { RootTrustGuide } from "./RootTrustGuide";
import { ProtectedCaJourney } from "./ProtectedCaJourney";
import { clearWizard, readWizard, isRunningPhase, wizardRecovery, type HostExecution } from "./caWizardProgress";

export type CaInfo = { status: string; days_remaining: number; not_before: string; not_after: string; fingerprint: string };
export type Lifecycle = { status: string; root: CaInfo | null; intermediate: CaInfo | null;
  chain_valid: boolean; checked_at: string; alerts: { role: string; level: string; message: string }[] };
type Infrastructure = { status: string };
type Execution = HostExecution & { failure_code?: string };
type Counts = { total: number; warning: number; critical: number; expired: number; errors: number;
  certificates: { domain: string; not_after?: string; status: string }[] };

export function PkiLifecycle({ ca, refresh, error }: { ca: CaResponse | null; refresh: () => void; error: string | null }) {
  const [data, setData] = useState<Lifecycle | null>(null);
  const [counts, setCounts] = useState<Counts | null>(null);
  const [infra, setInfra] = useState<Infrastructure | null>(null);
  const [execution, setExecution] = useState<Execution | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [savedWizard, setSavedWizard] = useState(readWizard);
  const [mode, setMode] = useState<WizardMode | null>(null);
  const resumeOnReload = useRef(Boolean(window.history.state?.hncCaWizard));
  const recoveryChecked = useRef(false);
  const [purpose, setPurpose] = useState<CaPurpose | undefined>(() =>
    savedWizard?.purpose === "renew" || savedWizard?.purpose === "rotate" ? savedWizard.purpose : undefined);
  const [expert, setExpert] = useState(false);
  useEffect(() => {
    const state = { ...window.history.state };
    if (mode) state.hncCaWizard = true;
    else delete state.hncCaWizard;
    window.history.replaceState(state, "", window.location.href);
  }, [mode]);
  useEffect(() => {
    const overview = () => {
      setSavedWizard(readWizard()); setMode(null); setPurpose(undefined);
    };
    window.addEventListener("hnc-ca-overview", overview);
    return () => window.removeEventListener("hnc-ca-overview", overview);
  }, []);
  const [setupOpen, setSetupOpen] = useState(() => window.location.hash === "#ca/setup");
  useEffect(() => {
    const changed = () => setSetupOpen(window.location.hash === "#ca/setup");
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  const [openDetails, setOpenDetails] = useState<"root" | "intermediate" | null>(null);
  const load = useCallback(async () => {
    setBusy(true);
    const results = await Promise.allSettled([
      apiFetch("/api/pki/lifecycle", { cache: "no-store" }).then(r => { if (!r.ok) throw Error(); return r.json() as Promise<Lifecycle>; }),
      apiFetch("/api/certificates", { cache: "no-store" }).then(r => { if (!r.ok) throw Error(); return r.json() as Promise<Counts>; }),
      apiFetch("/api/infrastructure", { cache: "no-store" }).then(r => { if (!r.ok) throw Error(); return r.json() as Promise<Infrastructure>; }),
      apiFetch("/api/pki/execution-status", { cache: "no-store" }).then(r => { if (!r.ok) throw Error(); return r.json() as Promise<Execution>; })
    ]);
    if (results[0].status === "fulfilled") setData(results[0].value);
    if (results[1].status === "fulfilled") setCounts(results[1].value);
    if (results[2].status === "fulfilled") setInfra(results[2].value);
    if (results[3].status === "fulfilled") setExecution(results[3].value);
    else setExecution(null);
    setFailed(results.slice(0, 3).some(r => r.status === "rejected"));
    setBusy(false);
  }, []);
  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 60000);
    return () => window.clearInterval(timer); }, [load]);
  const healthy = trustHealthy(data, ca, failed || !!error);
  const known = !!data && !!ca && !!counts && !!infra && !failed && !error;
  const due = counts ? counts.warning + counts.critical + counts.expired + counts.errors : 0;
  const nextExpiry = counts?.certificates?.filter(c => c.not_after && Number.isFinite(Date.parse(c.not_after)))
    .sort((a, b) => Date.parse(a.not_after!) - Date.parse(b.not_after!))[0];
  const attention = known && (!healthy || due > 0 || infra?.status !== "ok");
  const running = isRunningPhase(execution?.phase);
  const recovery = wizardRecovery(savedWizard, execution);
  useEffect(() => {
    if (recoveryChecked.current) return;
    if (mode) { recoveryChecked.current = true; return; }
    if (!execution || execution.phase === "unavailable") return;
    recoveryChecked.current = true;
    // A browser history entry alone never proves that an execution exists.
    if (resumeOnReload.current && recovery === "running" && savedWizard) {
      setMode(savedWizard.mode);
    }
  }, [execution, recovery, savedWizard, mode]);
  const status = !known ? "Status noch nicht vollständig geprüft" : attention ? "Es gibt Handlungsbedarf" : "Alle Systeme in Ordnung";
  const hostAvailable = !!execution && execution.phase !== "unavailable";
  const normalizeFingerprint = (value: string) => value.replaceAll(":", "").toUpperCase();
  const staleDraft = !!(savedWizard && savedWizard.step < 5 && savedWizard.previous?.root && data?.root?.fingerprint &&
    normalizeFingerprint(savedWizard.previous.root) !== normalizeFingerprint(data.root.fingerprint));
  function resumeWizard() {
    const saved = readWizard();
    if (saved && ["running", "finished"].includes(wizardRecovery(saved, execution)) &&
        saved.mode !== "check" && saved.mode !== "import") {
      setSavedWizard(saved); setPurpose(saved.purpose === "renew" || saved.purpose === "rotate" ? saved.purpose : undefined);
      setMode(saved.mode);
    } else { setSavedWizard(null); setMode("resume"); }
  }
  const actions = [
    { mode: "check" as const, icon: <ShieldCheck />, title: "Zertifikatsinfrastruktur überprüfen", text: "Gültigkeit, Vertrauenskette und erreichbare Dienste prüfen." },
    { mode: "full" as const, purpose: "renew" as const, icon: <Shield />, title: "Root-CA verlängern", text: "Das Root-Zertifikat mit dem bisherigen Schlüssel verlängern. Die Zwischenstelle wird neu ausgestellt." },
    { mode: "intermediate" as const, icon: <KeyRound />, title: "Zwischenstelle erneuern", text: "Die ausstellende CA wechseln. Die bisherige Root bleibt bestehen." },
    { mode: "full" as const, icon: <RefreshCw />, title: "Gesamte Infrastruktur erneuern", text: "CA-Wechsel und Erneuerung der verwalteten Dienstzertifikate vorbereiten." },
    { mode: "import" as const, icon: <Upload />, title: "Bestehende CA-Zertifikate übernehmen", text: "Öffentliche Zertifikate auswählen und vor einer Umstellung prüfen." }
  ];
  if (setupOpen) return <ProtectedCaJourney onClose={() => {
    window.history.replaceState(null, "", "#ca"); setSetupOpen(false); void load(); refresh();
  }} onReady={() => { void load(); refresh(); }} />;
  if (mode) return <CaRenewalWizard mode={mode} current={data} counts={counts} initialPurpose={purpose}
    saved={savedWizard?.mode === mode ? savedWizard : null}
    onSuspend={() => { setSavedWizard(readWizard()); setMode(null); setPurpose(undefined); void load(); refresh(); }}
    onClose={() => { if (mode !== "check") { clearWizard(); setSavedWizard(null); } setMode(null); setPurpose(undefined); void load(); refresh(); }} />;
  return <div className="ca-home">
    <section className={"ca-status " + (healthy && known && !due && infra?.status === "ok" ? "is-good" : "is-attention")} role="status">
      {healthy && known && !due && infra?.status === "ok" ? <CheckCircle2 /> : <AlertTriangle />}
      <div><strong>{status}</strong><p>{!known ? "Bitte erneut prüfen. Einige Statusdaten sind nicht erreichbar." :
        attention ? "Prüfe die Hinweise, bevor du Änderungen planst." : "Aktuell besteht kein Handlungsbedarf."}</p></div>
      <button className="secondary-button" disabled={busy} onClick={() => { refresh(); void load(); }}><RefreshCw size={16} /> {busy ? "Prüft …" : "Überprüfen"}</button>
    </section>
    {data && !data.root && !data.intermediate && <FirstSetupHelp />}
    {running && <button className="ca-action" onClick={resumeWizard}><RefreshCw /><span><strong>Erneuerung läuft</strong><small>Fortschritt und Ergebnis ansehen.</small></span><ChevronRight /></button>}
    {!running && (execution?.phase === "recovered" || execution?.phase === "failed") && <div className="ca-alert" role="status">
      <strong>Letzte Erneuerung nicht abgeschlossen</strong>
      <p>{execution.phase === "recovered" ? "Der ursprüngliche Stand wurde wiederhergestellt. " + renewalFailureHint(execution.failure_code)
        : "Der Host meldet einen Fehler vor dem bestätigten Abschluss. Prüfe den Ausführungsstatus."}</p>
      <button className="secondary-button" onClick={resumeWizard}>Ergebnis ansehen <ArrowRight size={15} /></button>
    </div>}
    {attention && <div className="ca-alert" role="alert">
      {!healthy && <p>Die Vertrauensstelle oder die automatische Ausstellung meldet ein Problem. Öffne die Prüfung für Details.</p>}
      {infra?.status !== "ok" && <p>Mindestens ein angeschlossener Dienst ist nicht erreichbar. Öffne die Überprüfung.</p>}
      {due > 0 && <p>{due} Dienstzertifikat(e) benötigen eine Prüfung. Öffne die Zertifikatsübersicht.</p>}
    </div>}
    <section className="ca-expiries" aria-label="Gültigkeit der CA-Zertifikate">
      <CaCertificateCard role="root" certificate={data?.root} detailsOpen={openDetails === "root"}
        onToggleDetails={() => setOpenDetails(value => value === "root" ? null : "root")} />
      <CaCertificateCard role="intermediate" certificate={data?.intermediate} detailsOpen={openDetails === "intermediate"}
        onToggleDetails={() => setOpenDetails(value => value === "intermediate" ? null : "intermediate")} />
    </section>
    <RootTrustGuide />
    <p className="ca-domain-note">Dienstzertifikate: {counts ? `${counts.total} verwaltet · ${due} zu prüfen` : "Status unbekannt"}{nextExpiry && ` · Frühester Ablauf: ${displayDate(nextExpiry.not_after)}`}</p>
    <section className="ca-actions"><h2>Was möchtest du tun?</h2>
      <p className="section-description">Wähle dein Vorhaben. Der Assistent führt dich durch die nötigen Schritte und prüft vor der Freigabe den Systemzustand.</p>
      {staleDraft && <div className="ca-alert" role="status">Der gespeicherte Entwurf gehört zu einer anderen Root-CA.
        <button className="secondary-button" onClick={() => { clearWizard(); setSavedWizard(null); }}>Entwurf verwerfen</button></div>}
      {savedWizard && !staleDraft && (recovery === "draft" || recovery === "running" || recovery === "finished") && <button className="secondary-button" onClick={() => {
        setPurpose(savedWizard.purpose === "renew" || savedWizard.purpose === "rotate" ? savedWizard.purpose : undefined);
        setMode(savedWizard.mode);
      }}>{recovery === "finished" ? "Gespeichertes Ergebnis ansehen" : "Gespeicherten Assistenten fortsetzen"} <ArrowRight size={16} /></button>}
      {savedWizard && !staleDraft && (recovery === "unconfirmed" || recovery === "unknown") &&
        <div className="ca-alert" role="status">
          <strong>{recovery === "unknown" ? "Ausführungsstatus nicht erreichbar" : "Gespeicherter Start nicht bestätigt"}</strong>
          <p>{recovery === "unknown" ? "Der Browser hat einen alten Stand gespeichert. Der Host-Status wird erneut geprüft. Es wird nichts gestartet." :
            "Der Host bestätigt für diesen gespeicherten Plan keinen laufenden oder abgeschlossenen Auftrag. Es wird nichts gestartet."}</p>
          <button className="secondary-button" disabled={busy} onClick={() => void load()}>Status erneut prüfen</button>
          {recovery === "unconfirmed" && !running && <button className="secondary-button" onClick={() => {
            clearWizard(); setSavedWizard(null);
          }}>Lokalen Stand verwerfen</button>}
        </div>}
      {actions.filter(action => action.mode === "check" || (hostAvailable && !running)).map(action => <button className="ca-action" key={action.title} onClick={() => {
        if (action.mode !== "check") { clearWizard(); setSavedWizard(null); } setPurpose("purpose" in action ? action.purpose : undefined); setMode(action.mode);
      }}>
        {action.icon}<span><strong>{action.title}</strong><small>{action.text}</small></span><ChevronRight /></button>)}
      {!hostAvailable && <div className="ca-domain-note"><p>Die geschützte Wartung ist noch nicht erreichbar.</p>
        <button className="secondary-button" onClick={() => { window.history.pushState(null, "", "#ca/setup"); setSetupOpen(true); }}><ShieldCheck size={16}/> Geschützte CA-Verwaltung einrichten</button>
      </div>}
    </section>
    <MaintenanceGuide />
    <section className="ca-expert">
      <details>
        <summary><CircleHelp size={18} /> Hilfe bei Problemen</summary>
        <p className="section-description">Nur nötig, wenn eine Erneuerung fehlschlägt oder oben eine Warnung erscheint. Im normalen Betrieb kannst du diesen Bereich geschlossen lassen.</p>
        <div className="ca-help-actions">
          <button className="secondary-button" onClick={() => setMode("check")}><ShieldCheck size={16} /> Zertifikate und Verbindungen prüfen</button>
          <a className="secondary-button" href="#system"><Activity size={16} /> Systemstatus ansehen</a>
        </div>
        <p className="ca-domain-note">Die Prüfungen zeigen, wo ein Problem liegt. Sie ändern keine Zertifikate.</p>
        <details className="ca-admin-details" onToggle={event => setExpert(event.currentTarget.open)}>
          <summary><Settings2 size={16} /> Technische Tests für die Administration</summary>
          <p className="section-description">Für die Fehlersuche nach Updates oder vor einer größeren Änderung. Die Tests verwenden getrennte Testdienste.</p>
          <p className="ca-domain-note">Letzter Prüfstand · {data?.checked_at ? new Date(data.checked_at).toLocaleString("de-DE") : "Unbekannt"}</p>
          {expert && <PkiLab />}
        </details>
      </details>
    </section>
  </div>;
}
