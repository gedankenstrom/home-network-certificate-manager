import { useCallback, useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, CheckCircle2, RefreshCw, ShieldAlert } from "lucide-react";
import { apiFetch } from "./api";
import type { Lifecycle } from "./PkiLifecycle";
import { OfflineCaGuide } from "./OfflineCaGuide";
import { renewalFailureHint } from "./pkiFailure";

export type WizardMode = "check" | "intermediate" | "full" | "import" | "resume";
type Counts = { total: number; certificates: { domain: string }[] };
type Plan = { root_changed: boolean; intermediate_changed: boolean; root_change_type?: string;
  proposed: { root: { fingerprint: string }; intermediate: { fingerprint: string } } };
type Preview = { available: boolean; lab?: boolean; plan_sha256?: string; current_root_sha256?: string;
  new_root_sha256?: string; new_intermediate_sha256?: string; root_changed?: boolean };
type Execution = { phase: string; available?: boolean; approved_plan_sha256?: string; verified?: number; total?: number; failure_code?: string };
type Readiness = { checks: { name: string; status: string }[] };
type Infrastructure = { status: string; nginx_proxy_manager: { reachable: boolean };
  technitium_dns: { reachable: boolean }; technitium_web: { reachable: boolean } };
const normal = (s?: string) => (s ?? "").replaceAll(":", "").toUpperCase();
const active = (p?: string) => ["preparing", "ready", "switching", "renewing", "verifying", "recovering"].includes(p ?? "");
const terminal = (p?: string) => ["completed", "recovered", "failed"].includes(p ?? "");
const names: Record<string, string> = { preparing: "Sicherung wird vorbereitet", ready: "Sicherung bereit",
  switching: "Vertrauensstelle wird umgestellt", renewing: "Dienstzertifikate werden erneuert",
  verifying: "Ergebnis wird geprüft", recovering: "Der Rückweg läuft", completed: "Erneuerung abgeschlossen",
  recovered: "Ursprünglicher Stand wiederhergestellt", failed: "Erneuerung fehlgeschlagen",
  unavailable: "Ausführungsstatus nicht erreichbar" };

class RequestError extends Error {
  constructor(public status: number, public detail: string) { super(detail); }
}
async function request<T>(path: string, body?: object): Promise<T> {
  const r = await apiFetch("/api/pki/" + path, body ? { method: "POST",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : { cache: "no-store" });
  if (!r.ok) {
    const value = await r.json().catch(() => null) as { detail?: unknown } | null;
    throw new RequestError(r.status, typeof value?.detail === "string" ? value.detail : "");
  }
  return await r.json() as T;
}
function explain(error: unknown, fallback: string) {
  if (error instanceof RequestError) {
    if (error.status === 401 || error.status === 403) return "Die Sitzung hat keine Freigabe. Bitte erneut anmelden und die Prüfung wiederholen.";
    if (error.status === 400 || error.status === 422) return error.detail || "Die Eingaben sind ungültig. Bitte die öffentlichen CA-Zertifikate prüfen.";
    if (error.status === 502 || error.status === 503) return error.detail ||
      "Der Host-Dienst konnte die Anfrage nicht abschließen. Bitte die Host-Anbindung und den Sicherungsnachweis prüfen lassen.";
  }
  return fallback + " Bitte die Verbindung prüfen und erneut versuchen.";
}
function publicPem(text: string) {
  return text.length <= 16384 && /^\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(text);
}

export function CaRenewalWizard({ mode, current, counts, onClose }: {
  mode: WizardMode; current: Lifecycle | null; counts: Counts | null; onClose: () => void;
}) {
  const [step, setStep] = useState(mode === "resume" ? 5 : 0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [root, setRoot] = useState("");
  const [intermediate, setIntermediate] = useState("");
  const [plan, setPlan] = useState<Plan | null>(null);
  const [readiness, setReadiness] = useState<Readiness | null>(null);
  const [infra, setInfra] = useState<Infrastructure | null>(null);
  const [lifecycle, setLifecycle] = useState<Lifecycle | null>(current);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [execution, setExecution] = useState<Execution | null>(null);
  const [trust, setTrust] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [replacePlan, setReplacePlan] = useState(false);
  const [source, setSource] = useState<"csr" | "manual">("csr");
  const [csr, setCsr] = useState("");
  const [csrStatus, setCsrStatus] = useState<{available: boolean; known_root_key_present?: boolean} | null>(null);
  const [issuanceId, setIssuanceId] = useState("");
  const [result, setResult] = useState("");
  const mounted = useRef(true);
  const checkOnly = mode === "check";
  const importOnly = mode === "import";
  const title = mode === "resume" ? "Erneuerung verfolgen" : checkOnly ? "Infrastruktur überprüfen" : importOnly ? "Bestehende CA-Zertifikate übernehmen" :
    mode === "intermediate" ? "Zwischenstelle erneuern" : "Gesamte Infrastruktur erneuern";

  useEffect(() => {
    if (mode === "full" || mode === "intermediate") {
      void request<{available: boolean; known_root_key_present?: boolean}>("csr-status")
        .then(setCsrStatus).catch(() => setCsrStatus({available: false}));
    }
  }, [mode]);

  const inspectSystem = useCallback(async () => {
    const [life, services] = await Promise.all([
      request<Lifecycle>("lifecycle"),
      apiFetch("/api/infrastructure", { cache: "no-store" }).then(r => { if (!r.ok) throw Error(); return r.json() as Promise<Infrastructure>; })
    ]);
    if (mounted.current) { setLifecycle(life); setInfra(services); }
    return { life, services };
  }, []);
  const poll = useCallback(async () => {
    try {
      const state = await request<Execution>("execution-status");
      if (!mounted.current) return;
      setExecution(state);
      if (state.phase === "unavailable") setError("Der Host meldet keinen erreichbaren Fortschritt. Bitte keinen zweiten Auftrag starten und den Status erneut abfragen.");
      else setError("");
      if (terminal(state.phase)) { setStep(6); setBusy(false); }
    } catch { if (mounted.current) setError("Der Fortschritt ist momentan nicht erreichbar. Starte keinen zweiten Auftrag. Aktualisiere den Status erneut."); }
  }, []);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => {
    if (step !== 5) return;
    void poll();
    const timer = window.setInterval(() => void poll(), 3000);
    return () => window.clearInterval(timer);
  }, [step, poll]);

  useEffect(() => {
    if (step === 6) void verify();
    // Run once when the host reports a terminal state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);

  async function begin() {
    setBusy(true); setError("");
    try {
      await inspectSystem();
      if (mode === "intermediate") {
        const response = await apiFetch("/api/ca/root-certificate", { cache: "no-store" });
        if (!response.ok) throw new RequestError(response.status, "Das aktuelle Root-Zertifikat ist nicht verfügbar.");
        const pem = await response.text();
        if (!publicPem(pem)) throw Error();
        setRoot(pem);
      }
      setStep(1);
    } catch (e) { setError(explain(e, "Die Systemprüfung konnte nicht abgeschlossen werden.")); }
    finally { setBusy(false); }
  }
  async function read(file: File | undefined, target: "root" | "intermediate") {
    setError(""); setPlan(null); setReadiness(null); setPreview(null);
    const set = target === "root" ? setRoot : setIntermediate;
    set("");
    if (!file) return;
    try {
      if (file.size > 16384) throw Error();
      const text = await file.text();
      if (!publicPem(text)) throw Error();
      set(text);
    } catch { setError("Bitte genau ein öffentliches PEM-Zertifikat pro Datei auswählen. Schlüsseldateien und Zertifikatspakete werden nicht angenommen."); }
  }
  async function validate(proposedRoot = root, proposedIntermediate = intermediate) {
    setBusy(true); setError("");
    try {
      const p = await request<Plan>("plan", { root: proposedRoot, intermediate: proposedIntermediate });
      if (mode === "intermediate" && p.root_changed) throw Error();
      if (!p.root_changed && !p.intermediate_changed) { setError("Beide Zertifikate entsprechen dem aktuellen Stand. Bitte eine geänderte CA auswählen."); return; }
      const r = await request<Readiness>("readiness", { root: proposedRoot, intermediate: proposedIntermediate });
      setPlan(p); setReadiness(r); setStep(2);
    } catch (e) { setError(explain(e, "Die CA-Kette konnte nicht geprüft werden.")); }
    finally { setBusy(false); }
  }
  async function createCsr() {
    setBusy(true); setError("");
    try {
      const result = await request<{ issuance_id: string; csr: string }>("csr-create", { confirmed: true });
      if (!/^[0-9a-f]{32}$/.test(result.issuance_id) || !result.csr.startsWith("-----BEGIN CERTIFICATE REQUEST-----")) throw Error();
      setIssuanceId(result.issuance_id); setCsr(result.csr);
    } catch (e) { setError(explain(e, "Die Anforderung konnte nicht erstellt werden.")); }
    finally { setBusy(false); }
  }
  function downloadCsr() {
    const url = URL.createObjectURL(new Blob([csr], { type: "application/pkcs10" }));
    const a = document.createElement("a"); a.href = url; a.download = "intermediate.csr"; a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function downloadRoot(useCurrent: boolean) {
    setError("");
    try {
      const response = await apiFetch("/api/ca/root-certificate", { cache: "no-store" });
      if (!response.ok) throw new RequestError(response.status, "Das aktuelle Root-Zertifikat ist nicht verfügbar.");
      const pem = await response.text();
      if (!publicPem(pem)) throw Error();
      if (useCurrent) setRoot(pem);
      const url = URL.createObjectURL(new Blob([pem], { type: "application/x-pem-file" }));
      const a = document.createElement("a"); a.href = url; a.download = "root.crt"; a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      return true;
    } catch (e) { setError(explain(e, "Das Root-Zertifikat konnte nicht heruntergeladen werden.")); return false; }
  }
  async function prepare() {
    if (!replacePlan) return;
    setBusy(true); setError("");
    try {
      const prepared = await request<{ prepared: boolean; plan_sha256: string }>("prepare", { root, intermediate, ...(issuanceId ? { issuance_id: issuanceId } : {}) });
      if (!prepared.prepared) throw Error();
      const p = await request<Preview>("approval-preview");
      if (!p.available || p.plan_sha256 !== prepared.plan_sha256 ||
        normal(p.new_root_sha256) !== normal(plan?.proposed.root.fingerprint) ||
        normal(p.new_intermediate_sha256) !== normal(plan?.proposed.intermediate.fingerprint))
        throw new RequestError(503, "Der vorbereitete Plan konnte nicht eindeutig bestätigt werden.");
      setPreview(p); setStep(importOnly ? 7 : 4);
      if (importOnly) setResult("Die öffentlichen CA-Zertifikate wurden in einen geprüften, ausstehenden Plan übernommen. Laufende Dienste bleiben unverändert.");
    } catch (e) { setError(explain(e, "Die Sicherung und der Rückweg konnten nicht bestätigt werden.")); }
    finally { setBusy(false); }
  }
  async function execute() {
    if (!preview?.plan_sha256 || !confirm || (preview.root_changed && !trust) || preview.lab) return;
    setBusy(true); setError("");
    try {
      const hash = preview.plan_sha256;
      const approved = await request<{ approved: boolean; plan_sha256: string }>("approve", {
        confirmation: "APPROVE " + hash, trust_confirmation: preview.root_changed ? "TRUST " + normal(preview.new_root_sha256) : ""
      });
      if (!approved.approved || approved.plan_sha256 !== hash) throw Error();
      const started = await request<{ started: boolean }>("execute", { confirmation: "EXECUTE " + hash });
      if (!started.started) throw Error();
      setStep(5); setExecution({ phase: "preparing" }); setBusy(false);
      window.dispatchEvent(new Event("hnc-pki-approval-updated"));
    } catch (e) {
      setError(explain(e, "Der Start wurde nicht bestätigt. Bitte zuerst den Ausführungsstatus prüfen."));
      const s = await request<Execution>("execution-status").catch(() => null);
      if (s && active(s.phase)) { setExecution(s); setStep(5); }
    } finally { setBusy(false); }
  }
  async function verify() {
    setBusy(true); setError("");
    try {
      let checked: Awaited<ReturnType<typeof inspectSystem>> | null = null;
      for (let attempt = 0; attempt < 10 && mounted.current; attempt++) {
        try { checked = await inspectSystem(); break; }
        catch {
          if (attempt < 9) await new Promise(resolve => window.setTimeout(resolve, 3000));
        }
      }
      if (!mounted.current) return;
      if (!checked) throw Error();
      const { life, services } = checked;
      setResult(execution?.phase === "completed" && life.chain_valid && life.status === "ok" && services.status === "ok"
        ? "Die Umstellung wurde abgeschlossen. Die aktuelle CA-Kette und die erreichbaren Dienste wurden erneut geprüft."
        : execution?.phase === "recovered" ? "Der Host meldet den erfolgreichen Rückweg. " + renewalFailureHint(execution.failure_code)
        : "Der Abschluss ist nicht vollständig bestätigt. Prüfe den Ausführungsstatus und die angezeigten Dienste, bevor du erneut startest.");
      setStep(7);
    } catch (e) { setError(explain(e, "Die Abschlussprüfung ist fehlgeschlagen.")); }
    finally { setBusy(false); }
  }
  const next = (label: string, action: () => void, disabled = false) => <button className="primary-button"
    disabled={busy || disabled} onClick={action}>{busy ? "Bitte warten …" : label} <ArrowRight size={16} /></button>;
  const stages = ["Erklärung", "Voraussetzungen", "Auswirkungen", "Sicherung", "Bestätigung", "Ausführung", "Ergebnis", "Weitere Schritte"];
  const checks = readiness?.checks.filter(c => c.status !== "manual") ?? [];
  const ready = checks.length > 0 && checks.every(c => c.status === "ok" || c.status === "not_needed");
  return <section className="ca-wizard">
    <button className="text-button" onClick={onClose}><ArrowLeft size={16} /> Zurück zur Vertrauensstelle</button>
    <div className="ca-wizard-header"><span className="eyebrow">Geführter Ablauf</span><h2>{title}</h2></div>
    {!checkOnly && <div className="ca-step-progress" aria-label={`Schritt ${step + 1} von 8`}>
      <span>Schritt {step + 1} von 8 · {stages[step]}</span><progress value={step + 1} max={8} /></div>}
    <div className="ca-wizard-content">
      {step === 0 && <>
        <h3>{checkOnly ? "Was wird überprüft?" : "Was passiert bei diesem Ablauf?"}</h3>
        <p>{checkOnly ? "Wir lesen den aktuellen Zustand der Vertrauensstelle und der angeschlossenen Dienste. Es werden keine Zertifikate geändert."
          : importOnly ? "Du kannst bereits ausgestellte öffentliche CA-Zertifikate auswählen und prüfen. Die Übernahme in einen vorbereiteten Plan ändert noch keine Dienste."
          : mode === "intermediate" ? "Die ausstellende Zwischenstelle wird ersetzt. Die Root bleibt erhalten. Betroffene Dienstzertifikate werden anschließend erneuert."
          : "Die Vertrauensstelle und die verwalteten Dienstzertifikate werden erneuert. Bei einer neuen Root müssen betroffene Geräte vorher den neuen Vertrauensanker erhalten."}</p>
        {(mode === "full" || mode === "intermediate") && <fieldset className="ca-source">
          <legend>{mode === "intermediate" ? "Wie möchtest du die Zwischenstelle erneuern?"
            : "Wie möchtest du die CA-Zertifikate vorbereiten?"}</legend>
          <label><input type="radio" name="ca-source" checked={source === "csr"}
            onChange={() => setSource("csr")} /> Anforderung für externe Root erstellen</label>
          <label><input type="radio" name="ca-source" checked={source === "manual"}
            onChange={() => { setSource("manual"); setIssuanceId(""); setCsr(""); }} /> Bereits vorbereitete Zertifikate importieren</label>
        </fieldset>}
        {!checkOnly && <p>Wir prüfen die Voraussetzungen und zeigen die Auswirkungen vor der Bestätigung. Eine Umstellung startet erst nach deiner ausdrücklichen Freigabe.</p>}
        {next(checkOnly ? "Prüfung starten" : "Voraussetzungen prüfen", () => void begin(), false)}
      </>}
      {step === 1 && (checkOnly ? <>
        <h3>Ergebnis der Überprüfung</h3>
        <div className="ca-check-list">
          {([["Root-CA", lifecycle?.root?.status === "valid"], ["Intermediate-CA", lifecycle?.intermediate?.status === "valid"],
            ["Vertrauenskette", lifecycle?.chain_valid], ["Nginx Proxy Manager", infra?.nginx_proxy_manager.reachable],
            ["DNS", infra?.technitium_dns.reachable], ["DNS-Verwaltung", infra?.technitium_web.reachable]] as const).map(([label, ok]) =>
            <div key={label}><span>{label}</span><b className={ok ? "ok" : "warning"}>{ok ? "In Ordnung" : "Prüfen"}</b></div>)}
        </div><button className="primary-button" onClick={onClose}>Fertig</button>
      </> : source === "csr" && !importOnly ? <>
        {csrStatus?.known_root_key_present && <div className="ca-alert"><ShieldAlert size={20} />
          Am bekannten Step-CA-Pfad liegt noch ein privater Root-Schlüssel. Prüfe eine getrennte Offline-Sicherung, bevor die Administration diese Kopie entfernt.</div>}
        {csrStatus?.available === false && <p className="warning">Die geschützte Host-Anbindung ist derzeit nicht verfügbar.</p>}
        <OfflineCaGuide intermediateOnly={mode === "intermediate"} csr={csr} busy={busy} available={csrStatus?.available === true}
          rootReady={!!root} intermediateReady={!!intermediate} onCreate={() => void createCsr()} onDownload={downloadCsr}
          onRootDownload={downloadRoot} onPurposeChange={() => { if (mode !== "intermediate") setRoot(""); setIntermediate(""); }}
          onRead={(file, target) => void read(file, target)} onValidate={() => void validate()} />
      </> : <>
        <h3>Öffentliche Zertifikate auswählen</h3>
        <p>Verwende bereits vorbereitete öffentliche PEM-Zertifikate. Der passende Intermediate-Schlüssel muss auf dem Host geschützt bereitstehen. Für einen neuen Schlüssel nutze den Ablauf mit Signaturanforderung.</p>
        <div className="file-grid">
          {mode !== "intermediate" && <label>Root-CA <small>Öffentliches Root-Zertifikat</small>
            <input type="file" accept=".crt,.cer,.pem" onChange={e => void read(e.target.files?.[0], "root")} /></label>}
          <label>Intermediate-CA <small>Von der vorgesehenen Root signiert</small>
            <input type="file" accept=".crt,.cer,.pem" onChange={e => void read(e.target.files?.[0], "intermediate")} /></label>
        </div>
        {next("Zertifikate und Dienste prüfen", () => void validate(), !root || !intermediate)}
      </>)}
      {step === 2 && <>
        <h3>Auswirkungen ansehen</h3>
        <p>{plan?.root_changed ? "Die Root ändert sich. Installiere den neuen Vertrauensanker vor der Umstellung auf allen betroffenen Geräten und prüfe seinen Fingerabdruck unabhängig." : "Die Root bleibt unverändert. Eine neue Verteilung des Vertrauensankers ist für diesen Wechsel nicht vorgesehen."}</p>
        <p>{plan?.intermediate_changed ? "Die Zwischenstelle wird ersetzt." : "Die Zwischenstelle bleibt unverändert."} Die Umstellung kann die Ausstellung und HTTPS-Verbindungen kurz unterbrechen.</p>
        <p>{counts ? `Aktuell sind ${counts.total} Dienstzertifikate erfasst. Der Host prüft den tatsächlichen Erneuerungsbestand vor der Freigabe.` : "Der Zertifikatsbestand konnte nicht geladen werden. Bitte erneut prüfen."}</p>
        {readiness && <div className="ca-check-list">{checks.map(c => <div key={c.name}><span>{c.name}</span>
          <b className={c.status === "ok" || c.status === "not_needed" ? "ok" : "warning"}>{c.status === "ok" ? "Geprüft" : c.status === "not_needed" ? "Entfällt" : "Prüfen"}</b></div>)}</div>}
        {next("Zur Sicherung", () => setStep(3), !ready || !counts)}
      </>}
      {step === 3 && <>
        <h3>Sicherung und Rückweg</h3>
        <p>Vor der Umstellung muss eine geprüfte, verschlüsselte Sicherung vorliegen. Der Host prüft den Sicherungsnachweis, den passenden Intermediate-Schlüssel und den Rückweg. Dabei werden noch keine Dienste umgestellt.</p>
        <p>Die Sicherung wird auf dem geschützten Host erstellt und auf dem getrennten Prüfsystem bestätigt. Fehlt sie, muss die Administration sie dort bereitstellen.</p>
        <p>Das Vorbereiten ersetzt einen vorhandenen Plan und hebt dessen Freigabe auf. Es stellt keine Dienste um.</p>
        <label className="ca-ack"><input type="checkbox" checked={replacePlan} onChange={e => setReplacePlan(e.target.checked)} /> Vorhandenen Plan ersetzen und seine Freigabe aufheben</label>
        {next("Sicherung prüfen und Plan vorbereiten", () => void prepare(), !replacePlan)}
      </>}
      {step === 4 && <>
        <h3>Erneuerung bestätigen</h3>
        <div className="ca-alert"><ShieldAlert size={20} /> Die CA wird umgestellt und die verwalteten Zertifikate werden erneuert und bereitgestellt. Bei Fehlern versucht der Host den vorbereiteten Rückweg.</div>
        {preview?.root_changed && <><p>Neuer Root-Fingerabdruck</p><code className="ca-fingerprint">{normal(preview.new_root_sha256)}</code>
          <button className="secondary-button" onClick={() => { const url = URL.createObjectURL(new Blob([root], { type: "application/x-pem-file" }));
            const a = document.createElement("a"); a.href = url; a.download = "neue-root-ca.crt"; a.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000); }}>Neue Root herunterladen</button>
          <label className="ca-ack"><input type="checkbox" checked={trust} onChange={e => setTrust(e.target.checked)} /> Neue Root auf betroffenen Geräten installiert und Fingerabdruck geprüft</label></>}
        <label className="ca-ack"><input type="checkbox" checked={confirm} onChange={e => setConfirm(e.target.checked)} /> Ich bestätige die angezeigten Auswirkungen und starte die Erneuerung.</label>
        {preview?.lab && <p className="warning">Laborbetrieb. Eine produktive Ausführung ist gesperrt.</p>}
        {next("Erneuerung starten", () => void execute(), !confirm || (!!preview?.root_changed && !trust) || !!preview?.lab)}
      </>}
      {step === 5 && <>
        <h3>Erneuerung läuft</h3><p role="status">{names[execution?.phase ?? ""] ?? "Status wird abgefragt …"}</p>
        {execution?.total !== undefined && execution.total > 0 && <><progress value={execution.verified ?? 0} max={execution.total} />
          <p>{execution.verified ?? 0} von {execution.total} Zertifikaten geprüft</p></>}
        <button className="secondary-button" onClick={() => void poll()}><RefreshCw size={15} /> Status aktualisieren</button>
      </>}
      {step === 6 && <>
        <h3>Ergebnis überprüfen</h3><p role="status">{names[execution?.phase ?? ""] ?? "Status unbekannt"}. Die aktuelle CA-Kette und die erreichbaren Dienste werden erneut geprüft.</p>
        {error && <button className="secondary-button" onClick={() => void verify()}>Erneut prüfen</button>}
      </>}
      {step === 7 && <>
        <CheckCircle2 className="ca-result-icon" size={26} /><h3>Weitere Schritte</h3><p role="status">{result}</p>
        {preview?.root_changed && <p>Prüfe den Zugriff von betroffenen Geräten. Entferne die bisherige Root erst nach abgeschlossener Umstellung und wenn sie für den Rückweg nicht mehr benötigt wird.</p>}
        <button className="primary-button" onClick={onClose}>Zurück zur Übersicht</button>
      </>}
      {step > 0 && step < 4 && !checkOnly && source === "manual" && <button className="text-button" onClick={() => { setStep(1); setError(""); setReplacePlan(false); }}><ArrowLeft size={15} /> Zertifikate bearbeiten</button>}
    {error && <p className="ca-alert" role="alert">{error}</p>}
    </div>
  </section>;
}
