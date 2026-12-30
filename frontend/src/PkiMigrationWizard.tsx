import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { apiFetch } from "./api";
import { DownloadHint } from "./DownloadHint";

type Preview = {
  available: boolean; lab?: boolean; plan_sha256?: string; root_changed?: boolean;
  current_root_sha256?: string; new_root_sha256?: string; new_intermediate_sha256?: string;
};
type Execution = {
  available: boolean; phase: string; approved_plan_sha256?: string;
  plan_sha256?: string; verified?: number; total?: number;
};
type Props = { currentRoot: string; newRoot: string; intermediate: string; rootPem: string; intermediatePem: string };

const normalize = (value?: string) => (value ?? "").replaceAll(":", "").toUpperCase();
const running = (phase?: string) => ["preparing", "ready", "switching", "renewing", "verifying", "recovering"].includes(phase ?? "");
const phaseNames: Record<string, string> = {
  idle: "Kein Wechsel aktiv", preparing: "Sicherung wird vorbereitet", ready: "Sicherung bereit",
  switching: "CA wird umgestellt", renewing: "Zertifikate werden erneuert",
  verifying: "Abschlussprüfung läuft", recovering: "Rückweg läuft", completed: "Umstellung abgeschlossen",
  recovered: "Ursprünglicher Stand wiederhergestellt", failed: "Ausführung fehlgeschlagen",
  unavailable: "Status nicht verfügbar"
};

async function request<T>(path: string, body?: object): Promise<T> {
  const response = await apiFetch("/api/pki/" + path, body ? {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
  } : { cache: "no-store" });
  if (!response.ok) throw new Error("Anfrage fehlgeschlagen");
  return await response.json() as T;
}

export function PkiMigrationWizard({ currentRoot, newRoot, intermediate, rootPem, intermediatePem }: Props) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [status, setStatus] = useState<Execution | null>(null);
  const [approval, setApproval] = useState("");
  const [execution, setExecution] = useState("");
  const [trustConfirmed, setTrustConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [statusError, setStatusError] = useState(false);
  const [checked, setChecked] = useState(false);
  const [replaceConfirmed, setReplaceConfirmed] = useState(false);
  const mounted = useRef(true);
  const pendingStatus = useRef(false);
  const matches = !!preview?.available && !!preview.plan_sha256 &&
    normalize(preview.current_root_sha256) === normalize(currentRoot) &&
    normalize(preview.new_root_sha256) === normalize(newRoot) &&
    normalize(preview.new_intermediate_sha256) === normalize(intermediate);
  const approved = matches && status?.available === true &&
    status.approved_plan_sha256 === preview?.plan_sha256;

  const loadStatus = useCallback(async () => {
    if (pendingStatus.current) return;
    pendingStatus.current = true;
    try {
      const next = await request<Execution>("execution-status");
      if (mounted.current) {
        setStatus(previous => next.phase === "unavailable" && running(previous?.phase) ? previous : next);
        setStatusError(next.phase === "unavailable");
      }
    } catch {
      if (mounted.current) setStatusError(true);
    } finally { pendingStatus.current = false; }
  }, []);

  useEffect(() => {
    mounted.current = true;
    void loadStatus();
    return () => { mounted.current = false; };
  }, [loadStatus]);
  useEffect(() => {
    if (!running(status?.phase)) return;
    const timer = window.setInterval(() => void loadStatus(), 3000);
    return () => window.clearInterval(timer);
  }, [status?.phase, loadStatus]);

  const inspect = async () => {
    setBusy(true); setMessage(""); setPreview(null); setChecked(false);
    setApproval(""); setExecution(""); setTrustConfirmed(false);
    try {
      setPreview(await request<Preview>("approval-preview"));
      setChecked(true);
      await loadStatus();
    } catch { setMessage("Der Host-Plan konnte nicht geprüft werden. Bitte Host-Verbindung und Einrichtung prüfen."); }
    finally { setBusy(false); }
  };
  const approve = async () => {
    if (!matches || !preview?.plan_sha256 || approval !== "APPROVE " + preview.plan_sha256 ||
      (preview.root_changed && !trustConfirmed)) return;
    setBusy(true); setMessage("");
    try {
      const result = await request<{ approved: boolean; plan_sha256: string }>("approve", {
        confirmation: approval, trust_confirmation: preview.root_changed ? "TRUST " + normalize(newRoot) : ""
      });
      if (!result.approved || result.plan_sha256 !== preview.plan_sha256) throw new Error();
      setMessage("Freigabe dokumentiert. Die CA wurde noch nicht umgestellt.");
      setApproval(""); setTrustConfirmed(false);
      await loadStatus();
      window.dispatchEvent(new Event("hnc-pki-approval-updated"));
    } catch { setMessage("Freigabe nicht bestätigt. Bitte den Host-Plan erneut prüfen."); }
    finally { setBusy(false); }
  };
  const prepare = async () => {
    if (!rootPem || !intermediatePem || !replaceConfirmed) return;
    setBusy(true); setMessage(""); setPreview(null); setChecked(false);
    setApproval(""); setExecution(""); setTrustConfirmed(false);
    try {
      const result = await request<{ prepared: boolean }>("prepare", { root: rootPem, intermediate: intermediatePem });
      if (!result.prepared) throw new Error();
      setReplaceConfirmed(false);
      const verified = await request<Preview>("approval-preview");
      setPreview(verified); setChecked(true);
      setMessage("Host-Plan vorbereitet. Frühere Freigaben sind aufgehoben. Prüfe nun die Angaben.");
      await loadStatus();
    } catch {
      setMessage("Host-Plan konnte nicht vorbereitet werden. Prüfe Sicherungsnachweis, passenden Intermediate-Schlüssel und Host-Konfiguration.");
    } finally { setBusy(false); }
  };
  const start = async () => {
    if (!approved || execution !== "EXECUTE " + preview?.plan_sha256 || running(status?.phase)) return;
    setBusy(true); setMessage("");
    try {
      const result = await request<{ started: boolean }>("execute", { confirmation: execution });
      if (!result.started) throw new Error();
      setMessage("Umstellung angefordert. Der Host prüft den Abschluss und den Rückweg.");
      setExecution(""); setStatus({ available: false, phase: "preparing" });
      await loadStatus();
    } catch {
      setMessage("Start nicht bestätigt. Bitte zuerst den Ausführungsstatus prüfen.");
      await loadStatus();
    } finally { setBusy(false); setExecution(""); }
  };
  const downloadRoot = () => {
    const url = URL.createObjectURL(new Blob([rootPem], { type: "application/x-pem-file" }));
    const link = document.createElement("a");
    link.href = url; link.download = "neue-root-ca.crt"; link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return <section className="panel compact-panel">
    <div className="panel-title"><ShieldCheck /> Geführte CA-Umstellung</div>
    <p className="view-note">Der Host führt nur einen geprüften und ausdrücklich freigegebenen Plan aus.
      Die Umstellung kann Dienste kurz unterbrechen.</p>
    {!rootPem && <p className="view-note">Wähle oben die beiden öffentlichen CA-Zertifikate
      und prüfe den Migrationsplan. Laufende Aufträge werden hier weiterhin angezeigt.</p>}
    {rootPem && <div className="pki-readiness">
      <h3>1. Host-Plan abgleichen</h3>
      {!matches && <>
        <p className="view-note">Der Host prüft den vollständigen Bestand, die Sicherung und den
          geschützten Intermediate-Schlüssel. Dienste bleiben unverändert.</p>
        <label className="pki-confirmation"><span><input type="checkbox" checked={replaceConfirmed}
          onChange={e => setReplaceConfirmed(e.target.checked)} /> Vorherigen Plan ersetzen und seine Freigabe aufheben</span></label>
        <button className="primary-button" disabled={busy || !replaceConfirmed || running(status?.phase)}
          onClick={() => void prepare()}>Host-Plan vorbereiten</button>
      </>}
      <button className="secondary-button" disabled={busy || running(status?.phase)} onClick={() => void inspect()}>
        <RefreshCw size={15} /> {busy ? "Bitte warten …" : "Vorhandenen Host-Plan abgleichen"}
      </button>
      {checked && !preview?.available && <p className="warning">Kein prüfbarer Host-Plan verfügbar.
        Prüfe die Host-Einrichtung und den Sicherungsnachweis.</p>}
      {preview?.available && !matches && <p className="warning">Der Host-Plan gehört zu einer anderen CA-Kette.
        Bitte die vorgeschlagenen Zertifikate und den Host-Plan abgleichen.</p>}
      {matches && <p className="ok">Host-Plan und ausgewählte CA-Kette stimmen überein.</p>}
      {preview?.lab && <p className="warning">Laborfreigabe · Ausführung auf der produktiven CA ist gesperrt.</p>}
    </div>}
    {matches && <div className="pki-readiness">
      <h3>2. Vertrauen und Freigabe</h3>
      <small>Plan SHA-256</small><code style={{ display: "block", overflowWrap: "anywhere" }}>{preview?.plan_sha256}</code>
      {preview?.root_changed && <>
        <p className="warning">Installiere die neue Root CA vor dem Wechsel auf allen betroffenen Geräten.
          Prüfe den Fingerabdruck über einen vertrauenswürdigen Weg. Lass die bisherige Root für den Rückweg installiert.</p>
        <code style={{ display: "block", overflowWrap: "anywhere" }}>{normalize(newRoot)}</code>
        <button className="secondary-button" onClick={downloadRoot}>Vorgeschlagene Root herunterladen</button>
        <DownloadHint kind="necessary" location="Downloads auf deinem Gerät."
          next="Fingerabdruck unabhängig vergleichen, Root auf betroffenen Geräten installieren und anschließend bestätigen."
          reuse="Das öffentliche Zertifikat für weitere Geräte aufbewahren." />
        <label className="pki-confirmation"><span>
          <input type="checkbox" checked={trustConfirmed} onChange={e => setTrustConfirmed(e.target.checked)} />
          {" "}Vertrauensanker auf den betroffenen Geräten installiert und geprüft
        </span></label>
      </>}
      <label className="pki-confirmation"><span>Freigabe exakt eingeben</span>
        <code>APPROVE {preview?.plan_sha256}</code>
        <input value={approval} onChange={e => setApproval(e.target.value)} autoComplete="off" spellCheck={false} />
      </label>
      <button className="secondary-button" disabled={busy || approval !== "APPROVE " + preview?.plan_sha256 ||
        (!!preview?.root_changed && !trustConfirmed)} onClick={() => void approve()}>Freigabe dokumentieren</button>
    </div>}
    {(matches || running(status?.phase) || status?.phase === "recovered" || status?.phase === "completed" || status?.phase === "failed") && <div className="pki-readiness">
      <h3>3. Umstellung und Fortschritt</h3>
      <button className="secondary-button" disabled={busy} onClick={() => void loadStatus()}>
        <RefreshCw size={15} /> Status aktualisieren
      </button>
      {statusError && <p className="warning">Status nicht erreichbar. Vor einem erneuten Start den Host-Status prüfen.</p>}
      {status && <p role="status">{phaseNames[status.phase] ?? "Status unbekannt"}
        {status.total !== undefined && ` · ${status.verified ?? 0}/${status.total} geprüft`}</p>}
      {running(status?.phase) && status?.total !== undefined && status.total > 0 &&
        <progress value={status.verified ?? 0} max={status.total} aria-label="Geprüfte Zertifikate" />}
      {approved && !statusError && !preview?.lab && !running(status?.phase) && <>
        <p className="view-note">Der Start wechselt die CA und erneuert die geplanten Zertifikate mit NPM-Deployment.</p>
        <label className="pki-confirmation"><span>Umstellung ausdrücklich bestätigen</span>
          <code>EXECUTE {preview?.plan_sha256}</code>
          <input value={execution} onChange={e => setExecution(e.target.value)} autoComplete="off" spellCheck={false} />
        </label>
        <button className="secondary-button" disabled={busy || execution !== "EXECUTE " + preview?.plan_sha256}
          onClick={() => void start()}>Umstellung starten</button>
      </>}
    </div>}
    {message && <p role="status">{message}</p>}
  </section>;
}
