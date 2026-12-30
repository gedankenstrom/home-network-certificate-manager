import { useEffect, useState } from "react";
import { ArrowLeft, ArrowRight, ShieldCheck } from "lucide-react";
import { apiFetch } from "./api";

type Status = { service: string; socket?: string; recovery?: string; configuration?: string;
  stage?: string; plan_sha256?: string; reason?: string; suggested?: Record<string, string> };
const quote = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";
const fields = [
  ["step", "Ordner der Step-CA", "/opt/hnc-services/step"],
  ["container", "Name des Step-CA-Containers", "step-ca"],
  ["url", "HTTPS-Adresse der Step-CA", "https://step-ca.example.internal:9000"],
  ["password", "Geschützte CA-Passwortdatei auf dem Host", "/root/…"],
  ["archive", "Geprüftes verschlüsseltes Gesamtarchiv auf dem Host", "/root/…"],
  ["receipt", "Signierter Prüfbericht auf dem Host", "/root/…"],
  ["public", "Öffentlicher Prüfschlüssel auf dem Host", "/root/…"],
] as const;

export function ProtectedCaSetup({ onClose, onReady, onPrepared, embedded = false }: {
  onClose: () => void; onReady: () => void; onPrepared?: () => void; embedded?: boolean
}) {
  const [status, setStatus] = useState<Status | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [step, setStep] = useState(0);
  const [values, setValues] = useState<Record<string, string>>({});
  const [confirmed, setConfirmed] = useState(false);
  const [done, setDone] = useState(false);
  async function check() {
    setBusy(true); setMessage(""); setConfirmed(false);
    try {
      const response = await apiFetch("/api/pki/setup-status", { cache: "no-store" });
      if (!response.ok) throw Error();
      const next = await response.json() as Status;
      setStatus(next);
      if (next.stage === "present" && next.plan_sha256) onPrepared?.();
      if (next.suggested) setValues(current => ({ ...next.suggested, ...current }));
    } catch { setStatus({ service: "unreachable" }); }
    finally { setBusy(false); }
  }
  useEffect(() => { if (embedded) void check(); }, [embedded]);
  async function activate() {
    if (!confirmed || !status?.plan_sha256) return;
    setBusy(true); setMessage("");
    try {
      const response = await apiFetch("/api/pki/setup-activate", { method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ plan_sha256: status.plan_sha256, confirmed: true }) });
      if (!response.ok || !(await response.json()).configured) throw Error();
      setDone(true); onReady();
    } catch { setMessage("Die Einrichtung konnte nicht aktiviert werden. Bitte erneut prüfen. Die CA wurde nicht umgestellt."); }
    finally { setBusy(false); }
  }
  const complete = fields.every(([key]) => values[key]?.trim());
  const command = complete ? "sudo python3 /opt/cert-manager/bin/pki-protected-setup.py stage " +
    [["step", "--step-directory"], ["container", "--container"], ["url", "--ca-url"],
      ["password", "--password-file"], ["archive", "--archive"], ["receipt", "--receipt"],
      ["public", "--public-key"]].map(([key, flag]) => flag + " " + quote(values[key].trim())).join(" ") + " --apply-layout" : "";
  return <section className="protected-ca-setup" aria-label="Geschützte CA-Verwaltung einrichten">
    {!embedded && <><button className="text-button" onClick={onClose}><ArrowLeft size={16}/> Zurück</button>
    <h2><ShieldCheck size={20}/> Geschützte CA-Verwaltung einrichten</h2>
    <p>Hier richtest du die geschützte Wartung ein. Deine laufende CA wird dabei nicht umgestellt.</p></>}
    {!status && <button className="primary-button" disabled={busy} onClick={() => void check()}>{busy ? "Prüft …" : "Voraussetzungen prüfen"}</button>}
    {status && !done && <>
      {status.service !== "active" && <><h3>Einrichtungsdienst fehlt oder ist nicht erreichbar</h3>
        <p>{status.service === "missing" ? "Der zusätzliche Host-Dienst ist noch nicht installiert. Installiere den aktuellen Projektstand auf dem Host." :
          "Der Host-Agent oder der Einrichtungsdienst ist momentan nicht erreichbar. Prüfe den Host-Dienst und dessen Verbindung."}</p>
        {status.service === "inactive" && <><p>Wenn der aktuelle Dienst bereits installiert ist, kann die Administration ihn im Host-Terminal starten.</p>
          <pre>sudo systemctl enable --now cert-manager-pki-setup.socket</pre></>}
        <button className="secondary-button" disabled={busy} onClick={() => void check()}>Erneut prüfen</button></>}
      {status.service === "active" && status.configuration === "present" && <><h3>Einrichtung vorhanden</h3>
        <p>Freigabedienst und Wiederherstellung müssen zusätzlich erreichbar und aktiviert sein. Prüfe den Status der CA-Verwaltung erneut.</p>
        <button className="secondary-button" disabled={busy} onClick={() => void check()}>Status prüfen</button></>}
      {status.service === "active" && status.stage === "present" && status.plan_sha256 && <>
        <h3>Geschützte Einrichtung aktivieren</h3><p>Der vorbereitete Plan und die Sicherung wurden auf dem Host geprüft. Die Aktivierung startet keine CA-Umstellung.</p>
        <label><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)}/> Ich möchte die geschützten Wartungsdienste aktivieren.</label>
        <button className="primary-button" disabled={!confirmed || busy} onClick={() => void activate()}>{busy ? "Aktiviert …" : "Wartung aktivieren"}</button></>}
      {status.service === "active" && status.configuration === "missing" && status.stage !== "present" && <>
        {step === 0 && <><h3>1. Sicherung vorbereiten</h3><p>Für die Wartung wird eine vollständige verschlüsselte Sicherung mit einem unabhängig geprüften, signierten Nachweis benötigt. Ein Root-Backup allein reicht nicht aus.</p>
          <details><summary>Wie bekomme ich den Prüfbericht?</summary>
            <p>Die Administration erstellt zuerst eine konsistente Sicherung von Step-CA, ACME, Proxy Manager, DNS und Manager-Konfiguration. Laufende Datenbanken dürfen nicht einfach kopiert werden.</p>
            <p>Nach der Verschlüsselung mit age prüft ein getrenntes System das Archiv und die Wiederherstellung. Dort wird der Bericht mit dem separaten Signaturschlüssel erstellt. Die private age-Identität und der private Signaturschlüssel bleiben dort.</p>
            <pre>python3 bin/pki-production-approval.py receipt --archive /pfad/snapshot.tar.age --identity /geschuetzt/age-identity --signing-key /geschuetzt/signing.key --output /geschuetzt/receipt.json</pre>
            <p>Übertrage nur das verschlüsselte Archiv, den Bericht und den zuvor unabhängig geprüften öffentlichen Signaturschlüssel auf den Host. Die Dateien müssen dort root-geschützt sein.</p>
          </details>
          {status.stage === "invalid" && <p>{status.reason === "backup_or_plan" ? "Der Sicherungsnachweis oder Ausgangsplan stimmt nicht mehr. Die Administration muss die geprüften Eingaben kontrollieren." :
            status.reason === "unit_mismatch" ? "Die installierten Host-Dienste passen nicht zum Projektstand. Bitte die Dienstdateien abgleichen." :
            "Die Host-Vorprüfung ist fehlgeschlagen. Prüfe CA-Verbindung, Dateirechte sowie die Zuordnung der Zertifikate im Proxy Manager."} Einen vorhandenen geschützten Plan nicht löschen.</p>}
          {status.stage === "invalid" && <button className="secondary-button" disabled={busy} onClick={() => void check()}>Erneut prüfen</button>}
          {status.stage !== "invalid" && <>
          <button className="primary-button" onClick={() => setStep(1)}>Sicherung liegt geprüft vor <ArrowRight size={16}/></button></>}
        </>}
        {step === 1 && <><h3>2. Ausgangsplan vorbereiten</h3><p>Trage nur Dateipfade und öffentliche Verbindungsdaten ein. Keine Passwörter oder Schlüssel einfügen. Der Befehl prüft die Angaben und erstellt geschützte Planungsdateien auf dem Host.</p>
          <div className="protected-setup-fields">{fields.map(([key, label, placeholder]) => <label key={key}>{label}
            <input value={values[key] ?? ""} placeholder={placeholder} onChange={e => setValues({...values, [key]:e.target.value})}/></label>)}</div>
          {command && <><pre style={{whiteSpace:"pre-wrap", overflowWrap:"anywhere"}}>{command}</pre><button className="secondary-button" onClick={() => { void navigator.clipboard.writeText(command).then(() => setMessage("Befehl kopiert."), () => setMessage("Bitte den Befehl markieren und kopieren.")); }}>Befehl kopieren</button></>}
          <p>Führe den Befehl im Host-Terminal aus. Falls nötig, wird nach Prüfung der Sicherung eine gesonderte Bestätigung für die CA-Dateirechte abgefragt. Danach hier erneut prüfen.</p>
          <button className="secondary-button" disabled={busy} onClick={() => void check()}>Erneut prüfen</button>
          <button className="text-button" onClick={() => setStep(0)}>Zurück</button></>}
      </>}
    </>}
    {done && <><h3>Einrichtung aktiviert</h3><p>Prüfe jetzt die CA-Verwaltung im Dashboard. Eine Erneuerung braucht weiterhin eine gesonderte Freigabe.</p>
      <button className="primary-button" onClick={onClose}>Zurück zur CA</button></>}
    {message && <p role="status">{message}</p>}
  </section>;
}
