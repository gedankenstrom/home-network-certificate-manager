import { useEffect, useState } from "react";
import { apiFetch } from "./api";
import { DownloadHint } from "./DownloadHint";
import { validatePublicFile } from "./publicFiles";
import { acceptBackup, backupMessage, backupRequest, finishBackup, flowBackup, pendingBackup, rememberDownload, recoverBackup, type BackupJob } from "./backupJob";

type Backup = BackupJob;
const running = (phase: string) => ["queued", "checking", "stopping", "copying", "restarting", "encrypting", "verifying"].includes(phase);

export function CaBaselineRefresh({ onRefreshed, onCancel, prerequisite }: { prerequisite: boolean; onRefreshed: () => void; onCancel: () => void }) {
  const [backup, setBackup] = useState<Backup>({ phase: "idle" });
  const [recipient, setRecipient] = useState("");
  const [keyChangeConfirmed, setKeyChangeConfirmed] = useState(false);
  const [verified, setVerified] = useState<string | null>(null);
  const [lookupFailed, setLookupFailed] = useState(false);
  const [lookup, setLookup] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setLookupFailed(false);
    void apiFetch("/api/pki/setup-status", { cache: "no-store", signal: controller.signal })
      .then(async r => {
        if (!r.ok) throw Error();
        const status = await r.json();
        if (controller.signal.aborted) return;
        if (status.service !== "active" || status.configuration !== "present") throw Error();
        const key = status.verified_recipient ?? "";
        if (key && !/^age1[a-z0-9]{58}$/.test(key)) throw Error();
        setVerified(key); setRecipient(key);
      }).catch(() => { if (!controller.signal.aborted) setLookupFailed(true); });
    return () => controller.abort();
  }, [lookup]);
  const [confirm, setConfirm] = useState(false);
  const [downloadedFor, setDownloadedFor] = useState(() => pendingBackup("baseline")?.downloadedFor);
  const saved = !!downloadedFor && downloadedFor === backup.archive_sha256;
  function setSaved(value: boolean) {
    const digest = value ? backup.archive_sha256 : undefined;
    setDownloadedFor(digest); rememberDownload(jobId, digest);
  }
  const [statusLoaded, setStatusLoaded] = useState(false);
  const [jobId, setJobId] = useState(() => pendingBackup("baseline")?.id ?? "");
  const [changingKey, setChangingKey] = useState(false);
  const [bundle, setBundle] = useState<{ receipt: string; public_key: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [platform, setPlatform] = useState<"macOS" | "Windows" | "Linux">(
    /Macintosh|Mac OS X/.test(navigator.userAgent) ? "macOS" : /Windows/.test(navigator.userAgent) ? "Windows" : "Linux");
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    let cancelled = false;
    async function poll() {
      try {
        const r = await apiFetch("/api/pki/wizard-backup-status", { cache: "no-store" });
        if (!r.ok) throw Error();
        const recovered = await recoverBackup("baseline", await r.json() as Backup);
        const value = flowBackup("baseline", recovered.job);
        if (cancelled) return;
        setBackup(value); setStatusLoaded(true);
        setError(old => recovered.rejected ? "Der Auftrag ist auf diesem Host nicht bestätigt. Bitte vor einem erneuten Start den Schlüssel prüfen." :
          old === "Verbindung unterbrochen. Der Status wird erneut geprüft." ? "" : old);
      } catch {
        if (!cancelled) setError("Verbindung unterbrochen. Der Status wird erneut geprüft.");
      }
    }
    void poll();
    const timer = window.setInterval(() => void poll(), 5000);
    return () => { cancelled = true; window.clearInterval(timer); };
  }, []);
  const valid = /^age1[a-z0-9]{58}$/.test(recipient.trim());
  const differentKey = valid && !!verified && verified !== recipient.trim();
  const canStart = verified !== null && valid && confirm && (!differentKey || keyChangeConfirmed);
  const matching = !changingKey && !!jobId && backup.request_id === jobId && backup.phase === "ready" && backup.recipient === recipient.trim() &&
    /^[0-9a-f]{64}$/.test(backup.archive_sha256 ?? "");
  const command = platform === "macOS" && matching ? `python3 "$HOME/Downloads/hnc-pruefung.pyz" workspace --archive-sha256 ${backup.archive_sha256}` :
    platform === "Windows" ? '$tool = Join-Path $env:USERPROFILE "Downloads\\hnc-pruefung.pyz"\n$linuxTool = (wsl wslpath -a "$tool").Trim()\nwsl python3 "$linuxTool" guide' :
    'python3 "$HOME/Downloads/hnc-pruefung.pyz" guide';
  async function start() {
    if (!canStart || busy) return;
    setBusy(true); setError(""); setBundle(null); setSaved(false);
    const job = backupRequest("baseline", recipient.trim(), backup);
    setChangingKey(false);
    setJobId(job.id); setBackup({ phase: "queued", request_id: job.id });
    try {
      const r = await apiFetch("/api/pki/wizard-backup-start", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ recipient: recipient.trim(), confirmed: confirm, request_id: job.id }) });
      if (!r.ok) throw Error();
      acceptBackup("baseline", job.id);
      setBackup({ phase: "queued", request_id: job.id });
      setConfirm(false);
    } catch { setError("Der Start wurde nicht bestätigt. Der Status wird geprüft. Ein erneuter Versuch verwendet denselben Auftrag."); }
    finally { setBusy(false); }
  }
  function changeKey() {
    setChangingKey(true); setKeyChangeConfirmed(false);
    setRecipient(""); setConfirm(false); setSaved(false); setBundle(null); setError("");
  }
  async function select(file?: File) {
    setBundle(null); setConfirm(false); setError("");
    if (!file) return;
    try {
      if (file.size > 16384) throw Error();
      const text = await file.text();
      if (/PRIVATE KEY|AGE-SECRET-KEY/i.test(text)) throw Error();
      const data = JSON.parse(text);
      if (data.version !== 1 || typeof data.public_key !== "string" || !data.receipt) throw Error();
      const receipt = JSON.stringify(data.receipt);
      if (validatePublicFile(receipt, "receipt") || validatePublicFile(data.public_key, "key") ||
          receipt.length > 4096 || data.public_key.length > 4096) throw Error();
      if (data.receipt.record.archive_sha256 !== backup.archive_sha256) {
        setError("Dieser Nachweis gehört zu einer anderen Sicherung. Prüfe den zuletzt heruntergeladenen Stand erneut.");
        return;
      }
      setBundle({ receipt, public_key: data.public_key });
    } catch { setError("Wähle dashboard-nachweis.json. Private Schlüssel niemals hochladen."); }
  }
  async function apply() {
    if (!bundle || !confirm) return;
    setBusy(true); setError("");
    try {
      const r = await apiFetch("/api/pki/baseline-refresh", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...bundle, confirmed: true }) });
      const data = await r.json();
      if (!r.ok || !data.refreshed) throw Error(typeof data.detail === "string" ? data.detail : "");
      finishBackup("baseline", jobId);
      onRefreshed();
    } catch (e) { setError(e instanceof Error && e.message ? e.message :
      "Übernahme nicht bestätigt. Bitte den Systemzustand prüfen lassen, bevor du erneut startest."); }
    finally { setBusy(false); }
  }
  return <section className="ca-source">
    <h3>Ausgangssicherung aktualisieren</h3>
    {prerequisite && <p>Diese Sicherung gehört zur Prüfung der Voraussetzungen. Nach der Übernahme prüft der Assistent die Voraussetzungen erneut und führt dich zur Vorbereitung der Erneuerung.</p>}
    {verified === null && (lookupFailed ? <>
      <p role="alert">Der geprüfte Sicherungsschlüssel konnte nicht abgefragt werden.</p>
      <button className="secondary-button" onClick={() => setLookup(n => n + 1)}>Erneut prüfen</button>
    </> : <p role="status">Sicherungsschlüssel wird geladen …</p>)}
    {verified !== null && !statusLoaded && !error && <p role="status">Sicherungsstatus wird geprüft …</p>}
    {verified !== null && statusLoaded && !matching && !running(backup.phase) && !(backup.phase === "failed" && backup.services_restored === false) && <>
      <p>Nach dem Root-Wechsel braucht der Plan eine Sicherung der jetzt aktiven Root.</p>
      {verified && !changingKey && recipient === verified ? <>
        <p>Die neue Sicherung verwendet den Schlüssel der zuletzt geprüften Ausgangssicherung.</p>
        <code style={{overflowWrap: "anywhere"}}>{verified}</code>
        <button type="button" className="text-button" disabled={busy} onClick={changeKey}>Sicherungsschlüssel wechseln</button>
      </> : <>
      {!verified && <p>Für diesen Plan fehlt die Schlüsselzuordnung. Gib den öffentlichen Schlüssel einmal ein. Nach erfolgreicher Prüfung und Übernahme wird er wiederverwendet.</p>}
      {verified && <button type="button" className="text-button" disabled={busy} onClick={() => {
        setChangingKey(false); setRecipient(verified); setKeyChangeConfirmed(false); setConfirm(false);
      }}>Geprüften Schlüssel beibehalten</button>}
      <p>Verwende wieder den Sicherungsschlüssel aus der Einrichtung. Der folgende Befehl zeigt auf dem Mac den öffentlichen Schlüssel aus dem Standardordner an. Kopiere die gesamte Ausgabe ab age1.</p>
      <pre>age-keygen -y "$HOME/HNC-Schluessel/backup.key"</pre>
      <label className="setup-field">Öffentlicher age-Schlüssel
        <input value={recipient} onChange={e => { setRecipient(e.target.value.trim()); setConfirm(false); setKeyChangeConfirmed(false); }}
          placeholder="age1…" autoComplete="off" spellCheck={false}/></label>
      {differentKey && <>
        <p role="alert">Der Schlüssel weicht von der geprüften Ausgangssicherung ab. Ein Root-Wechsel erfordert keinen neuen Sicherungsschlüssel. Vergleiche die Eingabe mit der Ausgabe von age-keygen auf dem Prüfrechner.</p>
        <label className="ca-ack"><input type="checkbox" checked={keyChangeConfirmed}
          onChange={e => { setKeyChangeConfirmed(e.target.checked); setConfirm(false); }}/>
          Ich wechsle bewusst den Sicherungsschlüssel und habe den passenden privaten Schlüssel.</label>
      </>}
      </>}
      <p>Die Dienste halten für die Sicherung kurz an und starten wieder.</p>
      <label className="ca-ack"><input type="checkbox" checked={confirm} onChange={e => setConfirm(e.target.checked)}/>
        Ich bestätige das kurze Anhalten der Dienste.</label>
      <button className="primary-button" disabled={!canStart || busy} onClick={() => void start()}>Neue Sicherung erstellen</button>
    </>}
    {matching && <>
      <p>Diese Sicherung wurde für folgenden öffentlichen Schlüssel erstellt.</p>
      <code style={{overflowWrap: "anywhere"}}>{backup.recipient}</code>
      <button className="text-button" disabled={busy} onClick={changeKey}>Anderen öffentlichen Schlüssel verwenden</button>
    </>}
    {running(backup.phase) && <p role="status">{backupMessage(backup)} Der Status wird automatisch aktualisiert.</p>}
    {backup.phase === "failed" && <p role="alert">{backupMessage(backup)}</p>}
    {matching && !saved && <>
      <p>Lade die neue Sicherung auf deinen Prüfrechner herunter.</p>
      <a className="secondary-button" href="/api/pki/wizard-backup-download" download="hnc-pki-snapshot.tar.age">Sicherung herunterladen</a>
      <DownloadHint kind="backup" location="Downloads auf deinem Prüfrechner."
        next="Danach die Sicherung mit deinem bisherigen Schlüssel prüfen." reuse="Archiv und private Schlüssel getrennt sicher aufbewahren."/>
      <label className="ca-ack"><input type="checkbox" checked={saved} onChange={e => setSaved(e.target.checked)}/> Sicherung heruntergeladen</label>
    </>}
    {matching && saved && !bundle && <>
      <p>Prüfe die Sicherung auf deinem getrennten Rechner. Falls du den Nachweis bereits erstellt hast, wähle ihn unten direkt aus.</p>
      <button className="text-button" onClick={() => setSaved(false)}>Zurück zum Download</button>
      <a className="secondary-button" href="/hnc-pruefung.pyz" download="hnc-pruefung.pyz">Prüfwerkzeug herunterladen</a>
      <DownloadHint kind="necessary" location="Downloads auf deinem Prüfrechner." next="Verwende das aktuelle Prüfwerkzeug. Passe bei nummerierten Downloads den Dateinamen des Werkzeugs im Befehl an."/>
      <label className="setup-field">Betriebssystem
        <select value={platform} onChange={e => { setPlatform(e.target.value as typeof platform); setCopied(false); }}>
          <option>macOS</option><option>Windows</option><option>Linux</option>
        </select></label>
      {platform === "Windows" && <p>In PowerShell ausführen. Ubuntu unter WSL und die Prüfprogramme müssen vorbereitet sein.</p>}
      <pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{command}</pre>
      <button className="secondary-button" onClick={() => { void navigator.clipboard?.writeText(command).then(() => setCopied(true)).catch(() => setCopied(false)); }}>
        {copied ? "Kopiert" : "Befehl kopieren"}</button>
      <p>{platform === "macOS" ? "Das Werkzeug findet die Sicherung in Downloads anhand ihrer Prüfsumme." : "Wähle die neue .tar.age-Datei."} Nach der Prüfung öffnet sich der Ordner mit dashboard-nachweis.json.</p>
    </>}
    {matching && saved && <>
      <label className="setup-field">Prüfnachweis auswählen
        <input type="file" accept=".json,application/json" onChange={e => void select(e.target.files?.[0])}/></label>
      <p>Nur dashboard-nachweis.json hochladen. Der Host prüft die Signatur mit dem bisher hinterlegten Prüfschlüssel.</p>
      {bundle && <>
        <p role="status">Der Nachweis passt zur Sicherung. Der Host prüft die Signatur bei der Übernahme.</p>
        <label className="ca-ack"><input type="checkbox" checked={confirm} onChange={e => setConfirm(e.target.checked)}/>
          Alten Plan ersetzen und seine Freigabe aufheben. Die laufende CA bleibt unverändert.</label>
        <button className="primary-button" disabled={!confirm || busy} onClick={() => void apply()}>{busy ? "Nachweis wird geprüft …" : "Ausgangssicherung übernehmen"}</button>
      </>}
    </>}
    {error && <p className="ca-alert" role="alert">{error}</p>}
    <button className="text-button" disabled={busy || running(backup.phase)} onClick={onCancel}>{prerequisite ? "Zurück zu den Voraussetzungen" : "Zurück zum Plan"}</button>
  </section>;
}
