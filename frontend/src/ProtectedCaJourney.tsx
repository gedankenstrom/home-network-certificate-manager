import { useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, CheckCircle2, ShieldCheck } from "lucide-react";
import { apiFetch } from "./api";
import { ProtectedCaSetup } from "./ProtectedCaSetup";
import { ProtectedCaConfiguration } from "./ProtectedCaConfiguration";
import { BackupFileGuide } from "./BackupFileGuide";
import { SetupToolPreparation } from "./SetupToolPreparation";
import { DownloadHint } from "./DownloadHint";
import { acceptBackup, backupMessage, backupRequest, flowBackup, pendingBackup, recoverBackup, type BackupJob } from "./backupJob";
import { backupRunning, readSetupProgress, readSetupState, resumeSetupStep, saveSetupProgress,
  type SetupProgress } from "./protectedSetupProgress";

const steps = ["Willkommen", "Systemprüfung", "Datensicherung", "Konfiguration", "Installation", "Funktionsprüfung", "Fertigstellung"];
type Backup = BackupJob;
const phases: Record<string, string> = {
  idle: "Noch keine Sicherung erstellt.", queued: "Sicherung wird vorbereitet.",
  checking: "Voraussetzungen werden geprüft.", stopping: "Dienste werden kurz angehalten.",
  copying: "Daten werden konsistent kopiert.", restarting: "Dienste werden wieder gestartet.",
  encrypting: "Sicherung wird verschlüsselt.", verifying: "Verschlüsseltes Archiv wird geprüft.",
  ready: "Archiv und Dateiprüfsummen wurden geprüft.", failed: "Die Sicherung wurde nicht abgeschlossen."
};

export function ProtectedCaJourney({ onClose, onReady }: { onClose: () => void; onReady: () => void }) {
  const [step, setStep] = useState(0);
  const [system, setSystem] = useState<"unchecked" | "checking" | "ok" | "failed">("unchecked");
  const [backup, setBackup] = useState<Backup>({ phase: "idle" });
  const [recipient, setRecipient] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [saved, setSaved] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [keyHelp, setKeyHelp] = useState(false);
  const [toolsReady, setToolsReady] = useState(false);
  const [replaceBackup, setReplaceBackup] = useState(false);
  const [recipientError, setRecipientError] = useState("");
  const [disconnected, setDisconnected] = useState(false);
  const [checkingResume, setCheckingResume] = useState(true);
  const progress = useRef<SetupProgress | null>(readSetupProgress());
  function go(next: number, downloadedFor = progress.current?.downloadedFor) {
    setStep(next);
    if (next === 6) { progress.current = null; saveSetupProgress(null); }
    else if (next > 0) {
      progress.current = { step: next, downloadedFor };
      saveSetupProgress(progress.current);
    }
  }
  const validRecipient = /^age1[a-z0-9]{58}$/.test(recipient);
  const matchesBackup = backup.phase === "ready" && validRecipient && backup.recipient === recipient &&
    /^[0-9a-f]{64}$/.test(backup.archive_sha256 ?? "");
  async function selectRecipient(event: React.ChangeEvent<HTMLInputElement>) {
    setRecipient(""); setRecipientError(""); setConfirm(false); setSaved(false); setReplaceBackup(false);
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 200) { setRecipientError("Bitte nur backup-recipient.txt auswählen."); return; }
    try {
      const value = (await file.text()).trim();
      if (!/^age1[a-z0-9]{58}$/.test(value)) {
        setRecipientError("Diese Datei enthält keinen öffentlichen Sicherungsschlüssel. Wähle backup-recipient.txt. Private .key-Dateien bleiben auf deinem Rechner.");
        return;
      }
      setRecipient(value);
    } catch { setRecipientError("Datei nicht lesbar. Bitte erneut auswählen."); }
  }
  const [resumeStep, setResumeStep] = useState<number>(2);
  const running = backupRunning(backup.phase);
  async function checkSystem(resume = false) {
    if (resume) setCheckingResume(true);
    setSystem("checking"); setMessage("");
    try {
      const { setup: status, backup: raw } = await readSetupState();
      const recovered = await recoverBackup("setup", raw);
      const current = flowBackup("setup", recovered.job);
      setDisconnected(false);
      setBackup(current);
      // A host recipient only identifies an encrypted backup. It does not
      // establish that this browser's user has the corresponding private key.
      // Keep input chosen in this session, but never prefill it from host state.
      if (backupRunning(current.phase) || (current.phase === "failed" && current.services_restored === false)) {
        if (resume) go(2);
        setResumeStep(2); setSystem("ok"); return;
      }
      const next = resumeSetupStep(status, current, progress.current);
      if (status.service !== "active") {
        if (resume && progress.current) go(1);
        setSystem("failed"); setMessage("Der geschützte Einrichtungsdienst ist noch nicht aktiv. Bitte die Host-Installation prüfen.");
        return;
      }
      if (next === 4 || next === 5 || next === 6 || backupRunning(current.phase)) {
        if (resume) go(next);
        setResumeStep(next); setSystem("ok"); return;
      }
      const c = await apiFetch("/api/pki/wizard-backup-check", { cache: "no-store" });
      if (!c.ok) throw Error();
      const check = await c.json();
      if (!check.ready) {
        setSystem("failed");
        setMessage(check.reason === "tools" ? "Ein benötigtes Sicherungswerkzeug fehlt auf dem Host." :
          check.reason === "busy" ? "Eine Erneuerung läuft gerade. Warte bis zu ihrem Abschluss." :
          "Die vorhandenen Dienste oder Speicherpfade passen nicht zum unterstützten Sicherungsverfahren. Die Administration muss sie prüfen.");
        return;
      }
      if (!(current.phase in phases)) throw Error();
      if (resume && (progress.current || current.phase === "ready")) go(next);
      setResumeStep(next);
      setSystem("ok");
    } catch {
      setDisconnected(true); setSystem("failed");
      setMessage("Verbindung unterbrochen. Der Assistent verbindet sich automatisch erneut.");
    } finally { if (resume) setCheckingResume(false); }
  }
  useEffect(() => { void checkSystem(true); }, []);
  useEffect(() => {
    if (!disconnected) return;
    const retry = () => void checkSystem(true);
    const timer = window.setInterval(retry, 5000);
    window.addEventListener("online", retry);
    return () => { window.clearInterval(timer); window.removeEventListener("online", retry); };
  }, [disconnected]);
  useEffect(() => {
    if (!running) return;
    let cancelled = false;
    let lost = false;
    const poll = async () => {
      try {
        const response = await apiFetch("/api/pki/wizard-backup-status", { cache: "no-store" });
        if (!response.ok) throw Error();
          const recovered = await recoverBackup("setup", await response.json() as Backup);
          const value = flowBackup("setup", recovered.job);
        if (!cancelled) {
          if (lost) { void checkSystem(true); return; }
          const pending = pendingBackup("setup");
          if (pending && value.request_id !== pending.id && !backupRunning(value.phase)) {
            setBackup({ phase: "idle" });
            setMessage("Der Start wurde noch nicht bestätigt. Du kannst denselben Auftrag sicher erneut starten.");
            return;
          }
          setBackup(value); setMessage(""); setDisconnected(false);
        }
      } catch {
        if (!cancelled) {
          lost = true;
          setDisconnected(true);
          setMessage("Die Dienste starten möglicherweise gerade neu. Der Assistent prüft automatisch erneut.");
        }
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 3000);
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [running]);
  async function startBackup() {
    setBusy(true); setMessage(""); setSaved(false);
    const job = backupRequest("setup", recipient.trim(), backup);
    progress.current = { step: 2 };
    saveSetupProgress(progress.current);
    setBackup({ phase: "queued", request_id: job.id });
    try {
      const response = await apiFetch("/api/pki/wizard-backup-start", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ recipient: recipient.trim(), confirmed: confirm, request_id: job.id }) });
      if (!response.ok) {
        setBackup({ phase: "idle" });
        setMessage(response.status === 401 || response.status === 403 ? "Bitte erneut anmelden und die Sicherung danach starten." :
          "Die Sicherung wurde nicht gestartet. Prüfe den Systemstatus und versuche es erneut.");
        return;
      }
      acceptBackup("setup", job.id);
      setBackup({ phase: "queued", request_id: job.id });
      setConfirm(false);
      setReplaceBackup(false);
    } catch {
      setBackup({ phase: "queued", request_id: job.id });
      setMessage("Der Start ist noch nicht bestätigt. Der Assistent fragt den Status erneut ab. Bitte keinen zweiten Auftrag starten.");
    }
    finally { setBusy(false); }
  }
  return <section className="protected-ca-setup" aria-label="Geführte CA-Einrichtung">
    <button className="text-button" onClick={onClose}><ArrowLeft size={16}/> Zurück zur Vertrauensstelle</button>
    <h2><ShieldCheck size={20}/> Geschützte CA-Verwaltung einrichten</h2>
    <ol className="setup-progress" aria-label="Einrichtungsfortschritt">
      {steps.map((label, index) => <li key={label} aria-current={index === step ? "step" : undefined}
        className={index < step ? "complete" : index === step ? "current" : ""}>{index < step ? "✓ " : ""}{label}</li>)}
    </ol>
    {(checkingResume || disconnected) && <p role="status">
      {disconnected ? "Verbindung unterbrochen. Der Assistent wartet auf die Dienste und prüft den Fortschritt erneut." :
        "Gespeicherten Fortschritt und Systemzustand prüfen …"}
    </p>}
    {!checkingResume && !disconnected && <>
    {step === 0 && <><h3>Willkommen</h3><p>Wir prüfen deine bestehende Installation, sichern sie und führen dich durch die geschützte Wartung. Die CA wird dabei nicht erneuert.</p>
      <SetupToolPreparation ready={toolsReady} onReady={setToolsReady} />
      <button className="primary-button" disabled={!toolsReady} onClick={() => { go(1); void checkSystem(); }}>Einrichtung starten <ArrowRight size={16}/></button></>}
    {step === 1 && <><h3>Systemprüfung</h3><p>{system === "checking" ? "Einrichtungsdienste werden geprüft …" :
      system === "ok" ? "Der geschützte Einrichtungsdienst antwortet. Die Sicherung prüft die benötigten Daten und Dienstzuordnungen erneut." :
      "Prüfe, ob die geschützten Host-Dienste installiert und erreichbar sind."}</p>
      {system === "ok" ? <button className="primary-button" onClick={() => go(resumeStep)}>
        {resumeStep === 5 ? "Einrichtung überprüfen" : resumeStep === 4 ? "Zur vorbereiteten Installation" :
          resumeStep === 3 ? "Zur vorhandenen Sicherung" : "Zur Datensicherung"} <ArrowRight size={16}/></button> :
      <button className="secondary-button" disabled={system === "checking"} onClick={() => void checkSystem()}>Erneut prüfen</button>}</>}
    {step === 2 && <><h3>Datensicherung</h3>
      {backup.phase === "failed" && backup.services_restored === false ?
        <p role="alert">{backupMessage(backup)} Starte keine neue Sicherung.</p> :
      running ? <div role="status" aria-live="polite">
        <p>{backupMessage(backup)}</p>
        <p>Der Assistent prüft automatisch weiter. Bitte keinen zweiten Auftrag starten.</p>
      </div> : <>
        {!validRecipient && <p>Wähle zuerst deine Sicherungsschlüssel auf dem getrennten Rechner. Füge nur den öffentlichen Schlüssel ein, dessen privaten Schlüssel du dort besitzt. Ein gespeicherter öffentlicher Schlüssel allein reicht zur Wiederherstellung nicht aus.</p>}
        {!validRecipient && backup.phase === "ready" && <p role="status">Auf dem Host liegt bereits eine Sicherung. Sie wird erst angeboten, wenn du den dazu passenden öffentlichen Schlüssel selbst eingetragen hast.</p>}
        {!validRecipient && <button type="button" className="secondary-button" aria-expanded={keyHelp} onClick={() => setKeyHelp(!keyHelp)}>
          {keyHelp ? "Schlüsselhilfe schließen" : "Sicherungsschlüssel vorbereiten"}
        </button>}
        {!validRecipient && keyHelp && <BackupFileGuide task="keys" />}
        <label className="setup-field">Öffentlichen Schlüssel hier einfügen
          <input value={recipient} onChange={e => { setRecipient(e.target.value.trim()); setSaved(false); setConfirm(false); }}
            placeholder="age1…" autoComplete="off" spellCheck={false}/>
        </label>
        <details><summary>Ich habe eine öffentliche Schlüsseldatei</summary>
        <label className="setup-field">Öffentliche Schlüsseldatei (backup-recipient.txt)
          <input type="file" accept=".txt,text/plain" onChange={e => void selectRecipient(e)}/>
        </label></details>
        {validRecipient && <small role="status">✓ Öffentlicher Schlüssel eingelesen.</small>}
        {recipientError && <p role="alert">{recipientError}</p>}
        {validRecipient && <button type="button" className="text-button" onClick={() => { setRecipient(""); setKeyHelp(true); setConfirm(false); setSaved(false); }}>Schlüssel ändern</button>}
        {matchesBackup && <>
          <p role="status">✓ Die vorhandene Sicherung wurde für diesen Schlüssel erstellt.</p>
          <a className="secondary-button" href="/api/pki/wizard-backup-download" download="hnc-pki-snapshot.tar.age">Verschlüsselte Sicherung herunterladen</a>
          <DownloadHint kind="backup" location="Downloads oder ein geschützter Sicherungsordner."
            next="Datei mit deinem privaten backup.key auf dem getrennten Rechner prüfen. Danach den Prüfbericht hier auswählen."
            reuse="Archiv und passenden privaten Schlüssel getrennt sicher aufbewahren. Für eine Wiederherstellung werden beide benötigt." />
          <label className="ca-ack"><input type="checkbox" checked={saved} onChange={e => setSaved(e.target.checked)}/> Ich habe diese Sicherung heruntergeladen.</label>
          <button className="primary-button" disabled={!saved || !backup.archive_sha256}
            onClick={() => go(3, backup.archive_sha256)}>Sicherung prüfen <ArrowRight size={16}/></button>
        </>}
        {backup.phase === "ready" && validRecipient && !matchesBackup && !replaceBackup && <>
          <p role="status">{backup.recipient ? "Die vorhandene Sicherung gehört zu einem anderen Schlüssel." :
            "Bei der vorhandenen Sicherung ist der verwendete Schlüssel nicht vermerkt."} Erstelle eine neue Sicherung für diesen Schlüssel.</p>
          <button className="secondary-button" onClick={() => setReplaceBackup(true)}>Neue Sicherung vorbereiten</button>
        </>}
        {validRecipient && !matchesBackup && (backup.phase !== "ready" || replaceBackup) && <>
          <p>Für eine konsistente Sicherung halten die Testdienste kurz an und starten danach wieder.</p>
          <label className="ca-ack"><input type="checkbox" checked={confirm} onChange={e => setConfirm(e.target.checked)}/> Ich bestätige das kurze Anhalten der Dienste.</label>
          <button className="primary-button" disabled={busy || !confirm} onClick={() => void startBackup()}>Sicherung erstellen und prüfen</button>
          {replaceBackup && <button className="text-button" onClick={() => setReplaceBackup(false)}>Abbrechen</button>}
        </>}
      </>}
      {!running && backup.phase === "failed" && <p role="alert">Die Sicherung wurde nicht abgeschlossen. Prüfe den Schlüssel und starte nach der Systemprüfung erneut.</p>}
    </>}
    {step === 3 && <ProtectedCaConfiguration archiveSha256={backup.archive_sha256} onPrepared={() => go(4)}/>}
    {step === 4 && <>
      <h3>Installation</h3><p>Der Plan ist vorbereitet. Aktiviere die geschützten Wartungsdienste. Deine laufende CA wird nicht umgestellt.</p>
      <ProtectedCaSetup embedded onClose={() => go(3)} onReady={() => { go(5); onReady(); }}/>
    </>}
    {step === 5 && <><h3>Funktionsprüfung</h3><p>Prüfe, ob die geschützten Dienste erreichbar und eingerichtet sind.</p>
      <button className="primary-button" onClick={() => { void apiFetch("/api/pki/setup-status", { cache: "no-store" }).then(async r => {
        const s = await r.json(); if (!r.ok || s.configuration !== "present" || s.socket !== "active" || s.recovery !== "enabled") throw Error();
        go(6); setMessage("");
      }).catch(() => setMessage("Die geschützte Einrichtung ist noch nicht vollständig bestätigt.")); }}>Einrichtung überprüfen</button></>}
    {step === 6 && <><h3><CheckCircle2 size={20}/> Einrichtung abgeschlossen</h3><p>Die geschützte Wartung ist eingerichtet. Eine CA-Erneuerung benötigt weiterhin eine eigene Freigabe.</p>
      <button className="primary-button" onClick={onClose}>Zur Vertrauensstelle</button></>}
    {message && <p role="status">{message}</p>}
    {step > 0 && step < 4 && !running && <button className="text-button" onClick={() => { go(step - 1); setMessage(""); }}><ArrowLeft size={16}/> Vorheriger Schritt</button>}
    </>}
  </section>;
}
