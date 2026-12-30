import { useState } from "react";
import { LoaderCircle } from "lucide-react";
import { PublicCertificateInput } from "./PublicCertificateInput";
import { DownloadHint } from "./DownloadHint";
import { validatePublicFile } from "./publicFiles";

export type OfflineOS = "macOS" | "Windows" | "Linux";
export type Purpose = "intermediate" | "renew" | "rotate" | "setup";
type Props = {
  initialPurpose?: Purpose;
  intermediateOnly: boolean; csr: string; busy: boolean; available: boolean;
  rootReady: boolean; intermediateReady: boolean;
  onCreate: () => void; onDownload: () => void;
  onRootDownload: (useCurrent: boolean) => Promise<boolean>; onPurposeChange: (purpose: Purpose) => void;
  onBack: () => void; fixedPurpose?: boolean;
  streamlined?: boolean;
  step: number; onStep: (step: number) => void; operation: string; selectedPurpose: Purpose;
  os: OfflineOS; onOS: (os: OfflineOS) => void;
  onRead: (file: File | undefined, target: "root" | "intermediate") => void;
  onValidate: () => void;
};

function macCopy(name: string) {
  return ["(", "set -eu", "umask 077",
    `selected=$(osascript -e 'POSIX path of (choose file with prompt "Datei ${name} auswählen")')`,
    `if test -e "${name}"; then cmp -s "$selected" "${name}" || { echo 'Andere Datei bereits vorhanden. Ordner prüfen.'; exit 1; }; else cp "$selected" "${name}"; fi`,
    `echo "${name} liegt im Arbeitsordner."`, ")"].join("\n");
}
const guided = (action: string) => `python3 pki-offline-issue.py guide ${action}`;

export function OfflineCaGuide(p: Props) {
  const os = p.os;
  const purpose = p.selectedPurpose;
  const step = p.step;
  const folder = `$HOME/hnc-offline-ca-${p.operation}`;
  const [ack, setAck] = useState(false);
  const [copied, setCopied] = useState("");
  const [rootDownloaded, setRootDownloaded] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [toolMessage, setToolMessage] = useState("");
  const [rootStage, setRootStage] = useState<"create" | "backup" | "restore">("create");
  const [fileError, setFileError] = useState("");
  async function selectPublicPair(files: FileList | null) {
    setFileError("");
    p.onRead(undefined, "root"); p.onRead(undefined, "intermediate");
    if (!files) return;
    const pair = Array.from(files);
    const root = pair.find(f => ["root.crt", "renewed-root.crt"].includes(f.name));
    const intermediate = pair.find(f => f.name === "intermediate.crt");
    if (pair.length !== 2 || !root || !intermediate) {
      setFileError("Wähle genau root.crt (oder renewed-root.crt) und intermediate.crt. Bei anderen Namen nutze die Einzelauswahl."); return;
    }
    try {
      for (const file of pair) {
        if (file.size > 16384 || validatePublicFile(await file.text(), "certificate")) throw Error();
      }
      p.onRead(root, "root"); p.onRead(intermediate, "intermediate");
    } catch { setFileError("Nur einzelne öffentliche PEM-Zertifikate auswählen. Private Schlüssel bleiben auf dem Signierrechner."); }
  }
  async function downloadTool() {
    if (downloading) return;
    setDownloading(true); setToolMessage("");
    try {
      const response = await fetch("/pki-offline-issue.py", { cache: "no-store" });
      if (!response.ok) throw Error();
      const source = await response.text();
      if (!source.startsWith("#!/usr/bin/env python3\n") || !source.includes("def main(")) throw Error();
      const url = URL.createObjectURL(new Blob([source], { type: "application/octet-stream" }));
      const link = document.createElement("a");
      link.href = url; link.download = "pki-offline-issue.py"; link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      setToolMessage("Das Signierwerkzeug konnte nicht geladen werden. Bitte den Administrator bitten, den Werkzeug-Download zu prüfen.");
    } finally { setDownloading(false); }
  }
  function block(label: string, value: string) {
    if (["copy-tool", "copy-root", "copy-csr", "renew", "backup", "restore", "new", "sign"].includes(label)) {
      value = `(\nset -eu\numask 077\ntest -d "${folder}" && test ! -L "${folder}" && test -O "${folder}" || { echo 'Arbeitsordner prüfen.'; exit 1; }\ncd "${folder}"\n${value}\n)`;
    }
    return <div><pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{value}</pre>
      <button type="button" className="secondary-button" onClick={() => {
        if (!navigator.clipboard) { setCopied("Bitte den Text markieren und kopieren."); return; }
        void navigator.clipboard.writeText(value).then(() => setCopied(label)).catch(() => setCopied("Bitte den Text markieren und kopieren."));
      }}>Befehle kopieren</button>{copied === label && <small role="status"> Kopiert</small>}
      {copied.startsWith("Bitte") && <small role="status">{copied}</small>}</div>;
  }
  function move(n: number) { p.onStep(n); setAck(false); setCopied(""); }
  const next = (label: string, n: number, disabled = false) => <button type="button" className="primary-button"
    disabled={disabled || p.busy} onClick={() => move(n)}>{label}</button>;
  const rootFile = purpose === "renew" ? "renewed-root.crt" : "root.crt";
  const sign = guided("intermediate");
  return <section className="ca-source">
    <p className="eyebrow">Getrennter Signierrechner</p>
    {step === 0 && <>
      <h3>{p.fixedPurpose ? "Root-Verlängerung vorbereiten" : "Was möchtest du erneuern?"}</h3>
      <p>{p.fixedPurpose ? (purpose === "renew" ? "Der bisherige Root-Schlüssel bleibt auf deinem getrennten Signierrechner." :
        "Für die vollständige Erneuerung wird eine neue Root auf deinem getrennten Signierrechner erstellt.") :
        "Wähle den Ablauf für deinen getrennten Signierrechner. Der private Root-Schlüssel bleibt dort."}</p>
      <p>Die Root wird bewusst außerhalb des Managers erstellt. Ein kompromittierter Manager könnte sonst den Schlüssel während der Erstellung kopieren. Der laufende Dienst benötigt ihn nicht.</p>
      <label>Rechner <select value={os} onChange={e => p.onOS(e.target.value as OfflineOS)}>
        <option>macOS</option><option>Windows</option><option>Linux</option></select></label>
      {!p.fixedPurpose && <label>Vorhaben <select value={purpose} onChange={e => { p.onPurposeChange(e.target.value as Purpose); setRootDownloaded(false); setRootStage("create"); setFileError(""); }}>
        {p.intermediateOnly && <option value="intermediate">Nur die Zwischenstelle erneuern</option>}
        {!p.intermediateOnly && <><option value="renew">Root mit bestehendem Schlüssel verlängern</option>
          <option value="rotate">Root und Schlüssel wechseln</option>
          <option value="setup">Externe Root erstmals erstellen</option></>}</select></label>}
      <p>{purpose === "intermediate" ? "Die vorhandene Root bleibt erhalten."
        : purpose === "renew" ? "Der Schlüssel bleibt gleich. Das Root-Zertifikat erhält eine neue Laufzeit. Prüfe die Vertrauensstellung der Geräte."
        : "Eine neue Root benötigt auf bestehenden Geräten neues Vertrauen. Bei einer bestehenden Installation ist dies ein Root-Wechsel."}</p>
      {next("Werkzeuge vorbereiten", 1)}
    </>}
    {step === 1 && <>
      <h3>Werkzeuge auf dem Signierrechner</h3>
      <p>Installiere Python 3 und OpenSSL 3 vor dem Offline-Betrieb. Lade das öffentliche Signierwerkzeug herunter und lege es im Arbeitsordner ab.</p>
      {os === "macOS" && block("tools", 'brew install openssl@3 python\nexport PATH="$(brew --prefix openssl@3)/bin:$PATH"\nopenssl version\npython3 --version')}
      {os === "macOS" && <p>Falls Homebrew fehlt, installiere es nach Anleitung auf <a href="https://brew.sh/" target="_blank" rel="noreferrer">brew.sh</a>.</p>}
      {os === "Windows" && <><p>In einer administrativen PowerShell WSL installieren. Nach einem Neustart Ubuntu öffnen. Die Windows-Installation wurde hier nicht praktisch getestet.</p>
        {block("wsl", "wsl --install -d Ubuntu")}<p>Danach im Ubuntu-Terminal ausführen.</p>
        {block("tools", "sudo apt update && sudo apt install openssl python3\nopenssl version\npython3 --version")}</>}
      {os === "Linux" && <><p>Für Debian und Ubuntu. Andere Distributionen benötigen die entsprechenden Pakete aus ihrer Paketverwaltung. Die Paketinstallation wurde hier nicht praktisch getestet.</p>
        {block("tools", "sudo apt update && sudo apt install openssl python3\nopenssl version\npython3 --version")}</>}
      <p><a className="secondary-button" href="/pki-offline-issue.py" download
        onClick={event => { event.preventDefault(); void downloadTool(); }}>{downloading ? "Werkzeug wird geladen …" : "Signierwerkzeug herunterladen"}</a></p>
      {toolMessage && <p role="alert">{toolMessage}</p>}
      <DownloadHint kind="necessary" location="Downloads auf dem Signierrechner."
        next="Projektversion unabhängig prüfen und die Datei in den unten angezeigten Arbeitsordner kopieren."
        reuse="Das Werkzeug wird später zum Signieren der Zwischenstelle verwendet." />
      <p>Lege die Datei <code>pki-offline-issue.py</code> zusammen mit den öffentlichen Dateien im nächsten Arbeitsordner ab. Das Werkzeug enthält keine Schlüssel.</p>
      <p className="warning">Prüfe das Werkzeug vor der Ausführung gegen eine unabhängig vertrauenswürdige Projektversion. Ein kompromittierter Manager könnte sonst manipulierten Code liefern.</p>
      <p>Arbeitsordner für diesen Vorgang <code>{folder}</code></p>
      {block("folder", `(\nset -eu\numask 077\nif test ! -e "${folder}" && test ! -L "${folder}"; then mkdir -m 700 "${folder}"; fi\ntest -d "${folder}" && test ! -L "${folder}" && test -O "${folder}" || { echo 'Arbeitsordner prüfen.'; exit 1; }\ncd "${folder}"\n${p.streamlined && os === "macOS" ? macCopy("pki-offline-issue.py") : "pwd"}\n)`)}
      {os === "macOS" ? <><p>Wähle im Dateifenster das heruntergeladene Signierwerkzeug aus.</p>{!p.streamlined && block("copy-tool", macCopy("pki-offline-issue.py"))}</>
        : <p>Kopiere das Signierwerkzeug mit dem Dateimanager in diesen Ordner. Unter WSL öffnet <code>explorer.exe .</code> den Ordner im Explorer.</p>}
      {next("Zum Root-Zertifikat", 2)}
    </>}
    {step === 2 && <>
      <h3>Root vorbereiten</h3>
      {purpose === "intermediate" || purpose === "renew" ? <>
        <p>Lege <code>root.crt</code> und den zugehörigen verschlüsselten <code>root.key</code> aus deiner Offline-Sicherung in <code>{folder}</code>. Vorhandene Dateien nicht ersetzen. Der Schlüssel bleibt auf dem Signierrechner.</p>
        <button type="button" className="secondary-button" onClick={() => { void p.onRootDownload(purpose === "intermediate").then(setRootDownloaded); }}>Aktuelles öffentliches Root-Zertifikat herunterladen</button>
        <DownloadHint kind="optional" location="Downloads auf dem Signierrechner."
          next="Mit der Offline-Sicherung vergleichen. Falls root.crt im Arbeitsordner fehlt, dort ablegen."
          reuse="Für die Signierung wird root.crt zusammen mit dem passenden geheimen root.key benötigt." />
        {rootDownloaded && <p>Vergleiche den Fingerabdruck unabhängig mit deiner Offline-Sicherung.</p>}
        {os === "macOS" && <><p>Falls root.crt noch fehlt, wähle das öffentliche Zertifikat im Dateifenster aus.</p>{block("copy-root", macCopy("root.crt"))}</>}
        {os !== "macOS" && <p>Lege das öffentliche root.crt mit dem Dateimanager in den Arbeitsordner.</p>}
        {purpose === "renew" && <><p>Verlängert mit demselben Schlüssel. Das Werkzeug zeigt die Eingaben und prüft das Root-Profil vor der Ausgabe.</p>{!p.streamlined && block("renew", guided("renew-root"))}</>}
      </> : <><p>Erstellt einen neuen verschlüsselten Root-Schlüssel und ein öffentliches Zertifikat. OpenSSL fragt nach einer Passphrase. Sichere den Schlüssel getrennt und offline.</p>{!p.streamlined && block("new", guided("create-root"))}</>}
      <p><strong>Geheim bleiben root.key und die Passphrase.</strong> Niemals hochladen oder auf den Manager-Host kopieren.</p>
      {purpose !== "intermediate" && <>
        <h3>Root offline sichern</h3>
        <p>Erstelle auf dem Signierrechner eine passwortgeschützte Sicherung. Verwende eine lange, einzigartige Archiv-Passphrase und bewahre sie getrennt auf.</p>
        {p.streamlined ? <><p>Folge den Abfragen im Terminal. Der Ablauf stoppt bei einem Fehler. Vorhandene Dateien bleiben erhalten.</p>
          <label>Wo möchtest du beginnen? <select value={rootStage} onChange={e => setRootStage(e.target.value as typeof rootStage)}>
            <option value="create">Root vorbereiten, sichern und prüfen</option>
            <option value="backup">Root ist vorbereitet – Sicherung erstellen und prüfen</option>
            <option value="restore">Sicherung ist vorhanden – Wiederherstellung prüfen</option>
          </select></label>
          {block(purpose === "renew" ? "renew" : "new", [
            ...(rootStage === "create" ? [guided(purpose === "renew" ? "renew-root" : "create-root")] : []),
            ...(rootStage !== "restore" ? [guided("backup-root")] : []), guided("restore-root")].join("\n"))}</> : <>
          {block("backup", guided("backup-root"))}
          {block("restore", guided("restore-root"))}
          <p>Prüfe den Fingerabdruck mit diesem Befehl. Die Wiederherstellung erzeugt eine weitere verschlüsselte Schlüsselkopie.</p>
          {block("restore-check", `(\nset -eu\ncd "${folder}"\noriginal=$(openssl x509 -in ${rootFile} -noout -fingerprint -sha256)\nrestored=$(openssl x509 -in restore-check/root.crt -noout -fingerprint -sha256)\ntest -n "$original" && test "$original" = "$restored" || { echo 'Fingerabdrücke stimmen nicht überein.'; exit 1; }\necho 'Fingerabdrücke stimmen überein.'\n)`)}
        </>}
        <p>Bewahre zwei getrennte Offline-Kopien des Archivs auf. Die Wiederherstellung erzeugt eine weitere verschlüsselte Schlüsselkopie.</p>
        <label className="ca-ack"><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> Sicherung getrennt aufbewahrt und Wiederherstellung geprüft</label>
      </>}
      {next("Anforderung vorbereiten", 3, purpose !== "intermediate" && !ack)}
    </>}
    {step === 3 && <>
      <h3>Öffentliche Anforderung herunterladen</h3>
      <p>Der Manager erstellt den verschlüsselten Intermediate-Schlüssel auf dem Host. Nur die öffentliche Anforderung wird heruntergeladen.</p>
      {!p.csr ? <><label className="ca-ack"><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> Erstellung des neuen Schlüssels bestätigen</label>
        <button className="primary-button" disabled={!ack || p.busy || !p.available} onClick={p.onCreate}>{p.busy ? <><LoaderCircle className="renewal-spin" size={16}/> Anforderung wird erstellt …</> : "Anforderung erstellen"}</button></>
        : <><button className="secondary-button" onClick={p.onDownload}>intermediate.csr herunterladen</button>
          <DownloadHint kind="necessary" location={`Im Arbeitsordner ${folder}/intermediate.csr.`}
            next="Datei in den Arbeitsordner kopieren. Danach „Dateien liegen bereit“ wählen."
            reuse="Die Anforderung wird im nächsten Schritt mit der Offline-Root signiert." />
          {os === "macOS" ? block("copy-csr", macCopy("intermediate.csr"))
            : <p>Kopiere beide öffentlichen Dateien mit dem Dateimanager in den Arbeitsordner. Unter WSL öffnet <code>explorer.exe .</code> den Ordner im Explorer.</p>}
          {next("Dateien liegen bereit", 4)}</>}
      {!p.available && <p className="warning">Die geschützte Host-Anbindung ist derzeit nicht verfügbar.</p>}
    </>}
    {step === 4 && <>
      <h3>Zwischenstelle offline signieren</h3>
      <p>Prüfe den Ursprung der Anforderung. Führe den Befehl im Ordner mit Root, Schlüssel, Werkzeug und Anforderung aus. Die Passphrase nur am Signierrechner eingeben.</p>
      <p>1825 Tage sind ein Beispiel. Die Laufzeit muss innerhalb der Root-Laufzeit liegen. Das Werkzeug prüft dies vor der Ausgabe.</p>
      {block("sign", sign)}
      <p>Es entsteht <code>intermediate.crt</code>. Übertrage ausschließlich dieses Zertifikat und <code>{rootFile}</code> zum Dashboard.</p>
      {next("Öffentliche Zertifikate übernehmen", 5)}
    </>}
    {step === 5 && <>
      <h3>Öffentliche Zertifikate auswählen</h3>
      <p>Nur Zertifikate im PEM-Format auswählen. Schlüsseldateien und Passphrasen dürfen niemals hochgeladen werden.</p>
      {p.streamlined && !p.intermediateOnly ? <>
        <label className="setup-field">Beide öffentlichen Zertifikate auswählen
          <input type="file" multiple accept=".crt,.pem,.cer" onChange={e => void selectPublicPair(e.target.files)} />
        </label>
        {p.rootReady && p.intermediateReady && <p role="status">Beide öffentlichen Zertifikate ausgewählt.</p>}
        {fileError && <p role="alert" className="ca-alert">{fileError}</p>}
        <details><summary>Einzeln auswählen</summary>
          <PublicCertificateInput label="Root-Zertifikat" hint={rootFile} ready={p.rootReady} onRead={file => p.onRead(file, "root")} />
          <PublicCertificateInput label="Signierte Zwischenstelle" hint="intermediate.crt" ready={p.intermediateReady} onRead={file => p.onRead(file, "intermediate")} />
        </details>
      </> : <>
        {!p.intermediateOnly && <PublicCertificateInput label="Root-Zertifikat" hint={rootFile} ready={p.rootReady} onRead={file => p.onRead(file, "root")} />}
        <PublicCertificateInput label="Signierte Zwischenstelle" hint="intermediate.crt" ready={p.intermediateReady} onRead={file => p.onRead(file, "intermediate")} />
      </>}
      <p>Der Manager prüft die Kette und den passenden Schlüssel vor der Freigabe. Die Dienste bleiben bis zur Bestätigung unverändert.</p>
      <button className="primary-button" disabled={p.busy || !p.rootReady || !p.intermediateReady} onClick={p.onValidate}>{p.busy ? <><LoaderCircle className="renewal-spin" size={16}/> Zertifikate werden geprüft …</> : "Zertifikate prüfen"}</button>
    </>}
    <button className="text-button" disabled={p.busy} onClick={() => step > 0 ? move(step - 1) : p.onBack()}>Zurück</button>
  </section>;
}
