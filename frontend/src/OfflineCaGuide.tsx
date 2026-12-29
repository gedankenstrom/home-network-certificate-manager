import { useState } from "react";

type OS = "macOS" | "Windows" | "Linux";
type Purpose = "intermediate" | "renew" | "rotate" | "setup";
type Props = {
  intermediateOnly: boolean; csr: string; busy: boolean; available: boolean;
  rootReady: boolean; intermediateReady: boolean;
  onCreate: () => void; onDownload: () => void;
  onRootDownload: (useCurrent: boolean) => Promise<boolean>; onPurposeChange: () => void;
  onRead: (file: File | undefined, target: "root" | "intermediate") => void;
  onValidate: () => void;
};

const rootCreate = [
  "(", "set -eu", "umask 077", "test ! -e root.key && test ! -e root.crt || { echo 'Root-Dateien existieren bereits.'; exit 1; }",
  'openssl req -new -x509 -newkey rsa:3072 -sha256 -days 3650 \\',
  '  -keyout root.key -out root.crt -subj "/CN=Home Network Root CA" \\',
  '  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \\',
  '  -addext "keyUsage=critical,keyCertSign,cRLSign" \\',
  '  -addext "subjectKeyIdentifier=hash"',
  "openssl verify -check_ss_sig -CAfile root.crt root.crt", ")"
].join("\n");
const rootRenew = [
  "(", "set -eu", "umask 077", "test ! -e root.csr && test ! -e renewed-root.crt || { echo 'Ausgabedateien existieren bereits.'; exit 1; }",
  "openssl x509 -in root.crt -x509toreq -signkey root.key -out root.csr",
  "python3 pki-offline-issue.py renew-root --csr root.csr --signing-key root.key --root root.crt --days 3650 --output renewed-root.crt",
  ")"
].join("\n");

function macCopy(name: string) {
  return ["(", "set -eu", "umask 077",
    `selected=$(osascript -e 'POSIX path of (choose file with prompt "Datei ${name} auswählen")')`,
    `if test -e "${name}"; then cmp -s "$selected" "${name}" || { echo 'Andere Datei bereits vorhanden. Ordner prüfen.'; exit 1; }; else cp "$selected" "${name}"; fi`,
    `echo "${name} liegt im Arbeitsordner."`, ")"].join("\n");
}
function signCommand(rootFile: string) {
  return ["(", "set -eu", "umask 077",
    `python3 pki-offline-issue.py intermediate --csr intermediate.csr --signing-key root.key --root ${rootFile} --days 1825 --output intermediate.crt`,
    ")"].join("\n");
}

export function OfflineCaGuide(p: Props) {
  const [os, setOS] = useState<OS>("macOS");
  const [purpose, setPurpose] = useState<Purpose>("intermediate");
  const [step, setStep] = useState(0);
  const [ack, setAck] = useState(false);
  const [copied, setCopied] = useState("");
  const [rootDownloaded, setRootDownloaded] = useState(false);
  function block(label: string, value: string) {
    return <div><pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{value}</pre>
      <button type="button" className="secondary-button" onClick={() => {
        if (!navigator.clipboard) { setCopied("Bitte den Text markieren und kopieren."); return; }
        void navigator.clipboard.writeText(value).then(() => setCopied(label)).catch(() => setCopied("Bitte den Text markieren und kopieren."));
      }}>Befehle kopieren</button>{copied === label && <small role="status"> Kopiert</small>}
      {copied.startsWith("Bitte") && <small role="status">{copied}</small>}</div>;
  }
  function move(n: number) { setStep(n); setAck(false); setCopied(""); }
  const next = (label: string, n: number, disabled = false) => <button type="button" className="primary-button"
    disabled={disabled || p.busy} onClick={() => move(n)}>{label}</button>;
  const rootFile = purpose === "renew" ? "renewed-root.crt" : "root.crt";
  const sign = signCommand(rootFile);
  return <section className="ca-source">
    <p className="eyebrow">Externe Root · Schritt {step + 1} von 6</p>
    <progress value={step + 1} max={6} />
    {step === 0 && <>
      <h3>Was möchtest du erneuern?</h3>
      <p>Wähle den Ablauf für deinen getrennten Signierrechner. Der private Root-Schlüssel bleibt dort.</p>
      <p>Die Root wird bewusst außerhalb des Managers erstellt. Ein kompromittierter Manager könnte sonst den Schlüssel während der Erstellung kopieren. Der laufende Dienst benötigt ihn nicht.</p>
      <label>Rechner <select value={os} onChange={e => setOS(e.target.value as OS)}>
        <option>macOS</option><option>Windows</option><option>Linux</option></select></label>
      <label>Vorhaben <select value={purpose} onChange={e => { setPurpose(e.target.value as Purpose); p.onPurposeChange(); setRootDownloaded(false); }}>
        <option value="intermediate">Nur die Zwischenstelle erneuern</option>
        {!p.intermediateOnly && <><option value="renew">Root mit bestehendem Schlüssel verlängern</option>
          <option value="rotate">Root und Schlüssel wechseln</option>
          <option value="setup">Externe Root erstmals erstellen</option></>}</select></label>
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
      <p><a className="secondary-button" href="/pki-offline-issue.py" download>Signierwerkzeug herunterladen</a></p>
      <p>Lege die Datei <code>pki-offline-issue.py</code> zusammen mit den öffentlichen Dateien im nächsten Arbeitsordner ab. Das Werkzeug enthält keine Schlüssel.</p>
      <p className="warning">Prüfe das Werkzeug vor der Ausführung gegen eine unabhängig vertrauenswürdige Projektversion. Ein kompromittierter Manager könnte sonst manipulierten Code liefern.</p>
      {block("folder", 'umask 077\nmkdir -p "$HOME/hnc-offline-ca"\ncd "$HOME/hnc-offline-ca"\npwd')}
      {os === "macOS" ? <><p>Wähle jetzt das heruntergeladene Signierwerkzeug im Dateifenster aus.</p>{block("copy-tool", macCopy("pki-offline-issue.py"))}</>
        : <p>Kopiere das Signierwerkzeug mit dem Dateimanager in diesen Ordner. Unter WSL öffnet <code>explorer.exe .</code> den Ordner im Explorer.</p>}
      {next("Zum Root-Zertifikat", 2)}
    </>}
    {step === 2 && <>
      <h3>Root vorbereiten</h3>
      {purpose === "intermediate" || purpose === "renew" ? <>
        <p>Nutze <code>root.crt</code> und den zugehörigen verschlüsselten <code>root.key</code> aus der Offline-Sicherung. Der Schlüssel bleibt auf dem Signierrechner.</p>
        <button type="button" className="secondary-button" onClick={() => { void p.onRootDownload(purpose === "intermediate").then(setRootDownloaded); }}>Aktuelles öffentliches Root-Zertifikat herunterladen</button>
        {rootDownloaded && <p>Vergleiche den Fingerabdruck unabhängig mit deiner Offline-Sicherung.</p>}
        {os === "macOS" && <><p>Falls root.crt noch fehlt, wähle das öffentliche Zertifikat im Dateifenster aus.</p>{block("copy-root", macCopy("root.crt"))}</>}
        {os !== "macOS" && <p>Lege das öffentliche root.crt mit dem Dateimanager in den Arbeitsordner.</p>}
        {purpose === "renew" && <><p>Verlängert mit demselben Schlüssel. Das Werkzeug stoppt bei zusätzlichen Root-Erweiterungen, die es nicht sicher übernehmen kann. 3650 Tage sind ein Beispiel.</p>{block("renew", rootRenew)}</>}
      </> : <><p>Erstellt einen neuen verschlüsselten Root-Schlüssel und ein öffentliches Zertifikat. OpenSSL fragt nach einer Passphrase. Sichere den Schlüssel getrennt und offline. 3650 Tage sind ein Beispiel.</p>{block("new", rootCreate)}</>}
      <p><strong>Geheim bleiben root.key und die Passphrase.</strong> Niemals hochladen oder auf den Manager-Host kopieren.</p>
      {purpose !== "intermediate" && <>
        <h3>Root offline sichern</h3>
        <p>Erstelle auf dem Signierrechner eine passwortgeschützte Sicherung. Verwende eine lange, einzigartige Archiv-Passphrase und bewahre sie getrennt auf.</p>
        {block("backup", `python3 pki-offline-issue.py backup-root --root ${rootFile} --key root.key --output root-backup.tar`)}
        <p>Das Archiv enthält den verschlüsselten Schlüssel und eine Wiederherstellungsanleitung. Prüfe eine Wiederherstellung auf einem geschützten Offline-Datenträger und bewahre zwei getrennte Kopien auf.</p>
        {block("restore", "python3 pki-offline-issue.py restore-root --archive root-backup.tar --directory restore-check")}
        <p>Vergleiche den Fingerabdruck des wiederhergestellten Zertifikats mit dem Original. Die Prüfung erzeugt eine weitere verschlüsselte Schlüsselkopie auf dem Signierrechner.</p>
        <label className="ca-ack"><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> Sicherung getrennt aufbewahrt und Wiederherstellung geprüft</label>
      </>}
      {next("Anforderung vorbereiten", 3, purpose !== "intermediate" && !ack)}
    </>}
    {step === 3 && <>
      <h3>Öffentliche Anforderung herunterladen</h3>
      <p>Der Manager erstellt den verschlüsselten Intermediate-Schlüssel auf dem Host. Nur die öffentliche Anforderung wird heruntergeladen.</p>
      {!p.csr ? <><label className="ca-ack"><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> Erstellung des neuen Schlüssels bestätigen</label>
        <button className="primary-button" disabled={!ack || p.busy || !p.available} onClick={p.onCreate}>Anforderung erstellen</button></>
        : <><button className="secondary-button" onClick={p.onDownload}>intermediate.csr herunterladen</button>
          <p>Lege die Datei als <code>intermediate.csr</code> im Ordner <code>hnc-offline-ca</code> ab.</p>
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
      {!p.intermediateOnly && <label>Root-Zertifikat <small>{rootFile}</small><input type="file" accept=".crt,.cer,.pem" onChange={e => p.onRead(e.target.files?.[0], "root")} /></label>}
      <label>Signiertes Intermediate <small>intermediate.crt</small><input type="file" accept=".crt,.cer,.pem" onChange={e => p.onRead(e.target.files?.[0], "intermediate")} /></label>
      <p>Der Manager prüft die Kette und den passenden Schlüssel vor der Freigabe. Die Dienste bleiben bis zur Bestätigung unverändert.</p>
      <button className="primary-button" disabled={p.busy || !p.rootReady || !p.intermediateReady} onClick={p.onValidate}>Zertifikate prüfen</button>
    </>}
    {step > 0 && <button className="text-button" disabled={p.busy} onClick={() => move(step - 1)}>Zurück</button>}
  </section>;
}
