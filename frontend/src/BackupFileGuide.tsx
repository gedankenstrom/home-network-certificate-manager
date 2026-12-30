import { useState } from "react";
import { DownloadHint } from "./DownloadHint";

type Platform = "macOS" | "Windows" | "Linux";
type Props = { task: "keys" | "verify"; archiveSha256?: string };

export function BackupFileGuide({ task, archiveSha256 }: Props) {
  const [platform, setPlatform] = useState<Platform | null>(null);
  const [step, setStep] = useState(0);
  const [copied, setCopied] = useState("");
  const [mode, setMode] = useState<"new" | "existing" | null>(null);
  const action = task === "keys" ? `setup-keys --mode ${mode ?? "existing"}` : "guide";
  const useWorkspace = task === "verify" && !!archiveSha256 && /^[a-f0-9]{64}$/.test(archiveSha256);
  const command = platform === "Windows"
    ? `Add-Type -AssemblyName System.Windows.Forms
$d = New-Object System.Windows.Forms.OpenFileDialog
$d.Title = "Heruntergeladenes hnc-pruefung.pyz auswählen"
if ($d.ShowDialog() -eq "OK") {
  $tool = (wsl wslpath -a $d.FileName).Trim()
  wsl python3 "$tool" ${action}
}`
    : platform === "macOS"
      ? `python3 "$HOME/Downloads/hnc-pruefung.pyz" ${useWorkspace ? `workspace --archive-sha256 ${archiveSha256}` : action}`
      : `python3 "$HOME/Downloads/hnc-pruefung.pyz" ${action}`;
  function move(n: number) { setStep(n); setCopied(""); }
  function block(text: string) {
    return <><pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{text}</pre>
      <button type="button" className="secondary-button" onClick={() => {
        if (!navigator.clipboard) { setCopied("Bitte den Befehl markieren und kopieren."); return; }
        void navigator.clipboard.writeText(text).then(() => setCopied("Kopiert."))
          .catch(() => setCopied("Bitte den Befehl markieren und kopieren."));
      }}>Befehl kopieren</button>{copied && <small role="status"> {copied}</small>}</>;
  }
  return <section className="ca-source">
    <h3>{task === "keys" ? "Sicherungsschlüssel vorbereiten" : "Sicherung prüfen"}</h3>
    {task === "keys" && !mode && <>
      <p>Hast du für diesen Certificate Manager schon Sicherungsschlüssel erstellt?</p>
      <button type="button" className="secondary-button" onClick={() => setMode("new")}>Nein, erstmals einrichten</button>
      <button type="button" className="secondary-button" onClick={() => setMode("existing")}>Ja, vorhandene verwenden</button>
      <p>Eine bestehende Sicherung benötigt ihre bisherigen Schlüssel.</p>
    </>}
    {(task !== "keys" || mode) && (!platform ? <>
      <p>Wähle das Betriebssystem deines getrennten Prüfrechners.</p>
      {(["macOS", "Windows", "Linux"] as Platform[]).map(os =>
        <button type="button" key={os} className="secondary-button" onClick={() => { setPlatform(os); move(0); }}>{os}</button>)}
    </> : <>
      <p className="eyebrow">{platform} · Schritt {step + 1} von 2</p>
      {step === 0 && <>
        <h4>Werkzeug herunterladen</h4>
        <p>Verwende die zu Beginn vorbereiteten Programme auf deinem Prüfrechner. Falls du das aktuelle Prüfwerkzeug bereits heruntergeladen hast, wähle direkt Weiter.</p>
        <a className="secondary-button" href="/hnc-pruefung.pyz" download="hnc-pruefung.pyz">Prüfwerkzeug herunterladen</a>
        <DownloadHint kind="necessary" location="Im Downloadordner lassen. Bei nummerierten Downloads den Dateinamen des aktuellen Prüfwerkzeugs im Befehl anpassen."
          next="Weiter wählen und das Werkzeug mit dem nächsten Befehl starten." />
      </>}
      {step === 1 && <>
        <h4>{task === "keys" ? "Passenden öffentlichen Schlüssel anzeigen" : "Passende Schlüssel automatisch finden"}</h4>
        <p>{platform === "Windows" ? "Den folgenden Befehl in PowerShell ausführen." : "Den folgenden Befehl im Terminal des Prüfrechners ausführen."}
          {" "}{platform === "macOS" ? (task === "verify" ? "Das Werkzeug und die aktuelle Sicherung im Downloadordner lassen." : "Das Werkzeug im Downloadordner lassen.") : platform === "Linux" ? "Falls der Download anderswo liegt, den vollständigen Pfad einsetzen." :
            "Wähle im Fenster das gerade heruntergeladene Prüfwerkzeug aus."}</p>
        {block(command)}
        {task === "keys" ? <>
          <p>{mode === "new" ? "Das Werkzeug legt die Schlüssel einmalig in HNC-Schluessel ab. Gib im Terminal eine starke Passphrase mit mindestens 12 Zeichen zweimal ein. Beim Tippen bleibt die Anzeige leer." :
            "Das Werkzeug verwendet den vorhandenen Schlüsselordner. Bei mehreren Ordnern wählst du den ursprünglichen aus."}</p>
          <p>Danach den öffentlichen Schlüssel im Dashboard einfügen. Private Schlüssel bleiben auf diesem Rechner.</p>
        </> : <>
          {platform === "macOS" && useWorkspace ? <p>Der Befehl findet die aktuelle Sicherung anhand der Prüfsumme, auch bei nummerierten Downloads. Er sammelt Werkzeug und Sicherung in einem eigenen Unterordner von <code>~/HNC-KEY-SETUP</code>, verwendet deine vorhandenen Schlüssel und erstellt dort den Nachweis. Es erscheint kein Dateiauswahlfenster.</p> :
            <p>Im nächsten Fenster die aktuelle verschlüsselte Sicherung auswählen. Das Werkzeug findet den passenden vorhandenen Schlüssel und öffnet anschließend den Vorgangsordner mit <code>dashboard-nachweis.json</code>.</p>}
          {platform === "Windows" && <p>Bei Nachfrage den Archivpfad in WSL-Schreibweise angeben, beispielsweise unter /mnt/c/Users/…/Downloads.</p>}
          <p>Nach der Prüfung öffnet sich der Vorgangsordner. Im Dashboard nur <code>dashboard-nachweis.json</code> auswählen. Den Fingerabdruck unabhängig vergleichen.</p>
        </>}
      </>}
      <button type="button" className="text-button" onClick={() => step ? move(step - 1) : (setPlatform(null), move(0))}>Zurück</button>
      {step === 0 && <button type="button" className="primary-button" onClick={() => move(1)}>Weiter</button>}
    </>)}
    {task === "keys" && mode && !platform && <button type="button" className="text-button" onClick={() => setMode(null)}>Schlüsselauswahl ändern</button>}
    <p className="ca-domain-note">Private Dateien wie <code>backup.key</code> und <code>signing.key</code> bleiben auf dem Prüfrechner. Nie hochladen. Sicherung und Schlüssel getrennt sicher aufbewahren.</p>
  </section>;
}
