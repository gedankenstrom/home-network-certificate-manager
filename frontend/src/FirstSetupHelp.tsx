import { useState } from "react";
import { ArrowLeft, ArrowRight, ShieldCheck } from "lucide-react";

type Choice = "new" | "existing" | null;
export function FirstSetupHelp() {
  const [choice, setChoice] = useState<Choice>(null);
  const [step, setStep] = useState(0);
  const [message, setMessage] = useState("");
  const command = "sudo /opt/cert-manager/bin/install-debian.sh --setup";
  async function copy() {
    try { await navigator.clipboard.writeText(command); setMessage("Befehl kopiert."); }
    catch { setMessage("Bitte den angezeigten Befehl markieren und kopieren."); }
  }
  return <section className="ca-wizard-content ca-setup-help">
    <h3><ShieldCheck size={18} /> Einrichtung prüfen</h3>
    <p>Der Manager kann derzeit keine vollständige CA-Kette lesen. Prüfe zuerst, ob eine CA bereits eingerichtet ist. Eine fehlende Anzeige kann auch an einer Verbindung oder Konfiguration liegen.</p>
    {!choice ? <>
      <button className="ca-action" onClick={() => { setChoice("new"); setStep(0); }}><span><strong>Neue Vertrauensstelle einrichten</strong><small>Für einen neuen Dienst-Stack ohne bestehende CA.</small></span><ArrowRight size={16} /></button>
      <button className="ca-action" onClick={() => { setChoice("existing"); setStep(0); }}><span><strong>Vorhandene Dienste verwenden</strong><small>Bestehende CA und Dienste bleiben erhalten.</small></span><ArrowRight size={16} /></button>
    </> : <>
      {step === 0 && <><h4>{choice === "new" ? "Einrichtung auf dem Host starten" : "Bestehende Dienste verbinden"}</h4>
        <p>Die Einrichtung benötigt Host-Rechte. Starte den folgenden Befehl im Terminal des Managers und wähle {choice === "new" ? "„neu installieren“" : "„vorhandene Dienste“"}. Der Installer prüft vorhandene Dienste vor Änderungen.</p>
        <pre>{command}</pre><button className="secondary-button" onClick={() => void copy()}>Befehl kopieren</button>
        {message && <p role="status">{message}</p>}
      </>}
      {step === 1 && <><h4>HTTPS für das Dashboard</h4>
        <p>Folge der HTTPS-Auswahl im Setup. Bei vorübergehendem HTTP nutze die Dashboard-Einstellungen, um HTTPS einzurichten. Übertrage Zugangsdaten nur über eine geschützte Verbindung.</p></>}
      {step === 2 && <><h4>Geräte einrichten</h4>
        <p>Lade nach der Einrichtung das öffentliche Root-Zertifikat unter „Vertrauensstelle“ herunter. Vergleiche seinen Fingerabdruck über einen unabhängigen Weg und installiere es als vertrauenswürdige Root auf deinen Geräten.</p>
        <p>Private Schlüssel und Passphrasen gehören niemals auf die Geräte oder in ein Upload-Feld.</p></>}
      {step < 2 && <button className="primary-button" onClick={() => setStep(step + 1)}>Nächster Hinweis <ArrowRight size={16} /></button>}
      <button className="text-button" onClick={() => { if (step) setStep(step - 1); else setChoice(null); setMessage(""); }}><ArrowLeft size={15} /> Zurück</button>
    </>}
  </section>;
}
