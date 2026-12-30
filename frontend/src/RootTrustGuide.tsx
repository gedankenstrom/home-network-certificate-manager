import { useState } from "react";
import { ArrowRight, ShieldCheck } from "lucide-react";

type Platform = "macOS" | "Windows" | "Debian / Ubuntu";
const steps: Record<Platform, string[]> = {
  macOS: [
    "Lade oben das öffentliche Root-Zertifikat herunter. Vergleiche den SHA-256-Fingerabdruck über einen unabhängigen Weg.",
    "Öffne die .crt-Datei in der Schlüsselbundverwaltung. Wähle für systemweites Vertrauen den Schlüsselbund „System“ und bestätige mit einem Administratorkonto.",
    "Öffne das importierte Zertifikat, klappe „Vertrauen“ auf und wähle für die benötigte Verwendung Vertrauen. Öffne anschließend die HTTPS-Adresse erneut."
  ],
  Windows: [
    "Lade oben das öffentliche Root-Zertifikat herunter. Vergleiche den SHA-256-Fingerabdruck über einen unabhängigen Weg.",
    "Öffne die .crt-Datei und starte den Zertifikatimport. Wähle bei systemweitem Vertrauen den lokalen Computer und bestätige die Administratorabfrage.",
    "Wähle „Vertrauenswürdige Stammzertifizierungsstellen“ als Speicher. Schließe den Import ab und öffne die HTTPS-Adresse erneut."
  ],
  "Debian / Ubuntu": [
    "Lade oben das öffentliche Root-Zertifikat herunter und vergleiche den SHA-256-Fingerabdruck über einen unabhängigen Weg.",
    "Kopiere genau dieses Zertifikat mit der Endung .crt nach /usr/local/share/ca-certificates. Verwende dafür beispielsweise den Dateimanager mit Administratorrechten.",
    "Aktualisiere den Zertifikatsspeicher mit sudo update-ca-certificates. Öffne anschließend die HTTPS-Adresse erneut. Manche Anwendungen verwenden einen eigenen Speicher."
  ]
};
export function RootTrustGuide() {
  const [platform, setPlatform] = useState<Platform | null>(null);
  const [step, setStep] = useState(0);
  return <section className="ca-expert"><details><summary><ShieldCheck size={18} /> Geräten der Root-CA vertrauen lassen</summary>
    {!platform ? <div className="ca-help-topics"><p>Wähle das Gerät, auf dem du lokalen HTTPS-Verbindungen vertrauen möchtest.</p>
      {(["macOS", "Windows", "Debian / Ubuntu"] as Platform[]).map(os =>
        <button className="secondary-button" key={os} onClick={() => { setPlatform(os); setStep(0); }}>{os}</button>)}
    </div> : <div className="ca-help-topics">
      <p className="eyebrow">{platform} · Schritt {step + 1} von 3</p><p>{steps[platform][step]}</p>
      <p className="ca-domain-note">Installiere nur das öffentliche Root-Zertifikat einer CA, der du vertraust. Eine Root erhält weitreichendes Vertrauen auf dem Gerät.</p>
      <button className="secondary-button" onClick={() => step ? setStep(step - 1) : setPlatform(null)}>Zurück</button>
      {step < 2 ? <button className="primary-button" onClick={() => setStep(step + 1)}>Weiter <ArrowRight size={15} /></button>
        : <button className="primary-button" onClick={() => { setPlatform(null); setStep(0); }}>Fertig</button>}
    </div>}
  </details></section>;
}
