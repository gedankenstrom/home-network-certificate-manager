import { useState } from "react";

type Platform = "macOS" | "Windows" | "Linux";
const commands: Record<Platform, string> = {
  macOS: 'brew install age openssl@3 python\nexport PATH="$(brew --prefix openssl@3)/bin:$PATH"\nage --version\nopenssl version\npython3 --version',
  Windows: "sudo apt update && sudo apt install -y age openssl python3 python3-tk",
  Linux: "sudo apt update && sudo apt install -y age openssl python3 python3-tk"
};
function detectedPlatform(): Platform {
  const agent = navigator.userAgent;
  return /Macintosh|Mac OS X/.test(agent) ? "macOS" : /Windows/.test(agent) ? "Windows" : "Linux";
}

export function SetupToolPreparation({ ready, onReady }: { ready: boolean; onReady: (ready: boolean) => void }) {
  const [platform, setPlatform] = useState<Platform>(detectedPlatform);
  const [copied, setCopied] = useState("");
  return <section className="setup-tool-preparation">
    <h3>Programme vor dem Start vorbereiten</h3>
    <p>Für die verschlüsselte Sicherung und deren Prüfung brauchst du auf deinem eigenen Rechner Python, age und OpenSSL. Installiere sie jetzt, damit du später nicht unterbrechen musst.</p>
    <label className="setup-field">Betriebssystem deines Rechners
      <select value={platform} onChange={event => { setPlatform(event.target.value as Platform); setCopied(""); onReady(false); }}>
        <option>macOS</option><option>Windows</option><option>Linux</option>
      </select>
    </label>
    {platform === "macOS" && <p>Öffne das Terminal auf deinem Mac. Falls Homebrew fehlt, installiere es zuerst nach der Anleitung auf <a href="https://brew.sh/" target="_blank" rel="noreferrer">brew.sh</a>. Danach diesen Befehl ausführen.</p>}
    {platform === "Windows" && <><p>Verwende Ubuntu unter WSL. Falls es fehlt, öffne PowerShell als Administrator und führe zuerst diesen Befehl aus.</p>
      <pre>wsl --install -d Ubuntu</pre><p>Öffne danach Ubuntu und führe dort den folgenden Befehl aus.</p></>}
    {platform === "Linux" && <p>Für Debian und Ubuntu im Terminal ausführen. Bei anderen Distributionen installiere die genannten Programme über deine Paketverwaltung.</p>}
    <pre>{commands[platform]}</pre>
    <button type="button" className="secondary-button" onClick={() => {
      if (!navigator.clipboard) { setCopied("Bitte den Befehl markieren und kopieren."); return; }
      void navigator.clipboard.writeText(commands[platform]).then(() => setCopied("Befehl kopiert."))
        .catch(() => setCopied("Bitte den Befehl markieren und kopieren."));
    }}>Befehl kopieren</button>
    {copied && <small role="status"> {copied}</small>}
    <label className="ca-ack"><input type="checkbox" checked={ready} onChange={event => onReady(event.target.checked)} />
      Die Programme sind auf meinem Rechner bereit.</label>
  </section>;
}
