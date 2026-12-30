import { useState } from "react";
import { ArrowLeft, ArrowRight, BookOpen } from "lucide-react";

export type CaPurpose = "renew" | "rotate";
type Topic = "domains" | "software";
type Guide = { title: string; when: string; steps: { title: string; text: string }[]; action: string };
const updateCommands = `(
set -eu
printf 'Veröffentlichten Release-Tag eingeben: '
read -r HNC_TAG
case "$HNC_TAG" in v[0-9]*) ;; *) echo 'Ungültiger Tag'; exit 1 ;; esac
case "$HNC_TAG" in *[!a-zA-Z0-9._-]*) echo 'Ungültige Zeichen'; exit 1 ;; esac
git clone --branch "$HNC_TAG" --depth 1 https://github.com/gedankenstrom/home-network-certificate-manager.git "$HOME/hnc-update-$HNC_TAG"
cd "$HOME/hnc-update-$HNC_TAG"
sudo ./bin/install-debian.sh
)`;
const restartAgent = "sudo systemctl restart cert-manager-host-agent.service";
const restartDashboard = `cd /opt/cert-manager
sudo docker compose up -d --build --no-deps backend frontend`;
const restartLanDashboard = `cd /opt/cert-manager
sudo docker compose -f compose.yaml -f compose.lan.yaml up -d --build --no-deps backend frontend`;
function Commands({ value }: { value: string }) {
  const [message, setMessage] = useState("");
  return <div><pre>{value}</pre><button className="secondary-button" onClick={() => {
    if (!navigator.clipboard) { setMessage("Bitte den Befehl markieren und kopieren."); return; }
    void navigator.clipboard.writeText(value).then(() => setMessage("Kopiert."))
      .catch(() => setMessage("Bitte den Befehl markieren und kopieren."));
  }}>Befehle kopieren</button>{message && <small role="status"> {message}</small>}</div>;
}
const guides: Record<Topic, Guide> = {
  domains: {
    title: "Dienstzertifikate aktualisieren", when: "Wenn ein einzelnes Zertifikat vorzeitig ersetzt oder erneut an Nginx Proxy Manager übertragen werden soll.",
    steps: [
      { title: "Zertifikat auswählen", text: "Öffne die Zertifikatsübersicht und suche den betroffenen Namen. Prüfe, ob DNS und der zugehörige Proxy Host eingerichtet sind." },
      { title: "Erneuerung starten", text: "Wähle beim Zertifikat die Erneuerung. Der Manager stellt es über ACME aus und überträgt es an Nginx Proxy Manager." },
      { title: "Ergebnis prüfen", text: "Warte auf den Abschluss und öffne die HTTPS-Adresse des Dienstes. Die automatische Erneuerung läuft weiterhin nach dem eingerichteten Zeitplan." }
    ], action: "Zertifikate öffnen"
  },
  software: {
    title: "Software aktualisieren", when: "Wenn du eine neue veröffentlichte Version installieren möchtest.",
    steps: [
      { title: "Sicherung prüfen", text: "Sichere vor dem Update die CA-Daten, Host-Konfiguration und Laufzeitdaten. Prüfe die Wiederherstellung und lies die Hinweise der Zielversion." },
      { title: "Version installieren", text: "Auf Debian den veröffentlichten Tag in ein separates Verzeichnis laden und dort den Installer ausführen. Bestehende Konfigurationen bleiben erhalten. Systemd-Units bei Änderungen mit den Vorlagen abgleichen." },
      { title: "Dienste überprüfen", text: "Nach dem geprüften Abgleich den Host-Agent neu starten. Beim Portainer-Stack denselben Release-Tag setzen und neu bereitstellen. Danach Systemstatus und Zertifikatsprüfung öffnen." }
    ], action: "Zurück zur Übersicht"
  }
};

export function MaintenanceGuide() {
  const [topic, setTopic] = useState<Topic | null>(null);
  const [step, setStep] = useState(0);
  const guide = topic ? guides[topic] : null;
  function start() {
    if (topic === "domains") window.location.hash = "certificates";
    else { setTopic(null); setStep(0); }
  }
  return <section className="ca-expert">
    <details>
      <summary><BookOpen size={18} /> Weitere Wartungsanleitungen</summary>
      {!guide ? <div className="ca-help-topics">
        {(["domains", "software"] as Topic[]).map(key => <button key={key} className="ca-action"
          onClick={() => { setTopic(key); setStep(0); }}><span><strong>{guides[key].title}</strong><small>{guides[key].when}</small></span><ArrowRight size={17} /></button>)}
      </div> : <div className="ca-help-topics">
        <button className="text-button" onClick={() => { setTopic(null); setStep(0); }}><ArrowLeft size={15} /> Alle Anleitungen</button>
        <p className="eyebrow">{guide.title} · Schritt {step + 1} von {guide.steps.length}</p>
        <h3>{guide.steps[step].title}</h3><p>{guide.steps[step].text}</p>
        {topic === "software" && step === 1 && <><p><a href="https://github.com/gedankenstrom/home-network-certificate-manager/releases" target="_blank" rel="noreferrer">Veröffentlichte Versionen ansehen</a></p>
          <Commands value={updateCommands} /></>}
        {topic === "software" && step === 2 && <><p>Starte den Host-Agent nach dem Abgleich der Systemdienste neu.</p>
          <Commands value={restartAgent} />
          <p>Wähle anschließend nur die Variante deiner Installation. Bei Portainer setze den gleichen Release-Tag und stelle den Stack dort neu bereit.</p>
          <details><summary>Debian mit normalem Docker Compose</summary><Commands value={restartDashboard} /></details>
          <details><summary>Debian mit compose.lan.yaml</summary><Commands value={restartLanDashboard} /></details>
          <p>Prüfe danach Systemstatus und Zertifikate. Die Befehle starten nur das Dashboard und den Host-Agent neu.</p></>}
        {step > 0 && <button className="secondary-button" onClick={() => setStep(step - 1)}>Zurück</button>}
        <button className="primary-button" onClick={() => step + 1 < guide.steps.length ? setStep(step + 1) : start()}>
          {step + 1 < guide.steps.length ? "Weiter" : guide.action} <ArrowRight size={15} /></button>
      </div>}
    </details>
  </section>;
}
