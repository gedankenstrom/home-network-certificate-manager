import { useState } from "react";
import { ArrowRight } from "lucide-react";
import { apiFetch } from "./api";
import { BackupFileGuide } from "./BackupFileGuide";
import { validatePublicFile } from "./publicFiles";

type Plan = { plan_sha256: string; key_sha256: string };
export function ProtectedCaConfiguration({ onPrepared, archiveSha256 }: { onPrepared: () => void; archiveSha256?: string }) {
  const [receipt, setReceipt] = useState("");
  const [key, setKey] = useState("");
  const [plan, setPlan] = useState<Plan | null>(null);
  const [fingerprint, setFingerprint] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [help, setHelp] = useState(false);
  const [files, setFiles] = useState<Record<string, string>>({});
  const [fileStep, setFileStep] = useState<"bundle" | "receipt" | "key">("bundle");
  const [bundleName, setBundleName] = useState("");
  async function bundleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const selected = e.target.files?.[0];
    setReceipt(""); setKey(""); setBundleName(""); setPlan(null); setConfirmed(false); setFingerprint(""); setError("");
    if (!selected) return;
    if (selected.size > 16384) { setError("Die Datei ist zu groß. Wähle dashboard-nachweis.json."); return; }
    try {
      const text = await selected.text();
      if (/PRIVATE KEY|AGE-SECRET-KEY/i.test(text)) throw Error();
      const data = JSON.parse(text);
      if (data.version !== 1 || typeof data.public_key !== "string" || !data.receipt) throw Error();
      const receiptText = JSON.stringify(data.receipt);
      if (validatePublicFile(receiptText, "receipt") || validatePublicFile(data.public_key, "key") ||
          receiptText.length > 4096 || data.public_key.length > 4096) throw Error();
      if (archiveSha256 && data.receipt.record.archive_sha256 !== archiveSha256) {
        setError("Dieser Nachweis gehört zu einer anderen Sicherung. Starte die Prüfung für die zuletzt heruntergeladene Sicherung erneut.");
        return;
      }
      setReceipt(receiptText); setKey(data.public_key); setBundleName(selected.name);
    } catch { setError("Bitte dashboard-nachweis.json aus dem Vorgangsordner auswählen. Private Schlüssel niemals hochladen."); }
  }
  async function file(e: React.ChangeEvent<HTMLInputElement>, kind: "receipt" | "key") {
    const selected = e.target.files?.[0];
    setPlan(null); setConfirmed(false); setFingerprint(""); setError("");
    if (kind === "receipt") setReceipt(""); else setKey("");
    setFiles(previous => ({ ...previous, [kind]: "" }));
    if (!selected) return;
    if (selected.size > 4096) { setError("Die Datei ist zu groß."); return; }
    try {
      const value = await selected.text();
      const problem = validatePublicFile(value, kind);
      if (problem) { setError(problem); return; }
      if (kind === "receipt" && archiveSha256 && JSON.parse(value).record.archive_sha256 !== archiveSha256) {
        setError("Dieser Bericht gehört zu einer anderen Sicherung. Prüfe die zuletzt heruntergeladene Sicherung erneut und wähle den neu erstellten Bericht.");
        return;
      }
      setFiles(previous => ({ ...previous, [kind]: selected.name }));
      if (kind === "receipt") setReceipt(value); else setKey(value);
    } catch { setError("Die Datei konnte nicht gelesen werden. Bitte erneut auswählen."); }
  }
  async function preview() {
    setBusy(true); setError("");
    try {
      const r = await apiFetch("/api/pki/wizard-stage-preview", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ receipt, public_key: key }) });
      if (!r.ok) throw Error();
      const p = await r.json() as Plan;
      if (!/^[0-9a-f]{64}$/.test(p.plan_sha256) || !/^[0-9a-f]{64}$/.test(p.key_sha256)) throw Error();
      setPlan(p);
    } catch { setError("Nachweis und Sicherung passen nicht zusammen oder die Host-Vorprüfung ist fehlgeschlagen. Prüfe den Nachweis und die Host-Konfiguration."); }
    finally { setBusy(false); }
  }
  async function apply() {
    if (!plan || !confirmed || fingerprint.replace(/[:\s]/g, "").toLowerCase() !== plan.key_sha256) return;
    setBusy(true); setError("");
    try {
      const r = await apiFetch("/api/pki/wizard-stage-apply", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ receipt, public_key: key,
          plan_sha256: plan.plan_sha256, confirmed: true }) });
      if (!r.ok || !(await r.json()).prepared) throw Error();
      onPrepared();
    } catch { setError("Die Vorbereitung wurde nicht abgeschlossen. Bitte erneut prüfen. Bei einem fehlgeschlagenen Rückweg muss die Administration das geschützte Rechtejournal prüfen."); }
    finally { setBusy(false); }
  }
  return <div className="protected-ca-setup">
    <h3>Prüfbericht übernehmen</h3>
    {!plan && fileStep === "bundle" && <>
      <p><strong>Im Browser</strong> wähle den einzelnen Nachweis, den das Prüfwerkzeug erstellt hat. Der Ordner öffnet sich nach erfolgreicher Prüfung.</p>
      <button type="button" className="secondary-button" aria-expanded={help} onClick={() => setHelp(!help)}>
        {help ? "Anleitung schließen" : "Ich brauche den Nachweis"}</button>
      {help && <BackupFileGuide task="verify" archiveSha256={archiveSha256} />}
      <label className="setup-field">Dashboard-Nachweis (dashboard-nachweis.json)
        <input type="file" accept=".json,application/json" onChange={e => void bundleFile(e)}/>
        {bundleName && <small>✓ Nachweis gelesen · {bundleName}</small>}
      </label>
      <button className="primary-button" disabled={!receipt || !key || busy} onClick={() => void preview()}>
        Nachweis und Plan prüfen <ArrowRight size={16}/></button>
      <details><summary>Älteren Nachweis mit zwei Dateien verwenden</summary>
        <button className="text-button" onClick={() => { setFileStep("receipt"); setHelp(false); setError(""); }}>Alte Dateien auswählen</button>
      </details>
    </>}
    {!plan && fileStep === "receipt" && <>
      <p><strong>Im Browser</strong> wählst du den Bericht, den du nach der Prüfung der zuletzt heruntergeladenen Sicherung erstellt hast.</p>
      <button type="button" className="secondary-button" aria-expanded={help} onClick={() => setHelp(!help)}>
        {help ? "Anleitung schließen" : "Ich brauche den Prüfbericht"}</button>
      {help && <BackupFileGuide task="verify" archiveSha256={archiveSha256} />}
      <label className="setup-field">Prüfbericht (.json)<input type="file" accept=".json,application/json" onChange={e => void file(e, "receipt")}/>
        {files.receipt && <small>✓ Bericht geprüft · {files.receipt}</small>}</label>
      <button className="primary-button" disabled={!receipt || busy} onClick={() => { setFileStep("key"); setHelp(false); setError(""); }}>Weiter <ArrowRight size={16}/></button>
      <button className="text-button" onClick={() => { setFileStep("bundle"); setError(""); }}>Zurück</button>
    </>}
    {!plan && fileStep === "key" && <>
      <p><strong>Im Browser</strong> wählst du <code>signing.pub</code> aus dem Ordner, in dem der Prüfbericht erstellt wurde. Diese öffentliche Datei prüft die Unterschrift.</p>
      <label className="setup-field">Öffentlicher Prüfschlüssel (signing.pub)<input type="file" accept=".pub,.pem,text/plain" onChange={e => void file(e, "key")}/>
        {files.key && <small>✓ Öffentlicher Schlüssel gelesen · {files.key}</small>}</label>
      <p className="ca-domain-note">Private Dateien wie <code>backup.key</code> und <code>signing.key</code> niemals hochladen.</p>
      <button className="primary-button" disabled={busy || !receipt || !key} onClick={() => void preview()}>Nachweis und Plan prüfen <ArrowRight size={16}/></button>
      <button className="text-button" onClick={() => { setFileStep("receipt"); setError(""); }}>Zurück</button>
    </>}
    {plan && <>
      <p>Vergleiche den folgenden Fingerabdruck mit der Ausgabe „Fingerabdruck unabhängig vergleichen“ auf deinem getrennten Rechner. Übernimm den Wert nur von dort.</p>
      <p>Fingerabdruck im Dashboard <code className="ca-fingerprint">{plan.key_sha256}</code></p>
      <label className="setup-field">Fingerabdruck vom getrennten Prüfsystem eingeben<input value={fingerprint} onChange={e => setFingerprint(e.target.value)} autoComplete="off"/></label>
      <label className="ca-ack"><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)}/> Die Fingerabdrücke stimmen überein. Die geschützten CA-Dateirechte dürfen angepasst werden.</label>
      <button className="primary-button" disabled={busy || !confirmed || fingerprint.replace(/[:\s]/g, "").toLowerCase() !== plan.key_sha256}
        onClick={() => void apply()}>{busy ? "Bereitet vor …" : "Installation vorbereiten"}</button>
    </>}
    {error && <p role="alert">{error}</p>}
  </div>;
}
