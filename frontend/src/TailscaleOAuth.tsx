import { useState, type FormEvent } from "react";
import { ExternalLink, KeyRound, RefreshCw, Trash2 } from "lucide-react";
import { apiFetch } from "./api";

type Props = {
  configured: boolean; valid: boolean; allowed: boolean; busy: boolean;
  run: (action: string, fields?: Record<string, unknown>) => Promise<void>;
  refresh: () => Promise<void>; pending: (value: boolean) => void;
};

export function TailscaleOAuth({ configured, valid, allowed, busy, run, refresh, pending }: Props) {
  const [editing, setEditing] = useState(false);
  const [message, setMessage] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const secure = window.location.protocol === "https:" && window.isSecureContext;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const body = { client_id: String(data.get("client_id") || "").trim(),
      client_secret: String(data.get("client_secret") || "").trim(),
      tailnet: String(data.get("tailnet") || "-").trim() || "-", replace_confirmed: configured };
    if (configured && !window.confirm("Vorhandenen OAuth-Zugang nach erfolgreicher Prüfung ersetzen?")) return;
    form.reset();
    setSubmitting(true); pending(true);
    setMessage("Zugang wird geprüft …");
    try {
      const response = await apiFetch("/api/tailscale/oauth", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (!response.ok) throw new Error();
      setEditing(false);
      setMessage("OAuth-Zugang geprüft und geschützt gespeichert.");
      await refresh();
    } catch { setMessage("Einrichtung fehlgeschlagen. Zugang, Berechtigungen und Host-Freigabe prüfen. Bitte erneut eingeben."); }
    finally { setSubmitting(false); pending(false); }
  }
  async function action(name: string) {
    if (name === "remove_oauth" && !window.confirm("Lokalen OAuth-Zugang entfernen? Bestehende Tailscale-Freigaben bleiben erhalten. Den Zugang bei Bedarf zusätzlich bei Tailscale widerrufen.")) return;
    setMessage("");
    try {
      await run(name, { confirmed: true });
      setMessage(name === "remove_oauth" ? "Lokaler OAuth-Zugang entfernt." : "OAuth-Gerätezugriff geprüft.");
      setEditing(false);
    } catch { setMessage("OAuth-Aktion fehlgeschlagen. Zugang und Berechtigungen prüfen."); }
  }
  return <section className="ts-oauth">
    <div className="ts-settings-line"><h3><KeyRound size={16} /> OAuth-Geräteverwaltung</h3>
      <strong>{configured ? "Hinterlegt" : valid ? "Nicht eingerichtet" : "Konfiguration prüfen"}</strong></div>
    <p>Ermöglicht das automatische Entfernen verwalteter Geräte aus dem Tailnet. Die Knoten melden sich weiterhin einzeln an.</p>
    {!allowed && <p>Die Host-Administration muss die OAuth-Verwaltung im Dashboard zuerst freigeben.</p>}
    {allowed && !secure && <p>Für die Eingabe von Zugangsdaten ist eine sichere HTTPS-Verbindung erforderlich.</p>}
    {allowed && <div className="ts-oauth-actions">
      <button className="secondary-button" disabled={busy || submitting || !secure} onClick={() => { setEditing(!editing); setMessage(""); }}>
        <KeyRound size={15} />{editing ? "Abbrechen" : configured ? "OAuth aktualisieren" : "OAuth einrichten"}</button>
      {configured && <>
        <button className="secondary-button" disabled={busy || submitting} onClick={() => void action("verify_oauth")}><RefreshCw size={15} /> Prüfen</button>
        <button className="secondary-button" disabled={busy || submitting} onClick={() => void action("remove_oauth")}><Trash2 size={15} /> Entfernen</button>
      </>}
    </div>}
    {editing && allowed && secure && <form className="ts-oauth-form" onSubmit={submit}>
      <ol><li><a href="https://console.tailscale.com/admin/settings/trust-credentials" target="_blank" rel="noreferrer">Tailscale-Verwaltung öffnen <ExternalLink size={14} /></a></li>
        <li>OAuth-Client mit Gerätezugriff (Devices Core, Schreiben) und möglichst eingeschränkten Tags erstellen.</li>
        <li>Client-ID und Secret eingeben. Der Zugriff wird vor dem Speichern geprüft.</li></ol>
      <label>Client-ID<input name="client_id" required minLength={8} maxLength={256} pattern="[A-Za-z0-9._-]{8,256}" autoComplete="off" /></label>
      <label>Client-Secret<input name="client_secret" type="password" required minLength={8} maxLength={256} pattern="[A-Za-z0-9._-]{8,256}" autoComplete="new-password" /></label>
      <label>Tailnet-ID (optional)<input name="tailnet" maxLength={253} pattern="[A-Za-z0-9._-]*" placeholder="Standard-Tailnet" autoComplete="off" /></label>
      <button className="primary-button" disabled={busy || submitting}>Prüfen und speichern</button>
    </form>}
    {message && <p role="status">{message}</p>}
  </section>;
}
