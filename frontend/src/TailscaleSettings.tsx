import { useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, RefreshCw, Settings, X } from "lucide-react";
import { apiFetch } from "./api";
import type { EnrollmentRule } from "./networkEnrollment";

export type TailscalePreferences = { default_mode: "serve" | "funnel"; name_prefix: string };
export const defaultTailscalePreferences: TailscalePreferences = { default_mode: "serve", name_prefix: "" };
type SettingsView = {
  preferences: TailscalePreferences; oauth_configured: boolean; oauth_valid: boolean;
  docker_discovery: boolean; relay_configured: boolean; target_count: number; network_enrollment: EnrollmentRule[];
};
type Check = { name: string; status: "ok" | "warning" | "error"; detail: string };

export function suggestedTailscaleName(value: string, prefix: string) {
  const clean = value.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");
  if (!clean) return "";
  return ((prefix && !clean.startsWith(prefix) ? prefix : "") + clean).slice(0, 63).replace(/-+$/g, "");
}

async function request(action: string, fields: Record<string, unknown> = {}) {
  const response = await apiFetch("/api/tailscale/action", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, ...fields }),
  });
  const result = await response.json();
  if (!response.ok || result.error) throw new Error(result.error || result.detail || "Anfrage fehlgeschlagen.");
  return result;
}

export function TailscaleSettings({ close, saved, pendingLogins }: {
  close: () => void; saved: (preferences: TailscalePreferences) => void;
  pendingLogins: { name: string; url: string }[];
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [view, setView] = useState<SettingsView | null>(null);
  const [draft, setDraft] = useState<TailscalePreferences>(defaultTailscalePreferences);
  const [checks, setChecks] = useState<Check[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [publicConsent, setPublicConsent] = useState(false);
  const prefixValid = draft.name_prefix === "" || /^[a-z][a-z0-9-]{0,18}-$/.test(draft.name_prefix);
  const publicChange = draft.default_mode === "funnel" && view?.preferences.default_mode !== "funnel";
  const changed = !!view && (draft.default_mode !== view.preferences.default_mode || draft.name_prefix !== view.preferences.name_prefix);
  useEffect(() => {
    dialog.current?.showModal();
    let active = true;
    void request("settings").then(result => {
      if (active) { setView(result as SettingsView); setDraft(result.preferences); }
    }).catch(e => { if (active) setError(e instanceof Error ? e.message : "Einstellungen nicht erreichbar."); });
    return () => { active = false; };
  }, []);
  async function save() {
    setBusy(true); setError("");
    try {
      await request("save_preferences", { ...draft, confirmed: true, public_confirmed: publicConsent });
      saved(draft); close();
    } catch (e) { setError(e instanceof Error ? e.message : "Speichern fehlgeschlagen."); }
    finally { setBusy(false); }
  }
  async function diagnose() {
    setBusy(true); setError("");
    try { setChecks((await request("diagnostics")).checks); }
    catch (e) { setError(e instanceof Error ? e.message : "Diagnose fehlgeschlagen."); }
    finally { setBusy(false); }
  }
  return <dialog ref={dialog} className="tailscale-settings-dialog" aria-labelledby="tailscale-settings-title"
    onCancel={e => { e.preventDefault(); if (!busy) close(); }}>
    <div className="ts-settings-header">
      <span className="external-icon"><Settings size={19} /></span>
      <div><h2 id="tailscale-settings-title">Tailscale-Einstellungen</h2><p>Vorgaben und Zustand der Integration</p></div>
      <button className="external-icon-button" aria-label="Schließen" disabled={busy} onClick={close}><X size={18} /></button>
    </div>
    <div className="ts-settings-body">
      {error && <p className="external-alert" role="alert"><AlertTriangle size={17} />{error}</p>}
      {!view && !error && <p role="status">Einstellungen werden geladen …</p>}
      {view && <>
        <section>
          <h3>Neue Freigaben</h3>
          <label>Bevorzugte Freigabeart
            <select value={draft.default_mode} onChange={e => { setDraft({ ...draft, default_mode: e.target.value as "serve" | "funnel" }); setPublicConsent(false); }}>
              <option value="serve">Privat · Tailscale Serve</option>
              <option value="funnel">Öffentlich · Tailscale Funnel</option>
            </select>
          </label>
          <p>Die Vorgabe hebt die passende Aktion hervor. Öffentliche Freigaben brauchen immer eine eigene Bestätigung.</p>
          {publicChange && <label className="ts-consent"><input type="checkbox" checked={publicConsent} onChange={e => setPublicConsent(e.target.checked)} />
            Ich möchte öffentliche Freigaben als bevorzugte Option anzeigen.</label>}
          <label>Präfix für Knotennamen
            <input value={draft.name_prefix} maxLength={20} placeholder="Optional, z. B. home-" onChange={e => setDraft({ ...draft, name_prefix: e.target.value })} aria-invalid={!prefixValid} />
          </label>
          <p>{prefixValid ? "Wird neuen Namen vorgeschlagen. Bestehende Knoten bleiben unverändert." : "Kleinbuchstaben, Ziffern und Bindestriche verwenden. Mit einem Buchstaben beginnen und mit einem Bindestrich enden."}</p>
        </section>
        <section>
          <h3>Verbindung und Zugriff</h3>
          <p>Die Anmeldung erfolgt für jeden Knoten über Tailscale. OAuth für das automatische Entfernen wird auf dem Host eingerichtet.</p>
          {pendingLogins.filter(login => /^https:\/\/login\.tailscale\.com\/[A-Za-z0-9/_?=&%-]+$/.test(login.url)).map(login =>
            <a key={login.name} href={login.url} target="_blank" rel="noreferrer">Bei Tailscale anmelden · {login.name}</a>)}
          <div className="ts-settings-line"><span>OAuth für Geräteverwaltung</span><strong>{view.oauth_configured ? "Hinterlegt" : view.oauth_valid ? "Nicht eingerichtet" : "Konfiguration prüfen"}</strong></div>
        </section>
        <details>
          <summary>Erweiterte Host-Einstellungen</summary>
          <p>Die Host-Administration verwaltet diese Sicherheitsregeln. Änderungen erfolgen auf dem Host.</p>
          <div className="ts-settings-line"><span>Docker-Erkennung</span><strong>{view.docker_discovery ? "Erlaubt" : "Deaktiviert"}</strong></div>
          <div className="ts-settings-line"><span>Hinterlegte Ziele</span><strong>{view.target_count}</strong></div>
          <div className="ts-settings-line"><span>Relay-Image-ID</span><strong>{view.relay_configured ? "Hinterlegt" : "Fehlt"}</strong></div>
          <p>Erlaubte Netzwerkbereiche und Ports</p>
          {view.network_enrollment.length ? <ul>{view.network_enrollment.map((rule, i) =>
            <li key={i}>{rule.cidr} · {rule.ports.join(", ")} · {rule.schemes.join("/")}</li>)}</ul> : <p>Keine Aufnahmebereiche hinterlegt.</p>}
          <p>Docker startet verwaltete Container nach einem Neustart wieder, sofern sie nicht bewusst gestoppt wurden. Der Host-Timer prüft die Relay-Verbindung und Zielregeln.</p>
          <p>OAuth auf dem Host einrichten mit <code>sudo python3 /opt/cert-manager/bin/configure-tailscale-oauth.py</code>.</p>
        </details>
        <section>
          <div className="ts-settings-line"><h3>Diagnose</h3><button className="secondary-button" disabled={busy} onClick={() => void diagnose()}><RefreshCw size={15} /> Prüfen</button></div>
          <p>Prüft Docker, lokale Konfiguration und Knotenstatus. Es werden keine Freigaben geändert.</p>
          {checks && <ul className="ts-checks">{checks.map((check, i) => <li key={i}>
            {check.status === "ok" ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
            <span><strong>{check.name}</strong> · {check.detail}</span>
          </li>)}</ul>}
        </section>
      </>}
    </div>
    <div className="ts-settings-footer">
      <button className="secondary-button" disabled={busy} onClick={close}>Schließen</button>
      <button className="primary-button" disabled={busy || !changed || !prefixValid || !!publicChange && !publicConsent} onClick={() => void save()}>Speichern</button>
    </div>
  </dialog>;
}
