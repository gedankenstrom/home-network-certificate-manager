import { apiFetch } from "./api";
import { useCallback, useEffect, useState } from "react";
import { Activity, RefreshCw, Settings, Network, ShieldCheck } from "lucide-react";

type SystemStatus = {
  checked_at: string; status: "ok" | "warning";
  checks: { name: string; ok: boolean }[];
  timer: Record<string, string>;
  certificates: { total: number; valid: number; warning: number; critical: number; expired: number; errors: number };
};
type ProjectSettings = {
  version: string; managed_zones: string[];
  ca: { host: string; port: number }; npm: { host: string; port: number };
  dns: { host: string; port: number; web_port: number; test_name: string };
  renewal: { remaining_fraction: number };
};
export const refreshOptions = [30, 60, 120, 300];
const preferenceKey = "hnc.dashboard.refreshSeconds";

export function readRefreshSeconds() {
  try {
    const value = Number(window.localStorage.getItem(preferenceKey));
    return refreshOptions.includes(value) ? value : 60;
  } catch { return 60; }
}
export function saveRefreshSeconds(value: number) {
  if (!refreshOptions.includes(value)) return;
  try { window.localStorage.setItem(preferenceKey, String(value)); } catch { /* Storage may be disabled. */ }
}

function useResource<T>(path: string, interval?: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState(false);
  const load = useCallback(async () => {
    try {
      const response = await apiFetch(path, { cache: "no-store" });
      if (!response.ok) throw new Error();
      setData(await response.json() as T);
      setError(false);
    } catch { setError(true); }
  }, [path]);
  useEffect(() => {
    void load();
    if (!interval) return;
    const timer = window.setInterval(() => void load(), interval * 1000);
    return () => window.clearInterval(timer);
  }, [load, interval]);
  return { data, error, load };
}

export function SystemView({ refreshSeconds }: { refreshSeconds: number }) {
  const { data, error, load } = useResource<SystemStatus>("/api/system-status", refreshSeconds);
  return <div className="operations-view">
    <div className="section-heading"><h2>Systemstatus</h2>
      <button className="secondary-button" onClick={() => void load()}><RefreshCw size={15} /> Aktualisieren</button>
    </div>
    {error && <div className="panel compact-panel" role="alert">Systemstatus konnte nicht geladen werden. Die zuletzt angezeigten Daten sind möglicherweise veraltet.</div>}
    {!data && !error && <div className="panel compact-panel">Systemstatus wird geprüft …</div>}
    {data && <>
      <section className="panel compact-panel">
        <div className="panel-title"><Activity /> Infrastruktur und Dienste</div>
        <div className="infra-row"><span>Gesamtstatus</span><b className={data.status === "ok" ? "ok" : "warning"}>{data.status === "ok" ? "Alles in Ordnung" : "Handlungsbedarf"}</b></div>
        {data.checks.map(check => <div className="infra-row" key={check.name}>
          <span>{check.name}</span><b className={check.ok ? "ok" : "error"}>{check.ok ? "OK" : "Prüfen"}</b>
        </div>)}
        <small>Geprüft · {new Date(data.checked_at).toLocaleString("de-DE")} · Aktualisierung alle {refreshSeconds} Sekunden</small>
      </section>
      <section className="panel compact-panel">
        <div className="panel-title"><ShieldCheck /> Zertifikate</div>
        <div className="infra-row"><span>Gesamt</span><b>{data.certificates.total}</b></div>
        <div className="infra-row"><span>Gültig</span><b className="ok">{data.certificates.valid}</b></div>
        <div className="infra-row"><span>Warnungen</span><b className="warning">{data.certificates.warning}</b></div>
        <div className="infra-row"><span>Kritisch / abgelaufen</span><b className="error">{data.certificates.critical + data.certificates.expired}</b></div>
        <div className="infra-row"><span>Lesefehler</span><b>{data.certificates.errors}</b></div>
      </section>
    </>}
  </div>;
}

export function SettingsView({ refreshSeconds, setRefreshSeconds }: {
  refreshSeconds: number; setRefreshSeconds: (value: number) => void;
}) {
  const { data, error, load } = useResource<ProjectSettings>("/api/settings");
  return <div className="operations-view">
    <div className="section-heading"><h2>Einstellungen</h2>
      <button className="secondary-button" onClick={() => void load()}><RefreshCw size={15} /> Konfiguration laden</button>
    </div>
    <section className="panel compact-panel">
      <div className="panel-title"><Settings /> Anzeige im Browser</div>
      <label className="preference-row"><span><strong>Aktualisierungsintervall</strong>
        <small>Gilt für dieses Browserprofil und die Dashboard-Ansichten.</small></span>
        <select value={refreshSeconds} onChange={event => setRefreshSeconds(Number(event.target.value))}>
          {refreshOptions.map(value => <option key={value} value={value}>{value} Sekunden</option>)}
        </select>
      </label>
    </section>
    {error && <div className="panel compact-panel" role="alert">Projektkonfiguration konnte nicht geladen werden.</div>}
    {!data && !error && <div className="panel compact-panel">Konfiguration wird geladen …</div>}
    {data && <>
      <section className="panel compact-panel">
        <div className="panel-title"><Network /> Projektkonfiguration</div>
        <dl className="detail-list">
          <dt>Version</dt><dd>{data.version}</dd>
          <dt>Erlaubte DNS-Zonen</dt><dd>{data.managed_zones.join(", ")}</dd>
          <dt>Step-CA</dt><dd>{data.ca.host}:{data.ca.port}</dd>
          <dt>Nginx Proxy Manager</dt><dd>{data.npm.host}:{data.npm.port}</dd>
          <dt>Technitium DNS</dt><dd>{data.dns.host}:{data.dns.port}</dd>
          <dt>Technitium Webinterface</dt><dd>{data.dns.host}:{data.dns.web_port}</dd>
          <dt>DNS-Prüfname</dt><dd>{data.dns.test_name}</dd>
          <dt>Erneuerung</dt><dd>Im letzten Drittel der Zertifikatslaufzeit</dd>
        </dl>
        <p className="view-note">Diese Werte stammen aus der laufenden Konfiguration. Zonen und Dienstadressen werden im Portainer-Stack und auf dem Debian-Host abgestimmt geändert.</p>
      </section>
    </>}
  </div>;
}
