import { apiFetch } from "./api";
import { JobProgress, type ProgressJob } from "./JobProgress";
import { useCallback, useEffect, useState } from "react";
import { Activity, Clock, Copy, Download, RefreshCw, ShieldCheck, Shield, KeyRound } from "lucide-react";
import type { CaResponse } from "./App";

type Directory = { reachable: boolean; http_status?: number; response_time_ms?: number;
  response?: Record<string, unknown> };
type RenewalCertificate = { domain: string; state: "scheduled" | "due" | "pending" | "error";
  not_before?: string; not_after?: string; renew_at?: string };
type Renewal = { available: boolean; error?: string; timer?: Record<string, string>;
  service?: Record<string, string>; certificates?: RenewalCertificate[] };
type AcmeData = { checked_at: string; directory: Directory; renewal: Renewal };

function dateTime(value?: string) {
  if (!value || value === "n/a") return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString("de-DE");
}

export function CaView({ data, error, refresh }: {
  data: CaResponse | null; error: string | null; refresh: () => void;
}) {
  const [copyMessage, setCopyMessage] = useState<{ index: number; text: string } | null>(null);
  async function copyFingerprint(index: number, fingerprint: string) {
    try {
      await navigator.clipboard.writeText(fingerprint);
      setCopyMessage({ index, text: "Fingerabdruck kopiert." });
    } catch {
      setCopyMessage({ index, text: "Kopieren nicht möglich. Bitte den Fingerabdruck markieren und kopieren." });
    }
  }
  return <div className="operations-view">
    <div className="section-heading"><h2>Certificate Authority</h2>
      <button className="secondary-button" onClick={refresh}><RefreshCw size={15} /> Aktualisieren</button>
    </div>
    {error && <div className="panel" role="alert">{error}</div>}
    {!data && !error && <div className="panel">CA-Daten werden geladen …</div>}
    {data && <>
      <section className="panel compact-panel">
        <div className="panel-title"><Activity /> Erreichbarkeit</div>
        {[["Step-CA Health", data.health], ["ACME-Verzeichnis", data.acme]].map(([label, raw]) => {
          const check = raw as CaResponse["health"];
          return <div className="infra-row" key={String(label)}><span>{String(label)}</span>
            <b className={check.reachable ? "ok" : "error"}>{check.reachable
              ? `Online · HTTP ${check.http_status ?? "—"} · ${check.response_time_ms ?? "—"} ms`
              : "Nicht erreichbar"}</b></div>;
        })}
        <small>Letzte Prüfung · {dateTime(data.checked_at)}</small>
      </section>
      <div className="operations-grid">
        {[data.root_ca, data.intermediate_ca].map((cert, index) => <section className="panel compact-panel" key={cert.name}>
          <div className="panel-title"><ShieldCheck /> {cert.name}</div>
          <div className="infra-row"><span>Status</span><b className={cert.status === "valid" ? "ok" : "warning"}>{cert.status === "valid" ? "Gültig" : cert.status}</b></div>
          <dl className="detail-list">
            <dt>Inhaber</dt><dd>{cert.subject ?? "—"}</dd>
            <dt>Aussteller</dt><dd>{cert.issuer ?? "—"}</dd>
            <dt>Gültig ab</dt><dd>{dateTime(cert.not_before)}</dd>
            <dt>Gültig bis</dt><dd>{dateTime(cert.not_after)}</dd>
            <dt>Seriennummer</dt><dd><code>{cert.serial_number ?? "—"}</code></dd>
            <dt>SHA-256-Fingerabdruck</dt><dd><code>{cert.sha256_fingerprint ?? "—"}</code></dd>
            <dt>Signaturalgorithmus (OID)</dt><dd><code>{cert.signature_algorithm ?? "—"}</code></dd>
          </dl>
          {cert.sha256_fingerprint && <>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 16 }}>
              <a className="secondary-button"
                href={index === 0 ? "/api/ca/root-certificate" : "/api/ca/intermediate-certificate"}
                download={index === 0 ? "root_ca.crt" : "intermediate_ca.crt"}>
                <Download size={15} /> {index === 0 ? "Root CA" : "Intermediate CA"} herunterladen
              </a>
              <button type="button" className="secondary-button"
                onClick={() => void copyFingerprint(index, cert.sha256_fingerprint!)}>
                <Copy size={15} /> Fingerabdruck kopieren
              </button>
            </div>
            <small>{index === 0
              ? "Vor dem Vertrauen den SHA-256-Fingerabdruck auf dem Gerät prüfen."
              : "Zwischenzertifikat für die Zertifikatskette oder die Fehlersuche."}</small>
            <span role="status">{copyMessage?.index === index ? copyMessage.text : ""}</span>
          </>}
        </section>)}
      </div>
      <p className="view-note"><Shield size={16} /> Die Ansicht zeigt öffentliche CA-Daten. Änderungen an der CA erfolgen direkt in Step-CA.</p>
    </>}
  </div>;
}

export function AcmeView({ renew, busy, message, refreshSeconds, job }: {
  renew: (domain: string) => Promise<void>;
  busy: boolean; message: { kind: "success" | "error"; text: string } | null; refreshSeconds: number;
  job: ProgressJob | null;
}) {
  const [data, setData] = useState<AcmeData | null>(null);
  const [error, setError] = useState(false);
  const [confirm, setConfirm] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      const response = await apiFetch("/api/acme", { cache: "no-store" });
      if (!response.ok) throw new Error();
      setData(await response.json() as AcmeData);
      setError(false);
    } catch { setError(true); }
  }, []);
  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), refreshSeconds * 1000);
    return () => window.clearInterval(timer);
  }, [load, refreshSeconds]);
  const renewal = data?.renewal;
  const timer = renewal?.timer;
  const service = renewal?.service;
  const directory = data?.directory;
  const stateLabel = { scheduled: "Geplant", due: "Fällig", pending: "Wiederholung ausstehend", error: "Lesefehler" };
  return <div className="operations-view">
    <div className="section-heading"><h2>ACME &amp; Erneuerung</h2>
      <button className="secondary-button" onClick={() => void load()}><RefreshCw size={15} /> Aktualisieren</button>
    </div>
    {error && <div className="panel" role="alert">ACME-Daten konnten nicht geladen werden.</div>}
    {!data && !error && <div className="panel">ACME-Daten werden geladen …</div>}
    {data && <>
      <div className="operations-grid">
        <section className="panel compact-panel">
          <div className="panel-title"><KeyRound /> ACME-Verzeichnis</div>
          <div className="infra-row"><span>Verbindung</span><b className={directory?.reachable ? "ok" : "error"}>{directory?.reachable ? "Online" : "Nicht erreichbar"}</b></div>
          <dl className="detail-list">
            {[["Neues Konto", "newAccount"], ["Neue Bestellung", "newOrder"], ["Nonce", "newNonce"]].map(([label, key]) =>
              <div className="detail-item" key={key}><dt>{label}</dt><dd><code>{typeof directory?.response?.[key] === "string" ? String(directory.response[key]) : "—"}</code></dd></div>)}
          </dl>
        </section>
        <section className="panel compact-panel">
          <div className="panel-title"><Clock /> Automatische Erneuerung</div>
          {!renewal?.available ? <p>{renewal?.error ?? "ACME-Verzeichnis auf dem Host nicht verfügbar."}</p> : <>
            <div className="infra-row"><span>Timer</span><b className={timer?.ActiveState === "active" ? "ok" : "warning"}>{timer?.ActiveState === "active" ? "Aktiv" : timer?.ActiveState ?? "Unbekannt"}</b></div>
            <dl className="detail-list">
              <dt>Autostart</dt><dd>{timer?.UnitFileState === "enabled" ? "Aktiviert" : timer?.UnitFileState ?? "—"}</dd>
              <dt>Nächste Prüfung</dt><dd>{dateTime(timer?.NextElapseUSecRealtime)}</dd>
              <dt>Letzte Auslösung</dt><dd>{dateTime(timer?.LastTriggerUSec)}</dd>
              <dt>Letztes Prüfergebnis</dt><dd className={service?.Result === "success" ? "ok" : "warning"}>{service?.Result ?? "—"}{service?.ExecMainStatus ? ` · Exit ${service.ExecMainStatus}` : ""}</dd>
            </dl>
          </>}
        </section>
      </div>
      <section className="panel compact-panel">
        <div className="panel-title"><RefreshCw /> Verwaltete Erneuerungen</div>
        <p className="view-note">Die automatische Prüfung erneuert ein Zertifikat im letzten Drittel seiner Laufzeit. Eine manuelle Erneuerung startet sofort und überträgt das Zertifikat erneut an NPM.</p>
        {renewal?.certificates?.length ? renewal.certificates.map(cert =>
          <div className="renew-row" key={cert.domain}>
            <div><strong>{cert.domain}</strong><small>Erneuerung ab {dateTime(cert.renew_at)} · Ablauf {dateTime(cert.not_after)}</small></div>
            <span className={cert.state === "scheduled" ? "ok" : "warning"}>{stateLabel[cert.state]}</span>
            <button className="secondary-button" disabled={busy || cert.state === "error"}
              onClick={() => setConfirm(cert.domain)}>Jetzt erneuern</button>
          </div>) : <div className="empty"><Clock size={24} /><strong>Keine verwalteten Zertifikate gefunden</strong></div>}
        {confirm && <div className="confirm-box" role="dialog" aria-modal="true" aria-label="Erneuerung bestätigen">
          <strong>{confirm} jetzt erneuern?</strong><p>Das Zertifikat wird neu ausgestellt und in NPM bereitgestellt.</p>
          <button className="secondary-button" onClick={() => setConfirm(null)}>Abbrechen</button>{" "}
          <button className="primary-button" disabled={busy} onClick={() => {
            const domain = confirm; setConfirm(null);
            void renew(domain).finally(() => void load());
          }}>Erneuerung starten</button>
        </div>}
        {message && <p role="status" className={message.kind === "success" ? "ok" : "error"} style={{whiteSpace: "pre-wrap"}}>{message.text}</p>}
        {job && <JobProgress job={job} />}
        {busy && !job && <p role="status">Erneuerungsauftrag wird gestartet …</p>}
      </section>
    </>}
  </div>;
}
