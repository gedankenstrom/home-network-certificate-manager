import { useCallback, useEffect, useRef, useState } from "react";
import {
  ShieldCheck, LayoutDashboard, Award, Server, RefreshCw, Settings,
  Activity, Clock, LockKeyhole, AlertTriangle, CheckCircle2, XCircle, Trash2, Plus, ArrowLeft,
  Globe, Network, ExternalLink, LogOut, ArrowRight,
} from "lucide-react";
import { ExternalHttps } from "./ExternalHttps";
import { AcmeView, CaView } from "./OperationsViews";
import { AuthGate, type AuthSession } from "./Login";
import { apiFetch } from "./api";
import { JobProgress } from "./JobProgress";
import { Overview } from "./Overview";
import { isExternalSummary, type ExternalSummary } from "./externalSummary";
import { PkiActivityNotice } from "./PkiActivityNotice";
import { SystemView, SettingsView, readRefreshSeconds, saveRefreshSeconds } from "./SystemViews";

type ApiStatus = {
  status: string;
  name?: string;
  application?: string;
  version?: string;
  mode?: string;
};

type Certificate = {
  domain: string;
  subject?: string | null;
  issuer?: string | null;
  not_before?: string;
  not_after?: string;
  days_remaining?: number;
  status: "valid" | "warning" | "critical" | "expired" | "not_yet_valid" | "error";
  sans?: string[];
  error?: string;
};

type CertificateResponse = {
  total: number;
  valid: number;
  warning: number;
  critical: number;
  expired: number;
  errors: number;
  certificates: Certificate[];
};

type CaCertificate = {
  name: string;
  subject?: string;
  issuer?: string;
  not_before?: string;
  not_after?: string;
  days_remaining?: number;
  status: "valid" | "warning" | "critical" | "expired" | "not_yet_valid" | "error";
  error?: string;
  serial_number?: string;
  sha256_fingerprint?: string;
  signature_algorithm?: string;
};

type CaCheck = {
  reachable: boolean;
  http_status?: number;
  response_time_ms?: number;
  error?: string;
};

export type CaResponse = {
  status: "ok" | "warning" | "critical" | "error";
  checked_at: string;
  health: CaCheck;
  acme: CaCheck;
  root_ca: CaCertificate;
  intermediate_ca: CaCertificate;
};

type InfrastructureCheck = { reachable:boolean; http_status?:number; response_time_ms?:number; error?:string; };
type InfrastructureResponse = {
  status:"ok"|"warning"|"error"; checked_at:string;
  nginx_proxy_manager:InfrastructureCheck; technitium_dns:InfrastructureCheck; technitium_web:InfrastructureCheck;
};

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("de-DE", {
    day: "2-digit", month: "2-digit", year: "numeric",
  }).format(date);
}

function statusLabel(status: Certificate["status"]) {
  switch (status) {
    case "valid": return "Gültig";
    case "warning": return "Warnung";
    case "critical": return "Kritisch";
    case "expired": return "Abgelaufen";
    case "not_yet_valid": return "Noch nicht gültig";
    default: return "Fehler";
  }
}

function statusClass(status: Certificate["status"]) {
  switch (status) {
    case "valid": return "ok";
    case "warning": return "warning";
    case "critical":
    case "expired":
    case "error": return "error";
    default: return "";
  }
}

function caStatusLabel(status?: CaResponse["status"]) {
  switch (status) {
    case "ok": return "Alles in Ordnung";
    case "warning": return "Warnung";
    case "critical": return "Kritisch";
    case "error": return "Nicht erreichbar";
    default: return "Wird geprüft";
  }
}

function caStatusClass(status?: CaResponse["status"]) {
  switch (status) {
    case "ok": return "ok";
    case "warning": return "warning";
    case "critical":
    case "error": return "error";
    default: return "";
  }
}

function caCertificateStatusLabel(status?: CaCertificate["status"]) {
  switch (status) {
    case "valid": return "Gültig";
    case "warning": return "Warnung";
    case "critical": return "Kritisch";
    case "expired": return "Abgelaufen";
    case "not_yet_valid": return "Noch nicht gültig";
    default: return "Fehler";
  }
}

type ManagementStart = { job_id: string; status: "queued" | "running"; domain: string; action: "issue" | "delete" | "renew" };
type ManagementJob = {
  job_id: string; domain: string; action: "issue" | "delete" | "renew";
  status: "queued" | "running" | "completed" | "failed";
  success: boolean | null; returncode: number | null; logs: string;
  created_at: string; updated_at: string; started_at?: string | null; finished_at?: string | null;
  error?: string;
};

const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
function isAllowedDomain(domain: string, zones: string[]) {
  const labels = domain.split(".");
  return domain.length <= 253 && labels.length >= 2 && labels.every(label => dnsLabel.test(label))
    && !/^\d+$/.test(labels[labels.length - 1])
    && zones.some(zone => domain === zone || domain.endsWith("." + zone));
}

export default function App() {
  return <AuthGate>{(session, logout) => <Dashboard session={session} logout={logout} />}</AuthGate>;
}

type Page = "dashboard" | "certificates" | "ca" | "acme" | "system" | "settings" | "external";
const pages: Page[] = ["dashboard", "certificates", "ca", "acme", "system", "settings", "external"];
function currentPage(): Page {
  if (window.location.hash === "#ca/setup") return "ca";
  const hash = window.location.hash.slice(1) as Page;
  return pages.includes(hash) ? hash : "dashboard";
}

function Dashboard({ session, logout }: { session: AuthSession; logout: () => Promise<void> }) {
  const [page, setPage] = useState<Page>(currentPage);
  useEffect(() => {
    const changed = () => { setPage(currentPage()); setActionMessage(null); };
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  const navigate = (next: Page) => {
    setPage(next); setActionMessage(null);
    if (next === "ca") window.dispatchEvent(new Event("hnc-ca-overview"));
    if (window.location.hash !== "#" + next) window.location.hash = next;
    window.scrollTo({ top: 0 });
  };
  const [refreshSeconds, setRefreshSeconds] = useState(readRefreshSeconds);
  const changeRefreshSeconds = (value: number) => {
    saveRefreshSeconds(value);
    setRefreshSeconds(value);
  };
  const [newDomain, setNewDomain] = useState("");
  const [domainZones, setDomainZones] = useState<string[]>([]);
  const [serviceLinks, setServiceLinks] = useState<{ name: string; url: string }[]>([]);
  const [issueBusy, setIssueBusy] = useState(false);
  const [deleteDomain, setDeleteDomain] = useState<string | null>(null);
  const [deleteConfirmation, setDeleteConfirmation] = useState("");
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [actionMessage, setActionMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [currentJob, setCurrentJob] = useState<ManagementJob | null>(null);
  const [api, setApi] = useState<ApiStatus | null>(null);
  const [certificateData, setCertificateData] = useState<CertificateResponse | null>(null);
  const [caData, setCaData] = useState<CaResponse | null>(null);
  const [infrastructureData, setInfrastructureData] = useState<InfrastructureResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [caLoadError, setCaLoadError] = useState<string | null>(null);
  const [externalSummary, setExternalSummary] = useState<ExternalSummary | null>(null);
  const [externalSummaryError, setExternalSummaryError] = useState(false);
  const summaryPending = useRef(false);
  const loadExternalSummary = useCallback(async () => {
    if (summaryPending.current) return;
    summaryPending.current = true;
    try {
      const response = await apiFetch("/api/tailscale/summary", { cache: "no-store", signal: AbortSignal.timeout(125_000) });
      if (!response.ok) throw new Error();
      const data: unknown = await response.json();
      if (!isExternalSummary(data)) throw new Error();
      setExternalSummary(data);
      setExternalSummaryError(false);
    } catch {
      setExternalSummary(null);
      setExternalSummaryError(true);
    } finally { summaryPending.current = false; }
  }, []);

  const loadData = useCallback(async () => {
    const [apiResult, certResult, caResult, infraResult, policyResult, linksResult] = await Promise.allSettled([
      apiFetch("/api", { cache: "no-store" }),
      apiFetch("/api/certificates", { cache: "no-store" }),
      apiFetch("/api/ca", { cache: "no-store" }),
      apiFetch("/api/infrastructure", { cache: "no-store" }),
      apiFetch("/api/domain-policy", { cache: "no-store" }),
      apiFetch("/api/service-links", { cache: "no-store" }),
    ]);

    try {
      if (linksResult.status !== "fulfilled" || !linksResult.value.ok) throw new Error();
      const data = await linksResult.value.json() as { links: { name: string; url: string }[] };
      setServiceLinks(Array.isArray(data.links) ? data.links.filter(link => link.name !== "Dashboard") : []);
    } catch { setServiceLinks([]); }

    try {
      if (policyResult.status !== "fulfilled" || !policyResult.value.ok) throw new Error();
      const policy = await policyResult.value.json() as { zones: string[] };
      setDomainZones(Array.isArray(policy.zones) ? policy.zones : []);
    } catch { setDomainZones([]); }

    try {
      if (apiResult.status !== "fulfilled" || certResult.status !== "fulfilled") {
        throw new Error("Die Zertifikatsdaten konnten nicht geladen werden.");
      }
      if (!apiResult.value.ok || !certResult.value.ok) {
        throw new Error("Die API hat eine fehlerhafte Antwort geliefert.");
      }

      const apiJson: ApiStatus = await apiResult.value.json();
      const certJson: CertificateResponse = await certResult.value.json();
      setApi(apiJson);
      setCertificateData(certJson);
      setLastUpdated(new Date());
      setLoadError(null);
    } catch {
      setApi(null);
      setLoadError("Die Zertifikatsdaten konnten nicht geladen werden.");
    } finally {
      setLoading(false);
    }

    try {
      if (caResult.status !== "fulfilled" || !caResult.value.ok) {
        throw new Error("Die CA-Daten konnten nicht geladen werden.");
      }
      const caJson: CaResponse = await caResult.value.json();
      setCaData(caJson);
      setCaLoadError(null);
    } catch {
      setCaData(null);
      setCaLoadError("Die Smallstep-Überwachung ist derzeit nicht erreichbar.");
    }
    try {
      if (infraResult.status !== "fulfilled" || !infraResult.value.ok) throw new Error();
      setInfrastructureData(await infraResult.value.json());
    } catch { setInfrastructureData(null); }
  }, []);

  useEffect(() => {
    void loadData();
    const timer = window.setInterval(() => {
      void loadData();
      if (currentPage() === "dashboard") void loadExternalSummary();
    }, refreshSeconds * 1000);
    return () => window.clearInterval(timer);
  }, [loadData, loadExternalSummary, refreshSeconds]);

  useEffect(() => {
    if (page === "dashboard") void loadExternalSummary();
  }, [page, loadExternalSummary]);

  const certificates = certificateData?.certificates ?? [];

  const watchJob = async (jobId: string): Promise<ManagementJob> => {
    for (;;) {
      const response = await apiFetch(`/api/manage/jobs/${encodeURIComponent(jobId)}`, {
        cache: "no-store",
      });
      const job = await response.json() as ManagementJob & { detail?: string };
      if (!response.ok) throw new Error(job.detail || "Auftragsstatus konnte nicht geladen werden.");
      setCurrentJob(job);
      if (job.status === "completed" || job.status === "failed") return job;
      await new Promise(resolve => window.setTimeout(resolve, 1200));
    }
  };

  const startJob = async (action: "issue" | "delete" | "renew", domain: string): Promise<ManagementJob> => {
    const response = await apiFetch(`/api/manage/${action}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(action === "delete" ? { domain, confirmation: domain } : { domain }),
    });
    const result = await response.json() as ManagementStart & { detail?: string };
    if (!response.ok || !result.job_id) {
      throw new Error(result.detail || "Der Verwaltungsauftrag konnte nicht gestartet werden.");
    }
    const initial: ManagementJob = {
      job_id: result.job_id, domain, action, status: "queued", success: null,
      returncode: null, logs: "Auftrag angenommen …", created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    setCurrentJob(initial);
    return watchJob(result.job_id);
  };

  const issueCertificate = async () => {
    const domain = newDomain.trim().toLowerCase();
    if (!isAllowedDomain(domain, domainZones)) {
      setActionMessage({ kind: "error", text: "Bitte einen gültigen Hostnamen aus einer erlaubten DNS-Zone eingeben." });
      return;
    }
    setIssueBusy(true);
    setActionMessage(null);
    setCurrentJob(null);
    try {
      const job = await startJob("issue", domain);
      if (!job.success) throw new Error(job.logs || job.error || "Zertifikat konnte nicht ausgestellt werden.");
      setActionMessage({ kind: "success", text: `Zertifikat für ${domain} wurde erfolgreich ausgestellt.` });
      setNewDomain("");
      await loadData();
    } catch (error) {
      setActionMessage({ kind: "error", text: error instanceof Error ? error.message : "Unbekannter Fehler bei der Ausstellung." });
    } finally { setIssueBusy(false); }
  };

  const removeCertificate = async () => {
    if (!deleteDomain || deleteConfirmation.trim().toLowerCase() !== deleteDomain) return;
    setDeleteBusy(true);
    setActionMessage(null);
    setCurrentJob(null);
    try {
      const domain = deleteDomain;
      const job = await startJob("delete", domain);
      if (!job.success) throw new Error(job.logs || job.error || "Zertifikat konnte nicht gelöscht werden.");
      setActionMessage({ kind: "success", text: `Zertifikat für ${domain} wurde gelöscht.` });
      setDeleteDomain(null);
      setDeleteConfirmation("");
      await loadData();
    } catch (error) {
      setActionMessage({ kind: "error", text: error instanceof Error ? error.message : "Unbekannter Fehler beim Löschen." });
    } finally { setDeleteBusy(false); }
  };

  const [renewBusy, setRenewBusy] = useState(false);
  const renewCertificate = async (domain: string) => {
    setRenewBusy(true);
    setActionMessage(null);
    setCurrentJob(null);
    try {
      const job = await startJob("renew", domain);
      if (!job.success) throw new Error(job.logs || job.error || "Erneuerung fehlgeschlagen.");
      setActionMessage({ kind: "success", text: `Zertifikat für ${domain} wurde erneuert.` });
      await loadData();
    } catch (error) {
      setActionMessage({ kind: "error", text: error instanceof Error ? error.message : "Erneuerung fehlgeschlagen." });
    } finally { setRenewBusy(false); }
  };

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><ShieldCheck size={25} /></div>
          <div><strong>Home Network</strong><span>Certificate Manager</span></div>
        </div>
        <div className="nav-label">VERWALTUNG</div>
        <nav>
          <a href="#dashboard" className={page === "dashboard" ? "active" : ""} onClick={(event) => { event.preventDefault(); navigate("dashboard"); }}><LayoutDashboard size={18} /> Dashboard</a>
          <a href="#certificates" className={page === "certificates" ? "active" : ""} onClick={(event) => { event.preventDefault(); navigate("certificates"); }}><Award size={18} /> Zertifikate</a>
          <a href="#ca" className={page === "ca" ? "active" : ""} onClick={(event) => { event.preventDefault(); navigate("ca"); }}><Server size={18} /> Vertrauensstelle (CA)</a>
          <a href="#acme" className={page === "acme" ? "active" : ""} onClick={(event) => { event.preventDefault(); navigate("acme"); }}><RefreshCw size={18} /> Automatische Erneuerung</a>
          <a href="#external" className={page === "external" ? "active" : ""} onClick={(event) => { event.preventDefault(); navigate("external"); }}><Globe size={18} /> Externes HTTPS</a>
          <a href="#system" className={page === "system" ? "active" : ""} onClick={(event) => { event.preventDefault(); navigate("system"); }}><Activity size={18} /> Systemstatus</a>
        </nav>
        <div className="sidebar-bottom">
          <a href="#settings" className={page === "settings" ? "active" : ""} onClick={(event) => { event.preventDefault(); navigate("settings"); }}><Settings size={18} /> Einstellungen</a>
          <div className="signed-in">
            <span className="account-avatar" aria-hidden="true">{session.username.slice(0, 2).toUpperCase()}</span>
            <div className="account-info"><span>Angemeldet als</span><strong title={session.username}>{session.username}</strong></div>
            <button type="button" title="Abmelden" aria-label="Abmelden" onClick={() => void logout()}><LogOut size={17} /></button>
          </div>
          <div className="version">VERSION 0.8.7</div>
        </div>
      </aside>

      <main className="main">
        <header>
          <div>
            <div className="eyebrow">HOME NETWORK / ZERTIFIKATE</div>
            <h1>{{ external: "Externes HTTPS", dashboard: "Dashboard", certificates: "Zertifikate", ca: "Vertrauensstelle (CA)", acme: "Automatische Erneuerung", system: "Systemstatus", settings: "Einstellungen" }[page]}</h1>
            <p>{{ external: "Optionale Freigaben über Tailscale verwalten.", dashboard: "Überblick über deine interne Zertifikatsinfrastruktur.", certificates: "Einzelne interne Host-Zertifikate ausstellen und verwalten.", ca: "Prüfe deine Root-CA und Zwischenstelle oder plane eine Erneuerung.", acme: "Prüfe, wann Dienstzertifikate automatisch erneuert werden.", system: "Verfügbarkeit und Handlungsbedarf deiner Zertifikatsinfrastruktur.", settings: "Anzeige und wirksame Konfiguration des Certificate Managers." }[page]}</p>
          </div>
          <div className="readonly"><LockKeyhole size={15} /> {page === "dashboard" ? "Monitoring" : "Verwaltung"}</div>
        </header>

        <PkiActivityNotice open={() => navigate("ca")} />

        {page === "dashboard" ? (
          <>
        <Overview certificates={certificateData} ca={caData} caError={caLoadError}
          infrastructure={infrastructureData} error={loadError} loading={loading}
          external={externalSummary} externalError={externalSummaryError}
          updated={lastUpdated} navigate={navigate} refresh={() => { void loadData(); void loadExternalSummary(); }} />
          </>
        ) : page === "ca" ? (
          <CaView data={caData} error={caLoadError} refresh={() => void loadData()} />
        ) : page === "acme" ? (
          <AcmeView renew={renewCertificate}
            busy={renewBusy} message={actionMessage} refreshSeconds={refreshSeconds}
            job={currentJob?.action === "renew" ? currentJob : null} />
        ) : page === "external" ? (
          <ExternalHttps certificates={certificateData?.certificates ?? []} />
        ) : page === "system" ? (
          <SystemView refreshSeconds={refreshSeconds} />
        ) : page === "settings" ? (
          <SettingsView refreshSeconds={refreshSeconds} setRefreshSeconds={changeRefreshSeconds} />
        ) : (
          <div className="certificate-view">
            <div className="section-heading">
              <h2>Host-Zertifikate verwalten</h2>
              <span>{certificateData?.total ?? 0} erkannte Zertifikate</span>
            </div>

            <details className="panel compact-panel certificate-create"><summary><Plus size={17} /> Neues Zertifikat ausstellen</summary>
            <section className="certificate-form-panel">
              <div className="issue-guide">
                <div className="issue-heading">
                  <div className="issue-icon"><Award size={22} /></div>
                  <div>
                    <div className="issue-eyebrow">Zertifikatsverwaltung</div>
                    <h3>Neues Zertifikat ausstellen</h3>
                  </div>
                </div>
                <p className="issue-description">Erstelle ein Zertifikat für einen einzelnen Hostnamen oder Zonennamen. Wildcards werden nicht unterstützt.</p>
                <div className="issue-zones">
                  <span><Globe size={15} /> Erlaubte DNS-Zonen</span>
                  <div className="zone-tags">
                    {domainZones.length ? domainZones.map(zone => <code key={zone}>{zone}</code>) : <span>Konfiguration nicht verfügbar</span>}
                  </div>
                </div>
                <div className="issue-prerequisites">
                  <div className="prerequisite-card">
                    <div className="prerequisite-title"><Network size={17} /> Technitium DNS</div>
                    <p>Die passende Zone unter <b>Zones</b> anlegen. Für den Hostzugriff einen A- oder AAAA-Eintrag mit der passenden IP-Adresse setzen.</p>
                    {serviceLinks.find(link => link.name === "Technitium DNS") && <a className="prerequisite-link" href={serviceLinks.find(link => link.name === "Technitium DNS")!.url} target="_blank" rel="noopener noreferrer">Technitium DNS öffnen <ArrowRight size={14} /></a>}
                  </div>
                  <div className="prerequisite-card">
                    <div className="prerequisite-title"><Server size={17} /> Nginx Proxy Manager</div>
                    <p>Vor der Ausstellung einen Proxy Host mit genau diesem Hostnamen anlegen.</p>
                    {serviceLinks.find(link => link.name === "Nginx Proxy Manager") && <a className="prerequisite-link" href={serviceLinks.find(link => link.name === "Nginx Proxy Manager")!.url} target="_blank" rel="noopener noreferrer">Nginx Proxy Manager öffnen <ArrowRight size={14} /></a>}
                  </div>
                </div>
                <div className="issue-auto-note">
                  <RefreshCw size={17} />
                  <span><b>Automatische DNS-Prüfung</b> · Der Certificate Manager erstellt und entfernt den benötigten ACME-TXT-Eintrag selbst.</span>
                </div>
              </div>
              <form onSubmit={(event) => { event.preventDefault(); void issueCertificate(); }} style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "end" }}>
                <label style={{ display: "grid", gap: 7, flex: "1 1 300px", minWidth: 0 }}>
                  <span style={{ fontSize: 13, opacity: 0.8 }}>Vollständiger Hostname</span>
                  <input value={newDomain} onChange={(event) => setNewDomain(event.target.value)} placeholder={domainZones[0] ? `ha.${domainZones[0]}` : "Hostname"} autoComplete="off" spellCheck={false}
                    style={{ width: "100%", boxSizing: "border-box", border: "1px solid rgba(255,255,255,.18)", borderRadius: 8, padding: "11px 12px", background: "rgba(255,255,255,.04)", color: "inherit" }} />
                </label>
                <button type="submit" disabled={issueBusy || !domainZones.length || !newDomain.trim()} style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", gap: 8, border: 0, borderRadius: 8, padding: "11px 16px", background: "#2563eb", color: "white", cursor: issueBusy ? "wait" : "pointer", opacity: issueBusy || !domainZones.length || !newDomain.trim() ? .6 : 1 }}>
                  <Plus size={16} /> {issueBusy ? "Wird ausgestellt …" : "Zertifikat ausstellen"}
                </button>
              </form>
            </section>
            </details>

            {currentJob && <JobProgress job={currentJob} />}

            {actionMessage && !currentJob && (
              <div role="status" className={`action-notice ${actionMessage.kind}`}>
                <div className="panel-title">{actionMessage.kind === "success" ? <CheckCircle2 /> : <AlertTriangle />} {actionMessage.kind === "success" ? "Aktion abgeschlossen" : "Aktion fehlgeschlagen"}</div>
                <p style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{actionMessage.text}</p>
              </div>
            )}

            <section className="panel certificate-list-panel">
              <div className="panel-title"><Award /> Vorhandene Zertifikate</div>
              <p className="section-description">Diese Zertifikate sichern einzelne Hostnamen. Die Erneuerung läuft normalerweise automatisch.</p>
              {loading && !certificateData ? (
                <div className="empty"><Clock size={27} /><strong>Zertifikate werden geladen</strong></div>
              ) : certificates.length === 0 ? (
                <div className="empty"><Award size={27} /><strong>Keine Zertifikate gefunden</strong><span>Nach der Ausstellung erscheinen Zertifikate hier.</span></div>
              ) : (
                <div className="certificate-list">
                  {certificates.map((cert) => (
                    <div className="certificate-row" key={cert.domain}>
                      <div className="certificate-details">
                        <strong style={{ display: "block", overflowWrap: "anywhere" }}>{cert.domain}</strong>
                        <small style={{ display: "block", marginTop: 4, opacity: .75 }}>Ablauf: {formatDate(cert.not_after)}{typeof cert.days_remaining === "number" ? ` · noch ${cert.days_remaining} Tage` : ""}</small>
                      </div>
                      <b className={`certificate-status ${statusClass(cert.status)}`}>{statusLabel(cert.status)}</b>
                      <button className="secondary-button" disabled={renewBusy || issueBusy || deleteBusy}
                        onClick={() => { if (window.confirm(`Zertifikat für ${cert.domain} jetzt neu ausstellen und in NPM bereitstellen?`)) void renewCertificate(cert.domain); }}>
                        <RefreshCw size={15} /> Erneuern
                      </button>
                      <button type="button" onClick={() => { setDeleteDomain(cert.domain); setDeleteConfirmation(""); }} style={{ display: "inline-flex", alignItems: "center", gap: 7, border: "1px solid rgba(239,68,68,.45)", borderRadius: 8, padding: "8px 11px", background: "transparent", color: "#ef7777", cursor: "pointer" }}>
                        <Trash2 size={15} /> Löschen
                      </button>
                    </div>
                  ))}
                </div>
              )}
              <div className="certificate-list-footer">
                <button type="button" onClick={() => void loadData()} style={{ display: "inline-flex", alignItems: "center", gap: 8, border: "1px solid rgba(255,255,255,.16)", borderRadius: 8, padding: "9px 12px", background: "transparent", color: "inherit", cursor: "pointer" }}><RefreshCw size={15} /> Liste aktualisieren</button>
                <small>Es werden nur Zertifikate angezeigt, die das Backend im Zertifikatsverzeichnis erkennt.</small>
              </div>
            </section>

            {deleteDomain && (
              <div role="dialog" aria-modal="true" aria-labelledby="delete-title" style={{ position: "fixed", inset: 0, zIndex: 1000, background: "rgba(0,0,0,.68)", display: "grid", placeItems: "center", padding: 20 }}>
                <div className="panel" style={{ width: "min(100%, 480px)", boxSizing: "border-box", boxShadow: "0 20px 70px rgba(0,0,0,.45)" }}>
                  <div className="panel-title" id="delete-title"><AlertTriangle /> Zertifikat wirklich löschen?</div>
                  <p>Das Zertifikat <strong>{deleteDomain}</strong> wird aus der Verwaltung entfernt. Die zugehörige Proxy-Host-Konfiguration bleibt bestehen.</p>
                  <label style={{ display: "grid", gap: 7, margin: "18px 0" }}>
                    <span style={{ fontSize: 13, opacity: .8 }}>Zur Bestätigung den Hostnamen exakt eingeben</span>
                    <input value={deleteConfirmation} onChange={(event) => setDeleteConfirmation(event.target.value)} placeholder={deleteDomain} autoComplete="off" spellCheck={false}
                      style={{ width: "100%", boxSizing: "border-box", border: "1px solid rgba(255,255,255,.18)", borderRadius: 8, padding: "11px 12px", background: "rgba(255,255,255,.04)", color: "inherit" }} />
                  </label>
                  <div style={{ display: "flex", justifyContent: "end", gap: 10, flexWrap: "wrap" }}>
                    <button type="button" disabled={deleteBusy} onClick={() => { setDeleteDomain(null); setDeleteConfirmation(""); }} style={{ border: "1px solid rgba(255,255,255,.18)", borderRadius: 8, padding: "10px 14px", background: "transparent", color: "inherit", cursor: "pointer" }}>Abbrechen</button>
                    <button type="button" disabled={deleteBusy || deleteConfirmation.trim().toLowerCase() !== deleteDomain} onClick={() => void removeCertificate()} style={{ display: "inline-flex", alignItems: "center", gap: 8, border: 0, borderRadius: 8, padding: "10px 14px", background: "#b91c1c", color: "white", cursor: "pointer", opacity: deleteBusy || deleteConfirmation.trim().toLowerCase() !== deleteDomain ? .5 : 1 }}>
                      <Trash2 size={15} /> {deleteBusy ? "Wird gelöscht …" : "Endgültig löschen"}
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        <footer>Home Network Certificate Manager</footer>
      </main>
    </div>
  );
}
