import { useState } from "react";
import { CheckCircle2, ChevronDown, Copy, Download, KeyRound, ShieldCheck, TriangleAlert } from "lucide-react";
import { apiFetch } from "./api";
import type { CaInfo } from "./PkiLifecycle";
import { displayDate, fingerprintGroups, publicCertificatePem, statusPresentation } from "./caCertificatePresentation";

type Role = "root" | "intermediate";
const cards = {
  root: { title: "Root-CA", file: "root-ca.crt", endpoint: "/api/ca/root-certificate",
    description: "Öffentliches Stammzertifikat zur Einrichtung vertrauenswürdiger HTTPS-Verbindungen auf deinen Geräten.",
    download: "Root-Zertifikat herunterladen" },
  intermediate: { title: "Intermediate-CA", file: "intermediate-ca.crt", endpoint: "/api/ca/intermediate-certificate",
    description: "Öffentliches Zwischenzertifikat zur Überprüfung der Zertifikatskette. Wird normalerweise automatisch vom Server bereitgestellt.",
    download: "Intermediate-Zertifikat herunterladen" }
};

async function copyText(value: string) {
  if (navigator.clipboard && window.isSecureContext) {
    try { await navigator.clipboard.writeText(value); return; } catch { /* Try selection fallback. */ }
  }
  const field = document.createElement("textarea");
  field.value = value; field.style.position = "fixed"; field.style.opacity = "0";
  document.body.appendChild(field); field.select();
  try { if (!document.execCommand("copy")) throw Error(); } finally { field.remove(); }
}

export function CaCertificateCard({ role, certificate, detailsOpen, onToggleDetails }: {
  role: Role; certificate?: CaInfo | null; detailsOpen: boolean; onToggleDetails: () => void;
}) {
  const card = cards[role];
  const Icon = role === "root" ? ShieldCheck : KeyRound;
  const status = statusPresentation(certificate?.status);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const download = async () => {
    setBusy(true); setMessage("");
    try {
      const response = await apiFetch(card.endpoint, { cache: "no-store" });
      if (!response.ok) throw Error();
      const pem = await response.text();
      if (!publicCertificatePem(pem)) throw Error();
      if (window.crypto?.subtle && certificate?.fingerprint) {
        const encoded = pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, "");
        const bytes = Uint8Array.from(atob(encoded), character => character.charCodeAt(0));
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        const fingerprint = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
        if (fingerprint !== certificate.fingerprint.replaceAll(":", "").toLowerCase()) throw Error();
      }
      const url = URL.createObjectURL(new Blob([pem], { type: "application/x-pem-file" }));
      const link = document.createElement("a"); link.href = url; link.download = card.file; link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setMessage("Download gestartet.");
    } catch { setMessage("Download nicht möglich. Bitte den CA-Status aktualisieren und erneut versuchen."); }
    finally { setBusy(false); }
  };
  const copy = async () => {
    try { await copyText(certificate!.fingerprint); setMessage("Fingerabdruck kopiert."); }
    catch { setMessage("Kopieren nicht möglich. Bitte den Fingerabdruck markieren und kopieren."); }
  };
  const StatusIcon = status.tone === "ok" ? CheckCircle2 : TriangleAlert;
  const remaining = certificate?.days_remaining ?? -1;
  const fingerprint = fingerprintGroups(certificate?.fingerprint);
  const detailsId = `ca-${role}-details`;
  return <article className="ca-cert-card">
    <header className="ca-cert-header"><span className="ca-cert-icon"><Icon size={21} /></span>
      <div><h3>{card.title}</h3><span className={"ca-cert-badge " + status.tone}><StatusIcon size={14} /> {status.label}</span></div>
    </header>
    <p className="ca-cert-description">{card.description}</p>
    <div className="ca-cert-validity"><span>Gültig bis</span><strong>{displayDate(certificate?.not_after)}</strong>
      {certificate && remaining >= 0 && <small>Noch {remaining.toLocaleString("de-DE")} Tage</small>}
    </div>
    <button className="secondary-button ca-cert-button" disabled={!certificate || busy} onClick={() => void download()}>
      <Download size={16} /> {busy ? "Wird geladen …" : card.download}
    </button>
    <div className="ca-cert-details">
      <button type="button" className="ca-cert-detail-toggle" aria-expanded={detailsOpen}
        aria-controls={detailsId} onClick={onToggleDetails}>
        <ChevronDown size={16} /> Technische Details
      </button>
      <div id={detailsId} className="ca-cert-detail-content" hidden={!detailsOpen}>
        <div><span>Gültig ab</span><strong>{displayDate(certificate?.not_before)}</strong></div>
        <div><span>SHA-256-Fingerabdruck</span>
          {fingerprint.length ? <code className="ca-cert-fingerprint" aria-label={certificate?.fingerprint}>
            {fingerprint.map((group, index) => <span key={index}>{group}</span>)}
          </code> : <strong>Nicht verfügbar</strong>}
        </div>
        <button className="secondary-button" aria-label={`${card.title} Fingerabdruck kopieren`} disabled={!fingerprint.length} onClick={() => void copy()}><Copy size={15} /> Fingerabdruck kopieren</button>
      </div>
    </div>
    {message && <small className="ca-cert-message" role="status">{message}</small>}
  </article>;
}
