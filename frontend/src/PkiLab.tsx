import { useCallback, useEffect, useState } from "react";
import { FlaskConical } from "lucide-react";
import { apiFetch } from "./api";

type Lab = { enabled: boolean; busy?: boolean; job_id?: string; fingerprint?: string;
  migrated?: boolean; backup_id?: string | null; last_suite?: Job | null; approved_plan?: string | null };
type Job = { status: "running" | "completed" | "failed"; step: string; steps?: string[]; backup_id?: string };

function ConfirmationField({ value, onChange, expected, label }: {
  value: string; onChange: (value: string) => void; expected: string; label: string;
}) {
  return <div className="pki-confirmation">
    <span className="pki-field-label">{label}</span>
    <small>Zur Bestätigung exakt eingeben</small>
    <code>{expected}</code>
    <input aria-label={label} value={value} onChange={event => onChange(event.target.value)}
      placeholder="Bestätigung eingeben" autoComplete="off" spellCheck={false} />
  </div>;
}

export function PkiLab() {
  const [lab, setLab] = useState<Lab | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [integrationConfirmation, setIntegrationConfirmation] = useState("");
  const [suiteConfirmation, setSuiteConfirmation] = useState("");
  const [approvedConfirmation, setApprovedConfirmation] = useState("");
  const [approvedIntegration, setApprovedIntegration] = useState("");
  const [rehearsalConfirmation, setRehearsalConfirmation] = useState("");
  const [jobId, setJobId] = useState("");
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try {
      const response = await apiFetch("/api/pki/lab", { cache: "no-store" });
      if (!response.ok) throw new Error();
      const data = await response.json() as Lab;
      setLab(data);
      if (data.busy && data.job_id) setJobId(data.job_id);
    } catch { setError("Laborsteuerung nicht erreichbar."); }
  }, []);
  useEffect(() => {
    void load();
    const refresh = () => void load();
    window.addEventListener("hnc-pki-approval-updated", refresh);
    const timer = window.setInterval(refresh, 30000);
    return () => { window.removeEventListener("hnc-pki-approval-updated", refresh); window.clearInterval(timer); };
  }, [load]);
  useEffect(() => {
    if (!jobId) return;
    let active = true;
    const poll = async () => {
      try {
        const response = await apiFetch("/api/pki/lab/jobs/" + jobId, { cache: "no-store" });
        if (!response.ok) throw new Error();
        const result = await response.json() as Job;
        if (!active) return;
        setJob(result);
        if (result.status !== "running") {
          setConfirmation(""); setIntegrationConfirmation(""); setSuiteConfirmation(""); setApprovedConfirmation(""); setApprovedIntegration(""); setRehearsalConfirmation(""); await load();
          if (active) setJobId("");
        }
      } catch {
        if (active) { setError("Auftragsstatus nicht erreichbar. Bitte Seite aktualisieren."); setJobId(""); }
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 1500);
    return () => { active = false; window.clearInterval(timer); };
  }, [jobId, load]);
  const action = lab?.migrated ? "rollback" : "migrate";
  const expected = action === "rollback" ? "ROLLBACK " + (lab?.backup_id ?? "") : lab?.fingerprint ?? "";
  const start = async (kind: "change" | "integration" | "suite" | "approved-migrate" | "approved-integration" | "approved-suite" | "approved-rehearsal" = "change") => {
    setBusy(true); setError(""); setJob(null);
    try {
      const response = await apiFetch("/api/pki/lab/" + (kind === "change" ? action : kind), { method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirmation: kind === "approved-rehearsal" ? rehearsalConfirmation :
          kind === "suite" || kind === "approved-suite" ? suiteConfirmation :
          kind === "integration" ? integrationConfirmation : kind === "approved-migrate" ? approvedConfirmation :
            kind === "approved-integration" ? approvedIntegration : confirmation,
          backup_id: lab?.backup_id ?? null }) });
      if (!response.ok) throw new Error();
      const result = await response.json() as { id: string };
      setJobId(result.id);
    } catch { setError("Laborauftrag konnte nicht gestartet werden."); }
    finally { setBusy(false); }
  };
  if (!lab?.enabled) return null;
  return <section className="panel compact-panel pki-lab-panel">
    <div className="panel-title"><FlaskConical /> PKI-Labor</div>
    <p className="view-note">Nur die isolierte Labor-CA wird geändert. Die produktive CA bleibt unberührt.</p>
    {job && <p role="status" className={job.status === "failed" ? "error" : "ok"}>
      {job.status === "running" ? "Läuft" : job.status === "completed" ? "Erfolgreich" : "Fehlgeschlagen"} · {job.step}
      {job.backup_id && <small style={{ display: "block" }}>Sicherung · {job.backup_id}</small>}
    </p>}
    {job?.steps && <ol className="pki-tool" aria-label="Bisherige Arbeitsschritte">
      {job.steps.map((step, index) => <li key={index}>{step}</li>)}
    </ol>}
    {error && <p role="alert" className="error">{error}</p>}
    {lab.busy || jobId ? <p>Laborauftrag läuft …</p> : <>
      <p>{lab.migrated ? "Neue Labor-CA aktiv." : "Ursprüngliche Labor-CA aktiv."}</p>
      {!lab.migrated && <details className="pki-tool">
        <summary>Geführte Migrationsprobe</summary>
        <p className="view-note">Prüft die freigegebene Migration mit Rückweg und führt danach
          den Gesamttest mit getrennten Labor-Diensten aus. Die produktive CA bleibt unverändert.</p>
        {lab.approved_plan ? <>
          <ConfirmationField label="Migrationsprobe bestätigen" value={rehearsalConfirmation}
            onChange={setRehearsalConfirmation} expected={"PROBE " + lab.approved_plan} />
          <button className="secondary-button" disabled={busy || rehearsalConfirmation !== "PROBE " + lab.approved_plan}
            onClick={() => void start("approved-rehearsal")}>Migrationsprobe starten</button>
        </> : <p className="warning">Zuerst eine aktuelle Laborfreigabe dokumentieren.</p>}
      </details>}
      {!lab.migrated && <details className="pki-tool">
        <summary>Freigegebenen Laborwechsel testen</summary>
        <p className="view-note">Prüft die Freigabe, wechselt die Labor-CA und stellt anschließend
          automatisch den ursprünglichen Stand wieder her.</p>
        {lab.approved_plan ? <>
          <ConfirmationField label="Laborauftrag bestätigen" value={approvedConfirmation}
            onChange={setApprovedConfirmation} expected={"LABOR " + lab.approved_plan} />
          <button className="secondary-button" disabled={busy || approvedConfirmation !== "LABOR " + lab.approved_plan}
            onClick={() => void start("approved-migrate")}>Laborwechsel mit Rückweg starten</button>
        </> : <p className="warning">Zuerst unter Produktivstatus eine aktuelle Laborfreigabe dokumentieren.</p>}
      </details>}
      {(!lab.migrated || lab.backup_id) && <details className="pki-tool">
        <summary>{lab.migrated ? "Labor-Rückweg" : "Laborwechsel"}</summary>
        <ConfirmationField label="Laborwechsel bestätigen" value={confirmation}
          onChange={setConfirmation} expected={expected} />
        <button className="secondary-button" disabled={!expected || confirmation.trim() !== expected || busy}
          onClick={() => void start()}>{lab.migrated ? "Labor-Rückweg starten" : "Laborwechsel starten"}</button>
      </details>}
      {!lab.migrated && <details className="pki-tool">
        <summary>Freigegebene Integration mit NPM und Technitium</summary>
        <p className="view-note">Prüft die aktuelle Laborfreigabe und testet Ausstellung, CA-Wechsel,
          Erneuerung und Rückweg mit getrennten Testdiensten. Der Lauf kann mehrere Minuten dauern.</p>
        {lab.approved_plan ? <>
          <ConfirmationField label="Freigegebenen Integrationstest bestätigen" value={approvedIntegration}
            onChange={setApprovedIntegration} expected={"INTEGRATION " + lab.approved_plan} />
          <button className="secondary-button" disabled={busy || approvedIntegration !== "INTEGRATION " + lab.approved_plan}
            onClick={() => void start("approved-integration")}>Freigegebene Integration starten</button>
        </> : <p className="warning">Zuerst unter Produktivstatus eine aktuelle Laborfreigabe dokumentieren.</p>}
      </details>}
      {!lab.migrated && lab.fingerprint && <details className="pki-tool">
        <summary>Integration mit NPM und Technitium</summary>
        <p className="view-note">Erstellt getrennte Testdienste, sichert die Testzertifikate und prüft
          Ausstellung, CA-Wechsel, Erneuerung und Rückweg.</p>
        <ConfirmationField label="Integrationstest bestätigen" value={integrationConfirmation}
          onChange={setIntegrationConfirmation} expected={"TEST " + lab.fingerprint} />
        <button className="secondary-button" disabled={busy || integrationConfirmation.trim() !== "TEST " + lab.fingerprint}
          onClick={() => void start("integration")}>Integrationstest starten</button>
      </details>}
      {!lab.migrated && lab.fingerprint && <details className="pki-tool">
        <summary>PKI-Gesamttest</summary>
        <p className="view-note">Prüft Freigabe, Sicherung, CA-Wechsel, DNS-01, NPM und Wiederherstellung
          mit getrennten Testdiensten. Der Lauf kann mehrere Minuten dauern und Docker-Images laden.</p>
        {lab.last_suite && <p role="status" className={lab.last_suite.status === "completed" ? "ok" : "error"}>
          Letzter Gesamttest · {lab.last_suite.step}</p>}
        {lab.approved_plan ? <>
          <ConfirmationField label="Gesamttest mit Laborfreigabe bestätigen" value={suiteConfirmation}
            onChange={setSuiteConfirmation} expected={"GESAMTTEST " + lab.approved_plan} />
          <button className="secondary-button" disabled={busy || suiteConfirmation !== "GESAMTTEST " + lab.approved_plan}
            onClick={() => void start("approved-suite")}>Freigegebenen Gesamttest starten</button>
        </> : <p className="warning">Zuerst unter Produktivstatus eine aktuelle Laborfreigabe dokumentieren.</p>}
      </details>}
    </>}
  </section>;
}
