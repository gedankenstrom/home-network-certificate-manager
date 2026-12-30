import { useCallback, useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, CheckCircle2, CircleHelp, LoaderCircle, RefreshCw, ShieldAlert } from "lucide-react";
import { apiFetch } from "./api";
import type { Lifecycle } from "./PkiLifecycle";
import { OfflineCaGuide, type Purpose, type OfflineOS } from "./OfflineCaGuide";
import { renewalFailureHint } from "./pkiFailure";
import { validatePublicFile } from "./publicFiles";
import { PublicCertificateInput } from "./PublicCertificateInput";
import { DownloadHint } from "./DownloadHint";
import { CaBaselineRefresh } from "./CaBaselineRefresh";
import { RenewalTimeline } from "./RenewalTimeline";
import { digest, operationId, saveWizard, type WizardProgress } from "./caWizardProgress";

export type WizardMode = "check" | "intermediate" | "full" | "import" | "resume";
type Counts = { total: number; certificates: { domain: string }[] };
type Plan = { root_changed: boolean; intermediate_changed: boolean; root_change_type?: string;
  proposed: { root: { fingerprint: string }; intermediate: { fingerprint: string } } };
type Preview = { available: boolean; lab?: boolean; plan_sha256?: string; current_root_sha256?: string;
  new_root_sha256?: string; new_intermediate_sha256?: string; root_changed?: boolean };
type Execution = { phase: string; available?: boolean; plan_sha256?: string; approved_plan_sha256?: string; verified?: number; total?: number; failure_code?: string; current_domain?: string };
type Readiness = { checks: { name: string; status: string }[] };
type Infrastructure = { status: string; nginx_proxy_manager: { reachable: boolean };
  technitium_dns: { reachable: boolean }; technitium_web: { reachable: boolean } };
const normal = (s?: string) => (s ?? "").replaceAll(":", "").toUpperCase();
const active = (p?: string) => ["preparing", "ready", "switching", "renewing", "verifying", "recovering"].includes(p ?? "");
const terminal = (p?: string) => ["completed", "recovered", "failed"].includes(p ?? "");
class RequestError extends Error {
  constructor(public status: number, public detail: string) { super(detail); }
}
async function request<T>(path: string, body?: object): Promise<T> {
  const r = await apiFetch("/api/pki/" + path, body ? { method: "POST",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : { cache: "no-store" });
  if (!r.ok) {
    const value = await r.json().catch(() => null) as { detail?: unknown } | null;
    throw new RequestError(r.status, typeof value?.detail === "string" ? value.detail : "");
  }
  return await r.json() as T;
}
function explain(error: unknown, fallback: string) {
  if (error instanceof RequestError) {
    if (error.status === 401 || error.status === 403) return "Die Sitzung hat keine Freigabe. Bitte erneut anmelden und die Prüfung wiederholen.";
    if (error.status === 400 || error.status === 409 || error.status === 422) return error.detail || "Die Eingaben sind ungültig. Bitte die öffentlichen CA-Zertifikate prüfen.";
    if (error.status === 502 || error.status === 503) return error.detail ||
      "Der Host-Dienst konnte die Anfrage nicht abschließen. Bitte die Host-Anbindung und den Sicherungsnachweis prüfen lassen.";
  }
  return fallback + " Bitte die Verbindung prüfen und erneut versuchen.";
}
function publicPem(text: string) {
  return text.length <= 16384 && /^\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(text);
}

export function CaRenewalWizard({ mode, current, counts, onClose, onSuspend, initialPurpose, saved }: {
  mode: WizardMode; current: Lifecycle | null; counts: Counts | null; onClose: () => void; onSuspend: () => void; initialPurpose?: Purpose; saved: WizardProgress | null;
}) {
  const [step, setStep] = useState(mode === "resume" ? 5 : 0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [root, setRoot] = useState("");
  const [intermediate, setIntermediate] = useState("");
  const [plan, setPlan] = useState<Plan | null>(null);
  const [readiness, setReadiness] = useState<Readiness | null>(null);
  const [infra, setInfra] = useState<Infrastructure | null>(null);
  const [lifecycle, setLifecycle] = useState<Lifecycle | null>(current);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [execution, setExecution] = useState<Execution | null>(null);
  const [trust, setTrust] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [replacePlan, setReplacePlan] = useState(false);
  const [planPending, setPlanPending] = useState(saved?.preparing === true);
  const [recoveringPlan, setRecoveringPlan] = useState(saved?.preparing === true);
  const preparationError = useRef("");
  const [baselineUpdated, setBaselineUpdated] = useState(false);
  const [refreshBaseline, setRefreshBaseline] = useState(false);
  const [source, setSource] = useState<"csr" | "manual">("csr");
  const [manualPart, setManualPart] = useState<"root" | "intermediate">(mode === "intermediate" ? "intermediate" : "root");
  const [csr, setCsr] = useState("");
  const [csrStatus, setCsrStatus] = useState<{available: boolean; known_root_key_present?: boolean} | null>(null);
  const [issuanceId, setIssuanceId] = useState("");
  const [operation, setOperation] = useState(() => saved?.operation ?? operationId());
  const [offlineStep, setOfflineStep] = useState(saved?.offlineStep ?? 0);
  const [platform, setPlatform] = useState<OfflineOS>(saved?.platform ?? "macOS");
  const [offlinePurpose, setOfflinePurpose] = useState<Purpose>(saved?.purpose ?? (mode === "intermediate" ? "intermediate" : initialPurpose ?? "rotate"));
  const [planHash, setPlanHash] = useState(saved?.planHash);
  const [previous, setPrevious] = useState(saved?.previous ?? {
    root: current?.root?.fingerprint ?? "", intermediate: current?.intermediate?.fingerprint ?? ""
  });
  const [proposed, setProposed] = useState(saved?.proposed ?? { root: "", intermediate: "" });
  const [hydrated, setHydrated] = useState(!saved);
  const [restoreError, setRestoreError] = useState(false);
  const [restoreAttempt, setRestoreAttempt] = useState(0);
  const [preflight, setPreflight] = useState<{ host: boolean; backup: boolean; services: boolean; reason?: string; busy: boolean } | null>(null);
  const [result, setResult] = useState("");
  const [outcome, setOutcome] = useState<"success" | "recovered" | "failed" | "unknown">("unknown");
  const mounted = useRef(true);
  const pendingPoll = useRef(false);
  const starting = useRef(false);
  const [startPhase, setStartPhase] = useState<"approving" | "starting" | undefined>();
  const [attempt, setAttempt] = useState(1);
  const [refreshing, setRefreshing] = useState(false);
  const progressPanel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (step === 5 && progressPanel.current && progressPanel.current.getBoundingClientRect().top < 0)
      progressPanel.current.scrollIntoView({ block: "start" });
  }, [step]);
  const [disconnected, setDisconnected] = useState(false);
  const [unconfirmedStart, setUnconfirmedStart] = useState(false);
  const [lastUpdate, setLastUpdate] = useState<Date | null>(null);
  const checkOnly = mode === "check";
  const importOnly = mode === "import";
  const rootRenewal = mode === "full" && (saved?.fixedRenewal ?? (initialPurpose === "renew"));
  const title = mode === "resume" ? "Erneuerung verfolgen" : checkOnly ? "Infrastruktur überprüfen" : importOnly ? "Bestehende CA-Zertifikate übernehmen" :
    rootRenewal ? "Root-CA verlängern" : mode === "intermediate" ? "Zwischenstelle erneuern" : "Gesamte Infrastruktur erneuern";

  useEffect(() => {
    if (mode === "full" || mode === "intermediate") {
      void request<{available: boolean; known_root_key_present?: boolean}>("csr-status")
        .then(setCsrStatus).catch(() => setCsrStatus({available: false}));
    }
  }, [mode]);

  const inspectSystem = useCallback(async () => {
    const [life, services] = await Promise.all([
      request<Lifecycle>("lifecycle"),
      apiFetch("/api/infrastructure", { cache: "no-store" }).then(r => { if (!r.ok) throw Error(); return r.json() as Promise<Infrastructure>; })
    ]);
    if (mounted.current) { setLifecycle(life); setInfra(services); }
    return { life, services };
  }, []);
  function snapshot(nextStep = step, hash = planHash): WizardProgress {
    return { version: 1, mode, fixedRenewal: rootRenewal, purpose: offlinePurpose, step: nextStep, offlineStep, operation, previous, proposed, platform, baselineOpen: refreshBaseline, preparing: planPending,
      source, manualPart, root, intermediate, csr, issuanceId, ...(hash ? { planHash: hash } : {}) };
  }
  useEffect(() => {
    if (!saved) return;
    let cancelled = false;
    setRestoreError(false);
    async function restore() {
      try {
        setSource(saved!.source); setManualPart(saved!.manualPart);
        setOfflinePurpose(saved!.purpose ?? (mode === "intermediate" ? "intermediate" : "rotate"));
        setOfflineStep(saved!.offlineStep); setOperationInputs();

        function setOperationInputs() {
          if (publicPem(saved!.root)) setRoot(saved!.root);
          if (publicPem(saved!.intermediate)) setIntermediate(saved!.intermediate);
          if (/^-----BEGIN CERTIFICATE REQUEST-----[\s\S]+-----END CERTIFICATE REQUEST-----\s*$/.test(saved!.csr)) setCsr(saved!.csr);
          setIssuanceId(saved!.issuanceId);
        }
        let destination = saved!.step;
        // Older versions saved both entry points as step 3, even before a plan existed.
        if (saved!.baselineOpen && (destination === 0 || destination === 3)) {
          if (!publicPem(saved!.root) || !publicPem(saved!.intermediate)) destination = 0;
          setRefreshBaseline(true);
        }
        if (destination >= 2 && destination <= 4 || destination === 7 && mode === "import") {
          if (!publicPem(saved!.root) || !publicPem(saved!.intermediate)) destination = 1;
          else {
            const p = await request<Plan>("plan", { root: saved!.root, intermediate: saved!.intermediate });
            const r = await request<Readiness>("readiness", { root: saved!.root, intermediate: saved!.intermediate });
            if (cancelled) return;
            setPlan(p); setReadiness(r);
            if (destination === 4 || destination === 7) {
              const v = await request<Preview>("approval-preview");
              if (!v.available || !digest(saved!.planHash) || v.plan_sha256 !== saved!.planHash ||
                normal(v.new_root_sha256) !== normal(p.proposed.root.fingerprint) ||
                normal(v.new_intermediate_sha256) !== normal(p.proposed.intermediate.fingerprint)) destination = 2;
              else { setPreview(v); if (mode === "import") setResult("Der ausstehende Plan wurde erneut geprüft. Laufende Dienste bleiben unverändert."); }
            }
          }
        }
        if (!cancelled) {
          if (destination !== 3 && saved!.preparing) { setPlanPending(false); setRecoveringPlan(false); }
          setStep(destination >= 5 && mode !== "import" ? 5 : destination);
        }
      } catch {
        if (!cancelled) {
          // A temporary outage must never replace the saved navigation with
          // the first offline step. Keep the draft until it can be checked.
          setRestoreError(true);
        }
      } finally { if (!cancelled) setHydrated(true); }
    }
    void restore();
    return () => { cancelled = true; };
  }, [saved, mode, restoreAttempt]);
  useEffect(() => {
    if (hydrated && !restoreError && !checkOnly) saveWizard(snapshot());
    // Store public navigation state only. Confirmation flags are deliberately excluded.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hydrated, restoreError, step, offlineStep, offlinePurpose, operation, previous, proposed, platform, source, manualPart, root, intermediate, csr, issuanceId, planHash, refreshBaseline, planPending]);
  useEffect(() => {
    if (!restoreError) return;
    const timer = window.setTimeout(() => {
      setHydrated(false); setRestoreAttempt(n => n + 1);
    }, 5000);
    return () => window.clearTimeout(timer);
  }, [restoreError, restoreAttempt]);

  // A lost response is resolved by reading the protected plan. Never send a
  // second prepare request automatically or restore an approval from storage.
  useEffect(() => {
    if (!hydrated || !recoveringPlan || step !== 3 || !publicPem(root) || !publicPem(intermediate)) return;
    let cancelled = false;
    async function recover() {
      setBusy(true);
      let different = 0;
      for (let attempt = 0; attempt < 65 && !cancelled; attempt++) {
        try {
          const expected = await request<Plan>("plan", { root, intermediate });
          const p = await request<Preview>("approval-preview");
          if (cancelled) return;
          if (p.available && digest(p.plan_sha256) &&
            normal(p.new_root_sha256) === normal(expected.proposed.root.fingerprint) &&
            normal(p.new_intermediate_sha256) === normal(expected.proposed.intermediate.fingerprint)) {
            setPlan(expected); setPreview(p); setPlanHash(p.plan_sha256);
            setError(""); setPlanPending(false); setRecoveringPlan(false); setBusy(false);
            if (importOnly) setResult("Der vorbereitete Plan wurde erneut geprüft. Laufende Dienste bleiben unverändert.");
            setStep(importOnly ? 7 : 4);
            return;
          }
          if ((p.available || preparationError.current) && ++different >= 3) break;
        } catch { /* Retry the read after a connection or service restart. */ }
        await new Promise(resolve => window.setTimeout(resolve, 3000));
      }
      if (!cancelled) {
        setPlanPending(false); setRecoveringPlan(false); setBusy(false);
        setError(preparationError.current || "Kein passender vorbereiteter Plan bestätigt. Prüfe die Verbindung und starte die Planung erneut. Es wurde keine Erneuerung gestartet.");
      }
    }
    void recover();
    return () => { cancelled = true; };
  }, [hydrated, recoveringPlan, step, root, intermediate, importOnly]);
  const poll = useCallback(async () => {
    if (pendingPoll.current || starting.current) return;
    pendingPoll.current = true;
    try {
      const response = await apiFetch("/api/pki/progress", { cache: "no-store", signal: AbortSignal.timeout(12000) });
      if (!response.ok) throw Error();
      const state = await response.json() as Execution;
      if (!mounted.current) return;
      if (state.phase === "unavailable") {
        setUnconfirmedStart(false);
        setDisconnected(true);
        return;
      }
      if (state.phase === "idle" || !digest(state.plan_sha256) ||
          (planHash && state.plan_sha256 !== planHash) || (!planHash && mode !== "resume")) {
        setDisconnected(false);
        setUnconfirmedStart(true);
        return;
      }
      if (!planHash) setPlanHash(state.plan_sha256);
      setUnconfirmedStart(false);
      setExecution(state);
      setDisconnected(false);
      setLastUpdate(new Date());
      setError("");
      if (terminal(state.phase)) { setStep(6); setBusy(false); }
    } catch { if (mounted.current) { setUnconfirmedStart(false); setDisconnected(true); } }
    finally { pendingPoll.current = false; }
  }, [planHash, mode]);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => {
    if (step !== 5) return;
    void poll();
    const timer = window.setInterval(() => void poll(), 3000);
    return () => window.clearInterval(timer);
  }, [step, poll]);

  useEffect(() => {
    if (step === 6) void verify();
    // Run once when the host reports a terminal state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);

  async function begin() {
    setBusy(true); setError("");
    try {
      const { life, services } = await inspectSystem();
      if (!checkOnly) {
        const [host, backup, status, prerequisites] = await Promise.all([
          request<{ available: boolean }>("csr-status"),
          request<{ ready: boolean }>("wizard-backup-check"),
          request<Execution>("execution-status"),
          request<{ ready: boolean; reason?: string }>("renewal-preflight")
        ]);
        const serviceOK = life.chain_valid && life.status === "ok" && services.status === "ok";
        const hostOK = host.available && status.phase !== "unavailable" && prerequisites.ready;
        const running = active(status.phase);
        setPreflight({ host: hostOK, backup: backup.ready, services: serviceOK, reason: prerequisites.reason, busy: running });
        if (!hostOK || !backup.ready || !serviceOK || running) {
          setError("Die Voraussetzungen sind noch nicht erfüllt. Prüfe die angezeigten Punkte, bevor du offline mit der Root arbeitest.");
          return;
        }
      }
      if (mode === "intermediate") {
        const response = await apiFetch("/api/ca/root-certificate", { cache: "no-store" });
        if (!response.ok) throw new RequestError(response.status, "Das aktuelle Root-Zertifikat ist nicht verfügbar.");
        const pem = await response.text();
        if (!publicPem(pem)) throw Error();
        setRoot(pem);
      }
      setStep(1);
    } catch (e) { setError(explain(e, "Die Systemprüfung konnte nicht abgeschlossen werden.")); }
    finally { setBusy(false); }
  }
  async function read(file: File | undefined, target: "root" | "intermediate") {
    setError(""); setPlan(null); setReadiness(null); setPreview(null);
    const set = target === "root" ? setRoot : setIntermediate;
    set("");
    if (!file) return;
    try {
      if (file.size > 16384) throw Error();
      const text = await file.text();
      const problem = validatePublicFile(text, "certificate");
      if (problem) { setError(problem); return; }
      if (!publicPem(text)) throw Error();
      set(text);
    } catch { setError("Bitte genau ein öffentliches PEM-Zertifikat pro Datei auswählen. Schlüsseldateien und Zertifikatspakete werden nicht angenommen."); }
  }
  async function validate(proposedRoot = root, proposedIntermediate = intermediate, stayOnBackup = false) {
    setBusy(true); setError("");
    if (stayOnBackup) setReadiness(null);
    try {
      const p = await request<Plan>("plan", { root: proposedRoot, intermediate: proposedIntermediate });
      if (mode === "intermediate" && p.root_changed) throw Error();
      if (!p.root_changed && !p.intermediate_changed) { setError("Beide Zertifikate entsprechen dem aktuellen Stand. Bitte eine geänderte CA auswählen."); return; }
      const r = await request<Readiness>("readiness", { root: proposedRoot, intermediate: proposedIntermediate });
      const live = await request<Lifecycle>("lifecycle");
      setPrevious({ root: live.root?.fingerprint ?? "", intermediate: live.intermediate?.fingerprint ?? "" });
      setProposed({ root: p.proposed.root.fingerprint, intermediate: p.proposed.intermediate.fingerprint });
      setPlan(p); setReadiness(r); setStep(stayOnBackup ? 3 : 2);
    } catch (e) { setError(explain(e, "Die CA-Kette konnte nicht geprüft werden.")); }
    finally { setBusy(false); }
  }
  async function createCsr() {
    setBusy(true); setError("");
    try {
      const result = await request<{ issuance_id: string; csr: string }>("csr-create", { confirmed: true });
      if (!/^[0-9a-f]{32}$/.test(result.issuance_id) || !result.csr.startsWith("-----BEGIN CERTIFICATE REQUEST-----")) throw Error();
      setIssuanceId(result.issuance_id); setCsr(result.csr);
    } catch (e) { setError(explain(e, "Die Anforderung konnte nicht erstellt werden.")); }
    finally { setBusy(false); }
  }
  function downloadCsr() {
    const url = URL.createObjectURL(new Blob([csr], { type: "application/pkcs10" }));
    const a = document.createElement("a"); a.href = url; a.download = "intermediate.csr"; a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  function downloadProposedRoot() {
    if (!publicPem(root)) return;
    const url = URL.createObjectURL(new Blob([root], { type: "application/x-pem-file" }));
    const a = document.createElement("a"); a.href = url; a.download = "neue-root-ca.crt"; a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function downloadRoot(useCurrent: boolean) {
    setError("");
    try {
      const response = await apiFetch("/api/ca/root-certificate", { cache: "no-store" });
      if (!response.ok) throw new RequestError(response.status, "Das aktuelle Root-Zertifikat ist nicht verfügbar.");
      const pem = await response.text();
      if (!publicPem(pem)) throw Error();
      if (useCurrent) setRoot(pem);
      const url = URL.createObjectURL(new Blob([pem], { type: "application/x-pem-file" }));
      const a = document.createElement("a"); a.href = url; a.download = "root.crt"; a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      return true;
    } catch (e) { setError(explain(e, "Das Root-Zertifikat konnte nicht heruntergeladen werden.")); return false; }
  }
  async function prepare() {
    if (!replacePlan || planPending) return;
    preparationError.current = "";
    saveWizard({ ...snapshot(3), preparing: true });
    setPlanPending(true);
    setBusy(true); setError("");
    try {
      const prepared = await request<{ prepared: boolean; plan_sha256: string }>("prepare", { root, intermediate, ...(issuanceId ? { issuance_id: issuanceId } : {}) });
      if (!prepared.prepared) throw Error();
      const p = await request<Preview>("approval-preview");
      if (!p.available || p.plan_sha256 !== prepared.plan_sha256 ||
        normal(p.new_root_sha256) !== normal(plan?.proposed.root.fingerprint) ||
        normal(p.new_intermediate_sha256) !== normal(plan?.proposed.intermediate.fingerprint))
        throw new RequestError(503, "Der vorbereitete Plan konnte nicht eindeutig bestätigt werden.");
      setPreview(p); setPlanHash(prepared.plan_sha256); setPlanPending(false); setStep(importOnly ? 7 : 4);
      if (importOnly) setResult("Die öffentlichen CA-Zertifikate wurden in einen geprüften, ausstehenden Plan übernommen. Laufende Dienste bleiben unverändert.");
    } catch (e) {
      if (e instanceof RequestError) preparationError.current = explain(e, "Die Planung konnte nicht bestätigt werden.");
      setRecoveringPlan(true);
    }
    finally { setBusy(false); }
  }
  async function execute() {
    if (!preview?.plan_sha256 || !confirm || (preview.root_changed && !trust) || preview.lab) return;
    setBusy(true); setError("");
    const hash = preview.plan_sha256;
    // Record the intent before either request. A lost response must never start a second job.
    saveWizard(snapshot(5, hash));
    starting.current = true;
    setStartPhase("approving"); setDisconnected(false);
    setPlanHash(hash);
    setStep(5);
    try {
      const approved = await request<{ approved: boolean; plan_sha256: string }>("approve", {
        confirmation: "APPROVE " + hash, trust_confirmation: preview.root_changed ? "TRUST " + normal(preview.new_root_sha256) : ""
      });
      if (!approved.approved || approved.plan_sha256 !== hash) throw Error();
      setStartPhase("starting");
      const started = await request<{ started: boolean }>("execute", { confirmation: "EXECUTE " + hash });
      if (!started.started) throw Error();
      setStep(5); setExecution({ phase: "preparing" }); setBusy(false);
      window.dispatchEvent(new Event("hnc-pki-approval-updated"));
    } catch {
      setDisconnected(true);
      setStep(5);
      window.dispatchEvent(new Event("hnc-pki-approval-updated"));
    } finally { starting.current = false; setStartPhase(undefined); setBusy(false); }
  }
  async function reviewUncertainStart() {
    setBusy(true); setError("");
    try {
      const state = await request<Execution>("execution-status");
      if (state.plan_sha256 === planHash) { await poll(); return; }
      if (!state.available || state.approved_plan_sha256 !== planHash || active(state.phase))
        throw Error();
      const p = await request<Preview>("approval-preview");
      if (!p.available || p.plan_sha256 !== planHash) throw Error();
      setPreview(p); setConfirm(false); setTrust(false); setDisconnected(false); setUnconfirmedStart(false); setStep(4);
    } catch { setError("Der Start ist weiterhin ungeklärt. Bitte keinen neuen Plan starten und die Administration prüfen lassen."); }
    finally { setBusy(false); }
  }
  async function verify() {
    setAttempt(1); setBusy(true); setError("");
    try {
      let checked: Awaited<ReturnType<typeof inspectSystem>> | null = null;
      for (let attempt = 0; attempt < 10 && mounted.current; attempt++) {
        setAttempt(attempt + 1);
        try { checked = await inspectSystem(); break; }
        catch {
          if (attempt < 9) await new Promise(resolve => window.setTimeout(resolve, 3000));
        }
      }
      if (!mounted.current) return;
      if (!checked) throw Error();
      const { life, services } = checked;
      const success = execution?.phase === "completed" && life.chain_valid && life.status === "ok" && services.status === "ok";
      setOutcome(success ? "success" : execution?.phase === "recovered" ? "recovered" : execution?.phase === "failed" ? "failed" : "unknown");
      setResult(success
        ? "Die Umstellung wurde abgeschlossen. Die aktuelle CA-Kette und die erreichbaren Dienste wurden erneut geprüft."
        : execution?.phase === "recovered" ? "Der Host meldet den erfolgreichen Rückweg. " + renewalFailureHint(execution.failure_code)
        : "Der Abschluss ist nicht vollständig bestätigt. Prüfe den Ausführungsstatus und die angezeigten Dienste, bevor du erneut startest.");
      setStep(7);
    } catch (e) { setError(explain(e, "Die Abschlussprüfung ist fehlgeschlagen.")); }
    finally { setBusy(false); }
  }
  function downloadSummary() {
    const lines = ["Certificate Manager – Erneuerungsbericht", new Date().toISOString(),
      `Ergebnis: ${outcome === "success" ? "Abgeschlossen" : outcome === "recovered" ? "Rückweg abgeschlossen" : outcome === "failed" ? "Fehlgeschlagen" : "Ungeklärt"}`,
      `Plan: ${planHash ?? "Unbekannt"}`, `Root bisher: ${previous.root || "Unbekannt"}`,
      `Root vorgesehen: ${proposed.root || "Unbekannt"}`, `Zwischenstelle bisher: ${previous.intermediate || "Unbekannt"}`,
      `Zwischenstelle vorgesehen: ${proposed.intermediate || "Unbekannt"}`,
      `Zuletzt geprüft: ${execution?.verified ?? "?"} von ${execution?.total ?? "?"}`, result,
      "Aktuell im Manager erfasste Domains:", ...(counts?.certificates.map(c => c.domain) ?? ["Unbekannt"])];
    const url = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a"); a.href = url; a.download = "hnc-erneuerungsbericht.txt"; a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const next = (label: string, action: () => void, disabled = false) => <button className="primary-button"
    disabled={busy || disabled} onClick={action}>{busy ? <><LoaderCircle className="renewal-spin" size={16} aria-hidden="true"/> Bitte warten …</> : <>{label} <ArrowRight size={16} /></>}</button>;
  const stages = ["Voraussetzungen", "Vorbereitung", "Auswirkungen", "Sicherung", "Bestätigung", "Ausführung", "Abschlussprüfung", "Ergebnis"];
  const offlineStages = ["Vorhaben", "Werkzeuge", "Root vorbereiten", "Anforderung", "Signieren", "Zertifikate übernehmen"];
  const guided = step === 1 && source === "csr" && !importOnly;
  const expanded = source === "csr" && !importOnly;
  const totalSteps = expanded ? 13 : 8;
  const displayedStep = expanded ? step === 0 ? 1 : step === 1 ? offlineStep + 2 : step + 6 : step + 1;
  const stage = refreshBaseline ? "Ausgangssicherung aktualisieren" : guided ? offlineStages[offlineStep] : stages[step];
  const checks = readiness?.checks.filter(c => c.status !== "manual") ?? [];
  const ready = checks.length > 0 && checks.every(c => c.status === "ok" || c.status === "not_needed");
  if (restoreError) return <section className="ca-wizard" role="status">
    <h3>Gespeicherter Stand bleibt erhalten</h3>
    <p>Der Assistent konnte den Stand gerade nicht erneut prüfen. Deine bisherigen Schritte wurden nicht zurückgesetzt. Die Verbindung wird automatisch erneut geprüft. Es wird keine Umstellung gestartet.</p>
    <button className="primary-button" onClick={() => {
      setHydrated(false); setRestoreError(false); setRestoreAttempt(n => n + 1);
    }}>Verbindung erneut prüfen</button>
    <button className="text-button" onClick={onSuspend}>Zurück zur Vertrauensstelle</button>
  </section>;
  if (!hydrated) return <section className="ca-wizard" role="status">
    <div className="renewal-auto"><LoaderCircle className="renewal-spin" size={18} aria-hidden="true"/> Gespeicherter Stand wird geprüft …</div>
  </section>;
  return <section className="ca-wizard">
    <button className="text-button" onClick={!checkOnly && (step > 0 && step < 7 || refreshBaseline || planPending) ? onSuspend : onClose}><ArrowLeft size={16} /> Zurück zur Vertrauensstelle</button>
    <div className="ca-wizard-header"><span className="eyebrow">Geführter Ablauf</span><h2>{title}</h2></div>
    {!checkOnly && <div className="ca-step-progress" aria-label={`Schritt ${displayedStep} von ${totalSteps}`}>
      <span>Schritt {displayedStep} von {totalSteps} · {stage}</span><progress value={displayedStep} max={totalSteps} /></div>}
    <div ref={progressPanel} className={`ca-wizard-content${step >= 5 && !importOnly ? " renewal-view" : ""}`}>
      {baselineUpdated && !refreshBaseline && (step === 0 || (step === 1 && offlineStep === 0) || step === 2 || step === 3) &&
        <div className="baseline-confirmed" role="status"><CheckCircle2 size={20} aria-hidden="true"/>
          <div><strong>Ausgangssicherung übernommen</strong>
            <p>{step === 0 && busy ? "Die Voraussetzungen werden erneut geprüft." :
              step === 1 && guided ? "Der Nachweis ist geprüft. Wähle jetzt dein Vorhaben für die Erneuerung." :
              "Der Nachweis ist geprüft. Du musst ihn nicht erneut hochladen."}</p>
          </div>
        </div>}
      {step === 0 && !refreshBaseline && !(baselineUpdated && busy) && <>
        <h3>{checkOnly ? "Was wird überprüft?" : "Was passiert bei diesem Ablauf?"}</h3>
        <p>{checkOnly ? "Wir lesen den aktuellen Zustand der Vertrauensstelle und der angeschlossenen Dienste. Es werden keine Zertifikate geändert."
          : importOnly ? "Du kannst bereits ausgestellte öffentliche CA-Zertifikate auswählen und prüfen. Die Übernahme in einen vorbereiteten Plan ändert noch keine Dienste."
          : rootRenewal ? "Das Root-Zertifikat wird mit dem bisherigen Root-Schlüssel verlängert. Danach wird eine passende Zwischenstelle vorbereitet. Dein privater Root-Schlüssel bleibt auf dem Signierrechner."
          : mode === "intermediate" ? "Die ausstellende Zwischenstelle wird ersetzt. Die Root bleibt erhalten. Betroffene Dienstzertifikate werden anschließend erneuert."
          : "Die Vertrauensstelle und die verwalteten Dienstzertifikate werden erneuert. Bei einer neuen Root müssen betroffene Geräte vorher den neuen Vertrauensanker erhalten."}</p>
        {(mode === "full" || mode === "intermediate") && <fieldset className="ca-source">
          <legend>{mode === "intermediate" ? "Wie möchtest du die Zwischenstelle erneuern?"
            : "Wie möchtest du die CA-Zertifikate vorbereiten?"}</legend>
          <label><input type="radio" name="ca-source" checked={source === "csr"}
            onChange={() => { setSource("csr"); setRoot(""); setIntermediate(""); setCsr(""); setIssuanceId(""); }} /> Anforderung für externe Root erstellen</label>
          <label><input type="radio" name="ca-source" checked={source === "manual"}
            onChange={() => { setSource("manual"); setManualPart(mode === "intermediate" ? "intermediate" : "root"); setRoot(""); setIntermediate(""); setIssuanceId(""); setCsr(""); }} /> Bereits vorbereitete Zertifikate importieren</label>
        </fieldset>}
        {!checkOnly && <p>Wir prüfen die Voraussetzungen und zeigen die Auswirkungen vor der Bestätigung. Eine Umstellung startet erst nach deiner ausdrücklichen Freigabe.</p>}
        {preflight && <div className="ca-check-list" role="status">
          {([["Geschützte Host-Anbindung und Ausgangsplan", preflight.host],
            ["Sicherungsdienst und Speicherplatz", preflight.backup], ["CA und angeschlossene Dienste", preflight.services],
            ["Kein anderer Auftrag aktiv", !preflight.busy]] as const).map(([label, ok]) =>
            <div key={label}><span>{label}</span><b className={ok ? "ok" : "warning"}>{ok ? "Geprüft" : "Prüfen"}</b></div>)}
          {!preflight.host && <p>{preflight.reason === "baseline"
            ? "Der Ausgangsplan oder seine Sicherung ist veraltet. Aktualisiere zuerst die Ausgangssicherung."
            : preflight.reason === "busy" ? "Ein Wartungsauftrag ist noch offen. Prüfe dessen Ergebnis zuerst."
            : "Die geschützte Host-Anbindung muss durch die Administration geprüft werden."}</p>}
          {!preflight.backup && <p>Die Administration muss Sicherungsdienst und freien Speicher prüfen.</p>}
        </div>}
        {preflight?.reason === "baseline" && <button className="secondary-button" onClick={() => { setError(""); setBaselineUpdated(false); setRefreshBaseline(true); }}>Ausgangssicherung aktualisieren</button>}
        {next(checkOnly ? "Prüfung starten" : "Voraussetzungen prüfen", () => void begin(), false)}
      </>}
      {step === 1 && (checkOnly ? <>
        <h3>Ergebnis der Überprüfung</h3>
        <div className="ca-check-list">
          {([["Root-CA", lifecycle?.root?.status === "valid"], ["Intermediate-CA", lifecycle?.intermediate?.status === "valid"],
            ["Vertrauenskette", lifecycle?.chain_valid], ["Nginx Proxy Manager", infra?.nginx_proxy_manager.reachable],
            ["DNS", infra?.technitium_dns.reachable], ["DNS-Verwaltung", infra?.technitium_web.reachable]] as const).map(([label, ok]) =>
            <div key={label}><span>{label}</span><b className={ok ? "ok" : "warning"}>{ok ? "In Ordnung" : "Prüfen"}</b></div>)}
        </div><button className="primary-button" onClick={onClose}>Fertig</button>
      </> : source === "csr" && !importOnly ? <>
        {csrStatus?.known_root_key_present && <div className="ca-alert"><ShieldAlert size={20} />
          Am bekannten Step-CA-Pfad liegt noch ein privater Root-Schlüssel. Prüfe eine getrennte Offline-Sicherung, bevor die Administration diese Kopie entfernt.</div>}
        {csrStatus?.available === false && <p className="warning">Die geschützte Host-Anbindung ist derzeit nicht verfügbar.</p>}
        <OfflineCaGuide initialPurpose={offlinePurpose} selectedPurpose={offlinePurpose} step={offlineStep} onStep={setOfflineStep} operation={operation}
          os={platform} onOS={setPlatform}
          intermediateOnly={mode === "intermediate"} csr={csr} busy={busy} available={csrStatus?.available === true}
          rootReady={!!root} intermediateReady={!!intermediate} fixedPurpose={rootRenewal} streamlined={mode === "full" && !rootRenewal} onBack={() => setStep(0)}
          onCreate={() => void createCsr()} onDownload={downloadCsr}
          onRootDownload={downloadRoot} onPurposeChange={purpose => {
            if (purpose === offlinePurpose) return;
            setOfflinePurpose(purpose); setOperation(operationId()); setRoot(""); setIntermediate("");
            setCsr(""); setIssuanceId(""); setPlan(null); setReadiness(null); setError("");
          }}
          onRead={(file, target) => void read(file, target)} onValidate={() => void validate()} />
      </> : <>
        <p className="eyebrow">Öffentliche Zertifikate übernehmen</p>
        {manualPart === "root" ? <>
          <h3>Root-Zertifikat auswählen</h3>
          <p>Wähle das öffentliche Root-Zertifikat aus deiner Offline-CA. Private Schlüssel und Passphrasen bleiben auf dem Signierrechner.</p>
          <PublicCertificateInput label="Root-CA" hint="Öffentliches PEM-Zertifikat, meist root.crt" ready={!!root} onRead={file => void read(file, "root")} />
          {next("Zur Zwischenstelle", () => { setError(""); setManualPart("intermediate"); }, !root)}
        </> : <>
          <h3>Zwischenstelle auswählen</h3>
          <p>Wähle das von der vorgesehenen Root signierte öffentliche Zertifikat, meist <code>intermediate.crt</code>. Der passende private Schlüssel muss bereits geschützt auf dem Host liegen.</p>
          <PublicCertificateInput label="Intermediate-CA" hint="Öffentliches PEM-Zertifikat" ready={!!intermediate} onRead={file => void read(file, "intermediate")} />
          {next("Zertifikate und Dienste prüfen", () => void validate(), !root || !intermediate)}
          {mode !== "intermediate" && <button className="text-button" onClick={() => { setManualPart("root"); setError(""); }}>Zurück zum Root-Zertifikat</button>}
        </>}
        <button className="text-button" onClick={() => { setStep(0); setError(""); }}>Zurück zur Auswahl</button>
      </>)}
      {step === 2 && <>
        <h3>Auswirkungen ansehen</h3>
        <p>{plan?.root_changed ? "Die Root ändert sich. Installiere den neuen Vertrauensanker vor der Umstellung auf allen betroffenen Geräten und prüfe seinen Fingerabdruck unabhängig." : "Die Root bleibt unverändert. Eine neue Verteilung des Vertrauensankers ist für diesen Wechsel nicht vorgesehen."}</p>
        <p>{plan?.intermediate_changed ? "Die Zwischenstelle wird ersetzt." : "Die Zwischenstelle bleibt unverändert."} Die Umstellung kann die Ausstellung und HTTPS-Verbindungen kurz unterbrechen.</p>
        <p>{counts ? `Aktuell sind ${counts.total} Dienstzertifikate erfasst. Der Host prüft den tatsächlichen Erneuerungsbestand vor der Freigabe.` : "Der Zertifikatsbestand konnte nicht geladen werden. Bitte erneut prüfen."}</p>
        <div className="ca-check-list">
          {([["Root bisher", previous.root], ["Root vorgesehen", proposed.root],
            ["Zwischenstelle bisher", previous.intermediate], ["Zwischenstelle vorgesehen", proposed.intermediate]] as const).map(([label, value]) =>
            <div key={label}><span>{label}</span><code className="ca-fingerprint">{value || "Unbekannt"}</code></div>)}
        </div>
        {counts && <details><summary>Erfasste Domains anzeigen</summary>
          <p>Der Host prüft den tatsächlichen Bestand bei der Vorbereitung erneut.</p>
          <ul>{counts.certificates.map(c => <li key={c.domain}>{c.domain}</li>)}</ul>
        </details>}
        {plan?.root_changed && <div className="ca-source">
          <strong>Vertrauen auf den Geräten vorbereiten</strong>
          <p>Vergleiche den neuen Root-Fingerabdruck unabhängig mit deinem Signierrechner. Verteile die neue öffentliche Root vor der Umstellung auf alle betroffenen Geräte. Behalte die bisherige Root für den Rückweg.</p>
          <button className="secondary-button" onClick={downloadProposedRoot}>Neue Root herunterladen</button>
          <p>Die Installation bestätigst du vor dem Start der Erneuerung.</p>
        </div>}
        {readiness && <div className="ca-check-list">{checks.map(c => <div key={c.name}><span>{c.name}</span>
          <b className={c.status === "ok" || c.status === "not_needed" ? "ok" : "warning"}>{c.status === "ok" ? "Geprüft" : c.status === "not_needed" ? "Entfällt" : "Prüfen"}</b></div>)}</div>}
        {next("Zur Sicherung", () => setStep(3), !ready || !counts)}
      </>}
      {(step === 0 || step === 3) && refreshBaseline && <CaBaselineRefresh prerequisite={step === 0}
        onCancel={() => setRefreshBaseline(false)}
        onRefreshed={() => {
          setRefreshBaseline(false); setReplacePlan(false); setError(""); setBaselineUpdated(true);
          if (step === 0) {
            setPreflight(null); void begin();
          } else if (mode === "full" && !rootRenewal && plan && publicPem(root) && publicPem(intermediate)) {
            void validate(root, intermediate, true);
          }
        }}/>}
      {step === 3 && !refreshBaseline && <>
        <h3>Sicherung und Rückweg</h3>
        {planPending && <div role="status" aria-live="polite">
          <LoaderCircle className="renewal-spin" size={18} aria-hidden="true"/> <strong>Der Host prüft die Sicherung und bereitet den Plan vor.</strong>
          <p>Der Status wird automatisch erneut geprüft, falls die Verbindung unterbrochen wird. Bitte keinen zweiten Auftrag starten.</p>
        </div>}
        {!planPending && busy && <p role="status">Zertifikate und Voraussetzungen werden erneut geprüft …</p>}
        {!planPending && !busy && <>
        {!ready && <button className="secondary-button" onClick={() => void validate(root, intermediate, true)}>Voraussetzungen erneut prüfen</button>}
        <p>Vor der Umstellung muss eine geprüfte, verschlüsselte Sicherung vorliegen. Der Host prüft den Sicherungsnachweis, den passenden Intermediate-Schlüssel und den Rückweg. Dabei werden noch keine Dienste umgestellt.</p>
        <p>Die Sicherung wird auf dem geschützten Host erstellt und auf dem getrennten Prüfsystem bestätigt. Fehlt sie, muss die Administration sie dort bereitstellen.</p>
        <p>Das Vorbereiten ersetzt einen vorhandenen Plan und hebt dessen Freigabe auf. Es stellt keine Dienste um.</p>
        {!baselineUpdated && <p>Wurde die Root seit der letzten Sicherung erneuert, muss zuerst die Ausgangssicherung aktualisiert werden.</p>}
        <button className="secondary-button" disabled={busy} onClick={() => { setError(""); setRefreshBaseline(true); }}>{baselineUpdated ? "Ausgangssicherung erneut aktualisieren" : "Ausgangssicherung aktualisieren"}</button>
        <label className="ca-ack"><input type="checkbox" checked={replacePlan} onChange={e => setReplacePlan(e.target.checked)} /> Vorhandenen Plan ersetzen und seine Freigabe aufheben</label>
        {next("Sicherung prüfen und Plan vorbereiten", () => void prepare(), !replacePlan || !ready)}
        </>}
      </>}
      {step === 4 && <>
        <h3>Erneuerung bestätigen</h3>
        <p role="status">Die Sicherung und der Rückweg wurden geprüft. Der Plan ist vorbereitet. Die laufenden Dienste sind unverändert.</p>
        <div className="ca-alert"><ShieldAlert size={20} /> Die CA wird umgestellt und die verwalteten Zertifikate werden erneuert und bereitgestellt. Bei Fehlern versucht der Host den vorbereiteten Rückweg.</div>
        {preview?.root_changed && <><p>Neuer Root-Fingerabdruck</p><code className="ca-fingerprint">{normal(preview.new_root_sha256)}</code>
          <button className="secondary-button" onClick={() => { const url = URL.createObjectURL(new Blob([root], { type: "application/x-pem-file" }));
            const a = document.createElement("a"); a.href = url; a.download = "neue-root-ca.crt"; a.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000); }}>Neue Root herunterladen</button>
          <DownloadHint kind="necessary" location="Downloads auf deinem Gerät."
            next="Fingerabdruck unabhängig vergleichen und die Root auf den betroffenen Geräten installieren. Danach die Installation bestätigen."
            reuse="Für weitere vertrauende Geräte sicher aufbewahren." />
          <label className="ca-ack"><input type="checkbox" checked={trust} onChange={e => setTrust(e.target.checked)} /> Neue Root auf betroffenen Geräten installiert und Fingerabdruck geprüft</label></>}
        <label className="ca-ack"><input type="checkbox" checked={confirm} onChange={e => setConfirm(e.target.checked)} /> Ich bestätige die angezeigten Auswirkungen und starte die Erneuerung.</label>
        {preview?.lab && <p className="warning">Laborbetrieb. Eine produktive Ausführung ist gesperrt.</p>}
        {next("Erneuerung starten", () => void execute(), !confirm || (!!preview?.root_changed && !trust) || !!preview?.lab)}
      </>}
      {step === 5 && unconfirmedStart && <div className="ca-alert" role="status">
        <strong>Start auf dem Host nicht bestätigt</strong>
        <p>Der Host ist erreichbar, meldet aber keinen passenden Auftrag. Es wird keine neue Erneuerung gestartet.</p>
        {planHash && <button className="secondary-button" disabled={busy} onClick={() => void reviewUncertainStart()}>Startstatus prüfen</button>}
        <button className="text-button" onClick={onSuspend}>Zurück zur Übersicht</button>
      </div>}
      {step >= 5 && !importOnly && !(step === 5 && unconfirmedStart) && <RenewalTimeline phase={startPhase ?? execution?.phase}
        disconnected={step === 5 && disconnected} lastUpdate={lastUpdate} verified={execution?.verified}
        total={execution?.total} domain={execution?.current_domain} checking={step === 6}
        stopped={step === 6 && !!error} attempt={attempt} result={result} outcome={step === 7 ? outcome : undefined}/>}
      {step === 5 && <div className="renewal-actions">
        <button className="text-button" disabled={busy || refreshing} onClick={async () => {
          setRefreshing(true);
          try { await poll(); } finally { setRefreshing(false); }
        }}><RefreshCw className={refreshing ? "renewal-spin" : ""} size={15} /> Status aktualisieren</button>
        {disconnected && planHash && !lastUpdate && <button className="secondary-button" disabled={busy} onClick={() => void reviewUncertainStart()}>
          {busy ? "Start wird geprüft …" : "Ungeklärten Start prüfen"}</button>}
      </div>}
      {step === 6 && error && <button className="secondary-button" disabled={busy} onClick={() => void verify()}>Erneut prüfen</button>}
      {step === 7 && <>
        {importOnly && <><CircleHelp className="warning" size={26} /><h3>Plan vorbereitet</h3><p role="status">{result}</p></>}
        {preview?.root_changed && <p>Prüfe den Zugriff von betroffenen Geräten. Entferne die bisherige Root erst nach abgeschlossener Umstellung und wenn sie für den Rückweg nicht mehr benötigt wird.</p>}
        {!importOnly && <button className="secondary-button" onClick={downloadSummary}>Ergebnisbericht herunterladen</button>}
        <button className="primary-button" onClick={onClose}>Zurück zur Übersicht</button>
      </>}
      {step > 1 && step < 4 && !refreshBaseline && !planPending && !checkOnly && source === "manual" && <button className="text-button" onClick={() => { setStep(1); setError(""); setReplacePlan(false); }}><ArrowLeft size={15} /> Zertifikate bearbeiten</button>}
    {error && <p className="ca-alert" role="alert">{error}</p>}
    </div>
  </section>;
}
