import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ExternalLink, Globe, Network, Plus, RefreshCw, ShieldCheck, Copy, Settings, LockKeyhole, Power, Radio, Server, ChevronDown, X, Trash2, ArrowRight, SlidersHorizontal, Tag } from "lucide-react";
import { apiFetch } from "./api";
import { waitForHttps, type HttpsCheck, type Readiness } from "./httpsReadiness";
import { certificateNameOptions, enrollmentAllowed, type EnrollmentRule } from "./networkEnrollment";
import { TailscaleSettings, defaultTailscalePreferences, suggestedTailscaleName, type TailscalePreferences } from "./TailscaleSettings";

type Target = { container: string; ports: number[]; local_url?: string };
type NetworkTarget = { name: string; address: string; ports: number[]; scheme?: "http" | "https" };
type Service = { id: string; name: string; container: string; port: number; kind?: "network"; mode: "off" | "serve" | "funnel" | "unknown" | "blocked"; status: string; url: string; auth_url: string; tailnet?: string };
type NpmTarget = { domain: string; address: string; port: number; scheme: "http" | "https" };
type Status = { enabled: boolean; image_ready: boolean; remote_delete_configured?: boolean; targets: Target[]; discovered_targets?: Target[];
  npm_proxy_suggestions?: boolean;
  network_targets?: NetworkTarget[]; network_enrollment?: EnrollmentRule[]; dashboard_private_network_targets?: boolean; enrolled_names?: string[]; services: Service[]; preferences?: TailscalePreferences };
function HttpsReadiness({ id }: { id: string }) {
  const [attempt, setAttempt] = useState(0);
  const [state, setState] = useState<Readiness>({ phase: "checking", elapsed: 0 });
  useEffect(() => {
    const controller = new AbortController();
    // Bound the entire check, including a stalled HTTP request.
    const deadline = window.setTimeout(() => {
      controller.abort();
      setState(old => old.phase === "checking" ? { ...old, phase: "timeout", elapsed: 180_000 } : old);
    }, 180_000);
    void waitForHttps(async signal => {
      const response = await apiFetch("/api/tailscale/action", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "check", id }), signal,
      });
      if (!response.ok) return { reachable: false };
      return await response.json() as HttpsCheck;
    }, setState, controller.signal).finally(() => window.clearTimeout(deadline));
    return () => { controller.abort(); window.clearTimeout(deadline); };
  }, [id, attempt]);
  return <div className="external-readiness" role="status">
    {state.phase === "checking" && <p>HTTPS wird geprüft · {Math.floor(state.elapsed / 1000)} s von höchstens 180 s. Tailscale kann für die Einrichtung etwas Zeit benötigen.</p>}
    {state.phase === "ready" && <p>✓ HTTPS vom Host erreichbar · HTTP {state.result?.http_status} · Zertifikat bis {state.result?.expires || "unbekannt"}</p>}
    {state.phase === "timeout" && <p>{state.result?.reason === "dns"
      ? "Der Host konnte den öffentlichen Namen noch nicht auflösen. Laut Tailscale kann die DNS-Verteilung bis zu 10 Minuten dauern. Prüfe später erneut."
      : state.result?.reason === "tls"
      ? "Der Host konnte das HTTPS-Zertifikat noch nicht bestätigen. Prüfe die HTTPS-Einstellungen in Tailscale und versuche es erneut."
      : state.result?.http_status && state.result.http_status >= 500
      ? `Der Dienst meldet HTTP ${state.result.http_status}. Prüfe das interne Ziel und versuche es erneut.`
      : "HTTPS konnte vom Host innerhalb von 3 Minuten nicht bestätigt werden. Prüfe die Freigabe und versuche es erneut."}</p>}
    {state.phase !== "checking" && <button className="secondary-button" onClick={() => { setState({ phase: "checking", elapsed: 0 }); setAttempt(n => n + 1); }}>HTTPS erneut prüfen</button>}
  </div>;
}

export function ExternalHttps({ certificates }: { certificates: { domain: string; status: string }[] }) {
  const [data, setData] = useState<Status | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [preferences, setPreferences] = useState<TailscalePreferences>(defaultTailscalePreferences);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [manual, setManual] = useState(false);
  const [network, setNetwork] = useState(false);
  const [target, setTarget] = useState("");
  const [port, setPort] = useState(0);
  const [name, setName] = useState("");
  const [showAdd, setShowAdd] = useState(false);
  const [nameTouched, setNameTouched] = useState(false);
  const [portTouched, setPortTouched] = useState(false);
  const [manageId, setManageId] = useState("");
  const [detailId, setDetailId] = useState("");
  const [publicId, setPublicId] = useState("");
  const [consent, setConsent] = useState(false);
  const [enrolling, setEnrolling] = useState(false);
  const [inlineEnrolling, setInlineEnrolling] = useState(false);
  const [deviceName, setDeviceName] = useState("");
  const [certificateName, setCertificateName] = useState("");
  const [npmTargets, setNpmTargets] = useState<NpmTarget[]>([]);
  const [npmMessage, setNpmMessage] = useState("");
  const [npmSelection, setNpmSelection] = useState("");
  const certificateOptions = certificateNameOptions(certificates);
  const [address, setAddress] = useState("");
  const [devicePort, setDevicePort] = useState("");
  const [scheme, setScheme] = useState<"http" | "https">("http");
  const [tlsName, setTlsName] = useState("");
  const [enrollConsent, setEnrollConsent] = useState(false);
  const privateNetworks = data?.dashboard_private_network_targets === true;
  const enrollmentAvailable = privateNetworks || !!data?.network_enrollment?.length;
  const allowedDevice = enrollmentAllowed(address, Number(devicePort), scheme, data?.network_enrollment ?? [], privateNetworks);
  const suggestedDeviceName = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(address) ? "geraet-" + address.replaceAll(".", "-") : "";
  const dockerTargets = [...(data?.targets ?? [])];
  for (const candidate of data?.discovered_targets ?? []) {
    const existing = dockerTargets.find(t => t.container === candidate.container);
    if (existing) {
      const index = dockerTargets.indexOf(existing);
      dockerTargets[index] = { ...existing, ports: [...new Set([...existing.ports, ...candidate.ports])] };
    } else dockerTargets.push(candidate);
  }
  const refresh = useCallback(async () => {
    const response = await apiFetch("/api/tailscale/status");
    const result = await response.json();
    if (!response.ok || result.error) throw new Error(result.error || result.detail || "Status nicht erreichbar.");
    setData(result as Status);
    setPreferences(result.preferences ?? defaultTailscalePreferences);
  }, []);
  useEffect(() => {
    void refresh().catch(() => setError("Die optionale HTTPS-Verwaltung ist nicht erreichbar. Bitte die Host-Installation prüfen."));
  }, [refresh]);
  const enrollmentOpen = enrolling || inlineEnrolling;
  const npmEnabled = data?.npm_proxy_suggestions === true;
  const npmRequested = enrollmentOpen || (showAdd && network);
  useEffect(() => {
    if (!npmRequested || !npmEnabled) return;
    const controller = new AbortController();
    setNpmMessage("NPM-Ziele werden geladen …");
    void apiFetch("/api/tailscale/action", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "npm_targets" }), signal: controller.signal,
    }).then(async response => {
      const result = await response.json();
      if (!response.ok || result.error || !Array.isArray(result.targets)) throw new Error();
      if (!controller.signal.aborted) {
        setNpmTargets(result.targets as NpmTarget[]);
        setNpmMessage(result.targets.length ? "" : "Keine passenden NPM-Ziele verfügbar.");
      }
    }).catch(() => {
      if (!controller.signal.aborted) { setNpmTargets([]); setNpmMessage("NPM-Ziele sind derzeit nicht verfügbar."); }
    });
    return () => { controller.abort(); setNpmTargets([]); setNpmSelection(""); setNpmMessage(""); };
  }, [npmRequested, npmEnabled]);
  const npmChoice = npmSelection !== "" ? npmTargets[Number(npmSelection)] : undefined;
  const waiting = data?.services.some(s => s.status !== "Running" && !!s.auth_url);
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => { void refresh().catch(() => setError("Status derzeit nicht erreichbar.")); }, 12000);
    return () => window.clearInterval(timer);
  }, [waiting, refresh]);
  async function act(payload: Record<string, unknown>, message: string) {
    setBusy(true); setError(""); setNotice("");
    try {
      const response = await apiFetch("/api/tailscale/action", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
      });
      const result = await response.json();
      if (!response.ok || result.error) throw new Error(result.error || result.detail || "Aktion fehlgeschlagen.");
      setNotice(message);
      await refresh();
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : "Aktion fehlgeschlagen.");
      return false;
    } finally { setBusy(false); }
  }
  function selectTarget(value: string) {
    const t = dockerTargets.find(x => x.container === value);
    setTarget(value); setPort(t?.ports[0] ?? 0);
    setName(suggestedTailscaleName(value, preferences.name_prefix));
  }
  function prepareNetworkTarget(targetName: string) {
    const targetInfo = data?.network_targets?.find(t => t.name === targetName);
    if (!targetInfo?.ports.length) return;
    setShowAdd(true); setNetwork(true); setManual(false); setInlineEnrolling(false);
    setTarget(targetName); setPort(targetInfo.ports[0]); setName(suggestedTailscaleName(targetName, preferences.name_prefix));
    setNameTouched(false); setPortTouched(false); setError("");
    window.requestAnimationFrame(() => {
      const field = document.getElementById("external-network-target");
      field?.scrollIntoView({ block: "nearest", behavior: "smooth" });
      field?.focus({ preventScroll: true });
    });
  }
  function selectNpmTarget(value: string) {
    setNpmSelection(value);
    setTarget(""); setPort(0); setName(""); setNameTouched(false); setTlsName("");
    const choice = value !== "" ? npmTargets[Number(value)] : undefined;
    if (!choice) return;
    const existing = data?.network_targets?.find(t => t.address === choice.address &&
      t.ports.includes(choice.port) && (t.scheme ?? "http") === choice.scheme);
    setTarget(existing?.name ?? ""); setPort(choice.port);
    const label = choice.domain.split(".")[0];
    setName(suggestedTailscaleName(/^[a-z][a-z0-9-]*$/.test(label) && label.length >= 2 ? label : `geraet-${label}`, preferences.name_prefix));
  }
  async function prepareNpmTarget() {
    if (!data || !npmChoice) return;
    const choice = npmChoice;
    const existing = data.network_targets?.find(t => t.address === choice.address &&
      t.ports.includes(choice.port) && (t.scheme ?? "http") === choice.scheme);
    let targetName = existing?.name;
    if (!targetName) {
      const label = choice.domain.split(".")[0];
      const base = suggestedTailscaleName(/^[a-z][a-z0-9-]*$/.test(label) && label.length >= 2 ? label : `geraet-${label}`, "");
      const used = new Set((data.network_targets ?? []).map(t => t.name));
      targetName = base;
      for (let i = 2; used.has(targetName); i++) targetName = `${base.slice(0, 57).replace(/-+$/g, "")}-${i}`;
      if (!await act({ action: "enroll", name: targetName, address: choice.address, port: choice.port,
        scheme: choice.scheme, ...(choice.scheme === "https" && tlsName ? { tls_name: tlsName } : {}),
        confirmed: true }, "Netzwerkziel übernommen.")) return;
    }
    if (await act({ action: "create", network_target: targetName, port: choice.port, name },
      "Gerät vorbereitet. Bitte bei Tailscale anmelden.")) {
      setShowAdd(false); setNpmSelection(""); setTarget(""); setPort(0); setName("");
    }
  }
  async function mode(id: string, value: string) {
    if (await act({ action: "mode", id, mode: value, confirmed: true, public_confirmed: value === "funnel" && consent },
      value === "off" ? "Freigabe deaktiviert." : "Betriebsart aktualisiert.")) {
      setPublicId(""); setConsent(false);
    }
  }
  function renderEnrollmentForm(inline: boolean) {
    if (!data) return null;
    return <form className="external-enrollment-form" onSubmit={async e => {
          e.preventDefault();
          if (!enrollConsent) return;
          const enrolledName = deviceName || suggestedDeviceName;
          if (await act({ action: "enroll", name: deviceName || suggestedDeviceName, address, port: Number(devicePort), scheme,
            ...(scheme === "https" && tlsName ? { tls_name: tlsName } : {}), confirmed: true }, "Netzwerkgerät eingetragen. Noch keine HTTPS-Freigabe aktiv.")) {
            if (inline) {
              setNetwork(true); setManual(false); setTarget(enrolledName); setPort(Number(devicePort)); setName(suggestedTailscaleName(enrolledName, preferences.name_prefix));
              setInlineEnrolling(false); setNameTouched(false);
            } else {
              setEnrolling(false);
            }
            setDeviceName(""); setCertificateName(""); setNpmSelection(""); setAddress(""); setDevicePort(""); setTlsName(""); setEnrollConsent(false);
          }
        }}>
          {!inline && npmEnabled && <label className="external-certificate-option">Ziel aus Nginx Proxy Manager (optional)
            <select value={npmSelection} disabled={!npmTargets.length} onChange={e => {
              const value = e.target.value;
              setNpmSelection(value);
              const target = npmTargets[Number(value)];
              if (!value || !target) return;
              const label = target.domain.split(".")[0];
              setDeviceName(suggestedTailscaleName(/^[a-z][a-z0-9-]*$/.test(label) && label.length >= 2 ? label : `geraet-${label}`, preferences.name_prefix));
              setAddress(target.address); setDevicePort(String(target.port)); setScheme(target.scheme);
              setTlsName(""); setCertificateName(""); setEnrollConsent(false);
            }}>
              <option value="">NPM-Proxy-Host auswählen</option>
              {npmTargets.map((t, i) => <option key={i} value={String(i)}>{t.domain} · {t.scheme}://{t.address}:{t.port}</option>)}
            </select>
            <small>{npmMessage || "Übernimmt das interne NPM-Ziel. Bitte vor dem Eintragen prüfen."}</small>
          </label>}
          {(!npmEnabled || (!!npmMessage && !npmTargets.length && npmMessage !== "NPM-Ziele werden geladen …")) && !!certificateOptions.length && <label className="external-certificate-option">Name aus Zertifikat übernehmen (optional)
            <select value={certificateName} onChange={e => {
              const domain = e.target.value;
              setCertificateName(domain);
              if (domain) {
                const label = domain.split(".")[0];
                setDeviceName(suggestedTailscaleName(label.length >= 2 && /^[a-z]/.test(label) ? label : `geraet-${label}`, preferences.name_prefix));
              }
            }}>
              <option value="">Zertifikat auswählen</option>
              {certificateOptions.map(domain => <option key={domain} value={domain}>{domain}</option>)}
            </select>
            <small>Das Zertifikat liefert den Namen. Interne IP-Adresse und Port bitte selbst prüfen und eintragen.</small>
          </label>}
          <label>IPv4-Adresse <input required value={address} onChange={e => setAddress(e.target.value)} placeholder="192.168.1.42" /></label>
          <label>Port <input required type="number" min={1} max={65535} value={devicePort} onChange={e => setDevicePort(e.target.value)} placeholder="z. B. 8080" /></label>
          <label>Name <input pattern="[a-z][a-z0-9-]{0,61}[a-z0-9]" placeholder={suggestedDeviceName || "Optional"} value={deviceName} onChange={e => setDeviceName(e.target.value)} /></label>
          {inline ? <details className="external-rules" open={scheme === "https" || undefined}>
            <summary>Protokoll und weitere Optionen</summary>
            <div className="external-protocol-options">
              <label>Protokoll <select value={scheme} onChange={e => setScheme(e.target.value as "http" | "https")}><option value="http">HTTP</option><option value="https">HTTPS</option></select></label>
              {scheme === "https" && <label>DNS-Name im Zertifikat (optional) <input value={tlsName} onChange={e => setTlsName(e.target.value)} /></label>}
            </div>
          </details> : <>
            <label>Protokoll <select value={scheme} onChange={e => setScheme(e.target.value as "http" | "https")}><option value="http">HTTP</option><option value="https">HTTPS</option></select></label>
            {scheme === "https" && <label>DNS-Name im Zertifikat (optional) <input value={tlsName} onChange={e => setTlsName(e.target.value)} /></label>}
          </>}
          <details className="external-rules"><summary>Erlaubte Ziele und Ports</summary><p>{privateNetworks
            ? "Private IPv4-Adressen (10.x, 172.16–31.x, 192.168.x) mit HTTP oder HTTPS und gültigem Port."
            : `Erlaubt: ${(data.network_enrollment ?? []).map(r => `${r.cidr} · ${r.ports.join(", ")} · ${r.schemes.join("/")}`).join(" | ")}`}</p></details>
          {!!address && !!devicePort && !allowedDevice && <p role="alert" className="external-error">Adresse, Port oder Protokoll sind auf dem Host noch nicht erlaubt. Bitte die Host-Administration um Freigabe dieses Ziels.</p>}
          {error && <p role="alert" className="external-error">{error}</p>}
          <label><input type="checkbox" checked={enrollConsent} onChange={e => setEnrollConsent(e.target.checked)} /> Ich bestätige dieses Ziel für eine spätere Freigabe.</label>
          <button className="primary-button" disabled={busy || !enrollConsent || !allowedDevice || !(deviceName || suggestedDeviceName)}>{busy ? "Wird eingetragen …" : inline ? "Eintragen und auswählen" : "Dienst eintragen"}</button>
        </form>;
  }
  const services = data?.services ?? [];
  const active = services.filter(s => (s.mode === "serve" || s.mode === "funnel") && s.status === "Running").length;
  const inactive = services.filter(s => s.mode === "off").length;
  const unclear = services.length - active - inactive;
  const running = services.filter(s => s.status === "Running").length;
  return <section className="external-https" aria-label="Verwaltung externer HTTPS-Freigaben">
    <div className="external-overview">
      <div className="external-overview-top">
        <div className="external-heading">
          <span className="external-icon"><Globe size={20} /></span>
          <div><h2>Tailscale</h2><p>{!data ? "Status wird geladen" : data.enabled ? "Integration aktiviert" : "Integration deaktiviert"}</p></div>
        </div>
        <div className="external-toolbar">
          {data && <button className="secondary-button" disabled={busy} onClick={() => void act({ action: data.enabled ? "disable" : "enable" }, "Einstellung gespeichert.")}>{data.enabled ? "Integration deaktivieren" : "Integration aktivieren"}</button>}
          <button className="external-icon-button" aria-label="Status aktualisieren" title="Status aktualisieren" disabled={busy} onClick={() => { setError(""); void refresh().catch(() => setError("Status nicht erreichbar.")); }}><RefreshCw size={17} /></button>
          <button className="external-icon-button" aria-label="Tailscale-Einstellungen" title="Tailscale-Einstellungen" onClick={() => setSettingsOpen(true)}><Settings size={17} /></button>
        </div>
      </div>
      {settingsOpen && <TailscaleSettings nodes={data?.services ?? []}
        nodeAction={(action, id) => act({ action, id, confirmed: true }, action === "disconnect" ? "Knoten getrennt." : "Knoten gestartet.")}
        connect={() => { void (async () => {
          if (!data) return;
          if (!data.enabled) {
            if (!window.confirm("Tailscale-Integration aktivieren, um einen Knoten einzurichten?")) return;
            if (!await act({ action: "enable" }, "Integration aktiviert.")) return;
          }
          setSettingsOpen(false); setShowAdd(true);
        })(); }} close={() => setSettingsOpen(false)} saved={next => {
        setPreferences(next); setNotice("Tailscale-Einstellungen gespeichert.");
        void refresh().catch(() => setError("Status nicht erreichbar."));
      }} />}
      {data && <div className="external-counts" aria-label="Übersicht der Freigaben">
        <div><strong>{services.length}</strong><span>Eingerichtet</span></div>
        <div><strong>{active}</strong><span>Aktiv</span></div>
        <div><strong>{inactive}</strong><span>Inaktiv</span></div>
        {unclear > 0 && <div><strong>{unclear}</strong><span>Ungeklärt</span></div>}
      </div>}
      {data && data.enabled && services.length > 0 && <p className="external-node-status">{running} von {services.length} Tailscale-Knoten bereit</p>}
      {data && !data.image_ready && <div className="external-alert">
        <AlertTriangle size={18} /><div><strong>Tailscale-Image fehlt</strong><p>Für neue Freigaben muss das Image heruntergeladen werden.</p>
          <button className="secondary-button" disabled={busy} onClick={() => void act({ action: "pull" }, "Image heruntergeladen.")}>Tailscale herunterladen</button></div>
      </div>}
      {!data && !error && <p role="status">Status wird geladen …</p>}
      {error && <div role="alert" className="external-alert"><AlertTriangle size={18} /><span>{error}</span>
        {!data && <button className="secondary-button" onClick={() => { setError(""); void refresh().catch(() => setError("Status nicht erreichbar.")); }}>Erneut prüfen</button>}</div>}
      {notice && <p role="status" className="external-notice"><CheckCircle2 size={16} /> {notice}</p>}
      {busy && <p role="status">Aktion wird ausgeführt …</p>}
    </div>
    {data?.enabled && <>
      <div className="external-section-heading">
        <div><h2>HTTPS-Freigaben</h2><p>Private und öffentliche Dienste im Überblick.</p></div>
        <button className="primary-button" aria-expanded={showAdd} onClick={() => setShowAdd(!showAdd)}>{showAdd ? <X size={16} /> : <Plus size={16} />}{showAdd ? "Schließen" : "Dienst hinzufügen"}</button>
      </div>
      {showAdd && <section className="external-add" aria-label="Dienst hinzufügen">
        <div className="external-add-heading">
          <div><h3>Dienst vorbereiten</h3><p>Wähle das interne Ziel für die neue HTTPS-Freigabe.</p></div>
        </div>
        <div className="external-add-form">
          <fieldset className="external-target-kind">
            <legend>Art des Ziels</legend>
            <div className="external-kind-options">
              {([false, true] as const).map(isNetwork => <label key={String(isNetwork)} className={network === isNetwork ? "selected" : ""}>
                <input type="radio" name="external-target-kind" checked={network === isNetwork} onChange={() => {
                  setNetwork(isNetwork); setTarget(""); setPort(0); setName(""); setManual(false); setNameTouched(false); setPortTouched(false); setInlineEnrolling(false); setEnrollConsent(false); setNpmSelection(""); setTlsName("");
                }} />
                {isNetwork ? <Network size={18} /> : <Server size={18} />}
                <span>{isNetwork ? "Netzwerkdienst" : "Docker-Container"}<small>{isNetwork ? "Gerät im Netzwerk" : "Auf diesem Host"}</small></span>
              </label>)}
            </div>
          </fieldset>
          {network && <div className="external-inline-network">
            {npmEnabled && !inlineEnrolling && <label className="external-npm-select">
              <span className="external-field-label">Dienst aus Nginx Proxy Manager</span>
              <select value={npmSelection} disabled={!npmTargets.length} onChange={e => selectNpmTarget(e.target.value)}>
                <option value="">{npmTargets.length ? "Proxy-Host auswählen" : npmMessage || "Keine NPM-Ziele verfügbar"}</option>
                {npmTargets.map((t, i) => <option key={i} value={String(i)}>{t.domain} · {t.scheme}://{t.address}:{t.port}</option>)}
              </select>
              <small>Das interne Ziel wird beim Vorbereiten übernommen.</small>
            </label>}
            <div className="external-inline-heading">
              {inlineEnrolling && <strong>Netzwerkdienst einrichten</strong>}
              {enrollmentAvailable && <button type="button" className="secondary-button" aria-expanded={inlineEnrolling} onClick={() => {
                setInlineEnrolling(!inlineEnrolling); setEnrolling(false); setEnrollConsent(false); setError(""); setNpmSelection("");
                setTarget(""); setPort(0); setName(""); setTlsName("");
              }}>{inlineEnrolling ? <X size={15} /> : <Plus size={15} />}{inlineEnrolling ? "Abbrechen" : npmEnabled ? "Ziel manuell eintragen" : data.network_targets?.length ? "Neues Ziel einrichten" : "Netzwerkdienst einrichten"}</button>}
            </div>
            {!npmEnabled && !data.network_targets?.length && !inlineEnrolling && <p className="external-inline-hint">
              {enrollmentAvailable ? "Noch kein Netzwerkdienst eingerichtet." : "Die Host-Administration muss zuerst erlaubte Netzwerkziele konfigurieren."}
            </p>}
            {inlineEnrolling && enrollmentAvailable && <div className="external-inline-enrollment">
              {renderEnrollmentForm(true)}
            </div>}
          </div>}
          {!(network && inlineEnrolling) && (!network || !!data.network_targets?.length || !!npmChoice) && <form className={`external-create-form ${manual && !network ? "manual-target" : ""}`} onSubmit={e => {
            e.preventDefault();
            if (network && npmChoice) { void prepareNpmTarget(); return; }
            void act({ action: "create", ...(network ? { network_target: target } : { container: target }), port, name }, "Gerät vorbereitet. Bitte bei Tailscale anmelden.");
          }}>
          <div className="external-add-fields">
            {network && npmChoice ? <>
              {npmChoice.scheme === "https" && <label>DNS-Name im internen Zertifikat (optional)
                <input value={tlsName} onChange={e => setTlsName(e.target.value)} />
              </label>}
            </> : network ? <>
              <label><span className="external-field-label">Netzwerkziel <span className="external-required">Pflicht</span></span>
                <select id="external-network-target" required value={target} onChange={e => {
                  const t = data.network_targets?.find(x => x.name === e.target.value);
                  setNpmSelection(""); setTarget(e.target.value); setPort(t?.ports[0] ?? 0); setName(suggestedTailscaleName(e.target.value, preferences.name_prefix));
                }}><option value="">Ziel auswählen</option>
                  {data.network_targets?.map(t => <option key={t.name} value={t.name}>{t.name} · {t.address}</option>)}
                </select>
              </label>
              {target && <label><span className="external-field-label">Port <span className="external-required">Pflicht</span></span>
                <select required value={port} onChange={e => setPort(Number(e.target.value))}>
                  <option value={0} disabled>Port auswählen</option>
                  {data.network_targets?.find(t => t.name === target)?.ports.map(p => <option key={p} value={p}>{p}</option>)}
                </select>
              </label>}
            </> : !manual ? <>
              <label><span className="external-field-label">Docker-Dienst <span className="external-required">Pflicht</span></span>
                <select required value={target} onChange={e => selectTarget(e.target.value)}>
                  <option value="">Dienst auswählen</option>
                  {dockerTargets.map(t => <option key={t.container} value={t.container}>{t.container}</option>)}
                </select>
              </label>
              <label><span className="external-field-label">Interner HTTP-Port <span className="external-required">Pflicht</span></span>
                <select required value={port} onChange={e => setPort(Number(e.target.value))}>
                  <option value={0} disabled>Port auswählen</option>
                  {dockerTargets.find(t => t.container === target)?.ports.map(p => <option key={p} value={p}>{p}</option>)}
                </select>
              </label>
            </> : null}
          </div>
          {!network && !manual && !dockerTargets.length && <p className="external-add-hint">Keine Docker-Dienste zur Auswahl. Prüfe die Host-Freigaben oder gib das Ziel in den erweiterten Einstellungen manuell ein.</p>}
          {!network && <details className="external-add-advanced" open={manual || undefined}>
            <summary><SlidersHorizontal size={16} /> Erweiterte Einstellungen <ChevronDown size={15} /></summary>
            <div>
              <label className="external-add-check"><input type="checkbox" checked={manual} onChange={e => {
                setManual(e.target.checked); setTarget(""); setPort(0); setName(""); setPortTouched(false);
              }} /> Container und Port manuell eingeben</label>
              {manual && <div className="external-add-fields">
                <label><span className="external-field-label">Containername <span className="external-required">Pflicht</span></span>
                  <input required value={target} onChange={e => setTarget(e.target.value)} placeholder="Containername" />
                </label>
                <label><span className="external-field-label">Interner HTTP-Port <span className="external-required">Pflicht</span></span>
                  <input required type="number" min={1} max={65535} value={port || ""} onBlur={() => setPortTouched(true)} onChange={e => setPort(Number(e.target.value))} placeholder="z. B. 8080" aria-invalid={portTouched && (!port || port < 1 || port > 65535)} />
                  {portTouched && (!port || port < 1 || port > 65535) && <small className="external-add-error">Bitte einen Port zwischen 1 und 65535 eingeben.</small>}
                </label>
              </div>}
            </div>
          </details>}
          {(!network || !!target || !!npmChoice) && <div className="external-add-name">
            <label><span><Tag size={15} /> Name der Freigabe <span className="external-required">Pflicht</span></span>
              <input required pattern="[a-z][a-z0-9-]{0,61}[a-z0-9]" maxLength={63} value={name}
                onBlur={() => setNameTouched(true)} onChange={e => setName(e.target.value)}
                aria-describedby="external-name-hint" aria-invalid={nameTouched && !/^[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(name)}
                placeholder="z. B. mein-dienst" />
            </label>
            <small id="external-name-hint" className={nameTouched && !/^[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(name) ? "external-add-error" : ""}>
              Kleinbuchstaben, Ziffern und Bindestriche. Beginn mit einem Buchstaben.
            </small>
          </div>}
          {!data.image_ready && <p className="external-add-error" role="status">Bitte zuerst das Tailscale-Image in der Übersicht herunterladen.</p>}
          {(!network || !!target || !!npmChoice) && <div className="external-add-footer">
            <button className="primary-button" disabled={busy || (!target && !npmChoice) || !port || !data.image_ready || (network && inlineEnrolling)}>{npmChoice && !target ? "Ziel übernehmen und Dienst vorbereiten" : "Dienst vorbereiten"} <ArrowRight size={16} /></button>
          </div>}
        </form>}
        </div>
      </section>}
      {!services.length && <div className="external-empty"><Globe size={22} /><div><strong>Keine HTTPS-Freigaben eingerichtet</strong><p>Füge einen Dienst hinzu, um ihn über Tailscale bereitzustellen.</p></div></div>}
      <div className="external-service-grid">{services.map(s => {
        const networkTarget = s.kind === "network" ? data.network_targets?.find(t => t.name === s.container) : undefined;
        const internal = networkTarget ? `${networkTarget.scheme ?? "http"}://${networkTarget.address}:${s.port}` : `${s.container}:${s.port}`;
        const safeLocal = data.targets.find(t => t.container === s.container)?.local_url;
        const localLink = safeLocal && /^https:\/\/[a-zA-Z0-9.-]+(?::[0-9]+)?\/?$/.test(safeLocal) ? safeLocal : "";
        const url = /^https:\/\/[a-zA-Z0-9.-]+(?::[0-9]+)?\/?$/.test(s.url || "") ? s.url : "";
        const statusLabel = s.mode === "off" ? "Inaktiv" : s.status !== "Running" ? "Verbindung prüfen" : s.mode === "serve" ? "Privat" : s.mode === "funnel" ? "Öffentlich" : "Ungeklärt";
        const statusClass = s.mode === "off" ? "off" : s.status !== "Running" ? "uncertain" : s.mode === "serve" ? "private" : s.mode === "funnel" ? "public" : "uncertain";
        return <article className="external-service-card" key={s.id}>
          <div className="external-card-top">
            <span className="external-icon">{s.mode === "serve" ? <LockKeyhole size={18} /> : s.mode === "funnel" ? <Globe size={18} /> : <Server size={18} />}</span>
            <h3>{s.name}</h3><span className={`external-status ${statusClass}`}>{statusLabel}</span>
          </div>
          <div className="external-address">
            <span>HTTPS-Adresse</span>
            {url && (s.mode === "serve" || s.mode === "funnel") ? <a href={url} target="_blank" rel="noreferrer">{url}</a> : <strong>{s.mode === "off" ? "Derzeit nicht veröffentlicht" : "Adresse derzeit nicht verfügbar"}</strong>}
          </div>
          <div className="external-address"><span>Internes Ziel</span><strong>{internal}</strong></div>
          {s.auth_url && <div className="external-alert"><AlertTriangle size={16} /><a href={s.auth_url} target="_blank" rel="noreferrer">Bei Tailscale anmelden</a></div>}
          {s.status !== "Running" && !s.auth_url && <div className="external-alert"><AlertTriangle size={16} />Knotenstatus: {s.status}. Verbindung prüfen.</div>}
          {(s.mode === "unknown" || s.mode === "blocked") && <div className="external-alert"><AlertTriangle size={16} />Freigabestatus ungeklärt. Bitte Details prüfen.</div>}
          <div className="external-actions">
            {url && (s.mode === "serve" || s.mode === "funnel") && <>
              <a className="secondary-button" href={url} target="_blank" rel="noreferrer"><ExternalLink size={15} /> Öffnen</a>
              <button className="secondary-button" disabled={busy} onClick={() => { void navigator.clipboard.writeText(url).then(() => setNotice("Adresse kopiert.")).catch(() => setError("Kopieren nicht möglich.")); }}><Copy size={15} /> Kopieren</button>
            </>}
            <button className="secondary-button" aria-expanded={manageId === s.id} onClick={() => { setManageId(manageId === s.id ? "" : s.id); setPublicId(""); setConsent(false); }}><Settings size={15} /> Bearbeiten</button>
          </div>
          {manageId === s.id && <div className="external-management">
            {(s.status === "Stopped" || s.status === "Missing") && s.mode === "off" && <button className="secondary-button" disabled={busy} onClick={() => void act({ action: "resume", id: s.id, confirmed: true }, "Gerät gestartet.")}><Power size={15} /> Gerät starten</button>}
            {s.mode !== "serve" && s.mode !== "blocked" && s.mode !== "unknown" && <button className={preferences.default_mode === "serve" ? "primary-button" : "secondary-button"} disabled={busy || s.status !== "Running"} onClick={() => void mode(s.id, "serve")}>Privat aktivieren</button>}
            {s.mode !== "funnel" && s.mode !== "blocked" && s.mode !== "unknown" && <button className={preferences.default_mode === "funnel" ? "primary-button" : "secondary-button"} disabled={busy || s.status !== "Running"} onClick={() => { setPublicId(s.id); setConsent(false); }}>Öffentlich freigeben</button>}
            {(s.mode === "serve" || s.mode === "funnel") && <button className="secondary-button" disabled={busy} onClick={() => void mode(s.id, "off")}>Deaktivieren</button>}
            <button className="secondary-button external-danger" disabled={busy} onClick={() => {
              if (window.confirm("Gerät aus Tailscale und dem Manager entfernen? Die Freigabe endet dauerhaft.")) void act({ action: "remove", id: s.id, confirmed: true }, "Gerät entfernt.");
            }}>Entfernen</button>
            {!data.remote_delete_configured && <><button className="secondary-button" disabled={busy} onClick={() => {
              if (window.confirm("Nur lokal entfernen? Der Tailscale-Eintrag muss danach gegebenenfalls manuell gelöscht werden.")) void act({ action: "remove", id: s.id, confirmed: true, local_only: true }, "Lokal entfernt.");
            }}>Nur lokal entfernen</button><p>Automatisches Löschen erfordert einen OAuth-Zugang auf dem Host.</p></>}
            {publicId === s.id && <div className="external-warning" role="alert">
              <strong><AlertTriangle size={17} /> Öffentliche Freigabe</strong>
              <p>Jeder im Internet kann diesen Dienst erreichen. HTTPS ersetzt keine Anmeldung am Dienst.</p>
              <label><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)} /> Ich bestätige die öffentliche Erreichbarkeit.</label>
              <div className="external-actions"><button className="secondary-button external-danger" disabled={busy || !consent} onClick={() => void mode(s.id, "funnel")}>Funnel öffentlich aktivieren</button>
              <button className="secondary-button" onClick={() => setPublicId("")}>Abbrechen</button></div>
            </div>}
          </div>}
          <button className="external-details-toggle" aria-expanded={detailId === s.id} onClick={() => setDetailId(detailId === s.id ? "" : s.id)}><ChevronDown size={15} className={detailId === s.id ? "expanded" : ""} /> Technische Details</button>
          {detailId === s.id && <div className="external-details">
            <p>Containerstatus · {s.status} · {s.mode === "serve" ? "Tailscale Serve" : s.mode === "funnel" ? "Tailscale Funnel" : s.mode === "off" ? "Keine Freigabe" : "Zustand ungeklärt"}</p>
            {localLink && <p>Intern · <a href={localLink} target="_blank" rel="noreferrer">{localLink}</a></p>}
            {url && s.mode === "serve" && <p>Nur aus dem Tailnet erreichbar. Öffne die Adresse auf einem mit Tailscale verbundenen Gerät zur HTTPS-Prüfung.</p>}
            {url && s.mode === "funnel" && <HttpsReadiness id={s.id} />}
          </div>}
        </article>;
      })}</div>
      <section className="external-bottom" aria-label="Netzwerkziele und Voraussetzungen">
        <details className="external-bottom-disclosure">
          <summary>
            <span className="external-bottom-icon"><Network size={18} /></span>
            <span className="external-bottom-title"><strong>Netzwerkziele und Voraussetzungen</strong><small>Netzwerkdienste verwalten und Einrichtung prüfen</small></span>
            <ChevronDown className="external-bottom-chevron" size={17} />
          </summary>
          <div className="external-bottom-content">
            {(enrollmentAvailable || !!data.enrolled_names?.length) && <section className="external-target-section">
              <div className="external-bottom-heading">
                <div><h3>Netzwerkdienste</h3><p>Registrierte Ziele werden erst durch eine zugeordnete HTTPS-Freigabe verwendet.</p></div>
                {enrollmentAvailable && <button className="secondary-button" aria-expanded={enrolling} onClick={() => { setEnrolling(!enrolling); setInlineEnrolling(false); setEnrollConsent(false); }}>{enrolling ? <X size={15} /> : <Plus size={15} />}{enrolling ? "Schließen" : "Dienst hinzufügen"}</button>}
              </div>
        {enrolling && renderEnrollmentForm(false)}
        {!!data.enrolled_names?.length && <div className="external-target-list">
          {data.enrolled_names.map(n => {
            const service = data.network_targets?.find(t => t.name === n);
            const assignments = data.services.filter(s => s.kind === "network" && s.container === n);
            const inUse = assignments.length > 0;
            return <article className="external-target-row" key={n}>
              <div className="external-target-info">
                <div className="external-target-title"><strong>{n}</strong>
                  <small className={`external-target-usage ${inUse ? "used" : "unused"}`}>{inUse ? "In Verwendung" : "Nicht verwendet"}</small>
                </div>
                {service ? <p>{service.scheme?.toUpperCase() ?? "HTTP"} · {service.address}:{service.ports.join(", ")}</p> : <p>Ziel derzeit nicht verfügbar</p>}
                {inUse && <p className="external-target-assignments">HTTPS-Freigaben · {assignments.map(s => s.name).join(", ")}</p>}
                {inUse && <small className="external-target-dependency">Zum Entfernen zuerst die zugehörigen Freigaben entfernen.</small>}
              </div>
              <div className="external-target-actions">
              {!inUse && !!service?.ports.length && <button className="secondary-button" disabled={busy} onClick={() => prepareNetworkTarget(n)}><Plus size={14} /> HTTPS-Freigabe erstellen</button>}
              <button className="secondary-button external-target-remove" disabled={busy || inUse} title={inUse ? "Zuerst die zugehörigen Freigaben entfernen" : undefined} onClick={() => {
                if (window.confirm("Diesen eingetragenen Netzwerkdienst entfernen?")) void act({ action: "remove_target", name: n, confirmed: true }, "Netzwerkdienst entfernt.");
              }}><Trash2 size={14} /> Entfernen</button>
              </div>
            </article>;
          })}
        </div>}
              {!data.enrolled_names?.length && !enrolling && <p className="external-target-empty">Noch keine Netzwerkdienste eingetragen.</p>}
              <p className="external-bottom-note">{privateNetworks ? "Private Netzwerkziele können direkt eingetragen werden. Es wird kein Netzwerk durchsucht." : "Die Host-Administration legt erlaubte Bereiche und Ports fest. Es wird kein Netzwerk durchsucht."}</p>
            </section>}
            <details className="external-bottom-help">
              <summary><ShieldCheck size={16} /> Voraussetzungen <ChevronDown size={15} /></summary>
              <div>
                <p>MagicDNS und HTTPS müssen im Tailnet aktiviert sein. Funnel erfordert zusätzlich die passende Berechtigung.</p>
                <a className="external-link" href="https://tailscale.com/kb/1223/funnel" target="_blank" rel="noreferrer">Tailscale-Voraussetzungen <ExternalLink size={14} /></a>
              </div>
            </details>
          </div>
        </details>
      </section>
    </>}
  </section>;
}
