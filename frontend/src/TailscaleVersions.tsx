import { useEffect, useState } from "react";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { tailscaleAction } from "./tailscaleApi";

type VersionNode = {
  id: string; name: string; version: string | null;
  security_update: boolean; update_available: boolean; recovery_required: boolean;
};
type VersionInfo = {
  approved: string; stable: string | null; image_ready: boolean;
  nodes: VersionNode[]; warning: string;
};

export function TailscaleVersions({ busy, pending }: { busy: boolean; pending: (value: boolean) => void }) {
  const [info, setInfo] = useState<VersionInfo | null>(null);
  const [error, setError] = useState("");
  const [checked, setChecked] = useState(false);
  useEffect(() => {
    let active = true;
    void tailscaleAction<VersionInfo>("version_info").then(result => {
      if (active) setInfo(result);
    }).catch(e => { if (active) setError(e instanceof Error ? e.message : "Versionsstatus nicht verfügbar."); });
    return () => { active = false; };
  }, []);
  async function load(check = false) {
    pending(true); setError("");
    try {
      const result = await tailscaleAction<VersionInfo>(check ? "version_check" : "version_info");
      setInfo(result);
      if (check) setChecked(true);
    } catch (e) { setError(e instanceof Error ? e.message : "Versionsstatus nicht verfügbar."); }
    finally { pending(false); }
  }
  async function act(action: string, id?: string) {
    const message = action === "pull"
      ? "Das geprüfte Tailscale-Image herunterladen? Bestehende Knoten bleiben unverändert."
      : action === "recover_node"
        ? "Unterbrochenes Update dieses Knotens wiederherstellen? Der Knoten kann kurz ausfallen."
        : "Diesen Knoten aktualisieren? Die Verbindung wird kurz unterbrochen. Bei einem Fehler wird der vorherige Stand wiederhergestellt.";
    if (!window.confirm(message)) return;
    pending(true); setError("");
    try {
      await tailscaleAction(action, { ...(id ? { id } : {}), confirmed: true });
    } catch (e) { setError(e instanceof Error ? e.message : "Aktion fehlgeschlagen."); }
    finally {
      try { setInfo(await tailscaleAction<VersionInfo>("version_info")); }
      catch { setError("Versionsstatus konnte nicht aktualisiert werden."); }
      pending(false);
    }
  }
  return <section>
    <div className="ts-settings-line"><h3><ShieldCheck size={17} /> Tailscale-Versionen</h3>
      <button className="secondary-button" disabled={busy} onClick={() => void load(true)}><RefreshCw size={15} /> Nach Updates suchen</button>
    </div>
    {!info && error && <button className="secondary-button" disabled={busy} onClick={() => void load()}>Erneut laden</button>}
    {error && <p className="external-alert" role="alert">{error}</p>}
    {info && <>
      <div className="ts-settings-line"><span>Geprüfte Version</span><strong>{info.approved}</strong></div>
      {checked && <div className="ts-settings-line"><span>Aktuell bei Tailscale</span><strong>{info.stable || "Unbekannt"}</strong></div>}
      {info.warning && <p role="status">{info.warning}</p>}
      {info.stable && info.stable !== info.approved && <p>Eine andere Version ist verfügbar. Die Installation nutzt weiterhin die geprüfte Projektversion.</p>}
      {!info.image_ready && <button className="secondary-button" disabled={busy} onClick={() => void act("pull")}>Geprüftes Image herunterladen</button>}
      {info.nodes.map(node => <div className="ts-node-row" key={node.id}>
        <div><strong>{node.name}</strong><p>{node.version || "Version nicht ermittelbar"}
          {node.security_update ? " · Sicherheitsupdate empfohlen" : node.update_available ? " · Update verfügbar" : ""}</p></div>
        {node.recovery_required
          ? <button className="secondary-button" disabled={busy} onClick={() => void act("recover_node", node.id)}>Wiederherstellen</button>
          : node.update_available && <button className="secondary-button" disabled={busy || !info.image_ready}
              onClick={() => void act("update_node", node.id)}>Knoten aktualisieren</button>}
      </div>)}
      <p>Updates erfolgen einzeln. Die Knotenidentität bleibt erhalten. Die Erreichbarkeit aus dem Tailnet sollte anschließend geprüft werden.</p>
    </>}
  </section>;
}
