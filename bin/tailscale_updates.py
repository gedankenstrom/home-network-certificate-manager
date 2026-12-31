"""Controlled, per-node updates. All mutations run under the controller's exclusive lock."""
import json
import os
import shutil
import stat
import time
import urllib.error

import tailscale_release as release


def directory(c, id_):
    return c["BASE"] / ".updates" / id_


def pending(c, id_):
    return (directory(c, id_) / "journal.json").exists()


def checked_tree(path):
    if not path.is_dir() or path.is_symlink():
        raise ValueError("Geräteordner fehlt oder ist unsicher.")
    for item in [path, *path.rglob("*")]:
        mode = item.lstat().st_mode
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise ValueError("Unzulässige Datei im Geräteordner.")


def installed(c, id_):
    node = c["names"](id_)[0]
    if not c["owned"]("container", node, id_):
        return None
    obj = c["inspect"]("container", node)
    if not obj.get("State", {}).get("Running"):
        return None
    raw = c["docker"]("exec", node, "tailscale", "version", timeout=12)
    value = raw.splitlines()[0].strip() if raw else ""
    return value if release.version_tuple(value) else None


def version_info(c, state, check=False):
    latest = None
    warning = ""
    if check:
        try:
            latest = release.stable_version()
        except (OSError, ValueError, TypeError, urllib.error.URLError):
            warning = "Die aktuelle Version konnte bei Tailscale nicht abgefragt werden."
    nodes = []
    for r in state["services"].values():
        id_ = r["id"]
        try:
            version = installed(c, id_)
        except c["Refused"]:
            version = None
        parsed = release.version_tuple(version)
        nodes.append({"id": id_, "name": r["name"], "version": version,
                      "security_update": bool(parsed and parsed < release.version_tuple(release.SECURITY_FLOOR)),
                      "update_available": bool(parsed and parsed < release.version_tuple(release.VERSION)),
                      "recovery_required": pending(c, id_)})
    try:
        ready = bool(c["inspect"]("image", release.IMAGE, True))
    except c["Refused"]:
        ready = False
    return {"approved": release.VERSION, "stable": latest, "image_ready": ready,
            "nodes": nodes, "warning": warning}


def serve_config(c, node):
    raw = c["docker"]("exec", node, "tailscale", "serve", "status", "--json", timeout=15)
    try:
        result = json.loads(raw or "{}")
        return result or {}
    except (ValueError, TypeError):
        raise c["Refused"]("Serve-Konfiguration konnte nicht geprüft werden.") from None


def verify(c, r, journal):
    node, relay, _ = c["names"](r["id"])
    end = time.monotonic() + 55
    while time.monotonic() < end:
        try:
            s = c["node_status"](r["id"])
            if (s.get("backend") == "Running" and s.get("node_id") == journal["node_id"]
                    and s.get("dns") == journal["dns"]
                    and c["container_namespace"](node, r["id"]) is not None
                    and c["container_namespace"](node, r["id"]) == c["container_namespace"](relay, r["id"])
                    and serve_config(c, node) == journal["serve_config"]):
                return
        except c["Refused"]:
            pass
        time.sleep(2)
    raise c["Refused"]("Identität, Relay oder Serve-Konfiguration konnten nicht bestätigt werden.")


def resource(c, kind, name, id_):
    obj = c["inspect"](kind, name, True)
    if obj is None:
        return None
    labels = (obj.get("Config", {}).get("Labels") if kind == "container" else obj.get("Labels")) or {}
    if labels.get(c["LABEL"]) != id_:
        raise c["Refused"]("Fremde Docker-Ressource. Wiederherstellung gestoppt.")
    return obj


def finish(c, r, folder, j):
    # The replacement has been verified. Only remove the exact old container IDs.
    for key in ("old_relay", "old_node"):
        obj = resource(c, "container", j[key], r["id"])
        if obj:
            if obj.get("State", {}).get("Running"):
                raise c["Refused"]("Altes Gerät läuft noch. Bitte Wiederherstellung prüfen.")
            c["docker"]("rm", j[key])
    shutil.rmtree(folder)


def rollback(c, r, folder, j):
    id_ = r["id"]
    node, relay, _ = c["names"](id_)
    # Identify original containers by immutable IDs before touching replacements.
    for key in ("old_node", "old_relay"):
        if not resource(c, "container", j[key], id_):
            raise c["Refused"]("Originalcontainer fehlt. Geschützte Sicherung prüfen.")
    for name, old in ((relay, j["old_relay"]), (node, j["old_node"])):
        obj = resource(c, "container", name, id_)
        if obj and obj["Id"] != old:
            c["docker"]("rm", "-f", obj["Id"])
    for key in ("old_relay", "old_node"):
        c["docker"]("stop", j[key])
    if j["phase"] == "backed_up":
        snapshot = folder / "state"
        checked_tree(snapshot)
        live = c["BASE"] / id_
        if live.exists():
            checked_tree(live)
        restore = folder / "restore"
        if restore.exists():
            shutil.rmtree(restore)
        shutil.copytree(snapshot, restore)
        damaged = folder / "previous"
        if live.exists():
            if damaged.exists():
                shutil.rmtree(damaged)
            os.replace(live, damaged)
        os.replace(restore, live)
    for key, name in (("old_node", node), ("old_relay", relay)):
        obj = resource(c, "container", j[key], id_)
        if obj["Name"].lstrip("/") != name:
            c["docker"]("rename", j[key], name)
        c["docker"]("start", j[key])
    verify(c, r, j)
    shutil.rmtree(folder)


def recover(c, r):
    folder = directory(c, r["id"])
    j = c["secure_json"](folder / "journal.json", private=True)
    if not j:
        raise c["Refused"]("Keine unterbrochene Aktualisierung vorhanden.")
    if j["phase"] == "verified":
        finish(c, r, folder, j)
    else:
        rollback(c, r, folder, j)
    return {"ok": True}


def update(c, r, policy):
    id_ = r["id"]
    folder = directory(c, id_)
    if pending(c, id_):
        raise c["Refused"]("Zuerst die unterbrochene Aktualisierung wiederherstellen.")
    if r.get("mode") not in ("off", "serve", "funnel"):
        raise c["Refused"]("Ungeklärter Freigabestatus. Aktualisierung nicht möglich.")
    if not c["inspect"]("image", release.IMAGE, True):
        raise c["Refused"]("Bitte zuerst das geprüfte Tailscale-Image herunterladen.")
    c["validate_record_target"](policy, r)
    node, relay, net = c["names"](id_)
    old_node = resource(c, "container", node, id_)
    old_relay = resource(c, "container", relay, id_)
    if not old_node or not old_relay or not old_node.get("State", {}).get("Running") or not old_relay.get("State", {}).get("Running"):
        raise c["Refused"]("Für die Aktualisierung müssen Knoten und Relay laufen.")
    s = c["node_status"](id_)
    if s.get("backend") != "Running" or not s.get("node_id") or not s.get("dns") or s["dns"].split(".")[0] != r["name"]:
        raise c["Refused"]("Knotenidentität ist nicht eindeutig bestätigt.")
    if r.get("node_id") and r["node_id"] != s["node_id"]:
        raise c["Refused"]("Knotenidentität wurde geändert.")
    current = installed(c, id_)
    if not current or release.version_tuple(current) > release.version_tuple(release.VERSION):
        raise c["Refused"]("Installierte Version ist unbekannt oder neuer als die geprüfte Version.")
    if current == release.VERSION:
        return {"ok": True, "unchanged": True}
    config = serve_config(c, node)
    public = bool(config.get("AllowFunnel"))
    if public != (r["mode"] == "funnel") or (r["mode"] != "off" and not config) or (r["mode"] == "off" and config):
        raise c["Refused"]("Tatsächliche Serve-/Funnel-Konfiguration weicht vom gespeicherten Zustand ab.")
    checked_tree(c["BASE"] / id_)
    folder.parent.mkdir(mode=0o700, exist_ok=True)
    folder.mkdir(mode=0o700, exist_ok=False)
    j = {"phase": "prepared", "old_node": old_node["Id"], "old_relay": old_relay["Id"],
         "node_id": s["node_id"], "dns": s["dns"], "serve_config": config}
    c["save"](folder / "journal.json", j)
    try:
        c["docker"]("stop", j["old_relay"])
        c["docker"]("stop", j["old_node"])
        shutil.copytree(c["BASE"] / id_, folder / "state")
        checked_tree(folder / "state")
        j["phase"] = "backed_up"
        c["save"](folder / "journal.json", j)
        c["docker"]("rename", j["old_node"], node + "-previous")
        c["docker"]("rename", j["old_relay"], relay + "-previous")
        relay_image = old_relay["Image"]
        c["start_containers"](r, relay_image, release.IMAGE)
        verify(c, r, j)
        if installed(c, id_) != release.VERSION:
            raise c["Refused"]("Neue Tailscale-Version konnte nicht bestätigt werden.")
        j["phase"] = "verified"
        c["save"](folder / "journal.json", j)
    except (c["Refused"], OSError, ValueError, KeyError):
        try:
            rollback(c, r, folder, j)
        except (c["Refused"], OSError, ValueError, KeyError):
            raise c["Refused"]("Update unterbrochen. Bitte die Knoten-Wiederherstellung ausführen.") from None
        raise c["Refused"]("Update fehlgeschlagen. Der vorherige Knoten wurde wiederhergestellt.") from None
    try:
        finish(c, r, folder, j)
    except (c["Refused"], OSError):
        raise c["Refused"]("Update geprüft. Bitte die Aufräumaktion über Wiederherstellung abschließen.") from None
    return {"ok": True}
