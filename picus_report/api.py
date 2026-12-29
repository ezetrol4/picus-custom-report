"""Run sonuçlarını API'den okur. Satırlar CSV export'uyla aynı kolon adlarını kullanır;
'_' ile başlayan alanlar yalnızca API'de vardır."""
import collections
import datetime
import random
from types import SimpleNamespace

from .ioc import find_hashes

RESULTS = {"blocked": "Blocked", "prevented": "Blocked",
           "unblocked": "Not Blocked", "not blocked": "Not Blocked", "not_blocked": "Not Blocked",
           "not prevented": "Not Blocked", "not_prevented": "Not Blocked"}
NOT_RUN = {"", "none", "null", "not tested", "not_tested", "n/a", "na", "untested", "not_run",
           "not run", "skipped", "cancelled", "canceled", "error", "failed", "timeout",
           "pending", "running", "waiting"}

NETWORK, WEB, EMAIL, EXFIL, URL = 1, 3, 4, 5, 9
SIG_MODULES = (NETWORK, WEB)
MODULE_TITLES = {1: "Network Infiltration", 2: "Windows Endpoint", 3: "Web Application",
                 4: "E-mail Infiltration", 5: "Data Exfiltration", 6: "Linux Endpoint",
                 7: "macOS Endpoint", 9: "URL Filtering", 10: "Kubernetes Endpoint"}
EMAIL_KEYS = {"subject": ("email_subject", "mail_subject", "subject"),
              "sender": ("sender", "from", "mail_from", "email_from", "sender_address")}


class Cancelled(Exception):
    pass


def prevention(value, unknown=None):
    text = str("" if value is None else value).strip().lower()
    if text in RESULTS:
        return RESULTS[text]
    if unknown is not None and text not in NOT_RUN:
        unknown[str(value)] += 1
    return "Not Tested"


def executed(r):
    return r["actionPreventionResult"] in ("Blocked", "Not Blocked")


def module_id(r):
    mid = r.get("_module_id")
    if mid and str(mid).isdigit():
        return int(mid)
    name = str(r.get("_module") or "").lower()
    if name in ("file download", "network infiltration"):
        return NETWORK
    for word, mid in (("web", WEB), ("mail", EMAIL), ("exfil", EXFIL), ("url", URL)):
        if word in name:
            return mid
    return 0


def fmt_utc(ms):
    try:
        if not ms or ms <= 0:
            return ""
        t = datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc)
        return t.strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError, TypeError):
        return ""


def as_list(data, *keys):
    """Listeyi ya da {anahtar: liste} yanıtını listeye çevirir; tanınmazsa None."""
    if isinstance(data, list):
        return data
    if not data:
        return []
    if isinstance(data, dict):
        for k in keys + ("data", "items", "results", "result"):
            found = as_list(data[k], *keys) if isinstance(data.get(k), (list, dict)) else None
            if found is not None:
                return found
    return None


def as_dict(value):
    return value if isinstance(value, dict) else {}


def dicts(value):
    return [x for x in value or [] if isinstance(x, dict)]


def paged(client, path, key, limit=50):
    offset, first = 0, None
    while True:
        data = client.get(path, limit=limit, offset=offset)
        page = as_list(data, key) or []
        if not page or page[0] == first:
            return
        yield from page
        first = page[0]
        offset += len(page)
        total = None
        if isinstance(data, dict):
            total = as_dict(data.get("pages")).get("total_count", data.get("total_count"))
        if len(page) < limit if total is None else offset >= int(total):
            return


def list_simulations(client):
    return list(paged(client, "/v1/simulations", "simulations"))


def list_devices(client):
    raw = client.get("/v2/mitigation/devices")
    devices = as_list(raw, "devices", "mitigation_devices")
    if devices is None:
        raise ValueError(f"Cihaz listesi beklenmeyen formatta: {str(raw)[:200]}")
    out = []
    for x in dicts(devices):
        dev = x.get("id") if x.get("id") is not None else x.get("device_id")
        if dev is not None:
            out.append((dev, str(x.get("device_name") or x.get("name") or dev)))
    return sorted(out, key=lambda x: x[1].lower())


def last_runs(sim):
    """(son tamamlanan run, bir önceki tamamlanan run); olmayan None."""
    def number(v):
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0

    runs = [r for r in dicts(sim.get("simulation_run")) if r.get("status") == "COMPLETED"]
    runs.sort(key=lambda r: (number(r.get("started_at") or r.get("created_at")),
                             number(r.get("id"))), reverse=True)
    return (runs + [None, None])[:2]


def _threats(client, sim_id, run_id):
    return dicts(paged(client, f"/v1/simulations/{sim_id}/run/{run_id}/threats", "threats"))


def _threat_details(client, sim_id, run_id, threat_id):
    out = {}
    path = f"/v1/simulations/{sim_id}/run/{run_id}/threats/{threat_id}/actions"
    try:
        for x in dicts(paged(client, path, "actions")):
            out[x.get("action_id"), x.get("node_id")] = x
    except Exception:
        pass                               # eksik kalanlar tek tek istenir
    return out


def _actions(threats):
    return [(t, a) for t in threats for o in t.get("objectives") or []
            for a in o.get("actions") or []]


def detect_modules(client, sim_id, sample=8):
    """Son run'daki modüller: {id: ad}. Threat listesinde yoksa birkaç threat'ten örneklenir."""
    run, _ = last_runs(client.get(f"/v1/simulations/{sim_id}"))
    if not run:
        return {}
    threats = _threats(client, sim_id, run["id"])

    def modules(items):
        found = [(x.get("attack_module_id"), x.get("attack_module")) for x in items]
        return {module_id({"_module_id": i, "_module": n}): n for i, n in found if i or n}

    mods = modules(threats)
    if not mods:
        for t in random.sample(threats, min(sample, len(threats))):
            mods.update(modules(_threat_details(client, sim_id, run["id"],
                                                t.get("threat_id")).values()))
    return mods


def rows_from_api(client, sim_id, run_id, progress=None):
    """progress(i, n, aksiyon_adı) istisna atarsa işlem durur (iptal)."""
    sim = client.get(f"/v1/simulations/{sim_id}")
    agent = as_dict(sim.get("agent")).get("name", "")
    todo = _actions(_threats(client, sim_id, run_id))
    rows, errors, unknown = [], [], collections.Counter()
    details, threat_id = {}, None
    for i, (t, a) in enumerate(todo, 1):
        result = prevention(a.get("prevention"), unknown)
        detail, error = {}, ""
        if result != "Not Tested":
            if t.get("threat_id") != threat_id:
                threat_id = t.get("threat_id")
                details = _threat_details(client, sim_id, run_id, threat_id)
            detail = details.get((a.get("action_id"), a.get("node_id")))
            if not detail:
                try:
                    detail = as_dict(client.get(
                        f"/v1/simulations/{sim_id}/run/{run_id}/threats/{threat_id}"
                        f"/actions/{a['action_id']}", node_id=a.get("node_id")))
                except Exception as e:
                    detail, error = {}, str(e)
                    errors.append((f"{threat_id}/{a.get('action_id')}", error))
        rows.append(_row(t, a, detail, result, error, agent))
        if progress:
            progress(i, len(todo), a.get("action_name", ""))

    # detayı alınamayan aksiyon, modülünü aynı threat'in diğer aksiyonlarından alır
    known = {r["threatId"]: r for r in reversed(rows) if r["_module_id"] or r["_module"]}
    for r in rows:
        if not (r["_module_id"] or r["_module"]) and r["threatId"] in known:
            source = known[r["threatId"]]
            r["_module_id"], r["_module"] = source["_module_id"], source["_module"]
    return SimpleNamespace(rows=rows, errors=errors, sim=sim, unknown=dict(unknown))


def run_results(client, sim_id, run_id):
    """Yalnızca sonuçlar: {(threat, aksiyon, node): (sonuç, threat adı, aksiyon adı)}."""
    return {(*_ids(t, a), str(a.get("node_id") or "")):
            (prevention(a.get("prevention")), t.get("threat_name", ""), a.get("action_name", ""))
            for t, a in _actions(_threats(client, sim_id, run_id))}


def _ids(t, a):
    return (str(t.get("threat_display_id") or t.get("threat_id") or ""),
            str(a.get("action_display_id") or a.get("action_id") or ""))


def _names(v):
    """CVE / CWE / kaynak alanları metin, obje ya da liste gelebilir."""
    if isinstance(v, list):
        return [x for item in v for x in _names(item)]
    if isinstance(v, dict):
        v = next((v[k] for k in ("name", "id", "cve_id", "cve", "cwe_id", "title", "link",
                                 "url", "value") if v.get(k)), None)
    return [] if v in (None, "") else [str(v)]


def _email_meta(node, found=None, depth=0):
    found = {} if found is None else found
    if depth > 5:
        return found
    if isinstance(node, dict):
        for name, keys in EMAIL_KEYS.items():
            values = [node[k].strip() for k in keys if isinstance(node.get(k), str)]
            if name not in found and any(values):
                found[name] = next(filter(None, values))
        node = list(node.values())
    if isinstance(node, list):
        for v in node:
            _email_meta(v, found, depth + 1)
    return found


def _files(detail, module_results):
    files = dicts(module_results.get("file_details")) or find_hashes(detail)
    unique = {(f.get("sha256") or f.get("md5") or f.get("sha1") or "", f.get("name") or ""): f
              for f in reversed(files)}
    return list(unique.values())[::-1]


def _row(t, a, detail, result, error, agent):
    results = as_dict(detail.get("module_based_results"))
    procs = [p for p in dicts(results.get("process_results")) if p.get("command")]
    mitre = as_dict(detail.get("frameworks")).get("mitre")
    mitre = (dicts(mitre) or [{}])[0] if isinstance(mitre, list) else as_dict(mitre)
    refs = as_dict(detail.get("references"))
    vt = refs.get("virus_total_reference")
    threat_id, action_id = _ids(t, a)
    technique = (mitre.get("sub_technique_id") or mitre.get("technique_id"),
                 mitre.get("sub_technique") or mitre.get("technique"))
    return {
        "threatId": threat_id, "threatName": t.get("threat_name", ""),
        "threatSeverity": t.get("severity", ""),
        "actionId": action_id, "actionName": a.get("action_name", ""),
        "actionDescription": detail.get("description", ""),
        "actionPreventionResult": result,
        "actionPayload": " ".join(f'{p.get("name") or "Process"}: {p["command"]}' for p in procs),
        "actionPayloadOutputTabLink": "",
        "actionMitreTactic": " - ".join(filter(None, (mitre.get("tactic_id"),
                                                      mitre.get("tactic")))),
        "actionMitreTechnique": " - ".join(filter(None, technique)),
        "attackStartedTimeUTC": fmt_utc(detail.get("started_at") or t.get("started_at")),
        "agentName": agent,
        "_aid": a.get("action_id"), "_node": str(a.get("node_id") or ""),
        "_module": detail.get("attack_module") or a.get("attack_module") or "",
        "_module_id": detail.get("attack_module_id") or a.get("attack_module_id"),
        "_category": str(detail.get("category") or ""),
        "_files": _files(detail, results), "_hashes": find_hashes(detail),
        "_protocols": [(str(p.get("protocol") or "").upper(), prevention(p.get("prevention")))
                       for p in dicts(detail.get("protocol_based_result"))],
        "_vt": next((x["link"] for x in dicts([vt] if isinstance(vt, dict) else vt)
                     if x.get("link")), ""),
        "_cves": _names(detail.get("cves")), "_owasp": ", ".join(_names(detail.get("owasp"))),
        "_cwe": ", ".join(_names(refs.get("cwe_reference"))),
        "_sources": _names(detail.get("sources")), "_email": _email_meta(detail),
        "_user": detail.get("executed_user", ""), "_detail_error": error,
        "_processes": [{"name": p.get("name") or f"Process {n}", "command": p["command"],
                        "log": p.get("log_content") or ""} for n, p in enumerate(procs, 1)],
    }
