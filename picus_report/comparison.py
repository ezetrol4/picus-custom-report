"""Önceki tamamlanan run ile karşılaştırma."""
import collections

from .records import as_int

RAN = ("Blocked", "Not Blocked")
NEW_GAP, NEW_ACTION = "Yeni açık", "Yeni (önceki run'da yoktu / çalışmadı)"
CLOSED, NOT_RUN = "Kapandı", "Bu run'da çalışmadı"
ORDER = [NEW_GAP, NEW_ACTION, CLOSED, NOT_RUN]


def match_nodes(cur, prev):
    """Agent değiştiyse node id'leri hiç tutmaz. O zaman yalnızca iki run'da da tek node'da
    çalışmış aksiyonlar eşleştirilir; kalanlar karıştırılmaz, sayıları döner."""
    if set(cur) & set(prev):
        return prev, set()
    nodes_now, nodes_old = collections.defaultdict(list), collections.defaultdict(list)
    for key in cur:
        nodes_now[key[:2]].append(key)
    for key in prev:
        nodes_old[key[:2]].append(key)
    matched, ambiguous = {}, set()
    for action, old in nodes_old.items():
        now = nodes_now.get(action, [])
        if len(old) == len(now) == 1:
            matched[now[0]] = prev[old[0]]
        elif now:
            ambiguous.add(action)
        else:
            matched.update({key: prev[key] for key in old})
    return matched, ambiguous


def _change(now, old):
    if now == "Not Blocked" and old != "Not Blocked":
        return NEW_GAP if old == "Blocked" else NEW_ACTION
    if old == "Not Blocked" and now != "Not Blocked":
        return CLOSED if now == "Blocked" else NOT_RUN
    return None


def _rate(results):
    ran = [r for r in results if r in RAN]
    return f"{ran.count('Blocked') / len(ran):.1%}" if ran else "-"


def compare_records(rows, previous, label):
    cur = {(r["threatId"], r["actionId"], r.get("_node", "")):
           (r["actionPreventionResult"], r["threatName"], r["actionName"]) for r in rows}
    prev, ambiguous = match_nodes(cur, previous)

    recs, count, still_open = [], collections.Counter(), 0
    for key in dict.fromkeys([*cur, *prev]):
        if key[:2] in ambiguous:
            continue
        now = cur.get(key, ("",))[0]
        old = prev.get(key, ("",))[0]
        still_open += now == old == "Not Blocked"
        change = _change(now, old)
        if not change:
            continue
        count[change] += 1
        _, threat, action = cur.get(key) or prev[key]
        recs.append({"Değişim": change, "Sonuç": now if now in RAN else "Çalışmadı",
                     "Önceki Sonuç": old if old in RAN else "Çalışmadı",
                     "Threat ID": as_int(key[0]), "Threat": threat,
                     "Action ID": as_int(key[1]), "Aksiyon": action})
    recs.sort(key=lambda r: (ORDER.index(r["Değişim"]), str(r["Threat"]), str(r["Aksiyon"])))

    summary = [("Önceki run", label),
               ("Prevention oranı (önceki → şimdi)", f"{_rate([v[0] for v in previous.values()])} "
                                                     f"→ {_rate([v[0] for v in cur.values()])}"),
               ("Yeni açık (önce Blocked, şimdi Not Blocked)", count[NEW_GAP]),
               ("Yeni Not Blocked (önceki run'da yok / çalışmadı)", count[NEW_ACTION]),
               ("Kapanan (önce Not Blocked, şimdi Blocked)", count[CLOSED]),
               ("Hâlâ açık (iki run'da da Not Blocked)", still_open)]
    if ambiguous:
        summary.append(("Karşılaştırılamayan aksiyon (agent değişmiş, birden çok node)",
                        len(ambiguous)))
    return {"title": "Karşılaştırma", "summary": summary, "recs": recs, "always": True,
            "headers": ["Değişim", "Sonuç", "Önceki Sonuç", "Threat ID", "Threat",
                        "Action ID", "Aksiyon"],
            "stats": {"nb": count[NEW_GAP] + count[NEW_ACTION], "closed": count[CLOSED]}}
