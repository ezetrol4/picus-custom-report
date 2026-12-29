"""Vendor imzaları: hangi aksiyon için Picus hangi imzayı öneriyor?

API bir sorguda en fazla 10 aksiyon alır ve dönen imzanın hangi aksiyona ait olduğunu yazmaz.
Bu yüzden aksiyonlar kesişen gruplar halinde sorulur, imza sahibini görüldüğü gruplar belirler.
"""
import collections
import itertools
import json
import math
import time

from .api import SIG_MODULES, as_list, module_id
from .config import read_json, write_json

BATCH = 10
CODED_GROUP = 55                           # 11 sorguyla ayrışan en büyük grup: C(11, 2)
CACHE_DAYS = 7
DENSE_RATIO, DENSE_MIN = 0.3, 20           # aksiyonların bu oranı imzalıysa tarama atlanır

# İmza servisi yoğun istekte cihazı bir süre bloklar; sınır cihaz başınadır.
WINDOW, WINDOW_MAX = 300, 80
MAX_RPS = 3.0
BLOCK_WAIT, MAX_BLOCKS = 310, 3
BLOCKED = object()


def sig_key(s):
    return s["id"] if s.get("id") is not None else json.dumps(s, sort_keys=True)


# Aşağıdaki generator'lar sorulacak aksiyon grubunu yield eder, imza listesini (hata: None) alır
# ve {aksiyon: [imza] | None} döndürür.

def _singles(ids):
    out = {}
    for a in ids:
        out[a] = yield [a]
    return out


def _bisect(ids, keys, known=None):
    """keys içindeki imzaların ids'teki sahipleri. known: ids için bilinen sorgu sonucu."""
    if known is None:
        got = yield ids
        if got is None:
            return {a: None for a in ids}
        known = [s for s in got if sig_key(s) in keys]
    if not known:
        return {a: [] for a in ids}
    if len(ids) == 1:
        return {ids[0]: known}
    if len(known) > 1 and len(known) * 3 >= len(ids):
        res = yield from _singles(ids)
        return {a: v and [s for s in v if sig_key(s) in keys] for a, v in res.items()}
    left, right = ids[:len(ids) // 2], ids[len(ids) // 2:]
    out = yield from _bisect(left, keys)
    left_empty = all(v == [] for v in out.values())
    out.update((yield from _bisect(right, keys, known if left_empty else None)))
    return out


def _coded(ids):
    """Her aksiyon q sorgunun tam 2'sinde yer alır; imza hangi ikilide görüldüyse onundur."""
    if len(ids) <= 2:
        return (yield from _singles(ids))
    q = next(n for n in itertools.count(3) if math.comb(n, 2) >= len(ids))
    codes = [set(c) for c in itertools.combinations(range(q), 2)][:len(ids)]
    seen = {}
    for j in range(q):
        got = yield [a for a, code in zip(ids, codes) if j in code]
        if got is None:
            return {a: None for a in ids}
        for s in got:
            seen.setdefault(sig_key(s), (s, set()))[1].add(j)

    out, shared, suspects = {a: [] for a in ids}, set(), {}
    for key, (s, where) in seen.items():
        if where in codes:
            out[ids[codes.index(where)]].append(s)
        else:                              # birden çok aksiyonda ortak imza
            shared.add(key)
            owners = [a for a, code in zip(ids, codes) if code <= where]
            suspects.update(dict.fromkeys(owners or ids))
    for part in ([a for a in suspects if out[a]], [a for a in suspects if not out[a]]):
        for i in range(0, len(part), BATCH):
            res = yield from _bisect(part[i:i + BATCH], shared)
            for a, v in res.items():
                out[a] = None if v is None else out[a] + v
    return out


def _screen(ids):
    got = yield ids
    if not got:
        return {a: got for a in ids}
    keys = {sig_key(s) for s in got}
    if len(ids) == 1 or len(keys) == 1:
        return (yield from _bisect(ids, keys, got))
    return (yield from _coded(ids))


class _Device:
    def __init__(self, dev, name, todo, known, window):
        self.id, self.name, self.todo = dev, name, todo
        self.seen, self.hits = len(known), sum(map(bool, known))
        self.window, self.cap = collections.deque(window), WINDOW_MAX
        self.blocked_until, self.blocks, self.gave_up = 0, 0, False
        self.done, self.group_requests, self.cost = 0, 0, None
        self.gen = self.group = self.pending = None

    @property
    def dense(self):
        return self.seen >= DENSE_MIN and self.hits / self.seen >= DENSE_RATIO

    def advance(self, answer=None):
        """Sıradaki sorguyu hazırlar; grup bittiyse sonucunu döndürür."""
        if self.gen is None:
            size = CODED_GROUP if self.dense else BATCH
            self.group = self.todo[self.done:self.done + size]
            self.gen = (_coded if self.dense else _screen)(self.group)
        try:
            self.pending = self.gen.send(answer)
            return None
        except StopIteration as e:
            res = e.value
        answered = [v for v in res.values() if v is not None]
        self.seen += len(answered)
        self.hits += sum(map(bool, answered))
        self.done += len(res)
        cost = self.group_requests / len(res)
        self.cost = cost if self.cost is None else (self.cost + cost) / 2
        self.gen, self.group_requests = None, 0
        return res

    def ready_at(self, now):
        while self.window and self.window[0] <= now - WINDOW:
            self.window.popleft()
        full = len(self.window) >= self.cap
        return max(self.blocked_until, self.window[-self.cap] + WINDOW if full else 0)

    def blocked(self, now):
        self.blocks += 1
        self.cap = max(5, int(min(self.cap, len(self.window)) * 0.6))
        self.gave_up = self.blocks > MAX_BLOCKS
        self.blocked_until = now + BLOCK_WAIT

    def requests_left(self):
        if self.done < BATCH:
            rate = 0.4
        else:
            rate = 0.66 if self.dense else 0.12
            if self.done >= 2 * BATCH + CODED_GROUP:
                rate = (rate + self.cost) / 2
        return max(1, math.ceil((len(self.todo) - self.done) * rate) - self.group_requests)

    def seconds_left(self, now):
        t, sent = max(now, self.ready_at(now)), list(self.window)
        for _ in range(self.requests_left()):
            if len(sent) >= self.cap:
                t = max(t, sent[-self.cap] + WINDOW)
            sent.append(t)
            t += 1 / MAX_RPS
        return t - now


def is_block(error):
    return "HTTP 405" in error or "Human Verification" in error or "captcha" in error.lower()


def fetch_signatures(client, rows, devices, cache_path=None, progress=None):
    """Not Blocked aksiyonların imzaları.

    ({(cihaz, aksiyon): [imza] | [] | None}, hatalar, özet) döner; None = sorgulanamadı.
    progress(biten, toplam, metin, kalan_sn) istisna atarsa durur, alınanlar önbellekte kalır.
    """
    action_ids = sorted({r["_aid"] for r in rows if module_id(r) in SIG_MODULES and r.get("_aid")
                         and r["actionPreventionResult"] == "Not Blocked"})
    start = time.time()
    cache = read_json(cache_path) if cache_path else {}
    windows = cache.pop("_window", {})
    cache = {k: v for k, v in cache.items() if v.get("t", 0) >= start - CACHE_DAYS * 86400}
    sigs = {(dev, a): cache[f"{dev}:{a}"]["s"] for dev, _ in devices for a in action_ids
            if f"{dev}:{a}" in cache}
    errors = []
    info = {"requests": 0, "blocks": 0, "gave_up": []}

    workers = []
    for dev, name in devices:
        known = [sigs[dev, a] for a in action_ids if (dev, a) in sigs]
        todo = [a for a in action_ids if (dev, a) not in sigs]
        workers.append(_Device(dev, name, todo, known, windows.get(str(dev), [])))
    active = [d for d in workers if d.todo]
    total = sum(len(d.todo) for d in active)

    def save():
        if cache_path:
            recent = {str(d.id): [t for t in d.window if t > time.time() - WINDOW] for d in workers}
            write_json(cache_path, {**cache, "_window": {**windows, **recent}})

    def report(text):
        if progress:
            now, waiting = time.time(), [d for d in active if not d.gave_up and d.done < len(d.todo)]
            left = max([d.seconds_left(now) for d in waiting] +
                       [sum(d.requests_left() for d in waiting) / MAX_RPS])
            progress(sum(d.done for d in workers), total, text, left)

    def ask(d):
        info["requests"] += 1
        d.group_requests += 1
        d.window.append(time.time())
        try:
            raw = client.get(f"/v1/mitigation/devices/{d.id}/signatures",
                             action_ids=",".join(map(str, d.pending)))
            got = as_list(raw, "signatures")
            if got is None:
                raise ValueError(f"İmza yanıtı beklenmeyen formatta: {str(raw)[:200]}")
            return [s if isinstance(s, dict) else {"name": str(s)} for s in got]
        except Exception as e:
            error = str(e)
        if is_block(error):
            info["blocks"] += 1
            d.blocked(time.time())
            if not d.gave_up:
                return BLOCKED
            info["gave_up"].append(d.name)
        errors.append((f"{d.name}: {d.pending}", error))
        return None

    for d in active:
        d.advance()
    last = 0.0
    try:
        while active:
            now = time.time()
            d = next((d for d in active if d.gave_up or d.ready_at(now) <= now), None)
            if d is None:
                names = ", ".join(d.name for d in active)
                report(f"Picus imza servisi sınırı bekleniyor ({names})")
                time.sleep(min(1, max(0.01, min(d.ready_at(now) for d in active) - now)))
                continue
            active.append(active.pop(active.index(d)))        # cihazlar dönüşümlü sorulur
            answer = None
            if not d.gave_up:
                time.sleep(max(0.0, last + 1 / MAX_RPS - time.time()))
                last = time.time()
                answer = ask(d)
                if answer is BLOCKED:
                    continue
            res = d.advance(answer)
            while res is not None:
                for a, v in res.items():
                    sigs[d.id, a] = v
                    if v is not None:
                        cache[f"{d.id}:{a}"] = {"t": time.time(), "s": v}
                save()
                report(d.name)
                if d.done >= len(d.todo):
                    active.remove(d)
                    break
                res = d.advance()
    finally:
        save()
    return sigs, errors, info
