#!/usr/bin/env python3
"""
Picus simulasyon sonuclarindan Excel raporu.

  python picus_edr_ioc.py               Ekran acilir: simulasyon secilir, son tamamlanan
                                        run'in sonuclari Picus API'den alinir.
  python picus_edr_ioc.py export.csv    Picus panelinden alinan run CSV export'u islenir.

Rapor sayfalari
  Ozet               Genel sayilar ve modul ozetleri
  Execution Details  Endpoint aksiyonlarinin process'leri (komut ve cikti)
  <modul>            Network Infiltration, Web Application (vendor imzalari ve oneri),
                     E-mail Infiltration, URL Filtering
  Zararlilar         Simulasyonun biraktigi / calistirdigi dosyalar
  Aksiyonlar         Tum aksiyonlar

Windows ile gelen dosyalar (cmd.exe, powershell.exe, rundll32.exe...) Zararlilar
listesine alinmaz; EDR'da bloklanirlarsa sistem calismaz. Ayni isimle sistem disi
bir yolda gorulenler (DLL sideload, masquerade) "Masquerade" isaretiyle listede kalir.

Komutlar ve arac ciktilari dosyada notr saklanir (bkz. notrle); rapor AV/EDR
tarafindan zararli olarak isaretlenmez.

CSV modu
  python picus_edr_ioc.py export.csv --enrich                 # hash'ler API'den
  python picus_edr_ioc.py export.csv --csv-out --delimiter ";"

API token'i sirasiyla --refresh-token, PICUS_REFRESH_TOKEN (ortam degiskeni ya da
.env) ve asagidaki PICUS_API_TOKEN'dan okunur; hicbiri yoksa sorulur.

Gereksinim: Python 3, openpyxl, requests. picus_payload_export.py ayni klasorde
olmalidir. msoffcrypto-tool yalnizca Excel parolasi kullanilirsa gerekir.
"""

# =============================== AYARLAR ================================== #
# Picus panelinde "Generate Token" ile uretilen API token'i.
# Bos birakilirsa calisirken sorulur.
PICUS_API_TOKEN = ""
# Picus API adresi (tenant bolgenize gore). Bos birakilirsa calisirken sorulur.
PICUS_API_URL = ""
# Istege bagli Excel acilis parolasi. Bos = sifresiz.
EXCEL_PASSWORD = ""
# ========================================================================== #

import argparse
import collections
import csv
import datetime
import getpass
import io
import json
import os
import re
import sys
import time
import zipfile
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
csv.field_size_limit(10 ** 9)

LINK_RE = re.compile(r"/simulation/(\d+)/run/(\d+)/threat/(\d+)/display/(\d+)"
                     r"/action/(\d+)/node/(\d+)/tab/")
SPLIT_RE = re.compile(r"""[\s'"`;,|<>()=]+""")
PROC_RE = re.compile(r"Process \d+:\s*")

TYPES = {
    "Calistirilabilir": {"exe", "dll", "sys", "scr", "cpl", "ocx", "bin", "com", "drv"},
    "Script": {"ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta",
               "sct", "wsf", "wsh", "py", "reg", "inf", "au3"},
    "Dokuman/Arsiv/Kisayol": {"doc", "docm", "docx", "xls", "xlsm", "xlsx", "zip", "7z",
                              "rar", "iso", "img", "cab", "lnk", "jar", "msi", "vhd",
                              "vhdx", "gz", "bz2", "zst"},
    "Artefakt (not/cikti/dump)": {"txt", "csv", "xml", "json", "dmp", "kirbi", "dat",
                                  "tmp", "ini", "pfx", "key", "log"},
}
EXT2TYPE = {e: t for t, es in TYPES.items() for e in es}

# Windows ile gelen dosyalar. Yolsuz ya da sistem yolunda gorulurlerse listeye alinmaz.
BUILTIN = set("""
cmd.exe powershell.exe pwsh.exe reg.exe regedit.exe notepad.exe net.exe net1.exe
winver.exe rundll32.exe schtasks.exe calc.exe win32calc.exe calculator.exe
calculatorapp.exe mspaint.exe tasklist.exe taskkill.exe cscript.exe wscript.exe
vssadmin.exe sc.exe mshta.exe ipconfig.exe wevtutil.exe certutil.exe systeminfo.exe
wmic.exe msbuild.exe nltest.exe wbadmin.exe narrator.exe stordiag.exe regsvr32.exe
netstat.exe netsh.exe curl.exe bitsadmin.exe nslookup.exe svchost.exe taskmgr.exe
dism.exe getmac.exe whoami.exe expand.exe msinfo32.exe dialer.exe explorer.exe
fsutil.exe lsass.exe wermgr.exe wsmprovhost.exe control.exe deviceeject.exe
wmpnetwk.exe wmpshare.exe hostname.exe quser.exe query.exe qwinsta.exe arp.exe
route.exe ping.exe tracert.exe findstr.exe find.exe more.com attrib.exe icacls.exe
takeown.exe bcdedit.exe wusa.exe msiexec.exe installutil.exe regasm.exe regsvcs.exe
csc.exe jsc.exe vbc.exe odbcconf.exe forfiles.exe pcalua.exe conhost.exe dllhost.exe
mmc.exe eventvwr.exe fodhelper.exe computerdefaults.exe sdclt.exe slui.exe
cmstp.exe at.exe timeout.exe xcopy.exe robocopy.exe makecab.exe extrac32.exe
esentutl.exe ntdsutil.exe diskshadow.exe vds.exe winrm.cmd winrs.exe mstsc.exe
klist.exe setspn.exe dsquery.exe gpresult.exe gpupdate.exe auditpol.exe
cipher.exe compact.exe sort.exe chcp.com mode.com tar.exe ftp.exe tftp.exe
comsvcs.dll scrobj.dll url.dll advpack.dll ieadvpack.dll shell32.dll zipfldr.dll
pcwutl.dll setupapi.dll syssetup.dll mshtml.dll ieframe.dll shdocvw.dll
kernel32.dll ntdll.dll user32.dll advapi32.dll userenv.dll winbio.dll dbghelp.dll
dbgcore.dll version.dll wininet.dll sspicli.dll secur32.dll amsi.dll
""".split())
# Yerlesik isimli bir dosya bu konumlardan birinde gorulurse masquerade sayilir.
SUSPICIOUS_DIR_RE = re.compile(
    r"(\\temp\\|%te?mp%|\\appdata\\|%appdata%|%localappdata%|\\programdata\\|"
    r"%programdata%|%allusersprofile%|\\users\\public\\|%public%|\\prefetch\\|"
    r"\\downloads\\|\\desktop\\|^\.\\)", re.I)

PREV_ORDER = ["Not Blocked", "Blocked", "Not Tested", "N/A"]
RESULT_ORDER = {"Not Blocked": 0, "Blocked": 1}          # sayfalarda siralama


def extract_files(payload):
    """Komut satirindaki (yol, dosya_adi) ciftleri."""
    out = []
    for tok in SPLIT_RE.split(payload or ""):
        tok = tok.strip().rstrip(".")
        base = re.split(r"[\\/]", tok)[-1]
        if "*" in base or ":" in base or len(base) < 5 or "." not in base \
                or base.startswith("."):
            continue
        ext = base.rsplit(".", 1)[1].lower()
        if ext in EXT2TYPE:
            out.append((tok, base))
    return out


def split_processes(payload):
    parts = [p.strip() for p in PROC_RE.split(payload or "") if p.strip()]
    return parts or ([payload.strip()] if payload and payload.strip() else [])


def executed(r):
    return r["actionPreventionResult"] in ("Blocked", "Not Blocked")


def _int(v):
    return int(v) if str(v).isdigit() else v


def _file_col(files, key):
    return "\n".join(f[key] for f in files if f.get(key))


def fmt_utc(ms):
    """Epoch ms -> 'YYYY-MM-DD HH:MM:SS'. Calismamis aksiyonlarda deger 0 ya da bozuk olabilir."""
    try:
        if not ms or ms <= 0:
            return ""
        return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc) \
            .strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError, TypeError):
        return ""


# --------------------------------------------------------------------------- #
# CSV modu
# --------------------------------------------------------------------------- #
def load_rows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    need = {"actionPayload", "actionPayloadOutputTabLink", "actionId", "threatId",
            "actionPreventionResult"}
    missing = need - set(rows[0].keys() if rows else [])
    if missing:
        sys.exit(f"CSV beklenen Picus formatinda degil, eksik kolon: {missing}")
    return rows


def resolve_token(args):
    """--refresh-token > ortam/.env > PICUS_API_TOKEN > konsoldan sor."""
    token = (args.refresh_token or os.getenv("PICUS_REFRESH_TOKEN")
             or PICUS_API_TOKEN or "").strip()
    if not token:
        # Windows'ta NUL da tty gibi gorunur; stderr de kontrol edilir.
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            sys.exit("--enrich icin Picus API token'i gerekli: picus_edr_ioc.py icindeki "
                     "PICUS_API_TOKEN'a yazin veya --refresh-token ile verin.")
        token = getpass.getpass("Picus API token (yapistirin, ekranda gorunmez): ").strip()
        if not token:
            sys.exit("Token girilmedi.")
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    return token


def resolve_base_url(args):
    """--base-url > PICUS_BASE_URL (ortam/.env) > PICUS_API_URL > konsoldan sor."""
    url = (args.base_url or "").strip()
    if not url:
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            sys.exit("Picus API adresi gerekli: picus_edr_ioc.py icindeki PICUS_API_URL'e "
                     "yazin veya --base-url ile verin.")
        url = input("Picus API adresi (ornek https://api....): ").strip()
        if not url:
            sys.exit("API adresi girilmedi.")
    return url.rstrip("/")


def enrich(rows, args):
    """CSV'deki her aksiyonun API detayindan dosya adlari ve hash'leri.
    Donus: ({link_anahtari: [{name, sha256, sha1, md5}]}, hatalar)"""
    from picus_payload_export import PicusClient, PicusError

    args.base_url = resolve_base_url(args)
    client = PicusClient(args.base_url, resolve_token(args), max_rps=args.max_rps,
                         verify=args.ca_bundle or True)
    try:
        client.authenticate()
    except PicusError as e:
        sys.exit(f"Picus API girisi basarisiz ({args.base_url}): token'i ve API "
                 f"adresini kontrol edin.\n  {e}")
    except Exception as e:
        sys.exit(f"Picus API'ye baglanilamadi ({args.base_url}): {e}")
    print(f"Picus API girisi OK ({args.base_url})", file=sys.stderr)

    keys = {}
    for r in rows:
        m = LINK_RE.search(r["actionPayloadOutputTabLink"])
        if m and (args.enrich_scope == "all" or executed(r)):
            keys[m.groups()] = None

    # Linkte threat'in hem internal hem display id'si var; hangisinin calistigi
    # ilk basarili istekte ogrenilir.
    hashes, errors, id_mode = {}, [], None
    for i, key in enumerate(keys, 1):
        sim, run, th_int, th_disp, act, node = key
        detail, last_err = None, ""
        for mode in sorted(("internal", "display"), key=lambda x: x != id_mode):
            tid = th_int if mode == "internal" else th_disp
            try:
                detail = client.get(f"/v1/simulations/{sim}/run/{run}/threats/{tid}"
                                    f"/actions/{act}", node_id=node)
                id_mode = mode
                break
            except Exception as e:
                last_err = str(e)
        if detail is None:
            errors.append((key, last_err))
        else:
            hashes[key] = find_hashes(detail)
        if i % 50 == 0 or i == len(keys):
            print(f"  enrich {i}/{len(keys)}  hata={len(errors)}", file=sys.stderr, flush=True)

    with open(os.path.splitext(args.out)[0] + "_api_audit.json", "w", encoding="utf-8") as f:
        json.dump({"audit": client.audit, "errors": [{"key": k, "error": e} for k, e in errors],
                   "threat_id_mode": id_mode}, f, ensure_ascii=False, indent=2)
    return hashes, errors


HASH_KEYS = {"sha256": "sha256", "sha_256": "sha256", "sha1": "sha1", "sha_1": "sha1",
             "md5": "md5"}
NAME_KEYS = ("file_name", "filename", "fileName", "name")


def find_hashes(obj, acc=None):
    """JSON icindeki hash tasiyan tum objeleri toplar: [{name, sha256, sha1, md5}]."""
    acc = [] if acc is None else acc
    if isinstance(obj, dict):
        h = {HASH_KEYS[k.lower()]: v for k, v in obj.items()
             if k.lower() in HASH_KEYS and isinstance(v, str) and v.strip()}
        if h:
            name = next((obj[k] for k in NAME_KEYS if isinstance(obj.get(k), str)
                         and obj.get(k)), "")
            acc.append({"name": name, **h})
        for v in obj.values():
            find_hashes(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            find_hashes(v, acc)
    return acc


# --------------------------------------------------------------------------- #
# API modu
# --------------------------------------------------------------------------- #
PREV_API = {"blocked": "Blocked", "unblocked": "Not Blocked", "not blocked": "Not Blocked",
            "not_blocked": "Not Blocked"}


def _prevention(v):
    return PREV_API.get(str(v or "").lower(), "Not Tested")


def list_simulations(client):
    out, offset = [], 0
    while True:
        d = client.get("/v1/simulations", limit=50, offset=offset)
        page = d.get("simulations") or []
        out += page
        total = (d.get("pages") or {}).get("total_count", len(out))
        offset += len(page)
        if not page or offset >= total:
            return out


def pick_run(sim_detail):
    """Son tamamlanan run; yoksa en son run; hic yoksa None."""
    runs = sim_detail.get("simulation_run") or []
    return next((r for r in runs if r.get("status") == "COMPLETED"), runs[0] if runs else None)


def list_action_details(client, sim_id, run_id, threat_id):
    """Bir threat'in tum aksiyon detaylari: {(action_id, node_id): detay}.
    Hata olursa o ana kadar alinanlar doner; eksikler tek tek istenir."""
    out, offset = {}, 0
    try:
        while True:
            d = client.get(f"/v1/simulations/{sim_id}/run/{run_id}/threats/{threat_id}/actions",
                           limit=50, offset=offset)
            page = d.get("actions") or []
            for x in page:
                out[(x.get("action_id"), x.get("node_id"))] = x
            offset += len(page)
            if not page or offset >= (d.get("total_count") or 0):
                return out
    except Exception:
        return out


def rows_from_api(client, sim_id, run_id, scope="executed", progress=None):
    """Run sonuclarini CSV export'uyla ayni kolon adlariyla satirlara cevirir.
    '_' ile baslayan alanlar yalnizca API'den gelir.
    Donus: rows, hashes{key: [..]}, errors[(key, hata)], simulasyon detayi"""
    sim = client.get(f"/v1/simulations/{sim_id}")
    agent = (sim.get("agent") or {}).get("name", "")
    threats, offset = [], 0
    while True:
        d = client.get(f"/v1/simulations/{sim_id}/run/{run_id}/threats", limit=50,
                       offset=offset)
        page = d.get("threats") or []
        threats += page
        offset += len(page)
        if not page or offset >= (d.get("pages") or {}).get("total_count", 0):
            break

    todo = [(t, a) for t in threats for o in (t.get("objectives") or [])
            for a in (o.get("actions") or [])]
    rows, hashes, errors = [], {}, []
    listed, listed_tid = {}, None
    for i, (t, a) in enumerate(todo, 1):
        prev = _prevention(a.get("prevention"))
        key = tuple(str(x) for x in (sim_id, run_id, t.get("threat_id"),
                                      t.get("threat_display_id"), a.get("action_id"),
                                      a.get("node_id")))
        detail = {}
        if scope == "all" or prev in ("Blocked", "Not Blocked"):
            if t.get("threat_id") != listed_tid:
                listed_tid = t.get("threat_id")
                listed = list_action_details(client, sim_id, run_id, listed_tid)
            detail = listed.get((a.get("action_id"), a.get("node_id"))) or {}
            if not detail:
                try:
                    detail = client.get(f"/v1/simulations/{sim_id}/run/{run_id}/threats/"
                                        f"{t['threat_id']}/actions/{a['action_id']}",
                                        node_id=a.get("node_id"))
                except Exception as e:
                    errors.append((key, str(e)))
            if detail:
                hashes[key] = find_hashes(detail)
        mbr = detail.get("module_based_results") or {}
        procs = [p for p in (mbr.get("process_results") or []) if p.get("command")]
        mitre = (detail.get("frameworks") or {}).get("mitre") or {}
        tech_id = mitre.get("sub_technique_id") or mitre.get("technique_id") or ""
        tech = mitre.get("sub_technique") or mitre.get("technique") or ""
        refs = detail.get("references") or {}
        rows.append({
            "_key": key,
            "_aid": a.get("action_id"),                 # imza sorgusu internal id ile
            "_module": detail.get("attack_module", ""),
            "_module_id": detail.get("attack_module_id"),
            "_category": detail.get("category") or "",
            "_files": mbr.get("file_details") or [],
            "_protocols": [(str(p.get("protocol") or "").upper(), _prevention(p.get("prevention")))
                           for p in (detail.get("protocol_based_result") or [])],
            "_vt": next((x.get("link") for x in (refs.get("virus_total_reference") or [])
                         if x.get("link")), ""),
            "_cves": detail.get("cves") or [],
            "_owasp": detail.get("owasp") or "",
            "_cwe": (refs.get("cwe_reference") or {}).get("name") or "",
            "_sources": detail.get("sources") or [],
            "_user": detail.get("executed_user", ""),
            "_processes": [{"name": p.get("name") or f"Process {n}",
                            "command": p.get("command", ""),
                            "log": p.get("log_content") or ""}
                           for n, p in enumerate(procs, 1)],
            "threatId": str(t.get("threat_display_id") or t.get("threat_id") or ""),
            "threatName": t.get("threat_name", ""), "threatSeverity": t.get("severity", ""),
            "actionId": str(a.get("action_display_id") or a.get("action_id") or ""),
            "actionName": a.get("action_name", ""),
            "actionDescription": detail.get("description", ""),
            "actionPreventionResult": prev,
            "actionPayload": " ".join(f'{p.get("name") or "Process"}: {p["command"]}'
                                      for p in procs),
            "actionPayloadOutputTabLink": "",
            "actionMitreTactic": " - ".join(x for x in (mitre.get("tactic_id"),
                                                        mitre.get("tactic")) if x),
            "actionMitreTechnique": " - ".join(x for x in (tech_id, tech) if x),
            "attackStartedTimeUTC": fmt_utc(detail.get("started_at") or t.get("started_at")),
            "agentName": agent,
        })
        if progress:
            progress(i, len(todo), a.get("action_name", ""))
    return rows, hashes, errors, sim


# --------------------------------------------------------------------------- #
# Attack modulleri
# --------------------------------------------------------------------------- #
MODULE_TITLES = {1: "Network Infiltration", 2: "Windows Endpoint", 3: "Web Application",
                 4: "E-mail Infiltration", 5: "Data Exfiltration", 6: "Linux Endpoint",
                 7: "macOS Endpoint", 9: "URL Filtering", 10: "Kubernetes Endpoint"}
NETWORK_ID, WEB_ID, EMAIL_ID, URL_ID = 1, 3, 4, 9
SIG_MODULE_IDS = (NETWORK_ID, WEB_ID)          # vendor imzasi olan moduller


def module_id(r):
    """Satirin attack_module_id'si; yoksa modul adindan cikarilir."""
    mid = r.get("_module_id")
    if mid:
        return int(mid)
    m = (r.get("_module") or "").lower()
    # Network Infiltration API'de "File Download" adiyla gelir.
    return (NETWORK_ID if m in ("file download", "network infiltration") else
            WEB_ID if "web" in m else EMAIL_ID if "mail" in m else URL_ID if "url" in m else 0)


def is_sig_module(r):
    return module_id(r) in SIG_MODULE_IDS


def list_devices(client):
    """Tenant'taki vendor cihazlari: [(id, ad)], ada gore sirali."""
    d = client.get("/v2/mitigation/devices")
    if isinstance(d, dict):
        d = d.get("devices") or []
    return sorted(((x.get("id") or x.get("device_id"), x.get("device_name", "")) for x in d),
                  key=lambda x: x[1].lower())


def detect_modules(client, sim_id):
    """Simulasyonun son run'indaki attack modulleri: {id: API'deki ad}.
    Simulasyon/run detayinda modul bilgisi olmadigi icin ilk sayfadaki ilk, ortadaki
    ve son threat'in aksiyonlarina bakilir."""
    run = pick_run(client.get(f"/v1/simulations/{sim_id}"))
    if not run:
        return {}
    th = client.get(f"/v1/simulations/{sim_id}/run/{run['id']}/threats",
                    limit=50, offset=0).get("threats") or []
    sample = {t["threat_id"] for t in th[:1] + th[len(th) // 2:len(th) // 2 + 1] + th[-1:]}
    mods = {}
    for tid in sample:
        for x in list_action_details(client, sim_id, run["id"], tid).values():
            if x.get("attack_module_id") or x.get("attack_module"):
                mods[module_id({"_module_id": x.get("attack_module_id"),
                                "_module": x.get("attack_module")})] = x.get("attack_module")
    return mods


# --------------------------------------------------------------------------- #
# Vendor imzalari (Network Infiltration, Web Application)
# --------------------------------------------------------------------------- #
SIG_BATCH = 10                 # action_ids parametresi en fazla 10 id alir
SIG_CACHE_DAYS = 7


def _load_sig_cache(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    oldest = time.time() - SIG_CACHE_DAYS * 86400
    return {k: v for k, v in d.items() if v.get("t", 0) >= oldest}


def _save_sig_cache(path, cache):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False)
    except OSError:
        pass


def is_bot_block(err):
    """Imza servisi yogun istekte HTML 'Human Verification' sayfasi (HTTP 405) doner;
    hemen tekrar denemek ise yaramaz."""
    return "Human Verification" in err or "HTTP 405" in err


def sig_blocked(errors):
    return any(is_bot_block(e) for _, e in errors or [])


def fetch_signatures(client, rows, devices, progress=None, cache_path=None):
    """Not Blocked aksiyonlarin cihaz bazinda imzalari.
    Donus: ({(cihaz_id, action_id): [imza] | [] (imza yok) | None (sorgulanamadi)}, hatalar)

    Yanitta imzanin hangi aksiyona ait oldugu yazmaz. Aksiyonlar 10'lu gruplar halinde
    sorulur; bos donen grubun hicbir aksiyonunda imza yoktur, dolu donen grup aksiyon
    aksiyon tekrar sorulur. Bot korumasina takilinca sorgu durur.
    cache_path verilirse basarili sonuclar SIG_CACHE_DAYS gun saklanir."""
    action_ids = sorted({r["_aid"] for r in rows if is_sig_module(r) and r.get("_aid")
                         and r["actionPreventionResult"] == "Not Blocked"})
    cache = _load_sig_cache(cache_path) if cache_path else {}
    sigs, errors, todo = {}, [], {}
    for dev, _ in devices:
        for aid in action_ids:
            hit = cache.get(f"{dev}:{aid}")
            if hit is not None:
                sigs[(dev, aid)] = hit["s"]
            else:
                todo.setdefault(dev, []).append(aid)
    total = sum((len(v) + SIG_BATCH - 1) // SIG_BATCH for v in todo.values())
    blocked = False

    def ask(dev, aids):
        nonlocal blocked
        if blocked:
            return None
        try:
            return client.get(f"/v1/mitigation/devices/{dev}/signatures",
                              action_ids=",".join(map(str, aids))) or []
        except Exception as e:
            errors.append(((dev, aids), str(e)))
            blocked = blocked or is_bot_block(str(e))
            return None

    done = 0
    for dev, name in devices:
        ids = todo.get(dev, [])
        for i in range(0, len(ids), SIG_BATCH):
            chunk = ids[i:i + SIG_BATCH]
            got = ask(dev, chunk)
            if got is not None and (not got or len(chunk) == 1):
                for aid in chunk:
                    sigs[(dev, aid)] = got
            else:
                for aid in chunk:
                    sigs[(dev, aid)] = ask(dev, [aid])
            done += 1
            if progress:
                progress(done, total, name)

    if cache_path:
        now = time.time()
        for (dev, aid), v in sigs.items():
            if v is not None and f"{dev}:{aid}" not in cache:
                cache[f"{dev}:{aid}"] = {"t": now, "s": v}
        _save_sig_cache(cache_path, cache)
    return sigs, errors


ADVICE_CASE = "imza yok → üreticiye case açılıp signature güncellenmesi talep edilmeli."
ADVICE_CFG = ("imza mevcut ama engellenmedi → imzanın aktif ve block modunda olduğu, "
              "ilgili policy'nin bu trafiğe uygulandığı kontrol edilmeli.")
PAGE_WIDTHS = {"Sonuç": 13, "Threat ID": 9, "Threat": 36, "Severity": 9, "Action ID": 10,
               "Aksiyon": 44, "Protokol Sonuçları": 20, "Dosya Adı": 34, "SHA256": 66,
               "MD5": 34, "SHA1": 42, "Öneri": 60, "VirusTotal": 16, "Başlangıç (UTC)": 20,
               "OWASP": 22, "CWE": 10, "CVE": 16, "Açıklama": 60, "Kaynak": 40,
               "Kategori": 24, "Ek / Dosya Adı": 34, "URL": 50, "Domain": 30}


def _protocol_text(protocols):
    return "\n".join(f"{p}: {v}" if p else v for p, v in protocols)


def sig_records(rows, sigs, devices, devices_selected, mod_id):
    """Network Infiltration / Web Application sayfasi.
    Her calismis aksiyon bir satir; cihaz basina imza kolonu ve oneri.
    devices_selected=False ise musteri cihaz secmemistir: yalnizca imzasi bulunan
    vendor'lar kolon olur ve oneri buna gore yazilir."""
    web = mod_id == WEB_ID
    acts = [r for r in rows if module_id(r) == mod_id and executed(r)]
    if not devices_selected:
        devices = [d for d in devices if any(sigs.get((d[0], r["_aid"])) for r in acts)]
    dev_cols = [f"{name} İmzası" for _, name in devices]
    detail_cols = (["OWASP", "CWE", "CVE", "Açıklama", "Protokol Sonuçları"] if web else
                   ["Protokol Sonuçları", "Dosya Adı", "SHA256", "MD5", "SHA1"])
    headers = (["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon"] +
               detail_cols + dev_cols +
               ["Öneri", "Kaynak" if web else "VirusTotal", "Başlangıç (UTC)"])

    recs, st = [], collections.Counter()
    for r in acts:
        res = r["actionPreventionResult"]
        have, missing, unknown, rec = [], [], [], {}
        for (dev, name), col in zip(devices, dev_cols):
            if res == "Blocked":                    # engellenenler icin imza sorulmaz
                rec[col] = "—"
                continue
            got = sigs.get((dev, r["_aid"]))
            if got is None:
                unknown.append(name)
                rec[col] = "Sorgulanamadı"
            elif got:
                have.append(name)
                rec[col] = "\n".join(f'{x.get("signature_id", "")} - {x.get("name", "")}'
                                     for x in got)
            else:
                missing.append(name)
                rec[col] = "İMZA YOK"
        prot = r.get("_protocols") or []
        nosig = bool(missing) if devices_selected else not have

        if res == "Blocked":
            advice = "Engellendi."
        else:
            parts = []
            if not devices and devices_selected:
                parts.append("Güvenlik cihazı seçilmedi / imza bilgisi alınamadı.")
            elif devices_selected:
                if missing:
                    parts.append(f'{", ".join(missing)}: {ADVICE_CASE}')
                if have:
                    parts.append(f'{", ".join(have)}: {ADVICE_CFG}')
            elif have:
                parts.append(f'İmzası olan vendor: {", ".join(have)}. Kullanılan cihaz '
                             f'bunlardan biriyse {ADVICE_CFG} Değilse üreticiye case '
                             f'açılıp signature güncellenmesi talep edilmeli.')
            else:
                parts.append("Hiçbir vendor'da imza yok → kullanılan güvenlik cihazının "
                             "üreticisine case açılıp signature güncellenmesi talep edilmeli.")
            if unknown:
                parts.append(f'{", ".join(unknown)}: imza bilgisi alınamadı.')
            nb = [p for p, v in prot if v == "Not Blocked"]
            bl = [p for p, v in prot if v == "Blocked"]
            if nb and bl:
                ssl = "HTTPS" in nb and "HTTP" in bl
                parts.append(f'{"/".join(nb)} üzerinden engellenmedi ({"/".join(bl)} engellendi)'
                             + (" → SSL/TLS inspection kontrol edilmeli." if ssl else "."))
            advice = "\n".join(parts)
            st["nb"] += 1
            st["unknown"] += bool(unknown)
            st["nosig"] += nosig
            st["sig_nb"] += bool(have)

        files = r.get("_files") or []
        rec.update({
            "Sonuç": res, "Threat ID": _int(r["threatId"]), "Threat": r["threatName"],
            "Severity": r.get("threatSeverity", ""), "Action ID": _int(r["actionId"]),
            "Aksiyon": r["actionName"],
            "Protokol Sonuçları": "\n".join(f"{p}: {v}" for p, v in prot),
            "Dosya Adı": _file_col(files, "name"), "SHA256": _file_col(files, "sha256"),
            "MD5": _file_col(files, "md5"), "SHA1": _file_col(files, "sha1"),
            "VirusTotal": r.get("_vt", ""), "OWASP": r.get("_owasp", ""),
            "CWE": r.get("_cwe", ""), "CVE": "\n".join(r.get("_cves") or []),
            "Açıklama": r.get("actionDescription", ""),
            "Kaynak": "\n".join(r.get("_sources") or []),
            "Öneri": advice, "Başlangıç (UTC)": r.get("attackStartedTimeUTC", ""),
            "_nosig": int(nosig and res == "Not Blocked"),
        })
        recs.append(rec)
    recs.sort(key=lambda x: (RESULT_ORDER.get(x["Sonuç"], 2), -x["_nosig"], str(x["Threat"]),
                             str(x["Aksiyon"])))

    stats = {k: st[k] for k in ("nb", "nosig", "sig_nb", "unknown")}
    summary = [("Not Blocked aksiyon", stats["nb"]),
               ("İmza yok → vendor'a case açılmalı", stats["nosig"]),
               ("İmza var ama engellenmedi → konfigürasyon", stats["sig_nb"]),
               ("Seçili cihazlar" if devices_selected else "İmzası bulunan vendor'lar",
                ", ".join(n for _, n in devices) or "-")]
    if stats["unknown"]:
        summary.append(("İmza bilgisi alınamadı (tekrar deneyin)", stats["unknown"]))
    title = MODULE_TITLES[mod_id]
    return {"title": title, "heading": f"{title.upper()} (Vendor imzaları)",
            "headers": headers, "recs": recs, "link": None if web else "VirusTotal",
            "wrap": {"Threat", "Aksiyon", "Protokol Sonuçları", "Dosya Adı", "SHA256", "MD5",
                     "SHA1", "Öneri", "Açıklama", "Kaynak", "CVE"} | set(dev_cols),
            "stats": stats, "summary": summary}


# --------------------------------------------------------------------------- #
# E-mail Infiltration, URL Filtering
# --------------------------------------------------------------------------- #
def _base_rec(r):
    return {"Sonuç": r["actionPreventionResult"], "Threat ID": _int(r["threatId"]),
            "Threat": r["threatName"], "Severity": r.get("threatSeverity", ""),
            "Action ID": _int(r["actionId"]), "Aksiyon": r["actionName"],
            "Protokol Sonuçları": _protocol_text(r.get("_protocols") or []),
            "VirusTotal": r.get("_vt", ""), "Başlangıç (UTC)": r.get("attackStartedTimeUTC", "")}


def _sorted(recs):
    return sorted(recs, key=lambda x: (RESULT_ORDER.get(x["Sonuç"], 2), str(x["Threat"]),
                                       str(x["Aksiyon"])))


def email_records(rows):
    """E-mail Infiltration: zararli ek (Malicious Code) ya da exploit iceren e-posta
    (Vulnerability Exploitation). Alanlar Network Infiltration ile ayni yapidadir."""
    recs, nb = [], 0
    for r in rows:
        if module_id(r) != EMAIL_ID or not executed(r):
            continue
        files = r.get("_files") or []
        exts = sorted({os.path.splitext(f.get("name") or "")[1].lower()
                       for f in files if os.path.splitext(f.get("name") or "")[1]})
        cves = r.get("_cves") or []
        if r["actionPreventionResult"] == "Blocked":
            advice = "Engellendi."
        else:
            nb += 1
            parts = ["E-posta güvenlik geçidinden (SEG) geçti → AV / sandbox politikası "
                     "kontrol edilmeli."]
            if exts:
                parts.append(f'Ek tipi ({", ".join(exts)}) iş ihtiyacı yoksa SEG\'de '
                             f'engellenmeli.')
            if files:
                parts.append("Hash'ler SEG / EDR blok listesine IOC olarak eklenmeli.")
            if cves or "exploit" in (r.get("_category") or "").lower():
                parts.append("Exploit içeriyor" + (f' ({", ".join(cves)})' if cves else "")
                             + " → istemci yaması ve SEG exploit/URL rewrite korumaları "
                               "kontrol edilmeli.")
            parts.append("Gerekirse SEG üreticisine case açılıp tespit güncellemesi talep edilmeli.")
            advice = "\n".join(parts)
        recs.append({**_base_rec(r), "Kategori": r.get("_category", ""),
                     "Ek / Dosya Adı": _file_col(files, "name"),
                     "SHA256": _file_col(files, "sha256"), "MD5": _file_col(files, "md5"),
                     "SHA1": _file_col(files, "sha1"), "CVE": "\n".join(cves),
                     "Öneri": advice})
    headers = ["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon", "Kategori",
               "Ek / Dosya Adı", "SHA256", "MD5", "SHA1", "CVE", "Protokol Sonuçları",
               "Öneri", "VirusTotal", "Başlangıç (UTC)"]
    return {"title": MODULE_TITLES[EMAIL_ID], "heading": "E-MAIL INFILTRATION",
            "headers": headers, "link": "VirusTotal", "recs": _sorted(recs),
            "wrap": {"Threat", "Aksiyon", "Ek / Dosya Adı", "SHA256", "MD5", "SHA1", "CVE",
                     "Protokol Sonuçları", "Öneri"},
            "stats": {"nb": nb}, "summary": [("Not Blocked aksiyon", nb)]}


def url_records(rows):
    """URL Filtering: aksiyon adi URL'nin kendisi, threat adi URL kategorisidir."""
    recs, cats = [], collections.Counter()
    for r in rows:
        if module_id(r) != URL_ID or not executed(r):
            continue
        url, cat = r["actionName"], r["threatName"]
        try:
            domain = urlsplit(url if "://" in url else "http://" + url).hostname or ""
        except ValueError:
            domain = ""
        if r["actionPreventionResult"] == "Blocked":
            advice = "Engellendi."
        else:
            cats[cat] += 1
            advice = (f"'{cat}' kategorisindeki URL engellenmedi → proxy / NGFW URL filtreleme "
                      f"politikasında bu kategorinin block olduğu ve SSL inspection'ın açık "
                      f"olduğu kontrol edilmeli. Politika doğruysa URL vendor'da yanlış / "
                      f"eksik kategorize edilmiş → vendor'a yeniden kategorizasyon talebi "
                      f"açılmalı; bu arada domain manuel blok listesine eklenebilir.")
        recs.append({**_base_rec(r), "Kategori": cat, "URL": url, "Domain": domain,
                     "Öneri": advice})
    headers = ["Sonuç", "Threat ID", "Kategori", "Severity", "Action ID", "URL", "Domain",
               "Protokol Sonuçları", "Öneri", "VirusTotal", "Başlangıç (UTC)"]
    nb = sum(cats.values())
    summary = [("Not Blocked URL", nb)] + [(f"  {c}", n) for c, n in cats.most_common(10)]
    return {"title": MODULE_TITLES[URL_ID], "heading": "URL FILTERING",
            "headers": headers, "link": "VirusTotal", "recs": _sorted(recs),
            "wrap": {"URL", "Öneri"}, "stats": {"nb": nb}, "summary": summary}


# --------------------------------------------------------------------------- #
# Zararli dosyalar, aksiyonlar, process'ler
# --------------------------------------------------------------------------- #
def build(rows, hashes=None):
    """Payload'lardaki dosya adlari ve API hash'leri dosya bazinda birlestirilir.
    Donus: ({dosya_adi: bilgi}, {atlanan_yerlesik_dosya: adet})"""
    files = collections.OrderedDict()
    builtin_skipped = collections.Counter()

    def slot(key):
        return files.setdefault(key, {
            "name": key, "paths": collections.OrderedDict(), "prev": collections.Counter(),
            "threats": collections.OrderedDict(), "actions": collections.OrderedDict(),
            "mitre": collections.OrderedDict(), "cmd": "", "cmd_prev": "",
            "link": "", "sha256": set(), "sha1": set(), "md5": set(), "masq": False})

    def rank(prev, unknown):
        return PREV_ORDER.index(prev) if prev in PREV_ORDER else unknown

    for r in rows:
        prev = r["actionPreventionResult"] or "N/A"
        m = LINK_RE.search(r["actionPayloadOutputTabLink"])
        lkey = m.groups() if m else r.get("_key")
        threat = f'{r["threatId"]} - {r["threatName"]}'
        action = f'{r["actionId"]} - {r["actionName"]}'
        seen = set()
        for proc in split_processes(r["actionPayload"]):
            for path, base in extract_files(proc):
                k = base.lower()
                if k in BUILTIN and not SUSPICIOUS_DIR_RE.search(path.replace("/", "\\")):
                    builtin_skipped[k] += 1
                    continue
                f = slot(k)
                f["masq"] |= k in BUILTIN
                if path != base:
                    f["paths"][path] = None
                f["threats"][threat] = None
                f["actions"][action] = None
                if r.get("actionMitreTechnique"):
                    f["mitre"][r["actionMitreTechnique"]] = None
                if k not in seen:
                    f["prev"][prev] += 1
                    seen.add(k)
                # ornek komut ve link en kritik sonuclu aksiyondan alinir
                if rank(prev, 9) < rank(f["cmd_prev"], 10):
                    f["cmd"], f["cmd_prev"] = proc, prev
                    f["link"] = r["actionPayloadOutputTabLink"]
        for h in (hashes or {}).get(lkey, []) if lkey else []:
            k = (h.get("name") or "").split("\\")[-1].split("/")[-1].lower() or \
                f'(isimsiz) action {r["actionId"]}'
            f = slot(k)
            for t in ("sha256", "sha1", "md5"):
                if h.get(t):
                    f[t].add(h[t].lower())
            f["threats"][threat] = None
            f["actions"][action] = None
            if not f["prev"]:
                f["prev"][prev] += 1
            if not f["link"]:
                f["link"], f["cmd_prev"] = r["actionPayloadOutputTabLink"], prev
    return files, builtin_skipped


FILE_HEADERS = ["Sonuç", "Dosya Adı", "Uzantı", "Tür", "Masquerade",
                "Not Blocked Aksiyon", "Blocked Aksiyon", "Görülen Yollar",
                "SHA256", "SHA1", "MD5", "Threat Sayısı", "Threatler", "Aksiyonlar",
                "MITRE Teknikleri", "Örnek Komut", "Picus Linki"]
TYPE_TR = {"Calistirilabilir": "Çalıştırılabilir", "Script": "Script",
           "Dokuman/Arsiv/Kisayol": "Doküman / Arşiv / Kısayol",
           "Artefakt (not/cikti/dump)": "Artefakt (not / çıktı / dump)"}


def file_records(files):
    recs = []
    for f in files.values():
        ext = f["name"].rsplit(".", 1)[1] if "." in f["name"] else ""
        p = f["prev"]
        status = ("Not Blocked" if p.get("Not Blocked") else
                  "Blocked" if p.get("Blocked") else "Çalışmadı")
        recs.append({
            "Sonuç": status, "Dosya Adı": f["name"], "Uzantı": ext,
            "Tür": TYPE_TR.get(EXT2TYPE.get(ext, ""), "Diğer"),
            "Masquerade": "Evet" if f["masq"] else "",
            "Not Blocked Aksiyon": p.get("Not Blocked", 0),
            "Blocked Aksiyon": p.get("Blocked", 0),
            "Görülen Yollar": " | ".join(list(f["paths"])[:10]),
            "SHA256": "\n".join(sorted(f["sha256"])), "SHA1": "\n".join(sorted(f["sha1"])),
            "MD5": "\n".join(sorted(f["md5"])),
            "Threat Sayısı": len(f["threats"]), "Threatler": " | ".join(f["threats"]),
            "Aksiyonlar": " | ".join(f["actions"]), "MITRE Teknikleri": " | ".join(f["mitre"]),
            "Örnek Komut": f["cmd"], "Picus Linki": f["link"],
        })
    type_rank = {t: i for i, t in enumerate(TYPE_TR.values())}
    recs.sort(key=lambda r: (RESULT_ORDER.get(r["Sonuç"], 2), r["Masquerade"] != "Evet",
                             type_rank.get(r["Tür"], 9), -r["Not Blocked Aksiyon"],
                             -r["Blocked Aksiyon"], r["Dosya Adı"]))
    return recs


ACTION_HEADERS = ["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon",
                  "Açıklama", "MITRE Taktik", "MITRE Teknik", "Payload (Komutlar)",
                  "İlgili Dosyalar", "Başlangıç (UTC)", "Picus Linki"]


def action_records(rows):
    recs = []
    for r in rows:
        prev = r["actionPreventionResult"] or "N/A"
        procs = split_processes(r["actionPayload"])
        names = []
        for p in procs:
            for _, base in extract_files(p):
                if base.lower() not in names:
                    names.append(base.lower())
        recs.append({
            "Sonuç": prev if prev in ("Not Blocked", "Blocked") else "Çalışmadı",
            "Threat ID": _int(r["threatId"]), "Threat": r["threatName"],
            "Severity": r.get("threatSeverity", ""), "Action ID": _int(r["actionId"]),
            "Aksiyon": r["actionName"], "Açıklama": r.get("actionDescription", ""),
            "MITRE Taktik": r.get("actionMitreTactic", ""),
            "MITRE Teknik": r.get("actionMitreTechnique", ""),
            "Payload (Komutlar)": "\n".join(f"[{i}] {p}" for i, p in enumerate(procs, 1)),
            "İlgili Dosyalar": "\n".join(names),
            "Başlangıç (UTC)": r.get("attackStartedTimeUTC", ""),
            "Picus Linki": r["actionPayloadOutputTabLink"],
        })
    recs.sort(key=lambda x: (RESULT_ORDER.get(x["Sonuç"], 2), str(x["Threat"]),
                             x["Başlangıç (UTC)"]))
    return recs


PROCESS_HEADERS = ["Sonuç", "Platform", "Threat ID", "Threat", "Action ID", "Aksiyon",
                   "Process", "Komut", "Çıktı", "MITRE Teknik", "Kullanıcı",
                   "Başlangıç (UTC)"]
LOG_MAX = 3000


def platform_of(module):
    m = (module or "").lower()
    return "Linux" if "linux" in m else "macOS" if ("mac" in m or "darwin" in m) \
        else "Windows"


def process_records(rows):
    """Endpoint aksiyonlarinin process'leri. Prevention sonucu API'de aksiyon bazinda
    oldugundan her process aksiyonun sonucunu tasir."""
    recs = []
    for r in rows:
        prev = r["actionPreventionResult"] or "N/A"
        if prev not in ("Not Blocked", "Blocked"):
            continue
        if "_processes" in r:
            if "endpoint" not in (r.get("_module") or "").lower():
                continue
            procs, plat = r["_processes"], platform_of(r["_module"])
        else:                       # CSV'de process ayrimi ve platform bilgisi yok
            procs = [{"name": f"Process {i}", "command": p, "log": ""}
                     for i, p in enumerate(split_processes(r["actionPayload"]), 1)]
            plat = ""
        for i, p in enumerate(procs, 1):
            if not (p.get("command") or "").strip():
                continue
            log = (p.get("log") or "").strip()
            if len(log) > LOG_MAX:
                log = log[:LOG_MAX] + "\n...[kısaltıldı]"
            recs.append({
                "Sonuç": prev, "Platform": plat, "Threat ID": _int(r["threatId"]),
                "Threat": r["threatName"], "Action ID": _int(r["actionId"]),
                "Aksiyon": r["actionName"], "Process": p.get("name") or f"Process {i}",
                "Komut": p["command"].strip(), "Çıktı": log,
                "MITRE Teknik": r.get("actionMitreTechnique", ""),
                "Kullanıcı": r.get("_user", ""),
                "Başlangıç (UTC)": r.get("attackStartedTimeUTC", ""), "_i": i,
            })
    recs.sort(key=lambda x: (RESULT_ORDER.get(x["Sonuç"], 2), x["Platform"], str(x["Threat"]),
                             str(x["Aksiyon"]), x["_i"]))
    return recs


# --------------------------------------------------------------------------- #
# Komutlarin notr saklanmasi
#
# Komut ve arac ciktilari (mimikatz, lsass dump...) xlsx icinde duz metin olarak
# durursa AV/EDR dosyayi zararli sayip siler. Bu kolonlarin metni, harflerin arasina
# U+200B (zero-width space) konarak gizli bir "(kaynak)" kolonuna yazilir. Gorunen
# hucre =SUBSTITUTE(kaynak,"<U+200B>","") formuludur: Excel'de temiz komut gorunur
# ve kopyalanabilir, diskte ise imza olusmaz.
# UNICHAR(8203) yerine karakterin kendisi kullanilir; UNICHAR dosyada _xlfn. oneki
# ister, aksi halde #NAME? verir.
# --------------------------------------------------------------------------- #
ZW = "\u200b"
NEUTRAL_COLS = {"Komut", "Çıktı", "Payload (Komutlar)", "Örnek Komut", "URL", "Domain"}
NEUTRAL_MAX = 16000          # notr metin iki kat uzar; Excel hucre siniri 32767


def notrle(text):
    return ZW.join(text)


def csv_safe(v, excel_safe):
    v = "" if v is None else str(v)
    if excel_safe and v[:1] in ("=", "+", "@"):
        return "'" + v                         # CSV formula injection
    return v


def write_csv(recs, out, delimiter, excel_safe):
    """Zararlilar listesinin CSV'si. CSV'de formul olmadigi icin komut kolonlari notr
    kalir; temiz kopya icin Excel raporu kullanilmalidir."""
    with open(out, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=delimiter)
        w.writerow(FILE_HEADERS)
        for r in recs:
            w.writerow([(notrle if h in NEUTRAL_COLS else str)(
                csv_safe(r[h], excel_safe).replace("\n", " | ")) for h in FILE_HEADERS])


def _inject_cached(xlsx_bytes, cache):
    """openpyxl formul hucrelerine hesaplanmis deger yazmaz. Notr metni <v> olarak
    ekler; Korumali Gorunum ve onizlemede (hesap yapilmayan yerlerde) de okunur."""
    src, dst = zipfile.ZipFile(io.BytesIO(xlsx_bytes)), io.BytesIO()
    cell_re = re.compile(r'<c r="([A-Z]+\d+)"([^>]*)><f>([^<]*)</f><v\s*/>(?:</v>)?</c>'
                         r'|<c r="([A-Z]+\d+)"([^>]*)><f>([^<]*)</f><v></v></c>')

    def fill(sheet_cache):
        def sub(m):
            ref, attrs, f = m.group(1, 2, 3) if m.group(1) else m.group(4, 5, 6)
            if ref not in sheet_cache:
                return m.group(0)
            return (f'<c r="{ref}"{attrs} t="str"><f>{f}</f>'
                    f'<v>{escape(sheet_cache[ref])}</v></c>')
        return sub

    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for item in src.infolist():
            data = src.read(item.filename)
            m = re.fullmatch(r"xl/worksheets/sheet(\d+)\.xml", item.filename)
            if m and int(m.group(1)) in cache:
                data = cell_re.sub(fill(cache[int(m.group(1))]),
                                   data.decode("utf-8")).encode("utf-8")
            z.writestr(item, data)
    return dst.getvalue()


def save_workbook(wb, out, password, cache=None):
    """Dosyayi bellekte hazirlayip diske tek seferde yazar. Parola verilirse Excel'in
    'Parola ile Koru' (Agile AES) sifrelemesi uygulanir."""
    buf = io.BytesIO()
    wb.save(buf)
    data = _inject_cached(buf.getvalue(), cache) if cache else buf.getvalue()
    if password:
        try:
            from msoffcrypto.format.ooxml import OOXMLFile
        except ImportError:
            raise RuntimeError("Excel sifrelemek icin 'msoffcrypto-tool' gerekli:\n"
                               "  pip install msoffcrypto-tool")
        enc = io.BytesIO()
        OOXMLFile(io.BytesIO(data)).encrypt(password, enc)
        data = enc.getvalue()
    with open(out, "wb") as fh:
        fh.write(data)


def write_xlsx(file_recs, act_recs, meta, out, proc_recs=None, password=EXCEL_PASSWORD,
               pages=()):
    from openpyxl import Workbook
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    FONT = "Arial"
    COLORS = {"Not Blocked": ("FFC7CE", "9C0006"), "Blocked": ("C6EFCE", "006100")}
    thin = Side(style="thin", color="D9D9D9")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    head_fill = PatternFill("solid", start_color="1F3864")
    cached = {}                                 # sayfa no -> {hucre: notr metin}

    def sheet(ws, headers, widths, recs, wrap, link_col, link_text="Picus'ta aç"):
        # notr kolonlarin kaynaklari, gorunen kolonlarin sagindaki gizli kolonlarda
        hidden = {h: len(headers) + k for k, h in
                  enumerate((h for h in headers if h in NEUTRAL_COLS), 1)}
        sc = cached.setdefault(wb.worksheets.index(ws) + 1, {})
        for h, ci in hidden.items():
            ws.cell(row=1, column=ci, value=f"{h} (kaynak)")
            ws.column_dimensions[get_column_letter(ci)].hidden = True
        for i, (h, wd) in enumerate(zip(headers, widths), 1):
            c = ws.cell(row=1, column=i, value=h)
            c.font = Font(name=FONT, size=10, bold=True, color="FFFFFF")
            c.fill, c.border = head_fill, border
            c.alignment = Alignment(vertical="center", wrap_text=True)
            ws.column_dimensions[get_column_letter(i)].width = wd
        ws.row_dimensions[1].height = 30
        for ri, rec in enumerate(recs, 2):
            res = rec["Sonuç"]
            fill = PatternFill("solid", start_color=COLORS[res][0]) if res in COLORS else None
            for ci, h in enumerate(headers, 1):
                v = rec[h]
                limit = NEUTRAL_MAX if h in hidden else 32000
                if isinstance(v, str):
                    v = ILLEGAL_CHARACTERS_RE.sub("", v)
                    if len(v) > limit:
                        v = v[:limit] + "\n...[KESİLDİ]"
                if h in hidden and v:
                    src = ws.cell(row=ri, column=hidden[h], value=notrle(v))
                    src.data_type = "s"
                    c = ws.cell(row=ri, column=ci,
                                value=f'=SUBSTITUTE({src.coordinate},"{ZW}","")')
                    sc[c.coordinate] = src.value
                else:
                    c = ws.cell(row=ri, column=ci, value=v if v != "" else None)
                    if isinstance(v, str):
                        c.data_type = "s"       # "=" ile baslayan metin formul olmasin
                c.border = border
                c.alignment = Alignment(vertical="top", wrap_text=h in wrap)
                if fill:
                    c.fill = fill
                c.font = Font(name=FONT, size=10,
                              color=COLORS[res][1] if res in COLORS else "808080",
                              bold=(ci == 1 and res in COLORS))
                if v == "İMZA YOK":
                    c.font = Font(name=FONT, size=10, bold=True, color="C00000")
                if h == link_col and isinstance(v, str) and v.startswith("http"):
                    c.hyperlink = v
                    c.value = link_text
                    c.font = Font(name=FONT, size=10, underline="single", color="0563C1")
        ws.freeze_panes = "C2"
        # gizli kolonlar da filtre araliginda; siralamada satirla birlikte tasinirlar
        last = len(headers) + len(hidden)
        ws.auto_filter.ref = f"A1:{get_column_letter(last)}{max(len(recs), 1) + 1}"

    wb = Workbook()
    ws_sum = wb.active
    ws_sum.title = "Özet"
    proc_recs = proc_recs or []
    sheet(wb.create_sheet("Execution Details"), PROCESS_HEADERS,
          [13, 10, 9, 38, 9, 45, 11, 80, 60, 32, 22, 20],
          proc_recs, {"Threat", "Aksiyon", "Komut", "Çıktı"}, None)
    for pg in pages:
        sheet(wb.create_sheet(pg["title"]), pg["headers"],
              [PAGE_WIDTHS.get(h, 34) for h in pg["headers"]],
              pg["recs"], pg["wrap"], pg["link"], "VirusTotal'da aç")
    sheet(wb.create_sheet("Zararlılar"), FILE_HEADERS,
          [13, 32, 8, 20, 12, 11, 11, 55, 66, 42, 34, 9, 45, 55, 38, 70, 13],
          file_recs, {"SHA256", "SHA1", "MD5", "Örnek Komut"}, "Picus Linki")
    sheet(wb.create_sheet("Aksiyonlar"), ACTION_HEADERS,
          [13, 9, 38, 9, 9, 45, 50, 24, 30, 80, 28, 20, 13],
          act_recs, {"Aksiyon", "Payload (Komutlar)", "İlgili Dosyalar"}, "Picus Linki")

    nf, na, np_ = len(file_recs) + 1, len(act_recs) + 1, len(proc_recs) + 1
    ws_sum.column_dimensions["A"].width = 44
    ws_sum.column_dimensions["B"].width = 48
    ws_sum["A1"] = "Picus Simülasyon Sonuçları"
    ws_sum["A1"].font = Font(name=FONT, size=14, bold=True, color="1F3864")
    first = 3
    lines = [
        ("Simülasyon / Run", meta.get("run", "")),
        ("Agent", meta.get("agent", "")),
        ("Kaynak dosya", meta.get("source", "")),
        (None, None),
        ("AKSİYONLAR", None),
    ]
    nb_row = first + len(lines)
    lines += [
        ("Not Blocked", f'=COUNTIF(Aksiyonlar!A2:A{na},"Not Blocked")'),
        ("Blocked", f'=COUNTIF(Aksiyonlar!A2:A{na},"Blocked")'),
        ("Prevention oranı", f"=IFERROR(B{nb_row + 1}/(B{nb_row}+B{nb_row + 1}),0)"),
        (None, None),
        ("ZARARLI DOSYALAR", None),
        ("Not Blocked aksiyonda görülen", f'=COUNTIF(Zararlılar!A2:A{nf},"Not Blocked")'),
        ("Yalnızca Blocked aksiyonda görülen", f'=COUNTIF(Zararlılar!A2:A{nf},"Blocked")'),
        ("Masquerade (sistem adı, sistem dışı yol)",
         f'=COUNTIF(Zararlılar!E2:E{nf},"Evet")'),
        (None, None),
        ("ENDPOINT PROCESS'LERİ (Execution Details)", None),
        ("Not Blocked aksiyonun process'i",
         f"=COUNTIF('Execution Details'!A2:A{np_},\"Not Blocked\")"),
        ("Blocked aksiyonun process'i",
         f"=COUNTIF('Execution Details'!A2:A{np_},\"Blocked\")"),
        (None, None),
        ("RENK KODU", None),
        ("Not Blocked", "Saldırı engellenmedi - EDR aksiyonu gerekli"),
        ("Blocked", "Saldırı engellendi"),
        (None, None),
        ("KOMUTLAR HAKKINDA", None),
        ("Komut / Çıktı / Payload / URL kolonları",
         "AV/EDR'a takılmaması için dosyada nötr saklanır; Excel'de normal görünür ve kopyalanabilir."),
        ("Korumalı Görünüm'de",
         "Komutlar araya görünmez karakter girmiş halde gelir; temiz kopya için 'Düzenlemeyi Etkinleştir'."),
        ("Kaydetme", "Dosyayı Excel'de kaydetmeyin: komutlar düz metin yazılır, AV/EDR dosyayı silebilir."),
    ]
    for pg in pages:
        lines += [(None, None), (pg["heading"], None)] + list(pg["summary"])
    for row, (k, v) in enumerate(lines, first):
        if k is None:
            continue
        a, b = ws_sum.cell(row=row, column=1, value=k), ws_sum.cell(row=row, column=2, value=v)
        a.font = Font(name=FONT, size=10, bold=True,
                      color="1F3864" if v is None else "000000")
        b.font = Font(name=FONT, size=10)
        b.alignment = Alignment(horizontal="left")
        if k == "Prevention oranı":
            b.number_format = "0.0%"
        if k in COLORS:
            for c in (a, b):
                c.fill = PatternFill("solid", start_color=COLORS[k][0])
                c.font = Font(name=FONT, size=10, bold=(c is a), color=COLORS[k][1])
    wb.calculation.fullCalcOnLoad = True        # SUBSTITUTE formulleri acilista hesaplansin
    save_workbook(wb, out, password, cached)


# --------------------------------------------------------------------------- #
def generate_report(rows, hashes, meta, out_xlsx, csv_out=False, delimiter=",",
                    excel_safe=True, password=EXCEL_PASSWORD, sigs=None, devices=None,
                    devices_selected=True):
    """Satirlardan Excel (istenirse CSV) raporu yazar ve ozet sayilari dondurur."""
    files, skipped = build(rows, hashes)
    frecs, arecs, precs = file_records(files), action_records(rows), process_records(rows)
    pages = [sig_records(rows, sigs or {}, devices or [], devices_selected, m)
             for m in SIG_MODULE_IDS] + [email_records(rows), url_records(rows)]
    pages = [pg for pg in pages if pg["recs"]]
    write_xlsx(frecs, arecs, meta, out_xlsx, precs, password=password, pages=pages)
    if csv_out:
        write_csv(frecs, os.path.splitext(out_xlsx)[0] + ".csv", delimiter, excel_safe)
    cf = collections.Counter(r["Sonuç"] for r in frecs)
    ca = collections.Counter(r["Sonuç"] for r in arecs)
    cp = collections.Counter(r["Sonuç"] for r in precs)
    return {"act_nb": ca["Not Blocked"], "act_b": ca["Blocked"],
            "proc": len(precs), "proc_nb": cp["Not Blocked"], "proc_b": cp["Blocked"],
            "file_nb": cf["Not Blocked"], "file_b": cf["Blocked"], "files": len(frecs),
            "masq": sum(1 for r in frecs if r["Masquerade"]),
            "hashed": sum(1 for r in frecs if r["SHA256"] or r["SHA1"] or r["MD5"]),
            "skipped": len(skipped),
            "pages": [{"title": pg["title"], "n": len(pg["recs"]), **pg["stats"]}
                      for pg in pages]}


def main():
    sys.path.insert(0, HERE)
    from picus_payload_export import load_env
    load_env()
    if len(sys.argv) == 1:
        from picus_gui import run_gui
        return run_gui()

    ap = argparse.ArgumentParser(description="Picus run CSV export'undan Excel raporu. "
                                             "Argumansiz calistirilirsa ekran acilir.")
    ap.add_argument("csv")
    ap.add_argument("--out", help="Cikti dosya adi (uzantisiz)")
    ap.add_argument("--csv-out", action="store_true", help="Excel'e ek olarak CSV de yaz")
    ap.add_argument("--delimiter", default=",", help='CSV ayiraci; Turkce Excel icin ";"')
    ap.add_argument("--no-excel-safe", action="store_true",
                    help="CSV'de = + @ ile baslayan hucrelere ' onekini ekleme")
    ap.add_argument("--enrich", action="store_true", help="Hash'leri Picus API'den al")
    ap.add_argument("--enrich-scope", choices=["all", "executed"], default="executed",
                    help="executed: yalnizca Blocked/Not Blocked aksiyonlar")
    ap.add_argument("--base-url", default=os.getenv("PICUS_BASE_URL") or PICUS_API_URL)
    ap.add_argument("--refresh-token", help="Picus API token")
    ap.add_argument("--password", default=EXCEL_PASSWORD, help="Excel acilis parolasi")
    ap.add_argument("--no-password", action="store_true",
                    help="EXCEL_PASSWORD tanimli olsa da sifresiz yaz")
    ap.add_argument("--ca-bundle")
    ap.add_argument("--max-rps", type=float, default=3.0)
    args = ap.parse_args()

    rows = load_rows(args.csv)
    sims = sorted({m.group(1, 2) for m in (LINK_RE.search(r["actionPayloadOutputTabLink"])
                                           for r in rows) if m})
    base = os.path.splitext(
        args.out or f"edr_zararli_listesi_run_{'_'.join(run for _, run in sims) or 'x'}")[0]
    args.out = base + ".xlsx"

    hashes = errors = None
    if args.enrich:
        hashes, errors = enrich(rows, args)

    meta = {"run": ", ".join(f"Simulation {s} / Run {run}" for s, run in sims),
            "agent": ", ".join(sorted({r.get("agentName", "") for r in rows} - {""})),
            "source": os.path.basename(args.csv)}
    password = "" if args.no_password else args.password
    st = generate_report(rows, hashes, meta, args.out, csv_out=args.csv_out,
                         delimiter=args.delimiter, excel_safe=not args.no_excel_safe,
                         password=password)

    print(f"Aksiyon: Not Blocked={st['act_nb']}  Blocked={st['act_b']}", file=sys.stderr)
    print(f"Dosya:   Not Blocked={st['file_nb']}  Blocked={st['file_b']}  "
          f"masquerade={st['masq']}  hash'li={st['hashed']}  "
          f"(cikarilan Windows yerlesik: {st['skipped']})", file=sys.stderr)
    if errors:
        print(f"API hatasi: {len(errors)} aksiyon (bkz. *_api_audit.json)", file=sys.stderr)
    print(f"Yazildi: {args.out}" + (f" + {base}.csv" if args.csv_out else ""), file=sys.stderr)
    if password:
        print(f"Excel parolasi: {password}", file=sys.stderr)
    if args.csv_out:
        print("Not: CSV'de komutlar notr (gorunmez karakterli); temiz kopya icin Excel'i "
              "kullanin.", file=sys.stderr)


if __name__ == "__main__":
    main()
