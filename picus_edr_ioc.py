#!/usr/bin/env python3
"""
Picus simulasyon sonuclarindan Excel raporu.

  python picus_edr_ioc.py               Ekran acilir: simulasyon secilir, son tamamlanan
                                        run'in sonuclari Picus API'den alinir.
  python picus_edr_ioc.py export.csv    Picus panelinden alinan run CSV export'u islenir.

Rapor sayfalari
  Ozet               Genel sayilar ve modul ozetleri
  Execution Details  Endpoint aksiyonlarinin process'leri (komut ve cikti)
  Karsilastirma      Onceki tamamlanan run'a gore degisenler (ekran modunda)
  <modul>            Network Infiltration, Web Application (vendor imzalari ve oneri),
                     E-mail Infiltration (ek tipi / kategoriye gore oneri),
                     URL Filtering, Data Exfiltration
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
import itertools
import json
import math
import os
import random
import re
import sys
import time
import zipfile
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

# .exe (PyInstaller) olarak calisirken ayar, .env ve sertifika dosyalari exe'nin yaninda
HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False)
                                      else __file__))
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
    return "\n".join(str(f[key]) for f in files if isinstance(f, dict) and f.get(key))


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
    from picus_payload_export import PicusClient, PicusError, SSL_HELP, is_ssl_error

    args.base_url = resolve_base_url(args)
    client = PicusClient(args.base_url, resolve_token(args), max_rps=args.max_rps,
                         verify=args.ca_bundle or None)
    try:
        client.authenticate()
    except PicusError as e:
        sys.exit(f"Picus API girisi basarisiz ({args.base_url}): token'i ve API "
                 f"adresini kontrol edin.\n  {e}")
    except Exception as e:
        sys.exit(f"Picus API'ye baglanilamadi ({args.base_url}): "
                 + (f"{SSL_HELP}\n  " if is_ssl_error(e) else "") + str(e))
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
PREV_API = {"blocked": "Blocked", "prevented": "Blocked",
            "unblocked": "Not Blocked", "not blocked": "Not Blocked",
            "not_blocked": "Not Blocked", "not prevented": "Not Blocked",
            "not_prevented": "Not Blocked"}
# Bilinen ama "calismadi" anlamina gelen degerler; bunlar uyari olarak raporlanmaz.
PREV_NOT_RUN = {"", "none", "null", "not tested", "not_tested", "n/a", "na", "untested",
                "not_run", "not run", "skipped", "cancelled", "canceled", "error", "failed",
                "timeout", "pending", "running", "waiting"}


class Cancelled(Exception):
    """Kullanici islemi iptal etti."""


def _prevention(v, unknown=None):
    """API sonucu -> Blocked / Not Blocked / Not Tested.
    Taninmayan degerler unknown (Counter) verilirse sayilir; sessizce kaybolmaz."""
    s = str(v if v is not None else "").strip().lower()
    if s in PREV_API:
        return PREV_API[s]
    if unknown is not None and s not in PREV_NOT_RUN:
        unknown[str(v)] += 1
    return "Not Tested"


def _names(v):
    """CVE / CWE / kaynak alanlari metin, obje ya da liste olarak gelebilir -> [metin]."""
    if v is None or v == "":
        return []
    if isinstance(v, (list, tuple, set)):
        return [x for item in v for x in _names(item)]
    if isinstance(v, dict):
        for k in ("name", "id", "cve_id", "cve", "cwe_id", "title", "link", "url", "value"):
            if v.get(k):
                return [str(v[k])]
        return []
    return [str(v)]


def _paged(client, path, key, limit=50, **params):
    """Sayfali GET; sayfa sayfa listeyi dondurur (generator).
    Toplam sayi pages.total_count ya da total_count'tan okunur; ikisi de yoksa sayfa
    dolu geldigi surece devam edilir. offset'i dikkate almayan bir yanitta (ayni sayfa
    tekrar gelirse) durulur."""
    offset, prev_first = 0, object()
    for _ in range(10000):
        d = client.get(path, limit=limit, offset=offset, **params)
        page = _as_list(d, key) or []
        if not page or page[0] == prev_first:
            return
        yield page
        prev_first = page[0]
        offset += len(page)
        total = None
        if isinstance(d, dict):
            pages = d.get("pages")
            if isinstance(pages, dict):
                total = pages.get("total_count")
            if total is None:
                total = d.get("total_count")
        if (total is not None and offset >= int(total)) or \
                (total is None and len(page) < limit):
            return


def list_simulations(client):
    return [s for page in _paged(client, "/v1/simulations", "simulations") for s in page]


def _run_order(r):
    def num(v):
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0
    return (num(r.get("started_at") or r.get("created_at")), num(r.get("id")))


def sorted_runs(sim_detail):
    """Run'lar en yeniden eskiye (API'nin sirasina guvenilmez)."""
    runs = [r for r in (sim_detail.get("simulation_run") or []) if isinstance(r, dict)]
    try:
        return sorted(runs, key=_run_order, reverse=True)
    except TypeError:                                  # karisik tipler: API sirasi
        return runs


def pick_run(sim_detail):
    """Son tamamlanan run; yoksa en son run; hic yoksa None."""
    runs = sorted_runs(sim_detail)
    return next((r for r in runs if r.get("status") == "COMPLETED"), runs[0] if runs else None)


def previous_run(sim_detail, run):
    """Verilen run'dan onceki son tamamlanan run (karsilastirma icin); yoksa None."""
    older = [r for r in sorted_runs(sim_detail)
             if r.get("status") == "COMPLETED" and r.get("id") != run.get("id")
             and _run_order(r) < _run_order(run)]
    return older[0] if older else None


def list_threats(client, sim_id, run_id):
    return [t for page in _paged(client, f"/v1/simulations/{sim_id}/run/{run_id}/threats",
                                 "threats") for t in page]


def list_action_details(client, sim_id, run_id, threat_id):
    """Bir threat'in tum aksiyon detaylari: {(action_id, node_id): detay}.
    Hata olursa o ana kadar alinanlar doner; eksikler tek tek istenir."""
    out = {}
    try:
        for page in _paged(client, f"/v1/simulations/{sim_id}/run/{run_id}/threats/"
                                   f"{threat_id}/actions", "actions"):
            for x in page:
                if isinstance(x, dict):
                    out[(x.get("action_id"), x.get("node_id"))] = x
    except Cancelled:
        raise
    except Exception:
        pass
    return out


def _detail_files(detail, mbr):
    """Aksiyonun dosyalari: [{name, sha256, md5, sha1}].
    module_based_results.file_details yoksa (orn. e-posta ekleri baska alanda) hash
    tasiyan tum objeler toplanir."""
    files = [f for f in (mbr.get("file_details") or []) if isinstance(f, dict)]
    if not files:
        files = find_hashes(detail)
    out, seen = [], set()
    for f in files:
        k = (f.get("sha256") or f.get("md5") or f.get("sha1") or "", f.get("name") or "")
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def _first(d, *keys):
    for k in keys:
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _email_meta(detail):
    """E-posta alanlari (varsa): konu, gonderen. API'de yeri sabit olmadigindan detayda
    aranir."""
    found = {}

    def walk(o, depth=0):
        if depth > 5:
            return
        if isinstance(o, dict):
            for name, keys in (("subject", ("email_subject", "mail_subject", "subject")),
                               ("sender", ("sender", "from", "mail_from", "email_from",
                                           "sender_address"))):
                if name not in found:
                    v = _first(o, *keys)
                    if v:
                        found[name] = v
            for v in o.values():
                walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o:
                walk(v, depth + 1)
    walk(detail)
    return found


def rows_from_api(client, sim_id, run_id, scope="executed", progress=None, cancel=None):
    """Run sonuclarini CSV export'uyla ayni kolon adlariyla satirlara cevirir.
    '_' ile baslayan alanlar yalnizca API'den gelir.
    cancel: threading.Event; set edilirse Cancelled firlatilir.
    Donus: rows, hashes{key: [..]}, errors[(key, hata)], simulasyon detayi,
           taninmayan sonuc degerleri {deger: adet}"""
    def check():
        if cancel is not None and cancel.is_set():
            raise Cancelled()

    sim = client.get(f"/v1/simulations/{sim_id}")
    agent = (sim.get("agent") or {}).get("name", "")
    threats = list_threats(client, sim_id, run_id)
    check()

    todo = [(t, a) for t in threats for o in (t.get("objectives") or [])
            for a in (o.get("actions") or [])]
    rows, hashes, errors = [], {}, []
    unknown = collections.Counter()
    listed, listed_tid = {}, None
    for i, (t, a) in enumerate(todo, 1):
        check()
        prev = _prevention(a.get("prevention"), unknown)
        key = tuple(str(x) for x in (sim_id, run_id, t.get("threat_id"),
                                      t.get("threat_display_id"), a.get("action_id"),
                                      a.get("node_id")))
        detail, detail_err = {}, ""
        if scope == "all" or prev in ("Blocked", "Not Blocked"):
            if t.get("threat_id") != listed_tid:
                listed_tid = t.get("threat_id")
                listed = list_action_details(client, sim_id, run_id, listed_tid)
            detail = listed.get((a.get("action_id"), a.get("node_id"))) or {}
            if not detail:
                try:
                    detail = client.get(f"/v1/simulations/{sim_id}/run/{run_id}/threats/"
                                        f"{t['threat_id']}/actions/{a['action_id']}",
                                        node_id=a.get("node_id")) or {}
                except Exception as e:
                    detail_err = str(e)
                    errors.append((key, detail_err))
            if not isinstance(detail, dict):
                detail = {}
            if detail:
                hashes[key] = find_hashes(detail)
        mbr = detail.get("module_based_results") or {}
        if not isinstance(mbr, dict):
            mbr = {}
        procs = [p for p in (mbr.get("process_results") or [])
                 if isinstance(p, dict) and p.get("command")]
        mitre = (detail.get("frameworks") or {}).get("mitre") or {}
        if isinstance(mitre, list):
            mitre = next((m for m in mitre if isinstance(m, dict)), {})
        tech_id = mitre.get("sub_technique_id") or mitre.get("technique_id") or ""
        tech = mitre.get("sub_technique") or mitre.get("technique") or ""
        refs = detail.get("references") or {}
        if not isinstance(refs, dict):
            refs = {}
        vt_refs = refs.get("virus_total_reference") or []
        if isinstance(vt_refs, dict):
            vt_refs = [vt_refs]
        rows.append({
            "_key": key,
            "_aid": a.get("action_id"),                 # imza sorgusu internal id ile
            "_node": str(a.get("node_id") or ""),
            "_module": detail.get("attack_module") or a.get("attack_module") or "",
            "_module_id": detail.get("attack_module_id") or a.get("attack_module_id"),
            "_category": str(detail.get("category") or ""),
            "_files": _detail_files(detail, mbr),
            "_protocols": [(str(p.get("protocol") or "").upper(), _prevention(p.get("prevention")))
                           for p in (detail.get("protocol_based_result") or [])
                           if isinstance(p, dict)],
            "_vt": next((x.get("link") for x in vt_refs
                         if isinstance(x, dict) and x.get("link")), ""),
            "_cves": _names(detail.get("cves")),
            "_owasp": ", ".join(_names(detail.get("owasp"))),
            "_cwe": ", ".join(_names(refs.get("cwe_reference"))),
            "_sources": _names(detail.get("sources")),
            "_email": _email_meta(detail) if detail else {},
            "_detail_error": detail_err,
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

    # Detayi alinamayan aksiyonun modulu ayni threat'in diger aksiyonlarindan alinir;
    # boylece modul sayfasindan sessizce dusmez ("detay alinamadi" olarak gorunur).
    by_threat = {}
    for r in rows:
        if r["_module_id"] or r["_module"]:
            by_threat.setdefault(r["_key"][2], (r["_module_id"], r["_module"]))
    for r in rows:
        if not (r["_module_id"] or r["_module"]) and r["_key"][2] in by_threat:
            r["_module_id"], r["_module"] = by_threat[r["_key"][2]]
    return rows, hashes, errors, sim, dict(unknown)


def light_results(client, sim_id, run_id):
    """Bir run'in yalnizca aksiyon sonuclari (detay istenmez, hizlidir).
    Donus: {(threat_id, action_id, node_id): (sonuc, threat_adi, aksiyon_adi)}"""
    out = {}
    for t in list_threats(client, sim_id, run_id):
        for o in t.get("objectives") or []:
            for a in o.get("actions") or []:
                k = (str(t.get("threat_display_id") or t.get("threat_id") or ""),
                     str(a.get("action_display_id") or a.get("action_id") or ""),
                     str(a.get("node_id") or ""))
                out[k] = (_prevention(a.get("prevention")), t.get("threat_name", ""),
                          a.get("action_name", ""))
    return out


# --------------------------------------------------------------------------- #
# Attack modulleri
# --------------------------------------------------------------------------- #
MODULE_TITLES = {1: "Network Infiltration", 2: "Windows Endpoint", 3: "Web Application",
                 4: "E-mail Infiltration", 5: "Data Exfiltration", 6: "Linux Endpoint",
                 7: "macOS Endpoint", 9: "URL Filtering", 10: "Kubernetes Endpoint"}
NETWORK_ID, WEB_ID, EMAIL_ID, EXFIL_ID, URL_ID = 1, 3, 4, 5, 9
SIG_MODULE_IDS = (NETWORK_ID, WEB_ID)          # vendor imzasi olan moduller


def module_id(r):
    """Satirin attack_module_id'si; yoksa modul adindan cikarilir."""
    mid = r.get("_module_id")
    if mid and str(mid).isdigit():
        return int(mid)
    m = str(r.get("_module") or "").lower()
    # Network Infiltration API'de "File Download" adiyla gelir.
    return (NETWORK_ID if m in ("file download", "network infiltration") else
            WEB_ID if "web" in m else EMAIL_ID if "mail" in m else
            EXFIL_ID if "exfil" in m else URL_ID if "url" in m else 0)


def is_sig_module(r):
    return module_id(r) in SIG_MODULE_IDS


def _as_list(d, *keys):
    """Liste ya da {anahtar: liste} seklindeki yaniti listeye cevirir; taninmazsa None."""
    if isinstance(d, list):
        return d
    if isinstance(d, dict):
        for k in keys + ("data", "items", "results", "result"):
            v = d.get(k)
            if isinstance(v, list):
                return v
            if isinstance(v, dict):
                inner = _as_list(v, *keys)
                if inner is not None:
                    return inner
        if not d:
            return []
    if d is None:
        return []
    return None


def list_devices(client):
    """Tenant'taki vendor cihazlari: [(id, ad)], ada gore sirali.
    Hata ya da taninmayan yanitta istisna firlatir (sessizce bos donmez)."""
    raw = client.get("/v2/mitigation/devices")
    d = _as_list(raw, "devices", "mitigation_devices")
    if d is None:
        raise ValueError(f"Cihaz listesi beklenmeyen formatta: {str(raw)[:200]}")
    out = []
    for x in d:
        if not isinstance(x, dict):
            continue
        i = x.get("id") if x.get("id") is not None else x.get("device_id")
        if i is None:
            continue
        out.append((i, str(x.get("device_name") or x.get("name") or i)))
    return sorted(out, key=lambda x: x[1].lower())


DETECT_SAMPLE = 8


def detect_modules(client, sim_id):
    """Simulasyonun son run'indaki attack modulleri: {id: API'deki ad}.
    Threat listesinde modul bilgisi varsa oradan, yoksa tum threat'lere esit aralikla
    yayilmis en fazla DETECT_SAMPLE threat'in aksiyon detayindan bulunur."""
    run = pick_run(client.get(f"/v1/simulations/{sim_id}"))
    if not run:
        return {}
    th = [t for t in list_threats(client, sim_id, run["id"]) if isinstance(t, dict)]
    mods = {}

    def add(mid, name):
        if mid or name:
            mods[module_id({"_module_id": mid, "_module": name})] = name

    for t in th:                                       # threat'te modul alani varsa
        add(t.get("attack_module_id"), t.get("attack_module"))
    if mods:
        return mods
    # esit aralik duzenli dizilmis threat'lerde ayni modulu tekrar tekrar yakalar;
    # rastgele ornek (ilk ve son threat dahil) daha cok modul gorur
    pick = th[:1] + th[-1:] + random.sample(th[1:-1], min(DETECT_SAMPLE, max(0, len(th) - 2)))
    for t in {id(t): t for t in pick}.values():
        for x in list_action_details(client, sim_id, run["id"], t.get("threat_id")).values():
            add(x.get("attack_module_id"), x.get("attack_module"))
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
    if not isinstance(d, dict):
        return {}
    oldest = time.time() - SIG_CACHE_DAYS * 86400
    # "_" ile baslayanlar imza degil (orn. _window: cihaz basina son istek zamanlari)
    return {k: v for k, v in d.items() if isinstance(v, dict) and
            (k.startswith("_") or v.get("t", 0) >= oldest)}


def _save_sig_cache(path, cache):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False)
    except OSError:
        pass


def is_bot_block(err):
    """Imza servisinin onundeki AWS WAF yogun istekte HTML 'Human Verification'
    (captcha) sayfasi ve HTTP 405 doner. Blok ~5 dakika surer, sonra kendiliginden kalkar."""
    return "Human Verification" in err or "HTTP 405" in err or "captcha" in err.lower()


def sig_blocked(errors):
    return any(is_bot_block(e) for _, e in errors or [])


# Imza servisinin onundeki AWS WAF limiti CIHAZ (URL) BAZINDADIR: canli olcumde ayni cihaza
# ~0.8 istek/sn ile ~130. istekte (~160 sn) 405 geldi, ayni anda diger cihazlar 200 dondu.
# Blok ~5 dk surer. Bu yuzden cihazlar donusumlu sorulur ve her cihaz icin kayan pencerede
# istek sayisi esigin altinda tutulur.
SIG_WINDOW = 300               # sn
SIG_WINDOW_MAX = 80            # cihaz basina SIG_WINDOW icinde en fazla istek
SIG_GLOBAL_RPS = 3.0           # tum cihazlar toplami
BOT_WAIT = 310                 # blok yiyen cihaz bu kadar bekletilir
BOT_MAX_BLOCKS = 3             # cihaz basina; asilirsa o cihazin kalanlari "Sorgulanamadi"
# Imzanin hangi aksiyona ait oldugu yanitta yazmaz; aksiyonlar "kodlu" sorgularla ayrilir:
# q sorgu varsa her aksiyon bunlardan tam 2'sinde yer alir (q'dan 2 secim = farkli kod).
# Bir imzanin goruldugu sorgu cifti sahibini verir; 2'den fazla sorguda gorulen imza birden
# cok aksiyonda ortaktir, o aksiyonlar ayrica cozulur. Her sorguda q-1 aksiyon bulunur;
# sorgu basina 10 id siniri ile en buyuk kod q=11 -> 55 aksiyon / 11 sorgu (aksiyon basina
# 0.2 istek; tek tek sormanin 5'te biri).
SIG_BIG_GROUP = 55
# Imzasi seyrek cihazda 10'lu "tarama" sorgusu ucuzdur (bos grup = 1 istek). Aksiyonlarin
# bu orani imzaliysa tarama atlanip dogrudan buyuk kodlu sorguya gecilir.
DENSE_RATIO = 0.3
DENSE_MIN_SEEN = 20


# Kalan sure tahmini icin aksiyon basina varsayilan istek (gercek veriden): ilk 20 aksiyon
# bitmeden PRIOR; sonra imzasi seyrek cihaz SPARSE, yogun cihaz DENSE; ilk buyuk grup
# bittikten sonra cihazin olculen maliyeti kullanilir.
SIG_ETA_PRIOR = 0.4
SIG_ETA_SPARSE = 0.12
SIG_ETA_DENSE = 0.66


def fmt_duration(sec):
    sec = max(0, int(sec))
    if sec < 90:
        return f"~{max(5, sec // 5 * 5)} sn"
    return f"~{round(sec / 60)} dk"


def _sig_key(s):
    return (f'id:{s["id"]}' if isinstance(s, dict) and s.get("id") is not None
            else json.dumps(s, sort_keys=True, ensure_ascii=False))


def _binary_gen(aids, known):
    """known: aids'in birlesik (bos olmayan) sonucu. Ikiye bolerek arar."""
    if len(aids) == 1:
        return {aids[0]: known}
    mid = len(aids) // 2
    left, right = aids[:mid], aids[mid:]
    out = {}
    gl = yield left
    if gl is None:
        out.update({a: None for a in left})
    elif gl:
        out.update((yield from _binary_gen(left, gl)))
    else:
        out.update({a: [] for a in left})
        out.update((yield from _binary_gen(right, known)))   # sol bos: sonuc tamamen sagin
        return out
    gr = yield right
    if gr is None:
        out.update({a: None for a in right})
    elif gr:
        out.update((yield from _binary_gen(right, gr)))
    else:
        out.update({a: [] for a in right})
    return out


def _singles_gen(aids):
    out = {}
    for a in aids:
        out[a] = yield [a]
    return out


def _coded_gen(group):
    """En fazla 55 aksiyon; q sorgu (q'dan 2 secim >= aksiyon sayisi)."""
    if len(group) <= 2:
        return (yield from _singles_gen(group))
    q = 3
    while q * (q - 1) // 2 < len(group):
        q += 1
    codes = [frozenset(c) for c in itertools.combinations(range(q), 2)][:len(group)]
    pats = {}
    for j in range(q):
        sub = [a for a, cd in zip(group, codes) if j in cd]
        got = yield sub
        if got is None:
            return {a: None for a in group}
        for s in got:
            pats.setdefault(_sig_key(s), (s, set()))[1].add(j)
    owner = dict(zip(codes, group))
    out, cand, amb = {a: [] for a in group}, [], {}
    for k, (s, p) in pats.items():
        a = owner.get(frozenset(p))
        if a is not None:            # tam bu aksiyonun kodunda goruldu: yalniz onda var
            out[a].append(s)
        else:                        # ortak imza: sahipleri kodu bu sorgularin icinde olanlar
            amb[k] = s
            cand += [a for a, cd in zip(group, codes) if cd <= p] or list(group)
    if amb:
        # Adaylar 10'luk gruplarla sorulur: ortak imza donmeyen grup tek istekte elenir.
        # Imzasi bilinen adaylar ayri gruplanir (cogunda ikinci imza yoktur).
        cand = list(dict.fromkeys(cand))
        for part in ([a for a in cand if out[a]], [a for a in cand if not out[a]]):
            for i in range(0, len(part), SIG_BATCH):
                res = yield from _resolve_gen(part[i:i + SIG_BATCH], amb)
                for a, v in res.items():
                    out[a] = None if v is None or out[a] is None else out[a] + v
    return out


def _resolve_gen(T, amb, known=None):
    """T'deki aksiyonlarin hangisinde hangi ortak (amb) imza var? Kesin sonuc verir.
    known: T'nin sorgu sonucundaki ortak imzalar (biliniyorsa sorgu atlanir).
    Donus {aksiyon: [ortak imzalardan onda olanlar] | None}"""
    if known is None:
        got = yield T
        if got is None:
            return {a: None for a in T}
        known = [s for s in got if _sig_key(s) in amb]
    if not known:
        return {a: [] for a in T}
    if len(T) == 1:
        return {T[0]: known}
    if len(known) * 3 >= len(T):
        # cok sayida ortak imza: ikiye bolmek tek tek sormaktan pahaliya gelir
        res = yield from _singles_gen(T)
        return {a: (None if v is None else [s for s in v if _sig_key(s) in amb])
                for a, v in res.items()}
    mid = len(T) // 2
    left, right = T[:mid], T[mid:]
    gl = yield left
    if gl is None:
        out = {a: None for a in left}
        out.update((yield from _resolve_gen(right, amb)))
        return out
    kl = [s for s in gl if _sig_key(s) in amb]
    out = yield from _resolve_gen(left, amb, kl)
    # solda hic ortak imza yoksa hepsi sagdadir: sag icin sorgu gerekmez
    out.update((yield from _resolve_gen(right, amb, None if kl else known)))
    return out


def _screen_gen(chunk):
    """10'luk tarama: bos donerse tek istekte biter; doluysa aksiyonlara dagitilir."""
    u = yield chunk
    if u is None or not u:
        return {a: (None if u is None else []) for a in chunk}
    if len(chunk) == 1:
        return {chunk[0]: u}
    if len({_sig_key(s) for s in u}) == 1:                # tek imza: ikiye bolme ucuz
        return (yield from _binary_gen(chunk, u))
    return (yield from _coded_gen(chunk))


def _device_gen(ids, seen, hit):
    """Bir cihazin tum aksiyonlari. ('ask', aids) ya da ('done', {aid: sonuc}, birim) uretir
    (birim: ilerleme cubugu icin 10'luk grup sayisi).
    Seyrek cihaz: 10'luk tarama. Yogun cihaz: 55'lik buyuk kod (gercek veride ortak imzasi
    cok olan cihazda bile tek tek sormaktan ucuz cikti; kucuk gruba dusmek pahaliya geldi).
    Emniyet: kodlu sorgu bu cihazda aksiyon basina 1 istekten pahaliya geliyorsa (hemen her
    aksiyonda ortak imza) kalanlar tek tek sorulur."""
    i, cost_n, cost_req = 0, 0, 0
    while i < len(ids):
        dense = seen >= DENSE_MIN_SEEN and hit / seen >= DENSE_RATIO
        single = cost_n >= 3 * SIG_BIG_GROUP and cost_req > 1.1 * cost_n
        group = ids[i:i + (SIG_BATCH if single or not dense else SIG_BIG_GROUP)]
        i += len(group)
        gen = (_singles_gen(group) if single else
               _coded_gen(group) if dense else _screen_gen(group))
        val, cost = None, 0
        try:
            while True:
                cost += 1
                val = yield ("ask", gen.send(val))
        except StopIteration as e:
            res = e.value
            cost -= 1                                  # son send istek uretmedi
        if dense and not single:                       # yalniz buyuk kodlu gruplar
            cost_n += len(group)
            cost_req += cost
        seen += sum(1 for v in res.values() if v is not None)
        hit += sum(1 for v in res.values() if v)
        yield ("done", res, (len(group) + SIG_BATCH - 1) // SIG_BATCH)


def fetch_signatures(client, rows, devices, progress=None, cache_path=None, status=None,
                     info=None):
    """Not Blocked aksiyonlarin cihaz bazinda imzalari.
    Donus: ({(cihaz_id, action_id): [imza] | [] (imza yok) | None (sorgulanamadi)}, hatalar)

    Yanitta imzanin hangi aksiyona ait oldugu yazmaz ve bir sorgu en fazla 10 aksiyon alir.
    Aksiyonlar 10'lu gruplar halinde sorulur; bos donen grubun hicbir aksiyonunda imza
    yoktur. Dolu grupta imzalar kodlu sorgularla (bkz. _coded_gen) aksiyonlara dagitilir;
    imzasi yogun cihazda tarama atlanip 55'lik gruplarla 11 sorgu kullanilir.

    Cihazlar donusumlu sorulur; her cihaz icin SIG_WINDOW sn'de SIG_WINDOW_MAX istek
    asilmaz (WAF limiti cihaz bazinda). Yine de blok (HTTP 405) gelirse yalniz o cihaz
    BOT_WAIT sn bekletilir; BOT_MAX_BLOCKS'tan sonra o cihazin kalanlari sorgulanamadi olur.
    status(metin): bekleme sirasinda cagrilir (iptal icin istisna atabilir).
    info (dict): istek / blok / bekleme sayilari.
    cache_path: basarili sonuclar SIG_CACHE_DAYS gun ve cihaz basina son istek zamanlari
    saklanir; her gruptan sonra kaydedilir, iptal/hata olsa da alinanlar kaybolmaz."""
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
    names = dict(devices)
    total = sum((len(v) + SIG_BATCH - 1) // SIG_BATCH for v in todo.values())
    st = {"requests": 0, "blocks": 0, "wait_s": 0, "cached": len(sigs), "gave_up": False,
          "gave_up_devices": []}
    now = time.time()
    win = {str(d): collections.deque(t for t in ((cache.get("_window") or {}).get(str(d)) or [])
                                     if t > now - SIG_WINDOW) for d, _ in devices}
    blocked_until = collections.Counter()
    blocks = collections.Counter()
    # blok yiyen cihazin siniri bu calisma icin dusurulur (WAF esigi tahminimizden sikiysa)
    cap = {str(d): SIG_WINDOW_MAX for d, _ in devices}
    gave_up = set()
    last_req = [0.0]
    act_done, act_req = collections.Counter(), collections.Counter()
    done_req, act_hit = collections.Counter(), collections.Counter()
    recent = {}                                   # cihaz -> son gruplarin agirlikli maliyeti
    eta_req = {}                                  # cihaz -> tahmini kalan istek

    def per_action(d):
        """Bu cihazda aksiyon basina beklenen istek. Ilk buyuk kodlu grup bitene kadar
        cihazin imza yogunluguna gore varsayilan; sonra son gruplarin agirlikli maliyeti ile
        varsayilanin ortasi (ortak imzalar id araliginda kumelenebildigi icin gecmis
        gruplar gelecegi tam gostermez)."""
        n = act_done[d]
        if n >= SIG_BATCH * 2 + SIG_BIG_GROUP and d in recent:
            # gercek veride en az sapan: son gruplar ile yogunluk varsayilaninin ortasi
            prior = SIG_ETA_DENSE if act_hit[d] / n >= DENSE_RATIO else SIG_ETA_SPARSE
            return (recent[d] + prior) / 2
        if n >= SIG_BATCH:
            return SIG_ETA_DENSE if act_hit[d] / n >= DENSE_RATIO else SIG_ETA_SPARSE
        return SIG_ETA_PRIOR

    def eta():
        """Kalan sure (sn): her cihazin kalan istegi (o cihazda gorulen aksiyon basina istek
        sayisiyla) ve 5 dk'lik pencere sinirina gore ne zaman gonderilebilecegi. Sinir
        beklemeleri boylece tahmine girer."""
        now, total_req, finish = time.time(), 0, 0.0
        eta_req.clear()
        for d in workers:
            if d in gave_up:
                continue
            left = len(todo[d]) - act_done[d]
            # devam eden grubun gonderilmis istekleri dusulur
            n = max(1, math.ceil(left * per_action(d)) - (act_req[d] - done_req[d]))
            total_req += n
            eta_req[d] = n
            k, c = str(d), max(1, cap[str(d)])
            ts = [x for x in win[k] if x > now - SIG_WINDOW]
            t = max(now, blocked_until[d])
            for _ in range(n):
                if len(ts) >= c:
                    t = max(t, ts[-c] + SIG_WINDOW)
                ts.append(t)
                t += 1.0 / SIG_GLOBAL_RPS
            finish = max(finish, t - now)
        return max(finish, total_req / SIG_GLOBAL_RPS)

    def publish_eta():
        if info is not None:
            info["eta_s"] = int(eta())
            info["eta_req"] = dict(eta_req)

    def say(text):
        if status:
            status(text)

    def flush():
        if not cache_path:
            return
        t = time.time()
        for (dev, aid), v in sigs.items():
            if v is not None and f"{dev}:{aid}" not in cache:
                cache[f"{dev}:{aid}"] = {"t": t, "s": v}
        cache["_window"] = {d: [x for x in q if x > t - SIG_WINDOW] for d, q in win.items()}
        _save_sig_cache(cache_path, cache)

    def sig_get(dev, aids):
        raw = client.get(f"/v1/mitigation/devices/{dev}/signatures",
                         action_ids=",".join(map(str, aids)))
        got = _as_list(raw, "signatures")
        if got is None:
            raise ValueError(f"Imza yaniti beklenmeyen formatta: {str(raw)[:200]}")
        return [x if isinstance(x, dict) else {"name": str(x)} for x in got]

    # cihaz -> (generator, bekleyen istek)
    workers, done = {}, [0]

    def advance(dev, val):
        """Generator'i bir sonraki istege kadar ilerletir; bitince cikarir."""
        gen = workers[dev][0]
        try:
            ev = gen.send(val)
            while ev[0] == "done":
                for a, v in ev[1].items():
                    sigs[(dev, a)] = v
                act_done[dev] += len(ev[1])
                act_hit[dev] += sum(1 for v in ev[1].values() if v)
                r = (act_req[dev] - done_req[dev]) / max(1, len(ev[1]))
                recent[dev] = r if dev not in recent else 0.5 * recent[dev] + 0.5 * r
                done_req[dev] = act_req[dev]          # simdiye kadarki istekler bu gruplara ait
                done[0] = min(total, done[0] + ev[2])
                flush()
                publish_eta()
                if progress:
                    progress(done[0], total, names.get(dev, str(dev)))
                ev = gen.send(None)
            workers[dev] = (gen, ev[1])
        except StopIteration:
            del workers[dev]

    for dev, _ in devices:
        ids = todo.get(dev, [])
        if not ids:
            continue
        known = [sigs[(dev, a)] for a in action_ids if sigs.get((dev, a)) is not None]
        workers[dev] = (_device_gen(ids, len(known), sum(1 for v in known if v)), None)
        advance(dev, None)

    order = [d for d, _ in devices]
    rr = 0
    t_start = time.time()
    try:
        while workers:
            t = time.time()
            for q in win.values():
                while q and q[0] <= t - SIG_WINDOW:
                    q.popleft()
            ready = [d for d in order if d in workers and
                     (d in gave_up or (blocked_until[d] <= t and
                                       len(win[str(d)]) < cap[str(d)]))]
            if not ready:
                nxt = min(max(blocked_until[d], (win[str(d)][0] + SIG_WINDOW)
                              if len(win[str(d)]) >= cap[str(d)] else 0)
                          for d in workers)
                wait = max(1, int(nxt - t))
                blocked = [names.get(d, str(d)) for d in workers if blocked_until[d] > t]
                publish_eta()
                left = fmt_duration(eta())
                say(("Picus imza servisi koruması: " + ", ".join(blocked) + " bekletiliyor"
                     if blocked else
                     "Picus imza servisi sınırı: " +
                     ", ".join(names.get(d, str(d)) for d in workers if d not in gave_up) +
                     f" için sıradaki sorgu ~{wait} sn sonra") + f"\nTahmini kalan: {left}")
                time.sleep(min(wait, 1))
                st["wait_s"] += 1
                continue
            # donusumlu secim
            ready.sort(key=lambda d: (order.index(d) - rr) % len(order))
            dev = ready[0]
            rr = (order.index(dev) + 1) % len(order)
            aids = workers[dev][1]
            if dev in gave_up:
                advance(dev, None)
                continue
            gap = 1.0 / SIG_GLOBAL_RPS - (time.monotonic() - last_req[0])
            if gap > 0:
                time.sleep(gap)
            last_req[0] = time.monotonic()
            win[str(dev)].append(time.time())
            st["requests"] += 1
            act_req[dev] += 1
            try:
                got = sig_get(dev, aids)
            except Cancelled:
                raise
            except Exception as e:
                err = str(e)
                if is_bot_block(err):
                    blocks[dev] += 1
                    st["blocks"] += 1
                    k = str(dev)
                    cap[k] = max(5, int(min(cap[k], len(win[k])) * 0.6))
                    if blocks[dev] > BOT_MAX_BLOCKS:
                        gave_up.add(dev)
                        st["gave_up"] = True
                        st["gave_up_devices"].append(names.get(dev, str(dev)))
                        errors.append(((dev, aids), "HTTP 405 Human Verification (blok "
                                                    "kalkmadı, bu cihazın sorgusu durdu)"))
                        advance(dev, None)
                    else:
                        blocked_until[dev] = time.time() + BOT_WAIT
                    continue                     # ayni istek blok bitince tekrar
                errors.append(((dev, aids), err))
                got = None
            advance(dev, got)
    finally:
        flush()
        st["eta_s"] = 0
        st["seconds"] = int(time.time() - t_start)
        if info is not None:
            info.update(st)
    return sigs, errors


ADVICE_CASE = "imza yok → üreticiye case açılıp signature güncellenmesi talep edilmeli."
ADVICE_CFG = ("imza mevcut ama engellenmedi → imzanın aktif ve block modunda olduğu, "
              "ilgili policy'nin bu trafiğe uygulandığı kontrol edilmeli.")
PAGE_WIDTHS = {"Sonuç": 13, "Threat ID": 9, "Threat": 36, "Severity": 9, "Action ID": 10,
               "Aksiyon": 44, "Protokol Sonuçları": 20, "Dosya Adı": 34, "SHA256": 66,
               "MD5": 34, "SHA1": 42, "Öneri": 60, "VirusTotal": 16, "Başlangıç (UTC)": 20,
               "OWASP": 22, "CWE": 10, "CVE": 16, "Açıklama": 60, "Kaynak": 40,
               "Kategori": 24, "Ek / Dosya Adı": 34, "URL": 50, "Domain": 30,
               "Ek Tipi": 24, "Uyarı": 32, "Konu": 36, "Gönderen": 28, "MITRE Teknik": 30,
               "Değişim": 30, "Önceki Sonuç": 13}


def _protocol_text(protocols):
    return "\n".join(f"{p}: {v}" if p else v for p, v in protocols)


def sig_records(rows, sigs, devices, devices_selected, mod_id, sig_note=""):
    """Network Infiltration / Web Application sayfasi.
    Her calismis aksiyon bir satir; cihaz basina imza kolonu ve oneri.
    devices_selected=False ise musteri cihaz secmemistir: yalnizca imzasi bulunan
    vendor'lar kolon olur ve oneri buna gore yazilir. Sorgulanamayan vendor'lar
    "imza yok" sayilmaz.
    sig_note: imza hic sorgulanamadiysa nedeni (orn. cihaz listesi alinamadi)."""
    web = mod_id == WEB_ID
    acts = [r for r in rows if module_id(r) == mod_id and executed(r)]
    all_devs = list(devices)
    if not devices_selected:
        devices = [d for d in all_devs if any(sigs.get((d[0], r["_aid"])) for r in acts)]
    col_of = {dev: f"{name} İmzası" for dev, name in devices}
    dev_cols = list(col_of.values())
    no_info = sig_note or "Güvenlik cihazı listesi Picus'tan alınamadı → imza bilgisi yok."
    detail_cols = (["OWASP", "CWE", "CVE", "Açıklama", "Protokol Sonuçları"] if web else
                   ["Protokol Sonuçları", "Dosya Adı", "SHA256", "MD5", "SHA1"])
    headers = (["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon"] +
               detail_cols + dev_cols +
               ["Öneri", "Kaynak" if web else "VirusTotal", "Başlangıç (UTC)"])

    recs, st = [], collections.Counter()
    for r in acts:
        res = r["actionPreventionResult"]
        have, missing, unknown, rec = [], [], [], {}
        for dev, name in all_devs:
            col = col_of.get(dev)
            if res == "Blocked":                    # engellenenler icin imza sorulmaz
                if col:
                    rec[col] = "ENGELLENDİ"
                continue
            got = sigs.get((dev, r["_aid"]))
            if got is None:
                unknown.append(name)
                txt = "Sorgulanamadı"
            elif got:
                have.append(name)
                txt = "\n".join(f'{x.get("signature_id", "")} - {x.get("name", "")}'
                                for x in got)
            else:
                missing.append(name)
                txt = "İMZA YOK"
            if col:
                rec[col] = txt
        prot = r.get("_protocols") or []
        # sorgulanamayan vendor varken "hicbir vendor'da imza yok" denemez
        nosig = (bool(missing) if devices_selected else
                 bool(all_devs) and not have and not unknown)

        if res == "Blocked":
            advice = "Engellendi."
        else:
            parts = [DETAIL_ERR_NOTE] if r.get("_detail_error") else []
            if not all_devs:
                parts.append(no_info)
            elif devices_selected:
                if missing:
                    parts.append(f'{", ".join(missing)}: {ADVICE_CASE}')
                if have:
                    parts.append(f'{", ".join(have)}: {ADVICE_CFG}')
            elif have:
                parts.append(f'İmzası olan vendor: {", ".join(have)}. Kullanılan cihaz '
                             f'bunlardan biriyse {ADVICE_CFG} Değilse üreticiye case '
                             f'açılıp signature güncellenmesi talep edilmeli.')
            elif not unknown:
                parts.append("Hiçbir vendor'da imza yok → kullanılan güvenlik cihazının "
                             "üreticisine case açılıp signature güncellenmesi talep edilmeli.")
            if unknown:
                who = (", ".join(unknown) if devices_selected or len(unknown) <= 5
                       else f"{len(unknown)} vendor")
                parts.append(f"{who}: imza bilgisi alınamadı (birkaç dakika sonra raporu "
                             f"tekrar çıkartın).")
            nb = [p for p, v in prot if v == "Not Blocked"]
            bl = [p for p, v in prot if v == "Blocked"]
            if nb and bl:
                ssl = "HTTPS" in nb and "HTTP" in bl
                parts.append(f'{"/".join(nb)} üzerinden engellenmedi ({"/".join(bl)} engellendi)'
                             + (" → SSL/TLS inspection kontrol edilmeli." if ssl else "."))
            advice = "\n".join(parts)
            st["nb"] += 1
            st["unknown"] += bool(unknown) or not all_devs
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
    if not all_devs:
        summary.append(("Vendor imzaları", no_info))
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


DETAIL_ERR_NOTE = ("Aksiyon detayı Picus API'den alınamadı; dosya / hash / imza bilgisi "
                   "eksik olabilir (raporu tekrar çıkartın).")


# E-posta ek tipleri: (grup, uzantilar, oneri). Sira = risk sirasi.
MAIL_GROUPS = [
    ("Çalıştırılabilir / Script",
     {"exe", "dll", "scr", "com", "pif", "cpl", "msi", "msc", "msp", "js", "jse", "vbs", "vbe",
      "wsf", "wsh", "hta", "ps1", "psm1", "bat", "cmd", "jar", "reg", "lnk", "url", "appx",
      "msix", "appinstaller", "chm", "application", "xll", "sct", "inf", "scf", "gadget"},
     "Çalıştırılabilir / script ekin e-postayla gelmesi için iş ihtiyacı yoktur → SEG'de "
     "uzantıya ve gerçek dosya tipine (MIME / magic byte) göre engellenmeli."),
    ("Disk imajı", {"iso", "img", "vhd", "vhdx", "udf"},
     "Disk imajı ekleri Mark-of-the-Web korumasını atlatmak için kullanılır → SEG'de "
     "engellenmeli; GPO ile imaj dosyalarının çift tıkla bağlanması kısıtlanabilir."),
    ("OneNote", {"one", "onepkg"},
     "OneNote ekleri içine gömülü script / exe taşıyabilir → SEG'de engellenmeli ya da "
     "sandbox'a gönderilmeli."),
    ("HTML / SVG", {"htm", "html", "shtml", "xhtml", "svg", "mht", "mhtml"},
     "HTML / SVG ekleri HTML smuggling ve kimlik avı sayfası için kullanılır → sandbox "
     "analizinden geçirilmeli ya da engellenmeli."),
    ("Makro içerebilen Office",
     {"docm", "dotm", "xlsm", "xltm", "xlsb", "xlam", "pptm", "potm", "ppam", "ppsm", "sldm",
      "doc", "dot", "xls", "xlt", "ppt", "pps", "pot"},
     "Makro içerebilen Office eki → SEG'de sandbox'a gönderilmeli ya da karantinaya "
     "alınmalı; GPO 'Block macros from running in Office files from the Internet' açık "
     "olmalı; Defender kullanılıyorsa ASR 'Office uygulamalarının alt process "
     "oluşturmasını engelle' kuralı etkinleştirilmeli."),
    ("Arşiv", {"zip", "rar", "7z", "gz", "tgz", "tar", "cab", "ace", "arj", "bz2", "xz", "z",
               "lzh", "r00", "zipx"},
     "Arşiv eki → SEG'de arşiv içi (iç içe) tarama açık olmalı; açılamayan / şifreli "
     "arşivler karantinaya alınmalı."),
    ("PDF", {"pdf"},
     "PDF eki → içindeki link ve JavaScript için sandbox ve URL rewrite (tıklama anında "
     "kontrol) açık olmalı."),
    ("Office / RTF", {"docx", "dotx", "xlsx", "xltx", "pptx", "potx", "ppsx", "rtf", "odt",
                      "ods", "odp"},
     "Office / RTF eki exploit ya da OLE nesnesi içerebilir → sandbox analizi açık olmalı, "
     "Office yamaları güncel olmalı."),
]
MAIL_EXT = {e: (i, g, adv) for i, (g, es, adv) in enumerate(MAIL_GROUPS) for e in es}
DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png",
            "rtf", "csv"}


def _mail_attachment(name):
    """Ek adi -> (risk sirasi, grup, oneri, uyarilar)."""
    base = re.split(r"[\\/]", name or "")[-1]
    warns = []
    if "\u202e" in base:
        warns.append("Sağdan sola (RTLO) karakterli ad: uzantı gizleniyor")
        base = base.replace("\u202e", "")
    parts = base.lower().split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    rank, group, adv = MAIL_EXT.get(ext, (len(MAIL_GROUPS), "Diğer" if ext else "", ""))
    if len(parts) > 2 and parts[-2] in DOC_EXTS and rank == 0:
        warns.append(f"Çift uzantı (.{parts[-2]}.{ext}): kullanıcıyı yanıltmaya yönelik")
    return rank, group, adv, warns


def email_records(rows):
    """E-mail Infiltration: zararli ek (Malicious Code), exploit iceren e-posta
    (Vulnerability Exploitation) ya da kimlik avi. Oneriler ek tipine, kategoriye ve
    CVE'ye gore yazilir."""
    recs, st, by_group = [], collections.Counter(), collections.Counter()
    for r in rows:
        if module_id(r) != EMAIL_ID or not executed(r):
            continue
        files = r.get("_files") or []
        infos = [_mail_attachment(f.get("name") or "") for f in files]
        groups = sorted({(i[0], i[1]) for i in infos if i[1]})
        warns = list(dict.fromkeys(w for i in infos for w in i[3]))
        cves = r.get("_cves") or []
        cat = (r.get("_category") or "").lower()
        meta = r.get("_email") or {}
        nb = r["actionPreventionResult"] == "Not Blocked"
        if not nb:
            advice = "Engellendi."
        else:
            st["nb"] += 1
            parts = []
            if r.get("_detail_error"):
                parts.append(DETAIL_ERR_NOTE)
            parts.append("E-posta güvenlik geçidinden (SEG) geçti → AV / sandbox politikası "
                         "kontrol edilmeli.")
            for adv in dict.fromkeys(i[2] for i in sorted(infos) if i[2]):
                parts.append(adv)
            for w in warns:
                parts.append(f"{w} → SEG'de bu tip adlar engellenmeli.")
            if files and any(f.get("sha256") or f.get("md5") or f.get("sha1") for f in files):
                st["ioc"] += 1
                parts.append("Hash'ler SEG ve EDR blok listesine IOC olarak eklenmeli"
                             + (" (VirusTotal'da tespit oranına bakılabilir)." if r.get("_vt")
                                else "."))
            if cves or "exploit" in cat or "vulnerab" in cat:
                st["exploit"] += 1
                parts.append("Exploit içeriyor" + (f' ({", ".join(cves)})' if cves else "")
                             + " → istemci yazılımı yamalanmalı; SEG'in exploit / sandbox "
                               "korumaları kontrol edilmeli.")
            if "phish" in cat or "credential" in cat:
                st["phish"] += 1
                parts.append("Kimlik avı içerikli e-posta → SEG'de URL rewrite / tıklama anında "
                             "analiz açık olmalı; gönderen doğrulaması (SPF / DKIM / DMARC) "
                             "kontrol edilmeli.")
            if "spoof" in cat or "impersonat" in cat:
                parts.append("Sahte gönderen → SPF / DKIM / DMARC politikaları (p=reject) ve "
                             "iç domain'i taklit eden dış e-postalar için kural kontrol edilmeli.")
            parts.append("Politika doğruysa SEG üreticisine case açılıp tespit güncellemesi "
                         "talep edilmeli.")
            advice = "\n".join(parts)
            for _, g in groups:
                by_group[g] += 1
        recs.append({**_base_rec(r), "Kategori": r.get("_category", ""),
                     "Ek Tipi": "\n".join(g for _, g in groups),
                     "Uyarı": "\n".join(warns),
                     "Ek / Dosya Adı": _file_col(files, "name"),
                     "Konu": meta.get("subject", ""), "Gönderen": meta.get("sender", ""),
                     "SHA256": _file_col(files, "sha256"), "MD5": _file_col(files, "md5"),
                     "SHA1": _file_col(files, "sha1"), "CVE": "\n".join(cves),
                     "MITRE Teknik": r.get("actionMitreTechnique", ""),
                     "Açıklama": r.get("actionDescription", ""),
                     "Öneri": advice,
                     "_rank": groups[0][0] if groups else len(MAIL_GROUPS) + 1})
    has = lambda h: any(x.get(h) for x in recs)                       # noqa: E731
    headers = (["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon",
                "Kategori", "Ek Tipi"] + (["Uyarı"] if has("Uyarı") else []) +
               ["Ek / Dosya Adı"] + [h for h in ("Konu", "Gönderen") if has(h)] +
               ["SHA256", "MD5", "SHA1", "CVE", "MITRE Teknik", "Protokol Sonuçları",
                "Öneri", "Açıklama", "VirusTotal", "Başlangıç (UTC)"])
    recs.sort(key=lambda x: (RESULT_ORDER.get(x["Sonuç"], 2), x["_rank"], str(x["Threat"]),
                             str(x["Aksiyon"])))
    summary = [("Not Blocked e-posta", st["nb"]),
               ("Exploit içeren (Not Blocked)", st["exploit"]),
               ("Kimlik avı (Not Blocked)", st["phish"]),
               ("Hash'i olan ek → IOC olarak eklenmeli", st["ioc"])]
    if by_group:
        summary.append(("Geçen ek tipleri", None))
        summary += [(f"  {g}", n) for g, n in by_group.most_common()]
    return {"title": MODULE_TITLES[EMAIL_ID], "heading": "E-MAIL INFILTRATION",
            "headers": headers, "link": "VirusTotal", "recs": recs,
            "wrap": {"Threat", "Aksiyon", "Ek Tipi", "Uyarı", "Ek / Dosya Adı", "Konu", "SHA256",
                     "MD5", "SHA1", "CVE", "Protokol Sonuçları", "Öneri", "Açıklama"},
            "stats": {"nb": st["nb"]}, "summary": summary}


# Data Exfiltration: protokole gore oneri
EXFIL_HINTS = {
    "DNS": "DNS üzerinden veri çıktı → DNS tünelleme tespiti açılmalı; istemciler yalnızca "
           "iç DNS sunucusunu kullanabilmeli (dışarıya 53 kapalı).",
    "ICMP": "ICMP üzerinden veri çıktı → dışarıya ICMP kısıtlanmalı ya da payload boyutu "
            "denetlenmeli.",
    "HTTP": "HTTP üzerinden veri çıktı → proxy / NGFW'de DLP içerik denetimi açık olmalı.",
    "HTTPS": "HTTPS üzerinden veri çıktı → SSL inspection olmadan DLP içeriği göremez; "
             "SSL inspection + DLP kontrol edilmeli.",
    "FTP": "FTP üzerinden veri çıktı → dışarıya FTP gerekmiyorsa engellenmeli.",
    "SFTP": "SFTP / SSH üzerinden veri çıktı → dışarıya SSH yalnızca izinli hedeflere açık "
            "olmalı.",
    "SSH": "SSH üzerinden veri çıktı → dışarıya SSH yalnızca izinli hedeflere açık olmalı.",
    "SMTP": "SMTP üzerinden veri çıktı → dışarıya doğrudan SMTP yalnızca mail sunucularına "
            "açık olmalı.",
    "SMB": "SMB üzerinden veri çıktı → dışarıya 445/139 kapalı olmalı.",
    "TELNET": "Telnet üzerinden veri çıktı → dışarıya Telnet kapatılmalı.",
}


def exfil_records(rows):
    """Data Exfiltration: hassas veri ornegi farkli protokollerle disariya gonderilir."""
    recs, st, by_proto = [], collections.Counter(), collections.Counter()
    for r in rows:
        if module_id(r) != EXFIL_ID or not executed(r):
            continue
        prot = r.get("_protocols") or []
        files = r.get("_files") or []
        if r["actionPreventionResult"] == "Blocked":
            advice = "Engellendi."
        else:
            st["nb"] += 1
            parts = [DETAIL_ERR_NOTE] if r.get("_detail_error") else []
            parts.append("Veri dışarı çıkarılabildi → DLP ve çıkış (egress) politikası "
                         "kontrol edilmeli.")
            nb = [p for p, v in prot if v == "Not Blocked"]
            bl = [p for p, v in prot if v == "Blocked"]
            for p in nb:
                by_proto[p] += 1
                hint = EXFIL_HINTS.get(p)
                if hint:
                    parts.append(hint)
            if bl and nb:
                parts.append(f'{"/".join(bl)} engellendi ama {"/".join(nb)} engellenmedi → '
                             f'politikalar protokoller arasında tutarlı olmalı.')
            advice = "\n".join(dict.fromkeys(parts))
        recs.append({**_base_rec(r), "Kategori": r.get("_category", ""),
                     "Dosya Adı": _file_col(files, "name"),
                     "MITRE Teknik": r.get("actionMitreTechnique", ""),
                     "Açıklama": r.get("actionDescription", ""), "Öneri": advice})
    headers = ["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon", "Kategori",
               "Protokol Sonuçları", "Dosya Adı", "MITRE Teknik", "Öneri", "Açıklama",
               "Başlangıç (UTC)"]
    summary = [("Not Blocked aksiyon", st["nb"])]
    if by_proto:
        summary.append(("Veri çıkan protokoller", None))
        summary += [(f"  {p or '(belirtilmemiş)'}", n) for p, n in by_proto.most_common()]
    return {"title": MODULE_TITLES[EXFIL_ID], "heading": "DATA EXFILTRATION",
            "headers": headers, "link": None, "recs": _sorted(recs),
            "wrap": {"Threat", "Aksiyon", "Protokol Sonuçları", "Dosya Adı", "Öneri",
                     "Açıklama"},
            "stats": {"nb": st["nb"]}, "summary": summary}


# --------------------------------------------------------------------------- #
# Onceki run ile karsilastirma
# --------------------------------------------------------------------------- #
CHANGE_ORDER = {"Yeni açık": 0, "Yeni (önceki run'da yoktu / çalışmadı)": 1,
                "Kapandı": 2, "Bu run'da çalışmadı": 3}


def compare_records(rows, prev, label):
    """prev: light_results() ciktisi. Yalnizca sonucu degisen aksiyonlar listelenir.
    Ajan degistiyse node_id tutmaz; o zaman eslestirme node'suz yapilir."""
    def k(r, node=True):
        return (r["threatId"], r["actionId"], r.get("_node", "") if node else "")
    cur = {k(r): r for r in rows}
    use_node = bool(set(cur) & set(prev))
    if not use_node:
        cur = {k(r, False): r for r in rows}
        p2 = {}
        for (t, a, _), v in prev.items():
            p2.setdefault((t, a, ""), v)
        prev = p2

    recs, st = [], collections.Counter()
    for key in list(cur) + [x for x in prev if x not in cur]:
        r = cur.get(key)
        now = r["actionPreventionResult"] if r else "N/A"
        old, tname, aname = prev.get(key, ("N/A", "", ""))
        if r:
            tname, aname = r["threatName"], r["actionName"]
        ran_now, ran_old = now in RESULT_ORDER, old in RESULT_ORDER
        if now == "Not Blocked" and old == "Blocked":
            ch = "Yeni açık"
        elif now == "Not Blocked" and not ran_old:
            ch = "Yeni (önceki run'da yoktu / çalışmadı)"
        elif now == "Blocked" and old == "Not Blocked":
            ch = "Kapandı"
        elif not ran_now and ran_old and old == "Not Blocked":
            ch = "Bu run'da çalışmadı"
        else:
            if now == "Not Blocked":
                st["still"] += 1
            continue
        st[ch] += 1
        recs.append({"Değişim": ch, "Sonuç": now if ran_now else "Çalışmadı",
                     "Önceki Sonuç": old if ran_old else "Çalışmadı",
                     "Threat ID": _int(key[0]), "Threat": tname,
                     "Action ID": _int(key[1]), "Aksiyon": aname})
    recs.sort(key=lambda x: (CHANGE_ORDER.get(x["Değişim"], 9), str(x["Threat"]),
                             str(x["Aksiyon"])))
    ex_now = sum(1 for r in rows if executed(r))
    nb_old = sum(1 for v in prev.values() if v[0] == "Not Blocked")
    b_old = sum(1 for v in prev.values() if v[0] == "Blocked")
    b_now = sum(1 for r in rows if r["actionPreventionResult"] == "Blocked")
    rate = lambda b, n: f"{b / n:.1%}" if n else "-"                  # noqa: E731
    summary = [("Önceki run", label),
               ("Prevention oranı (önceki → şimdi)",
                f"{rate(b_old, b_old + nb_old)} → {rate(b_now, ex_now)}"),
               ("Yeni açık (önce Blocked, şimdi Not Blocked)", st["Yeni açık"]),
               ("Yeni Not Blocked (önceki run'da yok / çalışmadı)",
                st["Yeni (önceki run'da yoktu / çalışmadı)"]),
               ("Kapanan (önce Not Blocked, şimdi Blocked)", st["Kapandı"]),
               ("Hâlâ açık (iki run'da da Not Blocked)", st["still"])]
    return {"title": "Karşılaştırma", "heading": "ÖNCEKİ RUN İLE KARŞILAŞTIRMA",
            "headers": ["Değişim", "Sonuç", "Önceki Sonuç", "Threat ID", "Threat",
                        "Action ID", "Aksiyon"],
            "link": None, "recs": recs, "wrap": {"Threat", "Aksiyon"},
            "stats": {"nb": st["Yeni açık"] + st["Yeni (önceki run'da yoktu / çalışmadı)"],
                      "closed": st["Kapandı"]},
            "summary": summary, "always": True}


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
            "Aksiyon": r["actionName"],
            "Açıklama": r.get("actionDescription") or
                        (DETAIL_ERR_NOTE if r.get("_detail_error") else ""),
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
    ] + [(k, str(v)) for k, v in meta.get("notes") or []] + [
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
                    devices_selected=True, sig_note="", compare=None):
    """Satirlardan Excel (istenirse CSV) raporu yazar ve ozet sayilari dondurur.
    compare: (light_results(onceki run), etiket) verilirse Karsilastirma sayfasi eklenir."""
    files, skipped = build(rows, hashes)
    frecs, arecs, precs = file_records(files), action_records(rows), process_records(rows)
    pages = ([compare_records(rows, compare[0], compare[1])] if compare else []) + \
        [sig_records(rows, sigs or {}, devices or [], devices_selected, m, sig_note)
         for m in SIG_MODULE_IDS] + \
        [email_records(rows), url_records(rows), exfil_records(rows)]
    pages = [pg for pg in pages if pg["recs"] or pg.get("always")]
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
