"""Modül sayfaları ve önerileri."""
import collections
from urllib.parse import urlsplit

from .api import EMAIL, EXFIL, MODULE_TITLES, URL, WEB, executed, module_id
from .ioc import base_name
from .records import DETAIL_ERROR, base_record, by_result

NO_MATCH = "Eşleşme yok"
ADVICE_NO_MATCH = ("Picus'ta eşleşen imza yok → üreticinin güncel imza listesinden kontrol "
                   "edilmeli, orada da yoksa case açılmalı.")
ADVICE_MATCH = ("Picus imza öneriyor → imzanın cihazda yüklü, aktif ve block modunda olduğu, "
                "policy'nin bu trafiğe uygulandığı kontrol edilmeli.")

# (ek tipi, uzantılar, öneri); sıra risk sırasıdır
MAIL_GROUPS = [
    ("Çalıştırılabilir / Script",
     "exe dll scr com pif cpl msi msc msp js jse vbs vbe wsf wsh hta ps1 psm1 bat cmd jar reg lnk "
     "url appx msix appinstaller chm application xll sct inf scf gadget",
     "Çalıştırılabilir / script ek → SEG'de uzantı ve gerçek dosya tipine göre engellenmeli."),
    ("Disk imajı", "iso img vhd vhdx udf",
     "Disk imajı Mark-of-the-Web korumasını atlatmak için kullanılır → SEG'de engellenmeli."),
    ("OneNote", "one onepkg",
     "OneNote eki gömülü script / exe taşıyabilir → SEG'de engellenmeli ya da sandbox'a "
     "gönderilmeli."),
    ("HTML / SVG", "htm html shtml xhtml svg mht mhtml",
     "HTML / SVG eki smuggling ve kimlik avı için kullanılır → sandbox'tan geçirilmeli ya da "
     "engellenmeli."),
    ("Makro içerebilen Office",
     "docm dotm xlsm xltm xlsb xlam pptm potm ppam ppsm sldm doc dot xls xlt ppt pps pot",
     "Makro içerebilen Office eki → sandbox / karantina; GPO ile internetten gelen makrolar "
     "kapatılmalı; Defender varsa ilgili ASR kuralı açılmalı."),
    ("Arşiv", "zip rar 7z gz tgz tar cab ace arj bz2 xz z lzh r00 zipx",
     "Arşiv eki → SEG iç içe arşivleri taramalı, açılamayan / şifreli arşiv karantinaya "
     "alınmalı."),
    ("PDF", "pdf", "PDF eki → link ve JavaScript için sandbox ve URL rewrite açık olmalı."),
    ("Office / RTF", "docx dotx xlsx xltx pptx potx ppsx rtf odt ods odp",
     "Office / RTF eki → sandbox açık, Office yamaları güncel olmalı."),
]
MAIL_EXT = {ext: (i, group, advice) for i, (group, exts, advice) in enumerate(MAIL_GROUPS)
            for ext in exts.split()}
DOC_EXTS = set("pdf doc docx xls xlsx ppt pptx txt jpg jpeg png rtf csv".split())
RTLO = "\u202e"

EXFIL_ADVICE = {
    "DNS": "DNS tünelleme tespiti açılmalı; istemciler yalnızca iç DNS'i kullanabilmeli.",
    "ICMP": "Dışarıya ICMP kısıtlanmalı ya da payload boyutu denetlenmeli.",
    "HTTP": "Proxy / NGFW'de DLP içerik denetimi açık olmalı.",
    "HTTPS": "SSL inspection olmadan DLP içeriği göremez; ikisi birlikte kontrol edilmeli.",
    "FTP": "Dışarıya FTP gerekmiyorsa engellenmeli.",
    "SFTP": "Dışarıya SSH yalnızca izinli hedeflere açık olmalı.",
    "SSH": "Dışarıya SSH yalnızca izinli hedeflere açık olmalı.",
    "SMTP": "Dışarıya SMTP yalnızca mail sunucularına açık olmalı.",
    "SMB": "Dışarıya 445 / 139 kapalı olmalı.",
    "TELNET": "Dışarıya Telnet kapatılmalı.",
}


def _module_rows(rows, module):
    return [r for r in rows if module_id(r) == module and executed(r)]


def _is_open(r):
    return r["actionPreventionResult"] == "Not Blocked"


def _advice(r, parts):
    if not _is_open(r):
        return "Engellendi."
    return "\n".join(dict.fromkeys(([DETAIL_ERROR] if r.get("_detail_error") else []) + parts))


def _protocols(r):
    prot = r.get("_protocols") or []
    return [p for p, v in prot if v == "Not Blocked"], [p for p, v in prot if v == "Blocked"]


def _page(module, headers, recs, summary, **stats):
    nb = sum(r["Sonuç"] == "Not Blocked" for r in recs)
    return {"title": MODULE_TITLES[module], "headers": headers, "recs": recs,
            "summary": [("Not Blocked aksiyon", nb), *summary], "stats": {"nb": nb, **stats}}


def _signature_advice(found, missing, unknown, selected):
    parts = []
    if selected:
        if missing:
            parts.append(f'{", ".join(missing)}: {ADVICE_NO_MATCH}')
        if found:
            parts.append(f'{", ".join(found)}: {ADVICE_MATCH}')
    elif found:
        parts.append(f'İmza önerilen vendor: {", ".join(found)}. Kullanılan cihaz bunlardan '
                     f'biriyse: {ADVICE_MATCH}')
    elif not unknown:
        parts.append(f"Hiçbir vendor için {ADVICE_NO_MATCH}")
    if unknown:
        names = ", ".join(unknown) if len(unknown) <= 5 else f"{len(unknown)} vendor"
        parts.append(f"{names}: imza bilgisi alınamadı (raporu tekrar çıkartın).")
    return parts


def signature_page(rows, module, sigs, devices, selected, note=""):
    """selected=False: cihaz seçilmemiş, yalnızca imza önerilen vendor'lar kolon olur."""
    acts = _module_rows(rows, module)
    note = note or "Güvenlik cihazı listesi alınamadı → imza bilgisi yok."
    shown = devices if selected else [
        d for d in devices if any(sigs.get((d[0], r["_aid"])) for r in acts)]
    recs, count = [], collections.Counter()
    for r in acts:
        cells, found, missing, unknown = {}, [], [], []
        for dev, name in devices if _is_open(r) else []:
            got = sigs.get((dev, r["_aid"]))
            (unknown if got is None else found if got else missing).append(name)
            cells[name] = ("Sorgulanamadı" if got is None else NO_MATCH if not got else "\n".join(
                f'{s.get("signature_id", "")} - {s.get("name", "")}' for s in got))
        no_match = bool(missing) and (selected or not (found or unknown))
        parts = _signature_advice(found, missing, unknown, selected) if devices else [note]
        nb, blocked = _protocols(r)
        if nb and blocked:
            parts.append(f'{"/".join(nb)} üzerinden engellenmedi ({"/".join(blocked)} engellendi)' + (
                " → SSL/TLS inspection kontrol edilmeli." if "HTTPS" in nb and "HTTP" in blocked
                else "."))
        count["nosig"] += no_match
        count["sig_nb"] += bool(found)
        count["both"] += no_match and bool(found)
        count["unknown"] += _is_open(r) and bool(unknown or not devices)
        recs.append({**base_record(r), "Öneri": _advice(r, parts), "_order": not no_match,
                     **{f"{name} İmzası": cells.get(name, "ENGELLENDİ") for _, name in shown}})

    details = (["OWASP", "CWE", "CVE", "Açıklama", "Protokol Sonuçları"] if module == WEB else
               ["Protokol Sonuçları", "Dosya Adı", "SHA256", "MD5", "SHA1"])
    headers = ["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon", *details,
               *(f"{name} İmzası" for _, name in shown), "Öneri",
               "Kaynak" if module == WEB else "VirusTotal", "Başlangıç (UTC)"]
    summary = [("Picus'ta eşleşen imza yok", count["nosig"]),
               ("İmza öneriliyor ama engellenmedi", count["sig_nb"]),
               ("  İki satırda da sayılan (vendor'a göre değişiyor)", count["both"]),
               ("Seçili cihazlar" if selected else "İmza önerilen vendor'lar",
                ", ".join(name for _, name in shown) or "-")]
    if not devices:
        summary.append(("Vendor imzaları", note))
    if count["unknown"]:
        summary.append(("İmza bilgisi alınamadı (tekrar deneyin)", count["unknown"]))
    return _page(module, headers, by_result(recs, "_order", "Threat", "Aksiyon"), summary,
                 nosig=count["nosig"], sig_nb=count["sig_nb"])


def attachment(name):
    """Ek adı → (risk sırası, tip, öneri, uyarılar)."""
    name, warnings = base_name(name), []
    if RTLO in name:
        warnings.append("Sağdan sola (RTLO) karakterli ad: uzantı gizleniyor")
        name = name.replace(RTLO, "")
    _, *exts = name.lower().split(".")
    ext = exts[-1] if exts else ""
    rank, group, advice = MAIL_EXT.get(ext, (len(MAIL_GROUPS), "Diğer" if ext else "", ""))
    if rank == 0 and len(exts) > 1 and exts[-2] in DOC_EXTS:
        warnings.append(f"Çift uzantı (.{exts[-2]}.{ext}): kullanıcıyı yanıltmaya yönelik")
    return rank, group, advice, warnings


def email_page(rows):
    recs, count, passed = [], collections.Counter(), collections.Counter()
    for r in _module_rows(rows, EMAIL):
        rec, meta = base_record(r), r.get("_email") or {}
        files = sorted(attachment(f.get("name")) for f in r.get("_files") or [])
        groups = list(dict.fromkeys(group for _, group, _, _ in files if group))
        warnings = list(dict.fromkeys(w for *_, ws in files for w in ws))
        category = r.get("_category", "").lower()
        cves = ", ".join(r.get("_cves") or [])

        parts = ["E-posta güvenlik geçidinden (SEG) geçti → AV / sandbox politikası kontrol "
                 "edilmeli."]
        parts += [advice for _, _, advice, _ in files if advice]
        parts += [f"{w} → SEG'de bu tip adlar engellenmeli." for w in warnings]
        has_hash = bool(rec["SHA256"] or rec["SHA1"] or rec["MD5"])
        exploit = bool(cves) or "exploit" in category or "vulnerab" in category
        phishing = "phish" in category or "credential" in category
        if has_hash:
            parts.append("Hash'ler SEG ve EDR blok listesine eklenmeli.")
        if exploit:
            parts.append(f"Exploit içeriyor{f' ({cves})' if cves else ''} → istemci yazılımı "
                         "yamalanmalı.")
        if phishing:
            parts.append("Kimlik avı → URL rewrite / tıklama anında analiz ve SPF / DKIM / DMARC "
                         "kontrol edilmeli.")
        if "spoof" in category or "impersonat" in category:
            parts.append("Sahte gönderen → DMARC p=reject ve iç domain taklidi kuralı kontrol "
                         "edilmeli.")
        parts.append("Politika doğruysa SEG üreticisine case açılmalı.")
        if _is_open(r):
            count["exploit"] += exploit
            count["phishing"] += phishing
            count["ioc"] += has_hash
            passed.update(groups)
        recs.append({**rec, "Öneri": _advice(r, parts), "Ek Tipi": "\n".join(groups),
                     "Uyarı": "\n".join(warnings), "Ek / Dosya Adı": rec["Dosya Adı"],
                     "Konu": meta.get("subject", ""), "Gönderen": meta.get("sender", ""),
                     "_order": next((rank for rank, group, *_ in files if group), 99)})

    optional = {h for h in ("Uyarı", "Konu", "Gönderen") if not any(r[h] for r in recs)}
    headers = [h for h in ("Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon",
                           "Kategori", "Ek Tipi", "Uyarı", "Ek / Dosya Adı", "Konu", "Gönderen",
                           "SHA256", "MD5", "SHA1", "CVE", "MITRE Teknik", "Protokol Sonuçları",
                           "Öneri", "Açıklama", "VirusTotal", "Başlangıç (UTC)")
               if h not in optional]
    summary = [("Exploit içeren (Not Blocked)", count["exploit"]),
               ("Kimlik avı (Not Blocked)", count["phishing"]),
               ("Hash'i olan ek (Not Blocked)", count["ioc"]),
               *((f"  Geçen ek: {group}", n) for group, n in passed.most_common())]
    return _page(EMAIL, headers, by_result(recs, "_order", "Threat", "Aksiyon"), summary)


def exfil_page(rows):
    recs, passed = [], collections.Counter()
    for r in _module_rows(rows, EXFIL):
        nb, blocked = _protocols(r)
        parts = ["Veri dışarı çıkarılabildi → DLP ve egress politikası kontrol edilmeli."]
        parts += [f"{p}: {EXFIL_ADVICE[p]}" for p in nb if p in EXFIL_ADVICE]
        if nb and blocked:
            parts.append(f'{"/".join(blocked)} engellendi ama {"/".join(nb)} engellenmedi → '
                         "politikalar tutarlı olmalı.")
        if _is_open(r):
            passed.update(nb)
        recs.append({**base_record(r), "Öneri": _advice(r, parts)})
    headers = ["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon", "Kategori",
               "Protokol Sonuçları", "Dosya Adı", "MITRE Teknik", "Öneri", "Açıklama",
               "Başlangıç (UTC)"]
    return _page(EXFIL, headers, by_result(recs),
                 [(f"  Veri çıkan protokol: {p or '?'}", n) for p, n in passed.most_common()])


def _domain(url):
    try:
        return urlsplit(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        return ""


def url_page(rows):
    """Bu modülde aksiyon adı URL'nin kendisi, threat adı kategorisidir."""
    recs, passed = [], collections.Counter()
    for r in _module_rows(rows, URL):
        url, category = r["actionName"], r["threatName"]
        if _is_open(r):
            passed[category] += 1
        advice = _advice(r, [f"'{category}' kategorisi proxy / NGFW'de block ve SSL inspection "
                             "açık mı kontrol edilmeli. Politika doğruysa vendor'dan yeniden "
                             "kategorizasyon istenmeli."])
        recs.append({**base_record(r), "Kategori": category, "URL": url, "Domain": _domain(url),
                     "Öneri": advice})
    headers = ["Sonuç", "Threat ID", "Kategori", "Severity", "Action ID", "URL", "Domain",
               "Protokol Sonuçları", "Öneri", "VirusTotal", "Başlangıç (UTC)"]
    return _page(URL, headers, by_result(recs),
                 [(f"  {category}", n) for category, n in passed.most_common(10)])
