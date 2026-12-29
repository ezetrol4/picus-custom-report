"""Aksiyonlar ve Execution Details sayfaları, sayfaların ortak alanları."""
from .api import executed
from .ioc import extract_files, split_processes

RESULT_ORDER = {"Not Blocked": 0, "Blocked": 1}
LOG_MAX = 3000
DETAIL_ERROR = ("Aksiyon detayı Picus API'den alınamadı; dosya / hash / imza bilgisi eksik "
                "olabilir (raporu tekrar çıkartın).")


def as_int(v):
    return int(v) if str(v).isdigit() else v


def file_col(files, key):
    return "\n".join(str(f[key]) for f in files if f.get(key))


def by_result(recs, *keys):
    keys = keys or ("Threat", "Aksiyon")
    return sorted(recs, key=lambda r: (RESULT_ORDER.get(r["Sonuç"], 2),
                                       *(r[k] if k.startswith("_") else str(r[k]) for k in keys)))


def base_record(r):
    """Bütün aksiyon sayfalarında kullanılabilen kolonlar; sayfa başlıkları hangisini seçerse."""
    files = r.get("_files") or []
    result = r["actionPreventionResult"]
    return {
        "Sonuç": result if executed(r) else "Çalışmadı",
        "Threat ID": as_int(r["threatId"]), "Threat": r["threatName"],
        "Severity": r.get("threatSeverity", ""),
        "Action ID": as_int(r["actionId"]), "Aksiyon": r["actionName"],
        "Açıklama": r.get("actionDescription", ""), "Kategori": r.get("_category", ""),
        "MITRE Taktik": r.get("actionMitreTactic", ""),
        "MITRE Teknik": r.get("actionMitreTechnique", ""),
        "Protokol Sonuçları": "\n".join(f"{p}: {v}" if p else v
                                        for p, v in r.get("_protocols") or []),
        "Dosya Adı": file_col(files, "name"), "SHA256": file_col(files, "sha256"),
        "SHA1": file_col(files, "sha1"), "MD5": file_col(files, "md5"),
        "CVE": "\n".join(r.get("_cves") or []), "OWASP": r.get("_owasp", ""),
        "CWE": r.get("_cwe", ""), "Kaynak": "\n".join(r.get("_sources") or []),
        "VirusTotal": r.get("_vt", ""), "Kullanıcı": r.get("_user", ""),
        "Başlangıç (UTC)": r.get("attackStartedTimeUTC", ""),
        "Picus Linki": r["actionPayloadOutputTabLink"],
    }


def action_records(rows):
    recs = []
    for r in rows:
        commands = split_processes(r["actionPayload"])
        names = dict.fromkeys(name.lower() for c in commands for _, name in extract_files(c))
        rec = base_record(r)
        if r.get("_detail_error"):
            rec["Açıklama"] = rec["Açıklama"] or DETAIL_ERROR
        recs.append({**rec, "İlgili Dosyalar": "\n".join(names),
                     "Payload (Komutlar)": "\n".join(f"[{i}] {c}"
                                                     for i, c in enumerate(commands, 1))})
    return by_result(recs, "Threat", "Başlangıç (UTC)")


def _platform(module):
    module = module.lower()
    return "Linux" if "linux" in module else "macOS" if "mac" in module else "Windows"


def process_records(rows):
    recs = []
    for r in filter(executed, rows):
        if "_processes" in r:
            if "endpoint" not in r["_module"].lower():
                continue
            procs, platform = r["_processes"], _platform(r["_module"])
        else:                              # CSV'de çıktı ve platform bilgisi yok
            procs, platform = [{"name": f"Process {i}", "command": c, "log": ""} for i, c in
                               enumerate(split_processes(r["actionPayload"]), 1)], ""
        for i, p in enumerate(procs):
            log = p["log"].strip()
            if len(log) > LOG_MAX:
                log = log[:LOG_MAX] + "\n...[kısaltıldı]"
            if p["command"].strip():
                recs.append({**base_record(r), "Platform": platform, "Process": p["name"],
                             "Komut": p["command"].strip(), "Çıktı": log, "_order": i})
    return by_result(recs, "Platform", "Threat", "Aksiyon", "_order")
