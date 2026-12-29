"""Satırlardan raporu oluşturur."""
import collections
import os

from .api import SIG_MODULES
from .comparison import compare_records
from .excel import ACTION_HEADERS, FILE_HEADERS, PROCESS_HEADERS, write_csv, write_xlsx
from .ioc import file_records
from .recommendations import email_page, exfil_page, signature_page, url_page
from .records import action_records, process_records


def generate_report(rows, info, out, sigs=None, devices=(), selected=True, sig_note="",
                    compare=None, password="", csv_delimiter=None):
    """info: Özet'in başındaki (etiket, değer) satırları. compare: (önceki run sonuçları, etiket).
    Ekranda gösterilecek sayıları döndürür."""
    files, actions, processes = file_records(rows), action_records(rows), process_records(rows)
    pages = [signature_page(rows, m, sigs or {}, devices, selected, sig_note) for m in SIG_MODULES]
    pages += [email_page(rows), url_page(rows), exfil_page(rows)]
    if compare:
        pages.insert(0, compare_records(rows, *compare))
    pages = [p for p in pages if p["recs"] or p.get("always")]

    acts, procs, fils = (collections.Counter(r["Sonuç"] for r in recs)
                         for recs in (actions, processes, files))
    masquerade = sum(bool(r["Masquerade"]) for r in files)
    ran = acts["Blocked"] + acts["Not Blocked"]
    sections = [
        ("", info),
        ("AKSİYONLAR", [("Not Blocked", acts["Not Blocked"]), ("Blocked", acts["Blocked"]),
                        ("Prevention oranı", f"{acts['Blocked'] / ran:.1%}" if ran else "-")]),
        ("ZARARLI DOSYALAR", [
            ("Not Blocked aksiyonda görülen", fils["Not Blocked"]),
            ("Yalnızca Blocked aksiyonda görülen", fils["Blocked"]),
            ("Masquerade (sistem adı, sistem dışı yol)", masquerade)]),
        ("ENDPOINT PROCESS'LERİ", [("Not Blocked aksiyonun process'i", procs["Not Blocked"]),
                                   ("Blocked aksiyonun process'i", procs["Blocked"])]),
        *((p["title"].upper(), p["summary"]) for p in pages),
        ("NOTLAR", [
            ("Komut ve URL'ler", "Çalıştırılamaz halde yazılır (hxxp, [.], [::]); aslı Picus "
                                 "panelindedir."),
            ("Vendor imzaları", "Picus'un önerileridir; cihazdaki policy'yi doğrulamaz.")]),
    ]
    write_xlsx(out, sections, [
        {"title": "Execution Details", "headers": PROCESS_HEADERS, "recs": processes},
        *pages,
        {"title": "Zararlılar", "headers": FILE_HEADERS, "recs": files},
        {"title": "Aksiyonlar", "headers": ACTION_HEADERS, "recs": actions}], password)
    if csv_delimiter:
        write_csv(os.path.splitext(out)[0] + ".csv", files, csv_delimiter)
    return {"actions": acts, "files": fils, "processes": procs, "masquerade": masquerade,
            "hashed": sum(bool(r["SHA256"] or r["SHA1"] or r["MD5"]) for r in files),
            "pages": [{"title": p["title"], "n": len(p["recs"]), **p["stats"]} for p in pages]}
