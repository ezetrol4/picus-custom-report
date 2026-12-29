"""ornek_rapor.xlsx'i üretir. Bütün veriler uydurmadır.

python -m examples.ornek_rapor
"""
import hashlib
import os

from picus_report import api
from picus_report.report import generate_report
from picus_report.signatures import fetch_signatures
from tests.fake import FakeClient, action

NB, B = "unblocked", "blocked"


def file(name):
    digest = hashlib.sha256(f"ornek {name}".encode()).hexdigest()
    return {"module_based_results": {"file_details": [{"name": name, "sha256": digest}]}}


def protocols(**results):
    return {"protocol_based_result": [{"protocol": p, "prevention": r}
                                      for p, r in results.items()]}


def command(text, output, technique_id, technique):
    return {"module_based_results": {"process_results": [
                {"name": "Process 1", "command": text, "log_content": output}]},
            "frameworks": {"mitre": {"technique_id": technique_id, "technique": technique}}}


NAMES = {1: "Örnek Loader Kampanyası", 2: "Örnek Ransomware Kampanyası", 3: "Örnek APT Senaryosu",
         4: "SQL Injection", 5: "Cross Site Scripting", 6: "Örnek Kimlik Avı Kampanyası",
         7: "Kredi Kartı Verisi Sızdırma", 8: "Phishing", 9: "Malware"}
THREATS = {
    1: [action(11, "File Download", "Loader indirme denemesi", NB, **file("ornek-loader.exe"),
               **protocols(http=B, https=NB)),
        action(12, "File Download", "Loader DLL indirme denemesi", NB, **file("ornek-loader.dll"),
               **protocols(http=NB, https=NB))],
    2: [action(13, "File Download", "Ransomware indirme denemesi", B, **file("ornek-locker.exe"),
               **protocols(http=B, https=B)),
        action(14, "File Download", "Dropper indirme denemesi", NB, **file("ornek-dropper.js"),
               **protocols(http=NB, https=NB))],
    3: [action(21, "Windows Endpoint", "Sistem bilgisi toplama", NB, **command(
            "cmd.exe /c whoami /all > ornek-cikti.txt", "ornek\\kullanici", "T1033",
            "System Owner/User Discovery")),
        action(22, "Windows Endpoint", "Sistem adıyla sahte dosya", NB, **command(
            r"C:\Users\Public\svchost.exe --ornek", "", "T1036", "Masquerading")),
        action(23, "Windows Endpoint", "Zamanlanmış görev", B, **command(
            r"schtasks.exe /create /tn Ornek /tr C:\Temp\ornek.ps1", "Access is denied.",
            "T1053", "Scheduled Task/Job"))],
    4: [action(31, "Web Application", "Login formunda SQL injection", NB, owasp=["A03 Injection"],
               cves=["CVE-0000-0001"], **protocols(http=NB)),
        action(32, "Web Application", "UNION tabanlı SQL injection", B, owasp=["A03 Injection"],
               **protocols(http=B))],
    5: [action(33, "Web Application", "Yansıtılan XSS", NB, owasp=["A03 Injection"],
               **protocols(http=NB))],
    6: [action(41, "E-mail Infiltration", "Çift uzantılı ek", NB, category="Phishing",
               email_subject="Fatura bilgisi", sender="gonderen@example.com",
               **file("fatura.pdf.exe")),
        action(42, "E-mail Infiltration", "Makrolu belge", B, category="Malicious Code",
               **file("teklif.docm"))],
    7: [action(51, "Data Exfiltration", "Kart verisi gönderimi", NB,
               **protocols(dns=NB, http=B, https=NB))],
    8: [action(91, "URL Filtering", "http://giris.example.com/hesap", NB),
        action(92, "URL Filtering", "http://odeme.example.net/", B)],
    9: [action(93, "URL Filtering", "http://indir.example.org/ornek.exe", NB)],
}
SIGNATURES = {(1, 11): {"id": 1, "signature_id": "900001", "name": "Ornek.Loader.Download"},
              (2, 14): {"id": 2, "signature_id": "900002", "name": "Ornek.Dropper.JS"},
              (2, 31): {"id": 3, "signature_id": "900003", "name": "SQL.Injection.Login"}}
PREVIOUS = {12: B, 13: NB, 23: NB, 32: NB}


def main():
    client = FakeClient(threats=THREATS, names=NAMES, signatures=SIGNATURES, previous=PREVIOUS)
    rows = api.rows_from_api(client, 1, 101).rows
    devices = api.list_devices(client)
    sigs, _, _ = fetch_signatures(client, rows, devices)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ornek_rapor.xlsx")
    generate_report(rows, [("Simülasyon / Run", "Örnek simülasyon (uydurma veri)"),
                           ("Agent", "ornek-agent")], out, sigs, devices,
                    compare=(api.run_results(client, 1, 100), "Örnek önceki run"))
    print(out)


if __name__ == "__main__":
    main()
