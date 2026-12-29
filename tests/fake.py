"""Sentetik Picus API'si."""
import re


def action(aid, module, name, result, **detail):
    module_ids = {"File Download": 1, "Windows Endpoint": 2, "Web Application": 3,
                  "E-mail Infiltration": 4, "Data Exfiltration": 5, "URL Filtering": 9}
    return ({"action_id": aid, "action_display_id": aid + 5000, "node_id": 7, "action_name": name,
             "prevention": result},
            {"action_id": aid, "node_id": 7, "attack_module": module,
             "attack_module_id": module_ids[module], "started_at": 1700000000000, **detail})


def file_detail(name, digit):
    return {"module_based_results": {"file_details": [{"name": name, "sha256": digit * 64}]}}


THREATS = {
    1: [action(11, "File Download", "Loader indirme", "unblocked", **file_detail("loader.exe", "a"),
               protocol_based_result=[{"protocol": "http", "prevention": "blocked"},
                                      {"protocol": "https", "prevention": "unblocked"}]),
        action(12, "File Download", "Dropper indirme", "blocked", **file_detail("drop.dll", "b"))],
    2: [action(21, "Windows Endpoint", "Yetki yükseltme", "not_prevented",
               module_based_results={"process_results": [
                   {"name": "Process 1", "log_content": "ok",
                    "command": r"cmd.exe /c C:\Windows\Temp\svchost.exe -o out.txt"}]},
               frameworks={"mitre": {"technique_id": "T1036", "technique": "Masquerading"}}),
        action(22, "Windows Endpoint", "Çalışmayan", "not_tested")],
    3: [action(31, "Web Application", "SQL injection", "unblocked", cves=[{"name": "CVE-2024-1"}],
               owasp=["A03"])],
    4: [action(41, "E-mail Infiltration", "Zararlı ek", "unblocked", category="Phishing",
               email_subject="Fatura", **file_detail("fatura.pdf.exe", "c"))],
    5: [action(51, "Data Exfiltration", "Kart verisi", "unblocked",
               protocol_based_result=[{"protocol": "dns", "prevention": "unblocked"}])],
    9: [action(91, "URL Filtering", "http://kotu.example.com/x", "unblocked")],
}
RUNS = [{"id": 100, "status": "COMPLETED", "started_at": 1690000000000},
        {"id": 102, "status": "RUNNING", "started_at": 1710000000000},
        {"id": 101, "status": "COMPLETED", "started_at": 1700000000000}]
SIGNATURE = {"id": 1, "signature_id": "900", "name": "Loader"}


class FakeClient:
    def __init__(self, runs=RUNS, threats=THREATS, names=None, signatures=None, previous=None):
        self.runs, self.threats, self.names = runs, threats, names or {}
        self.signatures = signatures or {(1, 11): SIGNATURE}
        self.previous = previous or {}     # {aksiyon: önceki run'daki sonuç}

    def get(self, path, **params):
        if path == "/v1/simulations":
            return self.page([{"simulation_id": 1, "simulation_name": "Demo",
                               "status": "COMPLETED"}], "simulations", params)
        if path == "/v1/simulations/1":
            return {"simulation_name": "Demo", "agent": {"name": "agent-1"},
                    "simulation_run": self.runs}
        if path == "/v2/mitigation/devices":
            return {"devices": [{"id": 1, "device_name": "Vendor A"},
                                {"id": 2, "device_name": "Vendor B"}]}
        if path.endswith("/signatures"):
            dev, ids = int(path.split("/")[4]), map(int, params["action_ids"].split(","))
            return [self.signatures[dev, a] for a in ids if (dev, a) in self.signatures]
        if path.endswith("/threats"):
            old = self.previous if "/run/100/" in path else {}
            return self.page([{"threat_id": t, "threat_display_id": t + 900,
                               "threat_name": self.names.get(t, f"Threat {t}"), "severity": "High",
                               "objectives": [{"actions": [
                                   {**a, "prevention": old.get(a["action_id"], a["prevention"])}
                                   for a, _ in acts]}]}
                              for t, acts in self.threats.items()], "threats", params)
        threat = int(re.search(r"/threats/(\d+)/actions$", path).group(1))
        return self.page([d for _, d in self.threats[threat]], "actions", params)

    @staticmethod
    def page(items, key, params):
        start = params["offset"]
        return {key: items[start:start + 2], "pages": {"total_count": len(items)}}
