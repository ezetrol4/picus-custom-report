import contextlib
import io
import os
import tempfile
import unittest

from openpyxl import load_workbook

from picus_report import api, cli
from picus_report.comparison import compare_records
from picus_report.excel import defang
from picus_report.ioc import extract_files, file_records
from picus_report.recommendations import NO_MATCH, attachment, signature_page
from picus_report.report import generate_report
from picus_report.signatures import fetch_signatures

from .fake import FakeClient


def row(threat, action, node, result):
    return {"threatId": threat, "actionId": action, "_node": node, "threatName": "T",
            "actionName": "A", "actionPreventionResult": result}


class Runs(unittest.TestCase):
    def test_only_completed_runs(self):
        sim = FakeClient().get("/v1/simulations/1")
        self.assertEqual([r["id"] for r in api.last_runs(sim)], [101, 100])

    def test_no_completed_run(self):
        self.assertEqual(api.last_runs({"simulation_run": [{"id": 1, "status": "RUNNING"}]}),
                         [None, None])

    def test_unknown_result_is_reported(self):
        client = FakeClient()
        data = api.rows_from_api(client, 1, 101)
        self.assertEqual(len(data.rows), 8)
        self.assertEqual((data.errors, data.unknown), ([], {}))


class Comparison(unittest.TestCase):
    def changes(self, rows, prev):
        page = compare_records(rows, {k: (v, "T", "A") for k, v in prev.items()}, "Run 1")
        return [r["Değişim"] for r in page["recs"]], dict(page["summary"])

    def test_same_node(self):
        changes, _ = self.changes([row("1", "1", "a", "Not Blocked"), row("1", "2", "a", "Blocked")],
                                  {("1", "1", "a"): "Blocked", ("1", "2", "a"): "Not Blocked"})
        self.assertEqual(changes, ["Yeni açık", "Kapandı"])

    def test_agent_changed_single_node(self):
        changes, _ = self.changes([row("1", "1", "yeni", "Not Blocked")],
                                  {("1", "1", "eski"): "Blocked"})
        self.assertEqual(changes, ["Yeni açık"])

    def test_agent_changed_many_nodes_are_not_merged(self):
        changes, summary = self.changes(
            [row("1", "1", "c", "Not Blocked"), row("1", "1", "d", "Blocked")],
            {("1", "1", "a"): "Blocked", ("1", "1", "b"): "Not Blocked"})
        self.assertEqual(changes, [])
        self.assertEqual(
            summary["Karşılaştırılamayan aksiyon (agent değişmiş, birden çok node)"], 1)
        self.assertEqual(summary["Prevention oranı (önceki → şimdi)"], "50.0% → 50.0%")


    def test_only_some_nodes_changed(self):
        # a iki run'da da var, b gitti, c geldi: b ile c birbiriyle karşılaştırılmaz
        changes, summary = self.changes(
            [row("1", "1", "a", "Blocked"), row("1", "1", "c", "Not Blocked")],
            {("1", "1", "a"): "Not Blocked", ("1", "1", "b"): "Blocked"})
        self.assertEqual(changes, ["Yeni (önceki run'da yoktu / çalışmadı)", "Kapandı"])
        self.assertEqual(summary["Yeni açık (önce Blocked, şimdi Not Blocked)"], 0)

    def test_open_gap_on_removed_node(self):
        changes, _ = self.changes(
            [row("1", "1", "a", "Blocked"), row("1", "1", "c", "Blocked")],
            {("1", "1", "a"): "Blocked", ("1", "1", "b"): "Not Blocked"})
        self.assertEqual(changes, ["Bu run'da çalışmadı"])


class Files(unittest.TestCase):
    def test_extract(self):
        names = [n for _, n in extract_files(r'cmd.exe /c "C:\a\x.ps1" *.exe .exe 1.2')]
        self.assertEqual(names, ["cmd.exe", "x.ps1"])

    def test_builtin_only_when_masquerading(self):
        recs = {r["Dosya Adı"]: r for r in file_records(api.rows_from_api(FakeClient(), 1, 101).rows)}
        self.assertNotIn("cmd.exe", recs)
        self.assertEqual(recs["svchost.exe"]["Masquerade"], "Evet")

    def test_attachment(self):
        self.assertEqual(attachment("fatura.pdf.exe")[1], "Çalıştırılabilir / Script")
        self.assertTrue(attachment("fatura.pdf.exe")[3])
        self.assertFalse(attachment("fatura.pdf")[3])

    def test_defang(self):
        self.assertEqual(defang("http://a.example.com"), "hxxp://a[.]example[.]com")
        self.assertEqual(defang("Get-Item x::y"), "Get[-]Item x[::]y")


class Enrich(unittest.TestCase):
    def test_both_link_formats(self):
        class Client:
            def get(self, path, **params):
                self.path = path
                return {"file_name": "a.exe", "md5": "0" * 32}

        tail = "run/20/threat/30/display/40/action/50/node/60/tab/endpoint-execution-details"
        for link in (f"/simulation/10/{tail}", f"/scv/redirect/simulation/10/overview/{tail}"):
            client, r = Client(), {**row("40", "50", "60", "Blocked"),
                                   "actionPayloadOutputTabLink": "https://x" + link}
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.add_hashes(client, [r], "executed"), [])
            self.assertEqual(client.path, "/v1/simulations/10/run/20/threats/30/actions/50")
            self.assertEqual(r["_hashes"][0]["name"], "a.exe")

    def test_missing_link_is_reported(self):
        r = {**row("40", "50", "60", "Blocked"), "actionPayloadOutputTabLink": ""}
        with contextlib.redirect_stderr(io.StringIO()) as err:
            cli.add_hashes(None, [r], "executed")
        self.assertIn("1 aksiyonda Picus linki yok", err.getvalue())


class Report(unittest.TestCase):
    def test_workbook(self):
        client = FakeClient()
        rows = api.rows_from_api(client, 1, 101).rows
        devices = api.list_devices(client)
        sigs, errors, _ = fetch_signatures(client, rows, devices)
        self.assertEqual(errors, [])
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "rapor.xlsx")
            stats = generate_report(rows, [("Agent", "agent-1")], out, sigs, devices,
                                    compare=(api.run_results(client, 1, 100), "Run 100"),
                                    csv_delimiter=";")
            self.assertTrue(os.path.exists(os.path.join(tmp, "rapor.csv")))
            wb = load_workbook(out)
        self.assertEqual(wb.sheetnames, [
            "Özet", "Execution Details", "Karşılaştırma", "Network Infiltration", "Web Application",
            "E-mail Infiltration", "URL Filtering", "Data Exfiltration", "Zararlılar", "Aksiyonlar"])
        self.assertEqual((stats["actions"]["Not Blocked"], stats["actions"]["Blocked"]), (6, 1))
        summary = dict(r for r in wb["Özet"].values if r[0])
        self.assertIs(type(summary["Kimlik avı (Not Blocked)"]), int)
        self.assertEqual(summary["Prevention oranı"], "14.3%")

        def column(sheet, header):
            head, *body = wb[sheet].values
            return [r[head.index(header)] for r in body]
        self.assertEqual(column("Network Infiltration", "Vendor A İmzası"),
                         ["900 - Loader", "ENGELLENDİ"])
        self.assertEqual(column("Network Infiltration", "Vendor B İmzası"),
                         [NO_MATCH, "ENGELLENDİ"])
        network = signature_page(rows, api.NETWORK, sigs, devices, True)
        self.assertEqual((network["stats"]["nosig"], network["stats"]["sig_nb"]), (1, 1))
        self.assertEqual(
            dict(network["summary"])["  İki satırda da sayılan (vendor'a göre değişiyor)"], 1)
        self.assertEqual(column("URL Filtering", "URL"), ["hxxp://kotu[.]example[.]com/x"])


if __name__ == "__main__":
    unittest.main()
