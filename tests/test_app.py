import contextlib
import io
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database  # noqa: E402
from app import create_app  # noqa: E402
from database import redact  # noqa: E402
from detector import analyze  # noqa: E402
from train import csv_rows, demo_rows, train  # noqa: E402


class DetectorTests(unittest.TestCase):
    def test_ordinary_links_are_low_risk(self):
        for url in ["https://www.google.com", "github.com", "https://en.wikipedia.org/wiki/Phishing",
                    "https://www.amazon.in/orders", "https://accounts.google.com/signin",
                    "https://pineapple.com", "https://onlinesbi.sbi"]:
            with self.subTest(url=url):
                self.assertEqual(analyze(url)["level"], "low")

    def test_phishing_patterns_are_high_risk(self):
        for url in ["http://paypa1-secure-login.example.xyz/verify",
                    "http://192.0.2.10/sbi/kyc-update.apk",
                    "http://paypal.com@198.51.100.7/login",
                    "https://paypal.com.account-verify.example.top/login",
                    "http://arnazon.com/login",
                    "javascript:alert(1)"]:
            with self.subTest(url=url):
                self.assertIn(analyze(url)["level"], ("high", "critical"))

    def test_lookalike_is_flagged(self):
        for url in ["paypa1.com", "g00gle.com", "faceboook.com"]:
            with self.subTest(url=url):
                self.assertNotEqual(analyze(url)["level"], "low")

    def test_lookalike_inside_longer_name(self):
        titles = [f["title"] for f in analyze("paypa1-secure.example.com")["findings"]]
        self.assertIn("Look-alike brand spelling", titles)

    def test_invalid_input(self):
        for url in ["", "hello", "two words.com", "ftp://example.com", "http://a.com:99999",
                    "http://[bad", "a" * 3000]:
            with self.subTest(url=url[:30]):
                with self.assertRaises(ValueError):
                    analyze(url)

    def test_redaction(self):
        self.assertEqual(redact("https://user:pw@example.com/a?token=1#x"),
                         "https://[removed]@example.com/a")
        self.assertEqual(redact("user:pw@example.com"), "[removed]@example.com")


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.client = create_app(os.path.join(self.tmp.name, "t.db"),
                                 os.path.join(self.tmp.name, "none.joblib")).test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_history_stats_and_clear(self):
        res = self.client.post("/api/scan", json={"url": "https://example.com/?secret=1"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.client.get("/api/history").json[0]["url"], "https://example.com/")
        self.assertEqual(self.client.get("/api/stats").json["total"], 1)
        self.assertEqual(self.client.delete("/api/history").status_code, 204)
        self.assertEqual(self.client.get("/api/stats").json["total"], 0)

    def test_bad_requests(self):
        for body in [None, [], {"url": 5}, {"url": ""}]:
            with self.subTest(body=body):
                self.assertEqual(self.client.post("/api/scan", json=body).status_code, 400)

    def test_rate_limit(self):
        codes = [self.client.post("/api/scan", json={"url": "a.com"}).status_code for _ in range(31)]
        self.assertEqual(codes[-1], 429)

    def test_home_page(self):
        res = self.client.get("/")
        self.assertIn(b"CyberShield", res.data)
        self.assertIn("Content-Security-Policy", res.headers)


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        self.client = create_app(self.db, os.path.join(self.tmp.name, "none")).test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, url):
        return self.client.post("/api/scan", json={"url": url}).json

    def test_false_alarms_fixed_and_bad_hosts_rejected(self):
        for url in ["https://s3.amazonaws.com/file", "https://www.google.co.uk",
                    "https://apply.com", "https://www.amazon.de"]:
            self.assertEqual(analyze(url)["level"], "low", url)
        for url in ["http://example..com", "http://-.com"]:
            with self.assertRaises(ValueError):
                analyze(url)

    def test_search_filter_delete_pdf_and_analytics(self):
        first = self.scan("https://example.com")
        second = self.scan("http://paypa1-secure-login.example.xyz/verify")
        self.assertEqual(len(self.client.get("/api/history?q=PAYPA1").json), 1)
        self.assertEqual(len(self.client.get("/api/history?level=low").json), 1)
        pdf = self.client.get(f"/api/report/{second['id']}.pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF"))
        data = self.client.get("/api/analytics?days=30").json
        self.assertEqual((len(data["daily"]), len(data["monthly"])), (30, 6))
        self.assertEqual(sum(map(sum, data["heatmap"])), 2)
        self.assertEqual(self.client.delete(f"/api/history/{first['id']}").status_code, 204)
        self.assertEqual(self.client.delete(f"/api/history/{first['id']}").status_code, 404)
        self.assertEqual(self.client.get("/api/stats").json["total"], 1)

    def test_batch_and_export(self):
        res = self.client.post("/api/batch", json={"csv": "name,url\na,example.com\nb,not valid\n"})
        self.assertEqual(res.json[0]["level"], "low")
        self.assertIn("error", res.json[1])
        self.assertIn(b"example.com", self.client.get("/api/export.csv").data)
        too_many = {"csv": "a.com\n" * 101}
        self.assertEqual(self.client.post("/api/batch", json=too_many).status_code, 400)

    def test_private_addresses_are_blocked(self):
        for url in ["http://127.0.0.1", "http://192.168.1.1", "http://169.254.169.254",
                    "http://[::1]/", "http://2130706433"]:
            with self.subTest(url=url), mock.patch("socket.create_connection") as connect:
                self.assertEqual(self.client.post("/api/check", json={"url": url}).status_code, 400)
                connect.assert_not_called()

    def test_old_database_is_upgraded(self):
        old = os.path.join(self.tmp.name, "old.db")
        with contextlib.closing(sqlite3.connect(old)) as conn, conn:
            conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, url TEXT, score INTEGER, "
                         "level TEXT, verdict TEXT, findings TEXT, created_at TEXT)")
            conn.execute("INSERT INTO scans VALUES (1,'a.com',45,'suspicious','Suspicious',"
                         "'[]','2026-12-05T10:00:00Z')")
        database.init_db(old)
        self.assertEqual(database.get_scan(old, 1)["level"], "medium")


class ModelTests(unittest.TestCase):
    def test_train_load_and_predict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "m.joblib")
            with contextlib.redirect_stdout(io.StringIO()):
                train(demo_rows(200), path, demo=True)
            client = create_app(os.path.join(tmp, "t.db"), path).test_client()
            ml = client.post("/api/scan", json={"url": "http://192.0.2.5/account/update"}).json["ml"]
            self.assertTrue(ml["demo"])
            self.assertGreater(ml["phishing_score"], 50)
            res = client.post("/api/scan", json={"url": "javascript:alert(1)"})
            self.assertIsNone(res.json["ml"])

    def test_csv_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "d.csv")
            with open(path, "w") as f:
                f.write("URL,label\nhttp://a.com,0\nhttp://b.com,1\n")
            self.assertEqual([y for _, y in csv_rows(path, "URL", "label", "0")], [1, 0])


if __name__ == "__main__":
    unittest.main()
