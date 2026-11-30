import threading
import unittest
from http.server import ThreadingHTTPServer
from app import biaya, make_handler
from smoke import check, get


class UnitTests(unittest.TestCase):
    def test_contract(self):
        for value, expected in [(0, 0), (49_999, 0), (50_000, 500), (50_001, 500),
                                (275_550, 2755), (499_999, 4999), (500_000, 5000), (900_000, 5000)]:
            with self.subTest(value=value):
                self.assertEqual(biaya(value), expected)

    def test_invalid(self):
        for value in [-1, "50000", 1.5, True, None]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                biaya(value)


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server, thread in self.servers:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def start(self, mode="normal"):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler("1.0.0", "staging", mode))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append((server, thread))
        return "http://127.0.0.1:" + str(server.server_port)

    def test_normal_smoke(self):
        self.assertEqual(check(self.start(), "1.0.0", "staging")["status"], "PASS")

    def test_maintenance_health_pass_business_fail(self):
        base = self.start("maintenance")
        self.assertEqual(get(base, "/health")[0], 200)
        self.assertEqual(get(base, "/biaya?amount=50000")[0], 503)
        with self.assertRaises(ValueError):
            check(base, "1.0.0", "staging")

    def test_wrong_environment_rejected(self):
        with self.assertRaises(ValueError):
            check(self.start(), "1.0.0", "production")

    def test_bad_amount_and_route(self):
        base = self.start()
        for path in ["/biaya", "/biaya?amount=abc", "/biaya?amount=2&amount=3"]:
            self.assertEqual(get(base, path)[0], 400)
        self.assertEqual(get(base, "/unknown")[0], 404)


if __name__ == "__main__":
    unittest.main()
