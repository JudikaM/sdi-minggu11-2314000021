from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from app import make_handler, read_api_key


def admin_request(base, key=None):
    headers = {"X-API-Key": key} if key is not None else {}
    try:
        response = urlopen(Request(base + "/admin/check", headers=headers), timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.status if hasattr(response, "status") else response.code, json.load(response)


@contextmanager
def running(key):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler("1.1.0", "security-lab", "normal", key))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


class SecretTests(unittest.TestCase):
    def test_missing_and_wrong_key_rejected(self):
        with running("training-example-key-123456789") as base:
            self.assertEqual(admin_request(base)[0], 401)
            self.assertEqual(admin_request(base, "wrong")[0], 401)

    def test_correct_key_does_not_echo_secret(self):
        key = "training-example-key-123456789"
        with running(key) as base:
            status, body = admin_request(base, key)
            self.assertEqual(status, 200)
            self.assertEqual(body, {"authorized": True})
            self.assertNotIn(key, json.dumps(body))

    def test_unconfigured_key_fails_closed(self):
        with running(None) as base:
            self.assertEqual(admin_request(base, "anything")[0], 503)

    def test_runtime_file_loading_and_invalid_file(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / "key.txt"
            file.write_text("training-example-key-123456789\n")
            self.assertEqual(read_api_key(file), "training-example-key-123456789")
            file.write_text("")
            with self.assertRaises(ValueError):
                read_api_key(file)
            with self.assertRaises(FileNotFoundError):
                read_api_key(Path(temp) / "missing")

    def test_old_key_rejected_after_reload(self):
        old = "old-training-key-1234567890"
        new = "new-training-key-1234567890"
        with running(new) as base:
            self.assertEqual(admin_request(base, old)[0], 401)
            self.assertEqual(admin_request(base, new)[0], 200)


if __name__ == "__main__":
    unittest.main()
