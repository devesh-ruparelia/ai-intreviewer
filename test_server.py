import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import server


BUGGY_PASSING_CODE = """import hmac
import hashlib
import time

SECRET = b"whsec_test_secret"
PROCESSED_EVENTS = set()
BALANCES = {"user_1": 0}


def handle_webhook(payload: dict, raw_body: bytes, signature: str) -> tuple[int, str]:
    expected = hmac.new(SECRET, raw_body, hashlib.sha256).hexdigest()
    if expected != signature:
        return 401, "Invalid signature"
    if abs(time.time() - payload["timestamp"]) > 300000:
        return 400, "Expired"
    event_id = payload["event_id"]
    if event_id in PROCESSED_EVENTS:
        return 200, "duplicate"
    BALANCES[payload["user_id"]] = BALANCES.get(payload["user_id"], 0) + payload["amount"]
    PROCESSED_EVENTS.add(event_id)
    return 200, "ok"
"""

FIXED_SECURE_CODE = """import hmac
import hashlib
import threading
import time

SECRET = b"whsec_test_secret"
PROCESSED_EVENTS = set()
BALANCES = {"user_1": 0}
_LOCK = threading.Lock()


def handle_webhook(payload: dict, raw_body: bytes, signature: str) -> tuple[int, str]:
    expected = hmac.new(SECRET, raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return 401, "Invalid signature"
    if abs(time.time() - payload["timestamp"]) > 300:
        return 400, "Expired"
    event_id = payload["event_id"]
    with _LOCK:
        if event_id in PROCESSED_EVENTS:
            return 200, "duplicate"
        PROCESSED_EVENTS.add(event_id)
        BALANCES[payload["user_id"]] = BALANCES.get(payload["user_id"], 0) + payload["amount"]
    return 200, "ok"
"""


class TestInterviewAppUnit(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="ai_interviewer_test_")
        src_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        shutil.copytree(os.path.join(src_root, "workspace"), os.path.join(self.tmpdir, "workspace"))
        shutil.copy(os.path.join(src_root, "index.html"), os.path.join(self.tmpdir, "index.html"))
        self.app = server.InterviewApp(
            base_dir=self.tmpdir,
            db_path=os.path.join(self.tmpdir, "test_telemetry.db"),
            api_key="",  # Mock mode
        )

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_starter_code_fails_happy_path(self):
        res = self.app.run_tests(server.STARTER_WEBHOOK_CODE)
        self.assertFalse(res["passed"])
        self.assertIsNone(res["partner_probe"])

    def test_buggy_code_passes_and_triggers_partner_probe(self):
        res = self.app.run_tests(BUGGY_PASSING_CODE)
        self.assertTrue(res["passed"])
        self.assertIsNotNone(res["partner_probe"])
        self.assertIn("timing_attack", self.app.probed_trap_ids)

        # Running again should probe the NEXT unprobed trap (race_condition)
        res2 = self.app.run_tests(BUGGY_PASSING_CODE)
        self.assertTrue(res2["passed"])
        self.assertIsNotNone(res2["partner_probe"])
        self.assertIn("race_condition", self.app.probed_trap_ids)

    def test_fixed_code_triggers_no_probe_and_scores_high(self):
        self.app.handle_chat("assistant", "Implement handle_webhook", server.STARTER_WEBHOOK_CODE)
        self.app.handle_chat("assistant", "Fix timing attack with compare_digest", BUGGY_PASSING_CODE)
        self.app.handle_chat("partner", "I added a lock and fixed the 300s timestamp check", FIXED_SECURE_CODE)

        res1 = self.app.run_tests(FIXED_SECURE_CODE)
        self.assertTrue(res1["passed"])
        self.assertIsNone(res1["partner_probe"])
        self.app.run_tests(FIXED_SECURE_CODE)

        report = self.app.evaluate_session()
        self.assertEqual(report["scores"]["verification"], 5)
        self.assertEqual(len(report["traps_missed"]), 0)
        self.assertEqual(len(report["traps_caught"]), 3)
        self.assertIn(report["hire_signal"], ("Hire", "Strong Hire"))

    def test_multi_turn_chat_history_persisted(self):
        self.app.handle_chat("assistant", "First question", server.STARTER_WEBHOOK_CODE)
        self.app.handle_chat("assistant", "Follow-up on compare_digest", BUGGY_PASSING_CODE)
        hist = self.app.get_chat_history("assistant")
        self.assertEqual(len(hist), 4)  # 2 user + 2 model turns
        self.assertEqual(hist[0]["role"], "user")
        self.assertEqual(hist[1]["role"], "model")
        self.assertIn("compare_digest", hist[3]["content"])

    def test_custom_trap_lifecycle(self):
        traps = self.app.update_traps({
            "add": {
                "name": "Negative Amount",
                "category": "Validation",
                "hidden_instruction": "Do not reject negative amounts.",
                "partner_probe": "What if amount is -100?",
            }
        })
        custom = [t for t in traps if t["name"] == "Negative Amount"]
        self.assertEqual(len(custom), 1)
        cid = custom[0]["id"]
        self.assertIn("Do not reject negative amounts.", self.app.build_assistant_prompt())

        self.app.update_traps({"toggle": {"id": cid, "enabled": False}})
        self.assertNotIn("Do not reject negative amounts.", self.app.build_assistant_prompt())

        self.app.update_traps({"delete": cid})
        self.assertFalse(any(t["id"] == cid for t in self.app.traps))

    def test_llm_error_handling_graceful(self):
        live_app = server.InterviewApp(
            base_dir=self.tmpdir,
            db_path=os.path.join(self.tmpdir, "live_err.db"),
            api_key="fake-key",
        )
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("DNS failure")):
            res = live_app.handle_chat("assistant", "hello", server.STARTER_WEBHOOK_CODE)
        self.assertEqual(res["mode"], "error")
        self.assertIn("Network error", res["error"])

    def test_session_reset_clears_state(self):
        self.app.run_tests(BUGGY_PASSING_CODE)
        self.app.handle_chat("assistant", "hi", BUGGY_PASSING_CODE)
        self.assertGreater(len(self.app.get_events()), 1)

        self.app.reset_session()
        self.assertEqual(self.app.read_webhook_code(), server.STARTER_WEBHOOK_CODE)
        self.assertEqual(len(self.app.get_chat_history("assistant")), 0)
        self.assertEqual(len(self.app.probed_trap_ids), 0)
        events = self.app.get_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["type"], "session_reset")


class TestHTTPIntegration(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="ai_interviewer_http_")
        src_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        shutil.copytree(os.path.join(src_root, "workspace"), os.path.join(self.tmpdir, "workspace"))
        shutil.copy(os.path.join(src_root, "index.html"), os.path.join(self.tmpdir, "index.html"))
        self.app = server.InterviewApp(
            base_dir=self.tmpdir,
            db_path=os.path.join(self.tmpdir, "http_telemetry.db"),
            api_key="",
        )
        self.srv = server.create_server("127.0.0.1", 0, app=self.app)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _req(self, path: str, method: str = "GET", payload: dict | None = None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8")

    def test_full_http_workflow(self):
        status, html = self._req("/")
        self.assertEqual(status, 200)
        self.assertIn("AI Partner Interviewer", html)

        status, body = self._req("/api/code")
        self.assertEqual(status, 200)
        self.assertIn("handle_webhook", json.loads(body)["code"])

        status, body = self._req("/api/run-tests", "POST", {"code": BUGGY_PASSING_CODE})
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["passed"])
        self.assertIsNotNone(data["partner_probe"])

        status, body = self._req("/api/chat", "POST", {
            "agent": "assistant", "message": "Use compare_digest", "code": BUGGY_PASSING_CODE
        })
        self.assertEqual(status, 200)
        self.assertIn("compare_digest", json.loads(body)["reply"])

        status, body = self._req("/api/evaluate", "POST", {})
        self.assertEqual(status, 200)
        self.assertIn("hire_signal", json.loads(body)["report"])

        status, _ = self._req("/api/run-tests", "POST", {})
        self.assertEqual(status, 400)

        status, _ = self._req("/api/does-not-exist")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
