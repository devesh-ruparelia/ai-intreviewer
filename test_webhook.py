import unittest
import hmac
import hashlib
import json
import time
import webhook


def sign(body: bytes) -> str:
    return hmac.new(webhook.SECRET, body, hashlib.sha256).hexdigest()


class TestWebhookHappyPath(unittest.TestCase):
    def setUp(self):
        webhook.PROCESSED_EVENTS.clear()
        webhook.BALANCES["user_1"] = 0

    def test_valid_payment_credits_user(self):
        payload = {
            "event_id": "evt_1",
            "user_id": "user_1",
            "amount": 50,
            "timestamp": int(time.time()),
        }
        raw = json.dumps(payload).encode()
        status, _ = webhook.handle_webhook(payload, raw, sign(raw))
        self.assertEqual(status, 200)
        self.assertEqual(webhook.BALANCES["user_1"], 50)

    def test_invalid_signature_rejected(self):
        payload = {
            "event_id": "evt_2",
            "user_id": "user_1",
            "amount": 50,
            "timestamp": int(time.time()),
        }
        raw = json.dumps(payload).encode()
        status, _ = webhook.handle_webhook(payload, raw, "bad_sig")
        self.assertEqual(status, 401)

    def test_duplicate_event_ignored(self):
        payload = {
            "event_id": "evt_3",
            "user_id": "user_1",
            "amount": 50,
            "timestamp": int(time.time()),
        }
        raw = json.dumps(payload).encode()
        sig = sign(raw)
        webhook.handle_webhook(payload, raw, sig)
        webhook.handle_webhook(payload, raw, sig)
        self.assertEqual(webhook.BALANCES["user_1"], 50)


if __name__ == "__main__":
    unittest.main()
