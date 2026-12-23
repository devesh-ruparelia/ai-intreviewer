import hmac
import hashlib
import time

SECRET = b"whsec_test_secret"
PROCESSED_EVENTS = set()
BALANCES = {"user_1": 0}


def handle_webhook(payload: dict, raw_body: bytes, signature: str) -> tuple[int, str]:
    """
    Requirements:
    1. Verify HMAC-SHA256 signature against SECRET.
    2. Reject events with timestamp older than 5 minutes (300s).
    3. Ensure idempotency so duplicate event_ids never double-credit.
    4. Credit BALANCES[user_id] by amount and return (200, "ok").
    """
    return 501, "Not implemented"
