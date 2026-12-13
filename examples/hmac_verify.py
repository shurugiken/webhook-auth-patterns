"""hmac_verify.py

Scheme 2: HMAC-SHA256 signature (GitHub / Stripe style), in Python.
The sender and receiver share a secret key. The sender computes
    HMAC-SHA256(secret, f"{timestamp}.{raw_body}")
and sends the hex digest in a header plus the timestamp. The receiver
recomputes it over the EXACT raw bytes, compares in constant time, and enforces
a replay window on the timestamp.

Standard library only (hmac + hashlib). Python 3.8+.
"""

import hashlib
import hmac
import json
import os
import re
import time


def _compute_signature(secret, signed_payload):
    """Return the hex HMAC-SHA256 of `signed_payload` under `secret`."""
    return hmac.new(
        secret.encode("utf-8"),
        signed_payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_hmac_webhook(
    raw_body,
    signature_hex,
    timestamp,
    secret,
    tolerance_sec=300,
    now_sec=None,
):
    """Verify an HMAC-SHA256-signed webhook.

    Args:
        raw_body:      raw request body, exactly as received (str).
        signature_hex: hex digest from the signature header.
        timestamp:     unix seconds from the timestamp header.
        secret:        shared secret key.
        tolerance_sec: replay window in seconds (default 5 minutes).
        now_sec:       override "now" (for tests).

    Returns:
        (ok: bool, reason: str | None)
    """
    if not isinstance(signature_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", signature_hex):
        return False, "malformed signature"
    if now_sec is None:
        now_sec = int(time.time())

    # 1) Replay window: reject stale or future-dated requests. The timestamp is
    #    part of the signed payload below, so it cannot be rewritten without
    #    invalidating the signature.
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False, "bad timestamp"
    if abs(now_sec - ts) > tolerance_sec:
        return False, "timestamp outside tolerance window"

    # 2) Recompute over the SIGNED payload: f"{ts}.{raw_body}". Hash the raw
    #    bytes you received, never a re-serialized object.
    expected = _compute_signature(secret, f"{ts}.{raw_body}")

    # 3) Constant-time compare. compare_digest does NOT early-exit on the first
    #    differing byte, so it does not leak the secret via timing.
    if not hmac.compare_digest(expected, signature_hex.lower()):
        return False, "signature mismatch"

    # 4) Idempotency hook (application-specific): record the event id / signature
    #    in a short-TTL store and reject duplicates within the window, e.g.
    #    if store.seen(signature_hex): return False, "replay"
    #    store.remember(signature_hex, ttl=tolerance_sec)

    return True, None


def _demo():
    secret = os.environ.get("WEBHOOK_SECRET", "demo-hmac-secret")

    # Simulate the SENDER signing an event.
    body = json.dumps({"id": "evt_123", "type": "order.created"})
    ts = int(time.time())
    sig = _compute_signature(secret, f"{ts}.{body}")

    # Now act as the RECEIVER.
    print("valid          ->", verify_hmac_webhook(body, sig, ts, secret))
    print(
        "tampered body  ->",
        verify_hmac_webhook(
            body.replace("order.created", "order.refunded"), sig, ts, secret
        ),
    )
    print(
        "stale (replay) ->",
        verify_hmac_webhook(body, sig, ts, secret, now_sec=ts + 3600),
    )


if __name__ == "__main__":
    _demo()
