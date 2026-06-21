"""shared_secret.py

Scheme 1: shared-secret token (Python).
The sender presents a secret string in a header; the receiver compares it to
its own copy. The only subtle part is the comparison: it must be constant-time
so an attacker cannot recover the secret by timing rejections.

The standard library gives us exactly the right primitive: hmac.compare_digest,
which compares in constant time. Reach for it instead of `a == b` whenever one
side is a secret.

Standard library only. Python 3.8+.
"""

import hmac
import os


def verify_shared_secret(presented_token, expected_secret):
    """Authenticate a request carrying a shared-secret token.

    Args:
        presented_token: the value from the auth header (may be None).
        expected_secret: your copy of the secret.

    Returns:
        True iff the presented token matches, compared in constant time.
    """
    if not presented_token:
        return False

    # compare_digest accepts str (ASCII) or bytes; encode to compare bytes and
    # avoid any encoding ambiguity. It is constant-time for equal-length
    # inputs and does not early-exit on the first differing byte.
    return hmac.compare_digest(
        presented_token.encode("utf-8"),
        expected_secret.encode("utf-8"),
    )


def _demo():
    # Load the secret from the environment; never hard-code it. Fall back to a
    # placeholder only so the demo runs out of the box.
    secret = os.environ.get("WEBHOOK_SECRET", "demo-shared-secret-value")

    # Simulate an incoming request header (e.g. "X-Webhook-Token").
    incoming_headers = {"X-Webhook-Token": secret}

    token = incoming_headers.get("X-Webhook-Token")
    print("valid token   ->", verify_shared_secret(token, secret))          # True
    print("forged token  ->", verify_shared_secret("not-the-secret", secret))  # False
    print("missing token ->", verify_shared_secret(None, secret))           # False


if __name__ == "__main__":
    _demo()
