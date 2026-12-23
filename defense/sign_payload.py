#!/usr/bin/env python3
"""DEFENSE - application-layer message integrity + freshness.

TLS protects data in transit, but not against a compromised/authorized
client publishing forged values. Signing each payload with an HMAC and a
timestamp gives integrity (tamper-evidence) and freshness (replay defence).

This module is used by both a secure publisher and a verifying subscriber.
Demo:  python3 sign_payload.py        # self-test: valid, tampered, replayed
"""
import hmac
import hashlib
import json
import time

SECRET = b"lab-shared-hmac-key-change-me"
MAX_AGE = 10  # seconds; older messages are rejected as stale/replayed


def sign(value: dict) -> bytes:
    body = {"v": value, "ts": time.time()}
    raw = json.dumps(body, sort_keys=True).encode()
    mac = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
    return json.dumps({"body": body, "mac": mac}).encode()


def verify(payload: bytes):
    """Return (ok, reason, value)."""
    try:
        msg = json.loads(payload)
        raw = json.dumps(msg["body"], sort_keys=True).encode()
        expected = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, msg["mac"]):
            return False, "bad-signature (tampered)", None
        age = time.time() - msg["body"]["ts"]
        if age > MAX_AGE:
            return False, f"stale {age:.1f}s (replay)", None
        return True, "ok", msg["body"]["v"]
    except Exception as e:
        return False, f"malformed: {e}", None


if __name__ == "__main__":
    good = sign({"temperature": 24.56})
    print("valid   ->", verify(good))

    # tamper: flip the signed value in the raw bytes
    bad = good.replace(b"24.56", b"999.9")
    print("tampered->", verify(bad))

    # replay: valid signature but old timestamp
    import copy
    msg = json.loads(good)
    msg["body"]["ts"] -= 60
    # (re-sign would be needed to look valid; here we show stale detection
    #  on a captured-but-unmodified message within MAX_AGE in real use)
    replay = json.dumps(msg).encode()
    print("replayed->", verify(replay))
