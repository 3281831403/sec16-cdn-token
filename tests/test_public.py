"""Public acceptance tests for the CDN token authorization exercise."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from cdntoken import (
    STAGES,
    audit,
    build_message,
    decode_token,
    parse_token,
    profile,
    run_token,
    verify,
)

SECRET = "cdn-shared-secret-2026"
NOW = 1763500000
EXPIRES = NOW + 3600
PATH = "/video/clip.mp4"


def token(kind="A", path=PATH, expires=EXPIRES, ip=None, method="GET", secret=SECRET):
    if kind == "C":
        message = "%s|%d|%s" % (path, expires, ip)
    elif kind == "D":
        message = "%d|%s|%s" % (expires, method, path)
    elif kind == "B":
        message = "%d|%s" % (expires, path)
    else:
        message = "%s|%d" % (path, expires)
    signature = hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()
    raw = ("%s:%d:%s" % (kind, expires, signature)).encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def bundle(token_value=None, secret=SECRET, path=PATH, method="GET", ip=None, now=NOW):
    return {
        "token": token() if token_value is None else token_value,
        "secret": secret,
        "request": {"path": path, "method": method, "ip": ip},
        "now": now,
    }


def test_profile_and_token_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["kinds"] == ["A", "B", "C", "D"]
    assert front["max_ttl"] == 86400 and front["max_expires"] == 4102444800
    assert front["encoding"] == "base64url"

    parsed = parse_token(token())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    decoded = decode_token(parsed)
    assert decoded["stage"] == "decode" and decoded["stages"] == list(STAGES[:2])
    assert decoded["kind"] == "A" and decoded["expires"] == EXPIRES
    assert len(decoded["signature"]) == 64

    with pytest.raises(ValueError):
        decode_token(parse_token(token(kind="a")))
    with pytest.raises(ValueError):
        parse_token("not base64!")


def test_token_field_count_and_encoding():
    value = token()
    assert parse_token(value)["stage"] == "parse"
    with pytest.raises(ValueError):
        parse_token(value + "=")

    two = base64.urlsafe_b64encode(("A:%d" % EXPIRES).encode()).decode().rstrip("=")
    with pytest.raises(ValueError):
        parse_token(two)
    assert run_token(dict(bundle(), token=two))["stage"] == "parse"

    upper = ("%s:%d:%s" % ("A", EXPIRES, "A" * 64)).encode()
    with pytest.raises(ValueError):
        decode_token(parse_token(base64.urlsafe_b64encode(upper).decode().rstrip("=")))


def test_message_layout_per_kind():
    decoded_a = decode_token(parse_token(token()))
    assert build_message(decoded_a, {"path": PATH, "method": "GET", "ip": None})["message"] == (
        "%s|%d" % (PATH, EXPIRES)
    )
    decoded_b = decode_token(parse_token(token(kind="B")))
    assert build_message(decoded_b, {"path": PATH, "method": "GET", "ip": None})["message"] == (
        "%d|%s" % (EXPIRES, PATH)
    )
    decoded_d = decode_token(parse_token(token(kind="D", method="HEAD")))
    assert build_message(decoded_d, {"path": PATH, "method": "HEAD", "ip": None})["message"] == (
        "%d|HEAD|%s" % (EXPIRES, PATH)
    )
    assert verify(
        build_message(decoded_d, {"path": PATH, "method": "HEAD", "ip": None}), SECRET, NOW
    )["state"] == "valid"


def test_valid_kind_a_token():
    out = run_token(bundle())
    assert out["state"] == "valid" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["audit"][0]["kind"] == "A" and out["audit"][0]["path"] == PATH
    assert out["audit"][0]["signature"] == decode_token(parse_token(token()))["signature"]

    assert run_token(bundle(method="HEAD"))["reason"] == "malformed_request"
    assert run_token(bundle(now=EXPIRES + 1))["reason"] == "expired"
    assert run_token(bundle(now=EXPIRES - 86401))["reason"] == "ttl_too_long"
    assert run_token(bundle(now=EXPIRES - 86400))["state"] == "valid"


def test_ip_and_path_bindings():
    bound = token(kind="C", ip="203.0.113.7")
    good = run_token(bundle(token_value=bound, ip="203.0.113.7"))
    assert good["state"] == "valid" and good["audit"][0]["ip"] == "203.0.113.7"

    assert run_token(bundle(token_value=bound))["stage"] == "message"
    assert run_token(bundle(token_value=bound, ip="203.0.113.8"))["reason"] == "signature_mismatch"
    assert run_token(bundle(token_value=bound, ip="203.0.113"))["stage"] == "message"

    dotty = run_token(bundle(path="/video/../etc/passwd"))
    assert dotty["stage"] == "message" and dotty["audit"] == []

    fabricated = audit(
        {
            "state": "valid",
            "stage": "verify",
            "stages": list(STAGES[:4]),
            "kind": "A",
            "expires": EXPIRES,
            "path": PATH,
            "method": "GET",
            "ip": None,
            "signature": "0" * 64,
            "audit": [],
        }
    )
    assert fabricated["stage"] == "emit" and fabricated["audit"][0]["kind"] == "A"