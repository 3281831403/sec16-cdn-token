"""CDN token authorization: parse, decode, message, verify, emit."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

ERROR = "invalid cdn token"
STAGES = ("parse", "decode", "message", "verify", "emit")
KINDS = ("A", "B", "C", "D")
METHODS = ("GET", "HEAD")
B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
HEX = re.compile(r"^[0-9a-f]{64}$")
DIGITS = re.compile(r"^[0-9]{1,10}$")
PATH = re.compile(r"^/[A-Za-z0-9._~/-]{0,255}$")
IPV4 = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
MAX_TTL = 86400
MAX_EXPIRES = 4102444800
MAX_TOKEN = 256
MIN_SECRET = 8
MAX_SECRET = 64
REQUEST_KEYS = ("path", "method", "ip")
BUNDLE_KEYS = ("token", "secret", "request", "now")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def profile():
    """Report the token vocabulary and the validity budgets."""
    return {
        "stages": list(STAGES),
        "kinds": list(KINDS),
        "methods": list(METHODS),
        "max_ttl": MAX_TTL,
        "max_expires": MAX_EXPIRES,
        "max_token": MAX_TOKEN,
        "encoding": "base64url",
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "kind": None,
        "audit": [],
    }


def parse_token(token):
    """Decode the unpadded base64url token into its three fields."""
    if not isinstance(token, str) or not 1 <= len(token) <= MAX_TOKEN:
        _fail()
    if B64URL.match(token) is None:
        _fail()
    padding = "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode((token + padding).encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        _fail()
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != token:
        _fail()
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        _fail()
    parts = text.split(":")
    if len(parts) != 3:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "fields": parts,
        "audit": [],
    }


def decode_token(parsed):
    """Validate the kind, the expiry and the signature encoding."""
    if parsed.get("stage") != "parse":
        return parsed
    kind, expires_text, signature = parsed["fields"]
    if kind not in KINDS:
        _fail()
    if DIGITS.match(expires_text) is None:
        _fail()
    expires = _int(int(expires_text), 1, MAX_EXPIRES)
    if HEX.match(signature) is None:
        _fail()
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": list(STAGES[:2]),
        "kind": kind,
        "expires": expires,
        "signature": signature,
        "audit": [],
    }


def build_message(decoded, request):
    """Compose the signed message for the token kind and the request."""
    if decoded.get("stage") != "decode":
        return decoded
    _mapping(request, REQUEST_KEYS)
    path = request["path"]
    method = request["method"]
    ip = request["ip"]
    if not isinstance(path, str) or PATH.match(path) is None:
        _fail()
    segments = path.split("/")[1:]
    if len(segments) > 1 and any(
        segment in ("", ".", "..") for segment in segments
    ):
        _fail()
    if not isinstance(method, str) or method not in METHODS:
        _fail()
    kind = decoded["kind"]
    if kind == "C":
        if method != "GET":
            _fail()
        if not isinstance(ip, str) or IPV4.match(ip) is None:
            _fail()
        message = "%s|%d|%s" % (path, decoded["expires"], ip)
    elif kind == "D":
        if ip is not None:
            _fail()
        message = "%d|%s|%s" % (decoded["expires"], method, path)
    elif kind == "B":
        if ip is not None or method != "GET":
            _fail()
        message = "%d|%s" % (decoded["expires"], path)
    else:
        if ip is not None or method != "GET":
            _fail()
        message = "%s|%d" % (path, decoded["expires"])
    return {
        "state": "messaged",
        "stage": "message",
        "stages": list(STAGES[:3]),
        "kind": decoded["kind"],
        "expires": decoded["expires"],
        "signature": decoded["signature"],
        "path": path,
        "method": method,
        "ip": ip,
        "message": message,
        "audit": [],
    }


def verify(messaged, secret, now):
    """Recompute the token signature and enforce the validity window."""
    if messaged.get("stage") != "message":
        return messaged
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        _fail()
    expected = hmac.new(
        secret.encode("utf-8"), messaged["message"].encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, messaged["signature"]):
        return _rejected("verify", "signature_mismatch")
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        _fail()
    if now > messaged["expires"]:
        return _rejected("verify", "expired")
    if messaged["expires"] - now > MAX_TTL:
        return _rejected("verify", "ttl_too_long")
    return {
        "state": "valid",
        "stage": "verify",
        "stages": list(STAGES[:4]),
        "reason": "signature_verified",
        "kind": messaged["kind"],
        "expires": messaged["expires"],
        "path": messaged["path"],
        "method": messaged["method"],
        "ip": messaged["ip"],
        "signature": messaged["signature"],
        "audit": [],
    }


def audit(valid):
    """Emit the audit record for an accepted token."""
    if valid.get("state") != "valid":
        return valid
    state = dict(valid)
    state["stage"] = "emit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "kind": valid["kind"],
            "path": valid["path"],
            "method": valid["method"],
            "ip": valid["ip"],
            "expires": valid["expires"],
            "signature": valid["signature"],
        }
    ]
    return state


def run_token(bundle):
    """Drive parse, decode, message, verify and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_token(bundle["token"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_token")
    try:
        decoded = decode_token(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decode", "malformed_fields")
    try:
        messaged = build_message(decoded, bundle["request"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("message", "malformed_request")
    try:
        valid = verify(messaged, bundle["secret"], bundle["now"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("verify", "malformed_signature")
    if valid.get("state") != "valid":
        return valid
    return audit(valid)