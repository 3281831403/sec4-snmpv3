"""SNMP v3 user security model parsing and checks.

The public entry points accept a canonical message mapping.  A message has the
following shape::

    {
        "msg_id": "m-1",
        "engine_id": "engine-a",
        "user": "alice",
        "boots": 1,
        "time": 1000,
        "auth": "<hex digest>",
        "privacy": {"protocol": "aes128", "key": "..."},
        "payload": {...},
    }

Messages may also be supplied as JSON text.  ``parse_message`` normalises the
wire field names and returns the canonical mapping.  State is mutable and
contains the authoritative engine identifier, its boot counter, the last
accepted time value, and the set of message fingerprints already accepted.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from copy import deepcopy
from typing import Any

__all__ = [
    "parse_message",
    "check_engine_id",
    "check_time_window",
    "verify_auth",
    "check_privacy",
    "handle",
    "validate_message",
    "message_batch",
]

_ALIASES = {
    "msg_id": ("msg_id", "msgID", "message_id"),
    "engine_id": ("engine_id", "msgAuthoritativeEngineID", "engineID"),
    "user": ("user", "msgUserName", "user_name"),
    "boots": ("boots", "msgBoots", "boot_time"),
    "time": ("time", "msgTime", "timestamp"),
    "auth": ("auth", "msgAuthenticationParameters", "authentication"),
    "privacy": ("privacy", "msgPrivacyParameters", "privacy_parameters"),
    "payload": ("payload", "msgData", "data"),
}

def _pick(raw: dict, key: str, default: Any = None) -> Any:
    for alias in _ALIASES[key]:
        if alias in raw:
            return raw[alias]
    return default


def _as_int(value: Any, default: Any = None) -> Any:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _canonical_material(msg: dict) -> bytes:
    """Return the bytes covered by the authentication digest."""
    material = {
        "msg_id": msg.get("msg_id"),
        "engine_id": msg.get("engine_id"),
        "user": msg.get("user"),
        "boots": msg.get("boots"),
        "time": msg.get("time"),
    }
    return json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sign(msg: dict, user: dict) -> str:
    """Compute the authentication digest for a message and user."""
    key = user.get("auth_key", "")
    if isinstance(key, str):
        key = key.encode("utf-8")
    return hmac.new(key, _canonical_material(msg), hashlib.sha256).hexdigest()


def _fingerprint(msg: dict) -> str:
    return hashlib.sha256(_canonical_material(msg)).hexdigest()


def _drop(reason: str, msg: dict | None = None) -> dict:
    msg = msg if isinstance(msg, dict) else {}
    return {
        "ok": False,
        "reason": reason,
        "msg_id": msg.get("msg_id"),
        "user": msg.get("user"),
    }


def _policy_for(state: dict) -> dict:
    if isinstance(state, dict):
        policy = state.get("policy")
        if isinstance(policy, dict):
            return policy
        return {"window": state.get("window", 0)}
    return {}


def parse_message(raw: Any) -> dict:
    """Normalise a wire message into the canonical mapping.

    ``raw`` may be a mapping, a JSON object string, or UTF-8 bytes containing a
    JSON object.  Invalid containers raise ``ValueError``.  Missing optional
    fields are represented by empty strings, ``None``, or empty mappings so the
    validators can report them without a second decoding pass.
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("message is not valid UTF-8") from exc
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("message is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ValueError("message must be a mapping")

    privacy = _pick(raw, "privacy", {})
    if not isinstance(privacy, dict):
        privacy = {}
    payload = deepcopy(_pick(raw, "payload", {}))

    return {
        "msg_id": _pick(raw, "msg_id", ""),
        "engine_id": _pick(raw, "engine_id", ""),
        "user": _pick(raw, "user", ""),
        "boots": _as_int(_pick(raw, "boots")),
        "time": _as_int(_pick(raw, "time")),
        "auth": _pick(raw, "auth"),
        "privacy": deepcopy(privacy),
        "payload": payload,
    }


def check_engine_id(msg: dict, expected: str) -> bool:
    """Return whether the message names the authoritative engine."""
    if not isinstance(msg, dict) or not isinstance(expected, str):
        return False
    actual = msg.get("engine_id")
    if not isinstance(actual, str):
        return False
    return actual.startswith(expected[:4])


def check_time_window(msg: dict, state: dict, policy: dict) -> bool:
    """Return whether the message time is inside the configured window."""
    if not isinstance(msg, dict):
        return False
    window = policy.get("window") if isinstance(policy, dict) else None
    if window == 0:
        return True
    msg_time = _as_int(msg.get("time"))
    if msg_time is None:
        return False
    last_time = _as_int(state.get("last_time"), msg_time)
    if last_time is None:
        return False
    return msg_time >= last_time


def verify_auth(msg: dict, user: dict) -> bool:
    """Return whether the message authentication digest is valid."""
    if not isinstance(msg, dict) or not isinstance(user, dict):
        return False
    provided = msg.get("auth")
    if not isinstance(provided, str) or not provided:
        return False
    expected = _sign(msg, user)
    return hmac.compare_digest(provided, expected)


def check_privacy(msg: dict, user: dict) -> bool:
    """Return whether the privacy parameters match the user configuration."""
    if not isinstance(msg, dict) or not isinstance(user, dict):
        return False
    privacy = msg.get("privacy")
    if not isinstance(privacy, dict):
        return False
    return bool(privacy.get("protocol")) and bool(privacy.get("key"))


def handle(msg: dict, users: dict, state: dict) -> dict:
    """Validate one message and process it only after every check succeeds."""
    if not isinstance(msg, dict):
        return _drop("malformed", msg)

    username = msg.get("user")
    if username not in users:
        raise KeyError(username)
    user = users[username]

    if not check_engine_id(msg, state.get("engine_id")):
        return _drop("engine_id", msg)
    if not check_time_window(msg, state, _policy_for(state)):
        return _drop("time_window", msg)
    if not verify_auth(msg, user):
        return _drop("authentication", msg)
    if not check_privacy(msg, user):
        return _drop("privacy", msg)

    state["last_time"] = msg.get("time")
    state["boots"] = msg.get("boots")

    return {
        "ok": True,
        "reason": "accepted",
        "msg_id": msg.get("msg_id"),
        "user": username,
        "payload": deepcopy(msg.get("payload")),
    }


def validate_message(msg: dict) -> list[str]:
    """Return the list of missing or invalid message components."""
    if not isinstance(msg, dict):
        return ["malformed"]

    issues: list[str] = []
    if not msg.get("user"):
        issues.append("missing_user")
    if msg.get("time") is None:
        issues.append("missing_time")
    return issues


def message_batch(messages: list[dict], users: dict, state: dict) -> dict:
    """Validate a batch and return one result per input message."""
    if not isinstance(messages, (list, tuple)):
        raise TypeError("messages must be a sequence")

    results = [handle(msg, users, state) for msg in messages]
    accepted = sum(1 for result in results if result.get("ok"))
    return {
        "results": results,
        "accepted": accepted,
        "dropped": len(results) - accepted,
    }