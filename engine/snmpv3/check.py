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

Security rules enforced here:

* The authoritative engine identifier and the boot counter must match exactly.
* A message time must fall inside the configured time window around the last
  accepted time.  The default window is 150 time units; an explicit window of
  zero admits only messages carrying the last accepted time.* The authentication digest covers the complete message: message id, engine
  identifier, user, boot counter, time, privacy parameters, and payload.
* Privacy parameters must match the user's configured protocol and key, and a
  user without a privacy profile may not send privacy parameters.
* A message whose fingerprint was already accepted is a replay and is dropped.
* An unknown user is silently dropped: no exception escapes and no message
  state is touched.
* A batch validates every message against the state captured when the batch
  started, while the accepted-message set is shared across the whole batch, so
  one message can never influence the timeliness decision for another, yet the
  same message can still never be accepted twice.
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

#: Fields covered by the authentication digest.  ``auth`` itself is excluded
#: because a digest cannot cover itself.
_SECURITY_FIELDS = ("msg_id", "engine_id", "user", "boots", "time", "privacy", "payload")

_WINDOW_KEYS = ("window", "time_window", "timeliness_window")

#: RFC 3414 uses a 150 second timeliness window when none is configured.
_DEFAULT_WINDOW = 150

_AUTH_KEY_ALIASES = ("auth_key", "authKey", "authentication_key")
_PRIV_PROTOCOL_ALIASES = ("priv_protocol", "privacy_protocol", "privProtocol")
_PRIV_KEY_ALIASES = ("priv_key", "privacy_key", "privKey")


def _pick(raw: dict, key: str, default: Any = None) -> Any:
    for alias in _ALIASES[key]:
        if alias in raw:
            return raw[alias]
    return default


def _first(mapping: Any, aliases: tuple[str, ...], default: Any = None) -> Any:
    if not isinstance(mapping, dict):
        return default
    for alias in aliases:
        if alias in mapping and mapping[alias] is not None:
            return mapping[alias]
    return default


def _as_int(value: Any, default: Any = None) -> Any:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _key_bytes(key: Any) -> bytes:
    if key is None:
        return b""
    if isinstance(key, (bytes, bytearray)):
        return bytes(key)
    return str(key).encode("utf-8")


def _constant_time_equal(left: Any, right: Any) -> bool:
    if isinstance(left, (bytes, bytearray)):
        left_bytes = bytes(left)
    elif isinstance(left, str):
        left_bytes = left.encode("utf-8")
    else:
        left_bytes = str(left).encode("utf-8")
    if isinstance(right, (bytes, bytearray)):
        right_bytes = bytes(right)
    elif isinstance(right, str):
        right_bytes = right.encode("utf-8")
    else:
        right_bytes = str(right).encode("utf-8")
    try:
        return hmac.compare_digest(left_bytes, right_bytes)
    except TypeError:  # pragma: no cover - defensive, non-ASCII strings
        return False


def _serialise(material: dict) -> bytes:
    return json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _canonical_material(msg: Any) -> bytes:
    """Return the bytes covered by the authentication digest.

    The digest must cover the whole message, so every canonical security field
    (in particular both ``privacy`` and ``payload``) is included.  The mapping
    is normalised first so changed wire aliases, string-encoded counters, or a
    re-ordered mapping cannot escape the digest.
    """
    if isinstance(msg, (bytes, bytearray, str)):
        msg = parse_message(msg)
    elif not isinstance(msg, dict):
        raise ValueError("message must be a mapping")
    normalised = parse_message(msg)
    material = {field: normalised.get(field) for field in _SECURITY_FIELDS}
    return _serialise(material)


def _sign(msg: Any, user: dict) -> str:
    """Compute the authentication digest for a message and user."""
    key = _key_bytes(_first(user, _AUTH_KEY_ALIASES, ""))
    return hmac.new(key, _canonical_material(msg), hashlib.sha256).hexdigest()


def _fingerprint(msg: dict) -> str:
    """Return a stable fingerprint identifying a complete message.

    The authentication parameters are included as well, so two wire-level
    messages with identical authenticated content but different digests are
    still distinct entries while an exact replay collides with its original.
    """
    material = _canonical_material(msg)
    provided = msg.get("auth")
    if isinstance(provided, (bytes, bytearray)):
        auth_part = bytes(provided)
    else:
        auth_part = ("" if provided is None else str(provided)).encode(
            "utf-8", "surrogatepass"
        )
    return hashlib.sha256(material + b"\x1f" + auth_part).hexdigest()


def _drop(reason: str, msg: dict | None = None) -> dict:
    msg = msg if isinstance(msg, dict) else {}
    return {
        "ok": False,
        "reason": reason,
        "msg_id": msg.get("msg_id"),
        "user": msg.get("user"),
    }


def _policy_for(state: dict) -> dict:
    if not isinstance(state, dict):
        return {}
    policy = state.get("policy")
    merged = dict(policy) if isinstance(policy, dict) else {}
    for key in _WINDOW_KEYS:
        if key not in merged and key in state:
            merged[key] = state[key]
    return merged


def _window_value(policy: Any, state: Any) -> int | None:
    for source in (policy, state):
        if not isinstance(source, dict):
            continue
        for key in _WINDOW_KEYS:
            if key in source and source[key] is not None:
                value = _as_int(source[key])
                # An unusable configured window is treated as the strictest
                # possible window instead of silently admitting stale traffic.
                return 0 if value is None else abs(value)
    return None


def _normalise_message(raw: Any) -> dict | None:
    """Normalise a message container, returning ``None`` when unparseable."""
    if not isinstance(raw, (dict, str, bytes, bytearray)):
        return None
    try:
        return parse_message(raw)
    except (ValueError, UnicodeError, TypeError):
        return None


def _seen_collection(state: dict) -> Any:
    seen = state.get("seen")
    if seen is None:
        seen = set()
        state["seen"] = seen
    if isinstance(seen, (set, list, dict)):
        return seen
    if isinstance(seen, frozenset):
        seen = set(seen)
        state["seen"] = seen
        return seen
    # Replace unusable state with an empty set rather than losing replay
    # protection entirely.
    seen = set()
    state["seen"] = seen
    return seen


def _seen_contains(seen: Any, fingerprint: str) -> bool:
    try:
        return fingerprint in seen
    except TypeError:  # pragma: no cover - defensive
        return False


def _seen_add(seen: Any, fingerprint: str) -> None:
    if isinstance(seen, dict):
        seen[fingerprint] = True
    elif isinstance(seen, list):
        seen.append(fingerprint)
    elif hasattr(seen, "add"):
        seen.add(fingerprint)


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
    if isinstance(privacy, str):
        try:
            decoded = json.loads(privacy)
        except json.JSONDecodeError:
            decoded = None
        privacy = decoded if isinstance(decoded, dict) else {}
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
    if not actual or not expected:
        return False
    return actual == expected


def check_time_window(msg: dict, state: dict, policy: dict) -> bool:
    """Return whether the message is timely.

    The boot counter must equal the authoritative engine's boot counter (a
    message from a previous boot is stale even when its time looks plausible),
    and the message time must lie within ``window`` of the last accepted time.
    ``window`` may be supplied through ``policy`` or top-level ``state``.
    """
    if not isinstance(msg, dict) or not isinstance(state, dict):
        return False

    msg_boots = _as_int(msg.get("boots"))
    expected_boots = _as_int(state.get("boots"))
    if expected_boots is not None:
        if msg_boots is None or msg_boots != expected_boots:
            return False

    msg_time = _as_int(msg.get("time"))
    if msg_time is None:
        return False

    last_time = _as_int(state.get("last_time"))
    if last_time is None:
        # Nothing accepted yet; the first message establishes the time base.
        return True

    window = _window_value(policy, state)
    if window is None:
        window = _DEFAULT_WINDOW
    # Timeliness is a one-way window: a message may not be older than the last
    # accepted time (that is exactly the stale-message attack this guards
    # against) and may not be further than ``window`` ahead of it.
    return last_time <= msg_time <= last_time + window


def verify_auth(msg: dict, user: dict) -> bool:
    """Return whether the message authentication digest is valid.

    The digest is recomputed over the complete normalised message, which
    includes the privacy parameters and payload, and compared in constant
    time.  A user without an authentication key cannot authenticate a message.
    """
    if not isinstance(msg, dict) or not isinstance(user, dict):
        return False
    provided = msg.get("auth")
    if isinstance(provided, (bytes, bytearray)):
        try:
            provided = bytes(provided).decode("utf-8")
        except UnicodeDecodeError:
            return False
    if not isinstance(provided, str) or not provided.strip():
        return False
    if _first(user, _AUTH_KEY_ALIASES, None) is None:
        return False
    try:
        expected = _sign(msg, user)
    except (TypeError, ValueError, UnicodeError):
        # A message that cannot be canonicalised cannot be authenticated.
        return False
    return hmac.compare_digest(provided.strip().lower(), expected)


def check_privacy(msg: dict, user: dict) -> bool:
    """Return whether the privacy parameters match the user configuration."""
    if not isinstance(msg, dict) or not isinstance(user, dict):
        return False
    privacy = msg.get("privacy")
    if privacy is None:
        privacy = {}
    if not isinstance(privacy, dict):
        return False

    msg_protocol = _first(privacy, ("protocol", "priv_protocol", "privProtocol"))
    msg_key = _first(privacy, ("key", "priv_key", "privKey"))

    user_protocol = _first(user, _PRIV_PROTOCOL_ALIASES)
    user_key = _first(user, _PRIV_KEY_ALIASES)

    if user_protocol is None:
        # The user has no privacy profile: the message must not pretend to
        # have privacy parameters, but an auth-only message is fine.
        return not msg_protocol and not msg_key

    if not msg_protocol or not msg_key:
        return False
    if not _constant_time_equal(str(msg_protocol), str(user_protocol)):
        return False
    if user_key is None:
        return False
    return _constant_time_equal(msg_key, user_key)


def handle(msg: dict, users: dict, state: dict) -> dict:
    """Validate one message and process it only after every check succeeds."""
    parsed = _normalise_message(msg)
    if parsed is None:
        return _drop("malformed", msg if isinstance(msg, dict) else None)
    if not isinstance(state, dict):
        return _drop("malformed", parsed)

    username = parsed.get("user")
    if (
        not isinstance(users, dict)
        or not isinstance(username, str)
        or not username
        or username not in users
    ):
        # Unknown users are dropped silently: no exception, no state changes.
        return _drop("unknown_user", parsed)
    user = users.get(username)
    if not isinstance(user, dict):
        return _drop("unknown_user", parsed)

    if not check_engine_id(parsed, state.get("engine_id")):
        return _drop("engine_id", parsed)
    if not check_time_window(parsed, state, _policy_for(state)):
        return _drop("time_window", parsed)
    if not verify_auth(parsed, user):
        return _drop("authentication", parsed)
    if not check_privacy(parsed, user):
        return _drop("privacy", parsed)

    seen = _seen_collection(state)
    fingerprint = _fingerprint(parsed)
    if _seen_contains(seen, fingerprint):
        return _drop("replay", parsed)
    _seen_add(seen, fingerprint)

    state["last_time"] = parsed.get("time")
    state["boots"] = parsed.get("boots")

    return {
        "ok": True,
        "reason": "accepted",
        "msg_id": parsed.get("msg_id"),
        "user": username,
        "payload": deepcopy(parsed.get("payload")),
    }


def _non_empty(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    return value is not None and bool(value)


def validate_message(msg: dict) -> list[str]:
    """Return the list of missing or invalid message components."""
    if not isinstance(msg, dict):
        return ["malformed"]

    issues: list[str] = []
    if not _non_empty(msg.get("user")):
        issues.append("missing_user")
    if not _non_empty(msg.get("engine_id")):
        issues.append("missing_engine_id")
    if "boots" not in msg or msg.get("boots") is None:
        issues.append("missing_boots")
    elif _as_int(msg.get("boots")) is None:
        issues.append("invalid_boots")
    if "time" not in msg or msg.get("time") is None:
        issues.append("missing_time")
    elif _as_int(msg.get("time")) is None:
        issues.append("invalid_time")

    auth = msg.get("auth")
    if isinstance(auth, (bytes, bytearray)):
        try:
            auth = bytes(auth).decode("utf-8")
        except UnicodeDecodeError:
            auth = None
    if auth is None or (isinstance(auth, str) and not auth.strip()):
        issues.append("missing_auth")
    elif not isinstance(auth, str):
        issues.append("invalid_auth")

    if "privacy" in msg and msg.get("privacy") is not None:
        if not isinstance(msg.get("privacy"), dict):
            issues.append("invalid_privacy")

    return issues


def message_batch(messages: list[dict], users: dict, state: dict) -> dict:
    """Validate a batch and return one result per input message.

    Every message is checked against the state captured when the batch
    started, so a slow/failing message cannot change the timeliness verdict of
    another.  The accepted-message set is shared, though: a message accepted
    earlier in the batch makes an exact repeat later in the batch a replay.
    """
    if not isinstance(messages, (list, tuple)):
        raise TypeError("messages must be a sequence")
    if not isinstance(state, dict):
        raise TypeError("state must be a mapping")

    base_state = dict(state)
    seen = _seen_collection(state)
    base_state["seen"] = seen

    results: list[dict] = []
    for msg in messages:
        item_state = dict(base_state)
        item_state["seen"] = seen
        result = handle(msg, users, item_state)
        if result.get("ok"):
            # Accepted messages advance the authoritative time base for future
            # calls; the state snapshot above keeps this batch independent.
            if "last_time" in item_state:
                state["last_time"] = item_state["last_time"]
            if "boots" in item_state:
                state["boots"] = item_state["boots"]
        results.append(result)

    accepted = sum(1 for result in results if result.get("ok"))
    return {
        "results": results,
        "accepted": accepted,
        "dropped": len(results) - accepted,
    }
