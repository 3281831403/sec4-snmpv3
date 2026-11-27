"""Public tests for the SNMP v3 user security model exercise."""

from engine.snmpv3.check import (
    _sign,
    check_engine_id,
    check_time_window,
    message_batch,
    parse_message,
    validate_message,
    verify_auth,
)

USERS = {
    "alice": {
        "auth_key": "alice-auth-key",
        "priv_protocol": "aes128",
        "priv_key": "alice-priv-key",
    },
}


def _message(
    *,
    msg_id: str = "m-1",
    engine_id: str = "engine-a",
    user: str = "alice",
    boots: int = 1,
    time: int = 1000,
    payload: dict | None = None,
    privacy: dict | None = None,
) -> dict:
    msg = {
        "msg_id": msg_id,
        "engine_id": engine_id,
        "user": user,
        "boots": boots,
        "time": time,
        "privacy": privacy
        if privacy is not None
        else {"protocol": "aes128", "key": "alice-priv-key"},
        "payload": payload if payload is not None else {"oid": "1.3.6.1.2.1.1.1"},
    }
    msg["auth"] = _sign(msg, USERS[user])
    return msg


def test_parse_message_reads_all_security_fields() -> None:
    msg = _message()
    parsed = parse_message(msg)

    assert parsed["msg_id"] == "m-1"
    assert parsed["engine_id"] == "engine-a"
    assert parsed["user"] == "alice"
    assert parsed["boots"] == 1
    assert parsed["time"] == 1000
    assert parsed["auth"] == msg["auth"]
    assert parsed["privacy"] == {"protocol": "aes128", "key": "alice-priv-key"}
    assert parsed["payload"] == {"oid": "1.3.6.1.2.1.1.1"}

    incomplete = dict(msg)
    del incomplete["auth"]
    assert "missing_auth" in validate_message(parse_message(incomplete))


def test_engine_id_must_match_exactly() -> None:
    msg = _message(engine_id="engine-a")

    assert check_engine_id(msg, "engine-a") is True
    assert check_engine_id(msg, "engine-b") is False


def test_time_window_rejects_message_outside_policy() -> None:
    state = {"engine_id": "engine-a", "boots": 1, "last_time": 1000}
    msg = _message(time=1201)

    assert check_time_window(msg, state, {"window": 100}) is False


def test_verify_auth_detects_changed_payload() -> None:
    msg = _message(payload={"oid": "1.3.6.1.2.1.1.1", "value": "public"})
    msg["payload"]["value"] = "private"

    assert verify_auth(msg, USERS["alice"]) is False


def test_batch_messages_are_validated_independently() -> None:
    state = {
        "engine_id": "engine-a",
        "boots": 1,
        "last_time": 1000,
        "window": 100,
        "seen": set(),
    }
    first = _message(msg_id="batch-1", time=1090)
    second = _message(msg_id="batch-2", time=1185)

    result = message_batch([first, second], USERS, state)

    assert result["results"][0]["ok"] is True
    assert result["results"][1]["ok"] is False
    assert result["accepted"] == 1