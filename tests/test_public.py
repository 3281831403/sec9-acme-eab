"""Public contract tests for the acme order finalizer."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from acme import (
    advance_order,
    advance_status,
    check_challenge,
    finalize_order,
    open_order,
    parse_identifier,
    parse_order,
    verify_eab,
)

KEYS = {"kid-1": b"e" * 32}
ACCOUNT = "acct-key-1"
URL = "https://acme.example.com/new-account"
ORDER = {"identifiers": ["example.com", "*.svc.example.com"], "profile": "short"}
CHALLENGES = [
    {"identifier": "example.com", "type": "http-01", "token": "tok-1", "status": "pending"},
    {"identifier": "*.svc.example.com", "type": "dns-01", "token": "tok-2", "status": "pending"},
]


def proof(header=None, payload=ACCOUNT, key=None, kid="kid-1"):
    header = {"alg": "HS256", "kid": kid, "url": URL} if header is None else header
    text = json.dumps(header, separators=(",", ":"))
    secret = KEYS.get(kid, b"z" * 32) if key is None else key
    digest = hmac.new(secret, (text + "." + payload).encode("utf-8"), hashlib.sha256).hexdigest()
    return {"protected": text, "payload": payload, "signature": digest}


def test_identifiers_and_orders() -> None:
    assert parse_identifier("example.com") == "example.com"
    assert parse_identifier("*.svc.example.com") == "*.svc.example.com"
    assert parse_order(ORDER)["identifiers"] == ["example.com", "*.svc.example.com"]
    with pytest.raises(ValueError):
        parse_identifier("localhost")
    with pytest.raises(ValueError):
        parse_identifier("a.*.example.com")
    with pytest.raises(ValueError):
        parse_identifier("Example.com")
    with pytest.raises(ValueError):
        parse_identifier("-a.example.com")
    with pytest.raises(ValueError):
        parse_order({"identifiers": ["a.example.com", "a.example.com"], "profile": "short"})
    with pytest.raises(ValueError):
        parse_order({"identifiers": [], "profile": "short"})
    with pytest.raises(ValueError):
        parse_order({"identifiers": ["a.example.com"], "profile": "tiny"})


def test_external_account_binding() -> None:
    assert verify_eab(proof(), KEYS, ACCOUNT, URL) == "kid-1"
    with pytest.raises(ValueError):
        verify_eab(proof(header={"alg": "HS1", "kid": "kid-1", "url": URL}), KEYS, ACCOUNT, URL)
    with pytest.raises(ValueError):
        verify_eab(proof(header={"alg": "HS256", "kid": "kid-1", "url": "https://acme.example.com/other"}), KEYS, ACCOUNT, URL)
    raised = proof()
    raised["signature"] = raised["signature"].upper()
    with pytest.raises(ValueError):
        verify_eab(raised, KEYS, ACCOUNT, URL)
    with pytest.raises(ValueError):
        verify_eab(proof(payload="other-key"), KEYS, ACCOUNT, URL)
    with pytest.raises(ValueError):
        verify_eab(proof(kid="ghost"), KEYS, ACCOUNT, URL)
    with pytest.raises(ValueError):
        verify_eab(proof(key=b"x" * 32), KEYS, ACCOUNT, URL)


def test_order_status_machine() -> None:
    assert advance_status("pending", "authorize") == "ready"
    assert advance_status("ready", "finalize") == "processing"
    assert advance_status("processing", "complete") == "valid"
    assert advance_status("processing", "fail") == "invalid"
    with pytest.raises(ValueError):
        advance_status("valid", "fail")
    with pytest.raises(ValueError):
        advance_status("pending", "finalize")
    with pytest.raises(ValueError):
        advance_status("ready", "authorize")
    with pytest.raises(ValueError):
        advance_status("invalid", "authorize")
    with pytest.raises(ValueError):
        advance_status("pending", "explode")
    with pytest.raises(ValueError):
        advance_status("expired", "authorize")


def test_challenge_compatibility() -> None:
    assert check_challenge("example.com", {"type": "http-01", "token": "tok-1", "status": "pending"}) is True
    assert check_challenge("*.svc.example.com", {"type": "dns-01", "token": "tok-2", "status": "pending"}) is True
    assert check_challenge("example.com", {"type": "tls-alpn-01", "token": "tok3", "status": "valid"}) is True
    with pytest.raises(ValueError):
        check_challenge("*.svc.example.com", {"type": "http-01", "token": "tok-3", "status": "pending"})
    with pytest.raises(ValueError):
        check_challenge("example.com", {"type": "http-01", "token": "tok 4", "status": "pending"})
    with pytest.raises(ValueError):
        check_challenge("example.com", {"type": "dns-01", "token": "tok-1", "status": "bogus"})
    with pytest.raises(ValueError):
        check_challenge("example.com", {"type": "sms-01", "token": "tok-1", "status": "pending"})


def test_finalize_pipeline() -> None:
    spec = {"order": ORDER, "eab": proof(), "keys": KEYS, "account_key": ACCOUNT, "url": URL, "challenges": CHALLENGES}
    session = open_order(spec)
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_order(session, "eab")
    parsed = advance_order(session, "parsed")
    assert parsed["stage"] == "parsed"
    assert session["order"] is None
    with pytest.raises(ValueError):
        advance_order(parsed, "parsed")
    with pytest.raises(ValueError):
        advance_order(parsed, "challenges")
    checked = advance_order(parsed, "eab")
    assert checked["kid"] == "kid-1"
    challenged = advance_order(checked, "challenges")
    finalized = advance_order(challenged, "finalized")
    expected = {
        "identifiers": ["example.com", "*.svc.example.com"],
        "profile": "short",
        "kid": "kid-1",
        "status": "valid",
        "challenge_types": ["http-01", "dns-01"],
    }
    assert finalized["result"] == expected
    assert finalize_order(spec) == expected