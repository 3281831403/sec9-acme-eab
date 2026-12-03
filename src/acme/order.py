"""ACME order intake: external account binding, identifier grammar, challenge
compatibility and the five stage finalize pipeline.

A finalize walks ``received -> parsed -> eab -> challenges -> finalized``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

STAGES = ("received", "parsed", "eab", "challenges", "finalized")
PROFILES = ("short", "long")
CHALLENGE_TYPES = ("http-01", "dns-01", "tls-alpn-01")
CHALLENGE_STATUSES = ("pending", "processing", "valid", "invalid")
EVENTS = ("authorize", "finalize", "complete", "fail")

TRANSITIONS = {
    "pending": {"authorize": "ready"},
    "ready": {"finalize": "processing"},
    "processing": {"complete": "valid", "fail": "invalid"},
    "valid": {},
    "invalid": {},
}

_HEX = set("0123456789abcdef")
_LABEL = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_TOKEN = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


def parse_identifier(text):
    """Validate one dns identifier with an optional leading wildcard."""
    if not isinstance(text, str) or not 1 <= len(text) <= 253:
        raise ValueError("identifiers hold one to two hundred and fifty three characters")
    body = text[2:] if text.startswith("*.") else text
    if "*" in body:
        raise ValueError("a wildcard takes the leading label only")
    labels = body.split(".")
    if len(labels) < 2:
        raise ValueError("identifiers carry at least two labels")
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError("identifier labels hold one to sixty three characters")
        if label[0] == "-" or label[-1] == "-":
            raise ValueError("identifier labels cannot start or end with a dash")
        if any(char not in _LABEL for char in label):
            raise ValueError("identifiers allow lowercase letters, digits and dashes")
    return text


def parse_order(doc):
    """Validate one order document."""
    if not isinstance(doc, dict) or set(doc) != {"identifiers", "profile"}:
        raise ValueError("an order holds identifiers and profile")
    listed = doc["identifiers"]
    if not isinstance(listed, (list, tuple)) or not 1 <= len(listed) <= 8:
        raise ValueError("an order names one to eight identifiers")
    seen = []
    for entry in listed:
        name = parse_identifier(entry)
        if name in seen:
            raise ValueError("identifiers must be unique within an order")
        seen.append(name)
    profile = doc["profile"]
    if profile not in PROFILES:
        raise ValueError("unknown order profile")
    return {"identifiers": seen, "profile": profile}


def _protected(proof):
    """Validate the shape of one external account binding proof."""
    if not isinstance(proof, dict) or set(proof) != {"protected", "payload", "signature"}:
        raise ValueError("a binding proof holds protected, payload and signature")
    text = proof["protected"]
    if not isinstance(text, str) or not text:
        raise ValueError("the protected header is a non empty json string")
    try:
        header = json.loads(text)
    except ValueError:
        raise ValueError("the protected header is json") from None
    if not isinstance(header, dict) or set(header) != {"alg", "kid", "url"}:
        raise ValueError("the protected header holds alg, kid and url")
    for key in ("alg", "kid", "url"):
        if not isinstance(header[key], str) or not header[key]:
            raise ValueError("the protected header values are non empty strings")
    if not isinstance(proof["payload"], str) or not proof["payload"]:
        raise ValueError("the payload is a non empty string")
    if not isinstance(proof["signature"], str):
        raise ValueError("the signature is a string")
    return header


def verify_eab(proof, keys, account_key, url):
    """Verify an external account binding and return the key id."""
    header = _protected(proof)
    if not isinstance(keys, dict) or not keys:
        raise ValueError("the binding key table is non empty")
    if not isinstance(account_key, str) or not account_key:
        raise ValueError("the account key is a non empty string")
    if not isinstance(url, str) or not url:
        raise ValueError("the expected url is a non empty string")
    if header["alg"] != "HS256":
        raise ValueError("the binding algorithm is HS256 only")
    if header["url"] != url:
        raise ValueError("the binding url does not match this request")
    kid = header["kid"]
    if kid not in keys:
        raise ValueError("the binding names an unknown key id")
    secret = keys[kid]
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise ValueError("binding keys are non empty bytes")
    if proof["payload"] != account_key:
        raise ValueError("the payload must equal the account key")
    signature = proof["signature"]
    if len(signature) != 64 or any(char not in _HEX for char in signature):
        raise ValueError("the binding signature is a lowercase hex digest")
    expected = hmac.new(
        bytes(secret), (proof["protected"] + "." + proof["payload"]).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise ValueError("the binding signature does not verify")
    return kid


def check_challenge(identifier, challenge):
    """Require a challenge type that can serve this identifier."""
    name = parse_identifier(identifier)
    if not isinstance(challenge, dict) or set(challenge) != {"type", "token", "status"}:
        raise ValueError("a challenge holds type, token and status")
    ctype = challenge["type"]
    if ctype not in CHALLENGE_TYPES:
        raise ValueError("unknown challenge type")
    if name.startswith("*.") and ctype != "dns-01":
        raise ValueError("a wildcard identifier accepts dns-01 only")
    token = challenge["token"]
    if not isinstance(token, str) or not 1 <= len(token) <= 64:
        raise ValueError("challenge tokens hold one to sixty four characters")
    if any(char not in _TOKEN for char in token):
        raise ValueError("challenge tokens are base64url text")
    if challenge["status"] not in CHALLENGE_STATUSES:
        raise ValueError("unknown challenge status")
    return True


def advance_status(current, event):
    """Apply one order status event and return the next status."""
    if current not in TRANSITIONS:
        raise ValueError("unknown order status")
    if not isinstance(event, str) or event not in EVENTS:
        raise ValueError("unknown order event")
    target = TRANSITIONS[current].get(event)
    if target is None:
        raise ValueError("this status does not accept that event")
    return target


def _check_challenges(order, challenges):
    """Require every challenge to belong to the order and fit its identifier."""
    if not isinstance(challenges, (list, tuple)) or not challenges:
        raise ValueError("an order needs at least one challenge")
    if len(challenges) > 16:
        raise ValueError("an order carries at most sixteen challenges")
    types = []
    for entry in challenges:
        if not isinstance(entry, dict) or set(entry) != {"identifier", "type", "token", "status"}:
            raise ValueError("a challenge entry holds identifier, type, token and status")
        if entry["identifier"] not in order["identifiers"]:
            raise ValueError("a challenge names an identifier outside the order")
        check_challenge(entry["identifier"], {"type": entry["type"], "token": entry["token"], "status": entry["status"]})
        types.append(entry["type"])
    return types


def open_order(spec):
    """Open a finalize session in the received stage, copying the spec."""
    if not isinstance(spec, dict) or set(spec) != {"order", "eab", "keys", "account_key", "url", "challenges"}:
        raise ValueError("a spec holds order, eab, keys, account_key, url and challenges")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "order": None,
        "kid": None,
        "types": None,
        "status": None,
        "result": None,
    }


def advance_order(session, stage):
    """Move a finalize exactly one stage forward and return the new state."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live finalize")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("finalize stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        state["order"] = parse_order(state["spec"]["order"])
    elif stage == "eab":
        state["kid"] = verify_eab(
            state["spec"]["eab"], state["spec"]["keys"], state["spec"]["account_key"], state["spec"]["url"]
        )
    elif stage == "challenges":
        state["types"] = _check_challenges(state["order"], state["spec"]["challenges"])
    else:
        status = advance_status("pending", "authorize")
        status = advance_status(status, "finalize")
        state["status"] = advance_status(status, "complete")
        state["result"] = {
            "identifiers": list(state["order"]["identifiers"]),
            "profile": state["order"]["profile"],
            "kid": state["kid"],
            "status": state["status"],
            "challenge_types": list(state["types"]),
        }
    state["stage"] = stage
    return state


def finalize_order(spec):
    """Run the whole finalize pipeline and return its result."""
    session = open_order(spec)
    for stage in STAGES[1:]:
        session = advance_order(session, stage)
    return dict(session["result"])