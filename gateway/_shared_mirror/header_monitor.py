"""A saved baseline and transition receipts for one expected HTTPS header."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
from uuid import uuid4

from . import release_proof


DESCRIPTION = "Save a matching HTTPS header baseline on an authorized host and retest for changes or recovery."
SCHEMA = {
    "type": "object",
    "required": ["domain", "header", "expected"],
    "additionalProperties": False,
    "properties": {
        "domain": {"type": "string", "maxLength": 253 - len(release_proof.PROOF_PREFIX)},
        "header": {"type": "string", "enum": list(release_proof.HEADERS)},
        "expected": {"type": "string", "minLength": 1, "maxLength": 512},
    },
}


CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS header_monitors(
    key_hash TEXT NOT NULL, domain TEXT NOT NULL, header TEXT NOT NULL, expected TEXT NOT NULL,
    monitor_id TEXT NOT NULL, observed_utc TEXT NOT NULL, state_json TEXT NOT NULL,
    PRIMARY KEY(key_hash, domain, header, expected))
"""


class InactiveKey(Exception):
    """The authenticated key was revoked before the state update."""


def request_values(body):
    if set(body) != {"domain", "header", "expected"} or not isinstance(body["header"], str):
        raise ValueError("Send one domain, header and expected value.")
    header = body["header"]
    domain, _, _, _, values = release_proof.request_values({
        "domain": body["domain"], "expected_headers": {header: body["expected"]},
    })
    return domain, header, values[header]


def observe(domain, key_hash):
    snapshot = release_proof.observe(domain, key_hash)
    snapshot["observed_utc"] = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    return snapshot


def _result(domain, header, expected, snapshot):
    proof = release_proof.receipt(domain, None, 200, 0, {header: expected}, snapshot)
    authorization = proof["authorization"]
    checked = proof["http"]["matched"] and proof["certificate_check"]["matched"] is True
    comparison = proof["headers"][header] if checked else None
    status = "authorization_required" if authorization["status"] == "required" else "unknown"
    reason = proof["reason"]
    if reason is None and proof["http"]["status"] not in (None, 200):
        reason = "unexpected_http_status"
    return {
        "domain": domain, "header": header, "expected": expected,
        "authorization": authorization, "status": status, "reason": reason,
        "observation": {"observed_utc": proof["observed_utc"], "http_status": proof["http"]["status"],
                        "header": comparison},
        "monitor_id": None, "state": None, "baseline": None, "event": None,
        "latest_change": None, "latest_recovery": None,
    }


def _attach(result, monitor_id, saved):
    result.update(monitor_id=monitor_id, state=saved["state"], baseline=saved["baseline"],
                  latest_change=saved["latest_change"], latest_recovery=saved["latest_recovery"])
    return result


def _advance(saved, observation, monitor_id, matches):
    if matches == (saved["state"] == "matching"):
        return ("unchanged" if matches else "still_changed"), None
    kind = "recovered" if matches else "changed"
    saved["sequence"] += 1
    event = {"id": f'{monitor_id}:{saved["sequence"]}', "type": kind, "observation": observation}
    if matches:
        event["recovers_event_id"] = saved["latest_change"]["id"]
        saved["latest_recovery"] = event
    else:
        saved["latest_change"] = event
    saved["state"] = "matching" if matches else "changed"
    return kind, event


def record(connect, key_hash, monitor_limit, domain, header, expected, snapshot):
    result = _result(domain, header, expected, snapshot)
    if result["authorization"]["status"] != "verified":
        return result

    # No network wait belongs inside this transaction. BEGIN IMMEDIATE
    # serializes baseline creation and transition recording across callers.
    scope = (key_hash, domain, header, expected)
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        active = db.execute("SELECT active FROM api_keys WHERE key_hash=?", (key_hash,)).fetchone()
        if not active or not active["active"]:
            raise InactiveKey
        row = db.execute(
            "SELECT monitor_id, observed_utc, state_json FROM header_monitors "
            "WHERE key_hash=? AND domain=? AND header=? AND expected=?", scope,
        ).fetchone()
        observation = result["observation"]
        comparison = observation["header"]
        if row is not None:
            saved = json.loads(row["state_json"])
            monitor_id = row["monitor_id"]
            if comparison is None:
                return _attach(result, monitor_id, saved)
            if observation["observed_utc"] <= row["observed_utc"]:
                result["status"] = "already_observed" if observation["observed_utc"] == row["observed_utc"] else "stale_observation"
                return _attach(result, monitor_id, saved)
            result["status"], result["event"] = _advance(
                saved, observation, monitor_id, comparison["status"] == "match",
            )
            db.execute(
                "UPDATE header_monitors SET observed_utc=?, state_json=? "
                "WHERE key_hash=? AND domain=? AND header=? AND expected=?",
                (observation["observed_utc"], json.dumps(saved), *scope),
            )
            return _attach(result, monitor_id, saved)

        if comparison is None:
            return result
        if comparison["status"] != "match":
            result["status"] = "baseline_required"
            return result
        count = db.execute("SELECT COUNT(*) FROM header_monitors WHERE key_hash=?", (key_hash,)).fetchone()[0]
        if count >= monitor_limit:
            result["status"] = "monitor_limit"
            return result
        monitor_id = uuid4().hex
        saved = {"state": "matching", "sequence": 0, "baseline": observation,
                 "latest_change": None, "latest_recovery": None}
        db.execute(
            "INSERT INTO header_monitors "
            "(key_hash,domain,header,expected,monitor_id,observed_utc,state_json) VALUES (?,?,?,?,?,?,?)",
            (*scope, monitor_id, observation["observed_utc"], json.dumps(saved)),
        )
        result["status"] = "baseline_saved"
        return _attach(result, monitor_id, saved)
