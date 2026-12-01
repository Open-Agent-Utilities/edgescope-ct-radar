"""One authorized HTTPS reachability observation and its incident timeline."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
from uuid import uuid4

from . import release_proof


DESCRIPTION = "Check reachability of an authorized HTTPS hostname, identify the failing stage, and link a recovery to an earlier failure."
SCHEMA = {
    "type": "object", "required": ["domain"], "additionalProperties": False,
    "properties": {"domain": {"type": "string", "maxLength": 253 - len(release_proof.PROOF_PREFIX)}},
}

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS reachability_incidents(
    key_hash TEXT NOT NULL, domain TEXT NOT NULL, observed_utc TEXT NOT NULL,
    failure_json TEXT, recovery_json TEXT,
    PRIMARY KEY(key_hash, domain))
"""

FAILURE_STAGES = {
    "tcp_unavailable": "tcp",
    "certificate_verification_failed": "tls",
    "tls_handshake_unavailable": "tls",
    "http_response_unavailable": "http",
}


class InactiveKey(Exception):
    """The authenticated key was revoked before the state update."""


def _address(domain):
    ipv4_status, ipv4 = release_proof.dns_lookup(domain, "A")
    address = next((address for _, value in ipv4 if (address := release_proof._public_ipv4(value))), None)
    if address:
        return address, "ipv4", None
    if ipv4_status == "nxdomain":
        return None, None, "dns_name_unresolved"

    ipv6_status, ipv6 = release_proof.dns_lookup(domain, "AAAA")
    address = next((address for _, value in ipv6 if (address := release_proof._public_ipv6(value))), None)
    if address:
        return address, "ipv6", None
    if "unavailable" in (ipv4_status, ipv6_status):
        return None, None, "dns_resolver_unavailable"
    if ipv4 or ipv6:
        return None, None, "dns_addresses_excluded"
    return None, None, "dns_no_address"


def _http_status(response, _domain):
    return response.status


def _sample(domain, key_hash):
    authorization = release_proof.authorize_host(domain, key_hash)
    base = {"authorization": authorization, "address_family": None, "tls": None, "http_status": None}
    if authorization["status"] != "verified":
        return {**base, "status": "authorization_required" if authorization["status"] == "required" else "unknown",
                "stage": "authorization", "reason": authorization.get("reason")}

    address, family, reason = _address(domain)
    if not address:
        confirmed = reason in {"dns_name_unresolved", "dns_no_address"}
        return {**base, "status": "failed" if confirmed else "unknown", "stage": "dns", "reason": reason}

    tls, code, reason = release_proof.https_observation(
        domain, address, read_response=_http_status, diagnose=True,
    )
    base.update(address_family=family, tls=tls, http_status=code)
    if reason:
        stage = FAILURE_STAGES.get(reason)
        return {**base, "status": "failed" if stage else "unknown", "stage": stage or "probe", "reason": reason}
    if 200 <= code < 300:
        return {**base, "status": "reachable", "stage": None, "reason": None}
    if 300 <= code < 400:
        return {**base, "status": "redirected", "stage": "http", "reason": "http_redirect"}
    if 400 <= code < 500:
        return {**base, "status": "http_client_error", "stage": "http", "reason": "http_client_error"}
    if 500 <= code < 600:
        return {**base, "status": "failed", "stage": "http", "reason": "http_server_error"}
    return {**base, "status": "unknown", "stage": "http", "reason": "unexpected_http_status"}


def observe(domain, key_hash):
    result = _sample(domain, key_hash)
    return {**result, "observed_utc": datetime.now(timezone.utc).isoformat(timespec="microseconds")}


def _attach(result, failure, recovery):
    result.update(latest_failure=failure, latest_recovery=recovery,
                  incident_open=bool(failure and (not recovery or recovery["recovers_event_id"] != failure["id"])))
    return result


def _event(kind, sample):
    return {"id": uuid4().hex, "type": kind, "observed_utc": sample["observed_utc"],
            "stage": sample["stage"], "reason": sample["reason"],
            "address_family": sample["address_family"], "http_status": sample["http_status"]}


def record(connect, key_hash, host_limit, domain, sample):
    result = {"domain": domain, "vantage": "EdgeScope VPS", **sample, "tracking": "not_recorded",
              "incident_open": None, "latest_failure": None, "latest_recovery": None, "event": None}
    if sample["authorization"]["status"] != "verified":
        return result

    # Serialize reads and writes for transitions without holding a lock
    # during DNS or network I/O.
    scope = (key_hash, domain)
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        active = db.execute("SELECT active FROM api_keys WHERE key_hash=?", (key_hash,)).fetchone()
        if not active or not active["active"]:
            raise InactiveKey
        row = db.execute(
            "SELECT observed_utc,failure_json,recovery_json FROM reachability_incidents "
            "WHERE key_hash=? AND domain=?", scope,
        ).fetchone()
        failure = json.loads(row["failure_json"]) if row and row["failure_json"] else None
        recovery = json.loads(row["recovery_json"]) if row and row["recovery_json"] else None
        if row:
            result["tracking"] = "tracked"
            _attach(result, failure, recovery)
        if sample["status"] not in {"reachable", "failed"}:
            return result
        observed_utc = sample["observed_utc"]
        if row and observed_utc <= row["observed_utc"]:
            result["tracking"] = "already_observed" if observed_utc == row["observed_utc"] else "stale_observation"
            return result
        if not row:
            count = db.execute("SELECT COUNT(*) FROM reachability_incidents WHERE key_hash=?", (key_hash,)).fetchone()[0]
            if count >= host_limit:
                result["tracking"] = "host_limit"
                return result
        if sample["status"] == "failed" and not result["incident_open"]:
            failure = result["event"] = _event("failure", sample)
        elif sample["status"] == "reachable" and result["incident_open"]:
            recovery = result["event"] = _event("recovery", sample)
            recovery["recovers_event_id"] = failure["id"]
        db.execute(
            "INSERT INTO reachability_incidents (key_hash,domain,observed_utc,failure_json,recovery_json) "
            "VALUES (?,?,?,?,?) ON CONFLICT(key_hash,domain) DO UPDATE SET "
            "observed_utc=excluded.observed_utc,failure_json=excluded.failure_json,recovery_json=excluded.recovery_json",
            (*scope, observed_utc, json.dumps(failure) if failure else None, json.dumps(recovery) if recovery else None),
        )
        result["tracking"] = "tracked"
        return _attach(result, failure, recovery)
