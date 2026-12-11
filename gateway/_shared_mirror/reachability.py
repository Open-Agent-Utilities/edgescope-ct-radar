"""One authorized HTTPS reachability observation and its incident timeline."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
import json
from uuid import uuid4

from . import network_context, release_proof


DESCRIPTION = "Check reachability of an authorized HTTPS hostname, identify the failing stage, and link a recovery to an earlier failure."
SCHEMA = {
    "type": "object", "required": ["domain"], "additionalProperties": False,
    "properties": {
        "domain": {"type": "string", "maxLength": 253 - len(release_proof.PROOF_PREFIX)},
        "forget": {"type": "boolean", "description": "Remove your saved reachability history for this hostname."},
        "previous_network": network_context.BASELINE_SCHEMA,
    },
}

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS reachability_incidents(
    key_hash TEXT NOT NULL, domain TEXT NOT NULL, observed_utc TEXT NOT NULL,
    failure_json TEXT, recovery_json TEXT,
    PRIMARY KEY(key_hash, domain))
"""

MAX_ADDRESSES = 4
FAILURE_STAGES = {
    "tcp_unavailable": "tcp",
    "certificate_verification_failed": "tls",
    "tls_handshake_unavailable": "tls",
    "http_response_unavailable": "http",
}
TIMEOUT_STAGES = {"tcp_timeout": "tcp", "tls_timeout": "tls", "http_timeout": "http"}


class InactiveKey(Exception):
    """The authenticated key was revoked before the state update."""


def _addresses(domain):
    ipv4_status, ipv4 = release_proof.dns_lookup(domain, "A")
    if ipv4_status == "nxdomain":
        return [], True, "dns_name_unresolved"
    ipv6_status, ipv6 = release_proof.dns_lookup(domain, "AAAA")
    v4 = dict.fromkeys(address for _, value in ipv4 if (address := release_proof._public_ipv4(value)))
    v6 = dict.fromkeys(address for _, value in ipv6 if (address := release_proof._public_ipv6(value)))
    addresses = []
    ipv4_pool, ipv6_pool = iter(v4), iter(v6)
    for _ in range(MAX_ADDRESSES):
        for family, pool in (("ipv4", ipv4_pool), ("ipv6", ipv6_pool)):
            address = next(pool, None)
            if address:
                addresses.append((address, family))
            if len(addresses) == MAX_ADDRESSES:
                break
        if len(addresses) == MAX_ADDRESSES:
            break
    complete = ipv4_status == ipv6_status == "answered" and len(v4) + len(v6) <= MAX_ADDRESSES
    if addresses:
        return addresses, complete, None
    if "resolution_failed" in (ipv4_status, ipv6_status):
        return [], False, "dns_resolution_failed"
    if not complete:
        return [], False, "dns_resolver_unavailable"
    if ipv4 or ipv6:
        return [], False, "dns_addresses_excluded"
    return [], True, "dns_no_address"


def is_http_challenge(response):
    return any(value.strip().lower() == "challenge" for value in response.headers.get_all("cf-mitigated", []))


def _http_details(response, _domain):
    return response.status, is_http_challenge(response)


def _attempt(domain, address, family):
    tls, response, reason = release_proof.https_observation(
        domain, address, read_response=_http_details, diagnose=True,
    )
    code, challenge = response if response is not None else (None, False)
    base = {"address_family": family, "tls": tls, "http_status": code}
    if reason:
        stage = FAILURE_STAGES.get(reason)
        return {**base, "status": "failed" if stage else "unknown",
                "stage": stage or TIMEOUT_STAGES.get(reason, "probe"), "reason": reason}
    if challenge:
        return {**base, "status": "unknown", "stage": "http", "reason": "http_challenge"}
    if 200 <= code < 300:
        return {**base, "status": "reachable", "stage": None, "reason": None}
    if 300 <= code < 400:
        return {**base, "status": "redirected", "stage": "http", "reason": "http_redirect"}
    if 400 <= code < 500:
        return {**base, "status": "http_client_error", "stage": "http", "reason": "http_client_error"}
    if 500 <= code < 600:
        return {**base, "status": "failed", "stage": "http", "reason": "http_server_error"}
    return {**base, "status": "unknown", "stage": "http", "reason": "unexpected_http_status"}


def _sample(domain, key_hash):
    authorization = release_proof.authorize_host(domain, key_hash)
    base = {"authorization": authorization, "address_family": None, "tls": None, "http_status": None,
            "address_coverage": None, "attempts": [],
            "network": network_context.observation(domain, [], "not_observed")}
    if authorization["status"] != "verified":
        return {**base, "status": "authorization_required" if authorization["status"] == "required" else "unknown",
                "stage": "authorization", "reason": authorization.get("reason")}

    addresses, complete, reason = _addresses(domain)
    base["address_coverage"] = "complete" if complete else "partial"
    if not addresses:
        return {**base, "status": "failed" if complete else "unknown", "stage": "dns", "reason": reason}

    with ThreadPoolExecutor(max_workers=MAX_ADDRESSES) as pool:
        futures = [pool.submit(_attempt, domain, address, family) for address, family in addresses]
        results = [future.result() for future in futures]
        responding = [address for (address, _), result in zip(addresses, results)
                      if result["http_status"] is not None]
        lookups = [pool.submit(network_context.lookup, address) for address in responding]
        routes = [route for lookup in lookups if (route := lookup.result()) is not None]
    reasons = []
    if not complete or len(responding) != len(addresses):
        reasons.append("response_coverage_incomplete")
    if len(routes) != len(responding):
        reasons.append("provider_unavailable")
    network_status = ("partial" if reasons else "complete") if routes else "unknown"
    base["network"] = network_context.observation(domain, routes, network_status, reasons=reasons)
    base["attempts"] = [{key: value for key, value in item.items() if key != "tls"} for item in results]
    statuses = {item["status"] for item in results}
    selected = next((item for item in results if item["status"] == "reachable"), results[0])
    if len(statuses) > 1:
        return {**base, **selected, "status": "partial" if "reachable" in statuses else "unknown",
                "stage": None, "reason": "mixed_address_results"}
    if not complete and selected["status"] == "failed":
        return {**base, **selected, "status": "unknown", "reason": "address_sample_incomplete"}
    return {**base, **selected}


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
            "address_family": sample["address_family"], "http_status": sample["http_status"],
            "address_coverage": sample["address_coverage"], "attempts": sample["attempts"]}


def _require_active(db, key_hash):
    active = db.execute("SELECT active FROM api_keys WHERE key_hash=?", (key_hash,)).fetchone()
    if not active or not active["active"]:
        raise InactiveKey


def forget(connect, key_hash, domain):
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _require_active(db, key_hash)
        db.execute("DELETE FROM reachability_incidents WHERE key_hash=? AND domain=?", (key_hash, domain))
    return {"domain": domain, "status": "forgotten"}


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
        _require_active(db, key_hash)
        row = db.execute(
            "SELECT observed_utc,failure_json,recovery_json FROM reachability_incidents "
            "WHERE key_hash=? AND domain=?", scope,
        ).fetchone()
        failure = json.loads(row["failure_json"]) if row and row["failure_json"] else None
        recovery = json.loads(row["recovery_json"]) if row and row["recovery_json"] else None
        if row:
            result["tracking"] = "tracked"
            _attach(result, failure, recovery)
        if sample["address_coverage"] != "complete" or sample["status"] not in {"reachable", "failed"}:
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
