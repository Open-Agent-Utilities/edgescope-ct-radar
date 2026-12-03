"""Owner-scoped baselines and replay for supplied HTML only."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import re
from uuid import uuid4

from . import header_monitor, release_proof, script_compare, script_inventory


PILOT_HOST = release_proof.DEMO_HOST
DESCRIPTION = "Compare supplied homepage scripts with a saved baseline and replay changes for an exact, DNS-verified hostname."
CURSOR = r"^[a-f0-9]{32}$"
RETENTION = 30 * 86400
MAX_EVENTS = 100
SCHEMA = {"type": "object", "required": ["domain", "action"], "additionalProperties": False, "properties": {
    "domain": {"type": "string", "maxLength": 253 - len(release_proof.PROOF_PREFIX),
               "description": "Exact hostname you control. Complete the DNS proof using this key before saving or replaying captures."},
    "action": {"enum": ["authorize", "capture", "promote", "replay"]},
    "html": script_inventory.SCHEMA["properties"]["html"],
    "captured_utc": {"type": "string", "maxLength": 40},
    "baseline_version": {"type": "integer", "minimum": 0, "maximum": 2**31 - 1},
    "cursor": {"type": "string", "pattern": CURSOR},
    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
}}
FIELDS = {
    "authorize": set(), "capture": {"html", "captured_utc", "baseline_version"},
    "promote": {"html", "captured_utc", "baseline_version"}, "replay": set(),
}
CREATE_STATE = """CREATE TABLE IF NOT EXISTS script_drift_state(
    key_hash TEXT NOT NULL, domain TEXT NOT NULL, version INTEGER NOT NULL,
    baseline TEXT NOT NULL, latest TEXT NOT NULL, captured_utc TEXT NOT NULL, expires INTEGER NOT NULL,
    PRIMARY KEY(key_hash,domain)
)"""
CREATE_EVENTS = """CREATE TABLE IF NOT EXISTS script_drift_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT NOT NULL UNIQUE,
    key_hash TEXT NOT NULL, domain TEXT NOT NULL, created INTEGER NOT NULL, event TEXT NOT NULL
)"""
CREATE_INDEX = """CREATE INDEX IF NOT EXISTS script_drift_owner_events ON script_drift_events(key_hash,domain,id)"""


def request_values(body):
    domain = release_proof.owner_hostname(body.get("domain"))
    action = body.get("action")
    if not isinstance(action, str) or action not in FIELDS:
        raise ValueError("Select authorize, capture, promote or replay.")
    supplied = set(body) - {"domain", "action"}
    if action == "replay":
        if supplied - {"cursor", "limit"}:
            raise ValueError("Replay accepts only cursor and limit.")
        limit, cursor = body.get("limit", 25), body.get("cursor")
        if type(limit) is not int or not 1 <= limit <= 50 or ("cursor" in body and
                (not isinstance(cursor, str) or not re.fullmatch(CURSOR, cursor))):
            raise ValueError("Invalid replay cursor or limit.")
    elif supplied != FIELDS[action]:
        raise ValueError("Send the fields required for the selected action.")
    if action in ("promote", "capture"):
        if (type(body["baseline_version"]) is not int or not 0 <= body["baseline_version"] < 2**31
                or not isinstance(body["html"], str)):
            raise ValueError("Supply a baseline version and HTML text.")
        script_inventory.capture_size(body["html"])
        try:
            when = script_compare._observation_time(body["captured_utc"])
            observed = datetime.fromisoformat(when)
        except (ValueError, OverflowError):
            raise ValueError("Use a timezone-aware capture timestamp.") from None
        now = datetime.now(timezone.utc)
        if not now - timedelta(seconds=RETENTION) <= observed <= now + timedelta(minutes=5):
            raise ValueError("Capture time must be recent and cannot be more than five minutes ahead.")
        return domain, action, observed.isoformat(timespec="microseconds")
    return domain, action, None


def authorize(domain, key_hash):
    return release_proof.authorize_host(domain, key_hash, allow_demo=False)


def capture(domain, html):
    receipt = script_inventory.receipt({"page_url": "https://" + domain + "/", "html": html},
                                       require_document_end=True)
    _, _, references, reasons = script_compare._read_receipt(receipt, "current")
    if receipt["coverage"]["incomplete_document"]:
        reasons.append("incomplete_document")
    return sorted(references), reasons


def _active(db, key):
    row = db.execute("SELECT active FROM api_keys WHERE key_hash=?", (key,)).fetchone()
    if not row or not row["active"]:
        raise header_monitor.InactiveKey


def _prune(db, now):
    db.execute("DELETE FROM script_drift_state WHERE expires<=?", (now,))
    db.execute("DELETE FROM script_drift_events WHERE created<=?", (now - RETENTION,))


def _event(db, scope, now, kind, version, captured, baseline, current):
    added, removed = sorted(set(current) - set(baseline)), sorted(set(baseline) - set(current))
    ref = uuid4().hex
    event = {"ref": ref, "kind": kind, "baseline_version": version, "captured_utc": captured,
             "added": added, "removed": removed}
    db.execute("INSERT INTO script_drift_events(ref,key_hash,domain,created,event) VALUES(?,?,?,?,?)",
               (ref, *scope, now, json.dumps(event)))
    db.execute("""DELETE FROM script_drift_events WHERE key_hash=? AND domain=? AND id IN (
                      SELECT id FROM script_drift_events WHERE key_hash=? AND domain=?
                      ORDER BY id DESC LIMIT -1 OFFSET ?)""", (*scope, *scope, MAX_EVENTS))
    return event


def record(connect, key, domain, action, version, captured, refs, limit, now):
    scope = (key, domain)
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _active(db, key)
        _prune(db, now)
        row = db.execute("SELECT * FROM script_drift_state WHERE key_hash=? AND domain=?", scope).fetchone()
        current_version = row["version"] if row else 0
        result = {"status": "baseline_required", "baseline_version": current_version, "event": None}
        if row and captured <= row["captured_utc"]:
            saved = json.loads(row["latest"])
            if captured < row["captured_utc"] or refs != saved:
                return {**result, "status": "stale_capture"}
            if action != "promote" or version != current_version or refs == json.loads(row["baseline"]):
                return {**result, "status": "already_observed"}
        if version != current_version:
            return {**result, "status": "baseline_version_mismatch"}
        if action == "promote":
            if row is None and db.execute("SELECT count(*) FROM script_drift_state WHERE key_hash=?", (key,)).fetchone()[0] >= limit:
                return {**result, "status": "monitor_limit"}
            current_version += 1
            previous_baseline = json.loads(row["baseline"]) if row else refs
            baseline = refs
            kind = "baseline_promoted"
        elif row is None:
            return result
        else:
            baseline, latest = json.loads(row["baseline"]), json.loads(row["latest"])
            kind = None
            if refs != latest:
                kind = "recovered" if refs == baseline else "drift_changed"
            previous_baseline = latest if kind == "recovered" else baseline
        db.execute("""INSERT INTO script_drift_state VALUES(?,?,?,?,?,?,?)
                      ON CONFLICT(key_hash,domain) DO UPDATE SET version=excluded.version,
                      baseline=excluded.baseline,latest=excluded.latest,
                      captured_utc=excluded.captured_utc,expires=excluded.expires""",
                   (*scope, current_version, json.dumps(baseline), json.dumps(refs), captured, now + RETENTION))
        event = _event(db, scope, now, kind, current_version, captured, previous_baseline, refs) if kind else None
        return {"status": kind or ("matching" if refs == baseline else "still_changed"),
                "baseline_version": current_version, "event": event}


def replay(connect, key, domain, cursor, limit, now):
    scope = (key, domain)
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _active(db, key)
        _prune(db, now)
        position = 0
        if cursor:
            anchor = db.execute("SELECT id FROM script_drift_events WHERE key_hash=? AND domain=? AND ref=?",
                                (*scope, cursor)).fetchone()
            if anchor is None:
                raise ValueError("Invalid or expired script drift cursor.")
            position = anchor["id"]
        rows = db.execute("""SELECT ref,event FROM script_drift_events
                             WHERE key_hash=? AND domain=? AND id>? ORDER BY id LIMIT ?""",
                          (*scope, position, limit + 1)).fetchall()
    return {"status": "replay", "events": [json.loads(row["event"]) for row in rows[:limit]],
            "next_cursor": rows[min(limit, len(rows)) - 1]["ref"] if rows else cursor, "has_more": len(rows) > limit}
