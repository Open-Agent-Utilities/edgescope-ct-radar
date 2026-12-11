"""Owner-authorized scheduled CT-name sampling and bounded email delivery."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
from email.message import EmailMessage
from hashlib import sha256
from hmac import compare_digest
import json
import re
import secrets
import smtplib
import ssl
import time

from . import release_proof
from .edge_tools import CTProviderError, fetch_crt_live
from .public_utility import domain_name


PREFIX = "_open-agents-ct-watch."
DOMAIN_MAX = 253 - len(PREFIX)
INTERVAL = 86400
RETRY = 3600
LEASE_SECONDS = 120
SLEEP = 60
MAX_DUE = 6
MAX_NAMES = 2000
MAIL_DAILY_LIMIT = 4
DESCRIPTION = "Enroll, check or remove a daily CT watch for one DNS-authorized domain with a verified email recipient."
SCHEMA = {
    "type": "object", "required": ["domain"], "additionalProperties": False,
    "properties": {
        "domain": {"type": "string", "maxLength": DOMAIN_MAX},
        "action": {"type": "string", "enum": ["register", "status", "remove"], "default": "register"},
        "email_opt_in": {"type": "boolean", "description": "Set true to opt in when enrolling."},
        "email": {"type": "string", "maxLength": 254, "description": "Optional check against your verified mailbox."},
    },
}
TABLES = (
    """CREATE TABLE IF NOT EXISTS ct_watches(
        owner TEXT NOT NULL, domain TEXT NOT NULL, recipient TEXT NOT NULL, generation TEXT NOT NULL,
        next_check INTEGER NOT NULL, checked INTEGER, status TEXT NOT NULL, seen TEXT, pending TEXT NOT NULL DEFAULT '[]',
        alert_status TEXT, alert_at INTEGER, test_tag TEXT, PRIMARY KEY(owner, domain)
    )""",
    """CREATE INDEX IF NOT EXISTS ct_watch_due ON ct_watches(next_check)""",
    """CREATE TABLE IF NOT EXISTS ct_watch_mail_budget(day INTEGER PRIMARY KEY, attempts INTEGER NOT NULL)""",
)


@contextmanager
def transaction(connect, *, write=False):
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db


def values(body):
    if set(body) - SCHEMA["properties"].keys():
        raise ValueError("invalid_arguments")
    domain = domain_name(body.get("domain"))
    if len(domain) > DOMAIN_MAX:
        raise ValueError("invalid_domain")
    action = body.get("action", "register")
    if action not in ("register", "status", "remove"):
        raise ValueError("invalid_action")
    email = body.get("email")
    if "email" in body and (not isinstance(email, str) or not 1 <= len(email.strip()) <= 254):
        raise ValueError("invalid_email")
    if "email_opt_in" in body and type(body["email_opt_in"]) is not bool:
        raise ValueError("invalid_email_opt_in")
    if action != "register" and ("email" in body or "email_opt_in" in body):
        raise ValueError("invalid_arguments")
    return domain, action, body.get("email_opt_in") is True, email


def ownership(owner, domain, *, resolver=release_proof.dns_answers):
    name = PREFIX + domain
    value = "oa-ct-watch-v1=" + sha256(f"edge-ct-watch-v1\0{owner}\0{domain}".encode("ascii")).hexdigest()
    rows = resolver(name, "TXT")
    if rows is None:
        return {"status": "unknown", "reason": "ownership_dns_unavailable"}
    if any(row_name == name and compare_digest(txt.encode("utf-8"), ('"' + value + '"').encode("ascii")) for row_name, txt in rows):
        return {"status": "verified"}
    return {"status": "authorization_required", "challenge": {"record": name, "type": "TXT", "value": value}}


def select(db, owner, domain):
    return db.execute("SELECT * FROM ct_watches WHERE owner=? AND domain=?", (owner, domain)).fetchone()


def mailbox(db, owner, recipient):
    return db.execute(
        """SELECT k.key_hash,k.tier,a.email FROM api_keys k JOIN verified_free_accounts a ON a.principal_hash=?
           JOIN api_keys v ON v.key_hash=a.principal_hash AND v.active=1 AND v.tier='free'
           WHERE k.key_hash=? AND k.active=1
           AND ((k.tier='free' AND k.key_hash=a.principal_hash)
                OR (k.tier IN ('watchdog','soc') AND lower(trim(k.email))=a.email))""",
        (recipient, owner),
    ).fetchone()


def live_credential(db, actor):
    current = db.execute(
        """SELECT coalesce(v.credential_hash,k.key_hash) FROM api_keys k
           LEFT JOIN verified_free_accounts v ON v.principal_hash=k.key_hash
           WHERE k.key_hash=? AND k.active=1 AND k.tier=?""", (actor["key_hash"], actor["tier"]),
    ).fetchone()
    return current is not None and current[0] == actor["credential_hash"]


def utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp is not None else None


def receipt(domain, row, enabled):
    result = {"domain": domain, "status": row["status"] if row else "not_registered",
              "runner_configured": enabled, "target_interval_seconds": INTERVAL}
    if row:
        result.update(last_checked_utc=utc(row["checked"]), next_due_utc=utc(row["next_check"]),
                      known_names=len(json.loads(row["seen"])) if row["seen"] is not None else None,
                      pending_names=len(json.loads(row["pending"])), last_alert_status=row["alert_status"],
                      last_alert_attempt_utc=utc(row["alert_at"]))
    return result


def enroll(connect, key, domain, recipient, limits, now, *, companion=None):
    owner = key["key_hash"]
    with transaction(connect, write=True) as db:
        if not live_credential(db, key) or (companion and not live_credential(db, companion)):
            return {"domain": domain, "status": "credential_changed"}
        trusted = mailbox(db, owner, recipient)
        if trusted is None or trusted["tier"] != key["tier"]:
            return {"domain": domain, "status": "verified_email_required"}
        old = select(db, owner, domain)
        if old is None:
            if key["tier"] != "free" and companion is None:
                return {"domain": domain, "status": "verified_email_required"}
            count = db.execute("SELECT count(*) FROM ct_watches WHERE owner=?", (owner,)).fetchone()[0]
            if count >= limits[key["tier"]]["domains"]:
                return {"domain": domain, "status": "watch_limit"}
            db.execute("""INSERT INTO ct_watches(owner,domain,recipient,generation,next_check,status)
                          VALUES(?,?,?,?,?,'baseline_pending')""",
                       (owner, domain, recipient, secrets.token_hex(16), now))
        return receipt(domain, select(db, owner, domain), True)


def sample(domain):
    rows, partial = fetch_crt_live(domain)
    if partial:
        raise CTProviderError("sample_limited")
    names = set()
    for name in rows:
        try:
            if domain_name(name) == name and name.endswith("." + domain):
                names.add(name)
        except ValueError:
            continue
    return names


def _lease(connect, scope, due, now):
    lease = now + LEASE_SECONDS
    with transaction(connect, write=True) as db:
        changed = db.execute("""UPDATE ct_watches SET next_check=?
                             WHERE owner=? AND domain=? AND generation=? AND next_check=?""",
                             (lease, *scope, due)).rowcount
    return lease if changed else None


def _defer(connect, scope, lease, status, now):
    with transaction(connect, write=True) as db:
        db.execute("""UPDATE ct_watches SET status=?,checked=?,next_check=?
                      WHERE owner=? AND domain=? AND generation=? AND next_check=?""",
                   (status, now, now + RETRY, *scope, lease))


def _observe(connect, row, scope, lease, names, now):
    previous = set(json.loads(row["seen"])) if row["seen"] is not None else None
    seen = previous | names if previous is not None else names
    if len(seen) > MAX_NAMES:
        _defer(connect, scope, lease, "history_limit", now)
        return
    pending = set(json.loads(row["pending"]))
    if previous is not None:
        pending |= names - previous
    with transaction(connect, write=True) as db:
        db.execute("""UPDATE ct_watches SET seen=?,pending=?,status='observed',checked=?,next_check=?
                      WHERE owner=? AND domain=? AND generation=? AND next_check=?""",
                   (json.dumps(sorted(seen)), json.dumps(sorted(pending)), now,
                    lease if pending else now + INTERVAL, *scope, lease))


def _reserve(connect, scope, lease, now):
    owner, domain, generation = scope
    day = now // INTERVAL
    with transaction(connect, write=True) as db:
        row = select(db, owner, domain)
        if row is None or row["generation"] != generation or row["next_check"] != lease:
            return None
        pending = json.loads(row["pending"])
        if not pending:
            return None
        trusted = mailbox(db, owner, row["recipient"])
        if trusted is None:
            return None
        sent = db.execute("SELECT attempts FROM ct_watch_mail_budget WHERE day=?", (day,)).fetchone()
        if sent and sent[0] >= MAIL_DAILY_LIMIT:
            db.execute("""UPDATE ct_watches SET alert_status='deferred_budget',next_check=?
                          WHERE owner=? AND domain=? AND generation=?""", ((day + 1) * INTERVAL, *scope))
            return None
        db.execute("""INSERT INTO ct_watch_mail_budget VALUES(?,1)
                      ON CONFLICT(day) DO UPDATE SET attempts=attempts+1""", (day,))
        db.execute("DELETE FROM ct_watch_mail_budget WHERE day<?", (day - 32,))
        db.execute("""UPDATE ct_watches SET pending='[]',alert_status='delivery_unknown',alert_at=?,next_check=?
                      WHERE owner=? AND domain=? AND generation=?""",
                   (now, now + INTERVAL, *scope))
        return trusted["email"], pending


def run(connect, eligible, send, *, load=sample, prove=ownership, clock=time.time):
    with transaction(connect) as db:
        due = db.execute("SELECT * FROM ct_watches WHERE next_check<=? ORDER BY next_check,owner,domain LIMIT ?",
                         (int(clock()), MAX_DUE)).fetchall()
    for row in due:
        owner, domain, tag = row["owner"], row["domain"], row["test_tag"]
        scope = owner, domain, row["generation"]
        lease = _lease(connect, scope, row["next_check"], int(clock()))
        if lease is None:
            continue
        allowed = eligible(row)
        if allowed != "verified":
            _defer(connect, scope, lease, allowed, int(clock()))
            continue
        if not (domain == release_proof.DEMO_HOST and tag and re.fullmatch(r"[a-f0-9]{12}", tag)):
            evidence = prove(owner, domain)
            if evidence["status"] != "verified":
                _defer(connect, scope, lease, evidence.get("reason", evidence["status"]), int(clock()))
                continue
        try:
            names = load(domain)
        except CTProviderError as error:
            _defer(connect, scope, lease, "sample_limited" if str(error) == "sample_limited" else "ct_unavailable", int(clock()))
        else:
            _observe(connect, row, scope, lease, names, int(clock()))
        allowed = eligible(row)
        if allowed != "verified":
            _defer(connect, scope, lease, allowed, int(clock()))
            continue
        claim = _reserve(connect, scope, lease, int(clock()))
        if claim:
            recipient, names = claim
            try:
                outcome = send(recipient, domain, names, tag)
            except (OSError, ValueError):
                outcome = "delivery_unknown"
            with transaction(connect, write=True) as db:
                db.execute("UPDATE ct_watches SET alert_status=? WHERE owner=? AND domain=? AND generation=?",
                           (outcome, *scope))


def send_alert(token, sender, recipient, domain, names, tag):
    message = EmailMessage()
    message["From"] = f"EdgeScope <{sender}>"
    message["To"] = recipient
    message["Subject"] = f"[TEST {tag}] EdgeScope CT watch" if tag else f"EdgeScope CT watch for {domain}"
    text = [f"Watch domain: {domain}"]
    if tag:
        text.append("Scheduled delivery test using an existing CT observation. No new issuance is asserted.")
    text += ["New names in this watch’s CT sample:", *names[:25]]
    if len(names) > 25:
        text.append(f"{len(names) - 25} more names were observed.")
    text.append("Disable this watch with the remove action at https://edge-compliance-node.org/docs#ct-watch.")
    message.set_content("\n".join(text))
    try:
        with smtplib.SMTP_SSL("smtp.mx.cloudflare.net", 465, timeout=8, context=ssl.create_default_context()) as client:
            client.login("api_token", token)
            refused = client.send_message(message)
            return "rejected" if refused else "accepted"
    except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused):
        return "rejected"
    except OSError:
        return "delivery_unknown"
