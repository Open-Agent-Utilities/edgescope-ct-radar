"""EdgeScope — Certificate Transparency radar API.
Fourth product in Open Agents family. Cloned skeleton from BreachWatch.
Focus: crt.sh differential monitoring + TLS posture + watchlists.
"""
from __future__ import annotations

import asyncio
import hashlib
import httpx
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import sys as _oa_sys
if "/home/hermes/apps/_shared" not in _oa_sys.path:
    _oa_sys.path.insert(0, "/home/hermes/apps/_shared")
import rapidapi_auth, openapi_polish
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.openapi.docs import get_redoc_html
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from starlette.concurrency import run_in_threadpool

from _shared_mirror import ct_watch, header_monitor, network_context, reachability, script_drift
from _shared_mirror.public_utility import PublicBudget

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("ES_DB_PATH", str(BASE_DIR / "data" / "edgescope.db"))
ADMIN_USER = os.environ.get("ES_ADMIN_USER", "esadmin")
ADMIN_PASS = os.environ.get("ES_ADMIN_PASS", "")
UA = {"User-Agent": "Mozilla/5.0 (compatible; EdgeScopeBot/1.0; +https://edge-compliance-node.org)"}

INGEST_TOKEN_FILE = BASE_DIR / "data" / "ingest_token.txt"
INGEST_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
if not INGEST_TOKEN_FILE.exists():
    INGEST_TOKEN_FILE.write_text("es-" + secrets.token_urlsafe(16))
_INGEST_TOKEN = INGEST_TOKEN_FILE.read_text().strip()

TIERS = {"free": {"monthly_quota": 30, "domains": 3, "cron_hours": 24},
         "watchdog": {"monthly_quota": 1000, "domains": 25, "cron_hours": 24},
         "soc": {"monthly_quota": 5000, "domains": 250, "cron_hours": 24}}
_LEGACY_PRICES_EUR = {"watchdog": 29, "soc": 99}
_CHECKOUT_AMOUNTS = {tier: euros * 100 for tier, euros in _LEGACY_PRICES_EUR.items()}

NEWS_FEEDS = []  # not used for edgescope; reserved
CRT_URL = "https://crt.sh/?q=%.{d}&output=json"

app = FastAPI(title="EdgeScope PCI 4.0.1 Compliance Node API", version="2.0.0", docs_url=None, redoc_url=None)


async def redoc_html(request: Request) -> HTMLResponse:
    root_path = request.scope.get("root_path", "").rstrip("/")
    page = get_redoc_html(openapi_url=f"{root_path}{app.openapi_url}", title=f"{app.title} - ReDoc")
    beacon = b'''<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "22ab93d73734411f80b3c9e38cd035c1"}'></script>'''
    return HTMLResponse(page.body.replace(b"</head>", beacon + b"\n</head>", 1))


app.add_route("/redoc", redoc_html, include_in_schema=False)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET","POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_RUNTIME = Path(__file__).resolve().parents[2] / "_shared"
if not _RUNTIME.is_dir():
    _RUNTIME = Path(__file__).resolve().parent / "_runtime"
_sb.path.insert(0, str(_RUNTIME))
from branding import mount_brand_routes
import checkout_action, quota_admission, stripe_checkout
import paid_catalog

TIERS.update({tier: {"monthly_quota": quota, "domains": domains, "cron_hours": 24}
              for (tier, quota), domains in zip(paid_catalog.quotas("edgescope").items(), paid_catalog.DOMAIN_LIMITS, strict=True)})
import paid_access
from gateway_guard import require_admin
from portfolio_stats import PortfolioStats

_paid_access = paid_access.PaidAccess(os.environ.get("STRIPE_SECRET_KEY", ""), _CHECKOUT_AMOUNTS)
mount_brand_routes(app, 'edgescope')
paid_catalog.mount_llms(app, "edgescope", "EdgeScope")




def _conn():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); return c

_LOCK = threading.Lock()

conn = _conn  # alias


conn = _conn  # compat alias (self-serve IP guard)

def migrate():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS api_keys(key_hash TEXT PRIMARY KEY, prefix TEXT, tier TEXT,
            created_utc TEXT, active INT DEFAULT 1, label TEXT DEFAULT '', email TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS usage_month(month TEXT, key_hash TEXT, calls INT DEFAULT 0,
            PRIMARY KEY(month, key_hash));
        CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT,
            domain TEXT, created_utc TEXT, active INT DEFAULT 1, last_baseline TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS cert_log(id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT,
            subdomain TEXT, first_seen_utc TEXT, discovered_utc TEXT);
        CREATE INDEX IF NOT EXISTS idx_certlog_dom ON cert_log(domain);
        CREATE TABLE IF NOT EXISTS audits(domain TEXT PRIMARY KEY, result_json TEXT, audited_utc TEXT);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT,
            source TEXT, external_id TEXT, tier TEXT, email TEXT, payload_json TEXT DEFAULT '{}');
        """)
        c.execute(header_monitor.CREATE_TABLE)
        c.execute(reachability.CREATE_TABLE)
        c.execute(script_drift.CREATE_STATE)
        c.execute(script_drift.CREATE_EVENTS)
        c.execute(script_drift.CREATE_INDEX)
        for statement in ct_watch.TABLES:
            c.execute(statement)
        c.commit()
        c.execute("BEGIN IMMEDIATE")
        watch_columns = {row["name"] for row in c.execute("PRAGMA table_info(watches)")}
        if "owner_key_hash" not in watch_columns:
            c.execute("ALTER TABLE watches ADD COLUMN owner_key_hash TEXT")
        if "baseline_count" not in watch_columns:
            c.execute("ALTER TABLE watches ADD COLUMN baseline_count INTEGER")
        # Legacy rows have no authenticated principal. Retain the record for support and require re-enrollment.
        c.execute("UPDATE watches SET active=0 WHERE owner_key_hash IS NULL AND active=1")
        c.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_watch_owner_domain
                     ON watches(owner_key_hash,domain) WHERE active=1 AND owner_key_hash IS NOT NULL""")
        quota_admission.initialize(c)
        stripe_checkout.initialize(c)
migrate()

from verified_free_keys import VerifiedFreeKeys
_verified_keys = VerifiedFreeKeys(DB_PATH, "es_", legacy_adoption_enabled=True)
_verified_keys.initialize()

def _h(x): return hashlib.sha256(x.encode()).hexdigest()
def _month():
    n = datetime.now(timezone.utc); return f"{n.year:04d}-{n.month:02d}"

def issue_key(tier, label="", email=""):
    raw = "es_" + secrets.token_urlsafe(24)
    with _LOCK, conn() as c:
        c.execute("INSERT OR REPLACE INTO api_keys VALUES(?,?,?,?,1,?,?)",
                  (_h(raw), raw[:6], tier, datetime.now(timezone.utc).isoformat(timespec="seconds"), label, email))
    return raw

def lookup_key(raw):
    return _verified_keys.lookup(raw)


def usage(kh):
    r = conn().execute("SELECT calls FROM usage_month WHERE month=? AND key_hash=?", (_month(), kh)).fetchone()
    return r["calls"] if r else 0

def incr(kh, n=1):
    with _LOCK, conn() as c:
        c.execute("INSERT INTO usage_month VALUES(?,?,?) ON CONFLICT(month,key_hash) DO UPDATE SET calls=calls+?",
                  (_month(), kh, n, n))

def remaining(tier, kh):
    return max(0, TIERS[tier]["monthly_quota"] - usage(kh))

def record_inv(source, ext, tier, email, payload={}):
    with conn() as c:
        c.execute("INSERT INTO invoices(created_utc,source,external_id,tier,email,payload_json) VALUES(?,?,?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(timespec="seconds"), source, ext, tier, email, json.dumps(payload)))

def invoice_seen(ext):
    return conn().execute("SELECT 1 FROM invoices WHERE external_id=?", (ext,)).fetchone() is not None

async def auth_dep(request: Request, authorization: str | None = Header(default=None)):
    rapid = rapidapi_auth.authenticate_rapidapi(request, "edgescope", valid_tiers=("starter", "builder", "pro"))
    if rapid is not None:
        return rapid, 100_000
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key", **_KEY_SIGNUP_HELP})
    raw = authorization.partition(" ")[2].strip()
    row = lookup_key(raw)
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    paid_until = None
    if row["tier"] != "free":
        try:
            paid_until = await run_in_threadpool(_paid_access.require, conn, row)
        except paid_access.InactiveSubscription:
            raise HTTPException(403, detail={"error": "subscription_inactive"}) from None
        except paid_access.BillingUnavailable:
            raise HTTPException(503, detail={"error": "billing_unavailable"}) from None
        current = lookup_key(raw)
        if current is None or not current["active"] or current["tier"] != row["tier"]:
            raise HTTPException(403, detail={"error": "key_disabled"})
    hold = quota_admission.admit(conn, row["key_hash"], TIERS[row["tier"]]["monthly_quota"])
    if hold is None:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://edge-compliance-node.org/#pricing",
            "upgrade_options": paid_catalog.upgrade_options(
                "edgescope", TIERS[row["tier"]]["monthly_quota"], _CHECKOUT_ORIGIN,
            )})
    request.state.quota_hold = hold
    if paid_until is not None and _paid_access.clock() >= paid_until:
        raise HTTPException(403, detail={"error": "subscription_inactive"})
    return row, hold.prior_remaining

@app.middleware("http")
async def meter_mw(request, call_next):
    return await quota_admission.metered(request, call_next, conn, "es_key", tier_header="X-ES-Tier",
                                         unmetered_state="es_unmetered_key")

def ok(data, **meta): return {"ok": True, "data": data, "meta": meta or {}}


def ownership_result(request, row, result, *, proof_only=False):
    if not proof_only and result["authorization"]["status"] == "verified":
        request.state.es_key = row
    else:
        request.state.es_unmetered_key = row
    return ok(result)


def _selfserve_ip_guard(request, conn_):
    """Rate-limit free key minting: 5/day per IP using loopback-safe CF-Connecting-IP."""
    ip = _client_ip_loopback_safe(request)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    conn_.execute("""CREATE TABLE IF NOT EXISTS key_ips(day TEXT, ip TEXT, n INT DEFAULT 0,
                     PRIMARY KEY(day, ip))""")
    row = conn_.execute("SELECT n FROM key_ips WHERE day=? AND ip=?", (day, ip)).fetchone()
    if row and row["n"] >= 5:
        raise HTTPException(429, detail={"error": "too_many_free_keys_from_ip",
            "retry": "tomorrow", "note": "paid tiers unaffected"})
    conn_.execute("""INSERT INTO key_ips(day,ip,n) VALUES(?,?,1)
                     ON CONFLICT(day,ip) DO UPDATE SET n=n+1""", (day, ip))
    conn_.commit()

# --------------------------------------------------------------------------
def http_get(url, timeout=30):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()

def ct_fetch(domain: str) -> list[dict]:
    return fetch_crt_sh(domain)

def ct_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _summarize_entries(domain: str, entries: list[dict], timestamp_source: str) -> dict:
    observations = {}
    for entry in entries:
        entry_time = ct_timestamp(entry.get("entry_timestamp"))
        not_before = ct_timestamp(entry.get("not_before"))
        names = entry.get("name_value")
        if not isinstance(names, str):
            continue
        for raw_name in names.splitlines():
            name = raw_name.strip().lower().removesuffix(".")
            if name.startswith("*.") or not name.endswith("." + domain) or len(name) > 253:
                continue
            if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")):
                continue
            previous_entry, previous_validity = observations.get(name, (None, None))
            if entry_time is not None and (previous_entry is None or entry_time < previous_entry):
                previous_entry = entry_time
            if not_before is not None and (previous_validity is None or not_before < previous_validity):
                previous_validity = not_before
            observations[name] = (previous_entry, previous_validity)
    names = sorted(observations)[:200]
    subdomain_observations = []
    for name in names:
        observed, validity = observations[name]
        subdomain_observations.append({
            "subdomain": name,
            "earliest_ct_entry_utc": observed.isoformat() if observed is not None else None,
            "earliest_cert_not_before_utc": validity.isoformat() if validity is not None else None,
        })
    return {
        "domain": domain, "total_certs": len(entries),
        "unique_subdomains": len(observations), "subdomains": names,
        "subdomain_observations": subdomain_observations,
        "timestamp_source": timestamp_source,
    }


def summarize(domain: str) -> dict:
    return _summarize_entries(domain, ct_fetch(domain), "crt.sh results")


def _summarize_crt_live(domain):
    days, limited = fetch_crt_live(domain)
    result = _summarize_entries(domain, [{"name_value": name} for name in days], "crt.live")
    if limited and not result["subdomains"]:
        raise CTProviderError("sample_no_matching_names")
    result["subdomain_observations"] = [
        {**entry, "earliest_ct_entry_date": days.get(entry["subdomain"])}
        for entry in result["subdomain_observations"]
    ]
    return {**result, "total_certs": None, "coverage": "ct_name_index_page",
            "provider_sample_limited": limited}


def summarize_inventory(domain: str, *, public=False) -> dict:
    try:
        primary = summarize(domain)
    except CTProviderError as error:
        if _certspotter.enabled:
            try:
                entries = _certspotter.fetch(domain, public=public)
            except CTProviderError as fallback:
                raise CTProviderError(str(error), fallback_reason=str(fallback)) from None
            return {**_summarize_entries(domain, entries, "Cert Spotter"),
                    "coverage": "unexpired_certificate_page", "provider_sample_limited": bool(entries)}
        try:
            return _summarize_crt_live(domain)
        except CTProviderError as fallback:
            raise CTProviderError(str(error), fallback_reason=str(fallback), fallback_source="crt.live") from None

    if not primary["subdomains"] and not _certspotter.enabled:
        try:
            secondary = _summarize_crt_live(domain)
            if secondary["subdomains"]:
                return secondary
        except CTProviderError as fallback:
            raise CTProviderError("no_matching_names", fallback_reason=str(fallback), fallback_source="crt.live") from None
    return primary


def summarize_public_inventory(domain: str) -> dict:
    return summarize_inventory(domain, public=True)


def record_local_discovery(domain, observations):
    if not observations:
        return observations
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    names = [entry["subdomain"] for entry in observations]
    with _LOCK, conn() as c:
        c.executemany("INSERT INTO cert_log(domain,subdomain,first_seen_utc,discovered_utc) "
                      "SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM cert_log WHERE domain=? AND subdomain=?)",
                      [(domain, name, now, now, domain, name) for name in names])
        placeholders = ",".join("?" for _ in names)
        rows = c.execute(f"SELECT subdomain, min(discovered_utc) AS discovered FROM cert_log "
                         f"WHERE domain=? AND subdomain IN ({placeholders}) GROUP BY subdomain",
                         (domain, *names)).fetchall()
    discovered = {row["subdomain"]: row["discovered"] for row in rows}
    return [{**entry, "first_discovered_by_edgescope_utc": discovered[entry["subdomain"]]} for entry in observations]

def tls_info(domain: str) -> dict:
    try:
        domain = domain_name(domain)
        ip, reason = release_proof.public_address(domain, allow_ipv6=True)
        if not ip:
            return {"has_tls": None, "status": "unknown", "note": reason}
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=12) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as ss:
                cert = ss.getpeercert()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        return {"has_tls": True, "status": "verified",
                "issuer": dict(x[0] for x in cert.get("issuer", [])).get("organizationName", ""),
                "expires_utc": expires.isoformat(), "days_remaining": days, "expiring_soon": days < 21}
    except ssl.SSLCertVerificationError:
        return {"has_tls": None, "status": "invalid", "note": "certificate_verification_failed"}
    except (OSError, ValueError, KeyError):
        return {"has_tls": None, "status": "unknown", "note": "tls_unavailable"}


def tier_limits(row):
    return TIERS[row["tier"]]

async def run_async(fn, *a):
    return await asyncio.get_event_loop().run_in_executor(None, fn, *a)

# --------------------------------------------------------------------------
@app.get("/health")
def health():
    return ok({"status": "up", "service": "EdgeScope", "version": "2.0.0"})

@app.get("/v1/certs/{domain}/subdomains")
async def certs_subdomains(request: Request, domain: str, limit: int = 100,
                            authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        domain = domain_name(domain)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    cap = min(tier_limits(row)["domains"] * 8, 30 if row["tier"] == "free" else 200)
    result = await observe_inventory(domain, summarize_inventory, record_local_discovery, _ct_observations)
    request.state.es_key = row
    return ok(limit_inventory(result, max(0, min(cap, limit))))

@app.get("/v1/certs/{domain}/new-since/{iso_ts}")
async def certs_new_since(request: Request, domain: str, iso_ts: str,
                           authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        domain = domain_name(domain)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    since = ct_timestamp(iso_ts)
    if since is None:
        raise HTTPException(400, detail={"error": "bad_timestamp", "expected": "ISO 8601"})
    _ct_delta_budget.spend(row["key_hash"])
    result = await observe_inventory(domain, summarize_inventory, record_local_discovery, _ct_observations)
    observations = result["subdomain_observations"]
    cutoff_day = since.date().isoformat()
    new_observations = []
    unknown_count = 0
    for observation in observations:
        earliest = ct_timestamp(observation["earliest_ct_entry_utc"])
        earliest_day = observation.get("earliest_ct_entry_date")
        if earliest is not None:
            is_new = earliest > since
        elif earliest_day is not None and earliest_day != cutoff_day:
            is_new = earliest_day > cutoff_day
        else:
            unknown_count += 1
            continue
        if is_new:
            new_observations.append(observation)
    total = result["unique_subdomains"]
    truncated = bool(result.get("provider_sample_limited")) or (total is not None and total > len(observations))
    available = result["status"] == "observed"
    compared = unknown_count < len(observations) or (not observations and not truncated)
    if available and compared:
        state = "observed"
        request.state.es_key = row
    else:
        state = "unknown"
        request.state.es_unmetered_key = row
    provider_details = {name: result[name] for name in ("provider_error", "fallback_source", "fallback_error") if name in result}
    coverage = "unavailable" if not available else (
        "partial" if truncated or unknown_count or result.get("coverage") else "provider_sample")
    return ok({"domain": domain, "since": iso_ts, "since_utc": since.isoformat(),
               "status": state, "coverage": coverage, **provider_details,
               "new_subdomains": [item["subdomain"] for item in new_observations], "count": len(new_observations),
               "new_subdomain_observations": new_observations, "evaluated_subdomains": len(observations),
               "unknown_timestamp_count": unknown_count, "truncated": truncated,
               "timestamp_source": result["timestamp_source"],
               "note": "Compared CT entry times and dates in the provider sample. Same-day date-only and undated names are uncertain."})

@app.get("/v1/certs/{domain}/tls-posture")
async def tls_posture(request: Request, domain: str, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.es_key = row
    domain = domain.lower().strip()
    info = await run_async(tls_info, domain)
    info["weak_signal"] = info.get("days_remaining") is not None and info["days_remaining"] < 21
    return ok(info)

from verified_signup_routes import SENDER, _mail_token, signup_router
app.include_router(signup_router(_verified_keys, "edgescope"))
_ct_mail_token = _mail_token()
_ct_watch_task = None
_ct_watch_budget = PublicBudget()
_ct_watch_budget_lock = threading.Lock()


def _spend_ct_watch(owner):
    with _ct_watch_budget_lock:
        _ct_watch_budget.spend(owner)


def _ct_eligible(watch):
    with ct_watch.transaction(conn) as db:
        subscriber = ct_watch.mailbox(db, watch["owner"], watch["recipient"])
    if subscriber is None:
        return "verified_email_required"
    try:
        _paid_access.require(conn, subscriber)
    except paid_access.InactiveSubscription:
        return "subscription_inactive"
    except paid_access.BillingUnavailable:
        return "billing_unavailable"
    return "verified"


def _ct_send(email, domain, names, tag):
    return ct_watch.send_alert(_ct_mail_token, SENDER, email, domain, names, tag)


async def _ct_watch_loop():
    import logging

    while True:
        await asyncio.sleep(ct_watch.SLEEP)
        try:
            await asyncio.to_thread(ct_watch.run, conn, _ct_eligible, _ct_send)
        except Exception as error:
            logging.getLogger("uvicorn.error").warning("EdgeScope CT watch tick failed: %s", type(error).__name__)


@app.on_event("startup")
async def start_ct_watch():
    global _ct_watch_task
    if _ct_mail_token and _ct_watch_task is None:
        _ct_watch_task = asyncio.create_task(_ct_watch_loop())


@app.on_event("shutdown")
async def stop_ct_watch():
    global _ct_watch_task
    if _ct_watch_task is not None:
        _ct_watch_task.cancel()
        try:
            await _ct_watch_task
        except asyncio.CancelledError:
            pass
        _ct_watch_task = None


def _ct_runner_ready():
    return _ct_watch_task is not None and not _ct_watch_task.done()


def _ct_actor(raw):
    actor = lookup_key(raw)
    if actor is None or not actor["active"]:
        raise ToolProxyError("invalid_api_key")
    return actor


def _ct_action(actor, domain, action, consent, email, mailbox_key=None):
    owner = actor["key_hash"]
    ready = _ct_runner_ready()
    if action in ("status", "remove"):
        with ct_watch.transaction(conn, write=action == "remove") as db:
            if not ct_watch.live_credential(db, actor):
                raise ToolProxyError("invalid_api_key")
            if action == "remove":
                change = db.execute("DELETE FROM ct_watches WHERE owner=? AND domain=?", (owner, domain))
                return {"domain": domain, "status": "removed" if change.rowcount else "not_registered"}
            return ct_watch.receipt(domain, ct_watch.select(db, owner, domain), ready)
    if not consent:
        return {"domain": domain, "status": "email_opt_in_required"}
    if not ready:
        return {"domain": domain, "status": "scheduler_unavailable"}
    companion = None
    if actor["tier"] == "free":
        recipient = owner
    elif mailbox_key:
        companion = _ct_actor(mailbox_key)
        recipient = companion["key_hash"]
    else:
        with ct_watch.transaction(conn) as db:
            watch = ct_watch.select(db, owner, domain)
        recipient = watch["recipient"] if watch else None
    with ct_watch.transaction(conn) as db:
        subscriber = ct_watch.mailbox(db, owner, recipient)
    if subscriber is None or (email is not None and email.strip().lower() != subscriber["email"]):
        return {"domain": domain, "status": "verified_email_required"}
    state = _ct_eligible({"owner": owner, "recipient": recipient})
    if state != "verified":
        return {"domain": domain, "status": state}
    proof = ct_watch.ownership(owner, domain)
    if proof["status"] != "verified":
        return {"domain": domain, **proof}
    return ct_watch.enroll(conn, actor, domain, recipient, TIERS, int(time.time()), companion=companion)


@app.post("/v1/watches", description=ct_watch.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": ct_watch.SCHEMA}}}})
async def ct_watch_action(request: Request, authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key", **_KEY_SIGNUP_HELP})
    try:
        actor = _ct_actor(authorization.partition(" ")[2].strip())
        args = ct_watch.values(await json_object(request, max_bytes=2048))
        if args[1] == "register":
            _spend_ct_watch(actor["key_hash"])
        companion = request.headers.get("X-EdgeScope-Verified-Key")
        return ok(await run_in_threadpool(_ct_action, actor, *args, companion))
    except ToolProxyError:
        raise HTTPException(401, detail={"error": "invalid_api_key"}) from None
    except (ValueError, RecursionError):
        raise HTTPException(400, detail={"error": "invalid_arguments"}) from None


_CHECKOUT_ORIGIN = "https://edge-compliance-node.org"


@app.post("/checkout/{tier}")
async def checkout(tier: str, request: Request):
    checkout_action.require_origin(request, _CHECKOUT_ORIGIN)
    return await _create_checkout(tier, request)


async def _create_checkout(tier, request, idempotency_key=None):
    return await stripe_checkout.create_plan_checkout(
        "edgescope", tier, _CHECKOUT_ORIGIN, request, idempotency_key,
    )


@app.get("/pay/{tier}", include_in_schema=False)
async def pay_confirmation(tier: str):
    amount = paid_catalog.price_euros("edgescope", tier)
    if amount is None:
        raise HTTPException(404, detail={"error": "unknown_tier"})
    return checkout_action.confirmation(
        os.environ.get("STRIPE_SECRET_KEY", ""), "edgescope", tier,
        f"EdgeScope {tier.title()}", f"€{amount} per month", "/#pricing",
        terms=paid_catalog.checkout_terms(tier, product="edgescope"),
    )


@app.post("/pay/{tier}", include_in_schema=False)
async def pay_submit(tier: str, request: Request):
    ref, _, _ = await checkout_action.form_intent(
        request, _CHECKOUT_ORIGIN, os.environ.get("STRIPE_SECRET_KEY", ""), "edgescope", tier,
        terms=paid_catalog.checkout_terms(tier, product="edgescope"),
    )
    result = await _create_checkout(tier, request, ref)
    return checkout_action.checkout_redirect(result["data"]["checkout_url"])

def _claim_checkout_key(session_id):
    payment, paid_until = _paid_access.checkout_payment(session_id)
    with closing(conn()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if _paid_access.clock() >= paid_until:
            raise paid_access.InactiveSubscription
        return stripe_checkout.claim_key(db, payment, "es_", "email"), payment[1]


@app.get("/thanks", response_class=HTMLResponse)
async def thanks(session_id: str = ""):
    try:
        key, tier = await run_in_threadpool(_claim_checkout_key, session_id)
    except paid_access.BillingUnavailable:
        return HTMLResponse("<h2>Billing verification is temporarily unavailable</h2><p>Please try again shortly.</p>",
                            status_code=503, headers=stripe_checkout.NO_STORE)
    except paid_access.InactiveSubscription:
        key = None
    if key:
        return HTMLResponse(f"<h2>Save your API key</h2><p>Tier: {tier}</p><pre>{key}</pre>",
                            headers=stripe_checkout.NO_STORE)
    return HTMLResponse("<h2>Thanks for your order</h2>"
                        "<p>If you already saved your key, keep using it. Contact support@market-insight-global.com "
                        "for order assistance.</p>", headers=stripe_checkout.NO_STORE)


@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    event = await stripe_checkout.read_event(request, os.environ.get("ES_STRIPE_WEBHOOK_SECRET", ""))
    return await stripe_checkout.plan_webhook_reply(
        event, conn, "edgescope", _CHECKOUT_AMOUNTS, os.environ.get("STRIPE_SECRET_KEY", ""),
    )

@app.get("/admin/operational-stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    require_admin(creds, ADMIN_USER, ADMIN_PASS)
    with conn() as c:
        return ok({"watches_active": c.execute("SELECT COUNT(*) c FROM ct_watches").fetchone()["c"],
                   "domains_audited": c.execute("SELECT COUNT(*) c FROM audits").fetchone()["c"],
                   "subdomains_logged": c.execute("SELECT COUNT(*) c FROM cert_log").fetchone()["c"],
                   "paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "active_keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"]})



@app.api_route("/og.png", methods=["GET", "HEAD"], include_in_schema=False)
def og_image():
    return FileResponse(STATIC / "og.png", media_type="image/png")


@app.api_route("/bundle", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return HTMLResponse((STATIC / "bundle.html").read_text(), headers={"X-Robots-Tag": "noindex"})


@app.post("/checkout/bundle", include_in_schema=True)
async def checkout_bundle():
    raise HTTPException(410, detail={"error": "checkout_unavailable"})

# --------------------------- landing --------------------------------------
STATIC = BASE_DIR / "static"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home():
    return HTMLResponse(
        (STATIC / "es_home.html").read_text(),
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Content-Security-Policy": (
                "default-src 'self'; "
                "script-src 'self' https://static.cloudflareinsights.com; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' https://serverdex.io data:; "
                "connect-src 'self' https://cloudflareinsights.com; "
                "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; "
                "report-uri https://edge-compliance-node.org/v1/pci/csp-report/self"
            ),
        },
    )

@app.get("/assets/pci-home.js", include_in_schema=False)
def pci_home_js():
    return FileResponse(STATIC / "pci_home.js", media_type="text/javascript", headers={"Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff"})

@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "es_docs.html").read_text()



@app.get("/assets/open-agents-receipt-v1.schema.json", include_in_schema=False)
def evidence_receipt_schema():
    return Response((STATIC / "open-agents-receipt-v1.schema.json").read_bytes(), media_type="application/schema+json",
                    headers={"Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff"})


@app.get("/assets/open-agents-evidence-v1.zip", include_in_schema=False)
def evidence_kit_download():
    return Response((STATIC / "open-agents-evidence-v1.zip").read_bytes(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="open-agents-evidence-v1.zip"',
                             "Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff"})


# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, str(_RUNTIME))
from mcp_transport import _proxy, email_signup_help, format_tool_path, ToolProxyError
from portfolio_mcp_transport import build_mcp_router
from _shared_mirror import monthly_quota
from _shared_mirror import domain_lookalike, pq_release, release_proof, serving_asset, wordpress_presence

domain_lookalike.prepare()

_MCP_PORT = 8804
_MCP_NAME, _MCP_VER, _MCP_DESC = (
    'edgescope-pci-node',
    '2.0.0',
    'Hybrid PCI DSS 4.0.1 (Requirements 6.4.3 & 11.6.1) Payment-Page Script & Header Compliance Node. Audits checkout scripts with live SHA-384 SRI calculation (excluding rolling payment SDKs), fingerprints HTTP headers, collects real-user CSP reports, generates Cloudflare Worker fixes, and issues Ed25519 signed QSA receipts.',
)

from _shared_mirror import script_compare, script_demo, script_inventory, rollout_replay
import pci_engine
import signing

_PAID_TIERS = {"starter", "builder", "pro", "watchdog", "soc"}
_CSP_QUOTAS = {"free": 1_000, "starter": 50_000, "builder": 250_000, "pro": 1_000_000, "watchdog": 250_000, "soc": 1_000_000}
_URL_LIMITS = {"free": 1, "starter": 10, "builder": 25, "pro": 100, "watchdog": 25, "soc": 100}

def _init_pci_tables():
    with closing(conn()) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS pci_sites(
            site_id TEXT PRIMARY KEY,
            owner_key_hash TEXT NOT NULL,
            target_url TEXT NOT NULL,
            page_host TEXT NOT NULL,
            site_token TEXT NOT NULL UNIQUE,
            baseline_header_fp TEXT DEFAULT '',
            baseline_script_fp TEXT DEFAULT '',
            created_utc TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pci_csp_reports(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site_id TEXT NOT NULL,
            received_utc TEXT NOT NULL,
            fmt TEXT NOT NULL,
            document_uri TEXT NOT NULL,
            blocked_uri TEXT NOT NULL,
            violated_directive TEXT NOT NULL,
            source_file TEXT NOT NULL,
            disposition TEXT NOT NULL,
            is_extension_noise INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_pci_csp_site ON pci_csp_reports(site_id, id);
        """)
_init_pci_tables()

_pci_public_budget = PublicBudget()
_csp_ingest_budget = PublicBudget()


def _client_ip_loopback_safe(request: Request) -> str:
    if request.client and request.client.host in ("127.0.0.1", "::1"):
        cf = request.headers.get("cf-connecting-ip", "").strip()
        if cf:
            return cf
    return request.client.host if request.client else "unknown"


@app.get("/.well-known/edgescope-signing-key.json", include_in_schema=False)
def edgescope_signing_key():
    return JSONResponse(signing.public_key_document(), headers={"Cache-Control": "public, max-age=3600"})


@app.post("/v1/pci/audit")
async def ep_pci_audit(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=4096)
    mode = "production" if row["tier"] in _PAID_TIERS else "trial"
    if body.get("demo") is True:
        res = pci_engine.synthetic_tampered_demo(mode=mode)
        request.state.es_key = row
        return ok(res, ruleset_version=signing.RULESET_VERSION, mode=mode)
    raw_url = body.get("url")
    if not raw_url:
        raise HTTPException(400, detail={"error": "invalid_request", "message": "Supply a public HTTP(S) url or set demo=true."})
    try:
        res = await pci_engine.audit_url(raw_url, mode=mode)
    except ValueError as err:
        raise HTTPException(400, detail={"error": "invalid_url", "message": str(err)}) from None
    except Exception as err:
        raise HTTPException(502, detail={"error": "upstream_fetch_failed", "message": str(err)[:160]}) from None
    request.state.es_key = row
    return ok(res, ruleset_version=signing.RULESET_VERSION, mode=mode)


@app.post("/api/public/pci-audit", include_in_schema=False)
async def ep_public_pci_audit(request: Request):
    _pci_public_budget.spend(_client_ip_loopback_safe(request))
    body = await json_object(request, max_bytes=4096)
    if body.get("demo") is True:
        return ok(pci_engine.synthetic_tampered_demo(mode="trial"), mode="trial", ruleset_version=signing.RULESET_VERSION)
    raw_url = body.get("url")
    if not raw_url:
        raise HTTPException(400, detail="Enter a public HTTPS URL (e.g. https://edge-compliance-node.org/) or choose a preset.")
    try:
        res = await pci_engine.audit_url(raw_url, mode="trial")
    except ValueError as err:
        raise HTTPException(400, detail=str(err)) from None
    except Exception:
        raise HTTPException(502, detail="Could not fetch that URL within the safety timeout.") from None
    return ok(res, mode="trial", ruleset_version=signing.RULESET_VERSION)


@app.post("/v1/receipts/verify")
async def ep_verify_receipt(request: Request):
    body = await json_object(request, max_bytes=16384)
    receipt = body.get("receipt", body)
    pub_b64 = body.get("public_key_b64") if isinstance(body.get("receipt"), dict) else None
    return ok(signing.verify_receipt(receipt, public_key_b64=pub_b64))


@app.get("/v1/pci/sites")
async def ep_list_pci_sites(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    with closing(conn()) as db:
        rows = db.execute(
            "SELECT site_id, target_url, page_host, site_token, baseline_header_fp, baseline_script_fp, created_utc "
            "FROM pci_sites WHERE owner_key_hash=? ORDER BY created_utc DESC",
            (row["key_hash"],),
        ).fetchall()
    sites = []
    for r in rows:
        sites.append({
            "site_id": r["site_id"],
            "target_url": r["target_url"],
            "page_host": r["page_host"],
            "site_token": r["site_token"],
            "csp_collector_url": f"https://edge-compliance-node.org/v1/pci/csp-report/{r['site_token']}",
            "baseline_header_fp": r["baseline_header_fp"],
            "baseline_script_fp": r["baseline_script_fp"],
            "created_utc": r["created_utc"],
        })
    return ok({"sites": sites, "count": len(sites), "limit": _URL_LIMITS.get(row["tier"], 1)})


@app.post("/v1/pci/sites")
async def ep_register_pci_site(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=4096)
    try:
        clean_url, host, _ = pci_engine.normalize_public_url(body.get("url"))
    except ValueError as err:
        raise HTTPException(400, detail={"error": "invalid_url", "message": str(err)}) from None
    limit = _URL_LIMITS.get(row["tier"], 1)
    site_id = "site_" + secrets.token_hex(8)
    site_token = secrets.token_urlsafe(24)
    now_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(conn()) as db, db:
        cnt = db.execute("SELECT COUNT(*) n FROM pci_sites WHERE owner_key_hash=?", (row["key_hash"],)).fetchone()["n"]
        if cnt >= limit:
            raise HTTPException(400, detail={"error": "site_limit_reached", "limit": limit, "tier": row["tier"]})
        db.execute(
            "INSERT INTO pci_sites(site_id, owner_key_hash, target_url, page_host, site_token, created_utc) VALUES(?,?,?,?,?,?)",
            (site_id, row["key_hash"], clean_url, host, site_token, now_utc),
        )
    collector_url = f"https://edge-compliance-node.org/v1/pci/csp-report/{site_token}"
    return ok({
        "site_id": site_id,
        "target_url": clean_url,
        "page_host": host,
        "site_token": site_token,
        "csp_collector_url": collector_url,
        "reporting_endpoints_header": f'edgescope-pci="{collector_url}"',
        "report_uri_directive": f"report-uri {collector_url}; report-to edgescope-pci",
    })


@app.delete("/v1/pci/sites/{site_id}")
async def ep_delete_pci_site(site_id: str, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    with closing(conn()) as db, db:
        cur = db.execute("DELETE FROM pci_sites WHERE site_id=? AND owner_key_hash=?", (site_id, row["key_hash"]))
        if cur.rowcount:
            db.execute("DELETE FROM pci_csp_reports WHERE site_id=?", (site_id,))
    return ok({"deleted": bool(cur.rowcount), "site_id": site_id})


@app.get("/v1/pci/sites/{site_id}/reports")
async def ep_get_pci_site_reports(site_id: str, request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    with closing(conn()) as db:
        site = db.execute("SELECT site_id, target_url FROM pci_sites WHERE site_id=? AND owner_key_hash=?", (site_id, row["key_hash"])).fetchone()
        if not site:
            raise HTTPException(404, detail={"error": "site_not_found"})
        real_rows = db.execute(
            "SELECT received_utc, fmt, document_uri, blocked_uri, violated_directive, source_file, disposition "
            "FROM pci_csp_reports WHERE site_id=? AND is_extension_noise=0 ORDER BY id DESC LIMIT 50",
            (site_id,),
        ).fetchall()
        noise_cnt = db.execute(
            "SELECT COUNT(*) n FROM pci_csp_reports WHERE site_id=? AND is_extension_noise=1",
            (site_id,),
        ).fetchone()["n"]
    return ok({
        "site_id": site_id,
        "target_url": site["target_url"],
        "real_violation_count": len(real_rows),
        "extension_noise_count": noise_cnt,
        "violations": [dict(r) for r in real_rows],
    })


@app.post("/v1/pci/csp-report/{site_token}", include_in_schema=False)
async def ep_ingest_csp_report(site_token: str, request: Request):
    # Accept both legacy application/csp-report and modern application/reports+json
    if site_token == "self":
        return Response(status_code=204)
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", site_token):
        return Response(status_code=404)
    ip = _client_ip_loopback_safe(request)
    try:
        _csp_ingest_budget.spend(f"{site_token}:{ip}")
    except HTTPException:
        return Response(status_code=429)
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 32 * 1024:
            return Response(status_code=413)
    try:
        reports = pci_engine.parse_csp_reports(bytes(raw))
    except ValueError:
        return Response(status_code=400)
    with closing(conn()) as db, db:
        site = db.execute("SELECT site_id FROM pci_sites WHERE site_token=?", (site_token,)).fetchone()
        if not site:
            return Response(status_code=404)
        now_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for rep in reports:
            db.execute(
                "INSERT INTO pci_csp_reports(site_id, received_utc, fmt, document_uri, blocked_uri, violated_directive, source_file, disposition, is_extension_noise) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    site["site_id"], now_utc, rep["format"], rep["document_uri"], rep["blocked_uri"],
                    rep["violated_directive"], rep["source_file"], rep["disposition"], 1 if rep["is_extension_noise"] else 0,
                ),
            )
    return Response(status_code=204)


_MCP_MANIFEST = json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text())
_MANIFEST_BY_NAME = {t["name"]: t for t in _MCP_MANIFEST["tools"]}

_MCP_TOOL_TABLE = [
    {"name": "esc_pci_audit", "method": "POST", "path": "/v1/pci/audit", "body": True},
    {"name": "esc_verify_receipt", "method": "POST", "path": "/v1/receipts/verify", "body": True},
    {"name": "esc_tls", "method": "GET", "path": "/v1/certs/{domain}/tls-posture", "body": None},
    {"name": "esc_subdomains", "method": "GET", "path": "/v1/certs/{domain}/subdomains", "body": None},
    {"name": "esc_domain_lookalike", "method": "POST", "path": "/v1/domains/lookalike", "body": True},
]

def _mcp_handler(tool, args, caller_key):
    filled = {k: v for k, v in (args or {}).items()}
    path = format_tool_path(tool["path"], filled)
    payload = filled if tool["body"] is True else None
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key, payload=payload)
    return out.get("data", out) if isinstance(out, dict) else out

def _pci_sites_mcp(arguments, caller_key):
    action = (arguments or {}).get("action")
    if action == "list":
        out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", "/v1/pci/sites", token=caller_key, payload=None)
    elif action == "register":
        out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", "/v1/pci/sites", token=caller_key, payload={"url": arguments.get("url")})
    elif action == "reports":
        sid = arguments.get("site_id") or ""
        if not re.fullmatch(r"site_[a-f0-9]{16}", sid):
            raise ToolProxyError("invalid_arguments")
        out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", f"/v1/pci/sites/{sid}/reports", token=caller_key, payload=None)
    elif action == "delete":
        sid = arguments.get("site_id") or ""
        if not re.fullmatch(r"site_[a-f0-9]{16}", sid):
            raise ToolProxyError("invalid_arguments")
        with httpx.Client(timeout=10) as c:
            r = c.delete(f"http://127.0.0.1:{_MCP_PORT}/v1/pci/sites/{sid}", headers={"Authorization": f"Bearer {caller_key}"})
            r.raise_for_status()
            out = r.json()
    else:
        raise ToolProxyError("invalid_arguments")
    return out.get("data", out) if isinstance(out, dict) else out

def _account_status_mcp(arguments, caller_key):
    if arguments:
        raise ToolProxyError("invalid_arguments")
    key = lookup_key(caller_key)
    paid_until = None
    if key is not None and key["active"] and key["tier"] != "free":
        try:
            paid_until = _paid_access.require(conn, key)
        except paid_access.InactiveSubscription:
            raise ToolProxyError("subscription_inactive") from None
        except paid_access.BillingUnavailable:
            raise ToolProxyError("billing_unavailable") from None
    rec = monthly_quota.receipt(arguments, caller_key, _verified_keys, TIERS)
    if paid_until is not None and _paid_access.clock() >= paid_until:
        raise ToolProxyError("subscription_inactive")
    tier = rec.get("tier", "free")
    rec["monitored_url_limit"] = _URL_LIMITS.get(tier, 1)
    rec["csp_reports_monthly_quota"] = _CSP_QUOTAS.get(tier, 1_000)
    rec["signed_receipt_mode"] = "production" if tier in _PAID_TIERS else "trial"
    rec["upgrade_url"] = "https://edge-compliance-node.org/#pricing"
    return rec

def _script_drift_demo_mcp(arguments, caller_key):
    if arguments:
        raise ToolProxyError("invalid_arguments")
    key = _ct_actor(caller_key)
    try:
        with _demo_budget_lock:
            _demo_budget.spend(key["key_hash"])
    except HTTPException:
        raise ToolProxyError("rate_limited", {"error": "rate_limited", "retry_after_seconds": 60}) from None
    return script_demo.run()

_demo_budget_lock = threading.Lock()
_demo_budget = PublicBudget()

_build_tools = []
for t in _MCP_TOOL_TABLE:
    spec = _MANIFEST_BY_NAME[t["name"]]
    _build_tools.append({
        "name": t["name"],
        "description": spec["description"],
        "inputSchema": spec["inputSchema"],
        "caller_bound": True,
        "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key)),
    })

for name, fn in (
    ("esc_script_drift_demo", _script_drift_demo_mcp),
    ("esc_pci_sites", _pci_sites_mcp),
    ("esc_account_status", _account_status_mcp),
):
    spec = _MANIFEST_BY_NAME[name]
    _build_tools.append({
        "name": name,
        "description": spec["description"],
        "inputSchema": spec["inputSchema"],
        "caller_bound": True,
        "handler": fn,
    })

_KEY_SIGNUP_HELP = email_signup_help(_MCP_MANIFEST["server"]["auth"]["free_key_signup"])
_PORTFOLIO_STATS = PortfolioStats(DB_PATH, "edgescope", lookup_key)
app.include_router(_PORTFOLIO_STATS.router())
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=_MCP_MANIFEST, signup_help=_KEY_SIGNUP_HELP,
    lookup_key=lookup_key, portfolio_stats=_PORTFOLIO_STATS,
))




# ---- ownership proof files (Grok/Glama, static per Atlas) ----
_GLAMA_JSON = '{"$schema":"https://glama.ai/mcp/schemas/connector.json","claim":"glama_claim_Q6AAcY25nPulVnvCOiu3KagUTXl2RU4E"}'
_REGISTRY_AUTH = 'v=MCPv1; k=ed25519; p=MCIRz/Mq12eYjgIkTOG+fjgp+5hYMtV++Ari9ChTRPw='

@app.get("/.well-known/glama.json", include_in_schema=False)
def _glama_json():
    return Response(content=_GLAMA_JSON, media_type="application/json")

@app.get("/.well-known/mcp-registry-auth", include_in_schema=False)
def _registry_auth():
    return Response(content=_REGISTRY_AUTH + "\n", media_type="text/plain")
# ---- SEO: sitemap.xml + robots.txt (shared module) ----
import sys as _sse
_sse.path.insert(0, str(_RUNTIME))
from _shared_mirror.ct_spotter import CertSpotterSource, read_key
from _shared_mirror.edge_tools import CTProviderError, EDGE_PAGE, fetch_crt_live, fetch_crt_sh, limit_inventory, observe_inventory
from _shared_mirror.public_utility import Observations, domain_name, json_object, mount_public_utilities

_certspotter = CertSpotterSource(read_key())
_ct_observations = Observations(capacity=64, parallel=3)
_ct_delta_budget = PublicBudget()
_public_ct_observations = Observations(capacity=64, parallel=2)

_site_observations = Observations(parallel=3)
_site_budget = PublicBudget()
_asset_pilot = BASE_DIR / "deploy" / "oaf01"


@app.get(serving_asset.ASSET_PATH, include_in_schema=False)
def oaf01_demo_asset():
    return _pilot_file("served.js", serving_asset.MAX_ASSET_BYTES, "application/javascript")


@app.get(serving_asset.PAGE_PATH, include_in_schema=False)
def oau01_demo_page():
    return _pilot_file("served.html", serving_asset.MAX_PAGE_BYTES, "text/html")


@app.get("/assets/oau01-{name}.js", include_in_schema=False)
def oau01_demo_asset(name: str):
    filename = f"oau01-{name}.js"
    if not serving_asset.PAGE_ASSET.fullmatch("/assets/" + filename):
        raise HTTPException(404, detail="No pilot asset is deployed.")
    return _pilot_file(filename, serving_asset.MAX_ASSET_BYTES, "application/javascript")


def _pilot_file(filename, max_bytes, media_type):
    try:
        with (_asset_pilot / filename).open("rb") as source:
            asset = source.read(max_bytes + 1)
    except FileNotFoundError:
        raise HTTPException(404, detail="No pilot asset is deployed.") from None
    if not 1 <= len(asset) <= max_bytes:
        raise HTTPException(503, detail="The pilot asset is unavailable.")
    return Response(asset, media_type=media_type,
                    headers={"Cache-Control": "public, max-age=45, no-transform",
                             "X-Content-Type-Options": "nosniff"})


async def _observe_site(domain, row, observer):
    _site_budget.spend(row["key_hash"])
    credential = row["credential_hash"]
    return await _site_observations.get(
        (observer, credential, domain), lambda: asyncio.to_thread(observer, domain, credential),
        cache_if=lambda _: False,
    )


@app.post("/v1/releases/proof", description=release_proof.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": release_proof.SCHEMA}}}})
async def release_proof_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        body = await json_object(request, max_bytes=8192)
        domain, ref, status, days, headers = release_proof.request_values(body)
        pq_baseline = pq_release.baseline_value(body["pq"]) if "pq" in body else None
    except RecursionError:
        raise HTTPException(400, detail="Invalid release proof request.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    observer = release_proof.observe_pq if "pq" in body else release_proof.observe
    snapshot = await _observe_site(domain, row, observer)
    result = release_proof.receipt(domain, ref, status, days, headers, snapshot, pq_baseline=pq_baseline)
    return ownership_result(request, row, result)


@app.post("/v1/releases/serving-asset", description=serving_asset.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": serving_asset.SCHEMA}}}})
async def serving_asset_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        artifact, bundle, path, commit = serving_asset.request_values(
            await json_object(request, max_bytes=serving_asset.MAX_BODY_BYTES),
        )
    except RecursionError:
        raise HTTPException(400, detail="Invalid provenance request.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    key_hash, credential = row["key_hash"], row["credential_hash"]
    _site_budget.spend(key_hash)
    claim = (path, commit, hashlib.sha256(artifact).digest(), hashlib.sha256(bundle.encode("utf-8")).digest())
    result = await _site_observations.get(
        (serving_asset.observe, credential, claim),
        lambda: asyncio.to_thread(serving_asset.observe, _asset_pilot, credential, artifact, bundle,
                                  expected_path=path, source_commit=commit),
        cache_if=lambda _: False,
    )
    return ownership_result(request, row, result)


@app.post("/v1/releases/rollout-replay", description=rollout_replay.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": rollout_replay.SCHEMA}}}})
async def supplied_rollout_replay(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        raw = await json_object(request, max_bytes=rollout_replay.MAX_BODY_BYTES)
        result = rollout_replay.replay(rollout_replay.Request.model_validate(raw))
    except (ValueError, RecursionError):
        raise HTTPException(400, detail="Invalid rollout observations. Check phases, timestamps, digests and pilot scope.") from None
    request.state.es_key = row
    return ok(result)


@app.post("/v1/sites/wordpress-presence", description=wordpress_presence.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": wordpress_presence.SCHEMA}}}})
async def wordpress_presence_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request)
    try:
        if set(body) != {"domain"}:
            raise ValueError("Send one domain.")
        domain = release_proof.owner_hostname(body["domain"])
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    result = await _observe_site(domain, row, wordpress_presence.observe)
    return ownership_result(request, row, result)


@app.post("/v1/sites/https-header-monitor", description=header_monitor.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": header_monitor.SCHEMA}}}})
async def https_header_monitor(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=4096)
    try:
        domain, header, expected = header_monitor.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    key_hash = row["key_hash"]
    snapshot = await _observe_site(domain, row, header_monitor.observe)
    try:
        result = await asyncio.to_thread(
            header_monitor.record, conn, key_hash, TIERS[row["tier"]]["domains"],
            domain, header, expected, snapshot,
        )
    except header_monitor.InactiveKey:
        raise HTTPException(403, detail={"error": "key_disabled"}) from None
    return ownership_result(request, row, result)


@app.post("/v1/sites/reachability", description=reachability.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": reachability.SCHEMA}}}})
async def site_reachability(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=8192)
    domain_value = body.get("domain")
    forget = body.get("forget", False)
    try:
        if set(body) - {"domain", "forget", "previous_network"} or type(forget) is not bool:
            raise ValueError("Send one domain and optionally a previous network receipt or forget.")
        if forget and "previous_network" in body:
            raise ValueError("Send forget separately from a network receipt.")
        if isinstance(domain_value, str) and len(domain_value) > reachability.SCHEMA["properties"]["domain"]["maxLength"]:
            raise ValueError("The domain name is too long for the DNS ownership record.")
        domain = release_proof.owner_hostname(domain_value)
        prior_network = network_context.previous(domain, body["previous_network"]) if "previous_network" in body else None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    key_hash = row["key_hash"]
    try:
        if forget:
            result = await asyncio.to_thread(reachability.forget, conn, key_hash, domain)
        else:
            sample = await _observe_site(domain, row, reachability.observe)
            result = await asyncio.to_thread(
                reachability.record, conn, key_hash, TIERS[row["tier"]]["domains"], domain, sample,
            )
            result["network_change"] = network_context.change(prior_network, sample["network"])
    except reachability.InactiveKey:
        raise HTTPException(403, detail={"error": "key_disabled"}) from None
    if forget:
        request.state.es_key = row
        return ok(result)
    return ownership_result(request, row, result)


@app.post("/v1/domains/lookalike", description=domain_lookalike.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": domain_lookalike.SCHEMA}}}})
async def domain_lookalike_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=4096)
    try:
        reference, candidate, candidate_domain = await asyncio.to_thread(domain_lookalike.request_values, body)
        authorization = await _observe_site(reference, row, domain_lookalike.authorize)
        result = await asyncio.to_thread(domain_lookalike.compare, reference, candidate, candidate_domain, authorization)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    except domain_lookalike.ComparisonUnavailable as error:
        raise HTTPException(503, detail=str(error)) from None
    return ownership_result(request, row, result)


async def _public_subdomains(domain, body):
    result = await observe_inventory(domain, summarize_public_inventory, record_local_discovery, _public_ct_observations)
    return limit_inventory(result, 30)


_public_paths = mount_public_utilities(
    app, origin="https://edge-compliance-node.org", brand="EdgeScope",
    contact="support@edge-compliance-node.org", static=STATIC,
    pages={"/subdomain-finder": {**EDGE_PAGE, "read": _public_subdomains}},
)

from _shared_mirror.seo import mount_seo_routes as _msr, audit_pages as _audp
from content_routes import ContentPaths, content_router
_SEO_INFO = _msr(app, 'edgescope', extra_paths=ContentPaths(STATIC, _public_paths))
app.include_router(content_router(STATIC))



async def _script_capture_body(request):
    try:
        return await json_object(request, max_bytes=script_inventory.MAX_BODY_BYTES)
    except HTTPException as error:
        if error.status_code != 413:
            raise
        raise HTTPException(413, detail={"error": "capture_request_too_large",
            "limit_bytes": script_inventory.MAX_BODY_BYTES,
            "retry": "Retry with a smaller JSON request."}) from None


@app.get("/demo/script-drift")
def script_drift_demo():
    return ok(script_demo.run())


_PAYMENT_PAGE_WATCH_NEXT = "Payment Page Watch weekly evidence from $19/month: https://remedyproof.com/payment-page-check"


@app.post("/v1/sites/script-inventory", description=script_inventory.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": script_inventory.SCHEMA}}}})
async def supplied_script_inventory(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await _script_capture_body(request)
    try:
        result = await asyncio.to_thread(script_inventory.receipt, body)
    except script_inventory.CaptureTooLarge as error:
        raise HTTPException(413, detail=error.detail) from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.es_key = row
    return ok({**result, "next": _PAYMENT_PAGE_WATCH_NEXT})


_script_compare_budget = PublicBudget()


@app.post("/v1/sites/script-inventory/compare", description=script_compare.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": script_compare.SCHEMA}}}})
async def supplied_script_inventory_compare(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    _script_compare_budget.spend(row["key_hash"])
    try:
        body = await json_object(request, max_bytes=script_compare.MAX_BODY_BYTES)
        result = await asyncio.to_thread(script_compare.compare, body)
    except RecursionError:
        raise HTTPException(400, detail="Send two script inventory receipt objects.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.es_key = row
    return ok({**result, "next": _PAYMENT_PAGE_WATCH_NEXT})


@app.post("/v1/sites/script-drift", description=script_drift.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": script_drift.SCHEMA}}}})
async def supplied_script_drift(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        body = await _script_capture_body(request)
        domain, action, captured = script_drift.request_values(body)
    except script_inventory.CaptureTooLarge as error:
        raise HTTPException(413, detail=error.detail) from None
    except (ValueError, RecursionError) as error:
        raise HTTPException(400, detail=str(error)) from None
    owner = row["key_hash"]
    authorization = await _observe_site(domain, row, script_drift.authorize)
    prefix = {"domain": domain, "authorization": authorization, "evidence": "supplied_static_html"}
    if authorization["status"] != "verified" or action == "authorize":
        state = "authorized" if authorization["status"] == "verified" else (
            "authorization_required" if authorization["status"] == "required" else "unknown")
        result = {"status": state}
    else:
        try:
            now = int(time.time())
            if action == "replay":
                result = await asyncio.to_thread(script_drift.replay, conn, owner, domain,
                                                 body.get("cursor"), body.get("limit", 25), now)
            else:
                refs, reasons = await asyncio.to_thread(script_drift.capture, domain, body["html"])
                result = ({"status": "inconclusive", "reasons": reasons, "event": None} if reasons else
                          await asyncio.to_thread(script_drift.record, conn, owner, domain, action,
                                                  body["baseline_version"], captured, refs, TIERS[row["tier"]]["domains"], now))
        except header_monitor.InactiveKey:
            raise HTTPException(403, detail={"error": "key_disabled"}) from None
        except ValueError as error:
            raise HTTPException(400, detail=str(error)) from None
    return ownership_result(request, row, {**prefix, **result}, proof_only=(action == "authorize"))


openapi_polish.polish_openapi(app, server_url="https://edge-compliance-node.org", title="EdgeScope PCI 4.0.1 Compliance Node API", version="2.0.0", public_v1_paths=("/v1/receipts/verify", "/v1/pci/csp-report/{site_token}"))
