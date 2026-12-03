"""EdgeScope — Certificate Transparency radar API.
Fourth product in Open Agents family. Cloned skeleton from BreachWatch.
Focus: crt.sh differential monitoring + TLS posture + watchlists.
"""
from __future__ import annotations

import asyncio
import hashlib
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

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from _shared_mirror import header_monitor, network_context, reachability, script_drift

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
         "watchdog": {"monthly_quota": 1000, "domains": 25, "cron_hours": 1},
         "soc": {"monthly_quota": 5000, "domains": 250, "cron_hours": 0.1}}
TIER_PRICES_EUR = {"watchdog": 29, "soc": 99}

NEWS_FEEDS = []  # not used for edgescope; reserved
CRT_URL = "https://crt.sh/?q=%.{d}&output=json"

app = FastAPI(title="EdgeScope CT Radar API", version="1.0.0", docs_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET","POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_RUNTIME = Path(__file__).resolve().parents[2] / "_shared"
if not _RUNTIME.is_dir():
    _RUNTIME = Path(__file__).resolve().parent / "_runtime"
_sb.path.insert(0, str(_RUNTIME))
from branding import mount_brand_routes
import quota_admission, stripe_checkout
from gateway_guard import require_admin
mount_brand_routes(app, 'edgescope')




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
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key", **_KEY_SIGNUP_HELP})
    row = lookup_key(authorization.partition(" ")[2].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    hold = quota_admission.admit(conn, row["key_hash"], TIERS[row["tier"]]["monthly_quota"])
    if hold is None:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://edge-compliance-node.org/#pricing"})
    request.state.quota_hold = hold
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
    """Rate-limit free key minting: 5/day per IP.Best-effort; IP from CF/XFF headers."""
    ip = (request.headers.get("x-forwarded-for", request.headers.get("cf-connecting-ip", ""))
          .split(",")[0].strip() or (request.client.host if request.client else "unknown"))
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
    return ok({"status": "up", "service": "EdgeScope", "version": "1.0.0"})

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

def _existing_watch(c, row, domain, email):
    account = c.execute(
        """SELECT k.tier,lower(trim(coalesce(a.email,k.email,''))) AS email
           FROM api_keys k LEFT JOIN verified_free_accounts a ON a.principal_hash=k.key_hash
           WHERE k.key_hash=? AND k.active=1 AND coalesce(a.credential_hash,k.key_hash)=?""",
        (row["key_hash"], row["credential_hash"]),
    ).fetchone()
    if account is None:
        raise HTTPException(401, detail={"error": "invalid_key"})
    if not email or email != account["email"]:
        raise HTTPException(403, detail={"error": "watch_email_mismatch",
                                         "message": "Use the email address associated with this API key."})
    existing = c.execute(
        "SELECT baseline_count FROM watches WHERE owner_key_hash=? AND domain=? AND active=1",
        (row["key_hash"], domain),
    ).fetchone()
    if existing is not None:
        return existing["baseline_count"]
    count = c.execute("SELECT COUNT(*) FROM watches WHERE owner_key_hash=? AND active=1",
                      (row["key_hash"],)).fetchone()[0]
    limit = tier_limits(account)["domains"]
    if count >= limit:
        raise HTTPException(402, detail={"error": "watch_quota_free" if account["tier"] == "free" else "watch_quota",
                                         "limit": limit, "upgrade": "https://edge-compliance-node.org/#pricing"})
    return None


@app.post("/v1/watches")
async def add_watch(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=2048)
    try:
        domain = domain_name(body.get("domain"))
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    email = body.get("email")
    if not isinstance(email, str) or not 1 <= len(email.strip()) <= 254 or "@" not in email:
        raise HTTPException(400, detail={"error": "invalid", "need": "email + domain"})
    email = email.strip().lower()
    with closing(conn()) as c:
        count = _existing_watch(c, row, domain, email)
    status = "existing"
    if count is None:
        try:
            base = await run_async(summarize_inventory, domain)
        except CTProviderError:
            raise HTTPException(503, detail={"error": "watch_baseline_unavailable"}) from None
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with closing(conn()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            count = _existing_watch(c, row, domain, email)
            if count is None:
                count = len(base["subdomains"])
                c.execute("""INSERT INTO watches(email,domain,created_utc,active,last_baseline,owner_key_hash,baseline_count)
                             VALUES(?,?,?,1,?,?,?)""", (email, domain, now, now, row["key_hash"], count))
                c.executemany("""INSERT INTO cert_log(domain,subdomain,first_seen_utc,discovered_utc)
                                 SELECT ?,?,?,? WHERE NOT EXISTS (
                                     SELECT 1 FROM cert_log WHERE domain=? AND subdomain=?)""",
                              [(domain, name, now, now, domain, name) for name in base["subdomains"]])
                status = "created"
    request.state.es_key = row
    return ok({"watching": domain, "baseline_subdomains": count, "status": status,
               "alerts_when": "new subdomain appears in CT log"})

from verified_signup_routes import signup_router
app.include_router(signup_router(_verified_keys, "edgescope"))

@app.post("/checkout/{tier}")
async def checkout(tier: str):
    import httpx as _hx
    amt = TIER_PRICES_EUR.get(tier)
    if not amt: raise HTTPException(404, detail={"error": "unknown_tier", "valid": list(TIER_PRICES_EUR)})
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    names = {"watchdog": "EdgeScope Watchdog", "soc": "EdgeScope SOC"}
    desc = {"watchdog": "25 watched domains, hourly CT checks, email alerts",
            "soc": "250 domains, 5-min checks, webhook alerts, DFS-grade posture reports"}
    form = {"mode": "subscription",
        "success_url": "https://edge-compliance-node.org/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://edge-compliance-node.org/#pricing",
        "client_reference_id": tier,
        "metadata[oa_product]": "edgescope",
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(amt*100),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": names[tier],
        "line_items[0][price_data][product_data][description]": desc[tier]}
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400: raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"],
                                  "tier": tier, "price_eur": amt}}

@app.get("/pay/{tier}", include_in_schema=False)
async def pay_redirect(tier: str):
    j = await checkout(tier)
    return RedirectResponse(j["data"]["checkout_url"], status_code=303)

_CHECKOUT_AMOUNTS = {tier: euros * 100 for tier, euros in TIER_PRICES_EUR.items()}

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(session_id: str = ""):
    return await stripe_checkout.thank_you(conn, "edgescope", _CHECKOUT_AMOUNTS, "es_",
        "email", session_id, os.environ.get("STRIPE_SECRET_KEY", ""),
        '<p>If you already saved your key, keep using it. Contact support@market-insight-global.com for order assistance.</p>')

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    event = await stripe_checkout.read_event(request, os.environ.get("ES_STRIPE_WEBHOOK_SECRET", ""))
    return await asyncio.to_thread(stripe_checkout.webhook_reply, event, conn, "edgescope", _CHECKOUT_AMOUNTS)

@app.get("/admin/stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    require_admin(creds, ADMIN_USER, ADMIN_PASS)
    with conn() as c:
        return ok({"watches_active": c.execute("SELECT COUNT(*) c FROM watches WHERE active=1").fetchone()["c"],
                   "domains_audited": c.execute("SELECT COUNT(*) c FROM audits").fetchone()["c"],
                   "subdomains_logged": c.execute("SELECT COUNT(*) c FROM cert_log").fetchone()["c"],
                   "paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "active_keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"]})



@app.get("/bundle", response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return (STATIC / "bundle.html").read_text()


@app.post("/checkout/bundle", include_in_schema=True)
async def checkout_bundle():
    raise HTTPException(410, detail={"error": "checkout_unavailable"})

# --------------------------- landing --------------------------------------
STATIC = BASE_DIR / "static"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home():
    return HTMLResponse((STATIC / "es_home.html").read_text(), headers={"X-Content-Type-Options": "nosniff"})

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
from mcp_transport import build_mcp_router, _proxy, email_signup_help, format_tool_path
from _shared_mirror import monthly_quota
from _shared_mirror import domain_lookalike, release_proof, serving_asset, wordpress_presence

domain_lookalike.prepare()


_MCP_PORT = 8804
_MCP_NAME, _MCP_VER, _MCP_DESC = ('edgescope-ct-radar', '1.15.3', 'Certificate Transparency inventory, TLS and release proof, WordPress presence, header monitoring, reachability, domain lookalikes, and homepage script inventory, comparison and drift replay.')

from _shared_mirror import script_compare, script_inventory

from _shared_mirror import rollout_replay

_MCP_TOOL_TABLE = [
    {"name": 'esc_subdomains', "description": 'Subdomain inventory from CT logs', "method": 'GET', "path": '/v1/certs/{domain}/subdomains',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": 'esc_tls', "description": 'Live TLS posture of a hostname', "method": 'GET', "path": '/v1/certs/{domain}/tls-posture',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": "esc_release_proof", "description": release_proof.DESCRIPTION, "method": "POST",
     "path": "/v1/releases/proof", "schema": release_proof.SCHEMA, "body": True},
    {"name": "esc_serving_asset", "description": serving_asset.DESCRIPTION, "method": "POST",
     "path": "/v1/releases/serving-asset", "schema": serving_asset.SCHEMA, "body": True},
    {"name": "esc_rollout_replay", "description": rollout_replay.DESCRIPTION, "method": "POST",
     "path": "/v1/releases/rollout-replay", "schema": rollout_replay.SCHEMA, "body": True},
    {"name": "esc_wordpress_presence", "description": wordpress_presence.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/wordpress-presence", "schema": wordpress_presence.SCHEMA, "body": True},
    {"name": "esc_header_monitor", "description": header_monitor.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/https-header-monitor", "schema": header_monitor.SCHEMA, "body": True},
    {"name": "esc_reachability", "description": reachability.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/reachability", "schema": reachability.SCHEMA, "body": True},
    {"name": "esc_domain_lookalike", "description": domain_lookalike.DESCRIPTION, "method": "POST",
     "path": "/v1/domains/lookalike", "schema": domain_lookalike.SCHEMA, "body": True},
    {"name": "esc_script_inventory", "description": script_inventory.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/script-inventory", "schema": script_inventory.SCHEMA, "body": True},
    {"name": "esc_script_inventory_compare", "description": script_compare.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/script-inventory/compare", "schema": script_compare.SCHEMA, "body": True},
    {"name": "esc_script_drift", "description": script_drift.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/script-drift", "schema": script_drift.SCHEMA, "body": True},
]

def _mcp_handler(tool, args, caller_key):
    props = (tool.get("schema") or {}).get("properties", {})
    filled = {k: v for k, v in args.items()}
    for k, spec_ in props.items():
        if k not in filled and isinstance(spec_, dict) and "default" in spec_:
            filled[k] = spec_["default"]
    path = format_tool_path(tool["path"], filled)
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key,
                 payload=filled if tool["body"] else None,
                 **({"capture_errors": True} if tool["name"] in ("esc_script_inventory", "esc_script_drift") else {}))
    return out.get("data", out) if isinstance(out, dict) else out

_build_tools = [{"name": t["name"], "description": t["description"], "inputSchema": t["schema"],
                 "caller_bound": True, "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key))} for t in _MCP_TOOL_TABLE]
_build_tools.append({
    "name": "esc_quota_status", "description": monthly_quota.DESCRIPTION, "inputSchema": monthly_quota.SCHEMA,
    "caller_bound": True,
    "handler": lambda arguments, caller_key: monthly_quota.receipt(
        arguments, caller_key, _verified_keys, TIERS,
    ),
})
_MCP_MANIFEST = json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text())
_KEY_SIGNUP_HELP = email_signup_help(_MCP_MANIFEST["server"]["auth"]["free_key_signup"])
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=_MCP_MANIFEST, signup_help=_KEY_SIGNUP_HELP,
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
from _shared_mirror.public_utility import Observations, PublicBudget, domain_name, json_object, mount_public_utilities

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
    body = await json_object(request, max_bytes=8192)
    try:
        domain, ref, status, days, headers = release_proof.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    snapshot = await _observe_site(domain, row, release_proof.observe)
    result = release_proof.receipt(domain, ref, status, days, headers, snapshot)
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
    contact="support@market-insight-global.com", static=STATIC,
    pages={"/subdomain-finder": {**EDGE_PAGE, "read": _public_subdomains}},
)

from _shared_mirror.seo import mount_seo_routes as _msr, audit_pages as _audp
_SEO_INFO = _msr(app, 'edgescope', extra_paths=_public_paths)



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
    from _shared_mirror import script_demo
    return ok(script_demo.run())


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
    return ok(result)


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
    return ok(result)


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
